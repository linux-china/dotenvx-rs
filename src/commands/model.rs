use crate::commands::crypt_util::{
    decrypt_env_item, encrypt_env_item, sign_message, verify_signature, write_file_atomic,
};
use crate::commands::{
    get_dotenvx_home, is_properties_file, is_public_key_name, public_key_names_for_file,
};
use anyhow::anyhow;
use chrono::{DateTime, Local};
use dotenvx_rs::common::get_profile_name_from_file;
use java_properties::PropertiesIter;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::fs::File;
use std::io::{Cursor, Read};
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DotenvxKeyStore {
    pub version: String,
    pub metadata: HashMap<String, String>,
    pub keys: HashMap<String, KeyPair>,
}

impl DotenvxKeyStore {
    pub fn new() -> Self {
        let mut metadata = HashMap::new();
        metadata.insert("uuid".to_owned(), uuid::Uuid::now_v7().to_string());
        DotenvxKeyStore {
            version: "0.1.0".to_string(),
            metadata,
            keys: HashMap::new(),
        }
    }
    pub fn global_path() -> std::path::PathBuf {
        get_dotenvx_home().join(".env.keys.json")
    }

    /// Parse key store json, compatible with the legacy format (plain `{public_key: KeyPair}` map).
    pub fn from_json(file_content: &str) -> anyhow::Result<DotenvxKeyStore> {
        // decide the format by the top-level `version` field, not by a substring match:
        // a legacy entry whose name/comment contains "version" must not be mistaken for the new format
        let json_value: serde_json::Value = serde_json::from_str(file_content)?;
        let is_new_format = json_value
            .as_object()
            .is_some_and(|obj| obj.contains_key("version"));
        if is_new_format {
            Ok(serde_json::from_value(json_value)?)
        } else {
            let keys: HashMap<String, KeyPair> = serde_json::from_value(json_value)?;
            let mut metadata = HashMap::new();
            metadata.insert("uuid".to_owned(), uuid::Uuid::now_v7().to_string());
            Ok(DotenvxKeyStore {
                version: "0.1.0".to_string(),
                metadata,
                keys,
            })
        }
    }

    pub fn load_global() -> anyhow::Result<DotenvxKeyStore> {
        let env_keys_json_file = Self::global_path();
        if env_keys_json_file.exists() {
            let file_content = fs::read_to_string(&env_keys_json_file)?;
            return Self::from_json(&file_content);
        }
        Err(anyhow!("$HOME/.dotenvx/.env.keys.json not found"))
    }

    /// Load the global key store, or create an empty one ONLY if the file does not exist.
    /// Any other error (corrupted json, permission denied...) is returned, so that the existing
    /// private keys are never overwritten by an empty store.
    pub fn load_global_or_new() -> anyhow::Result<DotenvxKeyStore> {
        let env_keys_json_file = Self::global_path();
        match fs::read_to_string(&env_keys_json_file) {
            Ok(file_content) => Self::from_json(&file_content).map_err(|e| {
                anyhow!(
                    "Failed to parse {}: {e}. Please fix or back up the file manually, private keys are not saved.",
                    env_keys_json_file.display()
                )
            }),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(DotenvxKeyStore::new()),
            Err(e) => Err(anyhow!(
                "Failed to read {}: {e}",
                env_keys_json_file.display()
            )),
        }
    }

    /// Load-modify-write the global key store under an exclusive file lock.
    /// `update` returns true if the store was changed and should be written back.
    pub fn update_global<F, R>(update: F) -> anyhow::Result<R>
    where
        F: FnOnce(&mut DotenvxKeyStore) -> anyhow::Result<(bool, R)>,
    {
        let _lock = Self::lock_global()?;
        Self::update_global_locked(update)
    }

    /// Take the exclusive lock of the global key store (`.env.keys.json.lock`), it is released
    /// when the returned file is dropped. The lock is not reentrant: while holding it, use
    /// `update_global_locked`, never `update_global`.
    pub fn lock_global() -> anyhow::Result<fs::File> {
        let dotenvx_home = get_dotenvx_home();
        if !dotenvx_home.exists() {
            fs::create_dir_all(&dotenvx_home)?;
        }
        let lock_file = fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(dotenvx_home.join(".env.keys.json.lock"))?;
        lock_file.lock()?;
        Ok(lock_file)
    }

    /// Same as `update_global`, for a caller that already holds `lock_global`.
    pub fn update_global_locked<F, R>(update: F) -> anyhow::Result<R>
    where
        F: FnOnce(&mut DotenvxKeyStore) -> anyhow::Result<(bool, R)>,
    {
        let mut key_store = Self::load_global_or_new()?;
        let (changed, result) = update(&mut key_store)?;
        if changed {
            key_store.write()?;
        }
        Ok(result)
    }

    /// Merge keys from another store, returns true if any new key was added.
    pub fn merge(&mut self, other: DotenvxKeyStore) -> bool {
        let mut changed = false;
        for (public_key, key_pair) in other.keys {
            if !self.keys.contains_key(&public_key) {
                self.keys.insert(public_key, key_pair);
                changed = true;
            }
        }
        changed
    }

    #[cfg(test)]
    pub fn find_private_key(&self, public_key: &str) -> Option<String> {
        self.keys.get(public_key).map(|kp| kp.private_key.clone())
    }

    pub fn remove_private_key(&mut self, key: &str) -> bool {
        let mut target_pub_key = "".to_owned();
        for (pub_key, pair) in &self.keys {
            if pub_key == key || pair.private_key == key {
                target_pub_key = pub_key.to_string();
                break;
            }
        }
        if target_pub_key != "" {
            self.keys.remove(&target_pub_key);
            true
        } else {
            eprintln!("Key not found: {}", key);
            false
        }
    }

    /// Write the global key store atomically with [`write_file_atomic`]: a new 0600 temp file
    /// `.env.keys.json.<pid>.<random>.tmp` in the same directory, fsynced, renamed over the
    /// store, then the directory is fsynced (review §3.11).
    pub fn write(&self) -> anyhow::Result<()> {
        let dotenvx_home = get_dotenvx_home();
        if !dotenvx_home.exists() {
            fs::create_dir_all(&dotenvx_home)?;
        }
        self.write_to(Self::global_path())
    }

    /// Write the key store as pretty json to `path` atomically, with 0600 permissions.
    pub fn write_to<P: AsRef<Path>>(&self, path: P) -> anyhow::Result<()> {
        let file_content = serde_json::to_string_pretty(self)?;
        write_file_atomic(path, file_content.as_bytes())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyPair {
    pub public_key: String,
    pub private_key: String,
    pub path: Option<String>,
    pub group: Option<String>,
    pub name: Option<String>,
    pub profile: Option<String>,
    pub comment: Option<String>,
    pub timestamp: Option<DateTime<Local>>,
}

impl KeyPair {
    pub fn new(public_key: &str, private_key: &str, profile: &Option<String>) -> Self {
        KeyPair {
            public_key: public_key.to_string(),
            private_key: private_key.to_string(),
            path: None,
            group: None,
            name: None,
            profile: profile.clone(),
            comment: None,
            timestamp: Some(Local::now()),
        }
    }
    pub fn from(
        public_key: &str,
        private_key: &str,
        group: &Option<String>,
        name: &Option<String>,
        profile: &Option<String>,
    ) -> Self {
        KeyPair {
            public_key: public_key.to_string(),
            private_key: private_key.to_string(),
            path: None,
            group: group.clone(),
            name: name.clone(),
            profile: profile.clone(),
            comment: None,
            timestamp: Some(Local::now()),
        }
    }
}

#[allow(dead_code)]
pub struct EnvKeys {
    pub metadata: Option<HashMap<String, String>>,
    pub keys: Option<Vec<String>>,
    pub source: Option<String>,
}

impl EnvKeys {
    #[allow(dead_code)]
    pub fn from_file<P: AsRef<Path>>(env_keys_file_path: P) -> anyhow::Result<EnvKeys> {
        let content = fs::read_to_string(&env_keys_file_path)?;
        let metadata = extract_front_matter(&content);
        let keys: Vec<String> = content
            .lines()
            .filter(|line| !line.starts_with('#') && !line.trim().is_empty())
            .map(|line| line.trim().to_string())
            .collect();
        Ok(EnvKeys {
            metadata: Some(metadata),
            keys: Some(keys),
            source: Some(env_keys_file_path.as_ref().to_string_lossy().to_string()),
        })
    }

    #[allow(dead_code)]
    pub fn new<P: AsRef<Path>>(env_keys_file_path: P) -> Self {
        let keys_uuid = uuid::Uuid::now_v7().to_string();
        let mut metadata = HashMap::new();
        metadata.insert("uuid".to_string(), keys_uuid);
        EnvKeys {
            metadata: Some(metadata),
            keys: Some(Vec::new()),
            source: Some(env_keys_file_path.as_ref().to_string_lossy().to_string()),
        }
    }

    #[allow(dead_code)]
    pub fn write(&self) -> anyhow::Result<()> {
        let mut content = String::new();
        if let Some(metadata) = &self.metadata {
            content.push_str("# ---\n");
            if !metadata.contains_key("uuid") {
                let keys_uuid = uuid::Uuid::now_v7().to_string();
                content.push_str(&format!("# uuid: {keys_uuid}\n"));
            }
            for (key, value) in metadata {
                content.push_str(&format!("# {key}: {value}\n"));
            }
            content.push_str("# ---\n\n");
        }
        if let Some(keys) = &self.keys {
            for key in keys {
                content.push_str(&format!("{key}\n"));
            }
        }
        let file_path = self
            .source
            .as_ref()
            .ok_or_else(|| anyhow!("Source path is not set"))?;
        crate::commands::write_private_file(file_path, content.as_bytes())?;
        Ok(())
    }
}

#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct EnvFile {
    pub name: String,
    pub source: Option<String>,
    pub content: String,
    pub profile: Option<String>,
    pub metadata: HashMap<String, String>,
    pub entries: HashMap<String, String>,
}

impl EnvFile {
    pub fn from<P: AsRef<Path>>(env_file_path: P) -> Result<Self, std::io::Error> {
        let file_name = env_file_path
            .as_ref()
            .file_name()
            .unwrap()
            .to_str()
            .unwrap();
        let mut path: Option<String> = None;
        if let Ok(path_buf) = &env_file_path.as_ref().canonicalize() {
            path = Some(path_buf.to_str().unwrap().to_string());
        }
        let file = File::open(&env_file_path)?;
        Self::from_read(file_name, path, file)
    }

    pub fn from_read<R: Read>(
        name: &str,
        source: Option<String>,
        mut reader: R,
    ) -> Result<Self, std::io::Error> {
        let mut content = String::new();
        reader.read_to_string(&mut content)?;
        // same rule as everywhere else: `.env.keys`/`.env.example`/`.env.vault` have no profile,
        // `application-{profile}.properties` has one (review §3.21)
        let profile = get_profile_name_from_file(name);
        let metadata = extract_front_matter(&content);
        let entries = read_env_entries(name, &content).map_err(|e| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("Failed to read the entries of {name}: {e}"),
            )
        })?;
        Ok(EnvFile {
            name: name.to_string(),
            source,
            content,
            profile,
            metadata,
            entries,
        })
    }
}

impl EnvFile {
    pub fn is_signed(&self) -> bool {
        get_signature(&self.content).is_some()
    }

    pub fn get_uuid(&self) -> Option<&String> {
        self.metadata.get("uuid")
    }

    /// Returns the public key matching this file's profile (e.g. `DOTENV_PUBLIC_KEY_PROD`
    /// for `.env.prod`, or its legacy name such as `DOTENV_PUBLIC_KEY_DEV.LOCAL`, review §1.2).
    /// Falls back to the only public key in the file; if the file holds several public keys
    /// and none matches the profile, returns `None` instead of guessing.
    /// `verify`, `decrypt --verify` and `ls` all resolve the key here (review §3.15).
    pub fn get_public_key(&self) -> Option<String> {
        if let Some(value) = public_key_names_for_file(&self.name)
            .iter()
            .find_map(|name| self.entries.get(name))
        {
            return Some(value.clone());
        }
        let mut public_keys = self
            .entries
            .iter()
            .filter(|(key, _)| is_public_key_name(key));
        match (public_keys.next(), public_keys.next()) {
            (Some((_, value)), None) => Some(value.clone()),
            _ => None,
        }
    }

    pub fn is_verified(&self) -> bool {
        if let Some(signature) = get_signature(&self.content) {
            let message = remove_signature(&self.content);
            let public_key = self.get_public_key();
            if let Some(public_key) = public_key {
                verify_signature(&public_key, &message, &signature).unwrap_or(false)
            } else {
                false
            }
        } else {
            false
        }
    }
}

#[allow(dead_code)]
struct ApplicationProperties {
    pub profile: Option<String>,
    pub metadata: HashMap<String, String>,
    pub entries: HashMap<String, String>,
    pub content: String,
    pub source: Option<String>,
}

impl ApplicationProperties {
    #[allow(dead_code)]
    pub fn from_file<P: AsRef<Path>>(file_path: P) -> Result<Self, std::io::Error> {
        let content = fs::read_to_string(&file_path)?;
        let metadata = extract_front_matter(&content);
        let entries = dotenvy::from_read_iter(Cursor::new(content.as_bytes()))
            .flatten()
            .collect();
        let file_name = file_path
            .as_ref()
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("application.properties")
            .to_string();
        let profile = get_profile_name_from_file(&file_name);
        Ok(ApplicationProperties {
            profile,
            metadata,
            entries,
            content,
            source: Some(file_path.as_ref().to_string_lossy().to_string()),
        })
    }
}

/// Parse the entries of an env file by its format: `.properties` files with the properties
/// parser (so `key: value` and `key value` lines are read), others with the dotenv parser.
/// A parse error is returned instead of being skipped silently (review §3.11).
pub fn read_env_entries(
    name: &str,
    content: &str,
) -> Result<HashMap<String, String>, Box<dyn std::error::Error>> {
    if is_properties_file(name) {
        let mut entries: HashMap<String, String> = HashMap::new();
        PropertiesIter::new(Cursor::new(content.as_bytes())).read_into(|key, value| {
            entries.insert(key, crate::commands::unquote_properties_value(value));
        })?;
        Ok(entries)
    } else {
        read_dotenv_entries(content)
    }
}

pub fn read_dotenv_entries(
    content: &str,
) -> Result<HashMap<String, String>, Box<dyn std::error::Error>> {
    let mut entries: HashMap<String, String> = HashMap::new();
    let reader = Cursor::new(content.as_bytes());
    for item in dotenvx_rs::raw_env::from_read_iter(reader) {
        let (key, value) = item?;
        entries.insert(key, value);
    }
    Ok(entries)
}

pub fn extract_front_matter(content: &str) -> HashMap<String, String> {
    let mut metadata = HashMap::new();
    if content.starts_with("# ---") || content.starts_with("#---") {
        let mut lines = content.lines();
        // Skip the first line
        lines.next();
        // Read until we find the end marker
        for line in lines {
            if line.starts_with("# ---") || line.starts_with("#---") {
                break;
            }
            if let Some((key, value)) = line.trim_start_matches("#").trim().split_once(':') {
                metadata.insert(key.trim().to_string(), value.trim().to_string());
            }
        }
    }
    metadata
}

#[allow(dead_code)]
pub fn sign_available(env_file_content: &str) -> bool {
    get_signature(env_file_content).is_some()
}

fn is_front_matter_marker(line: &str) -> bool {
    line.starts_with("# ---") || line.starts_with("#---")
}

/// Index of the signature line. The signature is only recognized inside the front matter
/// (the leading comment block opened by `# ---`), where `update_signature` writes it:
/// a `# sign:` line anywhere else, e.g. inside a multi-line quoted value, is ordinary content
/// and stays part of the signed message, see review §1.3.
fn signature_line_index(lines: &[&str]) -> Option<usize> {
    if !lines
        .first()
        .is_some_and(|line| is_front_matter_marker(line))
    {
        return None;
    }
    for (i, line) in lines.iter().enumerate().skip(1) {
        // stop at the end marker, or at the first non-comment line if the end marker is missing
        if is_front_matter_marker(line) || !line.starts_with('#') {
            break;
        }
        if line.starts_with("# sign:") || line.starts_with("#sign:") {
            return Some(i);
        }
    }
    None
}

pub fn get_signature(env_file_content: &str) -> Option<String> {
    let lines = env_file_content.lines().collect::<Vec<_>>();
    let line = lines[signature_line_index(&lines)?];
    let signature = line
        .strip_prefix("# sign:")
        .or_else(|| line.strip_prefix("#sign:"))?;
    Some(signature.trim().to_string())
}

#[allow(dead_code)]
pub fn is_sign_legal(env_file_content: &str, public_key: &str) -> anyhow::Result<bool> {
    if let Some(signature) = get_signature(env_file_content) {
        let message = remove_signature(env_file_content);
        verify_signature(public_key, &message, &signature)
    } else {
        Err(anyhow::anyhow!(
            "The .env file does not contain a valid signature."
        ))
    }
}

/// The signed message: the file content without its front matter signature line.
pub fn remove_signature(env_file_content: &str) -> String {
    let mut lines = env_file_content.lines().collect::<Vec<_>>();
    if let Some(idx) = signature_line_index(&lines) {
        lines.remove(idx);
    }
    lines.join("\n")
}

pub fn construct_front_matter() -> String {
    let env_file_uuid = uuid::Uuid::now_v7().to_string();
    format!("# ---\n# uuid: {env_file_uuid}\n# ---\n\n")
}

pub fn sign_and_update_env_file_content(
    private_key: &str,
    env_file_content: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    let new_content =
        if !(env_file_content.starts_with("# ---") || env_file_content.starts_with("#---")) {
            // append front matter for signature, in the file's line ending (review §1.3)
            let nl = crate::commands::line_ending_of(env_file_content);
            let front_matter = crate::commands::with_line_ending(&construct_front_matter(), nl);
            format!("{front_matter}{env_file_content}")
        } else {
            env_file_content.to_string()
        };
    let message = remove_signature(&new_content);
    let signature = sign_message(private_key, &message)?;
    Ok(update_signature(&new_content, &signature))
}

/// Put `# sign: {signature}` into the front matter (before its end marker), replacing an existing
/// signature line. Every other line is kept as it is, line endings included (review §1.3); the
/// signed message itself stays line-ending neutral, see [`remove_signature`].
/// A content without front matter is returned unchanged.
pub fn update_signature(env_file_content: &str, signature: &str) -> String {
    if !(env_file_content.starts_with("# ---") || env_file_content.starts_with("#---")) {
        return env_file_content.to_string();
    }
    let nl = crate::commands::line_ending_of(env_file_content);
    let (lines, raw_lines) = crate::commands::split_lines(env_file_content);
    let mut lines = lines;
    let mut raw_lines: Vec<String> = raw_lines.into_iter().map(String::from).collect();
    // remove the existing signature line
    if let Some(idx) = signature_line_index(&lines) {
        lines.remove(idx);
        raw_lines.remove(idx);
    }
    // insert before the end marker, or as the second line if there is none
    let index = lines[1..]
        .iter()
        .position(|line| is_front_matter_marker(line))
        .map_or(1, |idx| idx + 1);
    if !raw_lines[index - 1].ends_with('\n') {
        raw_lines[index - 1].push_str(nl);
    }
    let ending = if index < raw_lines.len() { nl } else { "" };
    raw_lines.insert(index, format!("# sign: {signature}{ending}"));
    raw_lines.concat()
}

impl EnvFile {
    #[allow(dead_code)]
    pub fn encrypt(
        &self,
        public_key: &str,
    ) -> Result<HashMap<String, String>, Box<dyn std::error::Error>> {
        let mut encrypted_entries: HashMap<String, String> = HashMap::new();
        for (key, value) in &self.entries {
            if !value.starts_with("encrypted:") {
                let encrypted_value = encrypt_env_item(public_key, value)?;
                encrypted_entries.insert(key.clone(), encrypted_value);
            } else {
                encrypted_entries.insert(key.clone(), value.clone());
            }
        }
        Ok(encrypted_entries)
    }

    #[allow(dead_code)]
    pub fn decrypt(
        &self,
        private_key: &str,
    ) -> Result<HashMap<String, String>, Box<dyn std::error::Error>> {
        let mut decrypted_entries: HashMap<String, String> = HashMap::new();
        for (key, value) in &self.entries {
            if value.starts_with("encrypted:") {
                let decrypted_value = decrypt_env_item(private_key, value)?;
                decrypted_entries.insert(key.clone(), decrypted_value);
            } else {
                decrypted_entries.insert(key.clone(), value.clone());
            }
        }
        Ok(decrypted_entries)
    }
}

#[cfg(test)]
mod tests {
    use crate::commands::crypt_util::{sign_message, verify_signature};
    use crate::commands::model::DotenvxKeyStore;

    #[test]
    fn test_key_store_from_json_format_detection() {
        // legacy format whose values contain the word "version"
        let legacy = r#"{"pk1": {"public_key": "pk1", "private_key": "sk1", "name": "\"version\" app", "comment": "version 2"}}"#;
        let store = DotenvxKeyStore::from_json(legacy).unwrap();
        assert_eq!(store.version, "0.1.0");
        assert_eq!(store.find_private_key("pk1").as_deref(), Some("sk1"));
        // new format
        let new_format = serde_json::to_string(&store).unwrap();
        let reloaded = DotenvxKeyStore::from_json(&new_format).unwrap();
        assert_eq!(reloaded.metadata.get("uuid"), store.metadata.get("uuid"));
        assert_eq!(reloaded.find_private_key("pk1").as_deref(), Some("sk1"));
    }

    #[test]
    fn test_key_store_write_to_is_atomic_and_private() {
        let dir = std::env::temp_dir().join(format!(
            "dotenvx-key-store-write-{}-{:08x}",
            std::process::id(),
            rand::random::<u32>()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(".env.keys.json");
        // a leftover temp file from an older version (pid-only name) must not get in the way
        let stale_tmp = dir.join(format!(".env.keys.json.{}.tmp", std::process::id()));
        std::fs::write(&stale_tmp, "stale").unwrap();
        let mut store = DotenvxKeyStore::new();
        store
            .keys
            .insert("pk1".to_owned(), super::KeyPair::new("pk1", "sk1", &None));
        store.write_to(&path).unwrap();
        store.write_to(&path).unwrap();
        let reloaded =
            DotenvxKeyStore::from_json(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(reloaded.find_private_key("pk1").as_deref(), Some("sk1"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        // no temp file of ours is left behind; the stale one is untouched
        let mut names: Vec<String> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        let stale_name = stale_tmp
            .file_name()
            .unwrap()
            .to_string_lossy()
            .into_owned();
        assert_eq!(names, vec![".env.keys.json".to_owned(), stale_name]);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn test_from_file() {
        // .env.example is checked into the repository
        let env_file = super::EnvFile::from(".env.example").unwrap();
        assert_eq!(
            env_file.get_public_key().as_deref(),
            Some("02b4972559803fa3c2464e93858f80c3a4c86f046f725329f8975e007b393dc4f0")
        );
    }

    #[test]
    #[ignore = "depends on the global key store of this machine"]
    fn test_global() {
        DotenvxKeyStore::load_global().unwrap();
    }

    /// sign -> embed -> verify, on generated keys: no dependency on the repository's .env
    #[test]
    fn test_sign_and_verify_file_signature() {
        let pair = crate::commands::crypt_util::EcKeyPair::generate();
        let content = "# ---\n# uuid: test\n# ---\n\nA=1\nB=2\n";
        let signature = sign_message(&pair.get_sk_hex(), content).unwrap();
        let signed = super::update_signature(content, &signature);
        assert_eq!(
            super::get_signature(&signed).as_deref(),
            Some(signature.as_str())
        );
        let message = super::remove_signature(&signed);
        assert!(verify_signature(&pair.get_pk_hex(), &message, &signature).unwrap());
        // a tampered file fails verification
        let tampered = super::remove_signature(&signed.replace("A=1", "A=2"));
        assert!(!verify_signature(&pair.get_pk_hex(), &tampered, &signature).unwrap_or(false));
    }

    /// a `# sign:` line injected into a multi-line value is content, not the signature (review §1.3)
    #[test]
    fn test_signature_injected_into_multiline_value() {
        let pair = crate::commands::crypt_util::EcKeyPair::generate();
        let content = "# ---\n# uuid: test\n# ---\n\nTOKEN=abc\nM_PLAIN=\"line1\nline2\"\n";
        let signed = super::sign_and_update_env_file_content(&pair.get_sk_hex(), content).unwrap();
        let signature = super::get_signature(&signed).unwrap();
        assert!(
            verify_signature(
                &pair.get_pk_hex(),
                &super::remove_signature(&signed),
                &signature
            )
            .unwrap()
        );
        let tampered = signed.replace("line1\n", "line1\n# sign: injected\n");
        assert_ne!(tampered, signed);
        assert_eq!(
            super::get_signature(&tampered).as_deref(),
            Some(signature.as_str())
        );
        let message = super::remove_signature(&tampered);
        assert!(message.contains("# sign: injected"));
        assert!(!verify_signature(&pair.get_pk_hex(), &message, &signature).unwrap_or(false));
        // a `# sign:` line outside the front matter is never taken as the signature
        let no_front_matter = "A=1\n# sign: abc\n";
        assert_eq!(super::get_signature(no_front_matter), None);
        assert_eq!(super::remove_signature(no_front_matter), "A=1\n# sign: abc");
        // re-signing replaces only the front matter signature
        let resigned = super::update_signature(&tampered, "second");
        assert_eq!(super::get_signature(&resigned).as_deref(), Some("second"));
        assert!(resigned.contains("# sign: injected"));
    }

    /// public key declared in the repository's `.env` / `.env.example`
    const REPO_PUBLIC_KEY: &str =
        "02b4972559803fa3c2464e93858f80c3a4c86f046f725329f8975e007b393dc4f0";

    /// private key `key_name` of the repository's `.env.keys` (a test-only key pair)
    fn repo_private_key(key_name: &str) -> String {
        dotenvx_rs::common::read_private_key_from_keys_file(
            std::path::Path::new(".env.keys"),
            key_name,
        )
        .unwrap_or_else(|| panic!("{key_name} not found in .env.keys"))
    }

    /// sign the repository's `.env` with the private key of `.env.keys` and verify it with its public key.
    /// The `# sign:` stored in `.env` is not used: it goes stale whenever `.env` is edited.
    #[test]
    fn test_verify_file_signature() {
        let private_key = repo_private_key("DOTENV_PRIVATE_KEY");
        let env_file_content = std::fs::read_to_string(".env").unwrap();
        let signed =
            super::sign_and_update_env_file_content(&private_key, &env_file_content).unwrap();
        let signature = super::get_signature(&signed).unwrap();
        let message = super::remove_signature(&signed);
        let result = verify_signature(REPO_PUBLIC_KEY, &message, &signature).unwrap();
        assert!(result, "Signature verification failed");
    }

    #[test]
    fn test_get_signature() {
        let public_key = REPO_PUBLIC_KEY;
        let private_key = &repo_private_key("DOTENV_PRIVATE_KEY_EXAMPLE");
        let content = std::fs::read_to_string(".env.example").unwrap().to_string();
        let signature = if let Some(signature) = super::get_signature(&content) {
            signature
        } else {
            sign_message(private_key, &content).unwrap()
        };
        // update the content with the signature
        let updated_content = super::update_signature(&content, &signature);
        let signature_2 = super::get_signature(&updated_content).unwrap();
        assert_eq!(signature, signature_2, "Signature mismatch");
        let content_2 = super::remove_signature(&updated_content);
        let result = verify_signature(public_key, &content_2, &signature_2).unwrap();
        assert!(result, "Signature verification failed");
    }

    #[test]
    fn test_update_signature() {
        let content = std::fs::read_to_string(".env.example").unwrap();
        let updated_content = super::update_signature(&content, "your_signature_here");
        assert_eq!(
            super::get_signature(&updated_content).as_deref(),
            Some("your_signature_here")
        );
        // replacing again keeps a single signature line
        let updated_again = super::update_signature(&updated_content, "second");
        assert_eq!(
            super::get_signature(&updated_again).as_deref(),
            Some("second")
        );
        assert_eq!(updated_again.matches("sign:").count(), 1);
    }

    #[test]
    fn test_get_signature_prefix_variants() {
        assert_eq!(
            super::get_signature("# ---\n# sign: abc\n# ---\nA=1\n").as_deref(),
            Some("abc")
        );
        assert_eq!(
            super::get_signature("#---\n#sign:abc\n#---\nA=1\n").as_deref(),
            Some("abc")
        );
        assert_eq!(super::get_signature("A=1\n"), None);
        // only the front matter carries the signature (review §1.3)
        assert_eq!(super::get_signature("A=1\n# sign: abc\n"), None);
        assert_eq!(
            super::get_signature("# ---\n# uuid: x\n# ---\nA=1\n# sign: abc\n"),
            None
        );
    }

    #[test]
    fn test_is_signed_only_matches_signature_line() {
        let read = |name: &str, content: &str| {
            super::EnvFile::from_read(name, None, content.as_bytes()).unwrap()
        };
        assert!(read(".env", "# ---\n#sign:abc\n# ---\nA=1\n").is_signed());
        assert!(read(".env", "# ---\n# sign: abc\n# ---\nA=1\n").is_signed());
        assert!(!read(".env", "A=1\n# sign: abc\n").is_signed());
        assert!(!read(".env", "A=\"x # sign: y\"\n# note: # sign: here\n").is_signed());
    }

    #[test]
    fn test_from_read_parses_properties_and_reports_errors() {
        // review §3.11: `key: value` / `key value` lines of a .properties file are read
        let content = "dotenv.public.key: pk\napp.name demo\napp.port=\"8080\"\n";
        let env_file =
            super::EnvFile::from_read("application.properties", None, content.as_bytes()).unwrap();
        let entry = |key: &str| env_file.entries.get(key).cloned();
        assert_eq!(entry("dotenv.public.key").as_deref(), Some("pk"));
        assert_eq!(entry("app.name").as_deref(), Some("demo"));
        assert_eq!(entry("app.port").as_deref(), Some("8080"));
        assert_eq!(env_file.get_public_key().as_deref(), Some("pk"));
        // a dotenv parse error is reported instead of skipped silently
        assert!(super::EnvFile::from_read(".env", None, "A=1\nB=\"open\n".as_bytes()).is_err());
    }

    #[test]
    fn test_get_public_key_prefers_profile_key() {
        let read = |name: &str, content: &str| {
            super::EnvFile::from_read(name, None, content.as_bytes()).unwrap()
        };
        let content = "DOTENV_PUBLIC_KEY=default_key\nDOTENV_PUBLIC_KEY_PROD=prod_key\n";
        assert_eq!(
            read(".env.prod", content).get_public_key().as_deref(),
            Some("prod_key")
        );
        assert_eq!(
            read(".env", content).get_public_key().as_deref(),
            Some("default_key")
        );
        // ambiguous: several keys, none matching the profile
        assert_eq!(read(".env.test", content).get_public_key(), None);
        // single key is used as fallback
        let single = "DOTENV_PUBLIC_KEY_PROD=prod_key\n";
        assert_eq!(
            read(".env.test", single).get_public_key().as_deref(),
            Some("prod_key")
        );
        // review §3.15: the legacy name is the file's own key too, like `verify` accepted it
        let legacy = "DOTENV_PUBLIC_KEY=default_key\nDOTENV_PUBLIC_KEY_DEV.LOCAL=legacy_key\n";
        assert_eq!(
            read(".env.dev.local", legacy).get_public_key().as_deref(),
            Some("legacy_key")
        );
    }

    /// review §3.21: the profile follows `get_profile_name_from_file`
    #[test]
    fn test_env_file_profile_matches_profile_rule() {
        let profile = |name: &str| {
            super::EnvFile::from_read(name, None, "".as_bytes())
                .unwrap()
                .profile
        };
        assert_eq!(profile(".env"), None);
        assert_eq!(profile(".env.prod").as_deref(), Some("prod"));
        assert_eq!(profile(".env.keys"), None);
        assert_eq!(profile(".env.example"), None);
        assert_eq!(profile(".env.vault"), None);
        assert_eq!(profile(".env.a.env.b").as_deref(), Some("a.env.b"));
        assert_eq!(profile("application.properties"), None);
        assert_eq!(
            profile("application-test.properties").as_deref(),
            Some("test")
        );
    }
}
