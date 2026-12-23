use crate::commands::crypt_util::EcKeyPair;
use crate::commands::framework::detect_framework;
use crate::commands::model::{DotenvxKeyStore, KeyPair};
use clap::ArgMatches;
use colored::Colorize;
use colored_json::to_colored_json_auto;
use csv::WriterBuilder;
use dotenvx_rs::common::{
    KEYS_FILE_NAME, find_env_file_path, get_dotenv_keys_file_path, get_profile_name_from_file,
    is_global_profile, legacy_profile_key_name, private_key_names, profile_key_name,
    trim_private_key,
};
use indexmap::IndexMap;
use java_properties::{PropertiesError, PropertiesIter};
use regex::{Captures, Regex};
use std::borrow::Cow;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use std::{env, fs, io};
use walkdir::DirEntry;

/// Print `Error: {message}` and exit 1. The CLI uses it instead of `unwrap()`: a panic aborts
/// with exit code 134 in release builds (`panic = "abort"`), see review §2.1.
pub fn exit_with_error(message: impl std::fmt::Display) -> ! {
    eprintln!("{}", format!("Error: {message}").red());
    std::process::exit(1);
}

/// `result.or_exit("failed to write .env")` prints `Error: failed to write .env: {error}` and exits 1
/// on error (review §2.1).
pub trait OrExit<T> {
    fn or_exit(self, context: impl std::fmt::Display) -> T;
}

impl<T, E: std::fmt::Display> OrExit<T> for Result<T, E> {
    fn or_exit(self, context: impl std::fmt::Display) -> T {
        self.unwrap_or_else(|e| exit_with_error(format!("{context}: {e}")))
    }
}

/// The UTF-8 file name of `path`, an error for `..`, `/` or a non UTF-8 name (review §2.1).
pub fn file_name_of(path: &Path) -> Result<&str, String> {
    path.file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| format!("{} is not a file path", path.display()))
}

/// The last component of a local path or of a remote URL (query and fragment removed).
pub fn path_file_name(env_file: &str) -> &str {
    let path = if is_remote_env_file(env_file) {
        env_file.split(['?', '#']).next().unwrap_or(env_file)
    } else {
        env_file
    };
    path.trim_end_matches(['/', '\\'])
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("")
}

/// The kind of an env file, decided by its **file name** only, never by a substring of the
/// whole path: `deploy/.environment/app.properties` is a `.properties` file (review B10).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileKind {
    /// `*.properties`: keys are kept as written and compared case-sensitively.
    Properties,
    /// `.env`, `.env.*`, `*.env`: keys must be valid environment variable names.
    Dotenv,
    /// Any other file (`.sh`, `.toml`, `.xml`, ...).
    Other,
}

impl FileKind {
    pub fn of(env_file: &str) -> FileKind {
        let name = path_file_name(env_file);
        if name.ends_with(".properties") {
            FileKind::Properties
        } else if name.starts_with(".env") || name.ends_with(".env") {
            FileKind::Dotenv
        } else {
            FileKind::Other
        }
    }
}

pub fn is_properties_file(env_file: &str) -> bool {
    FileKind::of(env_file) == FileKind::Properties
}

/// Exit with 1 if `env_file` is a `.env.keys` file. The commands that encrypt must not touch it: its
/// public key is derived from the private key it holds, so that key would be encrypted with itself.
pub fn refuse_keys_file(env_file: &str, command: &str) {
    if path_file_name(env_file) == KEYS_FILE_NAME {
        exit_with_error(format!(
            "{env_file} holds private keys, `dotenvx {command}` does not work on it. Nothing changed. \
             Edit the file by hand, or save a private key with `dotenvx keypair --import`."
        ));
    }
}

/// Whether `key` is an acceptable key name for `env_file`: dotenv files need a valid
/// environment variable name, other files accept any key.
pub fn validate_key_name(key: &str, env_file: &str) -> bool {
    FileKind::of(env_file) != FileKind::Dotenv || is_valid_env_key(key)
}

pub mod crypt_util;
pub mod decrypt;
pub mod del_cmd;
pub mod diff;
pub mod encrypt;
pub mod get_cmd;
pub mod init;
pub mod keypair;
pub mod list;
mod model;
pub mod rotate;
pub mod run;
pub mod set_cmd;
pub mod verify;

pub mod completion;
pub mod doctor;
pub mod framework;
pub mod link;
pub mod linter;
pub mod sync;

pub use dotenvx_rs::common::get_private_key_name;

/// The global dotenvx store directory (`$DOTENVX_DIR` or `$HOME/.dotenvx`); exits 1 with an
/// error instead of panicking when the home directory is unknown (review §2.1).
pub fn get_dotenvx_home() -> PathBuf {
    dotenvx_rs::common::try_get_dotenvx_home().unwrap_or_else(|| {
        exit_with_error(
            "the home directory is unknown, set DOTENVX_DIR to the dotenvx store directory",
        )
    })
}

/// The home directory; exits 1 with an error instead of panicking when it is unknown (review §2.1).
pub fn home_dir_or_exit() -> PathBuf {
    dirs::home_dir()
        .unwrap_or_else(|| exit_with_error("the home directory is unknown, set the HOME variable"))
}

/// A key whose name contains `_plain` (case-insensitive) is kept in plaintext by every command,
/// e.g. `HOST_PLAIN` or `db_plain` (review §3.4), unless `set --encrypt` asks for encryption.
pub fn is_plain_key(key_name: &str) -> bool {
    key_name.to_lowercase().contains("_plain")
}

pub fn is_sensitive_key(key_name: &str) -> bool {
    let encrypted_patterns = [
        "password",
        "pwd",
        "passwd",
        "passphrase",
        "jwt",
        "auth",
        "secret",
        "private",
        "jaas",
        "key",
        "token",
        "credential",
    ];
    let key_name_lowercase = key_name.to_lowercase();
    for encrypted_pattern in encrypted_patterns {
        if key_name_lowercase.contains(encrypted_pattern) {
            return true;
        }
    }
    false
}

/// Whether a plaintext value of this key should be encrypted because of the key name: the name is
/// sensitive, does not opt out with `_plain`, and is not a private key.
pub fn should_encrypt(key_name: &str) -> bool {
    is_sensitive_key(key_name) && !is_plain_key(key_name) && !is_private_key_name(key_name)
}

/// Private key of the public key in the global key store (falls back to the key store on a USB disk),
/// same lookup as the library.
pub fn find_private_key_from_home(public_key_hex: &str) -> Option<String> {
    dotenvx_rs::common::find_private_key_in_global_store(public_key_hex)
}

/// All key pairs of the global key store, none if there is no key store yet. A store that can't be
/// read or parsed is an error: an empty result would look like the private keys are lost.
pub fn find_all_keys() -> anyhow::Result<HashMap<String, KeyPair>> {
    Ok(DotenvxKeyStore::load_global_or_new()?.keys)
}

/// Restrict a sensitive file (private keys, decrypted plaintext, sealed key store)
/// to owner read/write only (0600) on Unix. No-op on other platforms.
pub fn restrict_file_permissions<P: AsRef<Path>>(path: P) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let path = path.as_ref();
        if let Err(e) = fs::set_permissions(path, fs::Permissions::from_mode(0o600)) {
            eprintln!(
                "Warning: failed to set 0600 permissions on {}: {e}",
                path.display()
            );
        }
    }
    #[cfg(not(unix))]
    let _ = path;
}

/// Write a file holding secrets (private keys, decrypted plaintext) without ever exposing it
/// to other users, atomically: the content goes to a new 0600 temp file `<path>.<pid>.<random>.tmp`, is fsynced and then
/// renamed over `path`, so an interruption never leaves an empty or half-written file (see review #7).
pub fn write_private_file<P: AsRef<Path>>(path: P, bytes: &[u8]) -> io::Result<()> {
    crypt_util::write_file_atomic(path, bytes).map_err(io::Error::other)
}

/// Rewrite an env file (ciphertext, public keys, signatures) atomically, keeping the existing
/// file's permissions: an interruption never leaves an empty or half-written env file.
pub fn write_env_file<P: AsRef<Path>>(path: P, bytes: impl AsRef<[u8]>) -> io::Result<()> {
    crypt_util::write_file_atomic_keep_mode(path, bytes.as_ref()).map_err(io::Error::other)
}

pub fn write_key_pair(key_pair: &KeyPair) -> anyhow::Result<()> {
    write_key_pairs(&vec![key_pair.clone()])
}

pub fn write_key_pairs(key_pairs: &Vec<KeyPair>) -> anyhow::Result<()> {
    let written = DotenvxKeyStore::update_global(|key_store| {
        let mut is_changed = false;
        for key_pair in key_pairs {
            if !key_store.keys.contains_key(&key_pair.public_key) {
                is_changed = true;
                key_store
                    .keys
                    .insert(key_pair.public_key.clone(), key_pair.clone());
            }
        }
        Ok((is_changed, is_changed))
    })?;
    if written {
        let store = DotenvxKeyStore::global_path();
        if let Some(warning) = sealed_store_warning(&store, &sealed_key_store_path(&store)) {
            eprintln!("{}", warning.yellow());
        }
    }
    Ok(())
}

/// `$DOTENVX_DIR/.env.keys.json.aes`, the sealed copy of the key store at `store`.
fn sealed_key_store_path(store: &Path) -> PathBuf {
    let mut name = store.as_os_str().to_owned();
    name.push(".aes");
    PathBuf::from(name)
}

/// After `--seal` only `.env.keys.json.aes` is left, so a key written afterwards lands in a new
/// plaintext `.env.keys.json`: say so instead of silently leaving private keys unsealed (review S3).
/// Returns the warning when the sealed store exists next to the plaintext store just written.
pub fn sealed_store_warning(store: &Path, sealed: &Path) -> Option<String> {
    if !sealed.exists() {
        return None;
    }
    Some(format!(
        "Warning: the global key store is sealed ({}), but the new private key was written in plaintext to {}. \
         Run `dotenvx --seal` again to merge it into the sealed store and remove the plaintext file.",
        sealed.display(),
        store.display()
    ))
}

/// Decrypt the sealed key store and merge its keys into $HOME/.dotenvx/.env.keys.json
pub fn merge_sealed_key_store(encrypted_file_path: &Path, password: &str) -> anyhow::Result<()> {
    let _lock = DotenvxKeyStore::lock_global()?;
    merge_sealed_key_store_locked(encrypted_file_path, password)
}

/// Same as `merge_sealed_key_store`, for a caller that already holds the key store lock.
fn merge_sealed_key_store_locked(encrypted_file_path: &Path, password: &str) -> anyhow::Result<()> {
    let plain_bytes = crypt_util::decrypt_file_to_bytes(encrypted_file_path, password)?;
    let sealed_store = DotenvxKeyStore::from_json(&String::from_utf8(plain_bytes)?)?;
    DotenvxKeyStore::update_global_locked(|key_store| {
        // always write: the json file may not exist yet after `--seal`
        key_store.merge(sealed_store);
        Ok((true, ()))
    })
}

/// Seal `$DOTENVX_DIR/.env.keys.json` into `.env.keys.json.aes`: merge the keys of an existing
/// sealed store first, encrypt, then remove the plaintext. The whole process holds the key store
/// lock, so a key written by another process (`write_key_pair`) can't land in the plaintext file
/// between the encryption and the removal and be deleted with it (review §3.9).
pub fn seal_key_store(
    keys_file_path: &Path,
    encrypted_file_path: &Path,
    password: &str,
) -> anyhow::Result<()> {
    let _lock = DotenvxKeyStore::lock_global()?;
    if encrypted_file_path.exists() {
        merge_sealed_key_store_locked(encrypted_file_path, password).map_err(|e| {
            anyhow::anyhow!(
                "cannot merge the existing {} ({e})",
                encrypted_file_path.display()
            )
        })?;
    }
    // encrypt_file writes a temp file, fsyncs and verifies it before replacing the .aes file,
    // so the plaintext is only removed once a readable sealed copy is on disk
    crypt_util::encrypt_file(keys_file_path, encrypted_file_path, password)?;
    fs::remove_file(keys_file_path)?;
    Ok(())
}

/// Merge the content of a sealed `$HOME/.env.keys` into the current plaintext one.
///
/// `current` wins: it is kept verbatim, and every `KEY=value` line of `sealed` whose key is
/// not in `current` is appended. Returns the merged text and the keys present in both
/// with different values (the `current` value is kept for those).
pub fn merge_env_keys_text(current: &str, sealed: &str) -> (String, Vec<String>) {
    let current_entries: HashMap<String, String> = dotenvy::from_read_iter(current.as_bytes())
        .flatten()
        .collect();
    let mut merged = current.to_owned();
    let mut conflicts = Vec::new();
    for line in sealed.lines() {
        let Some((key, value)) = dotenvy::from_read_iter(line.as_bytes()).flatten().next() else {
            continue; // blank line or comment
        };
        match current_entries.get(&key) {
            Some(current_value) => {
                if current_value != &value && !conflicts.contains(&key) {
                    conflicts.push(key);
                }
            }
            None => {
                if !merged.is_empty() && !merged.ends_with('\n') {
                    merged.push('\n');
                }
                merged.push_str(line);
                merged.push('\n');
            }
        }
    }
    (merged, conflicts)
}

/// Strip one pair of surrounding double quotes from a `.properties` value. A lone `"` is kept
/// as written: it is no quoted value, and slicing it would panic (review §2.2).
pub fn unquote_properties_value(value: String) -> String {
    match value.strip_prefix('"').and_then(|v| v.strip_suffix('"')) {
        Some(unquoted) => unquoted.to_string(),
        None => value,
    }
}

/// The entries of a `.properties` content in file order, a duplicated key occurs once per
/// assignment. Every reader of `.properties` must use it: `PropertiesIter::new` decodes the text
/// as Windows-1252, which garbles the non-ASCII characters of the UTF-8 content.
pub fn parse_properties(content: &str) -> Result<Vec<(String, String)>, PropertiesError> {
    let content = decode_surrogate_pairs(content);
    let mut entries = Vec::new();
    PropertiesIter::new_with_encoding(content.as_bytes(), encoding_rs::UTF_8)
        .read_into(|key, value| entries.push((key, value)))?;
    Ok(entries)
}

/// [`parse_properties`] of a local file: UTF-8, or ISO-8859-1 (the encoding of the Java
/// specification) if the file is not valid UTF-8.
pub fn read_properties_file<P: AsRef<Path>>(
    path: P,
) -> Result<Vec<(String, String)>, Box<dyn std::error::Error>> {
    let content = String::from_utf8(fs::read(path)?)
        .unwrap_or_else(|e| e.as_bytes().iter().map(|&b| char::from(b)).collect());
    Ok(parse_properties(&content)?)
}

/// Replace the `\uD83D\uDE00` surrogate pairs, the only way to escape a character outside the BMP
/// in a `.properties` file, with the character itself: `java_properties` rejects them.
fn decode_surrogate_pairs(content: &str) -> Cow<'_, str> {
    // the second alternative consumes any other escape, so that the `\\` of `\\ud83d` (an escaped
    // backslash followed by plain text) is not taken for the start of a `\u` escape
    static ESCAPE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?s)\\(?:u([dD][89abAB][0-9a-fA-F]{2})\\u([dD][c-fC-F][0-9a-fA-F]{2})|.)")
            .expect("valid regex")
    });
    ESCAPE.replace_all(content, |caps: &Captures| {
        let unit = |i| u16::from_str_radix(caps.get(i)?.as_str(), 16).ok();
        match (unit(1), unit(2)) {
            (Some(high), Some(low)) => String::from_utf16_lossy(&[high, low]),
            _ => caps[0].to_string(),
        }
    })
}

pub fn read_dotenv_file<P: AsRef<Path>>(
    path: P,
) -> Result<HashMap<String, String>, Box<dyn std::error::Error>> {
    let mut entries: HashMap<String, String> = HashMap::new();
    let file_name = file_name_of(path.as_ref())?;
    if is_properties_file(file_name) {
        for (key, value) in read_properties_file(path)? {
            entries.insert(key, unquote_properties_value(value));
        }
    } else {
        let source = path.as_ref().display().to_string();
        collect_raw_entries(
            dotenvx_rs::raw_env::from_path_iter(&path)?,
            &mut entries,
            &source,
        )?;
    }
    Ok(entries)
}

/// Collect the entries of a raw dotenv iterator. The first error is returned: an I/O error
/// repeats on every call (e.g. reading a directory), `.flatten()` would loop forever
/// (review §1.1); a line that does not parse (e.g. an unclosed quote, which swallows the rest of
/// the file) must not make the keys after it silently disappear (review §2.9). `source` names
/// the file or URL in the error message.
fn collect_raw_entries<R: io::Read>(
    iter: dotenvx_rs::raw_env::Iter<R>,
    entries: &mut HashMap<String, String>,
    source: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut previous_key: Option<String> = None;
    for item in iter {
        match item {
            Ok((key, value)) => {
                previous_key = Some(key.clone());
                entries.insert(key, value);
            }
            Err(dotenvy::Error::Io(e)) => return Err(e.into()),
            Err(e) => {
                let hint = line_parse_hint(&e, previous_key.as_deref());
                return Err(format!("failed to parse {source}: {hint}").into());
            }
        }
    }
    Ok(())
}

/// Describe a parse error without its text: the text of a bad line may hold a secret (and with
/// an unclosed quote it is the whole rest of the file, private keys of `.env.keys` included),
/// so only key names are shown: the bad entry's own key when the error text starts with it (a
/// bad value only carries the value), else the key of the entry before it.
fn line_parse_hint(error: &dotenvy::Error, previous_key: Option<&str>) -> String {
    let dotenvy::Error::LineParse(text, index) = error else {
        return error.to_string();
    };
    let key = text
        .lines()
        .next()
        .and_then(|line| line.split_once('='))
        .map(|(key, _)| key.trim().trim_start_matches("export ").trim())
        .filter(|key| !key.is_empty());
    let entry = match (key, previous_key) {
        (Some(key), _) => format!("the entry of `{key}`"),
        (None, Some(previous)) => format!("the entry after `{previous}`"),
        (None, None) => "the first entry".to_owned(),
    };
    if *index >= text.len() {
        format!("{entry} has an unclosed quote, it runs to the end of the file")
    } else {
        format!("{entry} is not a valid line")
    }
}

pub fn read_dotenv_url(
    file_url: &str,
    headers: Option<HashMap<String, String>>,
) -> Result<HashMap<String, String>, Box<dyn std::error::Error>> {
    let mut entries: HashMap<String, String> = HashMap::new();
    let body = read_content_from_dotenv_url(file_url, headers)?;
    let reader = io::Cursor::new(body.into_bytes());
    collect_raw_entries(
        dotenvx_rs::raw_env::from_read_iter(reader),
        &mut entries,
        file_url,
    )?;
    Ok(entries)
}

pub fn read_content_from_dotenv_url(
    file_url: &str,
    headers: Option<HashMap<String, String>>,
) -> Result<String, Box<dyn std::error::Error>> {
    let mut request = http_agent().get(file_url);
    if let Some(custom_headers) = headers {
        for (key, value) in custom_headers {
            request = request.header(key, value);
        }
    }
    let mut response = request.call()?;
    if response.status().is_success() {
        let body = response.body_mut().read_to_string()?;
        Ok(body)
    } else {
        Err(format!(
            "Failed to fetch dotenv file from URL: {}. Status: {}",
            file_url,
            response.status()
        )
        .into())
    }
}

/// HTTP agent with platform certificate verification; non-2xx status codes are returned as responses, not errors.
pub fn http_agent() -> ureq::Agent {
    let tls_config = ureq::tls::TlsConfig::builder()
        .root_certs(ureq::tls::RootCerts::PlatformVerifier)
        .build();
    ureq::Agent::config_builder()
        .tls_config(tls_config)
        .http_status_as_error(false)
        .build()
        .new_agent()
}

/// Find the private key that matches the public key declared by (or resolved for) `env_file`.
/// See [`get_private_key_for_public_key`] for the lookup order.
pub fn get_private_key_for_file(env_file: &str) -> Result<String, Box<dyn std::error::Error>> {
    let profile_name = get_profile_name_from_file(env_file);
    let public_key = get_public_key_for_file(env_file)?;
    if public_key.is_empty() {
        return get_private_key(&profile_name);
    }
    get_private_key_for_public_key(&public_key, &profile_name, Some(env_file))
}

/// Find the private key for `public_key`, every candidate is verified against `public_key`.
/// The lookup is shared with the library (`run`, shims), see [`dotenvx_rs::common::find_private_key`] for the order.
pub fn get_private_key_for_public_key(
    public_key: &str,
    profile_name: &Option<String>,
    env_file: Option<&str>,
) -> Result<String, Box<dyn std::error::Error>> {
    get_private_key_for_public_key_with_env(public_key, profile_name, env_file, &process_env)
}

/// Reads environment variables. The key lookups take it as a parameter, so tests can inject
/// variables instead of calling `env::set_var` from parallel test threads (review §5.3).
type EnvLookup<'a> = &'a dyn Fn(&str) -> Option<String>;

fn process_env(name: &str) -> Option<String> {
    env::var(name).ok()
}

fn get_private_key_for_public_key_with_env(
    public_key: &str,
    profile_name: &Option<String>,
    env_file: Option<&str>,
    env_lookup: EnvLookup,
) -> Result<String, Box<dyn std::error::Error>> {
    Ok(dotenvx_rs::common::find_private_key_with_env(
        Some(public_key),
        profile_name,
        env_file.map(Path::new),
        env_lookup,
    )?)
}

/// `.env.keys` files to search for `env_file`, see [`dotenvx_rs::common::dotenv_keys_files_for_env_file`].
fn dotenv_keys_files_for_env_file(env_file: &str, profile_name: &Option<String>) -> Vec<PathBuf> {
    dotenvx_rs::common::dotenv_keys_files_for_env_file(Path::new(env_file), profile_name)
}

/// read-only: find the private key for the profile, never generate a new one.
/// If the profile declares a public key (env file or `DOTENV_PUBLIC_KEY_{PROFILE}`), the private key
/// must match it, see [`get_private_key_for_public_key`].
pub fn get_private_key(
    profile_name: &Option<String>,
) -> Result<String, Box<dyn std::error::Error>> {
    get_private_key_with_env(profile_name, &process_env)
}

fn get_private_key_with_env(
    profile_name: &Option<String>,
    env_lookup: EnvLookup,
) -> Result<String, Box<dyn std::error::Error>> {
    if let Some(public_key) = declared_public_key(profile_name, env_lookup)? {
        return get_private_key_for_public_key_with_env(
            &public_key,
            profile_name,
            None,
            env_lookup,
        );
    }
    let env_key_name = get_private_key_name(profile_name);
    lookup_private_key(profile_name, env_lookup)?
        .ok_or_else(|| format!("Private key not found: {env_key_name}").into())
}

fn lookup_private_key(
    profile_name: &Option<String>,
    env_lookup: EnvLookup,
) -> Result<Option<String>, Box<dyn std::error::Error>> {
    lookup_private_key_in(profile_name, None, env_lookup)
}

/// Like [`lookup_private_key`], but `env_keys_file` (the `.env.keys` next to the env file),
/// when given, is searched before the one found from cwd upward (review §2.3).
fn lookup_private_key_in(
    profile_name: &Option<String>,
    env_keys_file: Option<&Path>,
    env_lookup: EnvLookup,
) -> Result<Option<String>, Box<dyn std::error::Error>> {
    let key_names = private_key_names(profile_name);
    // same order as get_private_key_for_public_key: environment variable first, then .env.keys
    for key_name in &key_names {
        if let Some(private_key) = env_lookup(key_name) {
            return Ok(Some(trim_private_key(private_key)));
        }
    }
    let keys_files = env_keys_file
        .map(Path::to_path_buf)
        .into_iter()
        .chain(get_dotenv_keys_file_path(profile_name));
    for file_path in keys_files {
        if !file_path.is_file() {
            continue;
        }
        // a line that does not parse is reported, not skipped: callers generate a new key pair
        // when nothing is found (review §2.9)
        read_dotenv_file(&file_path)?;
        for key_name in &key_names {
            // same rules as the library: every value of the name is a candidate, the last one
            // first, and a valid private key wins over one that is not (review §2.4)
            let candidates: Vec<String> =
                dotenvx_rs::common::read_private_keys_from_keys_file(&file_path, key_name)
                    .into_iter()
                    .map(trim_private_key)
                    .collect();
            let valid = candidates
                .iter()
                .find(|key| dotenvx_rs::common::public_key_of_private_key(key).is_some());
            if let Some(private_key) = valid.or(candidates.first()) {
                return Ok(Some(private_key.clone()));
            }
        }
    }
    Ok(None)
}

/// find the private key, and generate a new key pair and save it to .env.keys if not found.
/// Only call it from commands that create keys explicitly, such as encrypt/set.
pub fn get_or_create_private_key(
    profile_name: &Option<String>,
) -> Result<String, Box<dyn std::error::Error>> {
    get_or_create_private_key_in(profile_name, None)
}

/// Like [`get_or_create_private_key`]; with `env_keys_file` (the `.env.keys` next to the env file,
/// see [`keys_file_for_env_file`]) the key is looked up there first and a new key is written there,
/// not to cwd, so `encrypt`/`set -f other/.env` keep the key next to `other/.env` (review §2.3).
/// `g_` profiles always use `$HOME/.env.keys`.
fn get_or_create_private_key_in(
    profile_name: &Option<String>,
    env_keys_file: Option<&Path>,
) -> Result<String, Box<dyn std::error::Error>> {
    let env_keys_file = env_keys_file.filter(|_| !is_global_profile(profile_name));
    if let Some(private_key) = lookup_private_key_in(profile_name, env_keys_file, &process_env)? {
        return Ok(private_key);
    }
    let env_key_name = get_private_key_name(profile_name);
    let dotenv_keys_file_path = get_dotenv_keys_file_path(profile_name);
    // create a new private key if not found
    let key_pair = EcKeyPair::generate();
    let public_key_hex = key_pair.get_pk_hex();
    let private_key_hex = key_pair.get_sk_hex();
    let key_pair = KeyPair::new(&public_key_hex, &private_key_hex, profile_name);
    // `.env.keys` found from cwd upward may belong to a parent (another) project: only reuse the one in cwd,
    // otherwise create `.env.keys` in the current directory (review #16)
    let file_path = match (env_keys_file, dotenv_keys_file_path) {
        (Some(path), _) => path.to_path_buf(),
        (None, Some(path)) if is_global_profile(profile_name) || is_in_current_dir(&path) => path,
        _ => PathBuf::from(KEYS_FILE_NAME),
    };
    // keep the old content, so a key that cannot be read back is not left in `.env.keys`
    let previous_content = fs::read(&file_path).ok();
    write_private_key_to_file(&file_path, &env_key_name, &key_pair, false)?;
    // make sure the new private key is persisted, otherwise values encrypted with it can never be decrypted
    match lookup_private_key_in(profile_name, Some(&file_path), &process_env) {
        Ok(Some(saved_key)) if saved_key == private_key_hex => Ok(saved_key),
        _ => {
            // roll back the line just written: a line that does not parse breaks the file (review §1.2)
            let rollback = match &previous_content {
                Some(content) => write_private_file(&file_path, content),
                None => fs::remove_file(&file_path),
            };
            let rollback_note = match rollback {
                Ok(()) => format!("{} restored", file_path.display()),
                Err(e) => format!("failed to restore {}: {e}", file_path.display()),
            };
            Err(format!(
                "Failed to save new private key {env_key_name} to {} ({rollback_note})",
                file_path.display()
            )
            .into())
        }
    }
}

fn is_in_current_dir(path: &Path) -> bool {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    match (
        fs::canonicalize(parent),
        env::current_dir().and_then(fs::canonicalize),
    ) {
        (Ok(dir), Ok(cwd)) => dir == cwd,
        _ => false,
    }
}

/// read-only: never generate a new key pair
pub fn get_public_key_for_file(env_file: &str) -> Result<String, Box<dyn std::error::Error>> {
    resolve_public_key_for_file(env_file, false)
}

/// generate a new key pair if no public/private key found.
/// Call it once per command and pass the public key down, see review #1.
pub fn get_or_create_public_key_for_file(
    env_file: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    resolve_public_key_for_file(env_file, true)
}

fn resolve_public_key_for_file(
    env_file: &str,
    create: bool,
) -> Result<String, Box<dyn std::error::Error>> {
    // the public key declared by the file itself wins
    if let Some(public_key) = read_public_key_from_file(env_file)? {
        return Ok(public_key);
    }
    let profile_name = get_profile_name_from_file(env_file);
    // a new key pair goes to the `.env.keys` next to the env file, not to cwd (review §2.3)
    let keys_file = keys_file_for_env_file(env_file);
    resolve_public_key_in(&profile_name, Some(&keys_file), create)
}

/// Read the public key declared in `env_file`: the key named after the file's profile first,
/// otherwise the only `DOTENV_PUBLIC_KEY*` / `dotenv.public.key*` entry. `None` if the file doesn't exist.
fn read_public_key_from_file(env_file: &str) -> Result<Option<String>, Box<dyn std::error::Error>> {
    let path = Path::new(env_file);
    if !path.is_file() {
        return Ok(None);
    }
    let entries = read_dotenv_file(path)?;
    let clean = |v: &String| v.trim().trim_matches('"').to_owned();
    for name in public_key_names_for_file(env_file) {
        if let Some(value) = entries.get(&name) {
            let value = clean(value);
            if !value.is_empty() {
                return Ok(Some(value));
            }
        }
    }
    let mut public_keys: Vec<String> = entries
        .iter()
        .filter(|(k, _)| is_public_key_name(k))
        .map(|(_, v)| clean(v))
        .filter(|v| !v.is_empty())
        .collect();
    public_keys.sort();
    public_keys.dedup();
    if public_keys.len() == 1 {
        return Ok(public_keys.pop());
    }
    Ok(None)
}

/// read-only: never generate a new key pair
pub fn get_public_key(profile_name: &Option<String>) -> Result<String, Box<dyn std::error::Error>> {
    resolve_public_key(profile_name, false)
}

/// The public key declared for the profile: in its env file (`.env.{profile}` from cwd upward,
/// or under the dotenvx home for `g_` profiles) or in `DOTENV_PUBLIC_KEY_{PROFILE}`. Never derived from a private key.
fn declared_public_key(
    profile_name: &Option<String>,
    env_lookup: EnvLookup,
) -> Result<Option<String>, Box<dyn std::error::Error>> {
    let env_key_name = get_public_key_name(profile_name);
    let env_file_name = if let Some(name) = profile_name {
        format!(".env.{name}")
    } else {
        ".env".to_string()
    };
    let dotenv_file_path = if is_global_profile(profile_name) {
        get_dotenvx_home().join(env_file_name)
    } else {
        find_env_file_path(&env::current_dir()?, &env_file_name)
            .unwrap_or_else(|| PathBuf::from(env_file_name))
    };
    let entries = if dotenv_file_path.is_file() {
        read_dotenv_file(&dotenv_file_path)?
    } else {
        HashMap::new()
    };
    // read from env file, the legacy name (`DOTENV_PUBLIC_KEY_DEV.LOCAL`) included
    let key_names = std::iter::once(env_key_name.clone())
        .chain(legacy_profile_key_name("DOTENV_PUBLIC_KEY", profile_name));
    for key_name in key_names {
        if let Some(val) = entries.get(&key_name) {
            let val = val.trim().trim_matches('"');
            if !val.is_empty() {
                return Ok(Some(val.to_owned()));
            }
        }
    }
    // read from environment variables
    if let Some(public_key) = env_lookup(&env_key_name)
        && !public_key.trim().is_empty()
    {
        return Ok(Some(public_key.trim().to_owned()));
    }
    Ok(None)
}

fn resolve_public_key(
    profile_name: &Option<String>,
    create: bool,
) -> Result<String, Box<dyn std::error::Error>> {
    resolve_public_key_in(profile_name, None, create)
}

/// `env_keys_file`: where [`get_or_create_private_key_in`] looks first and writes a new key, used only with `create`.
fn resolve_public_key_in(
    profile_name: &Option<String>,
    env_keys_file: Option<&Path>,
    create: bool,
) -> Result<String, Box<dyn std::error::Error>> {
    if let Some(public_key) = declared_public_key(profile_name, &process_env)? {
        return Ok(public_key);
    }
    // get public key from the default private key
    let private_key_hex = if create {
        get_or_create_private_key_in(profile_name, env_keys_file)?
    } else {
        get_private_key(profile_name)?
    };
    let kp = EcKeyPair::from_secret_key(&private_key_hex)
        .map_err(|e| format!("{e}: {}", get_private_key_name(profile_name)))?;
    Ok(kp.get_pk_hex())
}

pub fn get_public_key_from_text_file(file_path: &str) -> Option<String> {
    let content = fs::read_to_string(file_path).ok()?;
    if let Some(public_key) = find_public_key_in_lines(&content) {
        return Some(public_key);
    }
    // minified JSON: pretty print it so that the public key is on its own line
    if file_path.ends_with(".json") {
        let json_value = serde_json::from_str::<serde_json::Value>(&content).ok()?;
        let pretty_json_text = serde_json::to_string_pretty(&json_value).ok()?;
        return find_public_key_in_lines(&pretty_json_text);
    }
    None
}

/// Extract the public key from the first line like `DOTENV_PUBLIC_KEY=...` or `"dotenv.public.key": "..."`.
fn find_public_key_in_lines(content: &str) -> Option<String> {
    content
        .lines()
        .map(str::trim)
        .filter(|line| line.contains("dotenv.public.key") || line.contains("DOTENV_PUBLIC_KEY"))
        .find_map(|line| {
            let value = line.split(['=', ':', '：']).nth(1)?.trim();
            let value = value
                .split([',', ';', '}', ']', ')', ' ', '-', '_'])
                .next()?
                .trim()
                .trim_matches(['"', '\'']);
            (value.len() == 66).then(|| value.to_string())
        })
}

pub fn create_env_file<P: AsRef<Path>>(
    env_file: P,
    public_key: &str,
    pairs: Option<&str>,
    group: &Option<String>,
    name: &Option<String>,
) {
    let display = env_file.as_ref().display();
    let file_name = file_name_of(env_file.as_ref()).unwrap_or_else(|e| exit_with_error(e));
    let env_pub_key_name = get_public_key_name_for_file(file_name);
    let header_text = if is_properties_file(file_name) && env_file.as_ref().exists() {
        let mut app_name: Option<String> = name.clone();
        let mut app_group: Option<String> = group.clone();
        let entries = read_properties_file(&env_file).or_exit(format!("failed to read {display}"));
        for (key, value) in entries {
            if key == "spring.application.name" {
                app_name = Some(value);
            } else if key == "spring.application.group" {
                app_group = Some(value);
            }
        }
        construct_env_file_header(&env_pub_key_name, public_key, &app_group, &app_name)
    } else {
        construct_env_file_header(&env_pub_key_name, public_key, group, name)
    };
    if env_file.as_ref().exists() {
        let file_content =
            fs::read_to_string(&env_file).or_exit(format!("failed to read {display}"));
        if !content_has_public_key_for_file(&file_content, file_name) {
            // the header uses the line ending of the file (review §3.6)
            let nl = line_ending_of(&file_content);
            let header = with_line_ending(header_text.trim(), nl);
            let file_content = format!("{header}{nl}{file_content}");
            write_env_file(&env_file, file_content.as_bytes())
                .or_exit(format!("failed to write {display}"));
            println!(
                "{}",
                format!("✔ A new public key added in {file_name} file").green()
            );
        }
    } else {
        let file_content = if let Some(pairs) = pairs {
            format!("{}\n{}", header_text.trim(), pairs)
        } else {
            header_text
        };
        // create parent directory if it does not exist
        if let Some(parent_dir) = env_file.as_ref().parent() {
            if !parent_dir.exists() {
                fs::create_dir_all(parent_dir)
                    .or_exit(format!("failed to create {}", parent_dir.display()));
            }
        }
        if file_content.ends_with("\n") {
            write_env_file(&env_file, file_content.trim_start().as_bytes())
                .or_exit(format!("failed to write {display}"));
        } else {
            write_env_file(
                &env_file,
                format!("{}\n", file_content.trim_start()).as_bytes(),
            )
            .or_exit(format!("failed to write {display}"));
        }
    }
}

pub fn update_env_file<P: AsRef<Path>>(env_file: P, public_key: &str, content: &str) {
    let display = env_file.as_ref().display();
    let file_name = file_name_of(env_file.as_ref()).unwrap_or_else(|e| exit_with_error(e));
    if FileKind::of(file_name) != FileKind::Other
        && !content_has_public_key_for_file(content, file_name)
    {
        let header = construct_env_file_header(
            &get_public_key_name_for_file(file_name),
            public_key,
            &None,
            &None,
        );
        // 只去掉开头的空白，保留原有的行尾（CRLF）；没有末尾换行时补一个
        let body = content.trim_start();
        let nl = line_ending_of(body);
        let newline = if body.is_empty() || body.ends_with('\n') {
            ""
        } else {
            nl
        };
        let header = with_line_ending(header.trim(), nl);
        let new_content = format!("{header}{nl}{body}{newline}");
        write_env_file(&env_file, new_content).or_exit(format!("failed to write {display}"));
    } else if content.ends_with("\n") {
        write_env_file(&env_file, content).or_exit(format!("failed to write {display}"));
    } else {
        let nl = line_ending_of(content);
        write_env_file(&env_file, format!("{content}{nl}"))
            .or_exit(format!("failed to write {display}"));
    }
}

/// 判断一行是否定义了 `key`（精确匹配 key 名，允许 `export ` 前缀和 `=` 两侧空白）
pub fn line_has_key(line: &str, key: &str) -> bool {
    let l = line.trim_start();
    let l = l.strip_prefix("export ").unwrap_or(l).trim_start();
    l.strip_prefix(key)
        .is_some_and(|rest| rest.trim_start().starts_with('='))
}

/// 判断文本中是否有某一行定义了 `key`
pub fn content_has_key(content: &str, key: &str) -> bool {
    content.lines().any(|line| line_has_key(line, key))
}

/// 去掉 `.sh`/`.toml`（`# K=...`）和 `.xml`（`<!-- K=... -->`）中嵌入键值对时使用的注释前缀
fn strip_embedded_pair_prefix<'a>(env_file: &str, line: &'a str) -> &'a str {
    let trimmed = line.trim_start();
    if env_file.ends_with(".xml") {
        trimmed
            .strip_prefix("<!--")
            .map_or(trimmed, str::trim_start)
    } else if env_file.ends_with(".sh") || env_file.ends_with(".toml") {
        trimmed.strip_prefix('#').map_or(trimmed, str::trim_start)
    } else {
        trimmed
    }
}

/// 判断一行是否定义了 `key`（按文件类型）：
/// - `.properties`：`K=v`、`K: v`、`K v`
/// - `.sh`/`.toml`/`.xml`：带注释前缀的 `K=v`
/// - 其他（dotenv）：与 `line_has_key` 一致，允许 `export ` 前缀和 `=` 两侧空白
pub fn line_defines_key(env_file: &str, line: &str, key: &str) -> bool {
    let body = strip_embedded_pair_prefix(env_file, line);
    if is_properties_file(env_file) {
        body.strip_prefix(key).is_some_and(|rest| {
            rest.is_empty() || rest.starts_with(['=', ':']) || rest.starts_with(char::is_whitespace)
        })
    } else {
        line_has_key(body, key)
    }
}

/// 该行（去掉注释前缀后）是否以 `export ` 开头
pub fn line_has_export_prefix(env_file: &str, line: &str) -> bool {
    !is_properties_file(env_file)
        && strip_embedded_pair_prefix(env_file, line).starts_with("export ")
}

/// 从 `lines[start]` 开始的条目占用的行数：
/// - dotenv：值以 `"` 或 `'` 开头且当前行没有闭合时，一直到闭合引号所在行（找不到闭合则只算 1 行）
/// - `.properties`：行尾有奇数个 `\` 时是续行
///
/// `lines` 中的元素不应包含换行符。
pub fn entry_line_count(env_file: &str, lines: &[&str], start: usize) -> usize {
    if is_properties_file(env_file) {
        let ends_with_continuation = |line: &str| {
            line.trim_end_matches('\r')
                .chars()
                .rev()
                .take_while(|&c| c == '\\')
                .count()
                % 2
                == 1
        };
        let mut end = start;
        while end + 1 < lines.len() && ends_with_continuation(lines[end]) {
            end += 1;
        }
        return end - start + 1;
    }
    let body = strip_embedded_pair_prefix(env_file, lines[start]);
    let Some((_, value)) = body.split_once('=') else {
        return 1;
    };
    let value = value.trim_start();
    let Some(quote) = value.chars().next().filter(|c| *c == '"' || *c == '\'') else {
        return 1;
    };
    // 返回 `s` 中是否出现了未转义的闭合引号（单引号内不处理转义）
    let has_closing_quote = |s: &str| {
        let mut chars = s.chars();
        while let Some(c) = chars.next() {
            if c == '\\' && quote == '"' {
                chars.next();
            } else if c == quote {
                return true;
            }
        }
        false
    };
    if has_closing_quote(&value[1..]) {
        return 1;
    }
    (start + 1..lines.len())
        .find(|&i| has_closing_quote(lines[i]))
        .map_or(1, |end| end - start + 1)
}

/// Split an assignment line into `(prefix, key, value_text)`:
/// - `prefix`: indentation and the `export ` prefix (dotenv only), kept when the line is rewritten
/// - `value_text`: the raw text after the separator, leading whitespace removed
///
/// dotenv lines need `=`, `.properties` lines accept `=`, `:` or whitespace as separator.
/// Returns `None` for comments, empty lines and lines without a key.
pub fn split_assignment<'a>(env_file: &str, line: &'a str) -> Option<(&'a str, &'a str, &'a str)> {
    let is_properties = is_properties_file(env_file);
    let trimmed = line.trim_start();
    if trimmed.is_empty() || trimmed.starts_with('#') || (is_properties && trimmed.starts_with('!'))
    {
        return None;
    }
    let body = if is_properties {
        trimmed
    } else {
        trimmed
            .strip_prefix("export ")
            .map_or(trimmed, str::trim_start)
    };
    let prefix = &line[..line.len() - body.len()];
    let (key, rest) = if is_properties {
        let end = body.find(['=', ':', ' ', '\t'])?;
        let rest = body[end..].trim_start();
        let rest = rest.strip_prefix(['=', ':']).map_or(rest, str::trim_start);
        (&body[..end], rest)
    } else {
        let (key, rest) = body.split_once('=')?;
        (key.trim_end(), rest.trim_start())
    };
    if key.is_empty() {
        return None;
    }
    Some((prefix, key, rest))
}

/// Whether the raw value text of an assignment is an `encrypted:` value (optionally quoted).
pub fn is_encrypted_value_text(value_text: &str) -> bool {
    value_text
        .trim_start_matches(['"', '\''])
        .starts_with("encrypted:")
}

/// The line ending used by `content`: `\r\n` if its first line ends with it, otherwise `\n`.
pub fn line_ending_of(content: &str) -> &'static str {
    match content.find('\n') {
        Some(pos) if content[..pos].ends_with('\r') => "\r\n",
        _ => "\n",
    }
}

/// `text` (generated with `\n`, e.g. a header) with its line endings converted to `nl`, so that
/// lines added to a CRLF file are CRLF too (review §1.3).
pub fn with_line_ending(text: &str, nl: &str) -> String {
    if nl == "\n" {
        text.to_string()
    } else {
        text.replace("\r\n", "\n").replace('\n', nl)
    }
}

/// The lines of `content` with their line endings (`raw`) and without them (`lines`).
pub fn split_lines(content: &str) -> (Vec<&str>, Vec<&str>) {
    let raw: Vec<&str> = content.split_inclusive('\n').collect();
    let lines = raw
        .iter()
        .map(|l| l.trim_end_matches(['\r', '\n']))
        .collect();
    (lines, raw)
}

/// The line ending of a raw line from [`split_lines`] (empty for a last line without one).
pub fn ending_of(raw_line: &str) -> &str {
    &raw_line[raw_line.trim_end_matches(['\r', '\n']).len()..]
}

/// Number of lines of the entry starting at `lines[start]`, at least 1 and never past the end.
///
/// Every assignment is skipped as a whole, not only the one of the key being looked for: a
/// continuation line of another entry (`MSG="a` / `KEY=b"`) must never be taken for a definition
/// of `KEY` (review §1.2).
pub fn entry_span(env_file: &str, lines: &[&str], start: usize) -> usize {
    let body = strip_embedded_pair_prefix(env_file, lines[start]);
    let is_entry = if is_properties_file(env_file) {
        // comments never continue, every other line may end with `\`
        !(body.is_empty() || body.starts_with('#') || body.starts_with('!'))
    } else {
        split_assignment(env_file, body).is_some()
    };
    if !is_entry {
        return 1;
    }
    entry_line_count(env_file, lines, start).clamp(1, lines.len() - start)
}

/// Whether an entry of `content` defines `key`; continuation lines of multi-line values are skipped.
pub fn content_defines_key(env_file: &str, content: &str, key: &str) -> bool {
    let (lines, _) = split_lines(content);
    let mut i = 0;
    while i < lines.len() {
        let body = strip_embedded_pair_prefix(env_file, lines[i]);
        if split_assignment(env_file, body).is_some_and(|(_, name, _)| name == key) {
            return true;
        }
        i += entry_span(env_file, &lines, i);
    }
    false
}

/// 删除 `content` 中所有定义了 `key` 的条目（包括多行值的续行），保留其余行的换行符。
/// 没有找到 `key` 时返回 `None`。
pub fn remove_key_entries(content: &str, env_file: &str, key: &str) -> Option<String> {
    let raw_lines: Vec<&str> = content.split_inclusive('\n').collect();
    let lines: Vec<&str> = raw_lines
        .iter()
        .map(|l| l.trim_end_matches(['\r', '\n']))
        .collect();
    let mut new_content = String::with_capacity(content.len());
    let mut removed = false;
    let mut i = 0;
    while i < lines.len() {
        let count = entry_span(env_file, &lines, i);
        if line_defines_key(env_file, lines[i], key) {
            removed = true;
        } else {
            raw_lines[i..i + count]
                .iter()
                .for_each(|l| new_content.push_str(l));
        }
        i += count;
    }
    removed.then_some(new_content)
}

/// 把 `content` 中所有定义了 `key` 的条目（包括多行值的续行）替换成 `make_pair(has_export)` 生成的行。
/// 其余行原样保留（包括 CRLF 行尾和末尾换行）；新行沿用被替换条目最后一行的行尾。
/// 没有找到 `key` 时返回 `None`。
pub fn replace_key_entries(
    content: &str,
    env_file: &str,
    key: &str,
    make_pair: impl Fn(bool) -> String,
) -> Option<String> {
    replace_key_entries_with(content, env_file, key, |line| {
        make_pair(line_has_export_prefix(env_file, line))
    })
}

/// 和 [`replace_key_entries`] 一样，但 `make_line` 拿到的是被替换条目的第一行（不含行尾），
/// 返回替换后的内容（不含行尾）。多行值的续行永远不会被当作 `key` 的定义（review §3.6）。
pub fn replace_key_entries_with(
    content: &str,
    env_file: &str,
    key: &str,
    make_line: impl Fn(&str) -> String,
) -> Option<String> {
    let raw_lines: Vec<&str> = content.split_inclusive('\n').collect();
    let lines: Vec<&str> = raw_lines
        .iter()
        .map(|l| l.trim_end_matches(['\r', '\n']))
        .collect();
    let mut new_content = String::with_capacity(content.len());
    let mut replaced = false;
    let mut i = 0;
    while i < lines.len() {
        let count = entry_span(env_file, &lines, i);
        if line_defines_key(env_file, lines[i], key) {
            let last = raw_lines[i + count - 1];
            new_content.push_str(&make_line(lines[i]));
            new_content.push_str(&last[last.trim_end_matches(['\r', '\n']).len()..]);
            replaced = true;
        } else {
            raw_lines[i..i + count]
                .iter()
                .for_each(|l| new_content.push_str(l));
        }
        i += count;
    }
    replaced.then_some(new_content)
}

/// Escape a value for a `.properties` file so that `java.util.Properties` (and Spring) read back `value`.
///
/// Escapes `\`, newlines, tabs, leading spaces and non-ASCII characters; no quotes are added.
/// Non-ASCII characters are written as `\uXXXX` (a surrogate pair outside the BMP), so the value is
/// the same whether the file is read as ISO-8859-1 (the Java default) or as UTF-8.
pub fn properties_escape(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    let mut leading = true;
    for c in value.chars() {
        match c {
            '\\' => escaped.push_str(r"\\"),
            '\n' => escaped.push_str(r"\n"),
            '\r' => escaped.push_str(r"\r"),
            '\t' => escaped.push_str(r"\t"),
            '\x0c' => escaped.push_str(r"\f"),
            ' ' if leading => escaped.push_str(r"\ "),
            _ if c.is_ascii() => escaped.push(c),
            _ => c
                .encode_utf16(&mut [0; 2])
                .iter()
                .for_each(|unit| escaped.push_str(&format!("\\u{unit:04x}"))),
        }
        if c != ' ' {
            leading = false;
        }
    }
    escaped
}

/// 文件原来带签名时，修改后重新签名；拿不到匹配的私钥时提示签名已失效。
pub fn resign_env_file_if_signed(env_file: &str, original_content: &str) {
    if model::get_signature(original_content).is_none() {
        return;
    }
    let result = fs::read_to_string(env_file)
        .map_err(|e| e.into())
        .and_then(|content| encrypt::add_or_replace_signature(env_file, &content))
        .and_then(|signed| {
            let signed = if signed.ends_with('\n') {
                signed
            } else {
                format!("{signed}{}", line_ending_of(&signed))
            };
            write_env_file(env_file, signed).map_err(|e| e.into())
        });
    match result {
        Ok(()) => println!("{}", format!("✔ signature updated ({env_file})").green()),
        Err(e) => eprintln!(
            "{}",
            format!(
                "Warning: failed to re-sign {env_file}, the existing signature is now invalid: {e}"
            )
            .yellow()
        ),
    }
}

/// 读取 `key` 对应的值（去掉两侧引号），不存在返回 None
fn get_key_value_in_content(content: &str, key: &str) -> Option<String> {
    content
        .lines()
        .find(|line| line_has_key(line, key))
        .map(|line| {
            let value = line.split_once('=').map(|(_, v)| v).unwrap_or("").trim();
            value.trim_matches(|c| c == '"' || c == '\'').to_string()
        })
}

pub fn construct_env_file_header(
    env_pub_key_name: &str,
    public_key: &str,
    group: &Option<String>,
    name: &Option<String>,
) -> String {
    let env_file_uuid = uuid::Uuid::now_v7().to_string();
    format!(
        r#"
# ---
# uuid: {}
# name: {}
# group: {}
# ---
{}="{}"

# Environment variables. MAKE SURE to ENCRYPT them before committing to source control
"#,
        &env_file_uuid,
        name.clone().unwrap_or("project_name".to_owned()),
        group.clone().unwrap_or("group_name".to_owned()),
        &env_pub_key_name,
        public_key
    )
    .trim()
    .to_string()
}

pub fn write_public_key_to_file<P: AsRef<Path>>(
    env_file: P,
    public_key: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let public_key_short = public_key.chars().take(8).collect::<String>();
    let file_name = file_name_of(env_file.as_ref())?;
    // `.properties` files use `dotenv.public.key.x`, not `DOTENV_PUBLIC_KEY_X` (review §2.8)
    let env_pub_key_name = get_public_key_name_for_file(file_name);
    let header_text = construct_env_file_header(&env_pub_key_name, public_key, &None, &None);
    // file does not exist, and we create it
    if !env_file.as_ref().exists() {
        write_env_file(&env_file, header_text.trim_start().as_bytes())?;
        println!(
            "{}",
            format!("✔ {file_name} file created with the public key").green()
        );
        return Ok(());
    } else {
        let env_file_content = fs::read_to_string(&env_file)?;
        // a key under the legacy name (`DOTENV_PUBLIC_KEY_DEV.LOCAL`) is updated and renamed in place
        let existing_key_name = public_key_names_for_file(file_name)
            .into_iter()
            .find(|name| {
                get_key_value_in_file_content(&env_file_content, file_name, name).is_some()
            })
            .unwrap_or_else(|| env_pub_key_name.clone());
        let existing_public_key =
            get_key_value_in_file_content(&env_file_content, file_name, &existing_key_name);
        if existing_public_key.is_none() {
            let nl = line_ending_of(&env_file_content);
            let header = with_line_ending(header_text.trim(), nl);
            let file_content = format!("{header}{nl}{env_file_content}");
            write_env_file(&env_file, file_content.as_bytes())?;
            println!("{}", format!("✔ public key added in {file_name}").green());
        } else if existing_public_key.as_deref() != Some(public_key) {
            // update existing public key: other lines (line endings, multi-line values, a missing
            // trailing newline) are kept as they are (review §3.6)
            let suffix = if file_name.ends_with(".xml") {
                " -->"
            } else {
                ""
            };
            let new_content = replace_key_entries_with(
                &env_file_content,
                file_name,
                &existing_key_name,
                |line| {
                    // keep the indentation or comment prefix (`# `, `<!-- `) of embedded pairs
                    let prefix = line
                        .find(existing_key_name.as_str())
                        .map_or("", |i| &line[..i]);
                    format!("{prefix}{env_pub_key_name}=\"{public_key}\"{suffix}")
                },
            )
            .unwrap_or(env_file_content);
            write_env_file(&env_file, new_content.as_bytes())?;
            println!(
                "{}",
                format!("✔ public key({public_key_short}...) updated in {file_name}").green()
            );
        } else {
            println!(
                "{}",
                format!("✔ public key({public_key_short}...) already exists in {file_name}")
                    .green()
            );
        }
    }
    Ok(())
}

/// Whether `env_keys_file` already holds a private key named `private_key_name`.
/// `.env.keys` in the same directory as `env_file`: `init`, `sync` and `keypair --dump` keep the
/// private key next to the env file, where the lookup searches first (review §3.3).
pub fn keys_file_for_env_file(env_file: &str) -> PathBuf {
    match Path::new(env_file).parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir.join(KEYS_FILE_NAME),
        _ => PathBuf::from(KEYS_FILE_NAME),
    }
}

pub fn private_key_exists_in_file<P: AsRef<Path>>(
    env_keys_file: P,
    private_key_name: &str,
) -> bool {
    fs::read_to_string(env_keys_file)
        .ok()
        .and_then(|content| get_key_value_in_content(&content, private_key_name))
        .is_some_and(|value| !value.is_empty())
}

/// Write the private key to `.env.keys` and the global key store.
///
/// An existing private key with the same name but a different value is only replaced when
/// `overwrite` is true (explicit commands such as `rotate`), and the old key pair is backed up
/// to the global key store first. Otherwise an error is returned (review #1).
pub fn write_private_key_to_file<P: AsRef<Path>>(
    env_keys_file: P,
    private_key_name: &str,
    key_pair: &KeyPair,
    overwrite: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let keys_file_uuid = uuid::Uuid::now_v7().to_string();
    let private_key_value = &key_pair.private_key;
    let private_key_short = private_key_value.chars().take(6).collect::<String>();
    let file_name = file_name_of(env_keys_file.as_ref())?;
    // file does not exist, and we create it
    if !env_keys_file.as_ref().exists() {
        let file_content = format!(
            r#"
# ---
# uuid: {keys_file_uuid}
# name: {}
# group: {}
# ---

#  Private decryption keys. DO NOT commit to source control
{}="{}"
"#,
            &key_pair.name.clone().unwrap_or("project_name".to_string()),
            key_pair.group.clone().unwrap_or("group_name".to_string()),
            private_key_name,
            private_key_value
        );
        write_private_file(&env_keys_file, file_content.trim_start().as_bytes())?;

        println!(
            "{}",
            format!("✔ {file_name} file created with the private key({private_key_short}...)")
                .green()
        );
        // update the ignore files next to the keys file (e.g. `$HOME` for `g_` profiles), not the
        // current directory (review #26), or the `.gitignore` at the root of the repository
        let keys_dir = env_keys_file
            .as_ref()
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        append_to_ignores(keys_dir, file_name);
    } else {
        let env_keys_content = fs::read_to_string(&env_keys_file)?;
        let existing_private_key = get_key_value_in_content(&env_keys_content, private_key_name);
        // no key in the file, we add it
        if existing_private_key.is_none() {
            let nl = line_ending_of(&env_keys_content);
            let new_content = format!(
                "{}{nl}{private_key_name}=\"{private_key_value}\"{nl}",
                env_keys_content.trim_end()
            );
            write_private_file(&env_keys_file, new_content.as_bytes())?;
            println!(
                "{}",
                format!(
                    "✔ private key({private_key_short}...) added in {}",
                    env_keys_file.as_ref().display()
                )
                .green()
            );
        } else if existing_private_key.as_deref() != Some(private_key_value.as_str()) {
            if !overwrite {
                return Err(format!(
                    "{private_key_name} already exists in {} with a different value, refusing to overwrite it",
                    env_keys_file.as_ref().display()
                )
                .into());
            }
            // back up the old key pair to the global key store before overwriting it
            let old_private_key = existing_private_key.unwrap_or_default();
            let old_pair = EcKeyPair::from_secret_key(&old_private_key).map_err(|e| {
                format!("invalid existing {private_key_name}, refusing to overwrite it: {e}")
            })?;
            let mut old_key_pair =
                KeyPair::new(&old_pair.get_pk_hex(), &old_private_key, &key_pair.profile);
            old_key_pair.comment = Some(format!("backup of {private_key_name} before overwrite"));
            write_key_pair(&old_key_pair)
                .map_err(|e| format!("failed to back up the old {private_key_name}: {e}"))?;
            // update existing private key, keeping the other lines as they are (review §3.6)
            let new_content =
                replace_key_entries_with(&env_keys_content, file_name, private_key_name, |_| {
                    format!("{private_key_name}=\"{private_key_value}\"")
                })
                .unwrap_or(env_keys_content);
            if let Some(parent_dir) = env_keys_file.as_ref().parent() {
                if !parent_dir.exists() {
                    fs::create_dir_all(parent_dir)?;
                }
            }
            write_private_file(&env_keys_file, new_content.as_bytes())?;
            println!(
                "{}",
                format!("✔ private key({private_key_short}...) updated in {file_name}").green()
            );
        } else {
            println!(
                "{}",
                format!("✔ private key({private_key_short}...) already exists in {file_name}")
                    .green()
            );
        }
    }
    // .env.keys holds plaintext private keys, restrict to owner-only on Unix
    restrict_file_permissions(&env_keys_file);
    // write the key pairs to global
    write_key_pair(key_pair)?;
    Ok(())
}

/// The `.env` file of a profile, without any framework detection: `.env`, `.env.{profile}`,
/// or `$DOTENVX_HOME/.env.{profile}` for `g_` profiles.
pub fn default_dotenv_file(profile: &Option<String>) -> String {
    if let Some(profile_name) = profile {
        if profile_name.starts_with("g_") {
            get_dotenvx_home()
                .join(format!(".env.{profile_name}"))
                .display()
                .to_string()
        } else {
            format!(".env.{profile_name}")
        }
    } else {
        ".env".to_string()
    }
}

pub fn get_env_file_arg(command_matches: &ArgMatches, profile: &Option<String>) -> String {
    // `try_get_one`: the global command (`dotenvx -c ...`) has no `env-file` arg, see review #13
    let env_file_arg = command_matches
        .try_get_one::<String>("env-file")
        .ok()
        .flatten();
    // specified .env file argument takes precedence
    if let Some(env_file) = env_file_arg {
        // `-f ..` or `-f /` names no file: fail before any key or file gets created (review §2.1)
        if let Err(e) = file_name_of(Path::new(env_file)) {
            exit_with_error(e);
        }
        return env_file.clone();
    }
    detect_env_file(profile)
}

/// Whether the profile has a file of its own: `.env.{profile}`, `application-{profile}.properties`
/// or the framework's equivalent. A profile inferred from `NODE_ENV` etc. is only used when it
/// has one (review §1.2).
pub fn profile_env_file_exists(profile_name: &str) -> bool {
    Path::new(&detect_env_file(&Some(profile_name.to_string()))).exists()
}

/// The env file of `profile` when no `-f` is given: `.env[.{profile}]`, or the `.properties` /
/// framework file when that one is missing. The returned file may not exist.
fn detect_env_file(profile: &Option<String>) -> String {
    let dotenv_file = default_dotenv_file(profile);
    // if the file does not exist in the current dir, we try to detect it
    if !Path::new(&dotenv_file).exists() {
        // detect other files
        let properties_file = if let Some(profile_name) = profile {
            format!("application-{profile_name}.properties")
        } else {
            "application.properties".to_string()
        };
        if Path::new(&properties_file).exists() {
            return properties_file;
        }
        // detect framework
        if let Some(framework) = detect_framework() {
            if framework == "spring-boot" {
                let properties_file = if let Some(profile_name) = profile {
                    format!("src/main/resources/application-{profile_name}.properties")
                } else {
                    "src/main/resources/application.properties".to_string()
                };
                if Path::new(&properties_file).exists() {
                    return properties_file;
                }
            } else if framework == "gofr" {
                let env_file = if let Some(profile_name) = profile {
                    format!("configs/.env.{profile_name}")
                } else {
                    "configs/.env".to_string()
                };
                if Path::new(&env_file).exists() {
                    return env_file;
                }
            }
        }
    }
    dotenv_file
}

/// `DOTENV_PUBLIC_KEY` or `DOTENV_PUBLIC_KEY_{PROFILE}`, the profile normalized by
/// [`normalize_profile_name`](dotenvx_rs::common::normalize_profile_name).
pub fn get_public_key_name(profile_name: &Option<String>) -> String {
    profile_key_name("DOTENV_PUBLIC_KEY", profile_name)
}

/// `.properties` files spell key names as `dotenv.public.key.prod`.
fn properties_key_name(key_name: &str) -> String {
    key_name.to_lowercase().replace('_', ".")
}

pub fn is_public_key_name(key: &str) -> bool {
    key.starts_with("DOTENV_PUBLIC_KEY") || key.starts_with("dotenv.public.key")
}

/// Whether `key` names a dotenvx private key: `DOTENV_PRIVATE_KEY*`, or `dotenv.private.key*` in a
/// `.properties` file, in any letter case. A plaintext value is never encrypted: with the file's own
/// key, it could not be decrypted again.
pub fn is_private_key_name(key: &str) -> bool {
    key.to_uppercase()
        .replace(['-', '.'], "_")
        .starts_with("DOTENV_PRIVATE_KEY")
}

pub fn is_public_key_included(file_content: &str) -> bool {
    file_content.contains("DOTENV_PUBLIC_KEY") || file_content.contains("dotenv.public.key")
}

pub fn get_public_key_name_for_file(env_file: &str) -> String {
    let public_key_name = get_public_key_name(&get_profile_name_from_file(env_file));
    if is_properties_file(env_file) {
        properties_key_name(&public_key_name)
    } else {
        public_key_name
    }
}

/// Names the file's own public key may be declared under: the current name first, then the
/// name written before profile names were normalized (`DOTENV_PUBLIC_KEY_DEV.LOCAL`, review §1.2).
pub fn public_key_names_for_file(env_file: &str) -> Vec<String> {
    let mut names = vec![get_public_key_name_for_file(env_file)];
    if !is_properties_file(env_file)
        && let Some(legacy) =
            legacy_profile_key_name("DOTENV_PUBLIC_KEY", &get_profile_name_from_file(env_file))
    {
        names.push(legacy);
    }
    names
}

/// Whether `content` declares the file's own public key, under its current or legacy name.
pub fn content_has_public_key_for_file(content: &str, env_file: &str) -> bool {
    public_key_names_for_file(env_file).iter().any(|name| {
        content
            .lines()
            .any(|line| line_defines_key(env_file, line, name))
    })
}

/// Whether the entry `key` holds the public key that the values of `env_file` are encrypted with, by
/// the rule of [`read_public_key_from_file`]: it has the file's own name, or it is the only public
/// key that `content` declares.
pub fn is_public_key_of_file(key: &str, env_file: &str, content: &str) -> bool {
    if public_key_names_for_file(env_file).iter().any(|n| n == key) {
        return true;
    }
    let mut declared = content
        .lines()
        .filter_map(|line| split_assignment(env_file, line))
        .map(|(_, name, _)| name)
        .filter(|name| is_public_key_name(name))
        .peekable();
    declared.peek().is_some() && declared.all(|name| name == key)
}

/// Value of `key` in `content`, the line is matched by the file type of `env_file`:
/// `.properties` accepts `K=v`, `K: v` and `K v` (review §2.8).
fn get_key_value_in_file_content(content: &str, env_file: &str, key: &str) -> Option<String> {
    content
        .lines()
        .find(|line| line_defines_key(env_file, line, key))
        .map(|line| {
            let value = split_assignment(env_file, strip_embedded_pair_prefix(env_file, line))
                .map(|(_, _, value_text)| value_text)
                .unwrap_or("");
            let value = value.trim().trim_end_matches("-->").trim();
            value.trim_matches(|c| c == '"' || c == '\'').to_string()
        })
}

pub fn get_private_key_name_for_file(env_file: &str) -> String {
    get_private_key_name(&get_profile_name_from_file(env_file))
}

pub fn adjust_env_key(key: &str, env_file: &str) -> String {
    if !is_properties_file(env_file) {
        key.replace(['-', '.'], "_").to_uppercase()
    } else {
        key.to_string()
    }
}

/// The key that the `key` argument of `set` / `del` names in `content`, the text of `env_file`: the
/// key as typed if the file has it, since the keys of a dotenv file may be lower-case or contain a
/// `.`, otherwise the name normalized by [`adjust_env_key`]. Returns the error message if that name
/// is not valid.
pub fn resolve_env_key(key: &str, env_file: &str, content: &str) -> Result<String, String> {
    // an existing key may contain a `.`: the parser accepts it, `validate_key_name` does not
    if validate_key_name(&key.replace('.', "_"), env_file)
        && content_defines_key(env_file, content, key)
    {
        return Ok(key.to_string());
    }
    let key = adjust_env_key(key, env_file);
    if validate_key_name(&key, env_file) {
        Ok(key)
    } else {
        Err(format!(
            "Invalid key name: '{key}'. Key names must start with a letter or underscore and can only contain letters, numbers, and underscores."
        ))
    }
}

/// The `--keys` glob patterns given on the command line, see [`compile_key_patterns`].
#[derive(Debug)]
pub struct KeyPatterns {
    patterns: Vec<glob::Pattern>,
    options: glob::MatchOptions,
}

impl KeyPatterns {
    /// Whether `key` matches any of the patterns.
    ///
    /// `.env` keys are matched case-insensitively (the patterns are upper-cased by
    /// [`adjust_env_key`], but the keys in the file may be lower-case), `.properties` keys
    /// case-sensitively, see review #24.
    pub fn matches(&self, key: &str) -> bool {
        self.patterns
            .iter()
            .any(|pattern| pattern.matches_with(key, self.options))
    }
}

/// Compile the `--keys` glob patterns given on the command line.
///
/// Each key is normalized with [`adjust_env_key`] first; an invalid glob (e.g. `[`)
/// is reported as an error instead of panicking.
pub fn compile_key_patterns<'a>(
    keys: impl IntoIterator<Item = &'a String>,
    env_file: &str,
) -> Result<KeyPatterns, String> {
    let patterns = keys
        .into_iter()
        .map(|key| {
            let adjusted = adjust_env_key(key, env_file);
            glob::Pattern::new(&adjusted)
                .map_err(|e| format!("invalid key pattern '{key}': {}", e.msg))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let options = glob::MatchOptions {
        case_sensitive: is_properties_file(env_file),
        ..glob::MatchOptions::new()
    };
    Ok(KeyPatterns { patterns, options })
}
/// Quote a value for a POSIX shell `export K=...` line.
///
/// The whole value is wrapped in single quotes, so nothing inside (`$`, `` ` ``, `"`, `\`,
/// newlines) is interpreted by the shell; an embedded `'` is written as `'\''`.
pub fn shell_single_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', r"'\''"))
}

/// Quote a value as a double-quoted `.env` value that dotenvy parses back to `value` unchanged.
///
/// Escapes `\`, `"`, `$` (to prevent variable substitution) and newlines.
/// The value text of a `.env` entry for a decrypted `plaintext`: a template (see
/// [`dotenvx_rs::raw_env::TEMPLATE_PREFIX`]) is written back as it was written before it was
/// encrypted, its `$VAR` references still references (review §2.2); a literal is double quoted
/// with its `$` escaped, see [`dotenv_double_quote`].
pub fn dotenv_value_text(plaintext: &str) -> String {
    match dotenvx_rs::raw_env::template_source(plaintext) {
        Some(source) => source.to_owned(),
        None => dotenv_double_quote(plaintext),
    }
}

pub fn dotenv_double_quote(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len() + 2);
    escaped.push('"');
    for c in value.chars() {
        match c {
            '\\' => escaped.push_str(r"\\"),
            '"' => escaped.push_str(r#"\""#),
            '$' => escaped.push_str(r"\$"),
            '\n' => escaped.push_str(r"\n"),
            _ => escaped.push(c),
        }
    }
    escaped.push('"');
    escaped
}

/// Return the ignore file content with `file_name` appended as its own line, or `None` if a line
/// already equals `file_name` exactly (so `foo.env.keys` does not count as `.env.keys`, and a last
/// line without trailing newline is still detected).
fn append_ignore_entry(content: &str, file_name: &str) -> Option<String> {
    if content.lines().any(|line| line.trim() == file_name) {
        return None;
    }
    let mut new_content = content.to_owned();
    if !new_content.is_empty() && !new_content.ends_with('\n') {
        new_content.push('\n');
    }
    new_content.push_str(file_name);
    new_content.push('\n');
    Some(new_content)
}

/// Add `file_name` to the `.gitignore`/`.dockerignore`/`.aiignore` files in `dir`.
///
/// A `.gitignore` is created only when `dir` is a git work tree root (`dir/.git` exists). If `dir`
/// is below the root and has no `.gitignore` of its own, the one at the root is updated or created,
/// otherwise `svc/.env.keys` would show up as untracked and could be committed.
/// Failures are reported as warnings and never abort the caller (review #26).
pub fn append_to_ignores(dir: &Path, file_name: &str) {
    let mut ignored_by_git = false;
    for ignore_file in [".gitignore", ".dockerignore", ".aiignore"] {
        let path = dir.join(ignore_file);
        let is_gitignore = ignore_file == ".gitignore";
        if path.exists() || (is_gitignore && dir.join(".git").exists()) {
            let ignored = append_to_ignore_file(&path, file_name);
            ignored_by_git |= is_gitignore && ignored;
        }
    }
    if !ignored_by_git && let Some(path) = find_parent_gitignore(dir, file_name) {
        append_to_ignore_file(&path, file_name);
    }
}

/// The `.gitignore` above `dir` that has to ignore `dir/file_name`: the closest one that already
/// lists `file_name` (a pattern without `/` matches in all subdirectories), otherwise the one at the
/// root of the git work tree, which may not exist yet. `None` if `dir` is the root itself or not in
/// a work tree.
fn find_parent_gitignore(dir: &Path, file_name: &str) -> Option<PathBuf> {
    // `dir` may be relative (`.`, `../svc`) or a symlink, git goes by the real location
    let dir = fs::canonicalize(dir).ok()?;
    // `.git` is a file in submodules and linked work trees
    let root = dir.ancestors().find(|d| d.join(".git").exists())?;
    if root == dir {
        return None;
    }
    dir.ancestors()
        .skip(1)
        .take_while(|d| d.starts_with(root))
        .map(|d| d.join(".gitignore"))
        .find(|path| {
            fs::read_to_string(path)
                .is_ok_and(|content| append_ignore_entry(&content, file_name).is_none())
        })
        .or_else(|| Some(root.join(".gitignore")))
}

/// Add `file_name` to the ignore file `path`, which is created if it doesn't exist. Returns whether
/// the file lists `file_name` now, a failure is reported as a warning.
fn append_to_ignore_file(path: &Path, file_name: &str) -> bool {
    let content = if path.exists() {
        match fs::read_to_string(path) {
            Ok(content) => content,
            Err(e) => {
                eprintln!(
                    "{}",
                    format!("⚠ failed to read {}: {e}", path.display()).yellow()
                );
                return false;
            }
        }
    } else {
        String::new()
    };
    let Some(new_content) = append_ignore_entry(&content, file_name) else {
        println!(
            "{}",
            format!("✔ {file_name} already exists in {}", path.display()).green()
        );
        return true;
    };
    match fs::write(path, new_content) {
        Ok(()) => {
            println!(
                "{}",
                format!("✔ {file_name} added to {}", path.display()).green()
            );
            true
        }
        Err(e) => {
            eprintln!(
                "{}",
                format!("⚠ failed to add {file_name} to {}: {e}", path.display()).yellow()
            );
            false
        }
    }
}

/// Whether `file_name` is a dotenv file (`.env` or `.env.<profile>`), excluding key stores
/// (`.env.keys`, `.env.keys.json`, `.env.keys.aes`, ...), `.env.vault`, and encrypted, lock,
/// temporary or backup files.
fn is_env_file_name(file_name: &str) -> bool {
    const EXCLUDED_SUFFIXES: [&str; 4] = [".aes", ".lock", ".tmp", ".bak"];
    if file_name == ".env" {
        return true;
    }
    file_name.starts_with(".env.")
        && !file_name.starts_with(".env.keys")
        && file_name != ".env.vault"
        && !EXCLUDED_SUFFIXES
            .iter()
            .any(|suffix| file_name.ends_with(suffix))
}

/// Directories that hold VCS data, dependencies or build output: walks for env files skip them
/// (review §3.19), so `ls` stays fast in big repos and doesn't list the `.env` files of packages.
const SKIPPED_DIRS: [&str; 4] = [".git", "node_modules", "target", ".venv"];

/// Whether a walk should descend into (or keep) `entry`: everything but the directories in
/// [`SKIPPED_DIRS`] below the root (the root itself is always walked, e.g. `dotenvx ls target`).
pub(crate) fn is_walkable(entry: &DirEntry) -> bool {
    entry.depth() == 0
        || !entry.file_type().is_dir()
        || !entry
            .file_name()
            .to_str()
            .is_some_and(|name| SKIPPED_DIRS.contains(&name))
}

pub fn list_env_files<P: AsRef<Path>>(
    root: P,
    max_depth: usize,
    profile: &Option<String>,
) -> Vec<DirEntry> {
    walkdir::WalkDir::new(root)
        .max_depth(max_depth)
        .into_iter()
        .filter_entry(is_walkable)
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().is_file())
        .filter(|e| e.file_name().to_str().is_some_and(is_env_file_name))
        .filter(|e| {
            // filter by profile if provided
            let file_name = e.file_name().to_str().unwrap_or_default();
            if let Some(profile_name) = profile {
                let env_file_name = format!(".env.{profile_name}");
                file_name == &env_file_name
            } else {
                true
            }
        })
        .collect()
}

/// Print `entries` in `format`, in the order of the map: callers keep the file order,
/// so every format (json included) prints the keys the same way each time (review §3.17).
pub fn std_output(entries: &IndexMap<String, String>, format: &Option<&String>) {
    if let Some(fmt) = format {
        if *fmt == "json" {
            println!("{}", to_colored_json_auto(entries).unwrap());
        } else if *fmt == "shell" {
            for (key, value) in entries {
                println!("export {key}={}", shell_single_quote(value));
            }
        } else if *fmt == "csv" {
            let mut wtr = WriterBuilder::new()
                .delimiter(b',') // Use semicolon as delimiter
                .terminator(csv::Terminator::CRLF) // Use CRLF for line endings
                .from_writer(io::stdout());
            wtr.write_record(["key", "value"]).unwrap();
            for (key, value) in entries {
                wtr.write_record([key, value]).unwrap();
            }
            wtr.flush().unwrap();
        } else if *fmt == "raw" {
            for value in entries.values() {
                println!("{value}");
            }
        } else {
            for (key, value) in entries {
                println!("{key}={}", dotenv_double_quote(value));
            }
        }
    }
}

pub fn is_remote_env_file(env_file: &str) -> bool {
    env_file.starts_with("http://") || env_file.starts_with("https://")
}

pub fn is_valid_env_key(name: &str) -> bool {
    let mut chars = name.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Helpers shared by the unit tests.
#[cfg(test)]
pub(crate) mod test_support {
    use std::path::PathBuf;

    /// The global store directory, if `DOTENVX_DIR` points somewhere other than the real
    /// `$HOME/.dotenvx`. Tests that write the global key store must skip otherwise
    /// (see AGENTS.md: run them with `DOTENVX_DIR=$HOME/.dotenvx2`, or use `just test`).
    ///
    /// Under CI (`CI` set, as GitHub Actions does) a missing `DOTENVX_DIR` is an error
    /// instead of a skip, so these tests can't be skipped silently (review §5.3).
    ///
    /// A blank `DOTENVX_DIR` is missing too: `get_dotenvx_home` then gives the real store.
    pub(crate) fn isolated_dotenvx_dir() -> Option<PathBuf> {
        let Some(dir) = std::env::var("DOTENVX_DIR")
            .ok()
            .filter(|dir| !dir.trim().is_empty())
            .map(PathBuf::from)
        else {
            if running_in_ci() {
                panic!("DOTENVX_DIR must be set in CI, otherwise the key store tests are skipped");
            }
            eprintln!("skip: DOTENVX_DIR not set");
            return None;
        };
        let real = dirs::home_dir()?.join(".dotenvx");
        let same = |a: &PathBuf, b: &PathBuf| {
            a == b || matches!((a.canonicalize(), b.canonicalize()), (Ok(x), Ok(y)) if x == y)
        };
        if same(&dir, &real) {
            eprintln!(
                "skip: DOTENVX_DIR points to the real global store {}",
                real.display()
            );
            return None;
        }
        Some(dir)
    }

    /// `CI` is set to a non-empty value other than `false`/`0`.
    fn running_in_ci() -> bool {
        std::env::var("CI").is_ok_and(|v| !matches!(v.trim(), "" | "0" | "false"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_kind_is_decided_by_file_name_only() {
        // review B10: a `.env` / `.properties` substring in a directory name does not count
        assert_eq!(
            FileKind::of("deploy/.environment/app.properties"),
            FileKind::Properties
        );
        assert_eq!(
            FileKind::of("config.properties.d/.env.prod"),
            FileKind::Dotenv
        );
        assert_eq!(FileKind::of(".env"), FileKind::Dotenv);
        assert_eq!(FileKind::of("app/.env.local"), FileKind::Dotenv);
        assert_eq!(FileKind::of("prod.env"), FileKind::Dotenv);
        assert_eq!(FileKind::of("a.properties"), FileKind::Properties);
        assert_eq!(FileKind::of(".env.d/config.toml"), FileKind::Other);
        assert_eq!(FileKind::of("x.properties.bak"), FileKind::Other);
        assert_eq!(
            FileKind::of("https://example.com/app.properties?token=.env"),
            FileKind::Properties
        );

        let file = "deploy/.environment/app.properties";
        assert!(validate_key_name("server.port", file));
        assert_eq!(adjust_env_key("server.port", file), "server.port");
        assert!(
            compile_key_patterns([&"Server.*".to_string()], file)
                .unwrap()
                .options
                .case_sensitive
        );
        assert!(!validate_key_name("server.port", ".env.d/.env"));
        assert_eq!(
            adjust_env_key("server.port", "app.properties.d/.env"),
            "SERVER_PORT"
        );
    }

    #[test]
    fn test_read_dotenv_file_returns_parse_error() {
        // review §2.9: the first bad line is an error, its text (maybe a secret) is not shown
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join(".env");
        let cases = [
            (
                "A=1\nB=\"secret\nC=3\n",
                "the entry of `B` has an unclosed quote",
            ),
            (
                "A=1\nB=x secret\nC=3\n",
                "the entry after `A` is not a valid line",
            ),
            ("B=x secret\n", "the first entry is not a valid line"),
        ];
        for (content, expected) in cases {
            fs::write(&file, content).unwrap();
            let err = read_dotenv_file(&file).unwrap_err().to_string();
            assert!(
                err.contains("failed to parse") && err.contains(expected),
                "{err}"
            );
            assert!(!err.contains("secret"), "{err}");
        }
        fs::write(&file, "A=1\n# comment\nB=\"two\nlines\"\n").unwrap();
        let entries = read_dotenv_file(&file).unwrap();
        assert_eq!(entries.get("B").map(String::as_str), Some("two\nlines"));
    }

    #[test]
    fn test_read_properties_lone_double_quote() {
        // `a="` must not panic, and the entries after it must still be read (review §2.2)
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("application.properties");
        fs::write(&file, "a=\"\nb=ok\nc=\"quoted\"\nd=\"\"\n").unwrap();
        let entries = read_dotenv_file(&file).unwrap();
        assert_eq!(entries.get("a").map(String::as_str), Some("\""));
        assert_eq!(entries.get("b").map(String::as_str), Some("ok"));
        assert_eq!(entries.get("c").map(String::as_str), Some("quoted"));
        assert_eq!(entries.get("d").map(String::as_str), Some(""));
    }

    #[test]
    fn test_parse_properties_non_ascii() {
        let parse = |content: &str| parse_properties(content).unwrap();
        let entry = |key: &str, value: &str| vec![(key.to_string(), value.to_string())];
        assert_eq!(parse("a=密码é😀"), entry("a", "密码é😀"));
        assert_eq!(parse("数据库: v"), entry("数据库", "v"));
        assert_eq!(parse(r"a=\u5bc6\u7801"), entry("a", "密码"));
        assert_eq!(parse(r"a=x\uD83D\uDE00y"), entry("a", "x😀y"));
        // an escaped backslash followed by plain text is no `\u` escape
        assert_eq!(parse(r"a=\\ud83d\\ude00"), entry("a", r"\ud83d\ude00"));
        // a surrogate without its other half is still an error
        assert!(parse_properties(r"a=\ud83d").is_err());
        // characters split at the boundaries of the parser's read buffer
        for padding in 0..8 {
            let value = "x".repeat(padding) + &"密é😀".repeat(100);
            assert_eq!(parse(&format!("a={value}")), entry("a", &value));
            let escaped = properties_escape(&value);
            assert!(escaped.is_ascii());
            assert_eq!(parse(&format!("a={escaped}")), entry("a", &value));
        }
    }

    #[test]
    fn test_read_properties_file_encodings() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("application.properties");
        for content in ["a=café".as_bytes(), b"a=caf\xe9"] {
            fs::write(&file, content).unwrap();
            let entries = read_dotenv_file(&file).unwrap();
            assert_eq!(entries.get("a").map(String::as_str), Some("café"));
        }
    }

    #[test]
    fn test_compile_key_patterns() {
        let keys = vec!["db-*".to_string(), "API_KEY".to_string()];
        let patterns = compile_key_patterns(&keys, ".env").unwrap();
        assert!(patterns.matches("DB_HOST"));
        assert!(patterns.matches("API_KEY"));
        assert!(!patterns.matches("APP_NAME"));
        let invalid = vec!["[".to_string()];
        let err = compile_key_patterns(&invalid, ".env").unwrap_err();
        assert!(err.contains("invalid key pattern '['"), "{err}");
    }

    #[test]
    fn test_public_and_private_key_from_file_in_sub_dir() {
        let dir =
            std::env::temp_dir().join(format!("dotenvx_file_key_test_{}", uuid::Uuid::now_v7()));
        let sub_dir = dir.join("sub").join("dir");
        fs::create_dir_all(&sub_dir).unwrap();
        let kp = EcKeyPair::generate();
        let other = EcKeyPair::generate();
        let env_file = sub_dir.join(".env.prod");
        fs::write(
            &env_file,
            format!("DOTENV_PUBLIC_KEY_PROD=\"{}\"\nA=1\n", kp.get_pk_hex()),
        )
        .unwrap();
        // the key for the profile lives in the .env.keys next to the file, a stale default key is ignored
        fs::write(
            sub_dir.join(KEYS_FILE_NAME),
            format!(
                "DOTENV_PRIVATE_KEY={}\nDOTENV_PRIVATE_KEY_PROD={}\n",
                other.get_sk_hex(),
                kp.get_sk_hex()
            ),
        )
        .unwrap();
        let env_file = env_file.to_str().unwrap();
        assert_eq!(get_public_key_for_file(env_file).unwrap(), kp.get_pk_hex());
        assert_eq!(get_private_key_for_file(env_file).unwrap(), kp.get_sk_hex());
        // a file name without profile: its own declared key is used
        let app_env = sub_dir.join("app.env");
        fs::write(
            &app_env,
            format!("DOTENV_PUBLIC_KEY_PROD={}\n", kp.get_pk_hex()),
        )
        .unwrap();
        assert_eq!(
            get_public_key_for_file(app_env.to_str().unwrap()).unwrap(),
            kp.get_pk_hex()
        );
        // properties file
        let props = sub_dir.join("application-prod.properties");
        fs::write(
            &props,
            format!("dotenv.public.key.prod={}\na=1\n", kp.get_pk_hex()),
        )
        .unwrap();
        assert_eq!(
            get_public_key_for_file(props.to_str().unwrap()).unwrap(),
            kp.get_pk_hex()
        );
        // a private key that doesn't match the public key is rejected
        fs::write(
            sub_dir.join(KEYS_FILE_NAME),
            format!("DOTENV_PRIVATE_KEY_PROD={}\n", other.get_sk_hex()),
        )
        .unwrap();
        assert!(get_private_key_for_file(env_file).is_err());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn test_private_key_lookup_order_and_verification() {
        let dir =
            std::env::temp_dir().join(format!("dotenvx_lookup_test_{}", uuid::Uuid::now_v7()));
        fs::create_dir_all(&dir).unwrap();
        let kp = EcKeyPair::generate();
        let other = EcKeyPair::generate();
        // a profile name unique to this test, so no real variable or .env.{profile} file can interfere
        let profile = format!("t{}", uuid::Uuid::now_v7().simple());
        let profile_name = Some(profile.clone());
        let key_name = get_private_key_name(&profile_name);
        let pk_name = get_public_key_name(&profile_name);
        // the environment is injected, never set with `env::set_var` (review §5.3)
        let env_of = |vars: Vec<(String, String)>| {
            move |name: &str| vars.iter().find(|(k, _)| k == name).map(|(_, v)| v.clone())
        };
        let no_env = env_of(vec![]);
        let env_file = dir.join(format!(".env.{profile}"));
        fs::write(&env_file, "A=1\n").unwrap();
        fs::write(
            dir.join(KEYS_FILE_NAME),
            format!("{key_name}={}\n", other.get_sk_hex()),
        )
        .unwrap();
        let env_file = env_file.to_str().unwrap();
        let find = |public_key: &str, env_lookup: EnvLookup| {
            get_private_key_for_public_key_with_env(
                public_key,
                &profile_name,
                Some(env_file),
                env_lookup,
            )
        };
        // .env.keys holds a mismatched key: rejected
        assert!(find(&kp.get_pk_hex(), &no_env).is_err());
        // a mismatched env var is skipped as well, the matching .env.keys entry is used
        let other_in_env = env_of(vec![(key_name.clone(), other.get_sk_hex())]);
        fs::write(
            dir.join(KEYS_FILE_NAME),
            format!("{key_name}={}\n", kp.get_sk_hex()),
        )
        .unwrap();
        assert_eq!(
            find(&kp.get_pk_hex(), &other_in_env).unwrap(),
            kp.get_sk_hex()
        );
        // the environment variable comes first when both match
        assert_eq!(
            find(&other.get_pk_hex(), &other_in_env).unwrap(),
            other.get_sk_hex()
        );
        // a mismatched DOTENV_PRIVATE_KEY (the last resort for profiles) is skipped too
        let fallback = env_of(vec![("DOTENV_PRIVATE_KEY".to_owned(), other.get_sk_hex())]);
        assert_eq!(find(&kp.get_pk_hex(), &fallback).unwrap(), kp.get_sk_hex());
        // ... and used when it matches
        assert_eq!(
            find(&other.get_pk_hex(), &fallback).unwrap(),
            other.get_sk_hex()
        );
        // unverified lookup: environment variable first, same order as the verified lookup
        assert_eq!(
            lookup_private_key(&profile_name, &other_in_env).unwrap(),
            Some(other.get_sk_hex())
        );
        // a declared public key makes get_private_key verify: the env var doesn't match it
        let declared_mismatch = env_of(vec![
            (pk_name.clone(), kp.get_pk_hex()),
            (key_name.clone(), other.get_sk_hex()),
        ]);
        assert!(get_private_key_with_env(&profile_name, &declared_mismatch).is_err());
        let declared_match = env_of(vec![
            (pk_name.clone(), kp.get_pk_hex()),
            (key_name.clone(), kp.get_sk_hex()),
        ]);
        assert_eq!(
            get_private_key_with_env(&profile_name, &declared_match).unwrap(),
            kp.get_sk_hex()
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn test_keys_file_for_env_file() {
        assert_eq!(
            keys_file_for_env_file(".env"),
            PathBuf::from(KEYS_FILE_NAME)
        );
        assert_eq!(
            keys_file_for_env_file("config/.env.prod"),
            Path::new("config").join(KEYS_FILE_NAME)
        );
    }

    #[test]
    fn test_is_in_current_dir() {
        assert!(is_in_current_dir(Path::new(KEYS_FILE_NAME)));
        let cwd = env::current_dir().unwrap();
        assert!(is_in_current_dir(&cwd.join(KEYS_FILE_NAME)));
        if let Some(parent) = cwd.parent() {
            assert!(!is_in_current_dir(&parent.join(KEYS_FILE_NAME)));
        }
    }

    #[test]
    fn test_public_key_for_missing_properties_file_no_panic() {
        let file = std::env::temp_dir()
            .join(format!("dotenvx_missing_{}", uuid::Uuid::now_v7()))
            .join("application.properties");
        let _ = get_public_key_for_file(file.to_str().unwrap());
    }

    #[test]
    fn test_line_has_key_exact_match() {
        assert!(line_has_key(
            "DOTENV_PUBLIC_KEY=\"abc\"",
            "DOTENV_PUBLIC_KEY"
        ));
        assert!(line_has_key("  export KEY = 1", "KEY"));
        assert!(!line_has_key(
            "DOTENV_PUBLIC_KEY_PROD=\"abc\"",
            "DOTENV_PUBLIC_KEY"
        ));
        assert!(!line_has_key("MY_KEY=1", "KEY"));
        assert!(!line_has_key("# KEY=1", "KEY"));
        assert!(content_has_key("A=1\nKEY=2\n", "KEY"));
        assert!(!content_has_key("MY_KEY=1\nKEY_2=2\n", "KEY"));
    }

    #[test]
    fn test_write_public_key_to_properties_file() {
        // review §2.8: `.properties` uses `dotenv.public.key`, `:` and whitespace separators included
        let dir = std::env::temp_dir().join(format!("dotenvx_pk_test_{}", uuid::Uuid::now_v7()));
        fs::create_dir_all(&dir).unwrap();
        // a new file gets the properties key name
        let new_file = dir.join("application-prod.properties");
        write_public_key_to_file(&new_file, "pub_new").unwrap();
        let content = fs::read_to_string(&new_file).unwrap();
        assert!(
            content.contains("dotenv.public.key.prod=\"pub_new\""),
            "{content}"
        );
        assert!(!content.contains("DOTENV_PUBLIC_KEY"), "{content}");
        // an existing key written with `:` or whitespace is found, no second header is added
        for line in [
            "dotenv.public.key: pub1",
            "dotenv.public.key pub1",
            "dotenv.public.key=pub1",
        ] {
            let env_file = dir.join("application.properties");
            fs::write(&env_file, format!("{line}\nserver.port=8080\n")).unwrap();
            write_public_key_to_file(&env_file, "pub1").unwrap();
            assert_eq!(
                fs::read_to_string(&env_file).unwrap(),
                format!("{line}\nserver.port=8080\n")
            );
            write_public_key_to_file(&env_file, "pub2").unwrap();
            let content = fs::read_to_string(&env_file).unwrap();
            assert_eq!(content, "dotenv.public.key=\"pub2\"\nserver.port=8080\n");
        }
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn test_create_env_file_properties_separators() {
        // review §2.8: `create_env_file` must not add a second header to a `.properties` file
        let dir = std::env::temp_dir().join(format!("dotenvx_pk_test_{}", uuid::Uuid::now_v7()));
        fs::create_dir_all(&dir).unwrap();
        for line in ["dotenv.public.key: pub1", "dotenv.public.key pub1"] {
            let env_file = dir.join("application.properties");
            let original = format!("{line}\nserver.port=8080\n");
            fs::write(&env_file, &original).unwrap();
            create_env_file(&env_file, "pub2", None, &None, &None);
            assert_eq!(fs::read_to_string(&env_file).unwrap(), original);
        }
        assert!(content_has_public_key_for_file(
            "dotenv.public.key: pub1\n",
            "application.properties"
        ));
        assert!(!content_has_public_key_for_file(
            "dotenv.public.key.prod: pub1\n",
            "application.properties"
        ));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn test_write_public_key_keeps_profile_key() {
        let dir = std::env::temp_dir().join(format!("dotenvx_pk_test_{}", uuid::Uuid::now_v7()));
        fs::create_dir_all(&dir).unwrap();
        let env_file = dir.join(".env");
        fs::write(&env_file, "DOTENV_PUBLIC_KEY_PROD=\"prod_pub\"\nA=1\n").unwrap();
        write_public_key_to_file(&env_file, "default_pub").unwrap();
        let content = fs::read_to_string(&env_file).unwrap();
        assert!(content.contains("DOTENV_PUBLIC_KEY_PROD=\"prod_pub\""));
        assert!(content.contains("DOTENV_PUBLIC_KEY=\"default_pub\""));
        // update the default key, profile key stays
        write_public_key_to_file(&env_file, "default_pub2").unwrap();
        let content = fs::read_to_string(&env_file).unwrap();
        assert!(content.contains("DOTENV_PUBLIC_KEY_PROD=\"prod_pub\""));
        assert!(content.contains("DOTENV_PUBLIC_KEY=\"default_pub2\""));
        assert!(!content.contains("default_pub\""));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn test_write_private_key_with_profile_key_present() {
        // write_private_key_to_file also writes the global key store, only run when isolated
        if test_support::isolated_dotenvx_dir().is_none() {
            return;
        }
        let dir = std::env::temp_dir().join(format!("dotenvx_sk_test_{}", uuid::Uuid::now_v7()));
        fs::create_dir_all(&dir).unwrap();
        let keys_file = dir.join(".env.keys");
        fs::write(&keys_file, "DOTENV_PRIVATE_KEY_PROD=\"prod_sk\"\n").unwrap();
        let mut key_pair = KeyPair::new("default_pub_test", "default_sk_test", &None);
        key_pair.path = Some(dir.to_string_lossy().to_string());
        write_private_key_to_file(&keys_file, "DOTENV_PRIVATE_KEY", &key_pair, false).unwrap();
        let content = fs::read_to_string(&keys_file).unwrap();
        assert!(content.contains("DOTENV_PRIVATE_KEY_PROD=\"prod_sk\""));
        assert!(content.contains("DOTENV_PRIVATE_KEY=\"default_sk_test\""));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn test_write_private_file_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir();
        // new file: created as 0600 directly
        let new_file = dir.join(format!("dotenvx_private_new_{}", uuid::Uuid::now_v7()));
        write_private_file(&new_file, b"DOTENV_PRIVATE_KEY=secret").unwrap();
        let new_mode = fs::metadata(&new_file).unwrap().permissions().mode() & 0o777;
        // existing world-readable file: restricted, content replaced
        let old_file = dir.join(format!("dotenvx_private_old_{}", uuid::Uuid::now_v7()));
        fs::write(&old_file, b"old").unwrap();
        fs::set_permissions(&old_file, fs::Permissions::from_mode(0o644)).unwrap();
        write_private_file(&old_file, b"new").unwrap();
        let old_mode = fs::metadata(&old_file).unwrap().permissions().mode() & 0o777;
        let old_content = fs::read_to_string(&old_file).unwrap();
        fs::remove_file(&new_file).ok();
        fs::remove_file(&old_file).ok();
        assert_eq!(new_mode, 0o600);
        assert_eq!(old_mode, 0o600);
        assert_eq!(old_content, "new");
    }

    #[test]
    fn test_append_to_ignores_uses_given_dir() {
        let dir = std::env::temp_dir().join(format!("dotenvx_ignores_{}", uuid::Uuid::now_v7()));
        fs::create_dir_all(dir.join(".git")).unwrap();
        fs::write(dir.join(".dockerignore"), "target").unwrap();
        append_to_ignores(&dir, ".env.keys");
        assert_eq!(
            fs::read_to_string(dir.join(".gitignore")).unwrap(),
            ".env.keys\n"
        );
        assert_eq!(
            fs::read_to_string(dir.join(".dockerignore")).unwrap(),
            "target\n.env.keys\n"
        );
        assert!(!dir.join(".aiignore").exists());
        // idempotent
        append_to_ignores(&dir, ".env.keys");
        assert_eq!(
            fs::read_to_string(dir.join(".gitignore")).unwrap(),
            ".env.keys\n"
        );
        // no .git: no .gitignore created
        let plain = dir.join("plain");
        fs::create_dir_all(&plain).unwrap();
        append_to_ignores(&plain, ".env.keys");
        assert!(!plain.join(".gitignore").exists());
        // a directory named .gitignore makes the write fail: warn, don't panic
        let broken = dir.join("broken");
        fs::create_dir_all(broken.join(".gitignore")).unwrap();
        append_to_ignores(&broken, ".env.keys");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn test_append_to_ignores_below_the_git_root() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("repo");
        let new_dir = |name: &str| {
            let dir = root.join(name);
            fs::create_dir_all(&dir).unwrap();
            dir
        };
        let read = |path: &str| fs::read_to_string(root.join(path)).ok();

        // not in a git work tree: nothing is created
        let deep = new_dir("svc/api");
        append_to_ignores(&deep, ".env.keys");
        assert_eq!(read(".gitignore"), None);

        // `.git` is a file in submodules and linked work trees
        fs::write(root.join(".git"), "gitdir: ../main/.git/worktrees/repo\n").unwrap();
        append_to_ignores(&deep, ".env.keys");
        assert_eq!(read(".gitignore").as_deref(), Some(".env.keys\n"));
        assert_eq!(read("svc/.gitignore"), None);
        assert_eq!(read("svc/api/.gitignore"), None);

        // existing rules are kept, and the entry is added only once
        fs::write(root.join(".gitignore"), "target\n/.env.keys").unwrap();
        let expected = "target\n/.env.keys\n.env.keys\n";
        append_to_ignores(&deep, ".env.keys");
        append_to_ignores(&new_dir("web"), ".env.keys");
        assert_eq!(read(".gitignore").as_deref(), Some(expected));

        // ignored by a `.gitignore` in between, or by the one next to the keys file
        fs::write(root.join(".gitignore"), "target\n").unwrap();
        fs::write(root.join("svc/.gitignore"), ".env.keys\n").unwrap();
        append_to_ignores(&deep, ".env.keys");
        fs::write(root.join("web/.gitignore"), "dist\n").unwrap();
        append_to_ignores(&root.join("web"), ".env.keys");
        assert_eq!(read("svc/.gitignore").as_deref(), Some(".env.keys\n"));
        assert_eq!(read("web/.gitignore").as_deref(), Some("dist\n.env.keys\n"));
        assert_eq!(read(".gitignore").as_deref(), Some("target\n"));

        // a nested repository has its own root
        let nested = new_dir("vendor/lib/conf");
        fs::create_dir(root.join("vendor/lib/.git")).unwrap();
        append_to_ignores(&nested, ".env.keys");
        assert_eq!(
            read("vendor/lib/.gitignore").as_deref(),
            Some(".env.keys\n")
        );
        assert_eq!(read(".gitignore").as_deref(), Some("target\n"));

        // the `.gitignore` next to the keys file can't be used: fall back to the root
        let broken = new_dir("broken");
        fs::create_dir(broken.join(".gitignore")).unwrap();
        append_to_ignores(&broken, ".env.keys");
        assert_eq!(read(".gitignore").as_deref(), Some("target\n.env.keys\n"));
    }

    #[test]
    fn test_append_ignore_entry() {
        // last line without trailing newline: already present, not appended again
        assert_eq!(append_ignore_entry("target\n.env.keys", ".env.keys"), None);
        assert_eq!(append_ignore_entry("  .env.keys  \n", ".env.keys"), None);
        // `foo.env.keys` is not `.env.keys`
        assert_eq!(
            append_ignore_entry("foo.env.keys\n", ".env.keys").as_deref(),
            Some("foo.env.keys\n.env.keys\n")
        );
        // no trailing newline: entry goes on its own line
        assert_eq!(
            append_ignore_entry("target", ".env.keys").as_deref(),
            Some("target\n.env.keys\n")
        );
        assert_eq!(
            append_ignore_entry("", ".env.keys").as_deref(),
            Some(".env.keys\n")
        );
        // idempotent
        let once = append_ignore_entry("target", ".env.keys").unwrap();
        assert_eq!(append_ignore_entry(&once, ".env.keys"), None);
    }

    #[cfg(unix)]
    #[test]
    fn test_restrict_file_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir();
        let file = dir.join(format!("dotenvx_perm_test_{}", uuid::Uuid::now_v7()));
        fs::write(&file, b"DOTENV_PRIVATE_KEY=secret").unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
        restrict_file_permissions(&file);
        let mode = fs::metadata(&file).unwrap().permissions().mode() & 0o777;
        fs::remove_file(&file).ok();
        assert_eq!(mode, 0o600, "file should be owner-only after restriction");
    }

    /// public key declared in the repository's `.env` / `.env.example`, its private key is in the
    /// repository's `.env.keys` (a test-only key pair)
    const REPO_PUBLIC_KEY: &str =
        "02b4972559803fa3c2464e93858f80c3a4c86f046f725329f8975e007b393dc4f0";

    /// the repository's `.env.keys` is checked in: the private keys of `.env` and `.env.example`
    /// are found there and match the declared public keys. No `DOTENV_PRIVATE_KEY*` of this machine is read.
    #[test]
    fn test_get_private_key() {
        let no_env = |_: &str| None;
        for profile_name in [None, Some("example".to_owned())] {
            let private_key = get_private_key_with_env(&profile_name, &no_env).unwrap();
            assert_eq!(
                EcKeyPair::from_secret_key(&private_key)
                    .unwrap()
                    .get_pk_hex(),
                REPO_PUBLIC_KEY,
                "profile {profile_name:?}"
            );
        }
    }

    /// the private key found for `.env.example` decrypts its encrypted value
    #[test]
    fn test_get_private_key_for_file_decrypts() {
        let private_key = get_private_key_for_file(".env.example").unwrap();
        let entries = read_dotenv_file(".env.example").unwrap();
        let encrypted = &entries["HELLO"];
        assert!(encrypted.starts_with("encrypted:"));
        assert_eq!(
            crate::commands::crypt_util::decrypt_env_item(&private_key, encrypted).unwrap(),
            "World"
        );
    }

    #[test]
    fn test_get_public_key() {
        // .env and .env.example are checked into the repository
        assert_eq!(get_public_key(&None).unwrap(), REPO_PUBLIC_KEY);
        let public_key = get_public_key(&Some("example".to_owned())).unwrap();
        assert_eq!(public_key, REPO_PUBLIC_KEY);
    }

    #[test]
    fn test_write_public_key() {
        let dir = tempfile::tempdir().unwrap();
        let env_file = dir.path().join(".env.test");
        let public_key = EcKeyPair::generate().get_pk_hex();
        write_public_key_to_file(&env_file, &public_key).unwrap();
        let content = fs::read_to_string(&env_file).unwrap();
        assert!(content.contains(&format!("DOTENV_PUBLIC_KEY_TEST=\"{public_key}\"")));
        assert_eq!(
            get_public_key_for_file(env_file.to_str().unwrap()).unwrap(),
            public_key
        );
    }

    /// review §3.6: updating the public key keeps CRLF, a missing trailing newline and
    /// continuation lines of multi-line values that look like the public key
    #[test]
    fn test_write_public_key_update_keeps_crlf_and_multiline() {
        let dir = tempfile::tempdir().unwrap();
        let env_file = dir.path().join(".env.test");
        let old = EcKeyPair::generate().get_pk_hex();
        let content = format!(
            "DOTENV_PUBLIC_KEY_TEST=\"{old}\"\r\nMSG=\"a\r\nDOTENV_PUBLIC_KEY_TEST=x\"\r\nA=1"
        );
        fs::write(&env_file, &content).unwrap();
        let new = EcKeyPair::generate().get_pk_hex();
        write_public_key_to_file(&env_file, &new).unwrap();
        assert_eq!(
            fs::read_to_string(&env_file).unwrap(),
            format!(
                "DOTENV_PUBLIC_KEY_TEST=\"{new}\"\r\nMSG=\"a\r\nDOTENV_PUBLIC_KEY_TEST=x\"\r\nA=1"
            )
        );
    }

    /// review §3.6: a public key header added to an existing CRLF file is CRLF too
    #[test]
    fn test_public_key_header_added_to_crlf_file() {
        let dir = tempfile::tempdir().unwrap();
        let public_key = EcKeyPair::generate().get_pk_hex();
        let env_file = dir.path().join(".env.test");
        fs::write(&env_file, "A=1\r\nB=2").unwrap();
        write_public_key_to_file(&env_file, &public_key).unwrap();
        let content = fs::read_to_string(&env_file).unwrap();
        assert!(content.ends_with("\r\nA=1\r\nB=2"), "{content:?}");
        assert!(!content.replace("\r\n", "").contains('\n'), "{content:?}");
        let env_file = dir.path().join(".env.other");
        fs::write(&env_file, "A=1\r\nB=2").unwrap();
        create_env_file(&env_file, &public_key, None, &None, &None);
        let content = fs::read_to_string(&env_file).unwrap();
        assert!(content.ends_with("\r\nA=1\r\nB=2"), "{content:?}");
        assert!(!content.replace("\r\n", "").contains('\n'), "{content:?}");
    }

    #[test]
    fn test_write_private_key_refuses_to_overwrite() {
        // write_private_key_to_file also writes the global key store, only run when isolated
        if test_support::isolated_dotenvx_dir().is_none() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let keys_file = dir.path().join(KEYS_FILE_NAME);
        let old = EcKeyPair::generate();
        let old_content = format!("DOTENV_PRIVATE_KEY=\"{}\"\n", old.get_sk_hex());
        fs::write(&keys_file, &old_content).unwrap();
        assert!(private_key_exists_in_file(&keys_file, "DOTENV_PRIVATE_KEY"));
        assert!(!private_key_exists_in_file(
            &keys_file,
            "DOTENV_PRIVATE_KEY_PROD"
        ));
        let new = EcKeyPair::generate();
        let key_pair = KeyPair::new(&new.get_pk_hex(), &new.get_sk_hex(), &None);
        let result = write_private_key_to_file(&keys_file, "DOTENV_PRIVATE_KEY", &key_pair, false);
        assert!(result.is_err());
        // the existing private key is untouched, and nothing went to the global store
        assert_eq!(fs::read_to_string(&keys_file).unwrap(), old_content);
        assert!(
            DotenvxKeyStore::load_global_or_new()
                .map_or(true, |store| !store.keys.contains_key(&new.get_pk_hex()))
        );
    }

    #[test]
    fn test_write_private_key_overwrite_backs_up_old_key() {
        // write_private_key_to_file also writes the global key store, only run when isolated
        if test_support::isolated_dotenvx_dir().is_none() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let keys_file = dir.path().join(KEYS_FILE_NAME);
        let old = EcKeyPair::generate();
        // CRLF and a missing trailing newline are kept (review §3.6)
        fs::write(
            &keys_file,
            format!("# keys\r\nDOTENV_PRIVATE_KEY=\"{}\"", old.get_sk_hex()),
        )
        .unwrap();
        let new = EcKeyPair::generate();
        let key_pair = KeyPair::new(&new.get_pk_hex(), &new.get_sk_hex(), &None);
        write_private_key_to_file(&keys_file, "DOTENV_PRIVATE_KEY", &key_pair, true).unwrap();
        let content = fs::read_to_string(&keys_file).unwrap();
        assert_eq!(
            content,
            format!("# keys\r\nDOTENV_PRIVATE_KEY=\"{}\"", new.get_sk_hex())
        );
        // the old key pair is backed up, clean up both entries in the isolated store
        let (old_found, new_found) = DotenvxKeyStore::update_global(|store| {
            let old_found = store
                .keys
                .remove(&old.get_pk_hex())
                .map(|kp| kp.private_key);
            let new_found = store.keys.remove(&new.get_pk_hex()).is_some();
            Ok((true, (old_found, new_found)))
        })
        .unwrap();
        assert_eq!(old_found, Some(old.get_sk_hex()));
        assert!(new_found);
    }

    #[test]
    fn test_sealed_store_warning() {
        let dir = tempfile::tempdir().unwrap();
        let store = dir.path().join(".env.keys.json");
        let sealed = sealed_key_store_path(&store);
        assert_eq!(sealed, dir.path().join(".env.keys.json.aes"));
        // not sealed: no warning
        assert!(sealed_store_warning(&store, &sealed).is_none());
        // sealed: a key written to the plaintext store is reported (review S3)
        fs::write(&sealed, b"sealed").unwrap();
        let warning = sealed_store_warning(&store, &sealed).unwrap();
        assert!(warning.contains("dotenvx --seal"), "{warning}");
        assert!(warning.contains(".env.keys.json.aes"), "{warning}");
    }

    #[test]
    fn test_write_private_key() {
        // write_private_key_to_file also writes the global key store, only run when isolated
        let Some(dotenvx_dir) = test_support::isolated_dotenvx_dir() else {
            return;
        };
        let dir = tempfile::tempdir().unwrap();
        // an existing .env.keys: a new file would also update the ignore files in the cwd
        let keys_file = dir.path().join(KEYS_FILE_NAME);
        // a key added to a CRLF file is CRLF too (review §3.6)
        fs::write(&keys_file, "# keys\r\n").unwrap();
        let pair = EcKeyPair::generate();
        let key_pair = KeyPair::new(&pair.get_pk_hex(), &pair.get_sk_hex(), &None);
        write_private_key_to_file(&keys_file, "DOTENV_PRIVATE_KEY_TEST", &key_pair, false).unwrap();
        let content = fs::read_to_string(&keys_file).unwrap();
        assert_eq!(
            content,
            format!(
                "# keys\r\nDOTENV_PRIVATE_KEY_TEST=\"{}\"\r\n",
                pair.get_sk_hex()
            )
        );
        // the key pair went to the isolated global store, remove it again
        assert!(DotenvxKeyStore::global_path().starts_with(&dotenvx_dir));
        let removed = DotenvxKeyStore::update_global(|store| {
            let removed = store.keys.remove(&pair.get_pk_hex()).is_some();
            Ok((removed, removed))
        })
        .unwrap();
        assert!(removed, "key pair not written to the global key store");
    }

    #[test]
    #[ignore = "depends on a hard-coded file in the developer's home directory"]
    fn test_get_public_key_for_file() {
        let env_file = get_dotenvx_home().join(".env.g_default");
        let public_key = get_public_key_for_file(env_file.to_str().unwrap()).unwrap();
        assert!(!public_key.is_empty());
    }

    #[test]
    fn test_get_public_key_from_xml() {
        let public_key = get_public_key_from_text_file("tests/demo.xml").unwrap();
        assert_eq!(
            public_key,
            "02b4972559803fa3c2464e93858f80c3a4c86f046f725329f8975e007b393dc4f0"
        );
    }

    #[test]
    fn test_get_public_key_from_json() {
        let public_key = get_public_key_from_text_file("tests/demo.json").unwrap();
        assert_eq!(
            public_key,
            "02e8d78f0da7fc3b529d503edd933ed8cdc79dbe5fd5d9bd480f1e63a09905f3b3"
        );
    }

    #[test]
    fn test_find_public_key_in_lines() {
        let key = "02e8d78f0da7fc3b529d503edd933ed8cdc79dbe5fd5d9bd480f1e63a09905f3b3";
        for content in [
            format!("DOTENV_PUBLIC_KEY=\"{key}\""),
            format!("dotenv.public.key: {key}"),
            format!("  \"dotenv.public.key\": \"{key}\","),
            format!("DOTENV_PUBLIC_KEY：'{key}'"),
        ] {
            assert_eq!(find_public_key_in_lines(&content).as_deref(), Some(key));
        }
        assert_eq!(find_public_key_in_lines("DOTENV_PUBLIC_KEY=abc"), None);
    }

    #[test]
    fn test_get_public_key_from_minified_json() {
        let key = "02e8d78f0da7fc3b529d503edd933ed8cdc79dbe5fd5d9bd480f1e63a09905f3b3";
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("app.json");
        fs::write(
            &path,
            format!(r#"{{"name":"demo","dotenv.public.key":"{key}"}}"#),
        )
        .unwrap();
        let public_key = get_public_key_from_text_file(path.to_str().unwrap());
        assert_eq!(public_key.as_deref(), Some(key));
    }

    #[test]
    #[ignore = "depends on the global key store of this machine"]
    fn test_find_private_key_from_home() {
        let public_key = "02b4972559803fa3c2464e93858f80c3a4c86f046f725329f8975e007b393dc4f0";
        let private_key = find_private_key_from_home(public_key).unwrap();
        assert_eq!(
            EcKeyPair::from_secret_key(&private_key)
                .unwrap()
                .get_pk_hex(),
            public_key
        );
    }

    use crate::commands::crypt_util::{decrypt_env_item, encrypt_env_item};

    const TRICKY_VALUES: &[&str] = &[
        "$(touch /tmp/dotenvx_pwned)",
        "`id`",
        "$HOME",
        "${HOME}",
        r#"a"b"#,
        "it's",
        "'",
        "''",
        r"back\slash",
        r"trailing\",
        r"\n literal",
        "line1\nline2",
        "tab\tand space",
        "mixed '$x' \"`y`\" \\ end",
        "",
    ];

    fn parse_dotenv_line(line: &str) -> String {
        let entries: Vec<(String, String)> = dotenvy::from_read_iter(line.as_bytes())
            .collect::<Result<_, _>>()
            .unwrap_or_else(|e| panic!("failed to parse {line:?}: {e}"));
        assert_eq!(entries.len(), 1, "line {line:?}");
        entries[0].1.clone()
    }

    /// `set` writes `K=<dotenv_double_quote>`; `get` / `encrypt` read the file back with dotenvy.
    #[test]
    fn test_dotenv_double_quote_round_trip() {
        for value in TRICKY_VALUES {
            let line = format!("K={}", dotenv_double_quote(value));
            assert_eq!(parse_dotenv_line(&line), *value, "set -> get for {line:?}");
        }
    }

    /// decrypt (write plaintext back) -> encrypt (re-read with dotenvy and encrypt) keeps the value.
    #[test]
    fn test_decrypt_encrypt_round_trip() {
        let pair = EcKeyPair::generate();
        let (pk, sk) = (pair.get_pk_hex(), pair.get_sk_hex());
        for value in TRICKY_VALUES {
            let encrypted = encrypt_env_item(&pk, value).unwrap();
            let decrypted = decrypt_env_item(&sk, &encrypted).unwrap();
            let line = format!("K={}", dotenv_double_quote(&decrypted));
            let plain = parse_dotenv_line(&line);
            let re_encrypted = encrypt_env_item(&pk, &plain).unwrap();
            assert_eq!(decrypt_env_item(&sk, &re_encrypted).unwrap(), *value);
        }
    }

    /// `--format shell` output must not execute anything under `eval` and must keep the value.
    #[cfg(unix)]
    #[test]
    fn test_shell_single_quote_eval() {
        for value in TRICKY_VALUES {
            let script = format!("export K={}", shell_single_quote(value));
            let output = std::process::Command::new("sh")
                .arg("-c")
                .arg(r#"eval "$1" && printf '%s' "$K""#)
                .arg("sh")
                .arg(&script)
                .output()
                .unwrap();
            assert!(output.status.success(), "script {script:?} failed");
            assert_eq!(
                String::from_utf8(output.stdout).unwrap(),
                *value,
                "script {script:?}"
            );
        }
        assert!(!Path::new("/tmp/dotenvx_pwned").exists());
    }

    #[test]
    fn test_merge_env_keys_text() {
        let current = "# current\nDOTENV_PRIVATE_KEY_NEW=\"new\"\nDOTENV_PRIVATE_KEY=\"a2\"";
        let sealed = "# sealed\nDOTENV_PRIVATE_KEY=\"a1\"\n\nDOTENV_PRIVATE_KEY_OLD=\"old\"\n";
        let (merged, conflicts) = merge_env_keys_text(current, sealed);
        assert_eq!(
            merged,
            "# current\nDOTENV_PRIVATE_KEY_NEW=\"new\"\nDOTENV_PRIVATE_KEY=\"a2\"\nDOTENV_PRIVATE_KEY_OLD=\"old\"\n"
        );
        assert_eq!(conflicts, vec!["DOTENV_PRIVATE_KEY".to_owned()]);
        // nothing to merge into: the sealed keys are restored as-is
        let (merged, conflicts) = merge_env_keys_text("", sealed);
        assert_eq!(
            merged,
            "DOTENV_PRIVATE_KEY=\"a1\"\nDOTENV_PRIVATE_KEY_OLD=\"old\"\n"
        );
        assert!(conflicts.is_empty());
    }

    #[test]
    fn test_is_sensitive_key() {
        for key in [
            "DB_PASSWORD",
            "db_pwd",
            "SMTP_PASSWD",
            "GPG_PASSPHRASE",
            "JWT_ISSUER",
            "OAUTH_URL",
            "CLIENT_SECRET",
            "PRIVATE_URL",
            "KAFKA_JAAS",
            "API_KEY",
            "GITHUB_TOKEN",
            "AWS_CREDENTIALS",
        ] {
            assert!(is_sensitive_key(key), "{key} should be sensitive");
        }
        for key in ["HOST", "PORT", "APP_NAME", "LOG_LEVEL", ""] {
            assert!(!is_sensitive_key(key), "{key} should not be sensitive");
        }
    }

    #[test]
    fn test_should_encrypt() {
        for key in ["API_KEY", "db.password", "PLAINTEXT_KEY"] {
            assert!(should_encrypt(key), "{key} should be encrypted");
        }
        // `_plain` wins over a sensitive name
        for key in ["API_KEY_PLAIN", "db.password_plain", "HOST_PLAIN", "HOST"] {
            assert!(!should_encrypt(key), "{key} should not be encrypted");
        }
        for key in ["DOTENV_PRIVATE_KEY", "dotenv.private.key.prod"] {
            assert!(!should_encrypt(key), "{key} should not be encrypted");
        }
    }

    #[test]
    fn test_is_private_key_name() {
        for key in [
            "DOTENV_PRIVATE_KEY",
            "DOTENV_PRIVATE_KEY_PROD",
            "dotenv_private_key",
            "dotenv.private.key.prod",
        ] {
            assert!(is_private_key_name(key), "{key} is a private key");
        }
        for key in ["DOTENV_PUBLIC_KEY", "PRIVATE_KEY", "MY_DOTENV_PRIVATE_KEY"] {
            assert!(!is_private_key_name(key), "{key} is not a private key");
        }
    }

    /// review §3.4: the `_plain` rule is case-insensitive.
    #[test]
    fn test_is_plain_key() {
        for key in ["HOST_PLAIN", "db_plain", "Url_Plain_Text"] {
            assert!(is_plain_key(key), "{key} should be plain");
        }
        for key in ["PLAIN", "plain", "HOST", "PLAINTEXT_KEY", ""] {
            assert!(!is_plain_key(key), "{key} should not be plain");
        }
    }

    #[test]
    fn test_key_patterns_case() {
        let keys = vec!["api*".to_string()];
        // .env: the pattern is upper-cased, but lower-case keys still match
        let patterns = compile_key_patterns(&keys, ".env").unwrap();
        assert!(patterns.matches("API_KEY"));
        assert!(patterns.matches("api_key"));
        assert!(!patterns.matches("DB_PASSWORD"));
        // .properties: keys are case-sensitive
        let patterns = compile_key_patterns(&keys, "application.properties").unwrap();
        assert!(patterns.matches("api.key"));
        assert!(!patterns.matches("API.KEY"));
    }

    #[test]
    fn test_adjust_env_key() {
        assert_eq!(adjust_env_key("api-token", ".env"), "API_TOKEN");
        assert_eq!(adjust_env_key("db.password", ".env.prod"), "DB_PASSWORD");
        assert_eq!(adjust_env_key("Mixed_Case", ".env"), "MIXED_CASE");
        // .properties keys are kept as they are
        assert_eq!(
            adjust_env_key("db.password", "application.properties"),
            "db.password"
        );
    }

    #[test]
    fn test_is_public_key_of_file() {
        let prod = "DOTENV_PUBLIC_KEY_PROD";
        // the file's own name, declared or not
        assert!(is_public_key_of_file("DOTENV_PUBLIC_KEY", ".env", ""));
        assert!(is_public_key_of_file(prod, "app/.env.prod", "A=1"));
        // another name counts only if it is the only public key of the file
        assert!(!is_public_key_of_file(prod, ".env", "A=1"));
        assert!(is_public_key_of_file(
            prod,
            ".env",
            "A=1\nDOTENV_PUBLIC_KEY_PROD=x"
        ));
        for other in ["DOTENV_PUBLIC_KEY=y", "export DOTENV_PUBLIC_KEY_DEV=y"] {
            let content = format!("DOTENV_PUBLIC_KEY_PROD=x\n{other}");
            assert!(!is_public_key_of_file(prod, ".env", &content), "{other}");
        }
    }

    #[test]
    fn test_resolve_env_key() {
        let content =
            "db_host=1\nexport db.port = 2\nMSG=\"a\nin_value=b\"\n# old_key=3\nB64=ab==\n";
        let resolve = |key: &str| resolve_env_key(key, ".env", content);
        // a key of the file is used as typed
        assert_eq!(resolve("db_host").unwrap(), "db_host");
        assert_eq!(resolve("db.port").unwrap(), "db.port");
        // otherwise it is normalized, also when only another spelling is in the file
        assert_eq!(resolve("DB_HOST").unwrap(), "DB_HOST");
        assert_eq!(resolve("db-host").unwrap(), "DB_HOST");
        assert_eq!(resolve("new.key").unwrap(), "NEW_KEY");
        // continuation lines and comments define no key
        assert_eq!(resolve("in_value").unwrap(), "IN_VALUE");
        assert_eq!(resolve("old_key").unwrap(), "OLD_KEY");
        // text that only looks like the start of a line is not a key
        for invalid_key in ["", "1KEY", "# old_key", "B64=ab", "export db.port"] {
            let error = resolve(invalid_key).unwrap_err();
            assert!(error.contains("Invalid key name"), "{invalid_key}: {error}");
        }
        // embedded pairs, and `.properties` keys, which are never normalized
        let resolve = resolve_env_key;
        assert_eq!(
            resolve("db_host", "a.sh", "# db_host=1").unwrap(),
            "db_host"
        );
        assert_eq!(resolve("a.b", "a.properties", "").unwrap(), "a.b");
    }

    #[test]
    fn test_key_names_for_profile_and_file() {
        assert_eq!(get_public_key_name(&None), "DOTENV_PUBLIC_KEY");
        assert_eq!(
            get_public_key_name(&Some("prod".into())),
            "DOTENV_PUBLIC_KEY_PROD"
        );
        assert_eq!(get_private_key_name(&None), "DOTENV_PRIVATE_KEY");
        assert_eq!(
            get_private_key_name(&Some("g_default".into())),
            "DOTENV_PRIVATE_KEY_G_DEFAULT"
        );

        assert_eq!(get_public_key_name_for_file(".env"), "DOTENV_PUBLIC_KEY");
        assert_eq!(
            get_public_key_name_for_file("sub/.env.test"),
            "DOTENV_PUBLIC_KEY_TEST"
        );
        assert_eq!(
            get_public_key_name_for_file("application.properties"),
            "dotenv.public.key"
        );
        assert_eq!(
            get_public_key_name_for_file("src/main/resources/application-prod.properties"),
            "dotenv.public.key.prod"
        );
        assert_eq!(get_private_key_name_for_file(".env"), "DOTENV_PRIVATE_KEY");
        assert_eq!(
            get_private_key_name_for_file("configs/.env.stage"),
            "DOTENV_PRIVATE_KEY_STAGE"
        );
        assert_eq!(
            get_private_key_name_for_file("application-prod.properties"),
            "DOTENV_PRIVATE_KEY_PROD"
        );

        // profile names are normalized: `-` and `.` become `_` (review §1.2)
        assert_eq!(
            get_public_key_name_for_file(".env.dev-us"),
            "DOTENV_PUBLIC_KEY_DEV_US"
        );
        assert_eq!(
            get_private_key_name_for_file("sub/.env.dev-us"),
            "DOTENV_PRIVATE_KEY_DEV_US"
        );
        assert_eq!(
            get_private_key_name_for_file(".env.dev.local"),
            "DOTENV_PRIVATE_KEY_DEV_LOCAL"
        );
        assert_eq!(
            public_key_names_for_file(".env.dev.local"),
            vec![
                "DOTENV_PUBLIC_KEY_DEV_LOCAL".to_string(),
                "DOTENV_PUBLIC_KEY_DEV.LOCAL".to_string()
            ]
        );
        assert_eq!(
            public_key_names_for_file(".env.prod"),
            vec!["DOTENV_PUBLIC_KEY_PROD".to_string()]
        );
        // a file written before the normalization keeps its public key header
        assert!(content_has_public_key_for_file(
            "DOTENV_PUBLIC_KEY_DEV.LOCAL=\"02ab\"\nA=1\n",
            ".env.dev.local"
        ));
        assert!(!content_has_public_key_for_file(
            "DOTENV_PUBLIC_KEY=\"02ab\"\nA=1\n",
            ".env.dev.local"
        ));
    }

    #[test]
    fn test_public_key_name_detection() {
        assert!(is_public_key_name("DOTENV_PUBLIC_KEY"));
        assert!(is_public_key_name("DOTENV_PUBLIC_KEY_PROD"));
        assert!(is_public_key_name("dotenv.public.key.prod"));
        assert!(!is_public_key_name("DOTENV_PRIVATE_KEY"));
        assert!(is_public_key_included(
            "A=1\nDOTENV_PUBLIC_KEY_DEV=\"02ab\"\n"
        ));
        assert!(is_public_key_included("dotenv.public.key=02ab\n"));
        assert!(!is_public_key_included("A=1\nB=2\n"));
    }

    #[test]
    fn test_is_valid_env_key() {
        for key in ["A", "_A", "API_TOKEN", "a1_b2"] {
            assert!(is_valid_env_key(key), "{key}");
        }
        for key in ["", "1A", "A-B", "A.B", "A B", "A=B", "ÄPI"] {
            assert!(!is_valid_env_key(key), "{key}");
        }
    }

    #[test]
    fn test_is_remote_env_file() {
        assert!(is_remote_env_file("https://example.com/.env"));
        assert!(is_remote_env_file("http://localhost:8080/.env"));
        assert!(!is_remote_env_file(".env"));
        assert!(!is_remote_env_file("/etc/https/.env"));
    }

    #[test]
    fn test_construct_env_file_header() {
        let header = construct_env_file_header(
            "DOTENV_PUBLIC_KEY_PROD",
            "02abc",
            &Some("backend".into()),
            &Some("demo".into()),
        );
        assert!(header.starts_with("# ---\n# uuid: "), "{header}");
        assert!(
            header.contains("# name: demo\n# group: backend\n# ---\n"),
            "{header}"
        );
        assert!(
            header.contains("DOTENV_PUBLIC_KEY_PROD=\"02abc\""),
            "{header}"
        );
        // default name and group, the uuid is unique
        let default_header = construct_env_file_header("DOTENV_PUBLIC_KEY", "02abc", &None, &None);
        assert!(default_header.contains("# name: project_name\n# group: group_name\n"));
        assert_ne!(
            default_header,
            construct_env_file_header("DOTENV_PUBLIC_KEY", "02abc", &None, &None)
        );
        // the header is parsed as metadata, and the public key as an entry
        let entries: HashMap<String, String> = dotenvy::from_read_iter(default_header.as_bytes())
            .map(Result::unwrap)
            .collect();
        assert_eq!(
            entries.get("DOTENV_PUBLIC_KEY").map(String::as_str),
            Some("02abc")
        );
    }

    #[test]
    fn test_list_env_files() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("sub/deeper")).unwrap();
        for name in [
            ".env",
            ".env.prod",
            ".env.keys",
            ".env.vault",
            ".env.keys.json",
            ".env.keys.aes",
            ".env.keys.json.aes",
            ".env.keys.json.lock",
            ".env.keys.json.123.tmp",
            ".env.keys.tmp",
            ".env.prod.aes",
            ".env.prod.tmp",
            ".envrc",
            "app.env",
            "sub/.env.test",
            "sub/deeper/.env.dev",
            ".git/.env",
            "node_modules/pkg/.env",
            "sub/node_modules/pkg/.env.test",
            "target/.env",
            ".venv/lib/.env",
        ] {
            if let Some(parent) = root.join(name).parent() {
                fs::create_dir_all(parent).unwrap();
            }
            fs::write(root.join(name), "A=1\n").unwrap();
        }
        let names = |max_depth: usize, profile: &Option<String>| {
            let mut names: Vec<String> = list_env_files(root, max_depth, profile)
                .iter()
                .map(|e| {
                    e.path()
                        .strip_prefix(root)
                        .unwrap()
                        .to_string_lossy()
                        .replace('\\', "/")
                })
                .collect();
            names.sort();
            names
        };
        assert_eq!(names(1, &None), vec![".env", ".env.prod"]);
        assert_eq!(
            names(32, &None),
            vec![".env", ".env.prod", "sub/.env.test", "sub/deeper/.env.dev"]
        );
        assert_eq!(names(32, &Some("test".into())), vec!["sub/.env.test"]);
        // a skipped directory is still walked when it is the root itself
        let in_node_modules: Vec<String> = list_env_files(root.join("node_modules"), 32, &None)
            .iter()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(in_node_modules, vec![".env"]);
    }

    #[test]
    fn test_content_has_key_and_export_prefix() {
        let content = "# KEY=commented\nexport API_TOKEN=1\n  PORT = 8080\nAPI_TOKEN_2=2\n";
        assert!(content_has_key(content, "API_TOKEN"));
        assert!(content_has_key(content, "PORT"));
        assert!(!content_has_key(content, "KEY"));
        assert!(!content_has_key(content, "API"));

        assert!(line_has_export_prefix(".env", "export A=1"));
        assert!(!line_has_export_prefix(".env", "A=1"));
        assert!(line_has_export_prefix("env.sh", "# export A=1"));
        assert!(!line_has_export_prefix(
            "application.properties",
            "export A=1"
        ));
    }

    #[test]
    fn test_entry_line_count() {
        let lines = ["A=\"line1", "line2", "end\"", "B=1"];
        assert_eq!(entry_line_count(".env", &lines, 0), 3);
        assert_eq!(entry_line_count(".env", &lines, 3), 1);
        // escaped quote doesn't close a double-quoted value
        let lines = [r#"A="x\""#, "y\"", "B=2"];
        assert_eq!(entry_line_count(".env", &lines, 0), 2);
        // single-quoted values don't process escapes
        let lines = [r"A='x\'", "B=2"];
        assert_eq!(entry_line_count(".env", &lines, 0), 1);
        // unclosed quote: only the line itself
        let lines = ["A=\"never closed", "B=2"];
        assert_eq!(entry_line_count(".env", &lines, 0), 1);
        // .properties continuation lines
        let lines = [r"a=1 \", r"  2 \", "  3", "b=4"];
        assert_eq!(entry_line_count("app.properties", &lines, 0), 3);
        let lines = [r"a=1 \\", "b=4"];
        assert_eq!(entry_line_count("app.properties", &lines, 0), 1);
    }

    #[test]
    fn test_split_assignment() {
        assert_eq!(split_assignment(".env", "A=1"), Some(("", "A", "1")));
        assert_eq!(
            split_assignment(".env", "  export  API_TOKEN = \"x\""),
            Some(("  export  ", "API_TOKEN", "\"x\""))
        );
        assert_eq!(split_assignment(".env", "EMPTY="), Some(("", "EMPTY", "")));
        for line in ["", "   ", "# A=1", "  # A=1", "no separator", "=value"] {
            assert_eq!(split_assignment(".env", line), None, "{line:?}");
        }
        let props = "application.properties";
        assert_eq!(split_assignment(props, "a.b=1"), Some(("", "a.b", "1")));
        assert_eq!(split_assignment(props, "a.b: 1"), Some(("", "a.b", "1")));
        assert_eq!(split_assignment(props, "a.b 1"), Some(("", "a.b", "1")));
        assert_eq!(
            split_assignment(props, "  a.b = 1"),
            Some(("  ", "a.b", "1"))
        );
        // `export` is not a prefix in .properties files
        assert_eq!(
            split_assignment(props, "export=1"),
            Some(("", "export", "1"))
        );
        assert_eq!(split_assignment(props, "! comment"), None);
    }

    #[test]
    fn test_is_encrypted_value_text() {
        assert!(is_encrypted_value_text("encrypted:abc"));
        assert!(is_encrypted_value_text("\"encrypted:abc\""));
        assert!(is_encrypted_value_text("'encrypted:abc'"));
        assert!(!is_encrypted_value_text("\"has encrypted: inside\""));
        assert!(!is_encrypted_value_text("plain"));
    }
}
