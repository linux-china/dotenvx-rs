use base64ct::{Base64, Encoding};
use std::env;
use std::path::{Path, PathBuf};

/// Base64-decode an encrypted value, tolerating ASCII whitespace.
///
/// Long `encrypted:` values can be wrapped onto multiple lines by editors or tooling.
/// The standard base64 alphabet contains no whitespace, so stripping spaces, tabs,
/// and newlines before decoding is safe and only repairs accidental line wrapping.
pub fn decode_base64_lenient(value: &str) -> Result<Vec<u8>, base64ct::Error> {
    if value.bytes().any(|b| b.is_ascii_whitespace()) {
        let cleaned: String = value.chars().filter(|c| !c.is_ascii_whitespace()).collect();
        Base64::decode_vec(&cleaned)
    } else {
        Base64::decode_vec(value)
    }
}

/// Directory of the global dotenvx store: `$DOTENVX_DIR` if set, otherwise `$HOME/.dotenvx`.
/// `None` when `DOTENVX_DIR` is unset and the home directory can't be determined (review §2.1).
///
/// A blank `DOTENVX_DIR` counts as unset: as a path it is the current directory, and the private
/// keys would be written into the project.
pub fn try_get_dotenvx_home() -> Option<PathBuf> {
    match env::var("DOTENVX_DIR") {
        Ok(dotenvx_dir) if !dotenvx_dir.trim().is_empty() => Some(PathBuf::from(dotenvx_dir)),
        _ => dirs::home_dir().map(|home| home.join(".dotenvx")),
    }
}

/// Directory of the global dotenvx store: `$DOTENVX_DIR` if set, otherwise `$HOME/.dotenvx`.
///
/// # Panics
/// When `DOTENVX_DIR` is unset and the home directory can't be determined, use
/// [`try_get_dotenvx_home`] to handle that case.
pub fn get_dotenvx_home() -> PathBuf {
    try_get_dotenvx_home()
        .expect("the home directory is unknown, set DOTENVX_DIR to the dotenvx store directory")
}

/// Profile name from the first of `NODE_ENV`, `RUN_ENV`, `APP_ENV`, `SPRING_PROFILES_ACTIVE`,
/// `MISE_ENV`, `STELA_ENV` and `SECRETSPEC_PROFILE` that names one.
///
/// A comma-separated value (`dev,prod`) gives its first non-blank item, trimmed; a variable with
/// no such item (`""`, `" "`, `","`) is skipped, so `.env.` is never asked for (review §2.2).
pub fn get_profile_name_from_env() -> Option<String> {
    profile_name_from_env_lookup(|name| env::var(name).ok())
}

pub(crate) fn profile_name_from_env_lookup(
    lookup: impl Fn(&str) -> Option<String>,
) -> Option<String> {
    const ENV_VARS: [&str; 7] = [
        "NODE_ENV",
        "RUN_ENV",
        "APP_ENV",
        "SPRING_PROFILES_ACTIVE",
        "MISE_ENV",
        "STELA_ENV",
        "SECRETSPEC_PROFILE",
    ];
    ENV_VARS.iter().find_map(|var| {
        let value = lookup(var)?;
        value
            .split(',')
            .map(str::trim)
            .find(|s| !s.is_empty())
            .map(str::to_string)
    })
}

/// File names that start with `.env.` but are not env files of a profile (review §3.5).
const NON_PROFILE_ENV_FILES: [&str; 3] = ["keys", "example", "vault"];

/// Profile of an env file from its name: `.env.{profile}` or `application-{profile}.properties`.
///
/// `.env`, `application.properties`, other `*.properties` files (`my-app.properties`) and the
/// non-profile files `.env.keys`, `.env.example` and `.env.vault` give `None`.
pub fn get_profile_name_from_file(env_file: &str) -> Option<String> {
    let env_file_name = env_file.rsplit(['/', '\\']).next().unwrap_or(env_file);
    let profile_name = if let Some(profile_name) = env_file_name.strip_prefix(".env.") {
        if NON_PROFILE_ENV_FILES.contains(&profile_name) {
            return None;
        }
        profile_name
    } else {
        env_file_name
            .strip_prefix("application-")?
            .strip_suffix(".properties")?
    };
    if profile_name.is_empty() {
        None
    } else {
        Some(profile_name.to_string())
    }
}

pub fn find_dotenv_keys_file() -> Option<PathBuf> {
    // the current directory may have been removed: no `.env.keys` then, never a panic (review §2.1)
    let current_dir = env::current_dir().ok()?;
    find_dotenv_keys_file_by_path(&current_dir)
}

/// The first `.env.keys` file from `dir` upward. Only regular files count: a directory with that
/// name is skipped, reading it would fail forever (review §1.1).
pub fn find_dotenv_keys_file_by_path(dir: &Path) -> Option<PathBuf> {
    if dir.join(".env.keys").is_file() {
        return Some(dir.join(".env.keys"));
    } else if let Some(parent) = dir.parent() {
        return find_dotenv_keys_file_by_path(parent);
    }
    None
}

/// The first `env_file_name` file from `dir` upward. Only regular files count: projects may use a
/// `.env/` directory, which must not be read as an env file (review §1.1).
pub fn find_env_file_path(dir: &Path, env_file_name: &str) -> Option<PathBuf> {
    if dir.join(env_file_name).is_file() {
        return Some(dir.join(env_file_name));
    } else if let Some(parent) = dir.parent() {
        return find_env_file_path(parent, env_file_name);
    }
    None
}

/// File name of the private keys file next to the env files.
pub const KEYS_FILE_NAME: &str = ".env.keys";

/// Profile part of a key name: upper case, and every character other than `A-Z`, `0-9` and `_`
/// replaced by `_`, so `dev-us` gives `DEV_US` and `dev.local` gives `DEV_LOCAL` (review §1.2).
/// The key name is then valid in `.env.keys` (dotenvy rejects `-`) and as a shell variable.
pub fn normalize_profile_name(profile_name: &str) -> String {
    profile_name
        .to_uppercase()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

/// `{prefix}` or `{prefix}_{PROFILE}` with the profile normalized by [`normalize_profile_name`].
pub fn profile_key_name(prefix: &str, profile_name: &Option<String>) -> String {
    match profile_name {
        Some(name) => format!("{prefix}_{}", normalize_profile_name(name)),
        None => prefix.to_string(),
    }
}

/// The key name written before profile names were normalized (`DOTENV_PRIVATE_KEY_DEV.LOCAL`),
/// `None` if it is the same as the current name. Still read, so existing files keep working.
pub fn legacy_profile_key_name(prefix: &str, profile_name: &Option<String>) -> Option<String> {
    let name = profile_name.as_ref()?;
    let legacy = format!("{prefix}_{}", name.to_uppercase());
    (legacy != profile_key_name(prefix, profile_name)).then_some(legacy)
}

/// Name of the private key for the profile: `DOTENV_PRIVATE_KEY` or `DOTENV_PRIVATE_KEY_{PROFILE}`.
pub fn get_private_key_name(profile_name: &Option<String>) -> String {
    profile_key_name("DOTENV_PRIVATE_KEY", profile_name)
}

/// Names to look the private key up by: the current name first, then the legacy one if it differs.
pub fn private_key_names(profile_name: &Option<String>) -> Vec<String> {
    let mut names = vec![get_private_key_name(profile_name)];
    names.extend(legacy_profile_key_name("DOTENV_PRIVATE_KEY", profile_name));
    names
}

/// Normalize a private key value: strip the optional `{...}` suffix and the surrounding whitespace
/// (a trailing `\n` is common in CI secrets and docker env-files, review B4).
pub fn trim_private_key(private_key_hex: String) -> String {
    let key = match private_key_hex.find('{') {
        Some(pos) => &private_key_hex[..pos],
        None => private_key_hex.as_str(),
    };
    let key = key.trim();
    if key.len() == private_key_hex.len() {
        private_key_hex
    } else {
        key.to_string()
    }
}

/// Compressed public key (hex) of the private key, `None` if the private key is invalid.
pub fn public_key_of_private_key(private_key_hex: &str) -> Option<String> {
    let sk_bytes = hex::decode(private_key_hex.trim()).ok()?;
    let sk = ecies::SecretKey::parse_slice(&sk_bytes).ok()?;
    Some(hex::encode(
        ecies::PublicKey::from_secret_key(&sk).serialize_compressed(),
    ))
}

/// Global profiles start with `g_` and keep their `.env.keys` in `$HOME`.
pub fn is_global_profile(profile_name: &Option<String>) -> bool {
    profile_name.as_deref().is_some_and(|p| p.starts_with("g_"))
}

/// `.env.keys` for the profile without an env file: `$HOME/.env.keys` for global (`g_`) profiles,
/// otherwise the first one found from cwd upward.
pub fn get_dotenv_keys_file_path(profile_name: &Option<String>) -> Option<PathBuf> {
    if is_global_profile(profile_name) {
        dirs::home_dir().map(|home| home.join(KEYS_FILE_NAME))
    } else {
        find_dotenv_keys_file()
    }
}

/// `.env.keys` files to search for `env_file`: the one next to (or above) the file first,
/// then the one for the profile (cwd upward, or `$HOME/.env.keys` for `g_` profiles).
pub fn dotenv_keys_files_for_env_file(
    env_file: &Path,
    profile_name: &Option<String>,
) -> Vec<PathBuf> {
    let mut files: Vec<PathBuf> = Vec::new();
    if let Some(file_dir) = env_file.parent()
        && let Ok(file_dir) = std::fs::canonicalize(if file_dir.as_os_str().is_empty() {
            Path::new(".")
        } else {
            file_dir
        })
        && let Some(keys_file) = find_dotenv_keys_file_by_path(&file_dir)
    {
        files.push(keys_file);
    }
    if let Some(keys_file) = get_dotenv_keys_file_path(profile_name)
        && !files
            .iter()
            .any(|f| std::fs::canonicalize(&keys_file).is_ok_and(|k| &k == f))
    {
        files.push(keys_file);
    }
    files
}

/// Value of `key_name` in a `.env.keys` file: the last one when the name occurs more than once,
/// as when the file is loaded (review §2.4). A missing or unreadable file yields `None`, so the
/// lookup goes on with the next source. A line that does not parse is skipped, never hides the keys
/// after it (review §1.2).
pub fn read_private_key_from_keys_file(keys_file: &Path, key_name: &str) -> Option<String> {
    read_private_keys_from_keys_file(keys_file, key_name)
        .into_iter()
        .next()
}

/// All values of `key_name` in a `.env.keys` file, the last one first: a file merged by hand may
/// hold an old key before the one that matches, each is a candidate to check against the public
/// key (review §2.4). Same reading rules as [`read_private_key_from_keys_file`].
pub fn read_private_keys_from_keys_file(keys_file: &Path, key_name: &str) -> Vec<String> {
    let Ok(entries) = dotenvy::from_path_iter(keys_file) else {
        return Vec::new();
    };
    let mut values = Vec::new();
    for entry in entries {
        match entry {
            Ok((key, value)) if key == key_name => {
                values.push(value.trim().trim_matches('"').to_owned())
            }
            Ok(_) => {}
            // an I/O error would repeat forever: stop reading
            Err(dotenvy::Error::Io(_)) => break,
            Err(_) => {}
        }
    }
    values.reverse();
    values
}

/// The global key store `$DOTENVX_DIR/.env.keys.json` (default `$HOME/.dotenvx/.env.keys.json`),
/// `None` when the home directory is unknown (review §2.1).
pub fn global_key_store_path() -> Option<PathBuf> {
    try_get_dotenvx_home().map(|home| home.join(".env.keys.json"))
}

/// File name of the key store at the root of a USB volume, the same on macOS and Linux.
const USB_KEY_STORE_FILE_NAME: &str = ".dotenv.keys.json";

/// Key store on a USB disk, used as a read-only fallback of the global key store.
#[cfg(target_os = "macos")]
fn find_key_store_from_usb_disk() -> Option<PathBuf> {
    let key_store_path = PathBuf::from("/Volumes/Dotenvx").join(USB_KEY_STORE_FILE_NAME);
    key_store_path.exists().then_some(key_store_path)
}

/// Key store on a USB disk (Linux): `<mount point>/.dotenv.keys.json` (or the legacy
/// `<mount point>/.dotenv/.env.keys.json`) on a volume whose device is a USB device, i.e. one
/// listed under `/dev/disk/by-id/usb-*`. A plain `/dev/sd*` device is not enough, internal SATA/SCSI
/// disks are `/dev/sd*` too (review S9).
#[cfg(target_os = "linux")]
fn find_key_store_from_usb_disk() -> Option<PathBuf> {
    let usb_devices: std::collections::HashSet<PathBuf> = std::fs::read_dir("/dev/disk/by-id")
        .ok()?
        .flatten()
        .filter(|entry| entry.file_name().to_string_lossy().starts_with("usb-"))
        .filter_map(|entry| std::fs::canonicalize(entry.path()).ok())
        .collect();
    if usb_devices.is_empty() {
        return None;
    }
    let mounts = std::fs::read_to_string("/proc/mounts").ok()?;
    parse_proc_mounts(&mounts)
        .into_iter()
        .filter(|(device, _)| {
            std::fs::canonicalize(device).is_ok_and(|device| usb_devices.contains(&device))
        })
        .flat_map(|(_, mount_point)| {
            let mount_point = PathBuf::from(mount_point);
            [
                mount_point.join(USB_KEY_STORE_FILE_NAME),
                mount_point.join(".dotenv").join(".env.keys.json"),
            ]
        })
        .find(|file| file.is_file())
}

/// `(device, mount point)` pairs of `/proc/mounts`, with the octal escapes (`\040` for a space,
/// `\011`, `\012`, `\134`) decoded.
#[cfg(any(target_os = "linux", test))]
fn parse_proc_mounts(content: &str) -> Vec<(String, String)> {
    content
        .lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            let device = fields.next()?;
            let mount_point = fields.next()?;
            Some((
                unescape_mount_field(device),
                unescape_mount_field(mount_point),
            ))
        })
        .collect()
}

#[cfg(any(target_os = "linux", test))]
fn unescape_mount_field(field: &str) -> String {
    let bytes = field.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\'
            && i + 3 < bytes.len()
            && bytes[i + 1..i + 4]
                .iter()
                .all(|b| (b'0'..=b'7').contains(b))
        {
            let value = (bytes[i + 1] - b'0') as u32 * 64
                + (bytes[i + 2] - b'0') as u32 * 8
                + (bytes[i + 3] - b'0') as u32;
            if let Ok(byte) = u8::try_from(value) {
                out.push(byte);
                i += 4;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn find_key_store_from_usb_disk() -> Option<PathBuf> {
    None
}

/// Private key of `public_key` in key store json. The format is decided by the top-level `version`
/// field: `{"version", "metadata", "keys": {pk: KeyPair}}`, or the legacy `{pk: KeyPair}` map.
pub fn find_private_key_in_key_store_json(json_text: &str, public_key: &str) -> Option<String> {
    let json_value: serde_json::Value = serde_json::from_str(json_text).ok()?;
    let store = json_value.as_object()?;
    let keys = if store.contains_key("version") {
        store.get("keys")?.as_object()?
    } else {
        store
    };
    keys.get(public_key)?
        .get("private_key")?
        .as_str()
        .map(|private_key| trim_private_key(private_key.to_owned()))
}

/// Find the private key of `public_key` in the global key store, then in the key store on a USB disk.
pub fn find_private_key_in_global_store(public_key: &str) -> Option<String> {
    [global_key_store_path(), find_key_store_from_usb_disk()]
        .into_iter()
        .flatten()
        .filter_map(|path| std::fs::read_to_string(path).ok())
        .find_map(|json_text| find_private_key_in_key_store_json(&json_text, public_key))
}

/// Find the private key, shared by the CLI and the library (`run`, shims). Lookup order:
/// 1. `DOTENV_PRIVATE_KEY_{PROFILE}` environment variable
/// 2. `.env.keys`: the one next to (or above) `env_file` first, then the one from cwd upward
///    (`$HOME/.env.keys` for `g_` profiles)
/// 3. the global key store (`.env.keys.json`, then the USB disk)
/// 4. `DOTENV_PRIVATE_KEY` environment variable as the last resort for profiles
///
/// With `public_key`, every candidate is verified against it and a mismatched key is skipped.
/// Without `public_key`, only 1 and 2 are checked and the first valid candidate is returned: it cannot be
/// verified, so it may belong to another project.
pub fn find_private_key(
    public_key: Option<&str>,
    profile_name: &Option<String>,
    env_file: Option<&Path>,
) -> Result<String, String> {
    find_private_key_with_env(public_key, profile_name, env_file, |name| {
        env::var(name).ok()
    })
}

/// Same as [`find_private_key`], but the `DOTENV_PRIVATE_KEY*` environment variables are read through
/// `env_lookup` instead of the process environment, so tests can inject them without `env::set_var`
/// (which is UB with tests running in parallel threads, review §5.3).
pub fn find_private_key_with_env(
    public_key: Option<&str>,
    profile_name: &Option<String>,
    env_file: Option<&Path>,
    env_lookup: impl Fn(&str) -> Option<String>,
) -> Result<String, String> {
    let env_key_name = get_private_key_name(profile_name);
    let key_names = private_key_names(profile_name);
    let mut candidates: Vec<String> = Vec::new();
    for key_name in &key_names {
        if let Some(private_key) = env_lookup(key_name) {
            candidates.push(private_key);
        }
    }
    let keys_files = match env_file {
        Some(env_file) => dotenv_keys_files_for_env_file(env_file, profile_name),
        None => get_dotenv_keys_file_path(profile_name)
            .into_iter()
            .collect(),
    };
    for keys_file in keys_files {
        for key_name in &key_names {
            candidates.extend(read_private_keys_from_keys_file(&keys_file, key_name));
        }
    }
    let Some(public_key) = public_key else {
        // nothing to verify against: at least skip the candidates that are not a valid private key (review #12)
        return candidates
            .into_iter()
            .map(trim_private_key)
            .find(|private_key| public_key_of_private_key(private_key).is_some())
            .ok_or_else(|| format!("Private key not found: {env_key_name}"));
    };
    if let Some(private_key) = find_private_key_in_global_store(public_key) {
        candidates.push(private_key);
    }
    if env_key_name != "DOTENV_PRIVATE_KEY"
        && let Some(private_key) = env_lookup("DOTENV_PRIVATE_KEY")
    {
        candidates.push(private_key);
    }
    candidates
        .into_iter()
        .map(trim_private_key)
        .find(|private_key| public_key_of_private_key(private_key).as_deref() == Some(public_key))
        .ok_or_else(|| {
            let target = env_file
                .map(|f| format!(" of {}", f.display()))
                .unwrap_or_default();
            format!(
                "Private key not found for public key {public_key}{target}: checked ${env_key_name}, .env.keys and the global key store"
            )
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_proc_mounts_unescapes_fields() {
        let content = "/dev/sdb1 /media/me/My\\040Disk vfat rw 0 0\n\
                       /dev/sda2 / ext4 rw 0 0\n\
                       tab\\011dev /a\\134b x rw 0 0\n\
                       short\n\
                       /dev/x /trailing\\04 x rw 0 0\n";
        assert_eq!(
            parse_proc_mounts(content),
            vec![
                ("/dev/sdb1".to_owned(), "/media/me/My Disk".to_owned()),
                ("/dev/sda2".to_owned(), "/".to_owned()),
                ("tab\tdev".to_owned(), "/a\\b".to_owned()),
                ("/dev/x".to_owned(), "/trailing\\04".to_owned()),
            ]
        );
    }

    #[test]
    fn test_profile_name_from_env_lookup() {
        let cases: [(&str, Option<&str>); 9] = [
            ("dev", Some("dev")),
            ("dev,prod", Some("dev")),
            (",dev", Some("dev")),
            ("dev, prod", Some("dev")),
            (" dev", Some("dev")),
            (" , prod ", Some("prod")),
            (" ", None),
            (",", None),
            ("", None),
        ];
        for (value, expected) in cases {
            let only_spring =
                |name: &str| (name == "SPRING_PROFILES_ACTIVE").then(|| value.to_string());
            assert_eq!(
                profile_name_from_env_lookup(only_spring).as_deref(),
                expected,
                "SPRING_PROFILES_ACTIVE={value:?}"
            );
            // a blank value falls through to the next variable
            let with_later = |name: &str| match name {
                "SPRING_PROFILES_ACTIVE" => Some(value.to_string()),
                "MISE_ENV" => Some("test".to_string()),
                _ => None,
            };
            assert_eq!(
                profile_name_from_env_lookup(with_later).as_deref(),
                Some(expected.unwrap_or("test")),
                "SPRING_PROFILES_ACTIVE={value:?}, MISE_ENV=test"
            );
        }
        // earlier variables win
        let both = |name: &str| match name {
            "NODE_ENV" => Some("node".to_string()),
            "SPRING_PROFILES_ACTIVE" => Some("spring".to_string()),
            _ => None,
        };
        assert_eq!(profile_name_from_env_lookup(both).as_deref(), Some("node"));
    }

    #[test]
    fn test_find_private_key_in_key_store_json() {
        let pk = "02aa";
        // new format, decided by the top-level `version`
        let new_format = r#"{"version":"0.1.0","metadata":{},"keys":{"02aa":{"public_key":"02aa","private_key":"sk1"}}}"#;
        assert_eq!(
            find_private_key_in_key_store_json(new_format, pk).as_deref(),
            Some("sk1")
        );
        // legacy format whose comment contains "version" is still the legacy format
        let legacy =
            r#"{"02aa":{"public_key":"02aa","private_key":"sk2{x}","comment":"\"version\""}}"#;
        assert_eq!(
            find_private_key_in_key_store_json(legacy, pk).as_deref(),
            Some("sk2")
        );
        assert_eq!(find_private_key_in_key_store_json(legacy, "02bb"), None);
        assert_eq!(find_private_key_in_key_store_json("not json", pk), None);
    }

    #[test]
    fn test_find_private_key_next_to_env_file() {
        let (sk, pk) = ecies::utils::generate_keypair();
        let sk_hex = hex::encode(sk.serialize());
        let pk_hex = hex::encode(pk.serialize_compressed());
        let dir = env::temp_dir().join(format!("dotenvx_common_lookup_{}", uuid::Uuid::now_v7()));
        let sub = dir.join("sub");
        std::fs::create_dir_all(&sub).unwrap();
        // a profile unique to this test, so no environment variable or cwd `.env.keys` can match
        let profile = Some(format!("t{}", uuid::Uuid::now_v7().simple()));
        let key_name = get_private_key_name(&profile);
        let env_file = sub.join(".env");
        std::fs::write(
            &env_file,
            format!(
                "DOTENV_PUBLIC_KEY={pk_hex}
"
            ),
        )
        .unwrap();
        // an unreadable `.env.keys` (a directory) is skipped instead of aborting the lookup
        std::fs::create_dir(sub.join(KEYS_FILE_NAME)).unwrap();
        assert!(find_private_key(Some(&pk_hex), &profile, Some(&env_file)).is_err());
        std::fs::remove_dir(sub.join(KEYS_FILE_NAME)).unwrap();
        std::fs::write(
            sub.join(KEYS_FILE_NAME),
            format!("{key_name}=\"{sk_hex}\"\n"),
        )
        .unwrap();
        assert_eq!(
            find_private_key(Some(&pk_hex), &profile, Some(&env_file)).unwrap(),
            sk_hex
        );
        // a mismatched public key is rejected
        let (_, other_pk) = ecies::utils::generate_keypair();
        let other_pk_hex = hex::encode(other_pk.serialize_compressed());
        let err = find_private_key(Some(&other_pk_hex), &profile, Some(&env_file)).unwrap_err();
        assert!(err.contains(&other_pk_hex), "{err}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn test_find_private_key_without_public_key_skips_invalid() {
        let (sk, _) = ecies::utils::generate_keypair();
        let sk_hex = hex::encode(sk.serialize());
        let dir = env::temp_dir().join(format!("dotenvx_common_nopk_{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        let profile = Some(format!("t{}", uuid::Uuid::now_v7().simple()));
        let key_name = get_private_key_name(&profile);
        let env_file = dir.join(".env");
        std::fs::write(&env_file, "A=1\n").unwrap();
        // only an invalid candidate: not returned
        std::fs::write(
            dir.join(KEYS_FILE_NAME),
            format!("{key_name}=\"not-a-key\"\n"),
        )
        .unwrap();
        assert!(find_private_key(None, &profile, Some(&env_file)).is_err());
        std::fs::write(
            dir.join(KEYS_FILE_NAME),
            format!("{key_name}=\"{sk_hex}\"\n"),
        )
        .unwrap();
        assert_eq!(
            find_private_key(None, &profile, Some(&env_file)).unwrap(),
            sk_hex
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn test_decode_base64_lenient() {
        let raw = b"the quick brown fox jumps over the lazy dog 0123456789";
        let encoded = Base64::encode_string(raw);
        // clean input decodes as usual
        assert_eq!(decode_base64_lenient(&encoded).unwrap(), raw);
        // editor-wrapped input with newlines, CR and spaces still decodes
        let mid = encoded.len() / 2;
        let wrapped = format!("{}\n  {}\r\n", &encoded[..mid], &encoded[mid..]);
        assert_eq!(decode_base64_lenient(&wrapped).unwrap(), raw);
    }

    #[test]
    fn test_profile_key_names_are_normalized() {
        assert_eq!(normalize_profile_name("dev-us"), "DEV_US");
        assert_eq!(normalize_profile_name("dev.local"), "DEV_LOCAL");
        assert_eq!(normalize_profile_name("g_default"), "G_DEFAULT");
        assert_eq!(normalize_profile_name("prod2"), "PROD2");
        assert_eq!(
            get_private_key_name(&Some("dev-us".into())),
            "DOTENV_PRIVATE_KEY_DEV_US"
        );
        assert_eq!(
            private_key_names(&Some("dev.local".into())),
            vec![
                "DOTENV_PRIVATE_KEY_DEV_LOCAL".to_string(),
                "DOTENV_PRIVATE_KEY_DEV.LOCAL".to_string()
            ]
        );
        // nothing to fall back to when the name needs no normalization
        assert_eq!(
            private_key_names(&Some("prod".into())),
            vec!["DOTENV_PRIVATE_KEY_PROD".to_string()]
        );
        assert_eq!(
            private_key_names(&None),
            vec!["DOTENV_PRIVATE_KEY".to_string()]
        );
    }

    #[test]
    fn test_read_private_key_skips_bad_lines() {
        let dir = env::temp_dir().join(format!("dotenvx_common_bad_line_{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        let keys_file = dir.join(KEYS_FILE_NAME);
        // `DEV-US` is rejected by dotenvy: the keys after it must still be found (review §1.2)
        std::fs::write(
            &keys_file,
            "# comment\nDOTENV_PRIVATE_KEY_DEV-US=\"k1\"\nDOTENV_PRIVATE_KEY=\"k2\"\nDOTENV_PRIVATE_KEY_DEV.LOCAL=\"k3\"\n",
        )
        .unwrap();
        assert_eq!(
            read_private_key_from_keys_file(&keys_file, "DOTENV_PRIVATE_KEY").as_deref(),
            Some("k2")
        );
        assert_eq!(
            read_private_key_from_keys_file(&keys_file, "DOTENV_PRIVATE_KEY_DEV.LOCAL").as_deref(),
            Some("k3")
        );
        assert_eq!(
            read_private_key_from_keys_file(&keys_file, "DOTENV_PRIVATE_KEY_PROD"),
            None
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    /// review §2.4: every value of a repeated name is a candidate, the last one first
    #[test]
    fn test_repeated_private_key_names() {
        let (sk, pk) = ecies::utils::generate_keypair();
        let sk_hex = hex::encode(sk.serialize());
        let pk_hex = hex::encode(pk.serialize_compressed());
        let stale_key = "1".repeat(64);
        let profile = Some(format!("t{}", uuid::Uuid::now_v7().simple()));
        let key_name = get_private_key_name(&profile);
        for (first, second) in [(&stale_key, &sk_hex), (&sk_hex, &stale_key)] {
            let dir = tempfile::tempdir().unwrap();
            let keys_file = dir.path().join(KEYS_FILE_NAME);
            let env_file = dir
                .path()
                .join(format!(".env.{}", profile.as_ref().unwrap()));
            std::fs::write(&env_file, "A=1\n").unwrap();
            std::fs::write(
                &keys_file,
                format!("{key_name}=\"{first}\"\n{key_name}=\"{second}\"\n"),
            )
            .unwrap();
            assert_eq!(
                read_private_keys_from_keys_file(&keys_file, &key_name),
                vec![second.clone(), first.clone()]
            );
            // a single value is the last one, as when the file is loaded
            assert_eq!(
                read_private_key_from_keys_file(&keys_file, &key_name).as_ref(),
                Some(second)
            );
            assert_eq!(
                find_private_key(Some(&pk_hex), &profile, Some(&env_file)).unwrap(),
                sk_hex
            );
        }
    }

    #[test]
    fn test_find_private_key_by_legacy_name() {
        let (sk, pk) = ecies::utils::generate_keypair();
        let sk_hex = hex::encode(sk.serialize());
        let pk_hex = hex::encode(pk.serialize_compressed());
        let dir = env::temp_dir().join(format!("dotenvx_common_legacy_{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        // `.local` makes the legacy name differ, the unique part keeps env vars from matching
        let profile = Some(format!("t{}.local", uuid::Uuid::now_v7().simple()));
        let legacy_name = private_key_names(&profile).pop().unwrap();
        assert!(legacy_name.ends_with(".LOCAL"));
        let env_file = dir.join(format!(".env.{}", profile.as_ref().unwrap()));
        std::fs::write(&env_file, "A=1\n").unwrap();
        std::fs::write(
            dir.join(KEYS_FILE_NAME),
            format!("{legacy_name}=\"{sk_hex}\"\n"),
        )
        .unwrap();
        assert_eq!(
            find_private_key(Some(&pk_hex), &profile, Some(&env_file)).unwrap(),
            sk_hex
        );
        std::fs::remove_dir_all(&dir).ok();
    }
}
