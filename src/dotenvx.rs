use crate::common::{find_env_file_path, get_profile_name_from_env, get_profile_name_from_file};
use base64ct::{Base64, Encoding};
use env::set_var;
use std::collections::HashMap;
use std::env;
use std::fs::File;
use std::io::{self, ErrorKind, Read};
use std::path::{Path, PathBuf};

/// load/decrypt .env file recursively from current directory to root directory
/// if profile name detected in environment, such as `NODE_ENV`, `RUN_ENV`, `APP_ENV` is set in env, it will load .env.{profile} file,
/// falling back to .env when no .env.{profile} file is found
pub fn dotenv() -> dotenvy::Result<()> {
    if let Some(path) = find_dotenv_file()? {
        return from_path_with_dotenvx(&path, true);
    }
    Ok(())
}

/// load/decrypt .env file recursively from current directory to root directory as a HashMap
pub fn dotenv_entries() -> dotenvy::Result<HashMap<String, String>> {
    let mut entries = HashMap::new();
    if let Some(path) = find_dotenv_file()? {
        // propagate the read/decrypt error: an empty map means "no variables", not "failed" (review #9)
        entries.extend(from_path_iter(path)?);
    }
    Ok(entries)
}

/// Same as [`dotenv`]: find .env (or .env.{profile}) from current directory to root directory.
///
/// **Not** like `dotenvy::dotenv_override`: this library always overrides existing environment
/// variables (see the crate docs), so [`dotenv`] already overrides, and this function only exists
/// for source compatibility with dotenvy.
pub fn dotenv_override() -> dotenvy::Result<()> {
    dotenv()
}

/// find .env (or .env.{profile}) from current directory to root directory, like [`dotenv`],
/// and return its decrypted entries without touching the process environment.
///
/// The keys are looked up for the file that is read, so the public key, the profile and the
/// private key all belong to the same file (review §3.1).
/// Unlike [`dotenv_entries`], and like `dotenvy::dotenv_iter`, a missing file is an
/// `Io(NotFound)` error.
pub fn dotenv_iter() -> dotenvy::Result<Vec<(String, String)>> {
    match find_dotenv_file()? {
        Some(path) => from_path_iter(path),
        None => Err(dotenvy::Error::Io(io::Error::from(ErrorKind::NotFound))),
    }
}

/// the .env file [`dotenv`] loads: `.env.{profile}` when a profile is set in the environment
/// and that file exists, otherwise `.env`, searched from the current directory up to the root directory
fn find_dotenv_file() -> dotenvy::Result<Option<PathBuf>> {
    let dir = env::current_dir().map_err(dotenvy::Error::Io)?;
    Ok(find_dotenv_file_from(
        &dir,
        get_profile_name_from_env().as_deref(),
    ))
}

/// `.env.{profile}` when a profile is given and that file exists in `dir` or above, otherwise
/// `.env`: a profile inferred from `NODE_ENV` etc. without its file must not load nothing (review §2.6).
fn find_dotenv_file_from(dir: &Path, profile_name: Option<&str>) -> Option<PathBuf> {
    profile_name
        .and_then(|name| find_env_file_path(dir, &format!(".env.{name}")))
        .or_else(|| find_env_file_path(dir, ".env"))
}

/// Load/decrypt `env_file` from the given path into the process environment.
///
/// Existing environment variables are overridden, like `dotenvy::from_path_override`.
/// Like `dotenvy::from_path`, a missing file is an `Io(NotFound)` error (review §2.12);
/// the path is used as is, parent directories are not searched.
pub fn from_path<P: AsRef<Path>>(env_file: P) -> dotenvy::Result<()> {
    from_path_with_dotenvx(&env_file, true)
}

/// Same as [`from_path`].
///
/// **Not** like `dotenvy::from_path`/`dotenvy::from_path_override`: this library always overrides
/// existing environment variables, so [`from_path`] already overrides, and this function only
/// exists for source compatibility with dotenvy.
pub fn from_path_override<P: AsRef<Path>>(env_file: P) -> dotenvy::Result<()> {
    from_path_with_dotenvx(&env_file, true)
}

/// Decrypted entries of `env_file`, without touching the process environment.
///
/// `$VAR` / `${VAR}` are expanded like dotenvy does, and a reference to an encrypted value
/// expands to its plaintext (review §1.1).
pub fn from_path_iter<P: AsRef<Path>>(env_file: P) -> dotenvy::Result<Vec<(String, String)>> {
    load_file_entries(env_file.as_ref())
}

/// Decrypted entries of the file at `env_file`, see [`decrypt_entries`]. The keys are looked up
/// for this file: its public key, its profile and the `.env.keys` next to (or above) it.
fn load_file_entries(env_file: &Path) -> dotenvy::Result<Vec<(String, String)>> {
    let content = read_content(File::open(env_file).map_err(dotenvy::Error::Io)?)?;
    let public_key = get_public_key_from_content(&content);
    decrypt_entries(
        &content,
        &public_key,
        |name| env::var(name).ok(),
        || {
            let profile_name = profile_name_of_path(env_file);
            private_key_for_file(&public_key, &profile_name, env_file)
        },
    )
}

/// The content of a dotenv file, without a leading UTF-8 BOM (dotenvy skips it too)
fn read_content<R: Read>(mut reader: R) -> dotenvy::Result<String> {
    let mut content = String::new();
    reader
        .read_to_string(&mut content)
        .map_err(dotenvy::Error::Io)?;
    Ok(match content.strip_prefix('\u{feff}') {
        Some(rest) => rest.to_owned(),
        None => content,
    })
}

/// Parse `content` and decrypt its encrypted values, then expand `$VAR` / `${VAR}` with
/// dotenvy's rules (the environment through `env_lookup` first, then the entries above).
///
/// Values are decrypted **before** they are referenced, so `URL=https://u:${SECRET}@host`
/// gets the plaintext of an encrypted `SECRET`, never `encrypted:...` (review §1.1).
/// A decrypted literal is used as is: its own `$` are not expanded (`pa$$word` stays). A
/// decrypted template, the encryption of a value with `$VAR` references, is expanded like the
/// plain value was, see [`crate::raw_env::TEMPLATE_PREFIX`] (review §2.2).
///
/// `private_key` is only called when there is an encrypted value: a plain file needs no key
/// (review §1.4, #12), and it is called at most once.
fn decrypt_entries(
    content: &str,
    public_key: &Option<String>,
    env_lookup: impl Fn(&str) -> Option<String>,
    private_key: impl FnOnce() -> Result<String, String>,
) -> dotenvy::Result<Vec<(String, String)>> {
    let mut find_private_key = Some(private_key);
    let mut private_key: Option<Result<String, String>> = None;
    crate::raw_env::parse_expanded(content.as_bytes(), env_lookup, |_, raw_value| {
        if !raw_value.starts_with("encrypted:") {
            return Ok(None);
        }
        let private_key = private_key.get_or_insert_with(|| match find_private_key.take() {
            Some(find) => find(),
            None => Err("private key not found".to_owned()),
        });
        check_and_decrypt(private_key, public_key, raw_value.to_owned()).map(Some)
    })
}

/// The public key declared in `content`, from the raw entries (a public key has no `$`)
fn get_public_key_from_content(content: &str) -> Option<String> {
    // stop at the first error: the error itself is reported by the full parse
    let entries = crate::raw_env::from_read_iter(content.as_bytes())
        .map_while(Result::ok)
        .collect::<Vec<_>>();
    get_public_key_from_entries(&entries)
}

/// Load/decrypt `filename` into the process environment and return its path.
///
/// Existing environment variables are overridden. A missing file is an `Io(NotFound)` error;
/// unlike `dotenvy::from_filename`, parent directories are not searched.
pub fn from_filename<P: AsRef<Path>>(filename: P) -> dotenvy::Result<PathBuf> {
    let path = filename.as_ref().to_path_buf();
    if !path.exists() {
        return Err(dotenvy::Error::Io(std::io::Error::from(
            ErrorKind::NotFound,
        )));
    }
    from_path_with_dotenvx(&path, true)?;
    Ok(path)
}

/// Same as [`from_filename`].
///
/// **Not** like `dotenvy::from_filename`/`dotenvy::from_filename_override`: this library always
/// overrides existing environment variables, so [`from_filename`] already overrides, and this
/// function only exists for source compatibility with dotenvy.
pub fn from_filename_override<P: AsRef<Path>>(filename: P) -> dotenvy::Result<PathBuf> {
    let path = filename.as_ref().to_path_buf();
    if !path.exists() {
        return Err(dotenvy::Error::Io(std::io::Error::from(
            ErrorKind::NotFound,
        )));
    }
    from_path_with_dotenvx(&path, true)?;
    Ok(path)
}

/// Decrypted entries of `filename`, without touching the process environment.
///
/// Like `dotenvy::from_filename_iter`, `filename` is searched from the current directory up to
/// the root directory, and a missing file is an `Io(NotFound)` error. The file found is then
/// read with [`from_path_iter`], so its public key, its profile and the `.env.keys` next to (or
/// above) **that** file are used, not the ones of the current directory (review §2.5).
///
/// **Not** like [`from_filename`]/[`from_filename_override`], which load into the environment
/// and use the path as is: only this iterator searches parent directories, for compatibility
/// with dotenvy. Use [`from_path_iter`] to read exactly the given path.
pub fn from_filename_iter<P: AsRef<Path>>(filename: P) -> dotenvy::Result<Vec<(String, String)>> {
    let dir = env::current_dir().map_err(dotenvy::Error::Io)?;
    let path = find_filename_from(&dir, filename.as_ref())
        .ok_or_else(|| dotenvy::Error::Io(io::Error::from(ErrorKind::NotFound)))?;
    from_path_iter(path)
}

/// The first regular file `filename` from `dir` upward, like dotenvy's `Finder`. An absolute
/// `filename` is only checked as is; a non UTF-8 name is searched too.
fn find_filename_from(dir: &Path, filename: &Path) -> Option<PathBuf> {
    if filename.as_os_str().is_empty() {
        return None;
    }
    dir.ancestors()
        .map(|dir| dir.join(filename))
        .find(|candidate| candidate.is_file())
}

pub fn from_read<R: Read>(reader: R) -> dotenvy::Result<()> {
    from_read_with_dotenvx(reader)
}

pub fn from_read_iter<R: Read>(reader: R) -> dotenvy::Result<Vec<(String, String)>> {
    from_read_iter_with_env(reader, |name| env::var(name).ok())
}

/// [`from_read_iter`] with the environment (profile and private key variables) read through `env_lookup`
fn from_read_iter_with_env<R: Read>(
    reader: R,
    env_lookup: impl Fn(&str) -> Option<String>,
) -> dotenvy::Result<Vec<(String, String)>> {
    let content = read_content(reader)?;
    let public_key = get_public_key_from_content(&content);
    decrypt_entries(&content, &public_key, &env_lookup, || {
        let profile_name = crate::common::profile_name_from_env_lookup(&env_lookup);
        crate::common::find_private_key_with_env(
            public_key.as_deref(),
            &profile_name,
            None,
            &env_lookup,
        )
    })
}

fn from_path_with_dotenvx<P: AsRef<Path>>(env_file: P, is_override: bool) -> dotenvy::Result<()> {
    // a missing file is `Io(NotFound)`, like `dotenvy::from_path` (review §2.12);
    // the path is used as is: a relative path must not be searched in parent directories.
    // The private key is only needed when a value is encrypted, an `encrypted:` text in a
    // comment or inside a plain value must not require one (review §1.4).
    // Everything is decrypted before touching the environment: a failure must not leave it
    // half loaded, like `from_read` (review §2.6)
    let items = load_file_entries(env_file.as_ref())?;
    for (key, value) in items {
        set_env_var(&key, value, is_override);
    }
    Ok(())
}

fn get_public_key_from_entries(entries: &[(String, String)]) -> Option<String> {
    entries
        .iter()
        .find(|(key, _)| key.starts_with("DOTENV_PUBLIC_KEY"))
        .map(|(_, value)| value.trim_matches(|c| c == '"' || c == '\'').to_string())
}

fn from_read_with_dotenvx<R: Read>(reader: R) -> dotenvy::Result<()> {
    let content = read_content(reader)?;
    let public_key = get_public_key_from_content(&content);
    // only look up the private key when there is something to decrypt, like `from_path` (review #12);
    // decrypt everything before touching the environment: a failure must not leave it half loaded
    let items = decrypt_entries(
        &content,
        &public_key,
        |name| env::var(name).ok(),
        || get_private_key(&public_key, &get_profile_name_from_env()).map_err(|e| e.to_string()),
    )?;
    for (key, value) in items {
        set_env_var(&key, value, true);
    }
    Ok(())
}

/// Find the private key. `public_key` is the public key declared by the env file: when given, the private key
/// must match it. The lookup is shared with the CLI, see [`crate::common::find_private_key`] for the order;
/// `.env.keys` is searched from the current directory upward.
pub fn get_private_key(
    public_key: &Option<String>,
    profile_name: &Option<String>,
) -> Result<String, Box<dyn std::error::Error>> {
    Ok(crate::common::find_private_key(
        public_key.as_deref(),
        profile_name,
        None,
    )?)
}

/// Same as [`get_private_key`], but the `.env.keys` next to (or above) `env_file` is searched first.
fn private_key_for_file(
    public_key: &Option<String>,
    profile_name: &Option<String>,
    env_file: &Path,
) -> Result<String, String> {
    crate::common::find_private_key(public_key.as_deref(), profile_name, Some(env_file))
}

/// `dotenvy::Error::Io` with `ErrorKind::NotFound` and the reason, instead of a bare `EnvVar(NotPresent)`
fn private_key_not_found(message: String) -> dotenvy::Error {
    dotenvy::Error::Io(io::Error::new(ErrorKind::NotFound, message))
}

// if the encrypted text starts with "encrypted:", it will decrypt it.
// `public_key` is the one declared by the env file: without it the private key could not be verified,
// so a decryption failure says so instead of a bare ecies error (review #12)
fn check_and_decrypt(
    private_key: &Result<String, String>,
    public_key: &Option<String>,
    encrypted_text: String,
) -> dotenvy::Result<String> {
    if let Some(tripped_value) = encrypted_text.strip_prefix("encrypted:") {
        match private_key {
            Ok(private_key) => decrypt_dotenvx_item(private_key, tripped_value).map_err(|e| {
                if public_key.is_some() {
                    e
                } else {
                    invalid_data(format!(
                        "{e} (no DOTENV_PUBLIC_KEY in the env file, the private key found may belong to another env file)"
                    ))
                }
            }),
            Err(message) => Err(private_key_not_found(message.clone())),
        }
    } else {
        Ok(encrypted_text)
    }
}

/// decrypt dotenvx encrypted item with the given private key
/// the encrypted text can be with or without the "encrypted:" prefix
///
/// The plaintext is returned as encrypted: the encryption of a value with `$VAR` references
/// starts with [`crate::raw_env::TEMPLATE_PREFIX`], use
/// [`crate::raw_env::raw_value_of_plaintext`] for the value as written in the file.
pub fn decrypt_dotenvx_item(private_key: &str, encrypted_text: &str) -> dotenvy::Result<String> {
    let base64_text = encrypted_text
        .strip_prefix("encrypted:")
        .unwrap_or(encrypted_text);
    let encrypted_bytes = crate::common::decode_base64_lenient(base64_text)
        .map_err(|e| invalid_data(format!("invalid base64 in encrypted value: {e}")))?;
    let sk = hex::decode(private_key.trim())
        .map_err(|e| invalid_data(format!("invalid private key hex: {e}")))?;
    let decrypted_bytes = ecies::decrypt(&sk, &encrypted_bytes)
        .map_err(|e| invalid_data(format!("failed to decrypt value: {e}")))?;
    String::from_utf8(decrypted_bytes)
        .map_err(|e| invalid_data(format!("decrypted value is not valid UTF-8: {e}")))
}

/// encrypt dotenvx item with the given public key
/// the returned encrypted text is with the "encrypted:" prefix
pub fn encrypt_dotenvx_item(public_key: &str, plain_text: &str) -> dotenvy::Result<String> {
    let pk = hex::decode(public_key.trim())
        .map_err(|e| invalid_data(format!("invalid public key hex: {e}")))?;
    let encrypted_bytes = ecies::encrypt(&pk, plain_text.as_bytes())
        .map_err(|e| invalid_data(format!("failed to encrypt value: {e}")))?;
    let base64_text = Base64::encode_string(&encrypted_bytes);
    Ok(format!("encrypted:{base64_text}"))
}

/// `dotenvy::Error::Io` with `ErrorKind::InvalidData`, used for bad keys / corrupted ciphertext
fn invalid_data(message: String) -> dotenvy::Error {
    dotenvy::Error::Io(io::Error::new(ErrorKind::InvalidData, message))
}

/// profile name from the file name of the path, `None` if the path has no (UTF-8) file name, e.g. `..`
fn profile_name_of_path(path: &Path) -> Option<String> {
    path.file_name()
        .and_then(|name| name.to_str())
        .and_then(get_profile_name_from_file)
}

fn set_env_var(key: &str, env_value: String, is_override: bool) {
    unsafe {
        if is_override || env::var(key).is_err() {
            set_var(key, env_value);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::io::Cursor;

    #[test]
    fn test_from_read_without_encrypted_value_needs_no_private_key() {
        // a key name unique to this test, so the environment can not interfere
        let key = format!("DOTENVX_FROM_READ_{}", uuid::Uuid::now_v7().simple());
        from_read(Cursor::new(format!("{key}=plain\n"))).unwrap();
        assert_eq!(env::var(&key).unwrap(), "plain");
    }

    #[test]
    fn test_dotenv_iter_needs_no_type_annotations() {
        // review §3.1: the unused generic parameter made `dotenv_iter()` fail to compile
        let _: fn() -> dotenvy::Result<Vec<(String, String)>> = dotenv_iter;
    }

    #[test]
    fn test_find_dotenv_file_from_searches_parents_with_profile() {
        // review §3.1: the file is found upwards and the profile picks `.env.{profile}`,
        // and from_path_iter on that file reads the keys of that same file
        let root = tempfile::tempdir().unwrap();
        let child = root.path().join("a").join("b");
        fs::create_dir_all(&child).unwrap();
        let profile = format!("t{}", uuid::Uuid::now_v7().simple());
        fs::write(root.path().join(".env"), "KEY=base\n").unwrap();
        fs::write(root.path().join(format!(".env.{profile}")), "KEY=profile\n").unwrap();

        let base = find_dotenv_file_from(&child, None).unwrap();
        assert_eq!(base, root.path().join(".env"));
        assert_eq!(
            from_path_iter(&base).unwrap(),
            vec![("KEY".to_owned(), "base".to_owned())]
        );

        let with_profile = find_dotenv_file_from(&child, Some(&profile)).unwrap();
        assert_eq!(with_profile, root.path().join(format!(".env.{profile}")));
        assert_eq!(
            from_path_iter(&with_profile).unwrap(),
            vec![("KEY".to_owned(), "profile".to_owned())]
        );

        // review §2.6: a profile without its file falls back to `.env`
        assert_eq!(
            find_dotenv_file_from(&child, Some("missing-profile-x")),
            Some(root.path().join(".env"))
        );
    }

    /// public key declared in the repository's `.env` / `.env.example`, its private key is in the
    /// repository's `.env.keys` (a test-only key pair)
    const REPO_PUBLIC_KEY: &str =
        "02b4972559803fa3c2464e93858f80c3a4c86f046f725329f8975e007b393dc4f0";

    /// the private key of `env_file` from the repository's `.env.keys`; the process environment and
    /// the global key store of this machine are not consulted
    fn repo_private_key(env_file: &str, profile_name: &Option<String>) -> String {
        let keys_file = Path::new(".env.keys");
        let key_name = crate::common::get_private_key_name(profile_name);
        let private_key = crate::common::read_private_key_from_keys_file(keys_file, &key_name)
            .unwrap_or_else(|| panic!("{key_name} not found in .env.keys"));
        let entries = from_path_iter_raw(env_file);
        assert_eq!(
            crate::common::public_key_of_private_key(&private_key).as_deref(),
            get_public_key_from_entries(&entries).as_deref(),
            "{key_name} of .env.keys does not match the public key of {env_file}"
        );
        private_key
    }

    /// entries of `env_file` without decryption
    fn from_path_iter_raw(env_file: &str) -> Vec<(String, String)> {
        dotenvy::from_path_iter(env_file)
            .unwrap()
            .map(Result::unwrap)
            .collect()
    }

    #[test]
    fn test_load() {
        unsafe {
            set_var("HELLO", "Jackie");
        }
        dotenv_override().unwrap();
        assert_eq!(env::var("HELLO").unwrap(), "World");
    }

    #[test]
    fn test_from_path_plain_file_mentioning_encrypted_needs_no_private_key() {
        // review §1.4: `encrypted:` in a comment or inside a plain value is no encrypted value
        let key = format!("DOTENVX_FROM_PATH_{}", uuid::Uuid::now_v7().simple());
        let dir = tempfile::tempdir().unwrap();
        let env_file = dir
            .path()
            .join(format!(".env.t{}", uuid::Uuid::now_v7().simple()));
        fs::write(
            &env_file,
            format!("# values are encrypted: later\n{key}=https://x/encrypted:foo\n"),
        )
        .unwrap();
        from_path(&env_file).unwrap();
        assert_eq!(env::var(&key).unwrap(), "https://x/encrypted:foo");
    }

    #[test]
    fn test_get_public_key_from_entries() {
        let pk = "02b4972559803fa3c2464e93858f80c3a4c86f046f725329f8975e007b393dc4f0";
        let entries = vec![
            ("HELLO".to_string(), "World".to_string()),
            ("DOTENV_PUBLIC_KEY".to_string(), pk.to_string()),
        ];
        assert_eq!(get_public_key_from_entries(&entries).as_deref(), Some(pk));

        let entries = vec![("DOTENV_PUBLIC_KEY_PROD".to_string(), format!("\"{pk}\""))];
        assert_eq!(get_public_key_from_entries(&entries).as_deref(), Some(pk));

        let entries = vec![("HELLO".to_string(), "World".to_string())];
        assert_eq!(get_public_key_from_entries(&entries), None);
    }

    #[test]
    fn test_ecies_decrypt() {
        for (env_file, profile_name) in
            [(".env", None), (".env.example", Some("example".to_owned()))]
        {
            let private_key = repo_private_key(env_file, &profile_name);
            let entries: HashMap<String, String> =
                from_path_iter_raw(env_file).into_iter().collect();
            let encrypted_text = &entries["HELLO"];
            assert!(encrypted_text.starts_with("encrypted:"), "{env_file}");
            let text = decrypt_dotenvx_item(&private_key, encrypted_text).unwrap();
            assert_eq!(text, "World", "{env_file}");
        }
    }

    #[test]
    fn test_encrypt_and_decrypt_with_repo_key() {
        let private_key = repo_private_key(".env", &None);
        let encrypted = encrypt_dotenvx_item(REPO_PUBLIC_KEY, "Hello dotenvx").unwrap();
        assert!(encrypted.starts_with("encrypted:"));
        assert_eq!(
            decrypt_dotenvx_item(&private_key, &encrypted).unwrap(),
            "Hello dotenvx"
        );
    }

    /// `from_read_iter` decrypts the repository's `.env` with the key of `.env.keys`;
    /// the iterator does not touch the process environment, so it can not race with `test_load`
    #[test]
    fn test_load_from_reader() {
        let dotenv_content = fs::read_to_string(".env").unwrap();
        let reader = Cursor::new(dotenv_content.as_bytes());
        let items: HashMap<String, String> = from_read_iter(reader).unwrap().into_iter().collect();
        assert_eq!(items.get("HELLO").map(String::as_str), Some("World"));
        assert!(items.values().all(|value| !value.starts_with("encrypted:")));
    }
    /// self-contained: generated key pair, the private key is passed via an injected `DOTENV_PRIVATE_KEY`,
    /// the process environment is not touched (review §5.3)
    #[test]
    fn test_load_from_reader_iterator() {
        let (sk, pk) = ecies::utils::generate_keypair();
        let sk_hex = hex::encode(sk.serialize());
        let pk_hex = hex::encode(pk.serialize_compressed());
        let encrypted = encrypt_dotenvx_item(&pk_hex, "World").unwrap();
        let content = format!("DOTENV_PUBLIC_KEY={pk_hex}\nHELLO={encrypted}\nPLAIN=text\n");
        let env = |name: &str| (name == "DOTENV_PRIVATE_KEY").then(|| sk_hex.clone());
        let items = from_read_iter_with_env(Cursor::new(content.as_bytes()), env);
        let items: HashMap<String, String> = items.unwrap().into_iter().collect();
        assert_eq!(items.get("HELLO").map(String::as_str), Some("World"));
        assert_eq!(items.get("PLAIN").map(String::as_str), Some("text"));
    }

    /// review §1.1: a reference to an encrypted value expands to its plaintext, with dotenvy's
    /// substitution rules for everything else
    #[test]
    fn test_references_to_encrypted_values_expand_to_plaintext() {
        let (sk, pk) = ecies::utils::generate_keypair();
        let sk_hex = hex::encode(sk.serialize());
        let pk_hex = hex::encode(pk.serialize_compressed());
        let secret = encrypt_dotenvx_item(&pk_hex, "hunter2").unwrap();
        let dollar = encrypt_dotenvx_item(&pk_hex, "pa$$word").unwrap();
        let template = encrypt_dotenvx_item(
            &pk_hex,
            &format!(
                "{}${{SOME_ENV}}/$SECRET/bin",
                crate::raw_env::TEMPLATE_PREFIX
            ),
        )
        .unwrap();
        let content = format!(
            "DOTENV_PUBLIC_KEY={pk_hex}\nSECRET=\"{secret}\"\nURL=https://u:${{SECRET}}@host\n\
             BARE=$SECRET/x\nQUOTED=\"[${{SECRET}}]\"\nSINGLE='${{SECRET}}'\nESCAPED=\\$SECRET\n\
             DOLLAR={dollar}\nUSES_DOLLAR=${{DOLLAR}}\nFROM_ENV=${{SOME_ENV}}-$MISSING-\n\
             TEMPLATE={template}\n"
        );
        let env = |name: &str| match name {
            "DOTENV_PRIVATE_KEY" => Some(sk_hex.clone()),
            "SOME_ENV" => Some("env".to_owned()),
            _ => None,
        };
        let items: HashMap<String, String> =
            from_read_iter_with_env(Cursor::new(content.as_bytes()), env)
                .unwrap()
                .into_iter()
                .collect();
        assert_eq!(items["SECRET"], "hunter2");
        assert_eq!(items["URL"], "https://u:hunter2@host");
        assert_eq!(items["BARE"], "hunter2/x");
        assert_eq!(items["QUOTED"], "[hunter2]");
        assert_eq!(items["SINGLE"], "${SECRET}");
        assert_eq!(items["ESCAPED"], "$SECRET");
        // a decrypted literal is used verbatim, also when it is referenced
        assert_eq!(items["DOLLAR"], "pa$$word");
        assert_eq!(items["USES_DOLLAR"], "pa$$word");
        // a decrypted template is expanded like the plain value was (review §2.2)
        assert_eq!(items["TEMPLATE"], "env/hunter2/bin");
        assert_eq!(items["FROM_ENV"], "env--");
        assert!(items.values().all(|value| !value.contains("encrypted:")));
    }

    #[test]
    fn test_from_path_iter_expands_references_to_encrypted_values() {
        // the private key comes from the `.env.keys` next to the file
        let (sk, pk) = ecies::utils::generate_keypair();
        let sk_hex = hex::encode(sk.serialize());
        let pk_hex = hex::encode(pk.serialize_compressed());
        let profile = format!("t{}", uuid::Uuid::now_v7().simple());
        let key_name = crate::common::get_private_key_name(&Some(profile.clone()));
        let dir = tempfile::tempdir().unwrap();
        let env_file = dir.path().join(format!(".env.{profile}"));
        let secret = encrypt_dotenvx_item(&pk_hex, "hunter2").unwrap();
        fs::write(
            &env_file,
            format!(
                "DOTENV_PUBLIC_KEY_{}={pk_hex}\nSECRET={secret}\nURL=postgres://u:${{SECRET}}@host\n",
                profile.to_uppercase()
            ),
        )
        .unwrap();
        fs::write(
            dir.path().join(".env.keys"),
            format!("{key_name}={sk_hex}\n"),
        )
        .unwrap();
        let items: HashMap<String, String> =
            from_path_iter(&env_file).unwrap().into_iter().collect();
        assert_eq!(items["URL"], "postgres://u:hunter2@host");
    }

    #[test]
    fn test_plain_values_expand_like_dotenvy() {
        // the loader keeps dotenvy's substitution rules for plain values
        let key = format!(
            "DOTENVX_SUBST_{}",
            uuid::Uuid::now_v7().simple().to_string().to_uppercase()
        );
        let content = format!(
            "A=1\nB=$A$A\nC=\"${{A}}x\"\nD='$A'\nE=\\$A\nF=$A_B\nG=${{{key}}}\nH=$\nexport I=${{B}} # c\nJ=\nK=${{J}}k\n"
        );
        let expected: Vec<(String, String)> = dotenvy::from_read_iter(content.as_bytes())
            .collect::<dotenvy::Result<_>>()
            .unwrap();
        let actual = from_read_iter_with_env(Cursor::new(content.as_bytes()), |_| None).unwrap();
        assert_eq!(actual, expected);
        // a leading BOM is skipped, like `dotenvy::from_path` does when loading
        let with_bom = format!("\u{feff}{content}");
        let actual = from_read_iter_with_env(Cursor::new(with_bom.as_bytes()), |_| None).unwrap();
        assert_eq!(actual, expected);
        // an unclosed `${` is an error, like dotenvy
        assert!(from_read_iter(Cursor::new("A=${B\n".as_bytes())).is_err());
        assert!(dotenvy::from_read_iter("A=${B\n".as_bytes()).any(|r| r.is_err()));
    }

    #[test]
    fn test_decrypt_corrupted_value_returns_error() {
        let (sk, pk) = ecies::utils::generate_keypair();
        let sk_hex = hex::encode(sk.serialize());
        let pk_hex = hex::encode(pk.serialize_compressed());
        let encrypted = encrypt_dotenvx_item(&pk_hex, "hello").unwrap();
        // flip the first base64 char of the ciphertext: B -> C (invalid ephemeral public key)
        let corrupted = encrypted.replacen("encrypted:B", "encrypted:C", 1);
        let err = decrypt_dotenvx_item(&sk_hex, &corrupted).unwrap_err();
        assert!(matches!(err, dotenvy::Error::Io(ref e) if e.kind() == ErrorKind::InvalidData));
        // invalid base64 / private key / public key
        assert!(decrypt_dotenvx_item(&sk_hex, "encrypted:%%%").is_err());
        assert!(decrypt_dotenvx_item("not-hex", &encrypted).is_err());
        assert!(encrypt_dotenvx_item("not-hex", "hello").is_err());
        assert!(encrypt_dotenvx_item("00", "hello").is_err());
        // the wrong private key fails instead of panicking
        let (other_sk, _) = ecies::utils::generate_keypair();
        assert!(decrypt_dotenvx_item(&hex::encode(other_sk.serialize()), &encrypted).is_err());
    }

    #[test]
    fn test_from_read_iter_parse_error_returns_error() {
        let result = from_read_iter(Cursor::new("A='unterminated\n".as_bytes()));
        assert!(matches!(result, Err(dotenvy::Error::LineParse(..))));
        assert!(from_read(Cursor::new("A='unterminated\n".as_bytes())).is_err());
    }

    #[test]
    fn test_path_without_file_name_does_not_panic() {
        assert_eq!(profile_name_of_path(Path::new("..")), None);
        assert_eq!(profile_name_of_path(Path::new("/")), None);
        assert!(from_path_iter("..").is_err());
        assert!(from_filename_iter("..").is_err());
    }

    /// `.env.{profile}` with an encrypted `SECRET` in `dir`, and the key `private_key_hex` in
    /// `dir/.env.keys`; returns the env file name
    fn write_encrypted_profile_file(dir: &Path, pk_hex: &str, private_key_hex: &str) -> String {
        let profile = format!("t{}", uuid::Uuid::now_v7().simple());
        let key_name = crate::common::get_private_key_name(&Some(profile.clone()));
        let file_name = format!(".env.{profile}");
        let secret = encrypt_dotenvx_item(pk_hex, "hunter2").unwrap();
        fs::write(
            dir.join(&file_name),
            format!(
                "DOTENV_PUBLIC_KEY_{}={pk_hex}\nSECRET={secret}\n",
                profile.to_uppercase()
            ),
        )
        .unwrap();
        fs::write(
            dir.join(".env.keys"),
            format!("{key_name}={private_key_hex}\n"),
        )
        .unwrap();
        file_name
    }

    #[test]
    fn test_from_filename_iter_in_subdirectory_uses_keys_of_found_file() {
        // review §2.5: called from a subdirectory, the file found in a parent directory is
        // decrypted with the `.env.keys` next to it, verified against its public key
        let (sk, pk) = ecies::utils::generate_keypair();
        let sk_hex = hex::encode(sk.serialize());
        let pk_hex = hex::encode(pk.serialize_compressed());
        let root = tempfile::tempdir().unwrap();
        let child = root.path().join("a").join("b");
        fs::create_dir_all(&child).unwrap();
        let file_name = write_encrypted_profile_file(root.path(), &pk_hex, &sk_hex);

        let path = find_filename_from(&child, Path::new(&file_name)).unwrap();
        assert_eq!(path, root.path().join(&file_name));
        let items: HashMap<String, String> = from_path_iter(&path).unwrap().into_iter().collect();
        assert_eq!(items["SECRET"], "hunter2");
        assert_eq!(
            items[&format!("DOTENV_PUBLIC_KEY_{}", file_name[5..].to_uppercase())],
            pk_hex
        );

        // an absolute name is used as is, a missing one is not found
        assert_eq!(
            find_filename_from(Path::new("/"), &path).as_deref(),
            Some(path.as_path())
        );
        assert_eq!(
            find_filename_from(&child, Path::new(".env.missing-x")),
            None
        );
        assert_eq!(find_filename_from(&child, Path::new("")), None);
        // a directory with that name is skipped
        fs::create_dir(child.join(&file_name)).unwrap();
        assert_eq!(
            find_filename_from(&child, Path::new(&file_name)),
            Some(root.path().join(&file_name))
        );
    }

    #[test]
    fn test_from_filename_iter_verifies_public_key_of_found_file() {
        // the private key next to the found file must match its public key
        let (_, pk) = ecies::utils::generate_keypair();
        let (other_sk, _) = ecies::utils::generate_keypair();
        let pk_hex = hex::encode(pk.serialize_compressed());
        let root = tempfile::tempdir().unwrap();
        let child = root.path().join("sub");
        fs::create_dir_all(&child).unwrap();
        let file_name =
            write_encrypted_profile_file(root.path(), &pk_hex, &hex::encode(other_sk.serialize()));

        let path = find_filename_from(&child, Path::new(&file_name)).unwrap();
        let err = from_path_iter(&path).unwrap_err();
        assert!(
            err.to_string()
                .contains(&format!("Private key not found for public key {pk_hex}")),
            "{err}"
        );
    }

    #[test]
    fn test_find_private_key() {
        // the public key declared in the project's .env, its private key lives in .env.keys
        let public_key = REPO_PUBLIC_KEY;
        let private_key = get_private_key(&Some(public_key.to_string()), &None)
            .expect("Failed to get a private key");
        assert_eq!(private_key, repo_private_key(".env", &None));
        assert_eq!(
            crate::common::public_key_of_private_key(&private_key).as_deref(),
            Some(public_key)
        );
    }

    #[test]
    fn test_get_private_key_verifies_public_key() {
        let (sk, pk) = ecies::utils::generate_keypair();
        let (other_sk, _) = ecies::utils::generate_keypair();
        let sk_hex = hex::encode(sk.serialize());
        let pk_hex = hex::encode(pk.serialize_compressed());
        assert_eq!(
            crate::common::public_key_of_private_key(&sk_hex).as_deref(),
            Some(pk_hex.as_str())
        );
        let profile = format!("t{}", uuid::Uuid::now_v7().simple());
        let key_name = format!("DOTENV_PRIVATE_KEY_{}", profile.to_uppercase());
        let profile_name = Some(profile);
        // the environment is injected, not set with `env::set_var` (review §5.3)
        let env_with = |private_key: String| {
            let key_name = key_name.clone();
            move |name: &str| (name == key_name).then(|| private_key.clone())
        };
        let find = |private_key: String| {
            crate::common::find_private_key_with_env(
                Some(&pk_hex),
                &profile_name,
                None,
                env_with(private_key),
            )
        };
        // the mismatched key is never returned for the public key
        assert!(find(hex::encode(other_sk.serialize())).is_err());
        assert_eq!(find(sk_hex.clone()).unwrap(), sk_hex);
    }
}
