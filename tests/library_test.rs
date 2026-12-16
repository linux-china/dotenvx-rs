//! Tests of the `dotenvx_rs` library API.
//!
//! Each test uses its own key pair and a unique profile name in its own temporary directory, the
//! private key is written to the `.env.keys` next to the env file. No private key is passed through
//! `env::set_var`, which is UB while other test threads read the environment (review §5.3), and the
//! tests don't depend on the `.env.keys` of the repository or the global key store.

use dotenvx_rs::common::{
    find_env_file_path, find_private_key_with_env, get_profile_name_from_file,
};
use dotenvx_rs::dotenvx::{
    decrypt_dotenvx_item, encrypt_dotenvx_item, from_filename, from_filename_iter, from_path,
    from_path_iter, from_read_iter, get_private_key,
};
use std::collections::HashMap;
use std::env;
use std::fs;
use std::io::Cursor;
use std::path::Path;

struct KeyPair {
    sk: String,
    pk: String,
}

fn key_pair() -> KeyPair {
    let (sk, pk) = ecies::utils::generate_keypair();
    KeyPair {
        sk: hex::encode(sk.serialize()),
        pk: hex::encode(pk.serialize_compressed()),
    }
}

/// unique, lower case profile name
fn unique_profile() -> String {
    format!("t{}", uuid::Uuid::now_v7().simple())
}

/// Write `.env.{profile}` with an encrypted `SECRET` and a plain `PLAIN` entry,
/// and write the private key as `DOTENV_PRIVATE_KEY_{PROFILE}` to `dir/.env.keys`.
fn write_profile_env_file(
    dir: &Path,
    profile: &str,
    kp: &KeyPair,
    secret: &str,
) -> std::path::PathBuf {
    let upper = profile.to_uppercase();
    let encrypted = encrypt_dotenvx_item(&kp.pk, secret).unwrap();
    let path = dir.join(format!(".env.{profile}"));
    fs::write(
        &path,
        format!(
            "DOTENV_PUBLIC_KEY_{upper}=\"{}\"\n{upper}_SECRET=\"{encrypted}\"\n{upper}_PLAIN=plain-value\n",
            kp.pk
        ),
    )
    .unwrap();
    write_keys_file(dir, profile, &kp.sk);
    path
}

fn write_keys_file(dir: &Path, profile: &str, private_key: &str) {
    let upper = profile.to_uppercase();
    fs::write(
        dir.join(".env.keys"),
        format!("DOTENV_PRIVATE_KEY_{upper}={private_key}\n"),
    )
    .unwrap();
}

#[test]
fn encrypt_and_decrypt_item_round_trip() {
    let kp = key_pair();
    let encrypted = encrypt_dotenvx_item(&kp.pk, "hello 世界").unwrap();
    assert!(encrypted.starts_with("encrypted:"));
    // different ciphertext every time (ephemeral key)
    assert_ne!(
        encrypted,
        encrypt_dotenvx_item(&kp.pk, "hello 世界").unwrap()
    );
    assert_eq!(
        decrypt_dotenvx_item(&kp.sk, &encrypted).unwrap(),
        "hello 世界"
    );
    // the `encrypted:` prefix is optional
    let without_prefix = encrypted.strip_prefix("encrypted:").unwrap();
    assert_eq!(
        decrypt_dotenvx_item(&kp.sk, without_prefix).unwrap(),
        "hello 世界"
    );
}

#[test]
fn from_path_iter_decrypts_entries_without_touching_env() {
    let dir = tempfile::tempdir().unwrap();
    let profile = unique_profile();
    let upper = profile.to_uppercase();
    let kp = key_pair();
    let path = write_profile_env_file(dir.path(), &profile, &kp, "s3cr3t");

    let items: HashMap<String, String> = from_path_iter(&path).unwrap().into_iter().collect();
    assert_eq!(items[&format!("{upper}_SECRET")], "s3cr3t");
    assert_eq!(items[&format!("{upper}_PLAIN")], "plain-value");
    assert!(
        env::var(format!("{upper}_SECRET")).is_err(),
        "iter must not set env vars"
    );

    let items: HashMap<String, String> = from_filename_iter(&path).unwrap().into_iter().collect();
    assert_eq!(items[&format!("{upper}_SECRET")], "s3cr3t");
}

#[test]
fn from_path_iter_fails_without_matching_private_key() {
    let dir = tempfile::tempdir().unwrap();
    let profile = unique_profile();
    let kp = key_pair();
    let path = write_profile_env_file(dir.path(), &profile, &kp, "s3cr3t");
    // replace the private key with one that doesn't match the declared public key
    write_keys_file(dir.path(), &profile, &key_pair().sk);
    assert!(from_path_iter(&path).is_err());
}

#[test]
fn from_path_loads_decrypted_values_into_env() {
    let dir = tempfile::tempdir().unwrap();
    let profile = unique_profile();
    let upper = profile.to_uppercase();
    let kp = key_pair();
    let path = write_profile_env_file(dir.path(), &profile, &kp, "s3cr3t");
    // existing variables are overridden for security reasons.
    // `from_path` sets variables by design: the names are unique to this test, never a private key
    unsafe { env::set_var(format!("{upper}_PLAIN"), "old") };

    from_path(&path).unwrap();
    assert_eq!(env::var(format!("{upper}_SECRET")).unwrap(), "s3cr3t");
    assert_eq!(env::var(format!("{upper}_PLAIN")).unwrap(), "plain-value");
}

#[test]
fn from_filename_loads_env_and_reports_missing_file() {
    let dir = tempfile::tempdir().unwrap();
    let profile = unique_profile();
    let upper = profile.to_uppercase();
    let kp = key_pair();
    let path = write_profile_env_file(dir.path(), &profile, &kp, "s3cr3t");

    assert_eq!(from_filename(&path).unwrap(), path);
    assert_eq!(env::var(format!("{upper}_SECRET")).unwrap(), "s3cr3t");
    assert!(from_filename(dir.path().join(".env.does-not-exist")).is_err());
}

#[test]
fn from_read_iter_returns_plain_entries_without_public_key() {
    let content = "A=1\nB=\"two words\"\n";
    let items: HashMap<String, String> = from_read_iter(Cursor::new(content))
        .unwrap()
        .into_iter()
        .collect();
    assert_eq!(items["A"], "1");
    assert_eq!(items["B"], "two words");
}

#[test]
fn get_private_key_from_profile_env_var_must_match_public_key() {
    let profile = unique_profile();
    let key_name = format!("DOTENV_PRIVATE_KEY_{}", profile.to_uppercase());
    let kp = key_pair();
    // the environment is injected instead of `env::set_var` (review §5.3)
    let env = |name: &str| (name == key_name).then(|| kp.sk.clone());
    let profile = Some(profile);
    let find =
        |public_key: Option<&str>| find_private_key_with_env(public_key, &profile, None, env);
    assert_eq!(find(None).unwrap(), kp.sk);
    assert_eq!(find(Some(&kp.pk)).unwrap(), kp.sk);
    assert!(find(Some(&key_pair().pk)).is_err());
    // `get_private_key` reads the process environment: nothing is set for this profile
    assert!(get_private_key(&None, &profile).is_err());
}

#[test]
fn private_key_with_surrounding_whitespace_is_normalized() {
    // a trailing `\n` is common in CI secrets and docker env-files (review B4)
    let profile = unique_profile();
    let key_name = format!("DOTENV_PRIVATE_KEY_{}", profile.to_uppercase());
    let kp = key_pair();
    let padded = format!("  {}\n", kp.sk);
    let env = |name: &str| (name == key_name).then(|| padded.clone());
    let profile = Some(profile);
    let find =
        |public_key: Option<&str>| find_private_key_with_env(public_key, &profile, None, env);
    assert_eq!(find(None).unwrap(), kp.sk);
    assert_eq!(find(Some(&kp.pk)).unwrap(), kp.sk);
}

#[test]
fn profile_name_from_file_name() {
    assert_eq!(get_profile_name_from_file(".env"), None);
    assert_eq!(
        get_profile_name_from_file(".env.prod").as_deref(),
        Some("prod")
    );
    assert_eq!(
        get_profile_name_from_file("config/.env.test").as_deref(),
        Some("test")
    );
    assert_eq!(
        get_profile_name_from_file(r"config\.env.dev").as_deref(),
        Some("dev")
    );
    assert_eq!(get_profile_name_from_file("application.properties"), None);
    assert_eq!(
        get_profile_name_from_file("src/main/resources/application-prod.properties").as_deref(),
        Some("prod")
    );
}

#[test]
fn profile_name_from_file_name_edge_cases() {
    // only application-{profile}.properties carries a profile (review §3.5)
    assert_eq!(get_profile_name_from_file("my-app.properties"), None);
    assert_eq!(
        get_profile_name_from_file("spring-boot-demo.properties"),
        None
    );
    assert_eq!(get_profile_name_from_file("application-.properties"), None);
    assert_eq!(
        get_profile_name_from_file("application-dev-us.properties").as_deref(),
        Some("dev-us")
    );
    // non-profile files next to the env files
    assert_eq!(get_profile_name_from_file(".env.keys"), None);
    assert_eq!(get_profile_name_from_file("sub/.env.example"), None);
    assert_eq!(get_profile_name_from_file(".env.vault"), None);
    assert_eq!(get_profile_name_from_file(".env."), None);
    // only the leading ".env." is removed
    assert_eq!(
        get_profile_name_from_file(".env.prod.env.local").as_deref(),
        Some("prod.env.local")
    );
    assert_eq!(
        get_profile_name_from_file(".env.dev.local").as_deref(),
        Some("dev.local")
    );
    // mixed separators
    assert_eq!(
        get_profile_name_from_file(r"C:\work/config\.env.prod").as_deref(),
        Some("prod")
    );
}

#[test]
fn find_env_file_path_searches_parent_directories() {
    let dir = tempfile::tempdir().unwrap();
    let nested = dir.path().join("a/b/c");
    fs::create_dir_all(&nested).unwrap();
    fs::write(dir.path().join("a/.env.local-test"), "A=1\n").unwrap();
    assert_eq!(
        find_env_file_path(&nested, ".env.local-test"),
        Some(dir.path().join("a/.env.local-test"))
    );
    let missing = format!(".env.{}", unique_profile());
    assert_eq!(find_env_file_path(&nested, &missing), None);
}

#[test]
fn from_path_does_not_load_half_the_file_when_decryption_fails() {
    // review §2.6: a failing value must not leave the values before it in the environment
    let dir = tempfile::tempdir().unwrap();
    let profile = unique_profile();
    let upper = profile.to_uppercase();
    let kp = key_pair();
    let path = write_profile_env_file(dir.path(), &profile, &kp, "secret");
    let mut content = fs::read_to_string(&path).unwrap();
    content.push_str(&format!(
        "{upper}_BROKEN=\"encrypted:bm90LWEtY2lwaGVydGV4dA==\"\n"
    ));
    fs::write(&path, content).unwrap();
    assert!(from_path(&path).is_err());
    assert!(env::var(format!("{upper}_SECRET")).is_err());
    assert!(env::var(format!("{upper}_PLAIN")).is_err());
}

#[test]
fn from_path_reports_a_missing_file() {
    // review §2.12: like `dotenvy::from_path`, a mistyped path is `Io(NotFound)`, not `Ok(())`
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join(".env.does-not-exist");
    match from_path(&missing) {
        Err(dotenvy::Error::Io(e)) => assert_eq!(e.kind(), std::io::ErrorKind::NotFound),
        other => panic!("expected Io(NotFound), got {other:?}"),
    }
    assert!(dotenvx_rs::dotenvx::from_path_override(&missing).is_err());
}
