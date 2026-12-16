//! `from_filename_iter` called from a subdirectory (review §2.5).
//!
//! It changes the current directory, which is global to the process: this file is its own test
//! binary and holds a single test, so no other test runs in this process at the same time.

use dotenvx_rs::dotenvx::{encrypt_dotenvx_item, from_filename_iter};
use std::collections::HashMap;
use std::env;
use std::fs;

#[test]
fn from_filename_iter_in_subdirectory_decrypts_with_keys_of_found_file() {
    let (sk, pk) = ecies::utils::generate_keypair();
    let (other_sk, _) = ecies::utils::generate_keypair();
    let sk_hex = hex::encode(sk.serialize());
    let pk_hex = hex::encode(pk.serialize_compressed());
    let profile = format!("t{}", uuid::Uuid::now_v7().simple());
    let upper = profile.to_uppercase();
    let file_name = format!(".env.{profile}");

    let root = tempfile::tempdir().unwrap();
    let child = root.path().join("a").join("b");
    fs::create_dir_all(&child).unwrap();
    let secret = encrypt_dotenvx_item(&pk_hex, "hunter2").unwrap();
    fs::write(
        root.path().join(&file_name),
        format!("DOTENV_PUBLIC_KEY_{upper}={pk_hex}\nSECRET={secret}\nURL=u:${{SECRET}}@host\n"),
    )
    .unwrap();
    fs::write(
        root.path().join(".env.keys"),
        format!("DOTENV_PRIVATE_KEY_{upper}={sk_hex}\n"),
    )
    .unwrap();

    let saved_dir = env::current_dir().unwrap();
    env::set_current_dir(&child).unwrap();
    let found = from_filename_iter(&file_name);
    let missing = from_filename_iter(".env.missing-in-every-parent-x");
    // the .env.keys of the subdirectory belongs to another file: it must not be used
    fs::write(
        child.join(".env.keys"),
        format!(
            "DOTENV_PRIVATE_KEY_{upper}={}\n",
            hex::encode(other_sk.serialize())
        ),
    )
    .unwrap();
    let with_wrong_nearer_key = from_filename_iter(&file_name);
    env::set_current_dir(saved_dir).unwrap();

    let items: HashMap<String, String> = found.unwrap().into_iter().collect();
    assert_eq!(items["SECRET"], "hunter2");
    assert_eq!(items["URL"], "u:hunter2@host");
    assert!(
        matches!(missing, Err(dotenvy::Error::Io(e)) if e.kind() == std::io::ErrorKind::NotFound)
    );
    // the key of the found file's .env.keys is still found and verified against its public key
    let items: HashMap<String, String> = with_wrong_nearer_key.unwrap().into_iter().collect();
    assert_eq!(items["SECRET"], "hunter2");
}
