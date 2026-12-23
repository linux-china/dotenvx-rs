use crate::commands::crypt_util::{decrypt_env_item_plaintext, encrypt_env_item};
use crate::commands::decrypt::parse_env_content_ordered;
use crate::commands::model::{KeyPair, get_signature, sign_and_update_env_file_content};
use crate::commands::{
    EcKeyPair, construct_env_file_header, dotenv_keys_files_for_env_file, entry_span,
    get_env_file_arg, get_private_key_for_file, get_private_key_name_for_file,
    get_public_key_for_file, get_public_key_name_for_file, is_env_file_name, is_properties_file,
    is_public_key_name, is_walkable, public_key_names_for_file, read_dotenv_file,
    read_public_key_from_file, refuse_keys_file, split_assignment, split_lines, trim_private_key,
    write_env_file, write_key_pair, write_private_key_to_file,
};
use clap::ArgMatches;
use colored::Colorize;
use dotenvx_rs::common::get_profile_name_from_file;
use std::fs;
use std::ops::Range;
use std::path::{Path, PathBuf};

/// `dotenvx rotate`: generate a new key pair, re-encrypt every encrypted value with it and
/// replace the public key, all in memory; the file is then written once, atomically.
/// Plaintext values, comments and lines the parser doesn't recognize are kept verbatim.
pub fn rotate_command(command_matches: &ArgMatches, profile: &Option<String>) {
    let env_file = get_env_file_arg(command_matches, profile);
    refuse_keys_file(&env_file, "rotate");
    if !Path::new(&env_file).is_file() {
        eprintln!("The specified .env file does not exist: {env_file}");
        std::process::exit(1);
    }
    if let Err(e) = rotate_env_file(&env_file, profile) {
        eprintln!("{}", format!("✘ failed to rotate {env_file}: {e}").red());
        std::process::exit(1);
    }
}

fn rotate_env_file(env_file: &str, profile: &Option<String>) -> Result<(), String> {
    let file_content = fs::read_to_string(env_file).map_err(|e| e.to_string())?;
    let is_properties = is_properties_file(env_file);
    // raw (still encrypted) entries from the real parser, used to confirm the rotated content
    let raw_entries =
        parse_env_content_ordered(&file_content, is_properties).map_err(|e| e.to_string())?;
    let has_encrypted = raw_entries.iter().any(|(_, v)| v.starts_with("encrypted:"));
    let old_public_key = get_public_key_for_file(env_file).ok();
    let old_private_key = if has_encrypted {
        Some(get_private_key_for_file(env_file).map_err(|e| e.to_string())?)
    } else {
        get_private_key_for_file(env_file).ok()
    };

    let pair = EcKeyPair::generate();
    let new_pk = pair.get_pk_hex();
    let new_sk = pair.get_sk_hex();
    let rotated = rotate_content(
        &file_content,
        is_properties,
        &raw_entries,
        old_private_key.as_deref(),
        old_public_key.as_deref(),
        &public_key_names_for_file(env_file),
        &new_pk,
    )?;
    let mut new_content = if rotated.public_key_replaced {
        rotated.content
    } else {
        let header = construct_env_file_header(
            &get_public_key_name_for_file(env_file),
            &new_pk,
            &None,
            &None,
        );
        // lines added to a CRLF file are CRLF too (review §1.3)
        let nl = crate::commands::line_ending_of(&rotated.content);
        let header = crate::commands::with_line_ending(&header, nl);
        format!("{header}{nl}{}", rotated.content)
    };
    let was_signed = get_signature(&file_content).is_some();
    if was_signed {
        new_content =
            sign_and_update_env_file_content(&new_sk, &new_content).map_err(|e| e.to_string())?;
        if !new_content.ends_with('\n') {
            new_content.push_str(crate::commands::line_ending_of(&new_content));
        }
    }

    let file_profile = get_profile_name_from_file(env_file).or_else(|| profile.clone());
    // the old key may still be used by other env files (shared `.env.keys`), make sure it stays
    // in the global key store before anything is replaced (review 2.6)
    if let Some(old_sk) = old_private_key.as_deref() {
        backup_old_key_pair(old_sk, &file_profile)
            .map_err(|e| format!("failed to back up the old private key, nothing changed: {e}"))?;
    }
    let key_pair = KeyPair::new(&new_pk, &new_sk, &file_profile);
    // persist the new private key before the file encrypted with it, so it can never be lost
    write_key_pair(&key_pair).map_err(|e| format!("failed to save the new private key: {e}"))?;
    // keep the env file's permissions, a group readable `.env` must stay readable (review 3.2)
    write_env_file(env_file, new_content.as_bytes()).map_err(|e| e.to_string())?;

    let private_key_name = get_private_key_name_for_file(env_file);
    let (keys_files, held_old_key) =
        keys_files_to_update(env_file, &private_key_name, old_private_key.as_deref());
    // only a `.env.keys` that held the old key is overwritten, other files may depend on it
    if held_old_key && let Some(old_pk) = old_public_key.as_deref() {
        warn_shared_key_users(env_file, old_pk, &keys_files);
    }
    let mut updated_keys_files = 0;
    for keys_file in &keys_files {
        if let Err(e) = write_private_key_to_file(keys_file, &private_key_name, &key_pair, true) {
            // the new key is already in the global key store, decryption still works
            eprintln!(
                "{}",
                format!(
                    "Warning: failed to update {}: {e}, the new private key is in the global key store",
                    keys_file.display()
                )
                .yellow()
            );
        } else {
            updated_keys_files += 1;
        }
    }
    if updated_keys_files == 0 {
        println!(
            "{}",
            format!(
                "✔ private key({}...) saved to the global key store (.env.keys.json)",
                &new_sk[0..6]
            )
            .green()
        );
    }
    println!(
        "{}",
        format!(
            "✔ key pair rotated, {} encrypted value(s) re-encrypted with public key({}...) ({env_file})",
            rotated.reencrypted,
            &new_pk[0..8]
        )
        .green()
    );
    if was_signed {
        println!(
            "{}",
            format!("✔ signature updated with the new private key ({env_file})").green()
        );
    }
    if let Some(warning) = stale_private_key_warning(
        env_file,
        &private_key_name,
        updated_keys_files > 0,
        std::env::var(&private_key_name).is_ok(),
    ) {
        eprintln!("{}", warning.yellow());
    }
    Ok(())
}

/// Warn that copies of the old private key outside this machine's key files are now invalid.
/// Without an updated `.env.keys` the new key only lives in the local global key store, so
/// `DOTENV_PRIVATE_KEY*` secrets in CI/deployment must be replaced; the same applies when the
/// variable is set in the current environment (it still holds the old key).
fn stale_private_key_warning(
    env_file: &str,
    private_key_name: &str,
    keys_file_updated: bool,
    env_var_set: bool,
) -> Option<String> {
    if keys_file_updated && !env_var_set {
        return None;
    }
    let mut lines = Vec::new();
    if env_var_set {
        lines.push(format!(
            "⚠ {private_key_name} is set in the current environment and still holds the old private key, update or unset it"
        ));
    }
    if !keys_file_updated {
        lines.push(
            "⚠ no .env.keys was updated, the new private key only exists in this machine's global key store"
                .to_owned(),
        );
    }
    lines.push(format!(
        "⚠ the old private key can no longer decrypt {env_file}: update {private_key_name} wherever it is stored as a secret (CI, deployment, other machines)"
    ));
    lines.push(format!(
        "  run `dotenvx keypair -f {env_file}` to print the new private key"
    ));
    Some(lines.join("\n"))
}

/// Store the old key pair in the global key store (no-op if it's already there).
fn backup_old_key_pair(old_private_key: &str, profile: &Option<String>) -> Result<(), String> {
    let old_pair = EcKeyPair::from_secret_key(old_private_key).map_err(|e| e.to_string())?;
    let mut old_key_pair = KeyPair::new(&old_pair.get_pk_hex(), old_private_key, profile);
    old_key_pair.comment = Some("backup before rotate".to_owned());
    write_key_pair(&old_key_pair).map_err(|e| e.to_string())
}

/// Other env files that still declare `old_public_key`, searched in the directories of `env_file`
/// and of the `.env.keys` files being updated (and their sub directories, up to 2 levels).
fn find_shared_key_users(
    env_file: &str,
    old_public_key: &str,
    keys_files: &[PathBuf],
) -> Vec<PathBuf> {
    let env_path = Path::new(env_file);
    let canonical = |p: &Path| fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    let self_path = canonical(env_path);
    let mut roots: Vec<PathBuf> = keys_files
        .iter()
        .filter_map(|f| f.parent().map(Path::to_path_buf))
        .collect();
    roots.push(env_path.parent().map(Path::to_path_buf).unwrap_or_default());
    let mut found: Vec<PathBuf> = Vec::new();
    for root in roots {
        let root = if root.as_os_str().is_empty() {
            PathBuf::from(".")
        } else {
            root
        };
        let walker = walkdir::WalkDir::new(&root)
            .max_depth(3)
            .into_iter()
            .filter_entry(is_walkable);
        for entry in walker.filter_map(|e| e.ok()) {
            let Some(name) = entry.file_name().to_str() else {
                continue;
            };
            if !entry.file_type().is_file() || !(is_env_file_name(name) || is_properties_file(name))
            {
                continue;
            }
            let path = canonical(entry.path());
            if path == self_path || found.contains(&path) {
                continue;
            }
            let Some(path_str) = path.to_str() else {
                continue;
            };
            if read_public_key_from_file(path_str)
                .ok()
                .flatten()
                .is_some_and(|pk| pk == old_public_key)
            {
                found.push(path);
            }
        }
    }
    found
}

fn warn_shared_key_users(env_file: &str, old_public_key: &str, keys_files: &[PathBuf]) {
    let users = find_shared_key_users(env_file, old_public_key, keys_files);
    if users.is_empty() {
        return;
    }
    let files = users
        .iter()
        .map(|p| p.display().to_string())
        .collect::<Vec<_>>()
        .join(", ");
    eprintln!(
        "{}",
        format!(
            "Warning: the old key pair({}...) is still used by: {files}. The old private key is kept in the global key store (.env.keys.json) only, \
             other machines can not decrypt these files anymore, please rotate them too",
            &old_public_key[0..old_public_key.len().min(8)]
        )
        .yellow()
    );
}

/// `.env.keys` files that held the old private key of `env_file` (next to the file, then cwd).
/// If none holds it, the nearest `.env.keys` that has no such key name yet gets the new key;
/// an unrelated key with the same name is never overwritten.
/// The flag tells whether the returned files held the old private key.
fn keys_files_to_update(
    env_file: &str,
    private_key_name: &str,
    old_private_key: Option<&str>,
) -> (Vec<PathBuf>, bool) {
    let profile_name = get_profile_name_from_file(env_file);
    let candidates = dotenv_keys_files_for_env_file(env_file, &profile_name);
    let stored_key = |keys_file: &PathBuf| {
        read_dotenv_file(keys_file)
            .ok()
            .and_then(|entries| entries.get(private_key_name).cloned())
            .map(|v| trim_private_key(v.trim_matches('"').to_owned()))
    };
    let matched: Vec<PathBuf> = candidates
        .iter()
        .filter(|f| old_private_key.is_some() && stored_key(f).as_deref() == old_private_key)
        .cloned()
        .collect();
    if !matched.is_empty() {
        return (matched, true);
    }
    let fallback = candidates
        .into_iter()
        .find(|f| f.exists() && stored_key(f).is_none())
        .into_iter()
        .collect();
    (fallback, false)
}

struct RotatedContent {
    content: String,
    reencrypted: usize,
    public_key_replaced: bool,
}

/// Re-encrypt every `encrypted:` value in `content` with `new_public_key` and replace the old
/// public key, touching nothing else. The content is rewritten entry by entry, like `encrypt` does:
/// a ciphertext wrapped over several lines becomes a single line. The result is only returned when
/// the real parser confirms it against `raw_entries`, the entries of `content` (see
/// [`check_rotated_entries`]), so no undecryptable value is ever left behind.
/// A `DOTENV_PUBLIC_KEY*` line is replaced when it holds `old_public_key`; without an old public
/// key only a line named after the file itself (`own_public_key_names`) is, the public keys of
/// other profiles are never touched (review §3.20).
fn rotate_content(
    content: &str,
    is_properties: bool,
    raw_entries: &[(String, String)],
    old_private_key: Option<&str>,
    old_public_key: Option<&str>,
    own_public_key_names: &[String],
    new_public_key: &str,
) -> Result<RotatedContent, String> {
    let syntax_hint = if is_properties { ".properties" } else { ".env" };
    let (lines, raw_lines) = split_lines(content);
    let mut output = String::with_capacity(content.len());
    let mut ciphertexts: Vec<String> = Vec::new();
    let mut public_key_replaced = false;
    let mut i = 0;
    while i < lines.len() {
        let end = i + entry_span(syntax_hint, &lines, i);
        let entry = raw_lines[i..end].concat();
        // the value text is the end of the entry's first line
        let value_start = split_assignment(syntax_hint, lines[i])
            .map(|(_, _, value_text)| lines[i].len() - value_text.len());
        i = end;
        // an entry that can't be parsed on its own is kept, the final check decides
        let parsed = parse_env_content_ordered(&entry, is_properties)
            .ok()
            .and_then(|entries| entries.into_iter().next());
        let (Some(value_start), Some((key, value))) = (value_start, parsed) else {
            output.push_str(&entry);
            continue;
        };
        let new_value = if value.starts_with("encrypted:") {
            let private_key = old_private_key.ok_or("private key not found, nothing changed")?;
            // a template stays a template (review §2.2)
            let plain = decrypt_env_item_plaintext(private_key, &value)
                .map_err(|e| format!("failed to decrypt '{key}': {e}, nothing changed"))?;
            let ciphertext = encrypt_env_item(new_public_key, &plain).map_err(|e| e.to_string())?;
            ciphertexts.push(ciphertext.clone());
            ciphertext
        } else if is_public_key_name(&key)
            && match old_public_key {
                Some(pk) => pk == value.trim(),
                None => own_public_key_names.contains(&key),
            }
        {
            public_key_replaced = true;
            new_public_key.to_owned()
        } else {
            output.push_str(&entry);
            continue;
        };
        let range = value_range(&entry, value_start, is_properties);
        output.push_str(&entry[..range.start]);
        output.push_str(&new_value);
        output.push_str(&entry[range.end..]);
    }
    let new_entries = parse_env_content_ordered(&output, is_properties)
        .map_err(|_| "the rotated content can not be parsed, nothing changed")?;
    check_rotated_entries(raw_entries, &new_entries, &ciphertexts)?;
    Ok(RotatedContent {
        content: output,
        reencrypted: ciphertexts.len(),
        public_key_replaced,
    })
}

/// Confirm that `new_entries` are `old_entries` with every `encrypted:` value replaced by the next
/// one of `ciphertexts`, and nothing else changed but public keys. All are in file order with
/// duplicates included: comparing deduplicated entries or counts would miss a ciphertext that was
/// not rotated.
fn check_rotated_entries(
    old_entries: &[(String, String)],
    new_entries: &[(String, String)],
    ciphertexts: &[String],
) -> Result<(), String> {
    let mut ciphertexts = ciphertexts.iter();
    for ((key, old_value), (new_key, new_value)) in old_entries.iter().zip(new_entries) {
        let expected = if old_value.starts_with("encrypted:") {
            ciphertexts.next()
        } else if is_public_key_name(key) {
            Some(new_value)
        } else {
            Some(old_value)
        };
        if new_key != key || expected != Some(new_value) {
            return Err(format!(
                "can not rotate the entry of '{key}', nothing changed"
            ));
        }
    }
    if new_entries.len() != old_entries.len() || ciphertexts.next().is_some() {
        return Err("the rotated content has other entries, nothing changed".to_owned());
    }
    Ok(())
}

/// Byte range of the value in the text of an `entry`, continuation lines included, but without
/// surrounding quotes, line ending and (dotenv) trailing inline comment.
fn value_range(entry: &str, value_start: usize, is_properties: bool) -> Range<usize> {
    let value_text = entry[value_start..].trim_end_matches(['\r', '\n']);
    for quote in ['"', '\''] {
        if let Some(inner) = value_text.strip_prefix(quote)
            && let Some(len) = inner.find(quote)
        {
            return value_start + 1..value_start + 1 + len;
        }
    }
    let len = if is_properties {
        // no inline comments: the value is the rest of the entry
        value_text.len()
    } else {
        value_text
            .find(char::is_whitespace)
            .unwrap_or(value_text.len())
    };
    value_start..value_start + len
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::crypt_util::decrypt_env_item;

    fn raw_of(content: &str) -> Vec<(String, String)> {
        parse_env_content_ordered(content, false).unwrap()
    }

    #[test]
    fn test_stale_private_key_warning() {
        let key = "DOTENV_PRIVATE_KEY_PROD";
        assert!(stale_private_key_warning(".env.prod", key, true, false).is_none());

        let only_global = stale_private_key_warning(".env.prod", key, false, false).unwrap();
        assert!(only_global.contains("no .env.keys was updated"));
        assert!(only_global.contains("update DOTENV_PRIVATE_KEY_PROD"));
        assert!(only_global.contains("dotenvx keypair -f .env.prod"));
        assert!(!only_global.contains("current environment"));

        let env_var = stale_private_key_warning(".env.prod", key, true, true).unwrap();
        assert!(env_var.contains("set in the current environment"));
        assert!(!env_var.contains("no .env.keys was updated"));
    }

    fn names(name: &str) -> Vec<String> {
        vec![name.to_owned()]
    }

    #[test]
    fn test_rotate_content_without_old_public_key_keeps_other_profiles() {
        let new = EcKeyPair::generate();
        let dev = EcKeyPair::generate().get_pk_hex();
        let prod = EcKeyPair::generate().get_pk_hex();
        let content = format!(
            "DOTENV_PUBLIC_KEY_DEV=\"{dev}\"\nDOTENV_PUBLIC_KEY_PROD=\"{prod}\"\nDOTENV_PUBLIC_KEY_TEST=\nPLAIN=1\n"
        );
        let raw = raw_of(&content);
        // no own public key line: nothing is replaced, the caller adds a header
        let rotated = rotate_content(
            &content,
            false,
            &raw,
            None,
            None,
            &names("DOTENV_PUBLIC_KEY"),
            &new.get_pk_hex(),
        )
        .unwrap();
        assert!(!rotated.public_key_replaced);
        assert_eq!(rotated.content, content);
        // an empty own public key line is filled, the other profiles are kept
        let rotated = rotate_content(
            &content,
            false,
            &raw,
            None,
            None,
            &names("DOTENV_PUBLIC_KEY_TEST"),
            &new.get_pk_hex(),
        )
        .unwrap();
        assert!(rotated.public_key_replaced);
        assert_eq!(
            rotated.content,
            format!(
                "DOTENV_PUBLIC_KEY_DEV=\"{dev}\"\nDOTENV_PUBLIC_KEY_PROD=\"{prod}\"\nDOTENV_PUBLIC_KEY_TEST={}\nPLAIN=1\n",
                new.get_pk_hex()
            )
        );
    }

    #[test]
    fn test_rotate_content_keeps_lines_and_plain_values() {
        let old = EcKeyPair::generate();
        let new = EcKeyPair::generate();
        let enc = |v: &str| encrypt_env_item(&old.get_pk_hex(), v).unwrap();
        let content = format!(
            "# ---\n  # indented comment\nDOTENV_PUBLIC_KEY=\"{}\"\n\nexport TOKEN={}\nPLAIN=hello\nNAME_PLAIN=\"a\\\"b\"\nSECRET=\"{}\" # inline\n",
            old.get_pk_hex(),
            enc("tok"),
            enc("s3cret"),
        );
        let raw = raw_of(&content);
        let rotated = rotate_content(
            &content,
            false,
            &raw,
            Some(&old.get_sk_hex()),
            Some(&old.get_pk_hex()),
            &names("DOTENV_PUBLIC_KEY"),
            &new.get_pk_hex(),
        )
        .unwrap();
        assert_eq!(rotated.reencrypted, 2);
        assert!(rotated.public_key_replaced);
        let out = rotated.content;
        assert!(out.contains("  # indented comment\n"));
        assert!(out.contains("PLAIN=hello\n"));
        assert!(out.contains("NAME_PLAIN=\"a\\\"b\"\n"));
        assert!(out.contains(" # inline\n"));
        assert!(out.contains(&format!("DOTENV_PUBLIC_KEY=\"{}\"\n", new.get_pk_hex())));
        assert!(!out.contains(&old.get_pk_hex()));
        assert_eq!(out.lines().count(), content.lines().count());
        let entries: std::collections::HashMap<String, String> = raw_of(&out).into_iter().collect();
        let dec = |k: &str| decrypt_env_item(&new.get_sk_hex(), &entries[k]).unwrap();
        assert_eq!(dec("TOKEN"), "tok");
        assert_eq!(dec("SECRET"), "s3cret");
        assert_eq!(entries["PLAIN"], "hello");
    }

    #[test]
    fn test_rotate_content_aborts_on_wrong_key() {
        let old = EcKeyPair::generate();
        let other = EcKeyPair::generate();
        let content = format!("A={}\n", encrypt_env_item(&old.get_pk_hex(), "x").unwrap());
        let result = rotate_content(
            &content,
            false,
            &raw_of(&content),
            Some(&other.get_sk_hex()),
            None,
            &names("DOTENV_PUBLIC_KEY"),
            &other.get_pk_hex(),
        );
        assert!(result.is_err());
    }

    #[test]
    fn test_rotate_content_aborts_when_a_ciphertext_is_missed() {
        let old = EcKeyPair::generate();
        let new = EcKeyPair::generate();
        let enc = encrypt_env_item(&old.get_pk_hex(), "x").unwrap();
        // wrapped inside a quote that doesn't start the value: the parser reads it, but the entry
        // ends at its first line for the scanner
        let (head, tail) = enc.split_at(40);
        let content = format!("A={enc}\nA={enc}\nW={head}\"\n{tail}\"\n");
        let raw = raw_of(&content);
        assert_eq!(raw.len(), 3);
        let error = rotate_content(
            &content,
            false,
            &raw,
            Some(&old.get_sk_hex()),
            Some(&old.get_pk_hex()),
            &names("DOTENV_PUBLIC_KEY"),
            &new.get_pk_hex(),
        )
        .err()
        .unwrap();
        assert!(error.contains("'W'"), "{error}");
    }

    #[test]
    fn test_check_rotated_entries() {
        let entries = |items: &[(&str, &str)]| -> Vec<(String, String)> {
            items
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect()
        };
        let old = entries(&[
            ("DOTENV_PUBLIC_KEY", "old"),
            ("A", "encrypted:1"),
            ("A", "encrypted:1"),
            ("P", "plain"),
        ]);
        let ciphertexts = ["encrypted:2".to_owned(), "encrypted:3".to_owned()];
        let check = |new: &[(&str, &str)]| check_rotated_entries(&old, &entries(new), &ciphertexts);
        let pk = ("DOTENV_PUBLIC_KEY", "new");
        let (a2, a3, p) = (("A", "encrypted:2"), ("A", "encrypted:3"), ("P", "plain"));
        assert!(check(&[pk, a2, a3, p]).is_ok());
        // a value that was not re-encrypted, a changed value or key, a lost or an added entry
        assert!(check(&[pk, a2, ("A", "encrypted:1"), p]).is_err());
        assert!(check(&[pk, a2, a3, ("P", "other")]).is_err());
        assert!(check(&[pk, a2, a3, ("Q", "plain")]).is_err());
        assert!(check(&[pk, a2, a3]).is_err());
        assert!(check(&[pk, a2, a3, p, p]).is_err());
    }

    #[test]
    fn test_rotate_content_properties() {
        let old = EcKeyPair::generate();
        let new = EcKeyPair::generate();
        let enc = encrypt_env_item(&old.get_pk_hex(), "pwd").unwrap();
        let content = format!(
            "dotenv.public.key={}\napp.name=demo\nserver.port: 8080\ndb.password: {enc}\n",
            old.get_pk_hex()
        );
        let raw = parse_env_content_ordered(&content, true).unwrap();
        let rotated = rotate_content(
            &content,
            true,
            &raw,
            Some(&old.get_sk_hex()),
            Some(&old.get_pk_hex()),
            &names("dotenv.public.key"),
            &new.get_pk_hex(),
        )
        .unwrap();
        assert_eq!(rotated.reencrypted, 1);
        let out = rotated.content;
        assert!(out.contains("app.name=demo\nserver.port: 8080\n"));
        assert!(out.contains(&format!("dotenv.public.key={}\n", new.get_pk_hex())));
        let line = out
            .lines()
            .find(|l| l.starts_with("db.password: "))
            .unwrap();
        let value = line.trim_start_matches("db.password: ");
        assert_eq!(decrypt_env_item(&new.get_sk_hex(), value).unwrap(), "pwd");
    }
}
