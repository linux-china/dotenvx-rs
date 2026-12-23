use crate::commands::crypt_util::{decrypt_env_item, decrypt_env_item_plaintext, decrypt_value};
use crate::commands::encrypt::inline_comment;
use crate::commands::model::EnvFile;
use crate::commands::{
    FileKind, compile_key_patterns, dotenv_value_text, ending_of, entry_line_count,
    get_env_file_arg, get_private_key, get_private_key_for_file, get_private_key_for_public_key,
    get_public_key_from_text_file, is_encrypted_value_text, is_properties_file, is_public_key_name,
    is_remote_env_file, parse_properties, path_file_name, properties_escape,
    public_key_names_for_file, read_content_from_dotenv_url, resign_env_file_if_signed,
    split_assignment, split_lines, std_output, unquote_properties_value,
};
use clap::ArgMatches;
use colored::Colorize;
use dotenvx_rs::common::get_profile_name_from_file;
use dotenvx_rs::raw_env::{parse_expanded, raw_value_of_plaintext};
use indexmap::IndexMap;
use std::collections::{HashMap, VecDeque};
use std::fs;
use std::io::Cursor;

pub fn decrypt_command(command_matches: &ArgMatches, profile: &Option<String>) {
    if let Some(arg_value) = command_matches.get_one::<String>("value") {
        decrypt_value(profile, arg_value);
        return;
    }
    let env_file = get_env_file_arg(command_matches, profile);
    if command_matches.get_flag("verify") {
        verify_signature(&env_file);
        return;
    }
    // `--format` only makes sense on stdout: it implies `--stdout` instead of being silently
    // ignored while the file is rewritten in place (review §3.16)
    let is_stdout =
        command_matches.get_flag("stdout") || command_matches.get_one::<String>("format").is_some();
    let is_dump = command_matches.get_flag("dump");
    let is_remote_env = is_remote_env_file(&env_file);
    // a remote env file can't be written back: only print the decrypted content (review 2.7)
    if is_remote_env && !is_stdout && !is_dump {
        eprintln!(
            "{}",
            format!("✘ remote env file can only be decrypted with --stdout or --dump ({env_file})")
                .red()
        );
        std::process::exit(1);
    }
    let file_name = env_file_name(&env_file);
    if !is_remote_env {
        if !std::path::Path::new(&env_file).exists() {
            // `--if-exists`: a missing env file is not an error, e.g. for the python wrapper (review §3.19)
            if command_matches.get_flag("if-exists") {
                return;
            }
            eprintln!(
                "{}",
                format!("✘ The specified env file '{env_file}' does not exist.").red()
            );
            std::process::exit(1);
        }
        // only print other text files (`.xml`, `.json`, ...); `*.env` is a dotenv file, as in `encrypt`
        if FileKind::of(&file_name) == FileKind::Other {
            if let Err(e) = decrypt_normal_text_file(&env_file) {
                eprintln!("{}", format!("✘ {e}").red());
                std::process::exit(1);
            }
            return;
        }
    }
    let is_properties = is_properties_file(&file_name);
    // read the content once: the remote file is fetched once, and the entries match the rewritten lines
    let file_content = match read_env_content(&env_file) {
        Ok(content) => content,
        Err(e) => {
            eprintln!("{}", format!("✘ failed to read {env_file}: {e}").red());
            std::process::exit(1);
        }
    };
    // in file order, a key may occur more than once (review #1); the plaintexts as encrypted,
    // a template keeps its marker until it is written back (review §2.2)
    let ordered_entries = match decrypt_env_plaintexts_ordered(&env_file, &file_content) {
        Ok(entries) => entries,
        Err(e) => {
            eprintln!("{}", format!("✘ failed to decrypt {env_file}: {e}").red());
            std::process::exit(1);
        }
    };
    // file order, a duplicated key keeps its first position and its last value (review §3.17)
    let format = command_matches.get_one::<String>("format");
    let mut entries: IndexMap<String, String> = if !is_dump && format.is_some_and(|f| f == "shell")
    {
        match expand_env_plaintexts(&env_file, &file_content, &ordered_entries) {
            Ok(entries) => entries,
            Err(e) => {
                eprintln!("{}", format!("✘ failed to load {env_file}: {e}").red());
                std::process::exit(1);
            }
        }
    } else {
        raw_entries(&ordered_entries)
    };
    let env_keys = command_matches.get_many::<String>("keys");
    let mut hint = format!(".env file({env_file})");
    if let Some(keys) = env_keys {
        let patterns = match compile_key_patterns(keys, &env_file) {
            Ok(patterns) => patterns,
            Err(e) => {
                eprintln!("{}", format!("✘ {e}").red());
                std::process::exit(1);
            }
        };
        entries.retain(|key, _| patterns.matches(key));
        hint = format!("keys in .env file: {env_file}");
    }
    // check dump flag
    if is_dump {
        unsafe {
            std::env::set_var("NO_COLOR", "1");
        }
        std_output(&entries, &Some(&"json".to_string()));
        return;
    }
    // stdout with format shell, json or csv
    if is_stdout
        && let Some(fmt) = format
        && fmt != "text"
    {
        std_output(&entries, &Some(fmt));
        if fmt == "shell" {
            println!("# Run this command to configure your shell:");
            println!("# eval $(dotenvx decrypt -f {env_file} --stdout --format shell)");
        }
        return;
    }
    // split_assignment detects .properties by the suffix, a URL may end with a query string
    let syntax_hint = if is_properties { ".properties" } else { ".env" };
    // every occurrence of a key is decrypted with its own value, consumed in file order (review #1)
    let mut values: HashMap<String, VecDeque<String>> = HashMap::new();
    for (key, value) in ordered_entries {
        values.entry(key).or_default().push_back(value);
    }
    // every line keeps its own line ending, a CRLF file stays CRLF (review §1.3)
    let (lines, raw_lines) = split_lines(&file_content);
    let mut new_content = String::with_capacity(file_content.len());
    let mut is_changed = false;
    let mut i = 0;
    // only `encrypted:` values are rewritten, keeping indentation and the `export ` prefix (review #1)
    while i < lines.len() {
        let assignment = split_assignment(syntax_hint, lines[i]);
        let line_count = if assignment.is_some() {
            entry_line_count(syntax_hint, &lines, i)
        } else {
            1
        };
        let end = (i + line_count.max(1)).min(lines.len());
        let replacement = assignment.and_then(|(prefix, key, value_text)| {
            // consume this occurrence's value even when the entry is kept, so that later
            // occurrences of the same key stay aligned with the parser
            let value = values.get_mut(key).and_then(VecDeque::pop_front)?;
            if !is_encrypted_value_text(value_text) || !entries.contains_key(key) {
                return None;
            }
            if is_properties {
                return Some(format!(
                    "{prefix}{key}={}",
                    properties_escape(&raw_value_of_plaintext(&value))
                ));
            }
            let new_value = dotenv_value_text(&value);
            // keep the trailing inline comment that `encrypt` preserved, which may sit on the
            // last line of a wrapped ciphertext (review §2.7)
            let mut entry_value = value_text.to_string();
            for line in &lines[i + 1..end] {
                entry_value.push('\n');
                entry_value.push_str(line);
            }
            Some(match inline_comment(&entry_value) {
                Some(comment) => format!("{prefix}{key}={new_value} {comment}"),
                None => format!("{prefix}{key}={new_value}"),
            })
        });
        if let Some(new_line) = replacement {
            // the whole entry is replaced, continuation lines of a wrapped ciphertext included,
            // the new line takes the ending of the entry's last line
            new_content.push_str(&new_line);
            new_content.push_str(ending_of(raw_lines[end - 1]));
            is_changed = true;
        } else {
            raw_lines[i..end]
                .iter()
                .for_each(|l| new_content.push_str(l));
        }
        i = end;
    }
    // stdout with text format
    if is_stdout {
        print!("{new_content}");
        if !new_content.is_empty() && !new_content.ends_with('\n') {
            println!();
        }
        return;
    }
    if !is_changed {
        println!("{}", format!("✔ no changes ({env_file})").green());
        return;
    }
    let new_file_content = new_content;
    // decrypted .env now holds plaintext secrets, write it owner-only on Unix
    if let Err(e) = crate::commands::write_private_file(&env_file, new_file_content.as_bytes()) {
        eprintln!("{}", format!("✘ failed to write {env_file}: {e}").red());
        std::process::exit(1);
    }
    println!("{}", format!("✔ {hint} decrypted ({env_file})").green());
    resign_env_file_if_signed(&env_file, &file_content);
}

/// File name of a local path or the last path segment of a URL (query and fragment removed).
fn env_file_name(env_file: &str) -> String {
    path_file_name(env_file).to_string()
}

pub(crate) fn read_env_content(env_file: &str) -> Result<String, Box<dyn std::error::Error>> {
    if is_remote_env_file(env_file) {
        read_content_from_dotenv_url(env_file, None)
    } else {
        Ok(fs::read_to_string(env_file)?)
    }
}

pub fn decrypt_env_entries(
    env_file: &str,
) -> Result<HashMap<String, String>, Box<dyn std::error::Error>> {
    let content = read_env_content(env_file)?;
    decrypt_env_content(env_file, &content)
}

/// Like [`decrypt_env_entries`], but of `content` already read from `env_file` (see
/// [`read_env_content`]), and the entries are in file order (review §3.17): a duplicated key
/// keeps its first position and its last value. Reading and decrypting are separate steps, so
/// the caller can tell a read error from a parse or decrypt error (review §3.9).
pub fn decrypt_env_entries_ordered(
    env_file: &str,
    content: &str,
) -> Result<IndexMap<String, String>, Box<dyn std::error::Error>> {
    Ok(decrypt_env_content_ordered(env_file, content)?
        .into_iter()
        .collect())
}

/// The entries of [`decrypt_env_plaintexts_ordered`] with their values as written.
fn raw_entries(plaintexts: &[(String, String)]) -> IndexMap<String, String> {
    plaintexts
        .iter()
        .map(|(key, plaintext)| (key.clone(), raw_value_of_plaintext(plaintext)))
        .collect()
}

/// Like [`decrypt_env_entries_ordered`], but with the values to load into a shell
/// (`--format shell`): `$VAR` / `${VAR}` are expanded, see [`expand_env_plaintexts`].
pub fn load_env_entries_ordered(
    env_file: &str,
    content: &str,
) -> Result<IndexMap<String, String>, Box<dyn std::error::Error>> {
    let plaintexts = decrypt_env_plaintexts_ordered(env_file, content)?;
    expand_env_plaintexts(env_file, content, &plaintexts)
}

/// The value of `key` to load into a shell, `raw_value` is its decrypted value as written.
///
/// Expanding a reference needs the other entries of the file, which may be encrypted: they are
/// only decrypted when the value may have one, so other plain values still need no private key.
pub fn load_env_value(
    env_file: &str,
    key: &str,
    raw_value: String,
) -> Result<String, Box<dyn std::error::Error>> {
    if !raw_value.contains('$') || is_properties_file(env_file) {
        return Ok(raw_value);
    }
    let content = read_env_content(env_file)?;
    let mut may_have_references = false;
    for entry in dotenvx_rs::raw_env::from_read_iter(Cursor::new(content.as_bytes())).entries() {
        let entry = entry?;
        if entry.key == key {
            // the last one wins; whether a ciphertext is a template is only known once decrypted
            may_have_references = entry.has_references() || entry.value.starts_with("encrypted:");
        }
    }
    if !may_have_references {
        return Ok(raw_value);
    }
    let mut entries = load_env_entries_ordered(env_file, &content)?;
    Ok(entries.swap_remove(key).unwrap_or(raw_value))
}

/// The entries of `content` with `$VAR` / `${VAR}` expanded by the same parser as `run`, so that
/// `eval "$(dotenvx decrypt --format shell)"` sets the values that `run` injects.
///
/// `plaintexts` are the entries of `content` as [`decrypt_env_plaintexts_ordered`] gives them, with
/// the private key found by the CLI, for remote files too. The keys of a `.properties` file are not
/// environment variables, and its `${...}` belong to the framework that reads it: they are kept.
fn expand_env_plaintexts(
    env_file: &str,
    content: &str,
    plaintexts: &[(String, String)],
) -> Result<IndexMap<String, String>, Box<dyn std::error::Error>> {
    if is_properties_file(env_file) {
        return Ok(raw_entries(plaintexts));
    }
    // both parsers read the same entries in the same order
    let mut plaintexts = plaintexts.iter();
    let mut current_key = String::new();
    let expanded = parse_expanded(
        content.as_bytes(),
        |name| std::env::var(name).ok(),
        |key, raw_value| {
            current_key = key.to_owned();
            let plaintext = plaintexts.next();
            debug_assert!(plaintext.is_some_and(|(k, _)| k == key));
            Ok(plaintext
                .filter(|_| raw_value.starts_with("encrypted:"))
                .map(|(_, plaintext)| plaintext.clone()))
        },
    );
    match expanded {
        Ok(entries) => Ok(entries.into_iter().collect()),
        // the content was parsed before, only the expansion can fail; the error of the parser has
        // the text of the value, which may be a secret
        Err(_) => Err(format!(
            "can not expand the `$` in the value of `{current_key}`, write a literal `$` as `\\$` or use single quotes"
        )
        .into()),
    }
}

/// The raw (not decrypted) entries of `env_file`: `encrypted:` values are kept as they are.
pub fn read_env_items(
    env_file: &str,
) -> Result<HashMap<String, String>, Box<dyn std::error::Error>> {
    let content = read_env_content(env_file)?;
    parse_env_content(&content, is_properties_file(env_file))
}

/// The entries of `env_file` as they are encrypted: `encrypted:` values are kept as they are, a
/// plain value is its plaintext to encrypt, see [`dotenvx_rs::raw_env::plaintext_to_encrypt`]:
/// a value with `$VAR` references is a template (review §2.2).
pub fn read_env_plaintexts(
    env_file: &str,
) -> Result<HashMap<String, String>, Box<dyn std::error::Error>> {
    let content = read_env_content(env_file)?;
    parse_env_plaintexts(&content, is_properties_file(env_file))
}

/// [`read_env_plaintexts`] of the text of a single entry, `None` if it holds no assignment.
pub fn parse_env_entry_plaintext(entry_text: &str, is_properties: bool) -> Option<String> {
    parse_env_plaintexts(entry_text, is_properties)
        .ok()?
        .into_values()
        .next()
}

fn parse_env_plaintexts(
    content: &str,
    is_properties: bool,
) -> Result<HashMap<String, String>, Box<dyn std::error::Error>> {
    if is_properties {
        return parse_env_content(content, is_properties);
    }
    let mut entries = HashMap::new();
    for entry in dotenvx_rs::raw_env::from_read_iter(Cursor::new(content.as_bytes())).entries() {
        let entry = entry?;
        let plaintext = entry.plaintext_to_encrypt();
        entries.insert(entry.key, plaintext);
    }
    Ok(entries)
}

/// Parse the text of a single entry (continuation lines included), `None` if it holds no assignment.
pub fn parse_env_entry(entry_text: &str, is_properties: bool) -> Option<String> {
    parse_env_content(entry_text, is_properties)
        .ok()?
        .into_values()
        .next()
}

/// Parse `content` (the content of `env_file`, a local path or a URL) and decrypt its `encrypted:` values.
fn decrypt_env_content(
    env_file: &str,
    content: &str,
) -> Result<HashMap<String, String>, Box<dyn std::error::Error>> {
    Ok(decrypt_env_content_ordered(env_file, content)?
        .into_iter()
        .collect())
}

/// Like [`decrypt_env_content`], but keeps the entries in file order, duplicated keys included.
fn decrypt_env_content_ordered(
    env_file: &str,
    content: &str,
) -> Result<Vec<(String, String)>, Box<dyn std::error::Error>> {
    Ok(decrypt_env_plaintexts_ordered(env_file, content)?
        .into_iter()
        .map(|(key, plaintext)| (key, raw_value_of_plaintext(&plaintext)))
        .collect())
}

/// Like [`decrypt_env_content_ordered`], but a decrypted value is its plaintext as encrypted:
/// a template keeps its marker (review §2.2), see [`decrypt_env_item_plaintext`].
fn decrypt_env_plaintexts_ordered(
    env_file: &str,
    content: &str,
) -> Result<Vec<(String, String)>, Box<dyn std::error::Error>> {
    let is_properties = is_properties_file(env_file);
    let items = parse_env_content_ordered(content, is_properties)?;
    if !items.iter().any(|(_, v)| v.starts_with("encrypted:")) {
        return Ok(items);
    }
    let private_key = if is_remote_env_file(env_file) {
        let item_map: HashMap<String, String> = items.iter().cloned().collect();
        private_key_for_remote(env_file, &item_map)?
    } else {
        get_private_key_for_file(env_file)?
    };
    items
        .into_iter()
        .map(|(key, value)| {
            if value.starts_with("encrypted:") {
                let plain = decrypt_env_item_plaintext(&private_key, &value)
                    .map_err(|e| format!("failed to decrypt {key}: {e}"))?;
                Ok((key, plain))
            } else {
                Ok((key, value))
            }
        })
        .collect()
}

fn parse_env_content(
    content: &str,
    is_properties: bool,
) -> Result<HashMap<String, String>, Box<dyn std::error::Error>> {
    Ok(parse_env_content_ordered(content, is_properties)?
        .into_iter()
        .collect())
}

/// The entries of `content` in file order, a duplicated key occurs once per assignment.
pub(crate) fn parse_env_content_ordered(
    content: &str,
    is_properties: bool,
) -> Result<Vec<(String, String)>, Box<dyn std::error::Error>> {
    let mut entries: Vec<(String, String)> = Vec::new();
    if is_properties {
        for (key, value) in parse_properties(content)? {
            entries.push((key, unquote_properties_value(value)));
        }
    } else {
        for item in dotenvx_rs::raw_env::from_read_iter(Cursor::new(content.as_bytes())) {
            entries.push(item?);
        }
    }
    Ok(entries)
}

/// The private key for `items`, the raw entries of `env_file` (a local path or a URL):
/// a remote file uses the public key declared in its own content, see [`private_key_for_remote`].
pub fn private_key_for_env_items(
    env_file: &str,
    items: &HashMap<String, String>,
) -> Result<String, Box<dyn std::error::Error>> {
    if is_remote_env_file(env_file) {
        private_key_for_remote(env_file, items)
    } else {
        get_private_key_for_file(env_file)
    }
}

/// The private key of a remote env file: matched against the public key declared in the remote content,
/// never against a local file with the same name (review 2.7).
fn private_key_for_remote(
    env_file: &str,
    items: &HashMap<String, String>,
) -> Result<String, Box<dyn std::error::Error>> {
    let file_name = env_file_name(env_file);
    let profile_name = get_profile_name_from_file(&file_name);
    let clean = |v: &String| v.trim().trim_matches('"').to_owned();
    let mut public_key = public_key_names_for_file(&file_name)
        .iter()
        .filter_map(|name| items.get(name))
        .map(clean)
        .find(|v| !v.is_empty());
    if public_key.is_none() {
        let mut keys: Vec<String> = items
            .iter()
            .filter(|(k, _)| is_public_key_name(k))
            .map(|(_, v)| clean(v))
            .filter(|v| !v.is_empty())
            .collect();
        keys.sort();
        keys.dedup();
        if keys.len() == 1 {
            public_key = keys.pop();
        }
    }
    match public_key {
        Some(public_key) => get_private_key_for_public_key(&public_key, &profile_name, None),
        None => get_private_key(&profile_name),
    }
}

/// Check the signature of the env file, exit with 1 if the file is unsigned, the signature is invalid
/// or the file can't be parsed, same as the `verify` sub command (review #9).
fn verify_signature(env_file_path: &str) {
    let Ok(env_file) = EnvFile::from(env_file_path) else {
        eprintln!(
            "{}",
            format!("✘ Failed to parse the env file: {env_file_path}").red()
        );
        std::process::exit(1);
    };
    if !env_file.is_signed() {
        eprintln!(
            "{}",
            format!("✘ The env file is not signed ({env_file_path})").red()
        );
        std::process::exit(1);
    }
    if !env_file.is_verified() {
        eprintln!(
            "{}",
            format!("✘ The env file is signed, but the signature is invalid ({env_file_path})")
                .red()
        );
        std::process::exit(1);
    }
    println!(
        "{}",
        format!("✔ The env file is signed, and the signature is valid ({env_file_path})").green()
    );
}

/// Print the text file with its `encrypted:` values decrypted. Any failure (no public key, no
/// private key, unreadable file or a value that can't be decrypted) is returned as an error, so
/// the command exits with 1 (review §2.9).
fn decrypt_normal_text_file(text_file_path: &str) -> Result<(), String> {
    let public_key = get_public_key_from_text_file(text_file_path)
        .ok_or_else(|| format!("Failed to get public key from the text file: {text_file_path}"))?;
    let profile_name = get_profile_name_from_file(text_file_path);
    let private_key =
        get_private_key_for_public_key(&public_key, &profile_name, Some(text_file_path))
            .map_err(|_| format!("Failed to get private key for the public key: {public_key}"))?;
    let file_content = fs::read_to_string(text_file_path)
        .map_err(|e| format!("Failed to read the text file: {text_file_path}: {e}"))?;
    let mut failed = 0;
    for line in file_content.lines() {
        if let Some((_, rest)) = line.split_once("encrypted:") {
            let encrypted_value = rest
                .split([' ', '\'', '"', '<', '>'])
                .next()
                .unwrap_or_default();
            if let Ok(plain_value) = decrypt_env_item(&private_key, encrypted_value) {
                println!(
                    "{}",
                    line.replace(&format!("encrypted:{encrypted_value}"), &plain_value)
                );
            } else {
                failed += 1;
                println!("{line}")
            }
        } else {
            println!("{line}");
        }
    }
    if failed > 0 {
        return Err(format!(
            "Failed to decrypt {failed} value(s) in {text_file_path}, please check the private key."
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use crate::commands::crypt_util::{EcKeyPair, encrypt_env_item};
    use std::fs;

    /// A temporary dir with `name` (public key header + `body`) and a `.env.keys` holding `key_pair`.
    fn env_dir_with_key(
        name: &str,
        body: &str,
        key_pair: &EcKeyPair,
    ) -> (tempfile::TempDir, String) {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join(name);
        let header = if name.ends_with(".properties") {
            format!("dotenv.public.key={}\n", key_pair.get_pk_hex())
        } else {
            format!("DOTENV_PUBLIC_KEY=\"{}\"\n", key_pair.get_pk_hex())
        };
        fs::write(&file, format!("{header}{body}")).unwrap();
        fs::write(
            dir.path().join(".env.keys"),
            format!("DOTENV_PRIVATE_KEY={}\n", key_pair.get_sk_hex()),
        )
        .unwrap();
        let path = file.to_str().unwrap().to_string();
        (dir, path)
    }

    #[test]
    fn test_decrypt_dotenv() {
        // generated key pair in a temp dir: no dependency on the repository's .env (review §5.1)
        let kp = EcKeyPair::generate();
        let secret = encrypt_env_item(&kp.get_pk_hex(), "s3cr3t$HOME").unwrap();
        let body = format!("API_TOKEN=\"{secret}\"\nPLAIN=hello\n");
        let (_dir, env_file) = env_dir_with_key(".env", &body, &kp);
        let entries = super::decrypt_env_entries(&env_file).unwrap();
        assert_eq!(entries["API_TOKEN"], "s3cr3t$HOME");
        assert_eq!(entries["PLAIN"], "hello");
        assert_eq!(entries["DOTENV_PUBLIC_KEY"], kp.get_pk_hex());
        // the raw items keep the encrypted value as it is
        let items = super::read_env_items(&env_file).unwrap();
        assert_eq!(items["API_TOKEN"], secret);
    }

    #[test]
    fn test_decrypt_dotenv_properties() {
        let kp = EcKeyPair::generate();
        let secret = encrypt_env_item(&kp.get_pk_hex(), "pass1").unwrap();
        let body = format!("db.password: {secret}\napp.name=demo\n");
        let (_dir, env_file) = env_dir_with_key("application.properties", &body, &kp);
        let entries = super::decrypt_env_entries(&env_file).unwrap();
        assert_eq!(entries["db.password"], "pass1");
        assert_eq!(entries["app.name"], "demo");
    }

    #[test]
    fn test_decrypt_dotenv_fails_with_wrong_or_corrupted_value() {
        let kp = EcKeyPair::generate();
        let other = EcKeyPair::generate();
        // encrypted with another public key: the private key can't decrypt it
        let foreign = encrypt_env_item(&other.get_pk_hex(), "x").unwrap();
        let (_dir, env_file) = env_dir_with_key(".env", &format!("A={foreign}\n"), &kp);
        let err = super::decrypt_env_entries(&env_file).unwrap_err();
        assert!(err.to_string().contains("failed to decrypt A"), "{err}");
        // a corrupted value is an error too, not a panic
        let (_dir, env_file) = env_dir_with_key(".env", "B=encrypted:not-base64!!\n", &kp);
        assert!(super::decrypt_env_entries(&env_file).is_err());
    }

    #[test]
    fn test_decrypt_dotenv_without_encrypted_values_needs_no_private_key() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join(".env");
        fs::write(&file, "A=1\nB=\"two words\"\n").unwrap();
        let entries = super::decrypt_env_entries(file.to_str().unwrap()).unwrap();
        assert_eq!(entries["A"], "1");
        assert_eq!(entries["B"], "two words");
        assert!(super::decrypt_env_entries(dir.path().join("none").to_str().unwrap()).is_err());
    }

    #[test]
    fn parse_keeps_duplicated_keys_in_order() {
        let entries = super::parse_env_content_ordered("X=one\nY=keep\nX=two\n", false).unwrap();
        let expected = [("X", "one"), ("Y", "keep"), ("X", "two")];
        assert_eq!(
            entries,
            expected.map(|(k, v)| (k.to_string(), v.to_string()))
        );
        let entries = super::parse_env_content_ordered("a=one\na=two\n", true).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].1, "one");
    }

    #[test]
    fn decrypt_text_file() {
        let kp = EcKeyPair::generate();
        let secret = encrypt_env_item(&kp.get_pk_hex(), "pass1").unwrap();
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join(".env.keys"),
            format!("DOTENV_PRIVATE_KEY={}\n", kp.get_sk_hex()),
        )
        .unwrap();
        let xml = dir.path().join("demo.xml");
        fs::write(
            &xml,
            format!(
                "<!-- dotenv.public.key={} -->\n<config><password>{secret}</password></config>\n",
                kp.get_pk_hex()
            ),
        )
        .unwrap();
        super::decrypt_normal_text_file(xml.to_str().unwrap()).unwrap();

        // a value encrypted with another key is reported as an error
        let foreign = encrypt_env_item(&EcKeyPair::generate().get_pk_hex(), "x").unwrap();
        fs::write(
            &xml,
            format!(
                "<!-- dotenv.public.key={} -->\n<a>{foreign}</a>\n",
                kp.get_pk_hex()
            ),
        )
        .unwrap();
        let err = super::decrypt_normal_text_file(xml.to_str().unwrap()).unwrap_err();
        assert!(err.contains("Failed to decrypt 1 value(s)"), "{err}");

        // no public key in the file
        fs::write(&xml, "<a>encrypted:abc</a>\n").unwrap();
        assert!(super::decrypt_normal_text_file(xml.to_str().unwrap()).is_err());
        // missing file
        assert!(super::decrypt_normal_text_file("tests/no-such-file.xml").is_err());
    }
}
