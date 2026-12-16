use crate::commands::crypt_util::encrypt_env_item;
use crate::commands::model::sign_and_update_env_file_content;
use crate::commands::{
    KeyPatterns, compile_key_patterns, construct_env_file_header, content_has_public_key_for_file,
    entry_line_count, get_env_file_arg, get_or_create_public_key_for_file,
    get_private_key_for_file, get_public_key_name_for_file, is_encrypted_value_text, is_plain_key,
    is_properties_file, is_public_key_name, is_sensitive_key, line_ending_of, split_assignment,
    split_lines, unquote_properties_value, update_env_file, with_line_ending,
    write_public_key_to_file,
};
use clap::ArgMatches;
use colored_json::Paint;
use java_properties::PropertiesIter;
use std::collections::{HashMap, VecDeque};
use std::fs;
use std::fs::File;
use std::io::BufReader;

/// Get or create the public key of the env file, exit with 1 instead of panicking on failure,
/// e.g. when the new private key can't be saved to a broken `.env.keys` (review §2.9).
fn public_key_or_exit(env_file: &str) -> String {
    match get_or_create_public_key_for_file(env_file) {
        // a malformed key (e.g. `dotenv.public.key=abc`) is reported before encrypting anything,
        // with the file it came from (review §2.1)
        Ok(public_key) => {
            if let Err(e) = encrypt_env_item(&public_key, "") {
                eprintln!("Error: invalid public key in {env_file} ({public_key}): {e}");
                std::process::exit(1);
            }
            public_key
        }
        Err(e) => {
            eprintln!("Error: {e}");
            std::process::exit(1);
        }
    }
}

pub fn encrypt_command(command_matches: &ArgMatches, profile: &Option<String>) {
    let env_file = get_env_file_arg(command_matches, profile);
    let env_keys = command_matches.get_many::<String>("keys");
    let is_stdout = command_matches.get_flag("stdout");
    let is_sign_required = command_matches.get_flag("sign");
    // validate the key patterns before touching any file or key
    let patterns: Option<KeyPatterns> =
        match env_keys.map(|keys| compile_key_patterns(keys, &env_file)) {
            Some(Ok(patterns)) => Some(patterns),
            Some(Err(e)) => {
                eprintln!("Error: {e}");
                std::process::exit(1);
            }
            None => None,
        };
    let env_file_path = std::path::PathBuf::from(&env_file);
    if !env_file_path.exists() {
        // create default env file if it does not exist
        let public_key = public_key_or_exit(&env_file);
        println!("'{env_file}' does not exist, creating a new file with public key.");
        if let Err(e) = write_public_key_to_file(&env_file_path, &public_key) {
            eprintln!("Error: failed to write the public key to {env_file}: {e}");
            std::process::exit(1);
        }
        return;
    }
    let file_content = match fs::read_to_string(&env_file_path) {
        Ok(content) => content,
        Err(e) => {
            eprintln!("Error: failed to read {env_file}: {e}");
            std::process::exit(1);
        }
    };
    // resolve the public key only once for the whole command
    let public_key = public_key_or_exit(&env_file);
    let entries = match encrypt_env_entries(&env_file, &public_key) {
        Ok(entries) => entries,
        Err(e) => {
            eprintln!("Error: failed to parse {env_file}: {e}");
            std::process::exit(1);
        }
    };
    let mut hint = format!(".env file({env_file})");
    if patterns.is_some() {
        hint = format!("keys in .env file: {env_file}");
    }
    let (new_content, is_changed) =
        encrypt_content(&env_file, &file_content, entries, patterns.as_ref());
    // use the exact public key name for this file, the same check as `update_env_file`, see review #4:
    // a `DOTENV_PUBLIC_KEY_PROD` entry in `.env` must not count as `.env`'s own `DOTENV_PUBLIC_KEY`
    let has_public_key = content_has_public_key_for_file(&file_content, &env_file);
    // lines added to the file use its line ending, a CRLF file stays CRLF (review §1.3)
    let nl = line_ending_of(&file_content);
    // add the public key header when the file has none, also before signing an unchanged file and
    // for `--stdout`, otherwise `verify` can't find the public key of a signed file (review §3.10)
    let with_header = |body: &str| -> String {
        if has_public_key {
            body.to_string()
        } else {
            let public_key_name = get_public_key_name_for_file(&env_file);
            let header = construct_env_file_header(&public_key_name, &public_key, &None, &None);
            with_line_ending(&header, nl) + nl + body
        }
    };
    let with_final_newline = |content: String| -> String {
        if content.ends_with('\n') {
            content
        } else {
            content + nl
        }
    };
    if is_stdout {
        let new_content = with_header(&new_content);
        if is_sign_required {
            match add_or_replace_signature(&env_file, &new_content) {
                Ok(signed) => print!("{}", with_final_newline(signed)),
                Err(e) => sign_failed(&env_file, e),
            }
        } else {
            print!("{}", with_final_newline(new_content));
        }
        return;
    }
    // check content change, encrypt 丢失字段
    if !is_changed {
        if !is_sign_required {
            println!("{}", format!("✔ no changes ({env_file})").green());
        } else {
            let signed = add_or_replace_signature(&env_file, &with_header(&file_content))
                .unwrap_or_else(|e| sign_failed(&env_file, e));
            write_or_exit(&env_file_path, &with_final_newline(signed));
            println!("{}", format!("✔ sign added for ({env_file})").green());
        }
    } else {
        let new_file_content = with_header(&new_content);
        if is_sign_required {
            // signing must be the last step before writing: the content is not changed afterward
            let signed = add_or_replace_signature(&env_file, &new_file_content)
                .unwrap_or_else(|e| sign_failed(&env_file, e));
            write_or_exit(&env_file_path, &with_final_newline(signed));
            println!(
                "{}",
                format!("✔ {hint} encrypted and signed ({env_file})").green()
            );
        } else {
            update_env_file(&env_file, &public_key, &new_file_content);
            println!("{}", format!("✔ {hint} encrypted ({env_file})").green());
        }
    }
}

/// Exit with 1 when the file can't be signed, e.g. no matching private key (review §2.1).
fn sign_failed(env_file: &str, e: Box<dyn std::error::Error>) -> ! {
    eprintln!("Error: failed to sign {env_file}: {e}");
    std::process::exit(1);
}

fn write_or_exit(env_file_path: &std::path::Path, content: &str) {
    if let Err(e) = crate::commands::write_env_file(env_file_path, content.as_bytes()) {
        eprintln!("Error: failed to write {}: {e}", env_file_path.display());
        std::process::exit(1);
    }
}

/// Replace every assignment of `file_content` whose value was encrypted by this run, keep every
/// other line verbatim (review #1), line endings included (review §1.3). `entries` are the parsed
/// entries in file order, duplicates included: each occurrence of a key gets the encrypted text of
/// its own value, not the last one (review #15). Returns the new content and whether anything changed.
fn encrypt_content(
    env_file: &str,
    file_content: &str,
    entries: Vec<(String, String)>,
    patterns: Option<&KeyPatterns>,
) -> (String, bool) {
    let mut values: HashMap<String, VecDeque<String>> = HashMap::new();
    for (key, value) in entries {
        values.entry(key).or_default().push_back(value);
    }
    let is_properties = is_properties_file(env_file);
    let (lines, raw_lines) = split_lines(file_content);
    let mut new_content = String::with_capacity(file_content.len());
    let mut is_changed = false;
    let mut i = 0;
    while i < lines.len() {
        let assignment = split_assignment(env_file, lines[i]);
        let line_count = if assignment.is_some() {
            entry_line_count(env_file, &lines, i)
        } else {
            1
        };
        let end = (i + line_count.max(1)).min(lines.len());
        let replacement = assignment.and_then(|(prefix, key, value_text)| {
            // consume this occurrence's value even when the line is kept, so that later
            // occurrences of the same key stay aligned with the parser
            let encrypted = values.get_mut(key).and_then(VecDeque::pop_front)?;
            if is_public_key_name(key)
                || is_encrypted_value_text(value_text)
                || !encrypted.starts_with("encrypted:")
                || patterns.is_some_and(|ps| !ps.matches(key))
            {
                return None;
            }
            if is_properties {
                return Some(format!("{prefix}{key}={encrypted}"));
            }
            // keep the trailing inline comment, which may sit on the last line of a multi-line value
            let mut entry_value = value_text.to_string();
            for line in &lines[i + 1..end] {
                entry_value.push('\n');
                entry_value.push_str(line);
            }
            Some(match inline_comment(&entry_value) {
                Some(comment) => format!("{prefix}{key}=\"{encrypted}\" {comment}"),
                None => format!("{prefix}{key}=\"{encrypted}\""),
            })
        });
        if let Some(new_line) = replacement {
            // the new line takes the ending of the entry's last line
            new_content.push_str(&new_line);
            new_content.push_str(crate::commands::ending_of(raw_lines[end - 1]));
            is_changed = true;
        } else {
            // keep the whole entry, continuation lines of a multi-line value included
            raw_lines[i..end]
                .iter()
                .for_each(|l| new_content.push_str(l));
        }
        i = end;
    }
    (new_content, is_changed)
}

/// The trailing inline comment (`# note`) of a .env entry, `value_text` is the raw text after `=`.
pub(crate) fn inline_comment(value_text: &str) -> Option<&str> {
    let rest = match value_text.chars().next() {
        Some(quote @ ('"' | '\'')) => {
            let mut chars = value_text.char_indices().skip(1);
            let mut end = None;
            while let Some((idx, c)) = chars.next() {
                if c == '\\' && quote == '"' {
                    chars.next();
                } else if c == quote {
                    end = Some(idx + 1);
                    break;
                }
            }
            &value_text[end?..]
        }
        // an unquoted value ends at the first `#` that follows a whitespace
        _ => {
            let start = value_text
                .char_indices()
                .find(|&(idx, c)| c == '#' && value_text[..idx].ends_with(char::is_whitespace))?
                .0;
            &value_text[start..]
        }
    };
    let comment = rest.trim();
    comment.starts_with('#').then_some(comment)
}

/// Sign `env_file_content` with the private key that matches `env_file` (resolved by the file name,
/// not by the CLI `-p` profile), see review #6.
pub fn add_or_replace_signature(
    env_file: &str,
    env_file_content: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    let private_key = get_private_key_for_file(env_file)?;
    sign_and_update_env_file_content(&private_key, env_file_content)
}

pub fn encrypt_env_entries(
    env_file: &str,
    public_key: &str,
) -> Result<Vec<(String, String)>, Box<dyn std::error::Error>> {
    // in file order, duplicated keys included (review #15)
    let mut entries: Vec<(String, String)> = Vec::new();
    if is_properties_file(env_file) {
        let f = File::open(env_file)?;
        let reader = BufReader::new(f);
        // `read_into` takes no fallible callback: keep the first encryption error (e.g. an invalid
        // `dotenv.public.key`) and return it after the loop instead of panicking (review §2.1)
        let mut encrypt_error: Option<Box<dyn std::error::Error>> = None;
        PropertiesIter::new(reader).read_into(|key, value| {
            if encrypt_error.is_some() {
                return;
            }
            // strip the surrounding quotes like the read side (`read_dotenv_file`), otherwise
            // `db.password="secret"` would be encrypted as `"secret"` (review §2.3)
            let value = unquote_properties_value(value);
            if !value.starts_with("encrypted:") {
                // same (case-insensitive) rule as `set`, `sync` and `doctor`, see review #24
                if is_sensitive_key(&key) {
                    match encrypt_env_item(public_key, &value) {
                        Ok(encrypted_text) => entries.push((key, encrypted_text)),
                        Err(e) => encrypt_error = Some(e),
                    }
                } else {
                    entries.push((key, value));
                }
            } else {
                entries.push((key, value));
            }
        })?;
        if let Some(e) = encrypt_error {
            return Err(e);
        }
    } else {
        for entry in dotenvx_rs::raw_env::from_path_iter(env_file)?.entries() {
            let entry = entry?;
            // encrypt the value unless it is already encrypted or the key contains `_plain`
            // (case-insensitive, the same rule as `set`, review §3.4)
            if !is_plain_key(&entry.key) && !entry.value.starts_with("encrypted:") {
                // a value with `$VAR` references is encrypted as a template, so that it is still
                // expanded when loaded (review §2.2)
                let encrypted_text = encrypt_env_item(public_key, &entry.plaintext_to_encrypt())?;
                entries.push((entry.key, encrypted_text));
            } else {
                entries.push((entry.key, entry.value));
            }
        }
    }
    Ok(entries)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::crypt_util::{EcKeyPair, decrypt_env_item};

    #[test]
    fn test_encrypt_env_entries_dotenv() {
        let kp = EcKeyPair::generate();
        let (pk, sk) = (kp.get_pk_hex(), kp.get_sk_hex());
        let already = encrypt_env_item(&pk, "kept").unwrap();
        let dir = tempfile::tempdir().unwrap();
        let env_file = dir.path().join(".env");
        fs::write(
            &env_file,
            format!("API_TOKEN=s3cr3t\nAPP_NAME=demo\nHOST_PLAIN=localhost\ndb_plain=x\nOLD=\"{already}\"\n"),
        )
        .unwrap();
        let entries: HashMap<_, _> = encrypt_env_entries(env_file.to_str().unwrap(), &pk)
            .unwrap()
            .into_iter()
            .collect();
        // every value of a .env file is encrypted, except `_PLAIN` keys
        for (key, plain) in [("API_TOKEN", "s3cr3t"), ("APP_NAME", "demo")] {
            let encrypted = &entries[key];
            assert!(encrypted.starts_with("encrypted:"), "{key}: {encrypted}");
            assert_eq!(decrypt_env_item(&sk, encrypted).unwrap(), plain);
        }
        assert_eq!(entries["HOST_PLAIN"], "localhost");
        // the `_plain` rule is case-insensitive, like `set` (review §3.4)
        assert_eq!(entries["db_plain"], "x");
        // already encrypted values are kept as they are
        assert_eq!(entries["OLD"], already);
    }

    /// review §1.1: values with `$` must be encrypted as written, never expanded.
    #[test]
    fn test_encrypt_decrypt_keeps_dollar_values() {
        let kp = EcKeyPair::generate();
        let (pk, sk) = (kp.get_pk_hex(), kp.get_sk_hex());
        let dir = tempfile::tempdir().unwrap();
        let env_file = dir.path().join(".env");
        fs::write(
            &env_file,
            "A=pa$$word\nB=\"pa$word\"\nC=$HOME/bin\nD=${X}y\nE='$HOME'\nF=\"${HOME}\\$\"\n",
        )
        .unwrap();
        let expected = [
            ("A", "pa$$word"),
            ("B", "pa$word"),
            ("C", "$HOME/bin"),
            ("D", "${X}y"),
            ("E", "$HOME"),
            ("F", "${HOME}$"),
        ];
        let entries: HashMap<_, _> = encrypt_env_entries(env_file.to_str().unwrap(), &pk)
            .unwrap()
            .into_iter()
            .collect();
        // decrypt writes `K=<dotenv_double_quote>`; reading that back must give the original again
        let mut decrypted_file = String::new();
        for (key, plain) in expected {
            let decrypted = decrypt_env_item(&sk, &entries[key]).unwrap();
            assert_eq!(decrypted, plain, "{key}");
            decrypted_file.push_str(&format!(
                "{key}={}\n",
                crate::commands::dotenv_double_quote(&decrypted)
            ));
        }
        fs::write(&env_file, &decrypted_file).unwrap();
        let entries: HashMap<_, _> = encrypt_env_entries(env_file.to_str().unwrap(), &pk)
            .unwrap()
            .into_iter()
            .collect();
        for (key, plain) in expected {
            assert_eq!(
                decrypt_env_item(&sk, &entries[key]).unwrap(),
                plain,
                "{key}"
            );
        }
    }

    #[test]
    fn test_encrypt_env_entries_properties_only_sensitive_keys() {
        let kp = EcKeyPair::generate();
        let (pk, sk) = (kp.get_pk_hex(), kp.get_sk_hex());
        let dir = tempfile::tempdir().unwrap();
        let env_file = dir.path().join("application.properties");
        fs::write(
            &env_file,
            "server.port=8080\ndb.password=secret1\napi.token: token1\nDB_PASSWORD=secret2\n",
        )
        .unwrap();
        let entries: HashMap<_, _> = encrypt_env_entries(env_file.to_str().unwrap(), &pk)
            .unwrap()
            .into_iter()
            .collect();
        assert_eq!(entries["server.port"], "8080");
        assert_eq!(
            decrypt_env_item(&sk, &entries["db.password"]).unwrap(),
            "secret1"
        );
        assert_eq!(
            decrypt_env_item(&sk, &entries["api.token"]).unwrap(),
            "token1"
        );
        // upper-case keys are sensitive too (review #24)
        assert_eq!(
            decrypt_env_item(&sk, &entries["DB_PASSWORD"]).unwrap(),
            "secret2"
        );
    }

    /// review §2.3: a quoted `.properties` value is encrypted without its quotes, the same value
    /// `get` returns before encryption.
    #[test]
    fn test_encrypt_env_entries_properties_strips_quotes() {
        let kp = EcKeyPair::generate();
        let (pk, sk) = (kp.get_pk_hex(), kp.get_sk_hex());
        let already = encrypt_env_item(&pk, "kept").unwrap();
        let dir = tempfile::tempdir().unwrap();
        let env_file = dir.path().join("application.properties");
        fs::write(
            &env_file,
            format!("db.password=\"secret\"\napi.token=\"\napp.secret=\"{already}\"\n"),
        )
        .unwrap();
        let entries: HashMap<_, _> = encrypt_env_entries(env_file.to_str().unwrap(), &pk)
            .unwrap()
            .into_iter()
            .collect();
        assert_eq!(
            decrypt_env_item(&sk, &entries["db.password"]).unwrap(),
            "secret"
        );
        // a lone `"` is no quoted value and is kept as written
        assert_eq!(decrypt_env_item(&sk, &entries["api.token"]).unwrap(), "\"");
        // a quoted value that is already encrypted is not encrypted again
        assert_eq!(entries["app.secret"], already);
    }

    fn decrypted_lines(sk: &str, lines: &[String]) -> Vec<String> {
        lines
            .iter()
            .map(|line| match line.split_once("\"encrypted:") {
                Some((head, rest)) => {
                    let (token, tail) = rest.split_once('"').unwrap();
                    let plain = decrypt_env_item(sk, &format!("encrypted:{token}")).unwrap();
                    format!("{head}<{plain}>{tail}")
                }
                None => line.clone(),
            })
            .collect()
    }

    #[test]
    fn test_encrypt_content_duplicated_keys_and_inline_comments() {
        let kp = EcKeyPair::generate();
        let (pk, sk) = (kp.get_pk_hex(), kp.get_sk_hex());
        let dir = tempfile::tempdir().unwrap();
        let env_file = dir.path().join(".env");
        let content =
            "X=first\nX=second # note\nexport Q=\"a #b\" # quoted\nM=\"l1\nl2\" # multi\nX=third\n";
        fs::write(&env_file, content).unwrap();
        let env_file = env_file.to_str().unwrap();
        let entries = encrypt_env_entries(env_file, &pk).unwrap();
        let (new_content, changed) = encrypt_content(env_file, content, entries, None);
        assert!(changed);
        let lines: Vec<String> = new_content.lines().map(String::from).collect();
        assert_eq!(
            decrypted_lines(&sk, &lines),
            vec![
                "X=<first>",
                "X=<second> # note",
                "export Q=<a #b> # quoted",
                "M=<l1\nl2> # multi",
                "X=<third>",
            ]
        );
    }

    #[test]
    fn test_encrypt_content_key_filter_keeps_alignment() {
        let kp = EcKeyPair::generate();
        let (pk, sk) = (kp.get_pk_hex(), kp.get_sk_hex());
        let dir = tempfile::tempdir().unwrap();
        let env_file = dir.path().join(".env");
        let already = encrypt_env_item(&pk, "old").unwrap();
        let content = format!("A=\"{already}\"\nB=1\nA=new\n");
        fs::write(&env_file, &content).unwrap();
        let env_file = env_file.to_str().unwrap();
        let entries = encrypt_env_entries(env_file, &pk).unwrap();
        let patterns = compile_key_patterns(&["A".to_string()], env_file).unwrap();
        let (new_content, _) = encrypt_content(env_file, &content, entries, Some(&patterns));
        let lines: Vec<String> = new_content.lines().map(String::from).collect();
        assert_eq!(
            decrypted_lines(&sk, &lines),
            vec!["A=<old>", "B=1", "A=<new>"]
        );
    }

    #[test]
    fn test_inline_comment() {
        assert_eq!(inline_comment("value # note"), Some("# note"));
        assert_eq!(inline_comment("value#not"), None);
        assert_eq!(inline_comment("\"a \\\" # b\" # c"), Some("# c"));
        assert_eq!(inline_comment("'a # b'"), None);
        assert_eq!(inline_comment("plain"), None);
    }

    #[test]
    fn test_encrypt_env_entries_missing_file() {
        let kp = EcKeyPair::generate();
        assert!(encrypt_env_entries("/nonexistent/dir/.env", &kp.get_pk_hex()).is_err());
    }
}
