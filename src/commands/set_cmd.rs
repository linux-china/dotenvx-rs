use crate::commands::crypt_util::{encrypt_env_item, normalize_public_key};
use crate::commands::framework::detect_framework;
use crate::commands::{
    adjust_env_key, create_env_file, dotenv_double_quote, exit_with_error, get_env_file_arg,
    get_or_create_public_key_for_file, get_public_key_for_file, get_public_key_name_for_file,
    is_plain_key, is_private_key_name, is_properties_file, is_public_key_name,
    is_public_key_of_file, is_sensitive_key, is_valid_env_key, line_ending_of, properties_escape,
    refuse_keys_file, replace_key_entries, resign_env_file_if_signed, resolve_env_key,
    shell_single_quote, update_env_file,
};
use arboard::Clipboard;
use clap::ArgMatches;
use std::io::Read;
use std::path::Path;
use std::{fs, io};

pub fn set_command(command_matches: &ArgMatches, profile: &Option<String>) {
    let mut env_file = get_env_file_arg(command_matches, profile);
    refuse_keys_file(&env_file, "set");
    // checked before the value is read: `--clipboard` clears the clipboard, maybe the only copy
    let refuse_private_key = |key: &str| {
        // `--encrypt` wins over `--plain`
        let is_plain = command_matches.get_flag("plain") && !command_matches.get_flag("encrypt");
        if is_private_key_name(key) && !is_plain {
            exit_with_error(format!(
                "{key} is a private key, `set` does not encrypt it. Nothing changed. Save it with \
                 `dotenvx keypair --import` or in .env.keys, or use `--plain` to write it as plain text."
            ));
        }
    };
    let key_arg: String;
    let mut value: String;
    if let Some(key) = command_matches.get_one::<String>("key") {
        key_arg = key.to_string();
        refuse_private_key(&key_arg);
        let value_arg = command_matches
            .get_one::<String>("value")
            .map(|s| s.as_str());
        let mut input_value = value_arg.unwrap_or_default().to_string();
        // read from stdin if value is "-"
        if input_value == "-" {
            let mut input = String::new();
            if let Err(e) = io::stdin().read_to_string(&mut input) {
                eprintln!("Error: failed to read from stdin: {e}");
                std::process::exit(1);
            }
            // Trim the input to remove any trailing whitespace
            input_value = input.trim_end().to_string();
            if input_value.is_empty() {
                eprintln!("Error: value cannot be empty when reading from stdin.");
                std::process::exit(1);
            }
        } else if command_matches.get_flag("clipboard") {
            let mut clipboard = match Clipboard::new() {
                Ok(clipboard) => clipboard,
                Err(e) => {
                    eprintln!("Error: failed to access the clipboard: {e}");
                    std::process::exit(1);
                }
            };
            let clipboard_text = match clipboard.get_text() {
                Ok(text) => text,
                Err(e) => {
                    eprintln!("Error: failed to read text from the clipboard: {e}");
                    std::process::exit(1);
                }
            };
            input_value = clipboard_text.trim().to_string();
            if input_value.is_empty() {
                eprintln!("Error: the clipboard is empty, nothing to set.");
                std::process::exit(1);
            }
            if let Err(e) = clipboard.clear() {
                eprintln!("Warning: failed to clear clipboard: {e}");
            }
        }
        value = input_value;
    } else {
        // read key and value from prompt
        println!("Please provide the key and value to set.");
        key_arg = match rprompt::prompt_reply("Key: ") {
            Ok(key) if !key.trim().is_empty() => key.trim().to_string(),
            Ok(_) => {
                eprintln!("Error: Key cannot be empty, please provide a key.");
                std::process::exit(1);
            }
            Err(e) => {
                eprintln!("Error: failed to read key: {e}");
                std::process::exit(1);
            }
        };
        refuse_private_key(&key_arg);
        value = match rpassword::prompt_password("Value: ") {
            Ok(value) => value,
            Err(e) => {
                eprintln!("Error: failed to read value: {e}");
                std::process::exit(1);
            }
        };
    }
    if value.is_empty() {
        eprintln!("Error: Value cannot be empty, please provide a value.");
        std::process::exit(1);
    }
    let is_stdout = command_matches.get_flag("stdout");
    // gofr reads `configs/.env*`: adjust the path before anything is computed from it
    if !is_stdout
        && !Path::new(&env_file).exists()
        && env_file.starts_with(".env")
        && detect_framework().is_some_and(|framework| framework == "gofr")
    {
        env_file = format!("configs/{env_file}");
    }
    let env_file_exists = Path::new(&env_file).exists();
    let mut env_file_content = String::new();
    if env_file_exists {
        // a read failure must not be mistaken for an empty file, see review B9
        env_file_content = match fs::read_to_string(&env_file) {
            Ok(file_content) => file_content,
            Err(e) => {
                eprintln!("Error: failed to read {env_file}: {e}");
                std::process::exit(1);
            }
        };
    }
    // an existing key keeps its spelling, only a new key is normalized
    let key = resolve_env_key(&key_arg, &env_file, &env_file_content).unwrap_or_else(|e| {
        eprintln!("{e}");
        std::process::exit(1);
    });
    // encrypt a sensitive key, and any key if the file already contains encrypted values
    let mut encrypt_mode = is_sensitive_key(&key) || env_file_content.contains("encrypted:");
    // a key containing `_plain` (case-insensitive) stays in plaintext, like in `encrypt`
    if is_plain_key(&key) {
        encrypt_mode = false;
    }
    // if encrypt or plain arg is provided, we override the encrypt_mode
    if command_matches.get_flag("plain") {
        encrypt_mode = false;
    }
    if command_matches.get_flag("encrypt") {
        encrypt_mode = true;
    }
    // a public key always stays in plaintext, like in `encrypt`: an encrypted one makes the file unusable
    let is_public_key = is_public_key_name(&key);
    if is_public_key {
        // the value is not printed, it may be a private key pasted by mistake
        value = normalize_public_key(&value).unwrap_or_else(|| {
            eprintln!(
                "Error: the value of {key} is not a valid public key: expected 66 hex characters starting with 02 or 03."
            );
            std::process::exit(1);
        });
        if command_matches.get_flag("encrypt") {
            eprintln!(
                "Warning: --encrypt is ignored, {key} is a public key and stays in plaintext."
            );
        }
        encrypt_mode = false;
    }

    if is_stdout {
        // read-only: never generate or write a key pair in stdout mode
        let stored_value = if encrypt_mode {
            let public_key = match get_public_key_for_file(&env_file) {
                Ok(public_key) => public_key,
                Err(e) => {
                    eprintln!(
                        "Error: no public key found for {env_file}, please run `dotenvx init` first: {e}"
                    );
                    std::process::exit(1);
                }
            };
            encrypt_or_exit(&public_key, &value)
        } else {
            value
        };
        // the shell rejects an existing key with a `.`: export its normalized name
        let key = if is_valid_env_key(&key) {
            key
        } else {
            adjust_env_key(&key, &env_file)
        };
        println!("export {key}={}", shell_single_quote(&stored_value));
        return;
    }

    let public_key = if is_public_key && is_public_key_of_file(&key, &env_file, &env_file_content) {
        // no lookup: it would generate an unused key pair, or read the invalid key being replaced
        value.clone()
    } else {
        match get_or_create_public_key_for_file(&env_file) {
            Ok(public_key) => public_key,
            Err(e) => {
                eprintln!("Error: failed to get public key for {env_file}: {e}");
                std::process::exit(1);
            }
        }
    };
    let stored_value = if encrypt_mode {
        encrypt_or_exit(&public_key, &value)
    } else {
        value
    };
    let quoted_value = if is_properties_file(&env_file) {
        properties_escape(&stored_value)
    } else {
        dotenv_double_quote(&stored_value)
    };
    let make_pair = |has_export: bool| {
        let export = if has_export { "export " } else { "" };
        adjust_pair_for_file(&env_file, format!("{export}{key}={quoted_value}"))
    };
    if !env_file_exists {
        // create .env file if it does not exist, its header already declares the file's public key
        let pair = (key != get_public_key_name_for_file(&env_file)).then(|| make_pair(false));
        create_env_file(&env_file, &public_key, pair.as_deref(), &None, &None);
        println!(
            "Added {key} to {env_file} with {} mode",
            if encrypt_mode { "encrypted" } else { "plain" }
        );
    } else if let Some(new_content) =
        replace_key_entries(&env_file_content, &env_file, &key, make_pair)
    {
        // Update existing key, multi-line values are replaced as a whole
        update_env_file(&env_file, &public_key, &new_content);
        resign_env_file_if_signed(&env_file, &env_file_content);
        println!("Updated {key} in {env_file}");
    } else {
        // Add new key, with the file's own line ending so CRLF files stay CRLF (review §3.7);
        // `update_env_file` ends the file with the same line ending
        let mut new_content = env_file_content.clone();
        if !new_content.is_empty() && !new_content.ends_with('\n') {
            new_content.push_str(line_ending_of(&env_file_content));
        }
        new_content.push_str(&make_pair(false));
        update_env_file(&env_file, &public_key, &new_content);
        resign_env_file_if_signed(&env_file, &env_file_content);
        println!("Added {key} to {env_file}");
    }
}

fn encrypt_or_exit(public_key: &str, value: &str) -> String {
    match encrypt_env_item(public_key, value) {
        Ok(encrypted) => encrypted,
        Err(e) => {
            eprintln!("Error: failed to encrypt value: {e}");
            std::process::exit(1);
        }
    }
}

fn adjust_pair_for_file(env_file: &str, pair: String) -> String {
    if env_file.ends_with(".xml") {
        format!("<!-- {pair} -->")
    } else if env_file.ends_with(".sh") || env_file.ends_with(".toml") {
        format!("# {pair}")
    } else {
        pair
    }
}
#[cfg(test)]
mod tests {
    use crate::commands::validate_key_name;
    use crate::commands::{line_defines_key, properties_escape, replace_key_entries};

    #[test]
    fn test_validate_key_name() {
        for valid_key in ["KEY", "KEY_NAME", "KEY_NAME_123", "_KEY"] {
            assert!(validate_key_name(valid_key, ".env"), "{valid_key}");
        }
        for invalid_key in ["NO-WORK", "1KEY", "KEY NAME", ""] {
            assert!(!validate_key_name(invalid_key, ".env"), "{invalid_key}");
        }
        // only dotenv files restrict key names
        assert!(validate_key_name("NO-WORK", "application.properties"));
    }

    #[test]
    fn test_replace_multiline_value_and_keep_export() {
        let content = "A=1\nexport KEY=\"l1\nl2\"\nB=2";
        let replaced = replace_key_entries(content, ".env", "KEY", |export| {
            format!("{}KEY=\"new\"", if export { "export " } else { "" })
        });
        assert_eq!(replaced, Some("A=1\nexport KEY=\"new\"\nB=2".to_string()));
        assert_eq!(
            replace_key_entries(content, ".env", "C", |_| String::new()),
            None
        );
    }

    #[test]
    fn test_replace_preserves_line_endings() {
        let make_pair = |_| "KEY=\"new\"".to_string();
        // CRLF and the trailing newline are kept
        let content = "A=1\r\nKEY=old\r\nB=2\r\n";
        assert_eq!(
            replace_key_entries(content, ".env", "KEY", make_pair),
            Some("A=1\r\nKEY=\"new\"\r\nB=2\r\n".to_string())
        );
        // multi-line CRLF value: the new line takes the ending of the entry's last line
        let content = "KEY=\"l1\r\nl2\"\r\nB=2\n";
        assert_eq!(
            replace_key_entries(content, ".env", "KEY", make_pair),
            Some("KEY=\"new\"\r\nB=2\n".to_string())
        );
        // last line without a newline stays without one
        let content = "A=1\nKEY=old";
        assert_eq!(
            replace_key_entries(content, ".env", "KEY", make_pair),
            Some("A=1\nKEY=\"new\"".to_string())
        );
    }

    #[test]
    fn test_replace_properties_continuation() {
        let content = "a.b=1\nkey = x\\\n  y\\\\\nc: 2";
        let replaced = replace_key_entries(content, "application.properties", "key", |_| {
            "key=new".to_string()
        });
        // `y\\` ends with an escaped backslash, so the entry stops there
        assert_eq!(replaced, Some("a.b=1\nkey=new\nc: 2".to_string()));
        assert!(line_defines_key("application.properties", "c: 2", "c"));
        assert!(line_defines_key("application.properties", "c 2", "c"));
        assert!(!line_defines_key("application.properties", "c.d=2", "c"));
    }

    #[test]
    fn test_properties_escape() {
        assert_eq!(properties_escape("encrypted:abc$="), "encrypted:abc$=");
        assert_eq!(properties_escape(r"a\b"), r"a\\b");
        assert_eq!(properties_escape("  a b\nc"), r"\ \ a b\nc");
        // non-ASCII characters: `\uXXXX`, a surrogate pair outside the BMP
        assert_eq!(properties_escape("密码1é"), r"\u5bc6\u78011\u00e9");
        assert_eq!(properties_escape("k😀"), r"k\ud83d\ude00");
    }

    #[test]
    fn test_line_defines_key_embedded() {
        assert!(line_defines_key("a.sh", "# KEY=\"v\"", "KEY"));
        assert!(line_defines_key("a.xml", "<!-- KEY=\"v\" -->", "KEY"));
        assert!(!line_defines_key(".env", "# KEY=v", "KEY"));
    }
}
