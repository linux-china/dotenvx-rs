use crate::commands::crypt_util::{decrypt_env_item, generate_totp_password};
use crate::commands::decrypt::{
    decrypt_env_entries_ordered, load_env_entries_ordered, load_env_value,
    private_key_for_env_items, read_env_content, read_env_items,
};
use crate::commands::{
    adjust_env_key, get_env_file_arg, is_remote_env_file, read_dotenv_file, std_output,
};
use clap::ArgMatches;
use indexmap::IndexMap;
use std::collections::HashMap;

pub fn get_command(command_matches: &ArgMatches, profile: &Option<String>) {
    let key_arg = command_matches.get_one::<String>("key").map(|s| s.as_str());
    let env_file = get_env_file_arg(command_matches, profile);
    let default_format = "text".to_owned();
    let format = command_matches
        .get_one::<String>("format")
        .unwrap_or(&default_format);
    // `shell` is for loading: `$VAR` references are expanded like `run` does, the other formats
    // show the values as written
    let is_shell = format == "shell";
    let is_env_override = true; // command_matches.get_flag("override");
    // if a key is provided, we read the .env file and print the value of the key
    // an IndexMap: `KEY` comes before `KEY_PASSWORD`, all entries in file order (review §3.17)
    let mut decrypted_entries: IndexMap<String, String> = IndexMap::new();
    if let Some(key_arg) = key_arg {
        // `get KEY <value>` decrypts the value from the command line, otherwise read the env file:
        // a local file that exists but does not parse is an error, not a missing key (review §2.9),
        // a remote file is fetched like `get -f URL` does (review §2.11)
        let value_arg = command_matches.get_one::<String>("value");
        let entries = if value_arg.is_some() {
            HashMap::new()
        } else if is_remote_env_file(&env_file) {
            read_env_items(&env_file).unwrap_or_else(|e| {
                eprintln!("Error: failed to read {env_file}: {e}");
                std::process::exit(1);
            })
        } else if std::path::Path::new(&env_file).is_file() {
            read_dotenv_file(&env_file).unwrap_or_else(|e| {
                eprintln!("Error: {e}");
                std::process::exit(1);
            })
        } else {
            HashMap::new()
        };
        // the key as typed, or its normalized name if the file has no such key, like `set` and `del`
        let key_name = if entries.contains_key(key_arg) {
            key_arg.to_string()
        } else {
            adjust_env_key(key_arg, &env_file)
        };
        let private_key = private_key_for_env_items(&env_file, &entries);
        // never print the ciphertext as if it were the value, see review #4
        let decrypt_value = |value: &String| -> String {
            if !value.starts_with("encrypted:") {
                // a value without the prefix may still be a ciphertext (`get KEY <value>`)
                return private_key
                    .as_ref()
                    .ok()
                    .and_then(|private_key| decrypt_env_item(private_key, value).ok())
                    .unwrap_or_else(|| value.clone());
            }
            let result = private_key
                .as_ref()
                .map_err(|e| e.to_string())
                .and_then(|private_key| {
                    decrypt_env_item(private_key, value).map_err(|e| e.to_string())
                });
            match result {
                Ok(plain_value) => plain_value,
                Err(e) => {
                    eprintln!("Error: failed to decrypt '{key_name}' in {env_file}: {e}");
                    std::process::exit(1);
                }
            }
        };
        let plain_value = if let Some(value) = value_arg {
            decrypt_value(value)
        } else {
            // a missing key is an error in every format, an empty value is not (review §2.10)
            match entries.get(&key_name) {
                Some(value) if is_shell => {
                    load_env_value(&env_file, &key_name, decrypt_value(value)).unwrap_or_else(|e| {
                        eprintln!("Error: failed to load '{key_name}' of {env_file}: {e}");
                        std::process::exit(1);
                    })
                }
                Some(value) => decrypt_value(value),
                None => {
                    eprintln!("Key '{key_name}' not found in {env_file}");
                    std::process::exit(1);
                }
            }
        };

        if !is_env_override && let Ok(env_plain_value) = std::env::var(key_name.clone()) {
            decrypted_entries.insert(key_name.clone(), env_plain_value.clone());
        } else {
            decrypted_entries.insert(key_name.clone(), plain_value.clone());
        }
        if plain_value.starts_with("otpauth://totp") {
            // an invalid TOTP URL is an error, not an empty password (review §3.14)
            let otp_password = generate_totp_password(&plain_value).unwrap_or_else(|e| {
                eprintln!("Error: invalid TOTP URL in '{key_name}' of {env_file}: {e}");
                std::process::exit(1);
            });
            let totp_password_key = format!("{key_name}_PASSWORD");
            decrypted_entries.insert(totp_password_key, otp_password);
        }
    } else {
        // say why the entries can't be printed: a missing file, a read error, or a parse or
        // decrypt error such as a missing private key (review §3.9)
        if !is_remote_env_file(&env_file) && !std::path::Path::new(&env_file).exists() {
            eprintln!("Error: the env file '{env_file}' does not exist");
            std::process::exit(1);
        }
        let content = read_env_content(&env_file).unwrap_or_else(|e| {
            eprintln!("Error: failed to read {env_file}: {e}");
            std::process::exit(1);
        });
        let entries = if is_shell {
            load_env_entries_ordered(&env_file, &content)
        } else {
            decrypt_env_entries_ordered(&env_file, &content)
        };
        decrypted_entries = entries.unwrap_or_else(|e| {
            eprintln!("Error: failed to decrypt {env_file}: {e}");
            std::process::exit(1);
        });
    }
    std_output(&decrypted_entries, &Some(format));
}
