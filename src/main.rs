use crate::clap_app::build_dotenvx_app;
use crate::commands::completion::completion_command;
use crate::commands::crypt_util::{
    decrypt_file_to_bytes, encrypt_bytes_to_file, write_file_atomic,
};
use crate::commands::decrypt::decrypt_command;
use crate::commands::del_cmd::del_command;
use crate::commands::diff::diff_command;
use crate::commands::doctor::doctor_command;
use crate::commands::encrypt::encrypt_command;
use crate::commands::get_cmd::get_command;
use crate::commands::init::init_command;
use crate::commands::keypair::keypair_command;
use crate::commands::link::link_command;
use crate::commands::linter::linter_command;
use crate::commands::list::ls_command;
use crate::commands::profile_env_file_exists;
use crate::commands::rotate::rotate_command;
use crate::commands::run::{run_command, run_command_line};
use crate::commands::set_cmd::set_command;
use crate::commands::sync::sync_command;
use crate::commands::verify::verify_command;
use crate::commands::{
    exit_with_error, get_dotenvx_home, home_dir_or_exit, merge_env_keys_text,
    merge_sealed_key_store, seal_key_store,
};
use crate::shims::{is_shim_command, run_shim};
use clap::ArgMatches;
use dotenvx_rs::common::get_profile_name_from_env;
use std::env;
use std::ffi::OsString;

mod clap_app;
pub mod commands;
pub mod shims;

/// The arguments as UTF-8 strings; a non UTF-8 argument is reported and exits 1 instead of
/// panicking (review §2.1).
fn utf8_args(args: &[OsString]) -> Vec<String> {
    args.iter()
        .map(|arg| {
            arg.to_str().map(str::to_owned).unwrap_or_else(|| {
                exit_with_error(format!(
                    "argument {} is not valid UTF-8",
                    arg.to_string_lossy()
                ))
            })
        })
        .collect()
}

/// Restore the default `SIGPIPE` action: Rust ignores it, so writing to a closed pipe
/// (`dotenvx get | head -1`) made `println!` panic, and abort in release builds. With the
/// default action the process ends quietly like other unix tools (review §1.4).
fn reset_sigpipe() {
    #[cfg(unix)]
    // SAFETY: called first thing in `main`, before any other thread exists.
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    reset_sigpipe();
    let app = build_dotenvx_app();
    let mut raw_args: Vec<OsString> = env::args_os().collect();
    // get the command name
    // the program name only selects a shim: a lossy conversion is enough (review §2.1)
    let mut command_name = raw_args
        .first()
        .map(|arg| arg.to_string_lossy().into_owned())
        .unwrap_or_default();
    if command_name.contains('/') || command_name.contains('\\') {
        if let Some(pos) = command_name.rfind(['/', '\\']) {
            command_name = command_name[pos + 1..].to_string();
        }
    }
    // check if the command is a shim command
    if is_shim_command(command_name.as_str()) {
        let command_args = utf8_args(&raw_args[1..]);
        let exist_code = run_shim(&command_name, &command_args);
        std::process::exit(exist_code);
    }
    let delegate_command_index = raw_args.iter().position(|arg| arg == "--").unwrap_or(0);
    // check if the run sub-command is present
    if delegate_command_index > 0 {
        let dotenvx_args = utf8_args(&raw_args[0..delegate_command_index]);
        let dotenvx_args = dotenvx_args
            .iter()
            .map(String::as_str)
            .collect::<Vec<&str>>();
        if dotenvx_args.contains(&"run") {
            // invalid arguments (e.g. `run --bad -- cmd`): print clap's error and exit with 2, never panic
            let matches = app
                .clone()
                .try_get_matches_from(dotenvx_args)
                .unwrap_or_else(|e| e.exit());
            // `run` may only be an argument of another sub-command: then parse all arguments below
            if let Some(command_matches) = matches.subcommand_matches("run") {
                let profile = get_profile(&matches);
                let command_args = utf8_args(&raw_args[delegate_command_index + 1..]);
                let exit_code = run_command(&command_args, command_matches, &profile);
                std::process::exit(exit_code);
            }
        }
    }
    // check "-pp" for decryption to be compatible with python-dotenvx
    normalize_pretty_print_arg(&mut raw_args);
    let matches = app.clone().get_matches_from(raw_args);
    // check no-color flag
    if matches.get_flag("no-color") {
        unsafe {
            env::set_var("NO_COLOR", "1");
        }
    }
    // seal/unseal $HOME/.env.keys file
    // any failure exits with 1 so scripts can detect it (review §2.9)
    if matches.get_flag("seal") {
        std::process::exit(if encrypt_env_keys_file() { 0 } else { 1 });
    } else if matches.get_flag("unseal") {
        std::process::exit(if decrypt_env_keys_file() { 0 } else { 1 });
    }
    // check if the --profile flag is set
    let profile = get_profile(&matches);
    // check -c and run the command
    if matches.get_one::<String>("command").is_some() {
        let exit_code = run_command_line(&matches, &profile);
        std::process::exit(exit_code);
    }
    // run the sub-commands
    if let Some((command, command_matches)) = matches.subcommand() {
        match command {
            "init" => init_command(command_matches, &profile),
            "encrypt" => encrypt_command(command_matches, &profile),
            "decrypt" => decrypt_command(command_matches, &profile),
            "verify" => verify_command(command_matches, &profile),
            "keypair" | "kp" => keypair_command(command_matches, &profile),
            "ls" => ls_command(command_matches, &profile),
            "link" => link_command(command_matches),
            "get" => get_command(command_matches, &profile),
            "set" => set_command(command_matches, &profile),
            "del" => del_command(command_matches, &profile),
            "sync" => sync_command(command_matches),
            "diff" => diff_command(command_matches),
            "rotate" => rotate_command(command_matches, &profile),
            "lint" => linter_command(command_matches),
            "doctor" => doctor_command(command_matches),
            "completion" => completion_command(command_matches),
            // `dotenvx run` without `-- command`: nothing to run
            "run" => std::process::exit(run_command(&[], command_matches, &profile)),
            &_ => {
                eprintln!("Unknown command: {command}");
                std::process::exit(1);
            }
        }
    } else {
        // nothing to do, e.g. `dotenvx` or `dotenvx -p dev`: clap prints the help to stderr and exits
        // with 2, like for any other missing argument
        app.arg_required_else_help(true)
            .get_matches_from(["dotenvx"]);
    }
    Ok(())
}

/// Rewrite python-dotenvx style `-pp` into `--pretty-print`.
///
/// Only the `get` sub-command has `--pretty-print`, so `-pp` is rewritten only when it
/// appears as a flag of `get`: before any `--` and not as the value of an option such as
/// `--format`. Values of other sub-commands (for example `set KEY -pp`) are left untouched.
fn normalize_pretty_print_arg(raw_args: &mut [OsString]) {
    // locate the sub-command, skipping global options and their values
    let mut index = 1;
    let mut sub_command_index = None;
    while index < raw_args.len() {
        let Some(arg) = raw_args[index].to_str() else {
            return;
        };
        match arg {
            "--" => return,
            // `-c/--command` consumes the rest of the arguments, so there is no sub-command
            "-c" | "--command" => return,
            "-p" | "--profile" => index += 2,
            _ if arg.starts_with('-') => index += 1,
            _ => {
                sub_command_index = Some(index);
                break;
            }
        }
    }
    let Some(sub_command_index) = sub_command_index else {
        return;
    };
    if raw_args[sub_command_index] != "get" {
        return;
    }
    let mut index = sub_command_index + 1;
    while index < raw_args.len() {
        let Some(arg) = raw_args[index].to_str() else {
            index += 1;
            continue;
        };
        match arg {
            "--" => return,
            "-f" | "--env-file" | "--format" => index += 2,
            "-pp" => {
                raw_args[index] = "--pretty-print".into();
                index += 1;
            }
            _ => index += 1,
        }
    }
}

/// Read a password from the terminal, `None` (with an error printed) when it can't be read.
fn prompt_password(prompt: &str) -> Option<String> {
    match rpassword::prompt_password(prompt) {
        Ok(password) => Some(password),
        Err(e) => {
            eprintln!("Failed to read the password: {e}");
            None
        }
    }
}

/// The only password rule of `--seal` / `--unseal` (review §3.17): a password that is empty or
/// only whitespace is never used to seal a new file. It is checked when sealing only: `--unseal`
/// tries the password as typed, because v0.3.1 and earlier sealed with any password (blank ones
/// included) and those files must still open. A wrong password fails the decryption anyway.
fn check_seal_password(password: &str) -> Result<(), &'static str> {
    if password.trim().is_empty() {
        return Err("Password must not be empty or only whitespace.");
    }
    Ok(())
}

/// Passwords shorter than this get a warning when sealing (review S8).
const SEAL_PASSWORD_MIN_RECOMMENDED_LEN: usize = 12;

/// A warning for a weak seal password (review S8): a leaked `.aes` file can be brute-forced
/// offline, so a short password is worth a warning. It is only a warning, the password is still used.
fn seal_password_warning(password: &str) -> Option<String> {
    let len = password.trim().chars().count();
    if len < SEAL_PASSWORD_MIN_RECOMMENDED_LEN {
        return Some(format!(
            "Warning: the password has only {len} characters. A leaked .aes file can be attacked offline, \
             a password of at least {SEAL_PASSWORD_MIN_RECOMMENDED_LEN} characters (or a passphrase of several words) is recommended."
        ));
    }
    None
}

/// Seal the key files, returns `false` when anything failed.
fn encrypt_env_keys_file() -> bool {
    let home_dir = home_dir_or_exit();
    let env_keys_path = home_dir.join(".env.keys");
    // the global key store: $DOTENVX_DIR/.env.keys.json, default $HOME/.dotenvx/.env.keys.json
    let dotenvx_home = get_dotenvx_home();
    let key_store_path = dotenvx_home.join(".env.keys.json");
    // check before asking for a password: with no plaintext file there is nothing to do (review §3.17)
    if !env_keys_path.exists() && !key_store_path.exists() {
        println!(
            "Nothing to seal: neither {} nor {} exists.",
            env_keys_path.display(),
            key_store_path.display()
        );
        return true;
    }
    let Some(password) = prompt_password("Your password: ") else {
        return false;
    };
    if let Err(e) = check_seal_password(&password) {
        eprintln!("{e} Nothing changed.");
        return false;
    }
    if let Some(warning) = seal_password_warning(&password) {
        eprintln!("{warning}");
    }
    let Some(password_confirm) = prompt_password("Password again: ") else {
        return false;
    };
    if password != password_confirm {
        eprintln!("Passwords do not match. Please try again.");
        return false;
    }
    // encrypt the $HOME/.env.keys file to $HOME/.env.keys.aes
    let mut env_keys_sealed = false;
    if env_keys_path.exists() {
        let encrypted_file_path = home_dir.join(".env.keys.aes");
        if let Err(e) = seal_env_keys(&env_keys_path, &encrypted_file_path, &password) {
            eprintln!("Failed to encrypt the $HOME/.env.keys file: {e}. Nothing changed.");
            return false;
        }
        env_keys_sealed = true;
        println!("✔ Successfully encrypted the $HOME/.env.keys file to .env.keys.aes");
    }
    if key_store_path.exists() {
        let encrypted_file_path = dotenvx_home.join(".env.keys.json.aes");
        // merge, encrypt and remove under the key store lock (review §3.9)
        match seal_key_store(&key_store_path, &encrypted_file_path, &password) {
            Ok(_) => println!(
                "✔ Successfully encrypted the {} file to .env.keys.json.aes",
                key_store_path.display()
            ),
            Err(e) => {
                eprintln!(
                    "Failed to encrypt the {} file: {e}. The plaintext key store is still in place.",
                    key_store_path.display()
                );
                // the first step is not rolled back: say so, so the state is not a surprise
                if env_keys_sealed {
                    eprintln!(
                        "Note: $HOME/.env.keys was already sealed into $HOME/.env.keys.aes (the plaintext \
                         file was removed). Fix the problem above and run `dotenvx --seal` again to seal \
                         the key store, or `dotenvx --unseal` to restore $HOME/.env.keys."
                    );
                }
                return false;
            }
        }
    }
    true
}

/// Seal `$HOME/.env.keys` into `$HOME/.env.keys.aes`, merging the keys of an existing
/// `.env.keys.aes` first so they are not lost. The plaintext is removed only after the
/// new sealed file has been written, fsynced and verified.
fn seal_env_keys(
    keys_file_path: &std::path::Path,
    encrypted_file_path: &std::path::Path,
    password: &str,
) -> anyhow::Result<()> {
    let mut plain_text = std::fs::read_to_string(keys_file_path)?;
    if encrypted_file_path.exists() {
        let sealed_bytes = decrypt_file_to_bytes(encrypted_file_path, password).map_err(|e| {
            anyhow::anyhow!(
                "cannot decrypt the existing {} with this password ({e})",
                encrypted_file_path.display()
            )
        })?;
        let (merged, conflicts) =
            merge_env_keys_text(&plain_text, &String::from_utf8(sealed_bytes)?);
        warn_env_keys_conflicts(&conflicts);
        plain_text = merged;
    }
    encrypt_bytes_to_file(plain_text.as_bytes(), encrypted_file_path, password)?;
    std::fs::remove_file(keys_file_path)?;
    Ok(())
}

fn warn_env_keys_conflicts(conflicts: &[String]) {
    for key in conflicts {
        eprintln!(
            "Warning: {key} has different values in $HOME/.env.keys and $HOME/.env.keys.aes, keeping the one in $HOME/.env.keys"
        );
    }
}

/// Unseal the key files, returns `false` when anything failed.
fn decrypt_env_keys_file() -> bool {
    // no `check_seal_password` here: files sealed before the rule existed may use a blank password
    let Some(password) = prompt_password("Your password: ") else {
        return false;
    };
    let mut succeeded = true;
    let home_dir = home_dir_or_exit();
    let encrypted_file_path = home_dir.join(".env.keys.aes");
    if encrypted_file_path.exists() {
        let keys_file_path = home_dir.join(".env.keys");
        match unseal_env_keys(&encrypted_file_path, &keys_file_path, &password) {
            Ok(_) => println!("✔ Successfully decrypted the .env.keys.aes file to $HOME/.env.keys"),
            Err(e) => {
                eprintln!(
                    "Failed to decrypt the $HOME/.env.keys.aes file: {e}. Please check your password and try again."
                );
                succeeded = false;
            }
        }
    }
    let encrypted_file_path = get_dotenvx_home().join(".env.keys.json.aes");
    if encrypted_file_path.exists() {
        // merge into the existing .env.keys.json (if any) instead of overwriting it
        match merge_sealed_key_store(&encrypted_file_path, &password) {
            Ok(_) => println!(
                "✔ Successfully decrypted the {} file to .env.keys.json",
                encrypted_file_path.display()
            ),
            Err(e) => {
                eprintln!(
                    "Failed to decrypt the {} file: {e}. Please check your password and try again.",
                    encrypted_file_path.display()
                );
                succeeded = false;
            }
        }
    }
    succeeded
}

/// Restore `$HOME/.env.keys` from `$HOME/.env.keys.aes`. When `$HOME/.env.keys` already exists
/// (created after `--seal`), the sealed keys are merged into it instead of overwriting it.
fn unseal_env_keys(
    encrypted_file_path: &std::path::Path,
    keys_file_path: &std::path::Path,
    password: &str,
) -> anyhow::Result<()> {
    let sealed_text = String::from_utf8(decrypt_file_to_bytes(encrypted_file_path, password)?)?;
    let plain_text = if keys_file_path.exists() {
        let current_text = std::fs::read_to_string(keys_file_path)?;
        let (merged, conflicts) = merge_env_keys_text(&current_text, &sealed_text);
        warn_env_keys_conflicts(&conflicts);
        merged
    } else {
        sealed_text
    };
    write_file_atomic(keys_file_path, plain_text.as_bytes())
}

/// The `-p` profile, or else the profile inferred from `NODE_ENV`, `APP_ENV`, ... when that
/// profile has a file of its own. Otherwise no profile: a shell with `NODE_ENV=development`
/// must not send `encrypt`/`set`/`get`/... to a new `.env.development` (review §1.2).
fn get_profile(global_matches: &ArgMatches) -> Option<String> {
    if let Some(profile) = global_matches.get_one::<String>("profile") {
        return Some(profile.to_owned());
    }
    get_profile_name_from_env().filter(|name| profile_env_file_exists(name))
}

#[cfg(test)]
mod seal_tests {
    use super::*;

    #[test]
    fn test_seal_unseal_env_keys_merges() -> anyhow::Result<()> {
        let dir = std::env::temp_dir().join(format!("dotenvx-seal-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir)?;
        let keys = dir.join(".env.keys");
        let aes = dir.join(".env.keys.aes");
        let password = "test-password";

        // first seal: plaintext is removed, no temp file left behind
        std::fs::write(&keys, "DOTENV_PRIVATE_KEY=\"k1\"\n")?;
        seal_env_keys(&keys, &aes, password)?;
        assert!(!keys.exists());
        let leftovers: Vec<_> = std::fs::read_dir(&dir)?
            .filter_map(|entry| entry.ok())
            .filter(|entry| entry.file_name().to_string_lossy().ends_with(".tmp"))
            .collect();
        assert!(leftovers.is_empty(), "{leftovers:?}");

        // a new .env.keys created after seal: sealing again keeps the old sealed keys
        std::fs::write(&keys, "DOTENV_PRIVATE_KEY_PROD=\"k2\"\n")?;
        seal_env_keys(&keys, &aes, password)?;
        // wrong password: nothing changes
        std::fs::write(&keys, "DOTENV_PRIVATE_KEY_TEST=\"k3\"\n")?;
        assert!(seal_env_keys(&keys, &aes, "wrong").is_err());
        assert!(keys.exists());

        // unseal merges into the existing .env.keys instead of overwriting it
        unseal_env_keys(&aes, &keys, password)?;
        let text = std::fs::read_to_string(&keys)?;
        for expected in ["k1", "k2", "k3"] {
            assert!(text.contains(expected), "{expected} missing in {text}");
        }
        std::fs::remove_dir_all(&dir)?;
        Ok(())
    }

    /// review §3.17: one rule for blank passwords, applied when sealing only
    #[test]
    fn test_check_seal_password() {
        for blank in ["", " ", "\t", " \n "] {
            assert!(check_seal_password(blank).is_err(), "{blank:?}");
        }
        for ok in ["p", " p ", "pass word"] {
            assert!(check_seal_password(ok).is_ok(), "{ok:?}");
        }
    }

    /// review S8: short seal passwords get a warning, long ones do not
    #[test]
    fn test_seal_password_warning() {
        for short in ["p", "short pass", " 12345678901 ", "密码密码密码"] {
            assert!(seal_password_warning(short).is_some(), "{short:?}");
        }
        for ok in [
            "123456789012",
            "correct horse battery staple",
            "密码密码密码密码密码密码",
        ] {
            assert!(seal_password_warning(ok).is_none(), "{ok:?}");
        }
    }

    /// review §3.17: files sealed with a blank password by v0.3.1 and earlier still unseal
    #[test]
    fn test_unseal_accepts_legacy_blank_password() -> anyhow::Result<()> {
        let dir = std::env::temp_dir().join(format!("dotenvx-unseal-blank-{}", std::process::id()));
        std::fs::create_dir_all(&dir)?;
        let keys = dir.join(".env.keys");
        let aes = dir.join(".env.keys.aes");
        for password in ["", "   "] {
            let _ = std::fs::remove_file(&aes);
            // what `--seal` of v0.3.1 did: encrypt with the password as typed
            encrypt_bytes_to_file(b"DOTENV_PRIVATE_KEY=\"k1\"\n", &aes, password)?;
            let _ = std::fs::remove_file(&keys);
            unseal_env_keys(&aes, &keys, password)?;
            assert!(
                std::fs::read_to_string(&keys)?.contains("k1"),
                "{password:?}"
            );
        }
        std::fs::remove_dir_all(&dir)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn normalize(args: &[&str]) -> Vec<String> {
        let mut raw_args: Vec<OsString> = args.iter().map(OsString::from).collect();
        normalize_pretty_print_arg(&mut raw_args);
        raw_args
            .into_iter()
            .map(|s| s.into_string().unwrap())
            .collect()
    }

    #[test]
    fn test_pp_rewritten_for_get() {
        assert_eq!(
            normalize(&["dotenvx", "get", "-pp"]),
            ["dotenvx", "get", "--pretty-print"]
        );
        assert_eq!(
            normalize(&["dotenvx", "--profile", "dev", "get", "KEY", "-pp"]),
            [
                "dotenvx",
                "--profile",
                "dev",
                "get",
                "KEY",
                "--pretty-print"
            ]
        );
    }

    #[test]
    fn test_pp_kept_outside_get_flags() {
        let cases: [&[&str]; 5] = [
            &["dotenvx", "set", "KEY", "-pp"],
            &["dotenvx", "set", "KEY", "--", "-pp"],
            &["dotenvx", "get", "KEY", "--", "-pp"],
            &["dotenvx", "get", "--format", "-pp"],
            &["dotenvx", "-c", "echo", "-pp"],
        ];
        for args in cases {
            assert_eq!(normalize(args), args);
        }
    }
}
