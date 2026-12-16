use crate::commands::get_env_file_arg;
use crate::commands::is_public_key_name;
use crate::commands::model::EnvFile;
use clap::ArgMatches;
use colored_json::Paint;

pub fn verify_command(command_matches: &ArgMatches, profile: &Option<String>) {
    let env_file = get_env_file_arg(command_matches, profile);
    let env_file_path = std::path::PathBuf::from(&env_file);
    if !env_file_path.exists() {
        eprintln!("The specified .env file does not exist: {env_file}");
        std::process::exit(1);
    }
    // same parsing and public key resolution as `decrypt --verify` and `ls`: the key is resolved
    // by the file name (not by the CLI `-p` profile, review #7), its legacy name is accepted
    // (review §1.2) and the only public key of the file is the fallback (review §3.15)
    let parsed = match EnvFile::from(&env_file_path) {
        Ok(parsed) => parsed,
        Err(e) => {
            eprintln!("Failed to read the .env file ({env_file}): {e}");
            std::process::exit(1);
        }
    };
    if !parsed.entries.keys().any(|key| is_public_key_name(key)) {
        eprintln!("The .env file({env_file}) does not contain a public key.");
        std::process::exit(1);
    }
    if !parsed.is_signed() {
        eprintln!("The .env file({env_file}) does not contain a valid signature.");
        std::process::exit(1);
    }
    if parsed.get_public_key().is_none() {
        eprintln!("Could not retrieve the public key from .env.file ({env_file})");
        std::process::exit(1);
    }
    if parsed.is_verified() {
        println!(
            "{}",
            format!("✔ The .env file ({env_file}) is valid.").green()
        );
    } else {
        eprintln!(
            "{}",
            format!("The .env file ({env_file}) signature is invalid. BE CAREFUL to use it.").red(),
        );
        std::process::exit(1);
    }
}
