use crate::commands::crypt_util::verify_signature;
use crate::commands::model::{get_signature, remove_signature};
use crate::commands::{
    get_env_file_arg, is_public_key_included, public_key_names_for_file, read_dotenv_file,
};
use clap::ArgMatches;
use colored_json::Paint;

pub fn verify_command(command_matches: &ArgMatches, profile: &Option<String>) {
    let env_file = get_env_file_arg(command_matches, profile);
    let env_file_path = std::path::PathBuf::from(&env_file);
    if let Ok(file_content) = std::fs::read_to_string(&env_file_path) {
        if !is_public_key_included(&file_content) {
            eprintln!("The .env file({env_file}) does not contain a public key.");
            std::process::exit(1);
        }
        if let Some(signature) = get_signature(&file_content) {
            // resolve the public key name by the file name, not by the CLI `-p` profile, see review #7
            let entries = match read_dotenv_file(&env_file_path) {
                Ok(entries) => entries,
                Err(e) => {
                    eprintln!("Failed to read the .env file ({env_file}): {e}");
                    std::process::exit(1);
                }
            };
            // the legacy name (`DOTENV_PUBLIC_KEY_DEV.LOCAL`) is accepted too, review §1.2
            let public_key = public_key_names_for_file(&env_file)
                .iter()
                .find_map(|name| entries.get(name));
            if let Some(public_key) = public_key {
                let message = remove_signature(&file_content);
                if let Ok(is_valid) = verify_signature(public_key, &message, &signature) {
                    if is_valid {
                        println!(
                            "{}",
                            format!("✔ The .env file ({env_file}) is valid.").green()
                        );
                    } else {
                        eprintln!(
                            "{}",
                            format!("The .env file ({env_file}) signature is invalid. BE CAREFUL to use it.")
                                .red(),
                        );
                        std::process::exit(1);
                    }
                } else {
                    eprintln!(
                        "{}",
                        format!(
                            "The .env file ({env_file}) signature is invalid. BE CAREFUL to use it."
                        )
                        .red(),
                    );
                    std::process::exit(1);
                }
            } else {
                eprintln!("Could not retrieve the public key from .env.file ({env_file})");
                std::process::exit(1);
            }
        } else {
            eprintln!("The .env file({env_file}) does not contain a valid signature.");
            std::process::exit(1);
        }
    } else {
        eprintln!("The specified .env file does not exist: {env_file}");
        std::process::exit(1);
    }
}
