use crate::commands::framework::detect_framework;
use crate::commands::model::KeyPair;
use crate::commands::{
    EcKeyPair, KEYS_FILE_NAME, OrExit, create_env_file, get_dotenvx_home, get_env_file_arg,
    get_private_key_name, get_private_key_name_for_file, home_dir_or_exit, is_public_key_included,
    keys_file_for_env_file, private_key_exists_in_file, write_key_pair, write_key_pairs,
    write_private_key_to_file,
};
use clap::ArgMatches;
use colored::Colorize;
use std::fs;
use std::path::Path;

pub fn init_command(command_matches: &ArgMatches, profile: &Option<String>) {
    if command_matches.get_flag("stdout") {
        generate_kp_and_export();
        return;
    }
    if command_matches.get_flag("global") {
        create_global_env_keys(profile);
        return;
    }
    let mut env_file = get_env_file_arg(command_matches, profile);
    let group_arg = command_matches.get_one::<String>("group").cloned();
    let name_arg = command_matches.get_one::<String>("name").cloned();
    let framework_arg = command_matches.get_one::<String>("framework").cloned();
    let mut pair = format!("{}=\"{}\"", "KEY1", "value1");
    // detect framework first: the final env file (e.g. `configs/.env` for gofr) is the one to check (review §2.5)
    if let Some(framework) = framework_arg.or_else(detect_framework) {
        if framework == "gofr" && env_file.starts_with(".env") {
            env_file = format!("configs/{env_file}");
        } else if framework == "spring-boot" {
            pair = format!("{}=\"{}\"", "key1", "value1");
        }
    }
    if Path::new(&env_file).exists() {
        if let Ok(file_content) = fs::read_to_string(&env_file) {
            if is_public_key_included(&file_content) {
                eprintln!("The .env file already exists and contains a public key: {env_file}");
                std::process::exit(1);
            }
        }
    }
    let kp = EcKeyPair::generate();
    let public_key = kp.get_pk_hex();
    // `sub/.env`, `app.env`, `configs/.env` all map to `DOTENV_PRIVATE_KEY`: never replace an existing key (review #1)
    let private_key_name = get_private_key_name_for_file(&env_file);
    // the `.env.keys` next to the env file, not the one in cwd (review §3.3)
    let keys_file = keys_file_for_env_file(&env_file);
    if private_key_exists_in_file(&keys_file, &private_key_name) {
        eprintln!(
            "{}",
            format!(
                "{private_key_name} already exists in {}, refusing to overwrite it. Please use another env file name.",
                keys_file.display()
            )
            .red()
        );
        std::process::exit(1);
    }
    // persist the private key first, and only then write the public key into the env file:
    // a public key without its private key would make every value encrypted with it unrecoverable (review §2.4)
    let mut key_pair = KeyPair::from(
        &public_key,
        &kp.get_sk_hex(),
        &group_arg,
        &name_arg,
        profile,
    );
    key_pair.path = Some(absolute_env_file_path(&env_file));
    if keys_file.exists() {
        if let Err(e) = write_private_key_to_file(&keys_file, &private_key_name, &key_pair, false) {
            eprintln!(
                "{}",
                format!(
                    "Failed to write private key to {}: {e}. {env_file} is not created.",
                    keys_file.display()
                )
                .red()
            );
            std::process::exit(1);
        }
    } else {
        // write to global .env.keys.json file, no local .env.key file generated
        let key_store_file = get_dotenvx_home().join(".env.keys.json");
        if let Err(e) = write_key_pair(&key_pair) {
            eprintln!(
                "{}",
                format!(
                    "Failed to save private key to {}: {e}. {env_file} is not created.",
                    key_store_file.display()
                )
                .red()
            );
            std::process::exit(1);
        }
        let private_key_short = &key_pair.private_key[0..6];
        println!(
            "{}",
            format!(
                "✔ private key({private_key_short}) saved to {}",
                key_store_file.display()
            )
            .green()
        );
    }
    create_env_file(&env_file, &public_key, Some(&pair), &group_arg, &name_arg);
    println!(
        "{}",
        format!("✔ Succeed, please check file({env_file}).").green()
    );
}

/// Absolute path of the env file, which may not exist yet: canonicalize what exists
/// (the file, else its parent directory) so it matches the canonical path stored by other commands.
fn absolute_env_file_path(env_file: &str) -> String {
    let path = Path::new(env_file);
    if let Ok(canonical) = path.canonicalize() {
        return canonical.to_string_lossy().to_string();
    }
    let absolute = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
    let resolved = match (
        absolute.parent().and_then(|dir| dir.canonicalize().ok()),
        absolute.file_name(),
    ) {
        (Some(dir), Some(name)) => dir.join(name),
        _ => absolute,
    };
    resolved.to_string_lossy().to_string()
}

fn generate_kp_and_export() {
    let kp = EcKeyPair::generate();
    let public_key = kp.get_pk_hex();
    let private_key = kp.get_sk_hex();
    println!("export DOTENV_PUBLIC_KEY={public_key}");
    println!("export DOTENV_PRIVATE_KEY={private_key}");
}

fn create_global_env_keys(profile: &Option<String>) {
    let keys_file_path = home_dir_or_exit().join(KEYS_FILE_NAME);
    let keys_file_display = keys_file_path.display().to_string();
    if keys_file_path.exists() {
        let file_content = fs::read_to_string(&keys_file_path)
            .or_exit(format!("failed to read {keys_file_display}"));
        let private_key_name = get_private_key_name(profile);
        if file_content.contains(&format!("{private_key_name}=")) {
            eprintln!("{} already exists.", private_key_name.red());
            std::process::exit(1);
        } else {
            let kp = EcKeyPair::generate();
            let private_key = kp.get_sk_hex();
            let new_line = format!("{private_key_name}=\"{private_key}\"");
            let new_file_content = format!("{}\n{}\n", file_content.trim_end(), new_line);
            crate::commands::write_private_file(&keys_file_path, new_file_content.as_bytes())
                .or_exit(format!("failed to write {keys_file_display}"));
            let key_pair = KeyPair::from(
                &kp.get_pk_hex(),
                &private_key,
                &Some("global".to_owned()),
                &Some("app".to_owned()),
                profile,
            );
            write_key_pair(&key_pair).or_exit("failed to write the global key store");
            eprintln!(
                "{}",
                format!("{private_key_name} added to $HOME/.env.keys").green()
            );
        }
    } else {
        let mut lines: Vec<String> = Vec::new();
        let mut key_pairs: Vec<KeyPair> = Vec::new();
        for profile_name in global_key_profiles(profile) {
            let kp = EcKeyPair::generate();
            let private_key = kp.get_sk_hex();
            lines.push(format!(
                "{}=\"{}\"",
                get_private_key_name(&profile_name),
                private_key
            ));
            key_pairs.push(KeyPair::from(
                &kp.get_pk_hex(),
                &private_key,
                &Some("global".to_owned()),
                &Some("app".to_owned()),
                &profile_name,
            ));
        }
        // dotenvx cloud key pair
        let dotenvx_cloud_keypair = EcKeyPair::generate();
        let key_pair = KeyPair::from(
            &dotenvx_cloud_keypair.get_pk_hex(),
            &dotenvx_cloud_keypair.get_sk_hex(),
            &Some("dotenvx".to_owned()),
            &Some("dotenvx-cloud".to_owned()),
            &Some("g_dotenvx".to_owned()),
        );
        key_pairs.push(key_pair);
        let private_keys = lines.join("\n");
        let keys_file_id = uuid::Uuid::now_v7().to_string();
        let file_content = format!(
            r#"
# ---
# uuid: {keys_file_id}
# ---

{private_keys}
"#
        );
        crate::commands::write_private_file(&keys_file_path, file_content.trim_start().as_bytes())
            .or_exit(format!("failed to write {keys_file_display}"));
        // write key pairs to global .env.keys.json file
        write_key_pairs(&key_pairs).or_exit("failed to write the global key store");
        println!(
            "{}",
            format!(
                "Global $HOME/.env.keys file created with profiles {}.",
                global_key_profiles(profile)
                    .iter()
                    .flatten()
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", ")
            )
            .green()
        );
    }
}

/// Profiles to generate keys for when creating `$HOME/.env.keys`: the default key (`None`),
/// the common project profiles, `g_default` used by `mkey`, and the requested profile if any.
fn global_key_profiles(profile: &Option<String>) -> Vec<Option<String>> {
    let mut profiles: Vec<Option<String>> = vec![None];
    for name in [
        "dev",
        "test",
        "perf",
        "sandbox",
        "stage",
        "prod",
        "g_default",
    ] {
        profiles.push(Some(name.to_string()));
    }
    if let Some(name) = profile {
        let name = name.to_lowercase();
        if !profiles.iter().flatten().any(|p| *p == name) {
            profiles.push(Some(name));
        }
    }
    profiles
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_global_key_profiles_includes_mkey_default() {
        let names: Vec<String> = global_key_profiles(&None)
            .iter()
            .map(get_private_key_name)
            .collect();
        assert!(names.contains(&"DOTENV_PRIVATE_KEY".to_string()));
        assert!(names.contains(&"DOTENV_PRIVATE_KEY_DEV".to_string()));
        assert!(names.contains(&"DOTENV_PRIVATE_KEY_G_DEFAULT".to_string()));
    }

    #[test]
    fn test_global_key_profiles_includes_requested_profile() {
        let profiles = global_key_profiles(&Some("g_work".to_string()));
        assert_eq!(profiles.last(), Some(&Some("g_work".to_string())));
        // no duplicate when the requested profile is already in the list
        let profiles = global_key_profiles(&Some("dev".to_string()));
        assert_eq!(profiles.iter().flatten().filter(|p| *p == "dev").count(), 1);
    }
}
