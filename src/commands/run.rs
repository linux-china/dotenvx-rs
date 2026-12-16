use crate::commands::{default_dotenv_file, get_env_file_arg};
use clap::ArgMatches;
use dotenvx_rs::dotenvx;
use std::env;
use std::io::Write;
use std::process::{Command, ExitStatus, Stdio};

pub fn run_command(
    command_and_args: &[String],
    command_matches: &ArgMatches,
    profile: &Option<String>,
) -> i32 {
    if command_and_args.is_empty() {
        eprintln!("Please supply command to run");
        return 1;
    }
    let (env_file, is_explicit) = run_env_file(command_matches, profile);
    let command_name = &command_and_args[0];
    let mut command_args: Vec<String> = command_and_args[1..].to_vec();
    run_command_with_dotenvx(command_name, &mut command_args, &env_file, is_explicit)
}

pub fn run_command_line(global_matches: &ArgMatches, profile: &Option<String>) -> i32 {
    // `-c` accepts one or more values: `-c "ls -la"` or `-c ls -la`. Only a single value is a
    // command line to split; several values are already the argv, and splitting them again
    // would break arguments that contain spaces (review §2.6).
    let values: Vec<String> = global_matches
        .get_many::<String>("command")
        .map(|values| values.cloned().collect())
        .unwrap_or_default();
    let command_and_args = match values.as_slice() {
        [command_line] => match shlex::split(command_line) {
            Some(command_and_args) => command_and_args,
            None => {
                eprintln!("Invalid command line (unbalanced quotes?): {command_line}");
                return 1;
            }
        },
        _ => values,
    };
    let Some((command_name, command_args)) = command_and_args.split_first() else {
        eprintln!("Please supply command to run");
        return 1;
    };
    let mut command_args: Vec<String> = command_args.to_vec();
    let (env_file, is_explicit) = run_env_file(global_matches, profile);
    run_command_with_dotenvx(command_name, &mut command_args, &env_file, is_explicit)
}

/// The env file to load for `run`, and whether it must exist (`-f` or `-p` given: otherwise the
/// command would run without its variables, review #9).
///
/// `.properties` files found by framework detection are skipped (review §2.3): their keys
/// (`server.port`) are not environment variable names and the dotenv parser rejects their
/// syntax (`server.port: 8080`). Spring Boot reads them itself.
fn run_env_file(matches: &ArgMatches, profile: &Option<String>) -> (String, bool) {
    let env_file_given = matches
        .try_get_one::<String>("env-file")
        .ok()
        .flatten()
        .is_some();
    let is_explicit = env_file_given || profile.is_some();
    let env_file = get_env_file_arg(matches, profile);
    if !env_file_given && is_properties_file(&env_file) {
        return (default_dotenv_file(profile), is_explicit);
    }
    (env_file, is_explicit)
}

fn is_properties_file(env_file: &str) -> bool {
    env_file.ends_with(".properties")
}

fn run_command_with_dotenvx(
    command_name: &str,
    command_args: &mut [String],
    env_file: &str,
    is_explicit: bool,
) -> i32 {
    if is_properties_file(env_file) {
        eprintln!(
            "Failed to load {env_file}: run only loads .env files, the keys of a .properties file are not environment variable names"
        );
        return 1;
    }
    if !std::path::Path::new(env_file).exists() {
        if is_explicit {
            eprintln!("Failed to load {env_file}: file not found");
            return 1;
        }
        // the default .env is optional
    } else if let Err(e) = dotenvx::from_path(env_file) {
        eprintln!("Failed to load {env_file}: {e}");
        return 1;
    }
    add_env_alias();
    command_args.iter_mut().for_each(|arg| {
        if let Some(env_var_name) = env_var_reference(arg)
            && let Ok(value) = env::var(env_var_name)
        {
            *arg = value;
        }
    });
    let mut command = construct_command(command_name, command_args);
    exec_command(&mut command, command_name)
}

/// Runs `command` in place of dotenvx and returns its exit code (review §3.10).
///
/// On Unix the dotenvx process is replaced with `exec`: the command keeps the PID, so signals
/// sent to it (`docker stop` to PID 1, `kill`, Ctrl-C) reach the command itself, and its exit
/// status, including death by a signal, is what the caller sees. This only returns when `exec`
/// fails (command not found, not executable...).
///
/// Elsewhere the command is spawned and waited for.
pub fn exec_command(command: &mut Command, command_name: &str) -> i32 {
    // anything still buffered would be lost when the process image is replaced
    let _ = std::io::stdout().flush();
    let _ = std::io::stderr().flush();
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        let e = command.exec();
        eprintln!("DOTENV-CMD-500: failed to run command {command_name}: {e}");
        1
    }
    #[cfg(not(unix))]
    {
        match command.spawn().and_then(|mut child| child.wait()) {
            Ok(status) => get_exit_code(&status),
            Err(e) => {
                eprintln!("DOTENV-CMD-500: failed to run command {command_name}: {e}");
                1
            }
        }
    }
}

/// Name of the variable when `arg` is exactly `$NAME` or `${NAME}`, otherwise `None`.
fn env_var_reference(arg: &str) -> Option<&str> {
    let name = if let Some(rest) = arg.strip_prefix("${") {
        rest.strip_suffix('}')?
    } else {
        arg.strip_prefix('$')?
    };
    crate::commands::is_valid_env_key(name).then_some(name)
}

/// Exit code for a finished child: its own code, or `128 + signal` when a signal killed it
/// (the shell convention), returned to the caller instead of exiting here (review §3.10).
#[cfg_attr(unix, allow(dead_code))]
pub fn get_exit_code(status: &ExitStatus) -> i32 {
    if let Some(code) = status.code() {
        return code;
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(signal) = status.signal() {
            return 128 + signal;
        }
    }
    1
}

/// construct std::process::Command with std io inherit
pub fn construct_command(command_name: &str, args: &[String]) -> Command {
    let mut command = Command::new(command_name);
    command
        .envs(env::vars())
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());
    for arg in args {
        command.arg(arg);
    }
    command
}

pub fn add_env_alias() {
    if let Ok(nats_url) = env::var("NATS_SERVER") {
        unsafe {
            env::set_var("NATS_URL", nats_url);
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn test_env_var_reference() {
        assert_eq!(env_var_reference("$HOME"), Some("HOME"));
        assert_eq!(env_var_reference("${API_TOKEN}"), Some("API_TOKEN"));
        for arg in ["${", "$", "${}", "${FOO}bar", "$FOO/bar", "plain", "${FOO"] {
            assert_eq!(env_var_reference(arg), None, "{arg}");
        }
    }

    #[test]
    fn test_get_exit_code() {
        let status = Command::new("sh").args(["-c", "exit 0"]).status().unwrap();
        assert_eq!(get_exit_code(&status), 0);
        let status = Command::new("sh").args(["-c", "exit 42"]).status().unwrap();
        assert_eq!(get_exit_code(&status), 42);
        // killed by SIGTERM (15): 128 + 15, returned instead of exiting the test process
        let status = Command::new("sh")
            .args(["-c", "kill -TERM $$"])
            .status()
            .unwrap();
        assert_eq!(get_exit_code(&status), 143);
    }

    #[test]
    fn test_construct_command_passes_args_verbatim() {
        let args = vec![
            "-c".to_string(),
            "printf '%s|%s' \"$0\" \"$1\"".to_string(),
            "with space".to_string(),
            "$NOT_EXPANDED".to_string(),
        ];
        let output = construct_command("sh", &args)
            .stdout(Stdio::piped())
            .output()
            .unwrap();
        assert!(output.status.success());
        assert_eq!(
            String::from_utf8(output.stdout).unwrap(),
            "with space|$NOT_EXPANDED"
        );
    }
}
