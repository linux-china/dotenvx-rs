use clap::{Arg, ArgAction, Command};
use std::env;
use std::process::Stdio;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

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
    // a non UTF-8 argument is reported and exits 1, `env::args()` would panic (review §2.1)
    let mut raw_args: Vec<String> = env::args_os()
        .skip(1)
        .map(|arg| {
            arg.into_string().unwrap_or_else(|arg| {
                eprintln!(
                    "Error: argument {} is not valid UTF-8",
                    arg.to_string_lossy()
                );
                std::process::exit(1);
            })
        })
        .collect();
    let delegate_command_index = raw_args.iter().position(|arg| arg == "--").unwrap_or(0);
    // check if the run sub-command is present
    if delegate_command_index > 0 {
        let dotenvx_args: Vec<&str> = raw_args[0..delegate_command_index]
            .iter()
            .map(|s| s.as_str())
            .collect();
        if dotenvx_args.contains(&"run") {
            reset_profile(&mut raw_args);
            run_dotenvx_command(&raw_args);
            return Ok(());
        }
    }
    // run the sub-commands
    let app = build_global_keys_app();
    let matches = app.clone().get_matches();
    // `-c` runs a command with the global credentials, not the `.env` of the current directory
    if matches.get_many::<String>("command").is_some() {
        reset_profile(&mut raw_args);
        run_dotenvx_command(&raw_args);
        return Ok(());
    }
    if let Some((command, _)) = matches.subcommand() {
        match command {
            "ls" => {
                let Some(dotenvx_home) = dotenvx_rs::common::try_get_dotenvx_home() else {
                    eprintln!("Error: the home directory is unknown, set DOTENVX_DIR");
                    std::process::exit(1);
                };
                raw_args.push(dotenvx_home.to_string_lossy().into_owned());
            }
            "get" | "set" | "encrypt" | "decrypt" => {
                reset_profile(&mut raw_args);
            }
            // clap rejects unknown sub-commands, so this is only reached when a new
            // sub-command is added to `build_global_keys_app` without a branch here
            other => {
                eprintln!("Error: unknown command '{other}'");
                std::process::exit(1);
            }
        }
    } else {
        // no sub-command: print the help of mkey (stderr, exit 2), `dotenvx` would print its own
        app.arg_required_else_help(true).get_matches_from(["mkey"]);
    }
    run_dotenvx_command(&raw_args);
    Ok(())
}

fn run_dotenvx_command(dotentvx_args: &Vec<String>) {
    let mut command = std::process::Command::new(dotenvx_executable());
    command
        .envs(env::vars())
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .args(dotentvx_args);
    let exit_code = match command.spawn().and_then(|mut child| child.wait()) {
        Ok(status) => exit_code_of(&status),
        Err(e) => {
            eprintln!("DOTENV-CMD-500: failed to run command dotenvx: {e}");
            1
        }
    };
    std::process::exit(exit_code);
}

/// The `dotenvx` next to the running `mkey` (both come from the same install, so the
/// versions match), else `dotenvx` from `PATH`. The directory of `mkey` is looked up both
/// as it was started (e.g. a symlink in `~/bin`) and after resolving symlinks.
fn dotenvx_executable() -> std::path::PathBuf {
    let file_name = format!("dotenvx{}", env::consts::EXE_SUFFIX);
    if let Ok(exe) = env::current_exe() {
        let resolved = std::fs::canonicalize(&exe).ok();
        for mkey_path in std::iter::once(exe).chain(resolved) {
            if let Some(dir) = mkey_path.parent() {
                let candidate = dir.join(&file_name);
                if candidate.is_file() {
                    return candidate;
                }
            }
        }
    }
    std::path::PathBuf::from("dotenvx")
}

/// exit code of the child, `128 + signal` when it was killed by a signal (Unix)
fn exit_code_of(status: &std::process::ExitStatus) -> i32 {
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

/// Point `-p/--profile` at the global profile (`g_` prefix), or add `-p g_default` when no
/// profile is given (review §2.10).
///
/// Only the global options before the sub-command are looked at: after it `-p` is a flag of
/// the sub-command (`set -p` is `--plain`), and after `--` or `-c/--command` it belongs to
/// the command to run. `-p VALUE`, `-pVALUE`, `-p=VALUE`, `--profile VALUE` and
/// `--profile=VALUE` are all recognized. A `-p` without a value is left to clap to report.
fn reset_profile(raw_args: &mut Vec<String>) {
    let global_profile = |value: &str| {
        if value.starts_with("g_") {
            value.to_string()
        } else {
            format!("g_{value}")
        }
    };
    let mut index = 0;
    while index < raw_args.len() {
        let arg = raw_args[index].as_str();
        match arg {
            "-p" | "--profile" => {
                if let Some(value) = raw_args.get(index + 1) {
                    raw_args[index + 1] = global_profile(value);
                }
                return;
            }
            // the rest of the arguments are the command to run
            "--" | "-c" | "--command" => break,
            _ if arg.starts_with("--profile=") => {
                raw_args[index] = format!("--profile={}", global_profile(&arg[10..]));
                return;
            }
            _ if arg.starts_with("-p") => {
                let value = arg[2..].strip_prefix('=').unwrap_or(&arg[2..]);
                raw_args[index] = format!("-p{}", global_profile(value));
                return;
            }
            // `-c...` with an attached value, e.g. `-cenv`
            _ if arg.starts_with("-c") && !arg.starts_with("--") => break,
            _ if arg.starts_with('-') => index += 1,
            // the sub-command: its own `-p` (e.g. `set -p/--plain`) is not the profile
            _ => break,
        }
    }
    raw_args.insert(0, "-p".to_string());
    raw_args.insert(1, "g_default".to_string());
}

pub fn build_global_keys_app() -> Command {
    let set_command = Command::new("set")
        .about("Set a single credential")
        .arg(
            Arg::new("encrypt")
                .short('c')
                .long("encrypt")
                .help("Encrypt value (default: true)")
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new("plain")
                .short('p')
                .long("plain")
                .help("Store value as plain text (default: false)")
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new("stdout")
                .long("stdout")
                .help("Send encrypted value to stdout")
                .action(ArgAction::SetTrue),
        )
        .arg(Arg::new("key").help("key's name").index(1).required(true))
        .arg(
            Arg::new("value")
                .help("Value")
                .required(false)
                .index(2)
                .num_args(1),
        )
        .arg(
            Arg::new("clipboard")
                .long("clipboard")
                .help("Set key's value from clipboard")
                .action(ArgAction::SetTrue),
        );
    let get_command = Command::new("get")
        .about("Return a single credential")
        .arg(
            Arg::new("all")
                .long("all")
                .help("Accepted for compatibility: all variables of the env file are printed anyway if no key is given")
                .action(ArgAction::SetTrue),
        )
        .arg(Arg::new("key").help("key's name").index(1).required(false))
        .arg(
            Arg::new("value")
                .help("the encrypted value")
                .index(2)
                .required(false),
        )
        .arg(
            Arg::new("format")
                .long("format")
                .help("format of the output (text, json, shell, csv, raw) (default: \"text\", or \"json\" with --pretty-print)")
                .num_args(1)
                .required(false),
        )
        .arg(
            Arg::new("override")
                .long("override")
                .help("Accepted for compatibility: the env file always overrides existing env variables")
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new("pretty-print")
                .long("pretty-print")
                .help("Print pretty JSON if no --format is given")
                .action(ArgAction::SetTrue),
        );
    let encrypt_command = Command::new("encrypt")
        .about("convert .env file(s) to encrypted .env file(s)")
        .arg(
            Arg::new("keys")
                .long("keys")
                .help("Encrypt only the specified keys(glob support), such as `--keys key1 *token*, *password*`")
                .num_args(0..)
                .required(false),
        )
        .arg(
            Arg::new("sign")
                .long("sign")
                .help("Add a signature to the encrypted file")
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new("stdout")
                .long("stdout")
                .help("Send to stdout")
                .action(ArgAction::SetTrue),
        );
    let decrypt_command = Command::new("decrypt")
        .about("convert encrypted .env file(s) to plain .env file(s)")
        .arg(
            Arg::new("keys")
                .long("keys")
                .help("Decrypt only the specified keys(glob support), such as `--keys key1 *token*, *password*`")
                .num_args(0..)
                .required(false),
        )
        .arg(
            Arg::new("verify")
                .long("verify")
                .help("Verify the signature of the encrypted file if a signature exists")
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new("stdout")
                .long("stdout")
                .help("Send to stdout")
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new("format")
                .long("format")
                .help("format of the output (text, json, shell, csv, raw) (default: \"text\"), implies --stdout")
                .num_args(1)
                .required(false),
        )
        .arg(
            Arg::new("value")
                .help("Decrypt the encrypted value. If different environment, please use `dotnenvx -p <profile> decrypt`")
                .index(1)
                .required(false),
        );
    let ls_command = Command::new("ls").about("print all global .env files");
    Command::new("mkey")
        .version(VERSION)
        .author("linux_china <libing.chen@gmail.com>")
        .about("mkey: Effortlessly manage your credentials, just like using a master key")
        .arg(
            Arg::new("profile")
                .short('p')
                .long("profile")
                .help("Profile to use, such as 'default'(default), 'github', 'ai', 'self' etc.")
                .num_args(1)
                .required(false),
        )
        .arg(
            Arg::new("command")
                .short('c')
                .long("command")
                .help("Run the command with injected credentials from .env file")
                .num_args(1..)
                .required(false),
        )
        .arg(
            Arg::new("no-color")
                .long("no-color")
                .help("Disable colored output, and you can use NO_COLOR env variable too.")
                .action(ArgAction::SetTrue),
        )
        .subcommand(set_command)
        .subcommand(get_command)
        .subcommand(encrypt_command)
        .subcommand(decrypt_command)
        .subcommand(ls_command)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn test_reset_profile_defaults_to_g_default() {
        let mut raw_args = args(&["get", "GITHUB_TOKEN"]);
        reset_profile(&mut raw_args);
        assert_eq!(raw_args, args(&["-p", "g_default", "get", "GITHUB_TOKEN"]));
    }

    #[test]
    fn test_reset_profile_prefixes_global_profile() {
        let mut raw_args = args(&["-p", "work", "get", "KEY"]);
        reset_profile(&mut raw_args);
        assert_eq!(raw_args, args(&["-p", "g_work", "get", "KEY"]));

        let mut raw_args = args(&["--profile", "work", "set", "KEY", "v"]);
        reset_profile(&mut raw_args);
        assert_eq!(raw_args, args(&["--profile", "g_work", "set", "KEY", "v"]));
    }

    #[test]
    fn test_reset_profile_keeps_g_prefixed_profile() {
        let mut raw_args = args(&["-p", "g_home", "decrypt"]);
        reset_profile(&mut raw_args);
        assert_eq!(raw_args, args(&["-p", "g_home", "decrypt"]));
    }

    #[test]
    fn test_reset_profile_only_looks_at_global_options() {
        // `set -p` is `--plain`, not the profile
        let mut raw_args = args(&["set", "-p", "KEY", "value"]);
        reset_profile(&mut raw_args);
        assert_eq!(
            raw_args,
            args(&["-p", "g_default", "set", "-p", "KEY", "value"])
        );
        // a global profile together with `set -p`
        let mut raw_args = args(&["-p", "work", "set", "-p", "KEY", "v"]);
        reset_profile(&mut raw_args);
        assert_eq!(raw_args, args(&["-p", "g_work", "set", "-p", "KEY", "v"]));
        let mut raw_args = args(&["--no-color", "-p", "work", "get", "KEY"]);
        reset_profile(&mut raw_args);
        assert_eq!(
            raw_args,
            args(&["--no-color", "-p", "g_work", "get", "KEY"])
        );
    }

    #[test]
    fn test_reset_profile_attached_values() {
        for (arg, expected) in [
            ("--profile=work", "--profile=g_work"),
            ("--profile=g_work", "--profile=g_work"),
            ("-pwork", "-pg_work"),
            ("-p=work", "-pg_work"),
        ] {
            let mut raw_args = args(&[arg, "get", "X"]);
            reset_profile(&mut raw_args);
            assert_eq!(raw_args, args(&[expected, "get", "X"]), "{arg}");
        }
    }

    #[test]
    fn test_reset_profile_ignores_args_of_the_command_to_run() {
        // `-p` after `--` belongs to the command, and must not panic when it is the last one
        let mut raw_args = args(&["run", "--", "echo", "-p"]);
        reset_profile(&mut raw_args);
        assert_eq!(
            raw_args,
            args(&["-p", "g_default", "run", "--", "echo", "-p"])
        );
        let mut raw_args = args(&["run", "--", "curl", "-p", "x"]);
        reset_profile(&mut raw_args);
        assert_eq!(
            raw_args,
            args(&["-p", "g_default", "run", "--", "curl", "-p", "x"])
        );
        // `-c` consumes the rest of the arguments
        let mut raw_args = args(&["-c", "curl", "-p", "x"]);
        reset_profile(&mut raw_args);
        assert_eq!(
            raw_args,
            args(&["-p", "g_default", "-c", "curl", "-p", "x"])
        );
        let mut raw_args = args(&["-p", "work", "-c", "env"]);
        reset_profile(&mut raw_args);
        assert_eq!(raw_args, args(&["-p", "g_work", "-c", "env"]));
        // a `-p` without a value is left as it is for clap to report
        let mut raw_args = args(&["-p"]);
        reset_profile(&mut raw_args);
        assert_eq!(raw_args, args(&["-p"]));
    }

    #[test]
    fn test_global_keys_app_is_valid() {
        build_global_keys_app().debug_assert();
    }
}
