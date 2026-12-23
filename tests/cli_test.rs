//! End-to-end tests of the `dotenvx` CLI.
//!
//! Every test runs the real binary inside its own temporary sandbox: `HOME` points to a temporary
//! directory and `DOTENVX_DIR` to `$HOME/.dotenvx2` (see AGENTS.md), so no user data is read or
//! written. Profile variables (`NODE_ENV`, ...) and `DOTENV_*` variables of the outer environment
//! are removed so they cannot leak into a test.
#![cfg(unix)]

use std::collections::HashMap;
use std::ffi::OsStr;
use std::fs;
use std::io::Write;
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use tempfile::TempDir;

const PROFILE_ENV_VARS: [&str; 7] = [
    "NODE_ENV",
    "RUN_ENV",
    "APP_ENV",
    "SPRING_PROFILES_ACTIVE",
    "MISE_ENV",
    "STELA_ENV",
    "SECRETSPEC_PROFILE",
];

struct Sandbox {
    _tmp: TempDir,
    home: PathBuf,
    project: PathBuf,
}

impl Sandbox {
    fn new() -> Self {
        let tmp = tempfile::tempdir().expect("failed to create temp dir");
        let home = tmp.path().join("home");
        let project = tmp.path().join("project");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&project).unwrap();
        Sandbox {
            _tmp: tmp,
            home,
            project,
        }
    }

    fn dotenvx_dir(&self) -> PathBuf {
        self.home.join(".dotenvx2")
    }

    fn path(&self, name: &str) -> PathBuf {
        self.project.join(name)
    }

    fn write(&self, name: &str, content: &str) {
        let path = self.path(name);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, content).unwrap();
    }

    fn read(&self, name: &str) -> String {
        fs::read_to_string(self.path(name)).unwrap_or_else(|e| panic!("read {name}: {e}"))
    }

    fn command<I, S>(&self, args: I) -> Command
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_dotenvx"));
        cmd.args(args)
            .current_dir(&self.project)
            .env("HOME", &self.home)
            .env("DOTENVX_DIR", self.dotenvx_dir())
            .env("NO_COLOR", "1")
            .stdin(Stdio::null());
        // Detach from the controlling terminal: rpassword reads passwords from `/dev/tty`, not
        // stdin, so a test run from a terminal (e.g. `cargo test` on macOS) would otherwise
        // block on the prompt of `--seal`/`--unseal`/`set KEY -` instead of failing like in CI.
        // SAFETY: `setsid` is async-signal-safe and touches no memory of the parent.
        unsafe {
            cmd.pre_exec(|| {
                libc::setsid();
                Ok(())
            });
        }
        for var in PROFILE_ENV_VARS {
            cmd.env_remove(var);
        }
        for (key, _) in std::env::vars_os() {
            if key.to_string_lossy().starts_with("DOTENV_") {
                cmd.env_remove(key);
            }
        }
        cmd
    }

    fn run(&self, args: &[&str]) -> Output {
        self.command(args).output().expect("failed to run dotenvx")
    }

    /// Run and assert success, returning stdout.
    fn ok(&self, args: &[&str]) -> String {
        let output = self.run(args);
        assert!(
            output.status.success(),
            "dotenvx {args:?} failed with {:?}\nstdout: {}\nstderr: {}",
            output.status,
            stdout(&output),
            stderr(&output)
        );
        stdout(&output)
    }

    fn run_with_stdin(&self, args: &[&str], input: &str) -> Output {
        let mut child = self
            .command(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(input.as_bytes())
            .unwrap();
        child.wait_with_output().unwrap()
    }
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// Raw (undecoded) value of `key` in a dotenv file content, quotes removed.
fn raw_value(content: &str, key: &str) -> Option<String> {
    content.lines().find_map(|line| {
        let (k, v) = line.split_once('=')?;
        (k.trim() == key).then(|| v.trim().trim_matches('"').to_string())
    })
}

fn public_key_of(private_key_hex: &str) -> String {
    let sk = ecies::SecretKey::parse_slice(&hex::decode(private_key_hex).unwrap()).unwrap();
    hex::encode(ecies::PublicKey::from_secret_key(&sk).serialize_compressed())
}

fn parse_json(text: &str) -> HashMap<String, String> {
    serde_json::from_str(text).unwrap_or_else(|e| panic!("invalid json ({e}): {text}"))
}

/// `export KEY=...` lines to a map, assumes single-quoted values without embedded quotes.
fn parse_exports(text: &str) -> HashMap<String, String> {
    text.lines()
        .filter_map(|line| line.strip_prefix("export "))
        .filter_map(|pair| pair.split_once('='))
        .map(|(k, v)| (k.to_string(), v.trim_matches(['\'', '"']).to_string()))
        .collect()
}

// ---------------------------------------------------------------- init

#[test]
fn init_creates_env_file_and_saves_private_key_to_global_store() {
    let sb = Sandbox::new();
    let out = sb.ok(&["init"]);
    assert!(out.contains("Succeed"), "{out}");

    let content = sb.read(".env");
    let public_key = raw_value(&content, "DOTENV_PUBLIC_KEY").expect("public key written");
    assert_eq!(public_key.len(), 66);
    assert!(content.contains("# uuid: "), "{content}");
    assert_eq!(raw_value(&content, "KEY1").as_deref(), Some("value1"));
    // without a local .env.keys the private key goes to $DOTENVX_DIR/.env.keys.json only
    assert!(!sb.path(".env.keys").exists());
    let store = fs::read_to_string(sb.dotenvx_dir().join(".env.keys.json")).unwrap();
    assert!(store.contains(&public_key), "{store}");
    // and the key pair is usable
    let keys = parse_json(&sb.ok(&["keypair"]));
    assert_eq!(keys["DOTENV_PUBLIC_KEY"], public_key);
    assert_eq!(public_key_of(&keys["DOTENV_PRIVATE_KEY"]), public_key);
}

#[test]
fn init_writes_private_key_to_existing_local_env_keys() {
    let sb = Sandbox::new();
    sb.write(".env.keys", "");
    sb.ok(&["init"]);
    let public_key = raw_value(&sb.read(".env"), "DOTENV_PUBLIC_KEY").unwrap();
    let private_key = raw_value(&sb.read(".env.keys"), "DOTENV_PRIVATE_KEY").unwrap();
    assert_eq!(public_key_of(&private_key), public_key);
}

#[test]
fn init_with_profile_creates_profile_env_file() {
    let sb = Sandbox::new();
    sb.ok(&["-p", "prod", "init"]);
    let content = sb.read(".env.prod");
    assert!(
        raw_value(&content, "DOTENV_PUBLIC_KEY_PROD").is_some(),
        "{content}"
    );
    assert!(!sb.path(".env").exists());
}

#[test]
fn init_does_not_write_env_file_when_private_key_cannot_be_saved() {
    // review §2.4: a public key without its private key makes encrypted values unrecoverable
    let sb = Sandbox::new();
    fs::create_dir_all(sb.dotenvx_dir()).unwrap();
    let store_file = sb.dotenvx_dir().join(".env.keys.json");
    fs::write(&store_file, "not json").unwrap();
    let output = sb.run(&["init"]);
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    assert!(
        stderr(&output).contains("Failed to save private key"),
        "{}",
        stderr(&output)
    );
    assert!(!sb.path(".env").exists());
    // the corrupted store is left untouched
    assert_eq!(fs::read_to_string(&store_file).unwrap(), "not json");
}

#[test]
fn init_records_absolute_env_file_path_in_global_store() {
    let sb = Sandbox::new();
    sb.ok(&["init", "-f", "sub/.env"]);
    let public_key = raw_value(&sb.read("sub/.env"), "DOTENV_PUBLIC_KEY").unwrap();
    let store: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(sb.dotenvx_dir().join(".env.keys.json")).unwrap())
            .unwrap();
    let expected = sb.path("sub/.env").canonicalize().unwrap();
    assert_eq!(
        store["keys"][&public_key]["path"].as_str(),
        Some(expected.to_str().unwrap()),
        "{store}"
    );
}

/// A blank `DOTENVX_DIR` (a variable without a value in Docker or CI) counts as unset: the private
/// key goes to `$HOME/.dotenvx`, never into the project directory
#[test]
fn blank_dotenvx_dir_falls_back_to_the_home_directory() {
    for blank in ["", " ", "\t\n"] {
        let sb = Sandbox::new();
        let run = |args: &[&str]| {
            let output = sb.command(args).env("DOTENVX_DIR", blank).output().unwrap();
            assert!(output.status.success(), "{args:?}: {}", stderr(&output));
            stdout(&output)
        };
        run(&["init"]);
        run(&["set", "API_KEY", "s3cr3t"]);
        assert!(run(&["get", "API_KEY"]).contains("s3cr3t"));

        let files: Vec<_> = fs::read_dir(&sb.project)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(files, [".env"], "DOTENVX_DIR={blank:?}");
        let public_key = raw_value(&sb.read(".env"), "DOTENV_PUBLIC_KEY").unwrap();
        let store = fs::read_to_string(sb.home.join(".dotenvx/.env.keys.json")).unwrap();
        assert!(store.contains(&public_key), "{store}");
    }
}

#[test]
fn init_does_not_overwrite_env_file_with_public_key() {
    let sb = Sandbox::new();
    sb.ok(&["init"]);
    let before = sb.read(".env");
    let output = sb.run(&["init"]);
    assert!(
        stderr(&output).contains("already exists"),
        "{}",
        stderr(&output)
    );
    assert_eq!(sb.read(".env"), before);
}

#[test]
fn init_stdout_prints_matching_key_pair_without_writing_files() {
    let sb = Sandbox::new();
    let exports = parse_exports(&sb.ok(&["init", "--stdout"]));
    assert_eq!(
        public_key_of(&exports["DOTENV_PRIVATE_KEY"]),
        exports["DOTENV_PUBLIC_KEY"]
    );
    assert_eq!(fs::read_dir(&sb.project).unwrap().count(), 0);
}

#[test]
fn init_global_creates_home_env_keys_with_profiles() {
    let sb = Sandbox::new();
    sb.ok(&["init", "--global"]);
    let keys_file = sb.home.join(".env.keys");
    let content = fs::read_to_string(&keys_file).unwrap();
    for name in [
        "DOTENV_PRIVATE_KEY",
        "DOTENV_PRIVATE_KEY_DEV",
        "DOTENV_PRIVATE_KEY_TEST",
        "DOTENV_PRIVATE_KEY_PROD",
        "DOTENV_PRIVATE_KEY_G_DEFAULT",
    ] {
        let key = raw_value(&content, name).unwrap_or_else(|| panic!("{name} missing"));
        assert_eq!(key.len(), 64, "{name}");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&keys_file).unwrap().permissions().mode();
        assert_eq!(
            mode & 0o077,
            0,
            "$HOME/.env.keys must be owner-only: {mode:o}"
        );
    }
    // running again keeps the existing keys
    let output = sb.run(&["init", "--global"]);
    assert!(stderr(&output).contains("already exists"));
    assert_eq!(fs::read_to_string(&keys_file).unwrap(), content);
}

// ---------------------------------------------------------------- set / get / del

#[test]
fn set_encrypts_sensitive_keys_and_get_decrypts_them() {
    let sb = Sandbox::new();
    sb.ok(&["init"]);
    sb.ok(&["set", "API_TOKEN", "s3cr3t"]);
    sb.ok(&["set", "HOST_PLAIN", "localhost"]);

    let content = sb.read(".env");
    assert!(
        raw_value(&content, "API_TOKEN")
            .unwrap()
            .starts_with("encrypted:")
    );
    assert!(!content.contains("s3cr3t"));
    // `_PLAIN` keys are never encrypted
    assert_eq!(
        raw_value(&content, "HOST_PLAIN").as_deref(),
        Some("localhost")
    );

    assert_eq!(sb.ok(&["get", "API_TOKEN"]).trim(), r#"API_TOKEN="s3cr3t""#);
    assert_eq!(
        sb.ok(&["get", "HOST_PLAIN"]).trim(),
        r#"HOST_PLAIN="localhost""#
    );
    // key names are normalized: lower case and `-`/`.` become upper case and `_`
    assert_eq!(sb.ok(&["get", "api-token"]).trim(), r#"API_TOKEN="s3cr3t""#);
}

#[test]
fn set_without_init_creates_env_file_and_key_pair() {
    let sb = Sandbox::new();
    let out = sb.ok(&["set", "DB_PASSWORD", "p@ss"]);
    assert!(out.contains("encrypted mode"), "{out}");
    let content = sb.read(".env");
    assert!(raw_value(&content, "DOTENV_PUBLIC_KEY").is_some());
    assert!(
        raw_value(&content, "DB_PASSWORD")
            .unwrap()
            .starts_with("encrypted:")
    );
    assert_eq!(
        sb.ok(&["get", "DB_PASSWORD"]).trim(),
        r#"DB_PASSWORD="p@ss""#
    );
}

#[test]
fn set_plain_and_encrypt_flags_override_detection() {
    let sb = Sandbox::new();
    sb.ok(&["init"]);
    sb.ok(&["set", "--plain", "API_TOKEN", "visible"]);
    sb.ok(&["set", "--encrypt", "APP_NAME", "hidden"]);
    let content = sb.read(".env");
    assert_eq!(raw_value(&content, "API_TOKEN").as_deref(), Some("visible"));
    assert!(
        raw_value(&content, "APP_NAME")
            .unwrap()
            .starts_with("encrypted:")
    );
    assert_eq!(sb.ok(&["get", "APP_NAME"]).trim(), r#"APP_NAME="hidden""#);
}

#[test]
fn set_updates_existing_key_in_place_and_keeps_export_prefix() {
    let sb = Sandbox::new();
    sb.ok(&["init"]);
    sb.ok(&["set", "--plain", "PORT", "8080"]);
    sb.ok(&["set", "--plain", "PORT", "9090"]);
    let content = sb.read(".env");
    assert_eq!(content.matches("PORT=").count(), 1, "{content}");
    assert_eq!(raw_value(&content, "PORT").as_deref(), Some("9090"));

    let updated = content.replace("PORT=", "export PORT=");
    sb.write(".env", &updated);
    sb.ok(&["set", "--plain", "PORT", "7070"]);
    assert!(
        sb.read(".env").contains(r#"export PORT="7070""#),
        "{}",
        sb.read(".env")
    );
}

#[test]
fn set_value_with_special_characters_round_trips() {
    let sb = Sandbox::new();
    sb.ok(&["init"]);
    let value = r#"a "quoted" $HOME \ value"#;
    sb.ok(&["set", "--plain", "WEIRD", value]);
    let json = parse_json(&sb.ok(&["get", "--format", "json"]));
    assert_eq!(json["WEIRD"], value);
}

#[test]
fn set_reads_value_from_stdin() {
    let sb = Sandbox::new();
    sb.ok(&["init"]);
    let output = sb.run_with_stdin(&["set", "API_TOKEN", "-"], "from-stdin\n");
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(
        sb.ok(&["get", "API_TOKEN"]).trim(),
        r#"API_TOKEN="from-stdin""#
    );
}

#[cfg(all(unix, not(target_os = "macos")))]
#[test]
fn set_clipboard_reports_unavailable_clipboard() {
    // review §3.19: without a display server `Clipboard::new()` fails; `set --clipboard`
    // must say so instead of falling through to "Value cannot be empty"
    let sb = Sandbox::new();
    sb.ok(&["init"]);
    let before = sb.read(".env");
    let output = sb
        .command(["set", "--clipboard", "API_TOKEN"])
        .env_remove("DISPLAY")
        .env_remove("WAYLAND_DISPLAY")
        .output()
        .unwrap();
    assert!(!output.status.success());
    let err = stderr(&output);
    assert!(err.contains("clipboard"), "stderr: {err}");
    assert!(!err.contains("Value cannot be empty"), "stderr: {err}");
    assert_eq!(sb.read(".env"), before);
}

#[test]
fn set_stdout_prints_export_line_without_touching_file() {
    let sb = Sandbox::new();
    sb.ok(&["init"]);
    let before = sb.read(".env");
    let out = sb.ok(&["set", "--stdout", "API_TOKEN", "s3cr3t"]);
    let exports = parse_exports(&out);
    assert!(exports["API_TOKEN"].starts_with("encrypted:"), "{out}");
    assert_eq!(sb.read(".env"), before);
    // the printed value can be decrypted with the project key
    assert_eq!(sb.ok(&["decrypt", &exports["API_TOKEN"]]).trim(), "s3cr3t");
}

#[test]
fn set_rejects_invalid_key_names() {
    let sb = Sandbox::new();
    sb.ok(&["init"]);
    let before = sb.read(".env");
    let output = sb.run(&["set", "1BAD", "value"]);
    assert!(
        stderr(&output).contains("Invalid key name"),
        "{}",
        stderr(&output)
    );
    assert_eq!(sb.read(".env"), before);
}

#[test]
fn get_all_entries_in_json_shell_and_csv_formats() {
    let sb = Sandbox::new();
    sb.ok(&["init"]);
    sb.ok(&["set", "API_TOKEN", "s3cr3t"]);

    let json = parse_json(&sb.ok(&["get", "--format", "json"]));
    assert_eq!(json["API_TOKEN"], "s3cr3t");
    assert_eq!(json["KEY1"], "value1");

    let shell = parse_exports(&sb.ok(&["get", "--format", "shell"]));
    assert_eq!(shell["API_TOKEN"], "s3cr3t");

    let csv = sb.ok(&["get", "--format", "csv"]);
    assert!(csv.starts_with("key,value\r\n"), "{csv}");
    assert!(csv.contains("API_TOKEN,s3cr3t\r\n"), "{csv}");
}

#[test]
fn get_and_decrypt_print_entries_in_file_order() {
    // review §3.17: every format prints the entries in file order, not in HashMap order;
    // a duplicated key keeps its first position and its last value
    let sb = Sandbox::new();
    let keys = [
        "ZULU", "ALPHA", "MIKE", "BRAVO", "YANKEE", "CHARLIE", "XRAY", "DELTA",
    ];
    let mut content: String = keys
        .iter()
        .enumerate()
        .map(|(i, key)| format!("{key}=v{i}\n"))
        .collect();
    content.push_str("MIKE=last\n");
    sb.write(".env", &content);
    let values: Vec<String> = keys
        .iter()
        .enumerate()
        .map(|(i, key)| {
            if *key == "MIKE" {
                "last".to_string()
            } else {
                format!("v{i}")
            }
        })
        .collect();
    let in_order = |output: &str, needles: Vec<String>| {
        let positions: Vec<usize> = needles
            .iter()
            .map(|n| {
                output
                    .find(n.as_str())
                    .unwrap_or_else(|| panic!("{n} missing: {output}"))
            })
            .collect();
        assert!(positions.windows(2).all(|w| w[0] < w[1]), "{output}");
    };
    for _ in 0..3 {
        let raw = sb.ok(&["get", "--format", "raw"]);
        assert_eq!(raw.lines().collect::<Vec<_>>(), values, "{raw}");
        let raw = sb.ok(&["decrypt", "--stdout", "--format", "raw"]);
        assert_eq!(raw.lines().collect::<Vec<_>>(), values, "{raw}");
        let quoted = || keys.iter().map(|k| format!("\"{k}\"")).collect();
        in_order(&sb.ok(&["get", "--format", "json"]), quoted());
        in_order(&sb.ok(&["decrypt", "--dump"]), quoted());
        let lines = |prefix: &str, sep: &str| {
            keys.iter()
                .zip(&values)
                .map(|(k, v)| format!("{prefix}{k}{sep}{v}"))
                .collect()
        };
        in_order(&sb.ok(&["get", "--format", "csv"]), lines("\n", ","));
        in_order(
            &sb.ok(&["get", "--format", "shell"]),
            lines("export ", "='"),
        );
        in_order(&sb.ok(&["get", "--format", "text"]), lines("", "=\""));
    }
}

#[test]
fn get_missing_key_fails() {
    let sb = Sandbox::new();
    sb.ok(&["init"]);
    let output = sb.run(&["get", "MISSING"]);
    assert_eq!(output.status.code(), Some(1));
    assert!(stderr(&output).contains("not found"));
}

#[test]
fn get_empty_value_and_missing_key_in_every_format() {
    // review §2.10: an empty value is a value, a missing key is an error whatever the format
    let sb = Sandbox::new();
    sb.write(".env", "EMPTY=\n");
    assert_eq!(sb.ok(&["get", "EMPTY"]).trim(), r#"EMPTY="""#);
    let json = sb.ok(&["get", "EMPTY", "--format", "json"]);
    assert!(json.contains("EMPTY") && json.contains(r#""""#), "{json}");
    assert_eq!(
        sb.ok(&["get", "EMPTY", "--format", "shell"]).trim(),
        "export EMPTY=''"
    );
    for format in ["text", "json", "shell", "csv", "raw"] {
        let output = sb.run(&["get", "NOPE", "--format", format]);
        assert_eq!(
            output.status.code(),
            Some(1),
            "{format}: {}",
            stdout(&output)
        );
        assert!(stdout(&output).is_empty(), "{format}: {}", stdout(&output));
        assert!(
            stderr(&output).contains("not found"),
            "{format}: {}",
            stderr(&output)
        );
    }
}

#[test]
fn get_fails_when_private_key_is_missing() {
    let sb = Sandbox::new();
    sb.ok(&["init"]);
    sb.ok(&["set", "API_TOKEN", "s3cr3t"]);
    fs::remove_dir_all(sb.dotenvx_dir()).unwrap();
    let output = sb.run(&["get", "API_TOKEN"]);
    assert!(!output.status.success(), "{}", stdout(&output));
    assert!(!stdout(&output).contains("encrypted:"));
}

#[test]
fn get_all_entries_reports_why_it_fails() {
    // review §3.9: a missing file, a parse error and a missing private key are told apart
    let sb = Sandbox::new();
    let output = sb.run(&["get"]);
    assert_eq!(output.status.code(), Some(1));
    assert!(
        stderr(&output).contains("does not exist"),
        "{}",
        stderr(&output)
    );

    sb.write(".env", "A=1\nB=\"unterminated\n");
    let output = sb.run(&["get"]);
    assert_eq!(output.status.code(), Some(1));
    assert!(
        stderr(&output).contains("Error parsing line"),
        "{}",
        stderr(&output)
    );

    fs::remove_file(sb.path(".env")).unwrap();
    sb.ok(&["init"]);
    sb.ok(&["set", "API_TOKEN", "s3cr3t"]);
    fs::remove_dir_all(sb.dotenvx_dir()).unwrap();
    let output = sb.run(&["get"]);
    assert_eq!(output.status.code(), Some(1));
    assert!(stdout(&output).is_empty(), "{}", stdout(&output));
    assert!(
        stderr(&output).contains("Private key not found"),
        "{}",
        stderr(&output)
    );
}

#[test]
fn get_totp_url_adds_one_time_password() {
    let sb = Sandbox::new();
    sb.ok(&["init"]);
    let url = "otpauth://totp/Dotenvx:demo@example.com?secret=VZOQR7AGS6KWMOOKUWFLSTETI74BW4VT&issuer=Dotenvx";
    sb.ok(&["set", "--encrypt", "GITHUB_TOTP", url]);
    let json = parse_json(&sb.ok(&["get", "GITHUB_TOTP", "--format", "json"]));
    assert_eq!(json["GITHUB_TOTP"], url);
    let password = &json["GITHUB_TOTP_PASSWORD"];
    assert_eq!(password.len(), 6, "{password}");
    assert!(password.chars().all(|c| c.is_ascii_digit()));
}

#[test]
fn get_invalid_totp_url_is_an_error() {
    let sb = Sandbox::new();
    sb.ok(&["init"]);
    // the secret is not valid base32
    sb.ok(&[
        "set",
        "--encrypt",
        "BAD_TOTP",
        "otpauth://totp/Dotenvx:demo?secret=!!!&issuer=Dotenvx",
    ]);
    let output = sb.run(&["get", "BAD_TOTP", "--format", "json"]);
    assert!(!output.status.success(), "{}", stdout(&output));
    assert!(stdout(&output).is_empty(), "{}", stdout(&output));
    assert!(
        stderr(&output).contains("invalid TOTP URL"),
        "{}",
        stderr(&output)
    );
}

#[test]
fn del_removes_key_and_reports_missing_key() {
    let sb = Sandbox::new();
    sb.ok(&["init"]);
    sb.ok(&["set", "API_TOKEN", "s3cr3t"]);
    sb.ok(&["set", "--plain", "PORT", "8080"]);

    sb.ok(&["del", "API_TOKEN"]);
    let content = sb.read(".env");
    assert!(raw_value(&content, "API_TOKEN").is_none(), "{content}");
    assert_eq!(raw_value(&content, "PORT").as_deref(), Some("8080"));

    let output = sb.run(&["del", "API_TOKEN"]);
    assert!(stderr(&output).contains("not found"));
}

/// `get` / `set` / `del` find a key as it is written in the file, lower-case or with a `.`, instead
/// of only looking for its upper-case name
#[test]
fn get_set_del_find_keys_as_written_in_the_file() {
    let sb = Sandbox::new();
    let content = "db_host=localhost\nexport db.port=5432\ndb_password=old\nPORT=1\n";
    sb.write(".env", content);
    assert_eq!(sb.ok(&["get", "db_host"]).trim(), r#"db_host="localhost""#);
    assert_eq!(sb.ok(&["get", "db.port", "--format", "raw"]).trim(), "5432");
    // the upper-case name is still found when the file has no such key as typed
    assert_eq!(sb.ok(&["get", "port"]).trim(), r#"PORT="1""#);

    // `set` updates the entry instead of adding an upper-case duplicate next to the old value
    sb.ok(&["set", "--plain", "db_host", "example.com"]);
    sb.ok(&["set", "--plain", "db.port", "6543"]);
    sb.ok(&["set", "db_password", "s3cr3t"]);
    sb.ok(&["set", "--plain", "port", "2"]);
    let updated = sb.read(".env");
    let (_, body) = updated.split_once("db_host=").unwrap();
    let lines: Vec<&str> = body.lines().collect();
    assert_eq!(lines.len(), 4, "{updated}");
    assert_eq!(lines[0], r#""example.com""#);
    assert_eq!(lines[1], r#"export db.port="6543""#);
    assert!(
        lines[2].starts_with(r#"db_password="encrypted:"#),
        "{updated}"
    );
    assert_eq!(lines[3], r#"PORT="2""#);
    assert_eq!(
        sb.ok(&["get", "db_password", "--format", "raw"]).trim(),
        "s3cr3t"
    );
    // a new key is normalized
    sb.ok(&["set", "--plain", "new.key-a", "v"]);
    assert!(sb.read(".env").ends_with("\nNEW_KEY_A=\"v\"\n"));

    for key in ["db_host", "db.port", "db_password", "port", "new.key-a"] {
        sb.ok(&["del", key]);
    }
    let rest = sb.read(".env");
    assert!(
        rest.lines()
            .all(|line| line.is_empty() || line.starts_with(['#', 'D'])),
        "{rest}"
    );
}

#[test]
fn key_as_typed_wins_over_its_upper_case_name() {
    let sb = Sandbox::new();
    sb.write(".env", "DB_HOST=upper\ndb_host=lower\n");
    assert_eq!(
        sb.ok(&["get", "db_host", "--format", "raw"]).trim(),
        "lower"
    );
    assert_eq!(
        sb.ok(&["get", "DB_HOST", "--format", "raw"]).trim(),
        "upper"
    );
    sb.ok(&["del", "db_host"]);
    assert_eq!(sb.read(".env"), "DB_HOST=upper\n");
}

/// `export db.port=...` is not valid in a shell, so `set --stdout` prints the normalized name
#[test]
fn set_stdout_prints_a_name_the_shell_accepts() {
    let sb = Sandbox::new();
    sb.write(".env", "db_host=a\ndb.port=1\n");
    let export = |key| sb.ok(&["set", "--stdout", "--plain", key, "x"]);
    assert_eq!(export("db_host").trim(), "export db_host='x'");
    assert_eq!(export("db.port").trim(), "export DB_PORT='x'");
}

// ---------------------------------------------------------------- encrypt / decrypt

#[test]
fn encrypt_plain_env_file_adds_public_key_and_skips_plain_keys() {
    let sb = Sandbox::new();
    sb.write(
        ".env",
        "# comment\nDB_PASSWORD=pass1\nAPP_NAME_PLAIN=demo\n",
    );
    sb.ok(&["encrypt"]);
    let content = sb.read(".env");
    assert!(
        raw_value(&content, "DOTENV_PUBLIC_KEY").is_some(),
        "{content}"
    );
    assert!(content.contains("# comment"));
    assert!(
        raw_value(&content, "DB_PASSWORD")
            .unwrap()
            .starts_with("encrypted:")
    );
    assert_eq!(
        raw_value(&content, "APP_NAME_PLAIN").as_deref(),
        Some("demo")
    );
    // a new private key was created next to the file
    assert!(raw_value(&sb.read(".env.keys"), "DOTENV_PRIVATE_KEY").is_some());
    assert_eq!(
        sb.ok(&["get", "DB_PASSWORD"]).trim(),
        r#"DB_PASSWORD="pass1""#
    );

    // encrypting again changes nothing
    let out = sb.ok(&["encrypt"]);
    assert!(out.contains("no changes"), "{out}");
    assert_eq!(sb.read(".env"), content);
}

/// review §2.4: a `.env.keys` merged by hand may hold the same key name more than once; every
/// value is tried against the public key, whichever line comes first.
#[test]
fn duplicate_private_key_names_in_env_keys_try_every_value() {
    let sb = Sandbox::new();
    sb.write("other/.env", "API_TOKEN=s3cr3t\n");
    sb.ok(&["encrypt", "-f", "other/.env"]);
    let private_key = raw_value(&sb.read("other/.env.keys"), "DOTENV_PRIVATE_KEY").unwrap();
    let stale_key = "1".repeat(64);
    // the key pair of the global store must not be what makes it work
    fs::remove_file(sb.dotenvx_dir().join(".env.keys.json")).ok();
    for keys in [
        format!("DOTENV_PRIVATE_KEY=\"{stale_key}\"\nDOTENV_PRIVATE_KEY=\"{private_key}\"\n"),
        format!("DOTENV_PRIVATE_KEY=\"{private_key}\"\nDOTENV_PRIVATE_KEY=\"{stale_key}\"\n"),
    ] {
        sb.write("other/.env.keys", &keys);
        assert_eq!(
            sb.ok(&["get", "-f", "other/.env", "API_TOKEN"]).trim(),
            r#"API_TOKEN="s3cr3t""#
        );
        let out = sb.ok(&[
            "run",
            "-f",
            "other/.env",
            "--",
            "sh",
            "-c",
            "printf %s \"$API_TOKEN\"",
        ]);
        assert_eq!(out, "s3cr3t");
        assert!(
            sb.ok(&["decrypt", "-f", "other/.env", "--stdout"])
                .contains("s3cr3t")
        );
    }
}

/// review §2.3: a key pair created for `other/.env` goes to `other/.env.keys`, not to cwd.
#[test]
fn encrypt_and_set_other_dir_file_save_private_key_next_to_it() {
    let sb = Sandbox::new();
    sb.write("other/.env", "DB_PASSWORD=pass1\n");
    sb.ok(&["encrypt", "-f", "other/.env"]);
    assert!(!sb.path(".env.keys").exists(), "key written to cwd");
    let keys = sb.read("other/.env.keys");
    let private_key = raw_value(&keys, "DOTENV_PRIVATE_KEY").expect("private key next to file");
    assert_eq!(
        raw_value(&sb.read("other/.env"), "DOTENV_PUBLIC_KEY").as_deref(),
        Some(public_key_of(&private_key).as_str())
    );

    sb.write("app/.env.prod", "");
    sb.ok(&["set", "-f", "app/.env.prod", "API_TOKEN", "t0k"]);
    assert!(!sb.path(".env.keys").exists(), "key written to cwd");
    let keys = sb.read("app/.env.keys");
    let private_key =
        raw_value(&keys, "DOTENV_PRIVATE_KEY_PROD").expect("private key next to file");
    assert_eq!(
        raw_value(&sb.read("app/.env.prod"), "DOTENV_PUBLIC_KEY_PROD").as_deref(),
        Some(public_key_of(&private_key).as_str())
    );

    // decrypt without the global key store
    fs::remove_dir_all(sb.dotenvx_dir()).ok();
    assert_eq!(
        sb.ok(&["get", "-f", "other/.env", "DB_PASSWORD"]).trim(),
        r#"DB_PASSWORD="pass1""#
    );
    assert_eq!(
        sb.ok(&["get", "-f", "app/.env.prod", "API_TOKEN"]).trim(),
        r#"API_TOKEN="t0k""#
    );
}

/// A `.env.keys` created in a subdirectory is ignored by the `.gitignore` at the root of the
/// repository, whichever directory the command runs in.
#[test]
fn new_env_keys_in_a_subdirectory_is_added_to_the_root_gitignore() {
    for (cwd, env_file) in [("", "svc/.env"), ("svc", ".env"), ("web", "../svc/.env")] {
        let sb = Sandbox::new();
        fs::create_dir(sb.path(".git")).unwrap();
        fs::create_dir(sb.path("web")).unwrap();
        sb.write(".gitignore", "target\n");
        sb.write("svc/.env", "DB_PASSWORD=pass1\n");
        let output = sb
            .command(["encrypt", "-f", env_file])
            .current_dir(sb.path(cwd))
            .output()
            .unwrap();
        assert!(output.status.success(), "{cwd}: {}", stderr(&output));
        assert!(sb.path("svc/.env.keys").is_file(), "{cwd}");
        assert_eq!(sb.read(".gitignore"), "target\n.env.keys\n", "{cwd}");
        assert!(!sb.path("svc/.gitignore").exists(), "{cwd}");
        assert!(!sb.path("web/.gitignore").exists(), "{cwd}");
    }
}

#[test]
fn encrypt_already_encrypted_file_reports_no_changes() {
    let sb = Sandbox::new();
    sb.ok(&["init"]);
    sb.ok(&["set", "API_TOKEN", "s3cr3t"]);
    // KEY1 from `init` is still plain, encrypt it first
    sb.ok(&["encrypt"]);
    let content = sb.read(".env");
    let out = sb.ok(&["encrypt"]);
    assert!(out.contains("no changes"), "{out}");
    assert_eq!(sb.read(".env"), content);
}

#[test]
fn encrypt_handles_export_prefix() {
    let sb = Sandbox::new();
    sb.write(".env", "export API_TOKEN=secret1\n");
    sb.ok(&["encrypt"]);
    let content = sb.read(".env");
    assert!(!content.contains("secret1"), "{content}");
    assert_eq!(
        sb.ok(&["get", "API_TOKEN"]).trim(),
        r#"API_TOKEN="secret1""#
    );
}

#[test]
fn encrypt_keeps_unrelated_lines_and_values_verbatim() {
    let sb = Sandbox::new();
    let original = [
        "  # indented comment",
        "export API_TOKEN=secret1",
        "  DB_PASSWORD = \"pass\\\"word\"",
        "MULTI_SECRET=\"line1",
        "line2=x\"",
        "APP_NAME_PLAIN=a\\\"b",
        "NOTE=\"has encrypted: inside\"",
    ]
    .join("\n");
    sb.write(".env", &original);
    sb.ok(&["encrypt"]);
    let content = sb.read(".env");
    for kept in ["  # indented comment", "APP_NAME_PLAIN=a\\\"b"] {
        assert!(
            content.lines().any(|l| l == kept),
            "{kept:?} missing in\n{content}"
        );
    }
    assert!(
        content.contains("export API_TOKEN=\"encrypted:"),
        "{content}"
    );
    assert!(content.contains("  DB_PASSWORD=\"encrypted:"), "{content}");
    // the multi-line value is replaced as a whole, no `line2` garbage key is left
    assert!(!content.contains("line2=x"), "{content}");
    for secret in ["secret1", "pass\\\"word", "line1"] {
        assert!(
            !content.contains(secret),
            "{secret} left in plaintext:\n{content}"
        );
    }
    let json = parse_json(&sb.ok(&["get", "--format", "json"]));
    assert_eq!(json["API_TOKEN"], "secret1");
    assert_eq!(json["DB_PASSWORD"], "pass\"word");
    assert_eq!(json["MULTI_SECRET"], "line1\nline2=x");
    assert_eq!(json["APP_NAME_PLAIN"], "a\"b");
    // a plain value that merely contains `encrypted:` is still encrypted
    assert!(!content.contains("has encrypted: inside"), "{content}");
    assert_eq!(json["NOTE"], "has encrypted: inside");
}

#[test]
fn encrypt_invalid_env_file_fails_without_changes() {
    let sb = Sandbox::new();
    let original = "API_TOKEN=secret1\ngarbage line without separator\n";
    sb.write(".env", original);
    let output = sb.run(&["encrypt"]);
    assert_eq!(output.status.code(), Some(1));
    assert!(
        stderr(&output).contains("failed to parse"),
        "{}",
        stderr(&output)
    );
    assert!(!stderr(&output).contains("panicked"), "{}", stderr(&output));
    assert_eq!(sb.read(".env"), original);
}

#[test]
fn decrypt_in_place_keeps_export_prefix() {
    let sb = Sandbox::new();
    sb.write(".env", "export API_TOKEN=secret1\n  DB_PASSWORD=pass1\n");
    sb.ok(&["encrypt"]);
    sb.ok(&["decrypt"]);
    let content = sb.read(".env");
    assert!(
        content.contains("export API_TOKEN=\"secret1\""),
        "{content}"
    );
    assert!(content.contains("  DB_PASSWORD=\"pass1\""), "{content}");
    assert!(!content.contains("encrypted:"), "{content}");
}

#[test]
fn encrypt_properties_keeps_plain_values_and_separators() {
    let sb = Sandbox::new();
    sb.write(
        "application.properties",
        "app.name=demo\nserver.port: 8080\ndb.password: secret1\napi.token token1\n",
    );
    sb.ok(&["encrypt"]);
    let content = sb.read("application.properties");
    // non-sensitive values are not quoted or rewritten (Spring would read the quotes)
    assert!(content.lines().any(|l| l == "app.name=demo"), "{content}");
    assert!(
        content.lines().any(|l| l == "server.port: 8080"),
        "{content}"
    );
    assert!(content.contains("db.password=encrypted:"), "{content}");
    assert!(content.contains("api.token=encrypted:"), "{content}");
    assert!(
        !content.contains("secret1") && !content.contains("token1"),
        "{content}"
    );
    let json = parse_json(&sb.ok(&["decrypt", "--stdout", "--format", "json"]));
    assert_eq!(json["db.password"], "secret1");
    assert_eq!(json["api.token"], "token1");

    sb.ok(&["decrypt"]);
    let content = sb.read("application.properties");
    assert!(
        content.lines().any(|l| l == "db.password=secret1"),
        "{content}"
    );
}

/// `_plain` keys stay in plaintext in `.properties` too, like in `.env` files
#[test]
fn encrypt_properties_skips_plain_keys() {
    let sb = Sandbox::new();
    sb.write(
        "application.properties",
        "db.password=secret1\ndb.password_plain=demo\nAPI_KEY_PLAIN: visible\n",
    );
    for args in [
        &["encrypt"][..],
        // the same as in `.env`: `--keys` does not override the rule
        &["encrypt", "--keys", "db.password_plain"],
    ] {
        sb.ok(args);
        let content = sb.read("application.properties");
        assert!(content.contains("db.password=encrypted:"), "{content}");
        for kept in ["db.password_plain=demo", "API_KEY_PLAIN: visible"] {
            assert!(content.lines().any(|l| l == kept), "{args:?}: {content}");
        }
    }
}

#[test]
fn encrypt_only_selected_keys() {
    let sb = Sandbox::new();
    sb.write(".env", "DB_PASSWORD=pass1\nAPI_TOKEN=token1\n");
    sb.ok(&["encrypt", "--keys", "db_password"]);
    let content = sb.read(".env");
    assert!(
        raw_value(&content, "DB_PASSWORD")
            .unwrap()
            .starts_with("encrypted:")
    );
    assert_eq!(raw_value(&content, "API_TOKEN").as_deref(), Some("token1"));
}

#[test]
fn encrypt_stdout_does_not_modify_file() {
    let sb = Sandbox::new();
    sb.ok(&["init"]);
    sb.write(".env", &format!("{}\nDB_PASSWORD=pass1\n", sb.read(".env")));
    let before = sb.read(".env");
    let out = sb.ok(&["encrypt", "--stdout"]);
    assert!(
        raw_value(&out, "DB_PASSWORD")
            .unwrap()
            .starts_with("encrypted:"),
        "{out}"
    );
    assert_eq!(sb.read(".env"), before);
}

#[test]
fn encrypt_and_get_with_profile_file() {
    let sb = Sandbox::new();
    sb.write(".env.prod", "DB_PASSWORD=prod-pass\n");
    sb.ok(&["encrypt", "-f", ".env.prod"]);
    let content = sb.read(".env.prod");
    assert!(
        raw_value(&content, "DOTENV_PUBLIC_KEY_PROD").is_some(),
        "{content}"
    );
    assert!(raw_value(&sb.read(".env.keys"), "DOTENV_PRIVATE_KEY_PROD").is_some());
    assert_eq!(
        sb.ok(&["-p", "prod", "get", "DB_PASSWORD"]).trim(),
        r#"DB_PASSWORD="prod-pass""#
    );
    assert_eq!(
        sb.ok(&["get", "-f", ".env.prod", "DB_PASSWORD"]).trim(),
        r#"DB_PASSWORD="prod-pass""#
    );
}

#[test]
fn profile_is_detected_from_environment_variables() {
    let sb = Sandbox::new();
    sb.ok(&["-p", "test", "set", "API_TOKEN", "test-token"]);
    for var in ["NODE_ENV", "APP_ENV", "SPRING_PROFILES_ACTIVE"] {
        let output = sb
            .command(["get", "API_TOKEN"])
            .env(var, "test")
            .output()
            .unwrap();
        assert!(output.status.success(), "{var}: {}", stderr(&output));
        assert_eq!(stdout(&output).trim(), r#"API_TOKEN="test-token""#, "{var}");
    }
}

#[test]
fn decrypt_if_exists_ignores_missing_env_file() {
    let sb = Sandbox::new();
    // without an env file: no output, nothing on stderr, exit 0
    let output = sb.run(&["decrypt", "--if-exists", "--stdout", "--format", "shell"]);
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(stdout(&output), "");
    assert_eq!(stderr(&output), "");
    // still an error without the flag
    assert!(
        !sb.run(&["decrypt", "--stdout", "--format", "shell"])
            .status
            .success()
    );
    // the flag changes nothing when the file exists
    sb.ok(&["init"]);
    sb.ok(&["set", "API_TOKEN", "s3cr3t"]);
    let shell = sb.ok(&["decrypt", "--if-exists", "--stdout", "--format", "shell"]);
    assert_eq!(parse_exports(&shell)["API_TOKEN"], "s3cr3t");
}

/// `link` points the new command at the running dotenvx, with an absolute target, even when
/// dotenvx is not in `PATH`; an existing target is an error, not a panic (review §2.7).
#[test]
fn link_uses_current_executable_with_absolute_target() {
    let sb = Sandbox::new();
    let link = |args: &[&str]| {
        sb.command(args)
            .env("PATH", "/nonexistent")
            .output()
            .expect("failed to run dotenvx")
    };
    let output = link(&["link", "bin/python9"]);
    assert!(output.status.success(), "{}", stderr(&output));
    let target = fs::read_link(sb.path("bin/python9")).unwrap();
    assert!(
        target.is_absolute(),
        "relative link target {}",
        target.display()
    );
    assert_eq!(
        target,
        fs::canonicalize(env!("CARGO_BIN_EXE_dotenvx")).unwrap()
    );
    assert_eq!(
        fs::canonicalize(sb.path("bin/python9")).unwrap(),
        target,
        "the link must resolve to dotenvx"
    );

    let output = link(&["link", "bin/python9"]);
    assert_eq!(output.status.code(), Some(1));
    assert!(
        stderr(&output).contains("already exists"),
        "{}",
        stderr(&output)
    );
    assert!(!stderr(&output).contains("panicked"));

    // a parent that cannot be created is reported, not a panic
    sb.write("plain-file", "x");
    let output = link(&["link", "plain-file/python9"]);
    assert_eq!(output.status.code(), Some(1));
    assert!(!stderr(&output).contains("panicked"), "{}", stderr(&output));
}

/// The python wrapper generated by `link` loads `.env`, and is quiet without one (review §3.19).
#[cfg(unix)]
#[test]
fn link_python_wrapper_is_quiet_without_env_file() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let sb = Sandbox::new();
    sb.write(
        "real-python",
        "#!/bin/sh\necho \"TOKEN=${API_TOKEN:-unset} ARGS=$*${AUTH:+ AUTH=$AUTH}\"\n",
    );
    fs::set_permissions(sb.path("real-python"), fs::Permissions::from_mode(0o755)).unwrap();
    fs::create_dir_all(sb.path(".venv/bin")).unwrap();
    symlink(sb.path("real-python"), sb.path(".venv/bin/python")).unwrap();
    sb.ok(&["link", ".venv/bin/python"]);

    let bin_dir = std::path::Path::new(env!("CARGO_BIN_EXE_dotenvx"))
        .parent()
        .unwrap();
    let path = format!(
        "{}:{}",
        bin_dir.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    // the sandbox environment (HOME, DOTENVX_DIR, ...), running the wrapper instead of dotenvx
    let run_python = || {
        let sandbox_cmd = sb.command::<[&str; 0], &str>([]);
        let mut wrapper = Command::new(sb.path(".venv/bin/python"));
        for (key, value) in sandbox_cmd.get_envs() {
            match value {
                Some(value) => wrapper.env(key, value),
                None => wrapper.env_remove(key),
            };
        }
        wrapper
            .args(["-c", "pass"])
            .env("PATH", &path)
            .current_dir(&sb.project)
            .output()
            .unwrap()
    };

    let output = run_python();
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(stderr(&output), "", "no .env must not print an error");
    assert_eq!(stdout(&output).trim(), "TOKEN=unset ARGS=-c pass");

    sb.ok(&["init"]);
    sb.ok(&["set", "API_TOKEN", "s3cr3t"]);
    let output = run_python();
    assert_eq!(stderr(&output), "");
    assert_eq!(stdout(&output).trim(), "TOKEN=s3cr3t ARGS=-c pass");

    // references are expanded, like `run` does
    sb.write(
        ".env",
        &format!("{}AUTH=\"Bearer ${{API_TOKEN}}\"\n", sb.read(".env")),
    );
    let output = run_python();
    assert_eq!(stderr(&output), "");
    assert_eq!(
        stdout(&output).trim(),
        "TOKEN=s3cr3t ARGS=-c pass AUTH=Bearer s3cr3t"
    );
}

/// The python wrapper keeps the venv active: `sys.prefix` is still the venv (review §1.3).
/// Skipped when `python3 -m venv` is not available.
#[cfg(unix)]
#[test]
fn link_python_wrapper_keeps_venv_active() {
    let sb = Sandbox::new();
    let venv = sb.path("venv");
    let created = Command::new("python3")
        .args(["-m", "venv", "--without-pip"])
        .arg(&venv)
        .output();
    if !matches!(&created, Ok(output) if output.status.success()) {
        eprintln!("skipped: python3 -m venv is not available");
        return;
    }
    let venv = fs::canonicalize(&venv).unwrap();
    sb.ok(&["link", "venv/bin/python"]);

    let bin_dir = std::path::Path::new(env!("CARGO_BIN_EXE_dotenvx"))
        .parent()
        .unwrap();
    let path = format!(
        "{}:{}",
        bin_dir.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let sandbox_cmd = sb.command::<[&str; 0], &str>([]);
    let mut wrapper = Command::new(venv.join("bin/python"));
    for (key, value) in sandbox_cmd.get_envs() {
        match value {
            Some(value) => wrapper.env(key, value),
            None => wrapper.env_remove(key),
        };
    }
    let output = wrapper
        .args(["-c", "import sys;print(sys.prefix)"])
        .env("PATH", &path)
        .current_dir(&sb.project)
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", stderr(&output));
    let prefix = fs::canonicalize(stdout(&output).trim()).unwrap();
    assert_eq!(prefix, venv, "the wrapper must not leave the venv");
}

#[test]
fn decrypt_in_place_and_to_stdout() {
    let sb = Sandbox::new();
    sb.ok(&["init"]);
    sb.ok(&["set", "API_TOKEN", "s3cr3t"]);
    sb.ok(&["set", "DB_PASSWORD", "pass1"]);
    let encrypted = sb.read(".env");

    let out = sb.ok(&["decrypt", "--stdout"]);
    assert_eq!(raw_value(&out, "API_TOKEN").as_deref(), Some("s3cr3t"));
    assert_eq!(
        sb.read(".env"),
        encrypted,
        "--stdout must not modify the file"
    );

    let json = parse_json(&sb.ok(&["decrypt", "--stdout", "--format", "json"]));
    assert_eq!(json["DB_PASSWORD"], "pass1");

    let shell = sb.ok(&["decrypt", "--stdout", "--format", "shell"]);
    assert_eq!(parse_exports(&shell)["API_TOKEN"], "s3cr3t");

    let dump = parse_json(&sb.ok(&["decrypt", "--dump"]));
    assert_eq!(dump["API_TOKEN"], "s3cr3t");

    // `--format` implies `--stdout`: the file is left alone (review §3.16)
    let json = parse_json(&sb.ok(&["decrypt", "--format", "json"]));
    assert_eq!(json["API_TOKEN"], "s3cr3t");
    let text = sb.ok(&["decrypt", "--format", "text"]);
    assert_eq!(raw_value(&text, "API_TOKEN").as_deref(), Some("s3cr3t"));
    assert_eq!(
        sb.read(".env"),
        encrypted,
        "--format must not modify the file"
    );

    let only = parse_json(&sb.ok(&[
        "decrypt",
        "--stdout",
        "--format",
        "json",
        "--keys",
        "api_token",
    ]));
    assert_eq!(only.len(), 1, "{only:?}");
    assert_eq!(only["API_TOKEN"], "s3cr3t");

    sb.ok(&["decrypt"]);
    let decrypted = sb.read(".env");
    assert!(!decrypted.contains("encrypted:"), "{decrypted}");
    assert_eq!(
        raw_value(&decrypted, "API_TOKEN").as_deref(),
        Some("s3cr3t")
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(sb.path(".env")).unwrap().permissions().mode();
        assert_eq!(
            mode & 0o077,
            0,
            "decrypted .env must be owner-only: {mode:o}"
        );
    }
}

#[test]
fn decrypt_single_encrypted_value() {
    let sb = Sandbox::new();
    sb.ok(&["init"]);
    sb.ok(&["set", "API_TOKEN", "s3cr3t"]);
    let encrypted = raw_value(&sb.read(".env"), "API_TOKEN").unwrap();
    assert_eq!(sb.ok(&["decrypt", &encrypted]).trim(), "s3cr3t");
}

#[test]
fn decrypt_values_embedded_in_text_file() {
    let sb = Sandbox::new();
    sb.ok(&["init"]);
    sb.ok(&["set", "API_TOKEN", "s3cr3t"]);
    let env = sb.read(".env");
    let public_key = raw_value(&env, "DOTENV_PUBLIC_KEY").unwrap();
    let encrypted = raw_value(&env, "API_TOKEN").unwrap();
    sb.write(
        "config.yaml",
        &format!("# DOTENV_PUBLIC_KEY={public_key}\napi:\n  token: \"{encrypted}\"\n"),
    );
    let out = sb.ok(&["decrypt", "-f", "config.yaml"]);
    assert!(out.contains("token: \"s3cr3t\""), "{out}");
}

/// Serve `body` over HTTP on 127.0.0.1 (one response per connection) and return the base URL.
fn serve_http(body: String) -> String {
    use std::io::{BufRead, BufReader};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut line = String::new();
            while reader.read_line(&mut line).is_ok_and(|n| n > 0) && line != "\r\n" {
                line.clear();
            }
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(response.as_bytes());
        }
    });
    format!("http://127.0.0.1:{port}")
}

/// review 2.7: a remote file is decrypted with the key matching its own public key, never written back.
#[test]
fn decrypt_remote_env_file() {
    // the remote file is encrypted with another key pair than the local project
    let remote = Sandbox::new();
    remote.write(".env.keys", "");
    remote.write(".env", "API_TOKEN=remote-secret\nPORT=8080\n");
    remote.ok(&["encrypt"]);
    let remote_private_key = raw_value(&remote.read(".env.keys"), "DOTENV_PRIVATE_KEY").unwrap();
    let url = format!("{}/config/.env?token=abc", serve_http(remote.read(".env")));

    let sb = Sandbox::new();
    sb.write(".env.keys", "");
    sb.ok(&["init"]);
    let run = |args: &[&str]| {
        sb.command(args)
            .env("DOTENV_PRIVATE_KEY", &remote_private_key)
            .env("NO_PROXY", "*")
            .env_remove("HTTP_PROXY")
            .env_remove("http_proxy")
            .env_remove("ALL_PROXY")
            .env_remove("all_proxy")
            .output()
            .unwrap()
    };

    let output = run(&["decrypt", "-f", &url, "--stdout"]);
    assert!(output.status.success(), "{}", stderr(&output));
    let out = stdout(&output);
    assert_eq!(
        raw_value(&out, "API_TOKEN").as_deref(),
        Some("remote-secret"),
        "{out}"
    );
    assert_eq!(raw_value(&out, "PORT").as_deref(), Some("8080"), "{out}");

    let output = run(&["decrypt", "-f", &url, "--stdout", "--format", "json"]);
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(parse_json(&stdout(&output))["API_TOKEN"], "remote-secret");

    // without --stdout / --dump: clear error, no panic, nothing written locally
    let before = sb.read(".env");
    let output = run(&["decrypt", "-f", &url]);
    assert_eq!(output.status.code(), Some(1));
    assert!(stderr(&output).contains("--stdout"), "{}", stderr(&output));
    assert!(!stderr(&output).contains("panicked"), "{}", stderr(&output));
    assert_eq!(sb.read(".env"), before);

    // no matching private key: error instead of panic
    let output = sb.run(&["decrypt", "-f", &url, "--stdout"]);
    assert_eq!(output.status.code(), Some(1), "{}", stdout(&output));
    assert!(!stderr(&output).contains("panicked"), "{}", stderr(&output));
}

/// review §2.11: `get KEY -f URL` reads the remote file, like `get -f URL` does.
#[test]
fn get_key_from_remote_env_file() {
    let remote = Sandbox::new();
    remote.write(".env.keys", "");
    remote.write(".env", "API_TOKEN=remote-secret\nPORT=8080\n");
    remote.ok(&["encrypt"]);
    let remote_private_key = raw_value(&remote.read(".env.keys"), "DOTENV_PRIVATE_KEY").unwrap();
    let url = format!("{}/config/.env?token=abc", serve_http(remote.read(".env")));

    // the local project has its own key pair and no API_TOKEN
    let sb = Sandbox::new();
    sb.write(".env.keys", "");
    sb.ok(&["init"]);
    let run = |args: &[&str]| {
        sb.command(args)
            .env("DOTENV_PRIVATE_KEY", &remote_private_key)
            .env("NO_PROXY", "*")
            .env_remove("HTTP_PROXY")
            .env_remove("http_proxy")
            .env_remove("ALL_PROXY")
            .env_remove("all_proxy")
            .output()
            .unwrap()
    };

    let output = run(&["get", "API_TOKEN", "-f", &url, "--format", "json"]);
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(parse_json(&stdout(&output))["API_TOKEN"], "remote-secret");

    let output = run(&["get", "port", "-f", &url, "--format", "raw"]);
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(stdout(&output).trim(), "8080");

    // same values as `get -f URL` without a key
    let output = run(&["get", "-f", &url, "--format", "json"]);
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(parse_json(&stdout(&output))["API_TOKEN"], "remote-secret");

    let output = run(&["get", "MISSING", "-f", &url]);
    assert_eq!(output.status.code(), Some(1));
    assert!(stderr(&output).contains("not found"), "{}", stderr(&output));

    // no matching private key: error, never the ciphertext
    let output = sb.run(&["get", "API_TOKEN", "-f", &url]);
    assert_eq!(output.status.code(), Some(1), "{}", stdout(&output));
    assert!(
        !stdout(&output).contains("encrypted:"),
        "{}",
        stdout(&output)
    );
    assert!(!stderr(&output).contains("panicked"), "{}", stderr(&output));
}

#[test]
fn decrypt_properties_with_lone_quote_value_does_not_panic() {
    let sb = Sandbox::new();
    sb.write("application.properties", "app.name=\"\nquoted=\"demo\"\n");
    let output = sb.run(&["decrypt", "--stdout", "--format", "json"]);
    assert!(output.status.success(), "{}", stderr(&output));
    let json = parse_json(&stdout(&output));
    assert_eq!(json["app.name"], "\"");
    assert_eq!(json["quoted"], "demo");
}

/// review §2.3: `get` returns the same value for a quoted `.properties` entry before and after `encrypt`.
#[test]
fn encrypt_properties_quoted_value_keeps_get_result() {
    let sb = Sandbox::new();
    sb.write("application.properties", "db.password=\"secret\"\n");
    let get_value = || {
        let json = parse_json(&sb.ok(&[
            "get",
            "db.password",
            "-f",
            "application.properties",
            "--format",
            "json",
        ]));
        json["db.password"].clone()
    };
    assert_eq!(get_value(), "secret");
    sb.ok(&["encrypt", "-f", "application.properties"]);
    let content = sb.read("application.properties");
    assert!(content.contains("db.password=encrypted:"), "{content}");
    assert_eq!(get_value(), "secret");
}

#[test]
fn decrypt_in_place_resigns_and_keeps_trailing_newline() {
    let sb = Sandbox::new();
    sb.ok(&["init"]);
    sb.ok(&["set", "API_TOKEN", "s3cr3t"]);
    sb.ok(&["encrypt", "--sign"]);
    assert!(sb.ok(&["verify"]).contains("is valid"));

    let out = sb.ok(&["decrypt"]);
    assert!(out.contains("signature updated"), "{out}");
    let content = sb.read(".env");
    assert!(content.ends_with('\n'), "{content:?}");
    assert_eq!(raw_value(&content, "API_TOKEN").as_deref(), Some("s3cr3t"));
    assert!(sb.ok(&["verify"]).contains("is valid"));
}

// ---------------------------------------------------------------- sign / verify

#[test]
fn sign_then_verify_and_detect_tampering() {
    let sb = Sandbox::new();
    sb.ok(&["init"]);
    sb.ok(&["set", "API_TOKEN", "s3cr3t"]);
    sb.ok(&["encrypt", "--sign"]);
    assert!(sb.read(".env").contains("# sign: "), "{}", sb.read(".env"));

    assert!(sb.ok(&["verify"]).contains("is valid"));
    let out = sb.ok(&["decrypt", "--verify"]);
    assert!(out.contains("signature is valid"), "{out}");

    // `set` on a signed file re-signs it
    sb.ok(&["set", "--plain", "PORT", "8080"]);
    assert!(sb.ok(&["verify"]).contains("is valid"));

    // any manual change breaks the signature
    let tampered = sb.read(".env").replace(r#"PORT="8080""#, r#"PORT="9090""#);
    sb.write(".env", &tampered);
    let output = sb.run(&["verify"]);
    assert_eq!(output.status.code(), Some(1));
    assert!(
        stderr(&output).contains("signature is invalid"),
        "{}",
        stderr(&output)
    );
}

#[test]
fn sign_and_verify_profile_file() {
    let sb = Sandbox::new();
    sb.write(".env.prod", "DB_PASSWORD=prod-pass\n");
    sb.ok(&["encrypt", "-f", ".env.prod", "--sign"]);
    assert!(sb.ok(&["verify", "-f", ".env.prod"]).contains("is valid"));
}

/// review #4 (2.1): `.env` only declares `DOTENV_PUBLIC_KEY_PROD`, the header must be added
/// before signing, not inserted in front of the signed content afterward.
#[test]
fn encrypt_sign_with_only_other_profile_public_key_stays_valid() {
    let sb = Sandbox::new();
    sb.ok(&["init", "-f", ".env.prod"]);
    let prod_public_key = raw_value(&sb.read(".env.prod"), "DOTENV_PUBLIC_KEY_PROD").unwrap();
    fs::remove_file(sb.path(".env.prod")).unwrap();
    sb.write(
        ".env",
        &format!("DOTENV_PUBLIC_KEY_PROD=\"{prod_public_key}\"\nB=2\n"),
    );
    sb.ok(&["encrypt", "--sign"]);
    let content = sb.read(".env");
    assert_eq!(content.matches("# ---").count(), 2, "{content}");
    assert_eq!(content.matches("# sign: ").count(), 1, "{content}");
    assert!(
        content
            .lines()
            .filter(|l| l.starts_with("DOTENV_PUBLIC_KEY="))
            .count()
            == 1,
        "{content}"
    );
    assert!(sb.ok(&["verify"]).contains("is valid"));
}

/// review §3.15: `verify` resolves the public key like `decrypt --verify` and `ls`: the only
/// public key of the file is used when none matches the file name.
#[test]
fn verify_and_decrypt_verify_agree_on_single_other_profile_key() {
    let sb = Sandbox::new();
    sb.write(".env.prod", "DB_PASSWORD=prod-pass\n");
    sb.ok(&["encrypt", "-f", ".env.prod", "--sign"]);
    // same signed content under a name whose own key (`DOTENV_PUBLIC_KEY_STAGING`) is absent
    sb.write(".env.staging", &sb.read(".env.prod"));
    assert!(
        sb.ok(&["verify", "-f", ".env.staging"])
            .contains("is valid")
    );
    let out = sb.ok(&["decrypt", "-f", ".env.staging", "--verify"]);
    assert!(out.contains("signature is valid"), "{out}");

    // tampering is still detected through the fallback key
    let tampered = format!("{}EXTRA=1\n", sb.read(".env.staging"));
    sb.write(".env.staging", &tampered);
    let output = sb.run(&["verify", "-f", ".env.staging"]);
    assert_eq!(output.status.code(), Some(1));
    assert!(
        stderr(&output).contains("signature is invalid"),
        "{}",
        stderr(&output)
    );
    assert!(
        !sb.run(&["decrypt", "-f", ".env.staging", "--verify"])
            .status
            .success()
    );
}

#[test]
fn verify_fails_for_unsigned_or_missing_file() {
    let sb = Sandbox::new();
    sb.ok(&["init"]);
    let output = sb.run(&["verify"]);
    assert_eq!(output.status.code(), Some(1));
    assert!(stderr(&output).contains("does not contain a valid signature"));

    let output = sb.run(&["verify", "-f", ".env.missing"]);
    assert_eq!(output.status.code(), Some(1));
    assert!(stderr(&output).contains("does not exist"));
}

// ---------------------------------------------------------------- run

#[test]
fn run_injects_decrypted_variables_into_child_process() {
    let sb = Sandbox::new();
    sb.ok(&["init"]);
    sb.ok(&["set", "API_TOKEN", "s3cr3t"]);
    let out = sb.ok(&["run", "--", "sh", "-c", "printf %s \"$API_TOKEN\""]);
    assert_eq!(out, "s3cr3t");
    // `$VAR` arguments are expanded with the injected variables
    let out = sb.ok(&["run", "--", "printf", "%s", "$API_TOKEN"]);
    assert_eq!(out, "s3cr3t");
}

#[test]
fn run_expands_references_to_encrypted_values_with_plaintext() {
    // review §1.1: `${SECRET}` used to be expanded before decryption, i.e. to the ciphertext
    let sb = Sandbox::new();
    sb.ok(&["init"]);
    sb.ok(&["set", "DB_PASSWORD", "hunter2"]);
    assert!(
        raw_value(&sb.read(".env"), "DB_PASSWORD")
            .unwrap()
            .starts_with("encrypted:")
    );
    sb.write(
        ".env",
        &format!(
            "{}DATABASE_URL=postgres://u:${{DB_PASSWORD}}@host/db\nQUOTED=\"[${{DB_PASSWORD}}]\"\nLITERAL='${{DB_PASSWORD}}'\n",
            sb.read(".env")
        ),
    );
    let out = sb.ok(&[
        "run",
        "--",
        "sh",
        "-c",
        r#"printf '%s|%s|%s' "$DATABASE_URL" "$QUOTED" "$LITERAL""#,
    ]);
    assert_eq!(out, "postgres://u:hunter2@host/db|[hunter2]|${DB_PASSWORD}");
}

/// `--format shell` is for loading, so `eval` sets the values that `run` injects: `$VAR`
/// references are expanded, whether the values are plain or encrypted. The other formats show the
/// values as written.
#[test]
fn shell_format_expands_references_like_run() {
    let sb = Sandbox::new();
    sb.ok(&["init"]);
    // a literal: its own `$` is never expanded, also when it is referenced
    sb.ok(&["set", "DB_PASSWORD", "hun$ter2"]);
    let content = format!(
        "{}BASE=/opt\nBIN=$BASE/bin\nURL=\"postgres://u:${{DB_PASSWORD}}@h/db\"\nLIT='$BASE'\n\
         ESC=pa\\$word\nOS=${{OUTER_VAR}}/x\nBASE=/srv\nLAST=$BASE # note\n",
        sb.read(".env")
    );
    sb.write(".env", &content);
    let script =
        r#"printf '%s|%s|%s|%s|%s|%s|%s' "$BASE" "$BIN" "$URL" "$LIT" "$ESC" "$OS" "$LAST""#;
    let expected = "/srv|/opt/bin|postgres://u:hun$ter2@h/db|$BASE|pa$word|outer/x|/srv";
    let dotenvx = |args: &[&str]| {
        let output = sb.command(args).env("OUTER_VAR", "outer").output().unwrap();
        assert!(output.status.success(), "{args:?}: {}", stderr(&output));
        stdout(&output)
    };
    let eval = |exports: &str| {
        let output = Command::new("sh")
            .args(["-c", &format!("eval \"$1\"; {script}"), "sh", exports])
            .output()
            .unwrap();
        stdout(&output)
    };
    for state in ["plain", "encrypted"] {
        if state == "encrypted" {
            sb.ok(&["encrypt"]);
            assert!(!sb.read(".env").contains("$BASE"), "{}", sb.read(".env"));
        }
        assert_eq!(dotenvx(&["run", "--", "sh", "-c", script]), expected);
        for args in [
            &["decrypt", "--stdout", "--format", "shell"][..],
            &["get", "--format", "shell"],
        ] {
            assert_eq!(eval(&dotenvx(args)), expected, "{state}: {args:?}");
        }
        for (key, value) in [("BIN", "/opt/bin"), ("LIT", "$BASE"), ("OS", "outer/x")] {
            assert_eq!(
                dotenvx(&["get", key, "--format", "shell"]).trim(),
                format!("export {key}='{value}'"),
                "{state}"
            );
        }
        // the referenced key does not have to be selected
        let only = parse_exports(&dotenvx(&["decrypt", "--keys", "BIN", "--format", "shell"]));
        assert_eq!(only.len(), 1, "{state}: {only:?}");
        assert_eq!(only["BIN"], "/opt/bin", "{state}");
        // as written in the other formats
        for args in [
            &["decrypt", "--format", "json"][..],
            &["decrypt", "--dump", "--format", "shell"],
            &["get", "--format", "json"],
        ] {
            assert_eq!(
                parse_json(&dotenvx(args))["BIN"],
                "$BASE/bin",
                "{state}: {args:?}"
            );
        }
        assert_eq!(
            dotenvx(&["get", "BIN", "--format", "raw"]).trim(),
            "$BASE/bin"
        );
    }
}

/// The private key is the one the CLI finds, for this file or a remote one, and `get KEY` of a
/// plain value without references still needs no private key.
#[test]
fn shell_format_finds_the_private_key_like_the_other_formats() {
    let sb = Sandbox::new();
    sb.write(".env.keys", "");
    sb.write(
        ".env",
        "API_TOKEN=s3cr3t\nPORT=8080\nURL=http://h:$PORT/${API}\n",
    );
    sb.ok(&["encrypt", "--keys", "API_TOKEN"]);
    // the public key of another profile comes first
    let content = format!(
        "DOTENV_PUBLIC_KEY_PROD=\"{}\"\n{}PRICE='$5'\n",
        public_key_of(&"11".repeat(32)),
        sb.read(".env")
    );
    sb.write(".env", &content);
    let private_key = raw_value(&sb.read(".env.keys"), "DOTENV_PRIVATE_KEY").unwrap();
    let shell = parse_exports(&sb.ok(&["decrypt", "--format", "shell"]));
    assert_eq!(shell["API_TOKEN"], "s3cr3t");
    assert_eq!(shell["URL"], "http://h:8080/");

    let other = Sandbox::new();
    let url = format!("{}/.env", serve_http(content.clone()));
    for args in [
        &["decrypt", "-f", &url, "--format", "shell"][..],
        &["get", "-f", &url, "--format", "shell"],
        &["get", "URL", "-f", &url, "--format", "shell"],
    ] {
        let output = other
            .command(args)
            .env("DOTENV_PRIVATE_KEY", &private_key)
            .output()
            .unwrap();
        assert!(output.status.success(), "{args:?}: {}", stderr(&output));
        assert_eq!(parse_exports(&stdout(&output))["URL"], "http://h:8080/");
    }

    // no private key at all
    other.write(".env", &content);
    for (key, line) in [
        ("PORT", "export PORT='8080'"),
        ("PRICE", "export PRICE='$5'"),
    ] {
        assert_eq!(other.ok(&["get", key, "--format", "shell"]).trim(), line);
    }
}

/// A value that `run` can't load is an error that names the key, without its value; the `${...}` of
/// a `.properties` file belong to its framework and are kept.
#[test]
fn shell_format_reports_values_that_cannot_be_expanded() {
    let sb = Sandbox::new();
    sb.write("bad.env", "PORT=1\nDB_PASSWORD=\"pa$word\"\n");
    assert!(
        !sb.run(&["run", "-f", "bad.env", "--", "true"])
            .status
            .success()
    );
    for args in [
        &["decrypt", "-f", "bad.env", "--format", "shell"][..],
        &["get", "-f", "bad.env", "--format", "shell"],
        &["get", "DB_PASSWORD", "-f", "bad.env", "--format", "shell"],
    ] {
        let output = sb.run(args);
        assert_eq!(output.status.code(), Some(1), "{args:?}");
        assert_eq!(stdout(&output), "", "{args:?}");
        let err = stderr(&output);
        assert!(err.contains("`DB_PASSWORD`"), "{args:?}: {err}");
        assert!(!err.contains("pa$word"), "{args:?}: {err}");
    }
    assert_eq!(
        sb.ok(&["get", "PORT", "-f", "bad.env", "--format", "shell"])
            .trim(),
        "export PORT='1'"
    );

    sb.write("app.properties", "app_dir=${user.home}/x\n");
    for args in [
        &["decrypt", "-f", "app.properties", "--format", "shell"][..],
        &["get", "-f", "app.properties", "--format", "shell"],
        &[
            "get",
            "app_dir",
            "-f",
            "app.properties",
            "--format",
            "shell",
        ],
    ] {
        let shell = parse_exports(&sb.ok(args));
        assert_eq!(shell["app_dir"], "${user.home}/x", "{args:?}");
    }
}

#[test]
fn run_with_env_file_and_profile() {
    let sb = Sandbox::new();
    sb.ok(&["-p", "prod", "set", "API_TOKEN", "prod-token"]);
    let script = "printf %s \"$API_TOKEN\"";
    assert_eq!(
        sb.ok(&["run", "-f", ".env.prod", "--", "sh", "-c", script]),
        "prod-token"
    );
    assert_eq!(
        sb.ok(&["-p", "prod", "run", "--", "sh", "-c", script]),
        "prod-token"
    );
}

#[test]
fn run_propagates_exit_code() {
    let sb = Sandbox::new();
    sb.ok(&["init"]);
    let output = sb.run(&["run", "--", "sh", "-c", "exit 7"]);
    assert_eq!(output.status.code(), Some(7));
}

/// review §3.10: on Unix `run` (and `-c`) replace dotenvx with the command through `exec`, so
/// the command keeps dotenvx's PID and a signal sent to that PID (`docker stop` to PID 1)
/// reaches the command; its death by the signal is reported as is.
#[cfg(unix)]
#[test]
fn run_execs_command_in_place_and_signals_reach_it() {
    use std::io::{BufRead, BufReader};
    use std::os::unix::process::ExitStatusExt;
    let sb = Sandbox::new();
    sb.ok(&["init"]);
    for args in [
        vec!["run", "--", "sh", "-c", "echo $$; exec sleep 30"],
        vec!["-c", "sh -c 'echo $$; exec sleep 30'"],
    ] {
        let mut child = sb
            .command(&args)
            .stdout(Stdio::piped())
            .spawn()
            .expect("failed to run dotenvx");
        let mut line = String::new();
        BufReader::new(child.stdout.take().unwrap())
            .read_line(&mut line)
            .unwrap();
        // the command runs as the dotenvx process itself, not as a child of it
        assert_eq!(line.trim(), child.id().to_string(), "{args:?}");
        let killed = Command::new("kill")
            .args(["-TERM", &child.id().to_string()])
            .status()
            .unwrap();
        assert!(killed.success());
        let status = child.wait().unwrap();
        assert_eq!(status.signal(), Some(15), "{args:?}: {status:?}");
    }
}

#[test]
fn run_reports_missing_command() {
    let sb = Sandbox::new();
    sb.ok(&["init"]);
    let output = sb.run(&["run", "--", "dotenvx-no-such-command"]);
    assert_eq!(output.status.code(), Some(1));
    assert!(stderr(&output).contains("failed to run command dotenvx-no-such-command"));
}

#[test]
fn run_without_command_fails() {
    let sb = Sandbox::new();
    sb.ok(&["init"]);
    let output = sb.run(&["run", "--"]);
    assert_eq!(output.status.code(), Some(1));
    assert!(stderr(&output).contains("supply command"));
}

#[test]
fn command_flag_runs_command_line_with_injected_variables() {
    let sb = Sandbox::new();
    sb.ok(&["init"]);
    sb.ok(&["set", "API_TOKEN", "s3cr3t"]);
    assert_eq!(sb.ok(&["-c", "printf %s $API_TOKEN"]), "s3cr3t");
    // the command may also be given as several values
    assert_eq!(sb.ok(&["-c", "printf", "%s", "${API_TOKEN}"]), "s3cr3t");
    // several values are the argv as given: spaces and quotes in them are kept (review §2.6)
    assert_eq!(sb.ok(&["-c", "printf", "%s|", "a b", "c"]), "a b|c|");
    assert_eq!(sb.ok(&["-c", "printf", "%s|", "it's"]), "it's|");
    assert_eq!(
        sb.ok(&["run", "--", "printf", "%s|", "a b", "c"]),
        sb.ok(&["-c", "printf", "%s|", "a b", "c"])
    );
    // with a profile
    sb.ok(&["-p", "prod", "set", "API_TOKEN", "prod-token"]);
    assert_eq!(
        sb.ok(&["-p", "prod", "-c", "printf %s $API_TOKEN"]),
        "prod-token"
    );
}

#[test]
fn command_flag_reports_errors_instead_of_panicking() {
    let sb = Sandbox::new();
    sb.ok(&["init"]);
    for args in [&["-c", "printf 'unbalanced"][..], &["-c", ""][..]] {
        let output = sb.run(args);
        assert_eq!(output.status.code(), Some(1), "{args:?}");
        assert!(!stderr(&output).contains("panicked"), "{}", stderr(&output));
    }
    let output = sb.run(&["-c", "dotenvx-no-such-command-xyz"]);
    assert_eq!(output.status.code(), Some(1));
    assert!(!stderr(&output).contains("panicked"), "{}", stderr(&output));
}

#[test]
fn run_fails_cleanly_when_private_key_is_missing() {
    let sb = Sandbox::new();
    sb.ok(&["init"]);
    sb.ok(&["set", "API_TOKEN", "s3cr3t"]);
    fs::remove_dir_all(sb.dotenvx_dir()).unwrap();
    let output = sb.run(&["run", "--", "sh", "-c", "echo should-not-run"]);
    assert_eq!(output.status.code(), Some(1));
    assert!(!stdout(&output).contains("should-not-run"));
    assert!(!stderr(&output).contains("panicked"), "{}", stderr(&output));
}

/// `run` (library) uses the same private key lookup as `decrypt` / `get` (CLI): `.env.keys` next to
/// the env file first, the global key store detected by its top-level `version` field (review 2.5)
#[test]
fn run_uses_same_private_key_lookup_as_cli() {
    let sb = Sandbox::new();
    let (sk, pk) = ecies::utils::generate_keypair();
    let sk_hex = hex::encode(sk.serialize());
    let pk_hex = hex::encode(pk.serialize_compressed());
    let encrypted = dotenvx_rs::encrypt_dotenvx_item(&pk_hex, "sub-secret").unwrap();
    sb.write(
        "sub/.env",
        &format!("DOTENV_PUBLIC_KEY=\"{pk_hex}\"\nAPI_TOKEN=\"{encrypted}\"\n"),
    );
    sb.write(
        "sub/.env.keys",
        &format!("DOTENV_PRIVATE_KEY=\"{sk_hex}\"\n"),
    );
    let script = "printf %s \"$API_TOKEN\"";
    assert_eq!(
        sb.ok(&["get", "-f", "sub/.env", "API_TOKEN"]).trim(),
        r#"API_TOKEN="sub-secret""#
    );
    assert_eq!(
        sb.ok(&["run", "-f", "sub/.env", "--", "sh", "-c", script]),
        "sub-secret"
    );

    // only the global key store (legacy format, a comment mentions "version") has the private key
    fs::remove_file(sb.path("sub/.env.keys")).unwrap();
    fs::create_dir_all(sb.dotenvx_dir()).unwrap();
    fs::write(
        sb.dotenvx_dir().join(".env.keys.json"),
        format!(
            r#"{{"{pk_hex}":{{"public_key":"{pk_hex}","private_key":"{sk_hex}","comment":"\"version\""}}}}"#
        ),
    )
    .unwrap();
    assert_eq!(
        sb.ok(&["get", "-f", "sub/.env", "API_TOKEN"]).trim(),
        r#"API_TOKEN="sub-secret""#
    );
    assert_eq!(
        sb.ok(&["run", "-f", "sub/.env", "--", "sh", "-c", script]),
        "sub-secret"
    );

    // without any private key the error tells the reason, not "environment variable not found"
    fs::remove_dir_all(sb.dotenvx_dir()).unwrap();
    let output = sb.run(&["run", "-f", "sub/.env", "--", "sh", "-c", script]);
    assert_eq!(output.status.code(), Some(1));
    let err = stderr(&output);
    assert!(
        err.contains("Private key not found for public key"),
        "{err}"
    );
}

// ---------------------------------------------------------------- rotate

#[test]
fn rotate_replaces_key_pair_and_keeps_values() {
    let sb = Sandbox::new();
    sb.ok(&["init"]);
    sb.ok(&["set", "API_TOKEN", "s3cr3t"]);
    sb.ok(&["set", "HOST_PLAIN", "localhost"]);
    let before = sb.read(".env");
    let old_public_key = raw_value(&before, "DOTENV_PUBLIC_KEY").unwrap();
    let old_cipher = raw_value(&before, "API_TOKEN").unwrap();

    sb.ok(&["rotate"]);
    let after = sb.read(".env");
    let new_public_key = raw_value(&after, "DOTENV_PUBLIC_KEY").unwrap();
    assert_ne!(new_public_key, old_public_key);
    assert_ne!(raw_value(&after, "API_TOKEN").unwrap(), old_cipher);
    assert_eq!(
        raw_value(&after, "HOST_PLAIN").as_deref(),
        Some("localhost")
    );
    assert_eq!(after.lines().count(), before.lines().count());
    assert_eq!(sb.ok(&["get", "API_TOKEN"]).trim(), r#"API_TOKEN="s3cr3t""#);
    let keys = parse_json(&sb.ok(&["keypair"]));
    assert_eq!(keys["DOTENV_PUBLIC_KEY"], new_public_key);
}

#[test]
fn rotate_shared_key_backs_up_old_key_and_warns() {
    let sb = Sandbox::new();
    sb.write(".env.keys", "");
    sb.ok(&["init"]);
    sb.ok(&["set", "ROOT_TOKEN", "root-secret"]);
    let root = sb.read(".env");
    let old_public_key = raw_value(&root, "DOTENV_PUBLIC_KEY").unwrap();
    // sub/.env shares the root key pair and the root .env.keys
    sb.write(
        "sub/.env",
        &format!("DOTENV_PUBLIC_KEY=\"{old_public_key}\"\nPLAIN=1\n"),
    );
    sb.ok(&["set", "-f", "sub/.env", "SUB_TOKEN", "sub-secret"]);
    let old_private_key = raw_value(&sb.read(".env.keys"), "DOTENV_PRIVATE_KEY").unwrap();

    let output = sb.run(&["rotate", "-f", "sub/.env"]);
    assert!(output.status.success(), "{}", stderr(&output));
    let err = stderr(&output);
    assert!(err.contains("still used by"), "{err}");
    assert!(err.contains(".env"), "{err}");
    // the root .env.keys got the new key, the old one is kept in the global key store
    assert_ne!(
        raw_value(&sb.read(".env.keys"), "DOTENV_PRIVATE_KEY").unwrap(),
        old_private_key
    );
    let store = fs::read_to_string(sb.dotenvx_dir().join(".env.keys.json")).unwrap();
    assert!(store.contains(&old_public_key));
    assert!(store.contains(&old_private_key));
    assert_eq!(
        sb.ok(&["get", "ROOT_TOKEN"]).trim(),
        r#"ROOT_TOKEN="root-secret""#
    );
    assert_eq!(
        sb.ok(&["get", "-f", "sub/.env", "SUB_TOKEN"]).trim(),
        r#"SUB_TOKEN="sub-secret""#
    );
}

#[test]
fn rotate_keeps_public_keys_of_other_profiles() {
    let sb = Sandbox::new();
    // `.env.test` has no public key of its own, only those of two other profiles (review §3.20)
    let dev = "02".to_owned() + &"a".repeat(64);
    let prod = "03".to_owned() + &"b".repeat(64);
    let content =
        format!("DOTENV_PUBLIC_KEY_DEV=\"{dev}\"\nDOTENV_PUBLIC_KEY_PROD=\"{prod}\"\nPLAIN=1\n");
    sb.write(".env.test", &content);

    let output = sb.run(&["rotate", "-f", ".env.test"]);
    assert!(output.status.success(), "{}", stderr(&output));
    let after = sb.read(".env.test");
    assert_eq!(
        raw_value(&after, "DOTENV_PUBLIC_KEY_DEV").as_deref(),
        Some(dev.as_str())
    );
    assert_eq!(
        raw_value(&after, "DOTENV_PUBLIC_KEY_PROD").as_deref(),
        Some(prod.as_str())
    );
    let new_public_key = raw_value(&after, "DOTENV_PUBLIC_KEY_TEST").unwrap();
    assert_ne!(new_public_key, dev);
    assert_ne!(new_public_key, prod);
    assert!(after.ends_with(&content), "{after}");
}

/// Wrap the ciphertext of `key` in `file` over several lines, joined with `separator`.
fn wrap_ciphertext(sb: &Sandbox, file: &str, key: &str, separator: &str) {
    let content = sb.read(file);
    let line = content
        .lines()
        .find(|l| l.starts_with(&format!("{key}=")))
        .unwrap();
    let (head, tail) = line.split_at(key.len() + 40);
    let (middle, tail) = tail.split_at(60);
    let wrapped = [head, middle, tail].join(separator);
    sb.write(file, &content.replacen(line, &wrapped, 1));
}

#[test]
fn rotate_wrapped_ciphertext_next_to_duplicated_ones() {
    // the duplicated line made up for the wrapped value in the count of re-encrypted values:
    // `rotate` reported success and `WRAPPED` could not be decrypted anymore
    let sb = Sandbox::new();
    sb.write(".env.keys", "");
    sb.write(".env", "API_TOKEN=tok\nWRAPPED=secret # note\nLAST=1\n");
    sb.ok(&["encrypt"]);
    let content = sb.read(".env");
    let line = content
        .lines()
        .find(|l| l.starts_with("API_TOKEN="))
        .unwrap();
    sb.write(".env", &format!("{content}{line}\n"));
    wrap_ciphertext(&sb, ".env", "WRAPPED", "\n");
    let before = sb.read(".env");
    assert_eq!(sb.ok(&["get", "WRAPPED"]).trim(), r#"WRAPPED="secret""#);

    let out = sb.ok(&["rotate"]);
    assert!(out.contains("4 encrypted value(s)"), "{out}");
    for (key, value) in [("API_TOKEN", "tok"), ("WRAPPED", "secret"), ("LAST", "1")] {
        assert_eq!(
            sb.ok(&["get", key]).trim(),
            format!("{key}=\"{value}\""),
            "{key}"
        );
    }
    // the wrapped value is a single line now, with its comment
    let after = sb.read(".env");
    assert_eq!(after.lines().count(), before.lines().count() - 2);
    let wrapped = after.lines().find(|l| l.starts_with("WRAPPED=")).unwrap();
    assert!(wrapped.ends_with("\" # note"), "{wrapped}");
    assert_eq!(after.matches("\nAPI_TOKEN=").count(), 2, "{after}");
}

#[test]
fn rotate_wrapped_ciphertext_keeps_crlf_and_signature() {
    let sb = Sandbox::new();
    sb.write(".env.keys", "");
    sb.write(".env", "export WRAPPED=secret\r\nHOST_PLAIN=localhost\r\n");
    sb.ok(&["encrypt"]);
    wrap_ciphertext(&sb, ".env", "export WRAPPED", "\r\n");
    sb.ok(&["encrypt", "--sign"]);

    sb.ok(&["rotate"]);
    sb.ok(&["verify"]);
    assert_eq!(sb.ok(&["get", "WRAPPED"]).trim(), r#"WRAPPED="secret""#);
    let after = sb.read(".env");
    assert_eq!(after.matches('\n').count(), after.matches("\r\n").count());
    assert!(after.contains("\r\nexport WRAPPED=\"encrypted:"), "{after}");
    assert!(after.contains("\r\nHOST_PLAIN=localhost\r\n"), "{after}");
}

#[test]
fn rotate_wrapped_ciphertext_of_properties() {
    let sb = Sandbox::new();
    let file = "application.properties";
    sb.write(".env.keys", "");
    sb.write(file, "db.password=secret\nserver.port: 8080\n");
    sb.ok(&["encrypt", "-f", file]);
    wrap_ciphertext(&sb, file, "db.password", "\\\n    ");
    let get = |key: &str| sb.ok(&["get", "-f", file, key]).trim().to_string();
    assert_eq!(get("db.password"), r#"db.password="secret""#);

    sb.ok(&["rotate", "-f", file]);
    assert_eq!(get("db.password"), r#"db.password="secret""#);
    let after = sb.read(file);
    assert!(!after.contains('\\'), "{after}");
    assert!(after.ends_with("\nserver.port: 8080\n"), "{after}");
}

#[test]
fn rotate_properties_with_duplicated_keys() {
    let sb = Sandbox::new();
    sb.write(".env.keys", "");
    sb.write(
        "application.properties",
        "db.password=one\ndb.password=two\n",
    );
    sb.ok(&["encrypt", "-f", "application.properties"]);
    sb.ok(&["rotate", "-f", "application.properties"]);
    let out = sb.ok(&["decrypt", "-f", "application.properties", "--stdout"]);
    assert!(out.contains("db.password=one"), "{out}");
    assert!(out.contains("db.password=two"), "{out}");
}

#[test]
fn rotate_missing_file_fails() {
    let sb = Sandbox::new();
    let output = sb.run(&["rotate"]);
    assert_eq!(output.status.code(), Some(1));
}

// ---------------------------------------------------------------- ls / diff / sync

#[test]
fn ls_lists_env_files_with_metadata() {
    let sb = Sandbox::new();
    assert!(sb.ok(&["ls"]).contains("No .env files found"));

    sb.ok(&["init"]);
    sb.write(".env.prod", "DB_PASSWORD=prod-pass\n");
    sb.ok(&["encrypt", "-f", ".env.prod", "--sign"]);
    sb.write("sub/.env.test", "A=1\n");
    let out = sb.ok(&["ls"]);
    assert!(out.contains("Found 3 .env files"), "{out}");
    for name in [".env ", ".env.prod", "sub/.env.test"] {
        assert!(out.contains(name), "{name} missing in\n{out}");
    }
    // .env.keys is never listed
    assert!(!out.contains(".env.keys"), "{out}");
    let prod_row = out.lines().find(|l| l.contains(".env.prod")).unwrap();
    assert!(prod_row.contains("Yes"), "signed and verified: {prod_row}");

    // filtered by profile
    let out = sb.ok(&["-p", "prod", "ls"]);
    assert!(out.contains("Found 1 .env files"), "{out}");
}

#[test]
fn diff_shows_values_across_profiles() {
    let sb = Sandbox::new();
    sb.ok(&["set", "API_TOKEN", "dev-token"]);
    sb.ok(&["-p", "prod", "set", "API_TOKEN", "prod-token"]);
    sb.ok(&["-p", "prod", "set", "--plain", "PORT", "443"]);
    let out = sb.ok(&["diff", "api_token,port", "--format", "csv"]);
    let mut lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines.remove(0), "profile,API_TOKEN,PORT");
    lines.sort();
    assert_eq!(lines, vec![",dev-token,", "prod,prod-token,443"]);

    let table = sb.ok(&["diff", "API_TOKEN"]);
    assert!(
        table.contains("prod-token") && table.contains("dev-token"),
        "{table}"
    );
}

#[test]
fn diff_trims_spaces_in_key_list() {
    let sb = Sandbox::new();
    sb.ok(&["-p", "prod", "set", "API_TOKEN", "prod-token"]);
    sb.ok(&["-p", "prod", "set", "--plain", "PORT", "443"]);
    let out = sb.ok(&["diff", " api_token , port, ", "--format", "csv"]);
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines[0], "profile,API_TOKEN,PORT", "{out}");
    assert!(lines.contains(&"prod,prod-token,443"), "{out}");
}

#[test]
fn sync_creates_target_with_new_key_pair_then_adds_missing_keys() {
    let sb = Sandbox::new();
    sb.ok(&["set", "API_TOKEN", "s3cr3t"]);
    sb.ok(&["set", "--plain", "HOST_PLAIN", "localhost"]);

    sb.ok(&["sync", ".env", ".env.test"]);
    let target = sb.read(".env.test");
    let source_pk = raw_value(&sb.read(".env"), "DOTENV_PUBLIC_KEY").unwrap();
    let target_pk = raw_value(&target, "DOTENV_PUBLIC_KEY_TEST").expect("profile public key");
    assert_ne!(source_pk, target_pk, "target gets its own key pair");
    assert!(
        raw_value(&target, "API_TOKEN")
            .unwrap()
            .starts_with("encrypted:")
    );
    assert_eq!(
        sb.ok(&["-p", "test", "get", "API_TOKEN"]).trim(),
        r#"API_TOKEN="s3cr3t""#
    );
    assert_eq!(
        sb.ok(&["-p", "test", "get", "HOST_PLAIN"]).trim(),
        r#"HOST_PLAIN="localhost""#
    );

    // existing target: only absent keys are appended, existing values are kept
    sb.ok(&["-p", "test", "set", "API_TOKEN", "test-token"]);
    sb.ok(&["set", "NEW_SECRET", "new-value"]);
    let out = sb.ok(&["sync", ".env", ".env.test"]);
    assert!(out.contains("NEW_SECRET"), "{out}");
    assert_eq!(
        sb.ok(&["-p", "test", "get", "NEW_SECRET"]).trim(),
        r#"NEW_SECRET="new-value""#
    );
    assert_eq!(
        sb.ok(&["-p", "test", "get", "API_TOKEN"]).trim(),
        r#"API_TOKEN="test-token""#
    );
    assert!(sb.ok(&["sync", ".env", ".env.test"]).contains("no changes"));
}

#[test]
fn sync_keeps_encrypted_values_encrypted_in_existing_target() {
    // review 1.2: DATABASE_URL is not a "sensitive" key name, but it is encrypted in the source
    let sb = Sandbox::new();
    sb.write(".env", "DATABASE_URL=postgres://u:pw@h/db\n");
    sb.write(".env.keys", "");
    sb.ok(&["encrypt"]);
    sb.ok(&["init", "-f", ".env.prod"]);
    sb.ok(&["-p", "prod", "set", "--plain", "OTHER", "1"]);

    let out = sb.ok(&["sync", ".env", ".env.prod"]);
    assert!(out.contains("DATABASE_URL"), "{out}");
    let target = sb.read(".env.prod");
    assert!(!target.contains("postgres://"), "{target}");
    assert!(
        raw_value(&target, "DATABASE_URL")
            .unwrap()
            .starts_with("encrypted:"),
        "{target}"
    );
    assert_eq!(
        sb.ok(&["-p", "prod", "get", "DATABASE_URL"]).trim(),
        r#"DATABASE_URL="postgres://u:pw@h/db""#
    );
}

/// A `_plain` key is copied in plaintext, unless its value is encrypted in the source
#[test]
fn sync_keeps_plain_keys_in_plaintext() {
    for (source, new_target, old_target, [secret, plain, forced]) in [
        (
            ".env",
            ".env.test",
            ".env.prod",
            ["API_KEY", "API_KEY_PLAIN", "DB_PASSWORD_PLAIN"],
        ),
        (
            "application.properties",
            "application-test.properties",
            "application-prod.properties",
            ["api.key", "api.key_plain", "db.password_plain"],
        ),
    ] {
        let sb = Sandbox::new();
        sb.write(source, &format!("{secret}=s3cr3t\n{plain}=visible\n"));
        sb.ok(&["set", "-f", source, "--encrypt", forced, "hidden"]);
        // creates the target with its own public key
        sb.ok(&["set", "-f", old_target, "b_token", "x"]);
        for target in [new_target, old_target] {
            sb.ok(&["sync", source, target]);
            let content = sb.read(target);
            assert_eq!(
                raw_value(&content, plain).as_deref(),
                Some("visible"),
                "{target}: {content}"
            );
            for (key, value) in [(secret, "s3cr3t"), (forced, "hidden")] {
                assert!(
                    raw_value(&content, key).unwrap().starts_with("encrypted:"),
                    "{target}: {content}"
                );
                assert!(sb.ok(&["get", "-f", target, key]).contains(value));
            }
        }
    }
}

#[test]
fn sync_refuses_encrypted_values_when_target_has_no_public_key() {
    let sb = Sandbox::new();
    sb.write(".env", "DATABASE_URL=postgres://u:pw@h/db\n");
    sb.write(".env.keys", "");
    sb.ok(&["encrypt"]);
    sb.write(".env.prod", "OTHER=1\n");

    let output = sb.run(&["sync", ".env", ".env.prod"]);
    assert_eq!(output.status.code(), Some(1), "{}", stdout(&output));
    assert!(
        stderr(&output).contains("DATABASE_URL"),
        "{}",
        stderr(&output)
    );
    assert_eq!(sb.read(".env.prod"), "OTHER=1\n");
}

#[test]
fn sync_new_target_keeps_export_and_multiline_entries() {
    let sb = Sandbox::new();
    sb.write(
        ".env",
        "export DATABASE_URL=postgres://u:pw@h/db # main db\nCERT=\"line1\nline2\"\nHOST=localhost\n",
    );
    sb.write(".env.keys", "");
    sb.ok(&["encrypt"]);
    sb.ok(&["sync", ".env", ".env.test"]);

    let target = sb.read(".env.test");
    assert!(!target.contains("postgres://"), "{target}");
    assert!(!target.contains("line1"), "{target}");
    assert!(
        target
            .lines()
            .any(|l| l.starts_with("export DATABASE_URL=\"encrypted:") && l.ends_with("# main db")),
        "{target}"
    );
    assert_eq!(
        sb.ok(&["-p", "test", "get", "DATABASE_URL"]).trim(),
        r#"DATABASE_URL="postgres://u:pw@h/db""#
    );
    assert_eq!(
        sb.ok(&["-p", "test", "get", "CERT"]).trim(),
        r#"CERT="line1\nline2""#
    );
    assert_eq!(
        sb.ok(&["-p", "test", "get", "HOST"]).trim(),
        r#"HOST="localhost""#
    );
}

#[test]
fn sync_without_source_private_key_fails_without_panic() {
    let sb = Sandbox::new();
    sb.write(".env", "DATABASE_URL=postgres://u:pw@h/db\n");
    sb.write(".env.keys", "");
    sb.ok(&["encrypt"]);
    fs::remove_file(sb.path(".env.keys")).unwrap();
    let _ = fs::remove_dir_all(sb.dotenvx_dir());

    let output = sb.run(&["sync", ".env", ".env.test"]);
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    assert!(!stderr(&output).contains("panicked"), "{}", stderr(&output));
    assert!(!sb.path(".env.test").exists());
}

#[test]
fn sync_missing_source_fails() {
    let sb = Sandbox::new();
    let output = sb.run(&["sync", ".env.none", ".env.test"]);
    assert_eq!(output.status.code(), Some(1));
    assert!(!sb.path(".env.test").exists());
}

#[test]
fn sync_refuses_new_target_in_another_format() {
    let sb = Sandbox::new();
    sb.write("application.properties", "a.b: v\n");
    sb.write(".env", "A=v\n");
    sb.write(".env.keys", "");
    for (source, target) in [
        ("application.properties", ".env.prod"),
        (".env", "application-prod.properties"),
    ] {
        let output = sb.run(&["sync", source, target]);
        assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
        assert!(
            stderr(&output).contains("different formats"),
            "{}",
            stderr(&output)
        );
        assert!(!sb.path(target).exists());
    }
    assert_eq!(fs::read_to_string(sb.path(".env.keys")).unwrap(), "");
}

// ---------------------------------------------------------------- keypair

#[test]
fn keypair_prints_key_pair_in_json_and_shell() {
    let sb = Sandbox::new();
    sb.ok(&["init"]);
    let json = parse_json(&sb.ok(&["keypair"]));
    let shell = parse_exports(&sb.ok(&["keypair", "--format", "shell"]));
    assert_eq!(json, shell);
    assert_eq!(
        public_key_of(&json["DOTENV_PRIVATE_KEY"]),
        json["DOTENV_PUBLIC_KEY"]
    );

    // lookup by public key
    let exports = parse_exports(&sb.ok(&["keypair", &json["DOTENV_PUBLIC_KEY"]]));
    assert_eq!(exports["DOTENV_PRIVATE_KEY"], json["DOTENV_PRIVATE_KEY"]);
    let output = sb.run(&["keypair", "02deadbeef"]);
    assert_eq!(output.status.code(), Some(1));

    // all key pairs of the global store
    let out = sb.ok(&["keypair", "--all"]);
    assert!(out.contains(&json["DOTENV_PUBLIC_KEY"][0..6]), "{out}");
}

#[test]
fn keypair_dump_writes_private_key_next_to_env_file() {
    let sb = Sandbox::new();
    sb.ok(&["init"]);
    let json = parse_json(&sb.ok(&["keypair"]));
    assert!(!sb.path(".env.keys").exists());
    sb.ok(&["keypair", "--dump"]);
    assert_eq!(
        raw_value(&sb.read(".env.keys"), "DOTENV_PRIVATE_KEY").as_deref(),
        Some(json["DOTENV_PRIVATE_KEY"].as_str())
    );
}

#[test]
fn keypair_remove_deletes_key_from_global_store() {
    let sb = Sandbox::new();
    sb.ok(&["init"]);
    let json = parse_json(&sb.ok(&["keypair"]));
    let public_key = &json["DOTENV_PUBLIC_KEY"];
    sb.ok(&["keypair", "--remove", public_key]);
    let store = fs::read_to_string(sb.dotenvx_dir().join(".env.keys.json")).unwrap();
    assert!(!store.contains(public_key.as_str()), "{store}");
    assert_eq!(sb.run(&["keypair", public_key]).status.code(), Some(1));
}

/// A missing key used to be printed as an empty value with exit code 0, so a script could not tell
/// it from a key pair, and `eval` exported an empty private key.
#[test]
fn keypair_without_key_pair_exits_with_error() {
    let sb = Sandbox::new();
    let assert_missing = |expected: &str| {
        for args in [
            &["keypair"][..],
            &["keypair", "--format", "shell"],
            &["keypair", "--dump"],
        ] {
            let output = sb.run(args);
            let err = stderr(&output);
            assert_eq!(output.status.code(), Some(1), "{args:?}: {err}");
            assert!(stdout(&output).is_empty(), "{args:?}: {}", stdout(&output));
            assert!(
                err.contains("no key pair found for .env"),
                "{args:?}: {err}"
            );
            assert!(err.contains(expected), "{args:?}: {err}");
        }
    };
    // neither key
    assert_missing("DOTENV_PRIVATE_KEY");
    // only the public key: the error names it
    let (_, pk) = ecies::utils::generate_keypair();
    let pk_hex = hex::encode(pk.serialize_compressed());
    let content = format!("DOTENV_PUBLIC_KEY=\"{pk_hex}\"\nA=1\n");
    sb.write(".env", &content);
    assert_missing(&pk_hex);
    assert_eq!(sb.read(".env"), content);
    assert!(!sb.path(".env.keys").exists());
}

/// A key store that can't be read used to be listed as `No key pairs found.`, as if the private
/// keys were lost.
#[test]
fn keypair_reports_broken_key_store() {
    let sb = Sandbox::new();
    // no key store yet: there really are no keys
    assert!(sb.ok(&["keypair", "--all"]).contains("No key pairs found"));

    let (_, pk) = ecies::utils::generate_keypair();
    let pk_hex = hex::encode(pk.serialize_compressed());
    sb.write(".env", &format!("DOTENV_PUBLIC_KEY=\"{pk_hex}\"\n"));
    let store = sb.dotenvx_dir().join(".env.keys.json");
    fs::create_dir_all(sb.dotenvx_dir()).unwrap();
    let secret = "0123456789abcdef";
    for content in [
        String::new(),
        format!(r#"{{"version": "0.1.0", "keys": {{"{pk_hex}": {{"private_key": "{secret}""#),
        // valid JSON of the wrong type: serde quotes the value in its message
        format!(r#"{{"{pk_hex}": "{secret}"}}"#),
        format!(r#"{{"version": "0.1.0", "metadata": {{}}, "keys": {{"{pk_hex}": "{secret}"}}}}"#),
    ] {
        fs::write(&store, &content).unwrap();
        for args in [
            &["keypair", "--all"][..],
            &["keypair", &pk_hex],
            // the lookup of the private key skips the broken store
            &["keypair"],
        ] {
            let output = sb.run(args);
            let err = stderr(&output);
            assert_eq!(output.status.code(), Some(1), "{args:?}: {err}");
            assert!(stdout(&output).is_empty(), "{args:?}: {}", stdout(&output));
            assert!(
                err.contains("Failed to parse") && err.contains(".env.keys.json"),
                "{args:?}: {err}"
            );
            assert!(!err.contains(secret), "{args:?}: {err}");
        }
        assert_eq!(fs::read_to_string(&store).unwrap(), content);
    }
    // an I/O error, like a missing permission
    fs::remove_file(&store).unwrap();
    fs::create_dir(&store).unwrap();
    let output = sb.run(&["keypair", "--all"]);
    assert_eq!(output.status.code(), Some(1), "{}", stdout(&output));
    assert!(
        stderr(&output).contains("Failed to read"),
        "{}",
        stderr(&output)
    );
}

// ---------------------------------------------------------------- command line

/// An unknown `--format` used to be printed in the default format without any notice.
#[test]
fn unknown_format_is_rejected() {
    let sb = Sandbox::new();
    sb.write(".env", "API_TOKEN=secret1\nDB_PORT=5432\n");
    sb.ok(&["encrypt"]);
    let encrypted = sb.read(".env");
    let cases: [(&[&str], &[&str]); 5] = [
        (&["get"], &["text", "json", "shell", "csv", "raw"]),
        (
            &["get", "DB_PORT"],
            &["text", "json", "shell", "csv", "raw"],
        ),
        (&["decrypt"], &["text", "json", "shell", "csv", "raw"]),
        (&["keypair"], &["json", "shell"]),
        (&["diff", "DB_PORT"], &["text", "csv"]),
    ];
    for (command, formats) in cases {
        let with_format = |format| [command, &["--format", format]].concat();
        for format in formats {
            assert!(!sb.ok(&with_format(format)).is_empty());
        }
        for format in ["yaml", "JSON", ""] {
            let output = sb.run(&with_format(format));
            let err = stderr(&output);
            assert_eq!(output.status.code(), Some(2), "{command:?} {format}: {err}");
            assert!(stdout(&output).is_empty(), "{}", stdout(&output));
            assert!(err.contains(&formats.join(", ")), "{command:?}: {err}");
        }
    }
    assert_eq!(sb.read(".env"), encrypted);
}

/// python-dotenvx runs `dotenvx get -pp [-f FILE] [--overload]` and parses the output as JSON.
#[test]
fn get_pretty_print_is_json() {
    let sb = Sandbox::new();
    sb.write(".env", "API_TOKEN=secret1\nDB_PORT=5432\n");
    sb.ok(&["encrypt"]);
    let json = sb.ok(&["get", "--format", "json"]);
    assert_eq!(parse_json(&json)["API_TOKEN"], "secret1");
    for args in [
        &["get", "-pp"][..],
        &["get", "--pretty-print"],
        &["get", "-pp", "-f", ".env", "--overload"],
        &["get", "-pp", "--all", "--override"],
    ] {
        assert_eq!(sb.ok(args), json, "{args:?}");
    }
    assert_eq!(
        parse_json(&sb.ok(&["get", "DB_PORT", "-pp"]))["DB_PORT"],
        "5432"
    );
    // an explicit format wins, and without the flag the default is still text
    let raw = sb.ok(&["get", "DB_PORT", "-pp", "--format", "raw"]);
    assert_eq!(raw.trim(), "5432");
    assert_eq!(sb.ok(&["get", "DB_PORT"]).trim(), r#"DB_PORT="5432""#);
    // the file wins over the environment with and without `--override`
    for args in [&["get", "DB_PORT"][..], &["get", "DB_PORT", "--override"]] {
        let output = sb.command(args).env("DB_PORT", "1").output().unwrap();
        assert_eq!(stdout(&output).trim(), r#"DB_PORT="5432""#, "{args:?}");
    }
}

/// Without a sub-command nothing was printed at all, with exit code 0.
#[test]
fn missing_sub_command_prints_help() {
    let sb = Sandbox::new();
    let assert_help = |output: Output, usage: &str| {
        let err = stderr(&output);
        assert_eq!(output.status.code(), Some(2), "{err}");
        assert!(stdout(&output).is_empty(), "{}", stdout(&output));
        assert!(err.contains(usage) && err.contains("Commands:"), "{err}");
    };
    for args in [&[][..], &["-p", "dev"], &["--no-color"]] {
        assert_help(sb.run(args), "Usage: dotenvx ");
        // mkey runs dotenvx, but prints its own help
        let output = Command::new(env!("CARGO_BIN_EXE_mkey"))
            .args(args)
            .env("HOME", &sb.home)
            .env("DOTENVX_DIR", sb.dotenvx_dir())
            .output()
            .unwrap();
        assert_help(output, "Usage: mkey ");
    }
    assert!(sb.ok(&["--help"]).contains("Usage: dotenvx "));
}

// ---------------------------------------------------------------- global profiles

#[test]
fn global_profile_uses_dotenvx_dir() {
    let sb = Sandbox::new();
    sb.ok(&["init", "--global"]);
    sb.ok(&["-p", "g_default", "set", "GITHUB_TOKEN", "ghp_123"]);
    let global_env = sb.dotenvx_dir().join(".env.g_default");
    let content = fs::read_to_string(&global_env).unwrap();
    assert!(
        raw_value(&content, "GITHUB_TOKEN")
            .unwrap()
            .starts_with("encrypted:")
    );
    assert!(!sb.path(".env.g_default").exists());
    assert_eq!(
        sb.ok(&["-p", "g_default", "get", "GITHUB_TOKEN"]).trim(),
        r#"GITHUB_TOKEN="ghp_123""#
    );
    // the key generated by `init --global` is used, no new key is created
    let private_key = raw_value(
        &fs::read_to_string(sb.home.join(".env.keys")).unwrap(),
        "DOTENV_PRIVATE_KEY_G_DEFAULT",
    )
    .unwrap();
    assert_eq!(
        raw_value(&content, "DOTENV_PUBLIC_KEY_G_DEFAULT"),
        Some(public_key_of(&private_key))
    );
}

// ---------------------------------------------------------------- .properties

#[test]
fn properties_file_encrypt_get_and_decrypt() {
    let sb = Sandbox::new();
    sb.write(
        "application.properties",
        "server.port=8080\ndb.password=secret1\n",
    );
    sb.ok(&["encrypt"]);
    let content = sb.read("application.properties");
    assert!(content.contains("dotenv.public.key="), "{content}");
    assert!(
        raw_value(&content, "db.password")
            .unwrap()
            .starts_with("encrypted:")
    );
    // keys are case sensitive and not normalized in .properties files
    assert_eq!(
        sb.ok(&["get", "db.password"]).trim(),
        r#"db.password="secret1""#
    );

    let json = parse_json(&sb.ok(&["decrypt", "--stdout", "--format", "json"]));
    assert_eq!(json["db.password"], "secret1");
    assert_eq!(json["server.port"], "8080");
}

#[test]
fn properties_file_detected_by_profile() {
    let sb = Sandbox::new();
    sb.write("application-prod.properties", "db.password=prod-secret\n");
    sb.ok(&["-p", "prod", "encrypt"]);
    let content = sb.read("application-prod.properties");
    assert!(content.contains("dotenv.public.key.prod="), "{content}");
    assert_eq!(
        sb.ok(&["-p", "prod", "get", "db.password"]).trim(),
        r#"db.password="prod-secret""#
    );
}

#[test]
fn set_on_properties_file_keeps_key_case() {
    let sb = Sandbox::new();
    sb.write("application.properties", "server.port=8080\n");
    sb.ok(&["set", "spring.datasource.password", "pwd1"]);
    let content = sb.read("application.properties");
    assert!(content.contains("spring.datasource.password="), "{content}");
    assert_eq!(
        sb.ok(&["get", "spring.datasource.password"]).trim(),
        r#"spring.datasource.password="pwd1""#
    );
}

/// `*.env` is a dotenv file for `decrypt` too: it used to be handled as a plain text file, printed
/// to stdout without unquoting, while the file stayed encrypted and `--format`/`--keys` were ignored.
#[test]
fn decrypt_named_env_file_in_place() {
    let sb = Sandbox::new();
    let file = "deploy/prod.env";
    let body = "# note\nAPI_TOKEN='a\"b' # keep\nexport API_KEY=k1\nNAME=x\n";
    sb.write(file, body);
    sb.ok(&["encrypt", "-f", file]);
    let encrypted = sb.read(file);
    assert_eq!(encrypted.matches("encrypted:").count(), 3, "{encrypted}");

    // the stdout modes keep the file as it is
    for args in [&["--format", "json"][..], &["--dump"]] {
        let json = sb.ok(&[&["decrypt", "-f", file], args].concat());
        let entries = parse_json(&json);
        assert_eq!(entries["API_TOKEN"], "a\"b", "{args:?}");
        assert_eq!(entries["API_KEY"], "k1", "{args:?}");
    }
    let json = sb.ok(&["decrypt", "-f", file, "--format", "json", "--keys", "NAME"]);
    assert_eq!(
        parse_json(&json),
        HashMap::from([("NAME".to_string(), "x".to_string())])
    );
    assert_eq!(sb.read(file), encrypted);

    // `--keys` decrypts only the matched keys in place
    sb.ok(&["decrypt", "-f", file, "--keys", "NAME"]);
    let content = sb.read(file);
    assert!(content.contains("\nNAME=\"x\"\n"), "{content}");
    assert_eq!(content.matches("encrypted:").count(), 2, "{content}");

    let out = sb.ok(&["decrypt", "-f", file]);
    assert!(!out.contains("k1"), "{out}");
    let content = sb.read(file);
    assert!(!content.contains("encrypted:"), "{content}");
    assert!(content.contains("\nexport API_KEY=\"k1\"\n"), "{content}");
    assert!(content.contains(" # keep\n"), "{content}");
    // the written value is read back as the same value
    let json = sb.ok(&["get", "-f", file, "--format", "json"]);
    assert_eq!(parse_json(&json)["API_TOKEN"], "a\"b");
}

/// Other text files (`.xml`, ...) are still printed to stdout and never rewritten.
#[test]
fn decrypt_other_text_file_only_prints() {
    let sb = Sandbox::new();
    sb.ok(&["set", "API_TOKEN", "abc"]);
    let env = sb.read(".env");
    let public_key = raw_value(&env, "DOTENV_PUBLIC_KEY").unwrap();
    let secret = raw_value(&env, "API_TOKEN").unwrap();
    let xml = format!("<!-- DOTENV_PUBLIC_KEY={public_key} -->\n<token>{secret}</token>\n");
    sb.write("config.env.xml", &xml);
    let out = sb.ok(&["decrypt", "-f", "config.env.xml"]);
    assert!(out.contains("<token>abc</token>"), "{out}");
    assert_eq!(sb.read("config.env.xml"), xml);
}

/// `set` declares the public key in a `*.env` file that has none, like in `.env`: the file used to
/// hold encrypted values without the public key they were encrypted with.
#[test]
fn set_adds_public_key_to_named_env_file() {
    let sb = Sandbox::new();
    for file in [".env", "prod.env"] {
        sb.write(file, "A=1\n");
        sb.ok(&["set", "-f", file, "API_TOKEN", "abc"]);
        let content = sb.read(file);
        assert!(
            raw_value(&content, "DOTENV_PUBLIC_KEY").is_some_and(|v| v.len() == 66),
            "{file}: {content}"
        );
        assert!(
            content.contains("\nA=1\nAPI_TOKEN=\"encrypted:"),
            "{content}"
        );
        assert_eq!(
            sb.ok(&["get", "-f", file, "API_TOKEN"]).trim(),
            r#"API_TOKEN="abc""#
        );
        // the header is added once
        sb.ok(&["set", "-f", file, "B", "2"]);
        assert_eq!(sb.read(file).matches("DOTENV_PUBLIC_KEY=").count(), 1);
    }
}

/// `.properties` files are read as UTF-8, and non-ASCII values are written as `\uXXXX`: they used to
/// be decoded as Windows-1252, so `encrypt` + `decrypt` replaced `密码` with `å¯†ç `.
#[test]
fn properties_file_keeps_non_ascii_values() {
    let sb = Sandbox::new();
    let file = "application.properties";
    for (written, value, escaped) in [
        ("密码123", "密码123", r"\u5bc6\u7801123"),
        (r"\u5bc6\u7801123", "密码123", r"\u5bc6\u7801123"),
        ("café😀", "café😀", r"caf\u00e9\ud83d\ude00"),
        (r"caf\u00E9\uD83D\uDE00", "café😀", r"caf\u00e9\ud83d\ude00"),
    ] {
        let expected = format!(r#"db.password="{value}""#);
        let get = || sb.ok(&["get", "-f", file, "db.password"]);
        sb.write(file, &format!("# 注释\ndb.password={written}\n"));
        assert_eq!(get().trim(), expected, "{written}");

        // twice: the output of `decrypt` must be read back as the same value
        for _ in 0..2 {
            sb.ok(&["encrypt", "-f", file]);
            let content = sb.read(file);
            assert!(content.contains("\ndb.password=encrypted:"), "{content}");
            assert!(content.contains("# 注释\n"), "{content}");
            assert_eq!(get().trim(), expected, "{written}");
            let json = sb.ok(&["decrypt", "-f", file, "--format", "json"]);
            assert_eq!(parse_json(&json)["db.password"], value);

            sb.ok(&["decrypt", "-f", file]);
            let content = sb.read(file);
            assert_eq!(raw_value(&content, "db.password").unwrap(), escaped);
            assert_eq!(get().trim(), expected, "{written}");
        }
    }
}

#[test]
fn set_rotate_and_sync_keep_non_ascii_properties_values() {
    let sb = Sandbox::new();
    let file = "application.properties";
    let get = |file: &str, key: &str| sb.ok(&["get", "-f", file, key]).trim().to_string();
    sb.write(".env.keys", "");
    sb.ok(&["set", "-f", file, "--plain", "app.title", "标题😀"]);
    assert_eq!(
        raw_value(&sb.read(file), "app.title").unwrap(),
        r"\u6807\u9898\ud83d\ude00"
    );
    sb.ok(&["set", "-f", file, "db.password", "密码"]);
    // a non-ASCII key is matched too: its value used to be left in plain text by `encrypt`
    let content = sb.read(file) + "数据库.password=secret\n";
    sb.write(file, &content);
    sb.ok(&["encrypt", "-f", file]);
    assert!(!sb.read(file).contains("secret"), "{}", sb.read(file));

    sb.ok(&["rotate", "-f", file]);
    assert_eq!(get(file, "app.title"), r#"app.title="标题😀""#);
    assert_eq!(get(file, "db.password"), r#"db.password="密码""#);
    assert_eq!(get(file, "数据库.password"), r#"数据库.password="secret""#);

    let target = "application-prod.properties";
    sb.write(target, "server.port=8080\n");
    sb.ok(&["encrypt", "-f", target]);
    sb.ok(&["sync", file, target]);
    assert_eq!(get(target, "app.title"), r#"app.title="标题😀""#);
    assert_eq!(get(target, "db.password"), r#"db.password="密码""#);
}

// ---------------------------------------------------------------- misc

#[test]
fn completion_generates_scripts() {
    let sb = Sandbox::new();
    assert!(
        sb.ok(&["completion", "--shell", "bash"])
            .contains("_dotenvx()")
    );
    assert!(
        sb.ok(&["completion", "--shell", "zsh"])
            .starts_with("#compdef dotenvx")
    );
    assert!(
        sb.ok(&["completion", "--shell", "powershell"])
            .contains("dotenvx")
    );
}

#[test]
fn completion_generates_fish_script() {
    let sb = Sandbox::new();
    assert!(
        sb.ok(&["completion", "--shell", "fish"])
            .contains("complete -c dotenvx")
    );
}

#[test]
fn version_and_help() {
    let sb = Sandbox::new();
    let version = sb.ok(&["--version"]);
    assert!(version.contains(env!("CARGO_PKG_VERSION")), "{version}");
    let help = sb.ok(&["--help"]);
    for command in [
        "init", "run", "get", "set", "encrypt", "decrypt", "rotate", "verify",
    ] {
        assert!(help.contains(command), "{command} missing in help");
    }
}

#[test]
fn lint_and_doctor_run_on_project() {
    let sb = Sandbox::new();
    sb.ok(&["init"]);
    sb.ok(&["set", "API_TOKEN", "s3cr3t"]);
    sb.ok(&["lint"]);
    let out = sb.ok(&["doctor"]);
    assert!(out.contains("Checking .env"), "{out}");
}

#[test]
fn doctor_warns_about_plain_sensitive_values_and_adds_metadata() {
    let sb = Sandbox::new();
    sb.ok(&["init"]);
    let public_key = raw_value(&sb.read(".env"), "DOTENV_PUBLIC_KEY").unwrap();
    // no front matter, a sensitive key with a plain value
    let original = format!("DOTENV_PUBLIC_KEY=\"{public_key}\"\nDB_PASSWORD=plain\n");
    sb.write(".env", &original);
    let output = sb.run(&["doctor"]);
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(
        stderr(&output).contains("Sensitive key 'DB_PASSWORD'"),
        "{}",
        stderr(&output)
    );
    assert!(
        stderr(&output).contains("doctor --fix"),
        "{}",
        stderr(&output)
    );
    // doctor only reports, see review #12
    assert_eq!(sb.read(".env"), original);

    let output = sb.run(&["doctor", "--fix"]);
    assert!(output.status.success(), "{}", stderr(&output));
    let content = sb.read(".env");
    assert!(content.starts_with("# ---\n# uuid: "), "{content}");
    assert!(content.contains("DB_PASSWORD=plain"), "{content}");
}

#[test]
fn doctor_accepts_plain_keys() {
    let pk = public_key_of(&"11".repeat(32));
    let sb = Sandbox::new();
    sb.write(
        ".env",
        &format!("DOTENV_PUBLIC_KEY=\"{pk}\"\nAPI_KEY_PLAIN=visible\nAPI_KEY=plain\n"),
    );
    let output = sb.run(&["doctor"]);
    let err = stderr(&output);
    assert!(output.status.success(), "{err}");
    assert!(err.contains("Sensitive key 'API_KEY'"), "{err}");
    assert!(!err.contains("_PLAIN"), "{err}");
}

#[test]
fn doctor_fix_resigns_signed_file() {
    let sb = Sandbox::new();
    sb.write(".env", "HELLO=world\n");
    sb.ok(&["encrypt", "--sign"]);
    // a signed file whose front matter has no uuid
    let content: String = sb
        .read(".env")
        .lines()
        .filter(|line| !line.starts_with("# uuid:"))
        .map(|line| format!("{line}\n"))
        .collect();
    sb.write(".env", &content);
    let output = sb.run(&["doctor", "--fix"]);
    assert!(output.status.success(), "{}", stderr(&output));
    let content = sb.read(".env");
    assert_eq!(content.matches("# ---").count(), 2, "{content}");
    assert!(content.contains("# uuid: "), "{content}");
    let output = sb.run(&["verify"]);
    assert!(stdout(&output).contains("is valid"), "{}", stdout(&output));
}

#[test]
fn doctor_warns_about_readable_key_files() {
    use std::os::unix::fs::PermissionsExt;
    let sb = Sandbox::new();
    sb.write(".env.keys", "DOTENV_PRIVATE_KEY=\"00\"\n");
    fs::set_permissions(sb.path(".env.keys"), fs::Permissions::from_mode(0o644)).unwrap();
    let output = sb.run(&["doctor"]);
    assert!(stderr(&output).contains("chmod 600"), "{}", stderr(&output));

    fs::set_permissions(sb.path(".env.keys"), fs::Permissions::from_mode(0o600)).unwrap();
    let output = sb.run(&["doctor"]);
    assert!(
        !stderr(&output).contains("chmod 600"),
        "{}",
        stderr(&output)
    );
}

/// review #9: errors must not exit with 0
#[test]
fn errors_exit_with_non_zero_code() {
    let sb = Sandbox::new();
    // `run -f` with a missing file must not run the command
    let output = sb.run(&["run", "-f", ".env.typo", "--", "echo", "should-not-run"]);
    assert!(!output.status.success());
    assert!(!String::from_utf8_lossy(&output.stdout).contains("should-not-run"));
    // the default .env is optional for `run`
    assert!(sb.run(&["run", "--", "true"]).status.success());
    // `decrypt -f` with a missing file
    assert!(!sb.run(&["decrypt", "-f", ".env.nope"]).status.success());
    // `decrypt --verify` with an unsigned file
    sb.write(".env", "A=1\n");
    assert!(!sb.run(&["decrypt", "--verify"]).status.success());
    // `lint` with warnings
    sb.write(".env", "A=1\nA=2\n");
    assert!(!sb.run(&["lint"]).status.success());
}

/// review §2.9: failure paths that used to only print an error must exit with a non-zero code
#[test]
fn failure_paths_exit_with_non_zero_code() {
    let sb = Sandbox::new();
    let code = |args: &[&str]| sb.run(args).status.code();
    sb.ok(&["init"]);
    // init: the env file already has a public key / the global key already exists
    assert_eq!(code(&["init"]), Some(1));
    sb.ok(&["init", "--global"]);
    assert_eq!(code(&["init", "--global"]), Some(1));
    // decrypt a single value that can't be decrypted
    assert_eq!(code(&["decrypt", "encrypted:bad"]), Some(1));
    // del: missing key, invalid key name, unsupported file type
    assert_eq!(code(&["del", "NOPE"]), Some(1));
    assert_eq!(code(&["del", "1KEY"]), Some(1));
    assert_eq!(code(&["del", "-f", "x.txt", "KEY"]), Some(1));
    // set: invalid key name, empty value, empty value from stdin
    assert_eq!(code(&["set", "1KEY", "v"]), Some(1));
    assert_eq!(code(&["set", "KEY", ""]), Some(1));
    assert_eq!(
        sb.run_with_stdin(&["set", "KEY", "-"], "\n").status.code(),
        Some(1)
    );
    // a text file whose encrypted value can't be decrypted: still printed, but exit 1
    sb.ok(&["set", "SECRET", "hello"]);
    let env = sb.read(".env");
    let public_key = raw_value(&env, "DOTENV_PUBLIC_KEY").unwrap();
    let encrypted = raw_value(&env, "SECRET").unwrap();
    sb.write(
        "a.xml",
        &format!("<!-- DOTENV_PUBLIC_KEY=\"{public_key}\" -->\n<a>{encrypted}</a>\n"),
    );
    assert!(sb.ok(&["decrypt", "-f", "a.xml"]).contains("<a>hello</a>"));
    sb.write(
        "b.xml",
        &format!("<!-- DOTENV_PUBLIC_KEY=\"{public_key}\" -->\n<b>encrypted:zzzz</b>\n"),
    );
    let output = sb.run(&["decrypt", "-f", "b.xml"]);
    assert_eq!(output.status.code(), Some(1));
    assert!(stderr(&output).contains("Failed to decrypt 1 value(s)"));
    // a text file without a public key
    sb.write("c.xml", "<c>encrypted:zzzz</c>\n");
    assert_eq!(code(&["decrypt", "-f", "c.xml"]), Some(1));
    // `run` without `-- command`
    assert_eq!(code(&["run"]), Some(1));
    // invalid `run` arguments: clap's usage error (exit 2) instead of a panic (101)
    let output = sb.run(&["run", "--bad", "--", "true"]);
    assert_eq!(output.status.code(), Some(2));
    assert!(!stderr(&output).contains("panicked"), "{}", stderr(&output));
    // --seal/--unseal without a terminal to read the password from: an error, not a panic
    // (--seal only asks for a password when there is a file to seal)
    fs::write(sb.home.join(".env.keys"), "DOTENV_PRIVATE_KEY=abc\n").unwrap();
    for flag in ["--seal", "--unseal"] {
        let output = sb.run(&[flag]);
        assert_eq!(output.status.code(), Some(1), "{flag}: {}", stderr(&output));
    }
}

/// review §3.17: `--seal` with neither `$HOME/.env.keys` nor the key store says so, without
/// asking for a password, and succeeds
#[test]
fn seal_with_nothing_to_seal() {
    let sb = Sandbox::new();
    let output = sb.run(&["--seal"]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let out = String::from_utf8_lossy(&output.stdout);
    assert!(out.contains("Nothing to seal"), "{out}");
    assert!(!stderr(&output).contains("password"), "{}", stderr(&output));
}

/// review §2.1: these failures used to panic on an `unwrap()` (exit 134 with `panic = "abort"`),
/// they now print an error and exit with 1
#[test]
fn unwrap_failures_exit_with_error_instead_of_panic() {
    let sb = Sandbox::new();
    let assert_error = |output: Output, what: &str| {
        let err = stderr(&output);
        assert_eq!(output.status.code(), Some(1), "{what}: {err}");
        assert!(!err.contains("panicked"), "{what}: {err}");
        assert!(err.contains("Error"), "{what}: {err}");
    };
    // a malformed public key in `.properties` / `.env`
    sb.write(
        "app.properties",
        "dotenv.public.key=abc\ndb.password=secret\n",
    );
    assert_error(
        sb.run(&["encrypt", "-f", "app.properties"]),
        "properties public key",
    );
    assert!(sb.read("app.properties").contains("db.password=secret"));
    sb.write(".env.bad", "DOTENV_PUBLIC_KEY_BAD=abc\nA=secret\n");
    assert_error(sb.run(&["encrypt", "-f", ".env.bad"]), ".env public key");
    // `encrypt --sign` without the private key of the (valid) public key
    let public_key = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
    sb.write(
        ".env",
        &format!("DOTENV_PUBLIC_KEY=\"{public_key}\"\nA=1\n"),
    );
    assert_error(sb.run(&["encrypt", "--sign"]), "encrypt --sign");
    // `-f` naming no file
    for args in [
        &["set", "A", "1", "-f", ".."][..],
        &["set", "A", "1", "-f", "/"],
        &["encrypt", "-f", ".."],
        &["decrypt", "-f", ".."],
        &["get", "A", "-f", ".."],
    ] {
        assert_error(sb.run(args), &format!("{args:?}"));
    }
    assert!(
        !sb.path(".env.keys").exists(),
        "no key may be created for `-f ..`"
    );
    // `keypair --import` without a terminal to prompt on
    assert_error(sb.run(&["keypair", "--import"]), "keypair --import");
}

/// review §2.1: a non UTF-8 argument of `run -- cmd` is reported instead of panicking
#[cfg(unix)]
#[test]
fn run_with_non_utf8_argument_exits_with_error() {
    use std::os::unix::ffi::OsStrExt;
    let sb = Sandbox::new();
    sb.write(".env", "A=1\n");
    let bad = OsStr::from_bytes(b"\xff");
    let output = sb
        .command([OsStr::new("run"), OsStr::new("--"), OsStr::new("echo"), bad])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    assert!(
        stderr(&output).contains("not valid UTF-8"),
        "{}",
        stderr(&output)
    );
}

/// review §1.2 / §2.9: a new private key that can't be saved to a broken `.env.keys`
/// makes `encrypt` exit with 1 (it used to panic), and `.env.keys` is restored
#[test]
fn encrypt_exits_with_error_when_private_key_cannot_be_saved() {
    let sb = Sandbox::new();
    sb.write(".env.keys", "DOTENV_PRIVATE_KEY=\"x\"\nBROKEN=\"abc");
    let before = sb.read(".env.keys");
    for exists in [true, false] {
        if exists {
            sb.write(".env.prod", "A=1\n");
        } else {
            fs::remove_file(sb.path(".env.prod")).unwrap();
        }
        let output = sb.run(&["encrypt", "-f", ".env.prod"]);
        assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
        assert!(!stderr(&output).contains("panicked"), "{}", stderr(&output));
        assert_eq!(sb.read(".env.keys"), before);
    }
}

#[test]
fn init_gofr_checks_public_key_of_configs_env() {
    // review §2.5: the existing-public-key check must look at `configs/.env`, the file gofr uses
    let sb = Sandbox::new();
    sb.write("configs/.env", "DOTENV_PUBLIC_KEY=\"02abc\"\nA=1\n");
    let before = sb.read("configs/.env");
    let output = sb.run(&["init", "--framework", "gofr"]);
    assert!(
        stderr(&output).contains("already exists and contains a public key"),
        "{}",
        stderr(&output)
    );
    assert!(!stdout(&output).contains("Succeed"), "{}", stdout(&output));
    assert_eq!(sb.read("configs/.env"), before);
    // no private key was saved for the existing public key
    assert!(!sb.dotenvx_dir().join(".env.keys.json").exists());
    assert!(!sb.path(".env.keys").exists());
}

#[test]
fn decrypt_keeps_inline_comments_preserved_by_encrypt() {
    // review §2.7
    let sb = Sandbox::new();
    sb.write(
        ".env",
        "API_TOKEN=secret1 # the token\nDB_PASSWORD=\"pass1\" # db\n",
    );
    sb.ok(&["encrypt"]);
    sb.ok(&["decrypt"]);
    let content = sb.read(".env");
    assert!(
        content.contains("API_TOKEN=\"secret1\" # the token"),
        "{content}"
    );
    assert!(content.contains("DB_PASSWORD=\"pass1\" # db"), "{content}");
}

#[test]
fn keypair_mismatch_does_not_print_private_key() {
    // review §2.8.1: stderr usually ends up in CI logs.
    // `other.env` declares a foreign public key, the fallback finds the private key of `.env`
    let sb = Sandbox::new();
    let (sk, pk) = ecies::utils::generate_keypair();
    let sk_hex = hex::encode(sk.serialize());
    let pk_hex = hex::encode(pk.serialize_compressed());
    let (_, other_pk) = ecies::utils::generate_keypair();
    let other_pk_hex = hex::encode(other_pk.serialize_compressed());
    sb.write(".env", &format!("DOTENV_PUBLIC_KEY=\"{pk_hex}\"\nA=1\n"));
    sb.write(".env.keys", &format!("DOTENV_PRIVATE_KEY=\"{sk_hex}\"\n"));
    sb.write(
        "other.env",
        &format!("DOTENV_PUBLIC_KEY=\"{other_pk_hex}\"\n"),
    );
    let output = sb.run(&["keypair", "-f", "other.env"]);
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    assert!(
        stderr(&output).contains("does not match"),
        "{}",
        stderr(&output)
    );
    assert!(!stderr(&output).contains(&sk_hex), "{}", stderr(&output));
    assert!(
        stderr(&output).contains(&sk_hex[..6]),
        "{}",
        stderr(&output)
    );
}

// ---------------------------------------------------------------------------------------------
// Regression tests for the fixes of review.md that were only verified by hand.
// ---------------------------------------------------------------------------------------------

/// Names of the `DOTENV_PRIVATE_KEY*` entries of a `.env.keys` content.
fn private_key_names(content: &str) -> Vec<String> {
    content
        .lines()
        .filter_map(|line| line.split_once('=').map(|(k, _)| k.trim().to_string()))
        .filter(|k| k.starts_with("DOTENV_PRIVATE_KEY"))
        .collect()
}

#[test]
fn dollar_values_survive_encrypt_decrypt_and_run() {
    // review §1.1: values are encrypted as written, `$` is never expanded before encryption.
    // review §2.2: `run` gives the same values before `encrypt`, after it and after `decrypt`:
    // an unescaped reference still expands, an escaped `\$` or a single quoted `$` stays literal
    let sb = Sandbox::new();
    sb.ok(&["init"]);
    let header = sb.read(".env");
    let plain = "BASE_DIR=/opt/app\nA_PASSWORD=pa$$word\nC_TOKEN=${BASE_DIR}/bin\n\
                 D_SECRET='single ${X}'\nE_PASSWORD=\"pa\\$\\$word\"\nROOT=/srv\nF_URL=$ROOT/x # note\n";
    sb.write(".env", &format!("{header}{plain}"));
    let script =
        r#"printf '%s|%s|%s|%s|%s' "$A_PASSWORD" "$C_TOKEN" "$D_SECRET" "$E_PASSWORD" "$F_URL""#;
    let expected = "pa|/opt/app/bin|single ${X}|pa$$word|/srv/x";
    assert_eq!(sb.ok(&["run", "--", "sh", "-c", script]), expected);

    sb.ok(&["encrypt"]);
    let encrypted = sb.read(".env");
    for key in [
        "BASE_DIR",
        "A_PASSWORD",
        "C_TOKEN",
        "D_SECRET",
        "E_PASSWORD",
        "F_URL",
    ] {
        let raw = raw_value(&encrypted, key).unwrap();
        assert!(raw.starts_with("encrypted:"), "{key}: {encrypted}");
    }
    assert_eq!(sb.ok(&["run", "--", "sh", "-c", script]), expected);
    // the values as written, references not expanded, no template marker
    let json = parse_json(&sb.ok(&["decrypt", "--stdout", "--format", "json"]));
    assert_eq!(json["A_PASSWORD"], "pa$$word");
    assert_eq!(json["C_TOKEN"], "${BASE_DIR}/bin");
    assert_eq!(json["D_SECRET"], "single ${X}");
    assert_eq!(json["E_PASSWORD"], "pa$$word");
    assert_eq!(json["F_URL"], "$ROOT/x");
    // `get` prints the raw value double quoted, like for a plain value
    assert_eq!(
        sb.ok(&["get", "C_TOKEN"]).trim(),
        r#"C_TOKEN="\${BASE_DIR}/bin""#
    );

    // decrypt in place: a reference is written back as it was written, still a reference
    sb.ok(&["decrypt"]);
    let decrypted = sb.read(".env");
    assert!(decrypted.contains("\nA_PASSWORD=pa$$word\n"), "{decrypted}");
    assert!(
        decrypted.contains("\nC_TOKEN=${BASE_DIR}/bin\n"),
        "{decrypted}"
    );
    assert!(
        decrypted.contains("\nD_SECRET=\"single \\${X}\"\n"),
        "{decrypted}"
    );
    assert!(
        decrypted.contains("\nE_PASSWORD=\"pa\\$\\$word\"\n"),
        "{decrypted}"
    );
    assert!(
        decrypted.contains("\nF_URL=$ROOT/x # note\n"),
        "{decrypted}"
    );
    assert_eq!(sb.ok(&["run", "--", "sh", "-c", script]), expected);

    // and once more around
    sb.ok(&["encrypt"]);
    assert_eq!(sb.ok(&["run", "--", "sh", "-c", script]), expected);
    sb.ok(&["decrypt"]);
    assert_eq!(sb.ok(&["run", "--", "sh", "-c", script]), expected);
}

#[test]
fn dollar_literals_encrypted_before_templates_stay_literal() {
    // review §2.2: a ciphertext without the template marker (every ciphertext made before
    // templates existed, `set`, ...) is a literal, its `$` are never expanded
    let sb = Sandbox::new();
    sb.ok(&["init"]);
    sb.ok(&["set", "DB_PASSWORD", "pa$$word"]);
    sb.ok(&["set", "API_TOKEN", "$HOME/bin"]);
    let script = r#"printf '%s|%s' "$DB_PASSWORD" "$API_TOKEN""#;
    assert_eq!(
        sb.ok(&["run", "--", "sh", "-c", script]),
        "pa$$word|$HOME/bin"
    );
    sb.ok(&["decrypt"]);
    let decrypted = sb.read(".env");
    assert!(
        decrypted.contains("DB_PASSWORD=\"pa\\$\\$word\""),
        "{decrypted}"
    );
    assert!(
        decrypted.contains("API_TOKEN=\"\\$HOME/bin\""),
        "{decrypted}"
    );
    assert_eq!(
        sb.ok(&["run", "--", "sh", "-c", script]),
        "pa$$word|$HOME/bin"
    );
}

#[test]
fn rotate_and_sync_keep_references_in_encrypted_values() {
    // review §2.2: re-encrypting a template keeps it a template
    let sb = Sandbox::new();
    sb.ok(&["init"]);
    sb.write(
        ".env",
        &format!(
            "{}BASE_DIR=/opt\nAPI_TOKEN=${{BASE_DIR}}/t\n",
            sb.read(".env")
        ),
    );
    sb.ok(&["encrypt"]);
    sb.ok(&["rotate"]);
    let script = r#"printf %s "$API_TOKEN""#;
    assert_eq!(sb.ok(&["run", "--", "sh", "-c", script]), "/opt/t");
    sb.ok(&["sync", ".env", ".env.copy"]);
    assert_eq!(
        sb.ok(&["run", "-f", ".env.copy", "--", "sh", "-c", script]),
        "/opt/t"
    );
}

#[test]
fn profile_with_dash_keeps_env_keys_readable() {
    // review §1.2: `.env.dev-us` used to write `DOTENV_PRIVATE_KEY_DEV-US`, which broke every key after it
    let sb = Sandbox::new();
    sb.write(".env.keys", "");
    sb.write(".env.dev-us", "API_TOKEN=us-token\n");
    sb.ok(&["encrypt", "-f", ".env.dev-us"]);
    sb.write(".env", "API_TOKEN=default-token\n");
    sb.ok(&["encrypt"]);
    assert_eq!(
        private_key_names(&sb.read(".env.keys")),
        ["DOTENV_PRIVATE_KEY_DEV_US", "DOTENV_PRIVATE_KEY"]
    );
    assert!(sb.read(".env.dev-us").contains("DOTENV_PUBLIC_KEY_DEV_US="));
    assert_eq!(
        sb.ok(&["get", "-f", ".env.dev-us", "API_TOKEN"]).trim(),
        r#"API_TOKEN="us-token""#
    );
    assert_eq!(
        sb.ok(&["get", "API_TOKEN"]).trim(),
        r#"API_TOKEN="default-token""#
    );
    assert_eq!(
        sb.ok(&["-p", "dev-us", "get", "API_TOKEN"]).trim(),
        r#"API_TOKEN="us-token""#
    );
}

#[test]
fn private_key_write_is_rolled_back_when_it_cannot_be_read_back() {
    // review §1.2: an unterminated quote would swallow an appended key. Since review §2.9 the
    // broken .env.keys is reported before anything is written (the rollback stays as a fallback)
    let sb = Sandbox::new();
    sb.write(".env.keys", "BROKEN=\"abc\n");
    sb.write(".env", "API_TOKEN=abc\n");
    let output = sb.run(&["encrypt"]);
    assert_eq!(output.status.code(), Some(1), "{}", stdout(&output));
    assert!(
        stderr(&output).contains("failed to parse") && stderr(&output).contains("`BROKEN`"),
        "{}",
        stderr(&output)
    );
    assert!(!stderr(&output).contains("panicked"), "{}", stderr(&output));
    assert_eq!(sb.read(".env.keys"), "BROKEN=\"abc\n");
    assert_eq!(sb.read(".env"), "API_TOKEN=abc\n");
}

#[test]
fn init_and_sync_write_private_key_next_to_env_file() {
    // review §3.3: the private key goes to the .env.keys of the env file's directory, not the cwd
    let sb = Sandbox::new();
    sb.write(".env.keys", "");
    sb.write("sub/.env.keys", "");
    sb.write("b/.env.keys", "");
    sb.ok(&["init", "-f", "sub/.env"]);
    assert_eq!(
        sb.read(".env.keys"),
        "",
        "cwd .env.keys must stay untouched"
    );
    assert_eq!(
        private_key_names(&sb.read("sub/.env.keys")),
        ["DOTENV_PRIVATE_KEY"]
    );
    // a second init in the cwd gets its own key pair, no conflict with sub/
    sb.ok(&["init"]);
    assert_eq!(
        private_key_names(&sb.read(".env.keys")),
        ["DOTENV_PRIVATE_KEY"]
    );
    assert_ne!(
        raw_value(&sb.read(".env"), "DOTENV_PUBLIC_KEY"),
        raw_value(&sb.read("sub/.env"), "DOTENV_PUBLIC_KEY")
    );
    // init again on sub/.env: refused, the message names the real file
    let output = sb.run(&["init", "-f", "sub/.env"]);
    let all = format!("{}{}", stdout(&output), stderr(&output));
    assert!(all.contains("sub/.env"), "{all}");

    sb.ok(&["set", "-f", "sub/.env", "API_TOKEN", "sub-secret"]);
    assert_eq!(
        sb.ok(&["get", "-f", "sub/.env", "API_TOKEN"]).trim(),
        r#"API_TOKEN="sub-secret""#
    );

    sb.ok(&["sync", "sub/.env", "b/.env.prod"]);
    assert_eq!(
        private_key_names(&sb.read("b/.env.keys")),
        ["DOTENV_PRIVATE_KEY_PROD"]
    );
    assert_eq!(
        private_key_names(&sb.read(".env.keys")),
        ["DOTENV_PRIVATE_KEY"]
    );
    assert_eq!(
        sb.ok(&["get", "-f", "b/.env.prod", "API_TOKEN"]).trim(),
        r#"API_TOKEN="sub-secret""#
    );
}

#[test]
fn init_without_local_env_keys_in_target_dir_uses_global_store() {
    // review §3.3: no .env.keys next to the target: the global store, never a new sub/.env.keys
    let sb = Sandbox::new();
    sb.write(".env.keys", "");
    sb.ok(&["init", "-f", "c/.env"]);
    assert!(!sb.path("c/.env.keys").exists());
    assert_eq!(sb.read(".env.keys"), "");
    let store = fs::read_to_string(sb.dotenvx_dir().join(".env.keys.json")).unwrap();
    let public_key = raw_value(&sb.read("c/.env"), "DOTENV_PUBLIC_KEY").unwrap();
    assert!(store.contains(&public_key), "{store}");
    sb.ok(&["set", "-f", "c/.env", "API_TOKEN", "c-secret"]);
    assert_eq!(
        sb.ok(&["get", "-f", "c/.env", "API_TOKEN"]).trim(),
        r#"API_TOKEN="c-secret""#
    );
}

#[test]
fn properties_file_names_without_application_prefix_have_no_profile() {
    // review §3.5: `my-app.properties` has no profile, `application-dev-us.properties` has `dev-us`
    let sb = Sandbox::new();
    sb.write(".env.keys", "");
    sb.write("my-app.properties", "db.password=one\n");
    sb.ok(&["encrypt", "-f", "my-app.properties"]);
    assert_eq!(
        private_key_names(&sb.read(".env.keys")),
        ["DOTENV_PRIVATE_KEY"]
    );
    assert!(sb.read("my-app.properties").contains("dotenv.public.key="));

    sb.write("application-dev-us.properties", "db.password=two\n");
    sb.ok(&["encrypt", "-f", "application-dev-us.properties"]);
    assert_eq!(
        private_key_names(&sb.read(".env.keys")),
        ["DOTENV_PRIVATE_KEY", "DOTENV_PRIVATE_KEY_DEV_US"]
    );
    // `DOTENV_PUBLIC_KEY_DEV_US` spelled the properties way
    let content = sb.read("application-dev-us.properties");
    assert!(content.contains("dotenv.public.key.dev.us="), "{content}");
    let out = sb.ok(&["get", "-f", "application-dev-us.properties", "db.password"]);
    assert!(out.contains("two"), "{out}");
    let out = sb.ok(&["get", "-f", "my-app.properties", "db.password"]);
    assert!(out.contains("one"), "{out}");
}

#[test]
fn encrypt_sign_unchanged_file_adds_public_key_header() {
    // review §3.10: nothing to encrypt and no public key yet: `--sign` must add the header first
    let sb = Sandbox::new();
    sb.write("application.properties", "app.name: demo\n");
    let out = sb.ok(&[
        "encrypt",
        "-f",
        "application.properties",
        "--stdout",
        "--sign",
    ]);
    assert!(out.contains("dotenv.public.key"), "{out}");
    assert!(out.contains("# sign: "), "{out}");
    assert_eq!(sb.read("application.properties"), "app.name: demo\n");

    sb.ok(&["encrypt", "-f", "application.properties", "--sign"]);
    let content = sb.read("application.properties");
    assert!(content.contains("dotenv.public.key"), "{content}");
    assert!(content.contains("# sign: "), "{content}");
    assert!(content.ends_with('\n'), "{content:?}");
    assert!(content.contains("app.name: demo"), "{content}");
    assert!(
        sb.ok(&["verify", "-f", "application.properties"])
            .contains("is valid")
    );
    let out = sb.ok(&["decrypt", "-f", "application.properties", "--verify"]);
    assert!(out.contains("signature is valid"), "{out}");

    // the same for a dotenv file with plain values only
    sb.write(".env", "PORT=8080\n");
    sb.ok(&["encrypt", "--sign"]);
    assert!(raw_value(&sb.read(".env"), "DOTENV_PUBLIC_KEY").is_some());
    assert!(sb.ok(&["verify"]).contains("is valid"));
}

#[test]
fn decrypt_verify_parses_properties_files() {
    // review §3.11: `key: value` lines of .properties used to be ignored by decrypt --verify
    let sb = Sandbox::new();
    sb.write(
        "application.properties",
        "app.name: demo\nserver.port = 8080\ndb.password=secret\n",
    );
    sb.ok(&["encrypt", "-f", "application.properties", "--sign"]);
    let out = sb.ok(&["decrypt", "-f", "application.properties", "--verify"]);
    assert!(out.contains("signature is valid"), "{out}");
    let json = parse_json(&sb.ok(&[
        "decrypt",
        "-f",
        "application.properties",
        "--stdout",
        "--format",
        "json",
    ]));
    assert_eq!(json["app.name"], "demo");
    assert_eq!(json["server.port"], "8080");
    assert_eq!(json["db.password"], "secret");
}

#[test]
fn ls_reports_signature_and_skips_unparsable_files() {
    // review §3.11: parse errors are no longer swallowed by ls
    let sb = Sandbox::new();
    sb.ok(&["set", "API_TOKEN", "abc"]);
    sb.ok(&["encrypt", "--sign"]);
    sb.write(".env.broken", "A=\"unterminated\n");
    let output = sb.run(&["ls"]);
    assert!(output.status.success(), "{}", stderr(&output));
    let out = stdout(&output);
    let row = out
        .lines()
        .find(|line| line.contains("| .env "))
        .unwrap_or_else(|| panic!("{out}"));
    let cells: Vec<&str> = row.split('|').map(str::trim).collect();
    // | Path | UUID | Entries | Public Key | Signed | Verified |
    assert_eq!(cells[3], "1", "{row}");
    assert_eq!(cells[5], "Yes", "{row}");
    assert_eq!(cells[6], "Yes", "{row}");
    assert!(!out.contains(".env.broken"), "{out}");
    assert!(
        stderr(&output).contains(".env.broken"),
        "{}",
        stderr(&output)
    );
}

#[test]
fn set_keeps_crlf_line_endings() {
    // review §3.7: `set` used to turn CRLF into LF and drop the trailing newline
    let sb = Sandbox::new();
    sb.write(".env", "A=1\r\nB=2\r\nC=3\r\n");
    sb.ok(&["set", "--plain", "B", "two"]);
    let content = sb.read(".env");
    assert!(content.contains("A=1\r\n"), "{content:?}");
    assert!(content.contains("C=3\r\n"), "{content:?}");
    assert!(
        content.contains("B=\"two\"\r\n") || content.contains("B=two\r\n"),
        "{content:?}"
    );
    assert!(!content.contains("B=2"), "{content:?}");

    // no trailing newline on the last entry: it is replaced in place, not joined with the next
    // line. `update_env_file` then ends the file with a single `\n`.
    sb.ok(&["init", "-f", ".env.nl"]);
    let nl = sb.read(".env.nl");
    sb.write(".env.nl", &format!("{nl}X=1"));
    sb.ok(&["set", "-f", ".env.nl", "--plain", "X", "2"]);
    let content = sb.read(".env.nl");
    assert_eq!(content, format!("{nl}X=\"2\"\n"));
}

#[test]
fn set_and_sync_append_new_keys_with_crlf() {
    // review §3.7: lines added to a CRLF file used to end with `\n`, mixing line endings
    let only_crlf = |content: &str| {
        content.matches('\n').count() == content.matches("\r\n").count()
            && content.ends_with("\r\n")
    };
    let sb = Sandbox::new();
    sb.ok(&["init"]);
    let header = sb.read(".env").replace('\n', "\r\n");
    for (file, body) in [(".env", "A=1\r\n"), (".env.nl", "A=1")] {
        sb.write(file, &format!("{header}{body}"));
        sb.ok(&["set", "-f", file, "--plain", "NEW_KEY", "v"]);
        let content = sb.read(file);
        assert!(only_crlf(&content), "{file}: {content:?}");
        assert!(
            content.ends_with("A=1\r\nNEW_KEY=\"v\"\r\n"),
            "{file}: {content:?}"
        );
    }

    sb.ok(&["set", "--plain", "SYNC_ONE", "1"]);
    sb.ok(&["set", "--plain", "SYNC_TWO", "2"]);
    for body in ["A=1\r\n", "A=1"] {
        sb.ok(&["init", "-f", ".env.test"]);
        let target_header = sb.read(".env.test").replace('\n', "\r\n");
        sb.write(".env.test", &format!("{target_header}{body}"));
        sb.ok(&["sync", ".env", ".env.test"]);
        let content = sb.read(".env.test");
        assert!(only_crlf(&content), "{content:?}");
        assert!(content.contains("A=1\r\nNEW_KEY="), "{content:?}");
        assert!(
            content.contains("SYNC_ONE=\"1\"\r\nSYNC_TWO=\"2\"\r\n"),
            "{content:?}"
        );
        std::fs::remove_file(sb.path(".env.test")).unwrap();
    }
}

#[test]
fn run_in_spring_project_without_env_file() {
    // review §2.3: run must not parse an auto-detected .properties file as a dotenv file
    let sb = Sandbox::new();
    sb.write("application.properties", "server.port: 8080\n");
    let output = sb.run(&["run", "--", "true"]);
    assert!(output.status.success(), "{}", stderr(&output));

    // Spring Boot layout: src/main/resources/application.properties, detected via pom.xml
    let sb = Sandbox::new();
    sb.write(
        "pom.xml",
        "<project><parent><groupId>org.springframework.boot</groupId></parent></project>\n",
    );
    fs::create_dir_all(sb.path("src/main/resources")).unwrap();
    sb.write(
        "src/main/resources/application.properties",
        "server.port: 8080\n",
    );
    let output = sb.run(&["run", "--", "true"]);
    assert!(output.status.success(), "{}", stderr(&output));

    // a .env next to application.properties is still loaded
    sb.write(".env", "API_TOKEN=from-env\n");
    let output = sb.run(&["run", "--", "sh", "-c", "printf %s \"$API_TOKEN\""]);
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(stdout(&output), "from-env");

    // -p prod: application-prod.properties is not a substitute for .env.prod
    let sb = Sandbox::new();
    sb.write("application-prod.properties", "server.port: 8080\n");
    let output = sb.run(&["-p", "prod", "run", "--", "true"]);
    assert!(!output.status.success());
    assert!(stderr(&output).contains(".env.prod"), "{}", stderr(&output));

    // -f application.properties: a clear error instead of a dotenv parse error
    let output = sb.run(&["run", "-f", "application-prod.properties", "--", "true"]);
    assert!(!output.status.success());
    assert!(
        stderr(&output).contains("run only loads .env files"),
        "{}",
        stderr(&output)
    );
}

#[test]
fn run_falls_back_to_env_when_inferred_profile_file_is_missing() {
    let sb = Sandbox::new();
    sb.ok(&["set", "API_TOKEN", "default-token"]);
    let output = sb
        .command(["run", "--", "sh", "-c", "printf %s \"$API_TOKEN\""])
        .env("NODE_ENV", "production")
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(stdout(&output), "default-token");

    // `set` must not create .env.development just because NODE_ENV is set
    let output = sb
        .command(["set", "--plain", "FOO", "bar"])
        .env("NODE_ENV", "development")
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(!sb.path(".env.development").exists());
    assert!(sb.read(".env").contains("FOO="));
}

/// review §1.2: `NODE_ENV=development` without `.env.development` must encrypt `.env`, not create
/// `.env.development` and a new key pair
#[test]
fn encrypt_ignores_inferred_profile_without_its_file() {
    let sb = Sandbox::new();
    sb.write(".env", "API_TOKEN=secret\n");
    let output = sb
        .command(["encrypt"])
        .env("NODE_ENV", "development")
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(!sb.path(".env.development").exists());
    let env = sb.read(".env");
    assert!(env.contains("DOTENV_PUBLIC_KEY="), "{env}");
    assert!(env.contains("API_TOKEN=\"encrypted:"), "{env}");
    let keys = sb.read(".env.keys");
    assert!(!keys.contains("DOTENV_PRIVATE_KEY_DEVELOPMENT"), "{keys}");
}

#[test]
fn set_and_get_ignore_inferred_profile_without_its_file() {
    let sb = Sandbox::new();
    let output = sb
        .command(["set", "API_TOKEN", "abc"])
        .env("APP_ENV", "staging")
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(!sb.path(".env.staging").exists());
    assert!(sb.read(".env").contains("API_TOKEN=\"encrypted:"));

    let output = sb
        .command(["get", "API_TOKEN"])
        .env("NODE_ENV", "development")
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(stdout(&output).trim(), r#"API_TOKEN="abc""#);
}

/// an inferred profile whose file exists is still used
#[test]
fn inferred_profile_is_used_when_its_file_exists() {
    let sb = Sandbox::new();
    sb.ok(&["set", "API_TOKEN", "default-token"]);
    sb.ok(&["-p", "production", "set", "API_TOKEN", "prod-token"]);
    let output = sb
        .command(["get", "API_TOKEN"])
        .env("NODE_ENV", "production")
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(stdout(&output).trim(), r#"API_TOKEN="prod-token""#);

    let output = sb
        .command(["set", "--plain", "FOO", "bar"])
        .env("NODE_ENV", "production")
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(sb.read(".env.production").contains("FOO="));
    assert!(!sb.read(".env").contains("FOO="));

    // an explicit -p still creates the profile file
    sb.ok(&["-p", "qa", "set", "--plain", "BAR", "baz"]);
    assert!(sb.path(".env.qa").exists());
}

// ---------------------------------------------------------------------------------------------
// Known bugs of review.md that are not fixed yet: remove the `#[ignore]` once they are.
// ---------------------------------------------------------------------------------------------

#[test]
fn rotate_keeps_env_file_permissions() {
    use std::os::unix::fs::PermissionsExt;
    let sb = Sandbox::new();
    sb.write(".env.keys", "");
    sb.ok(&["set", "API_TOKEN", "abc"]);
    fs::set_permissions(sb.path(".env"), fs::Permissions::from_mode(0o644)).unwrap();
    sb.ok(&["rotate"]);
    let mode = fs::metadata(sb.path(".env")).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o644);
    assert_eq!(sb.ok(&["get", "API_TOKEN"]).trim(), r#"API_TOKEN="abc""#);
}

#[test]
fn doctor_fix_keeps_env_file_permissions() {
    use std::os::unix::fs::PermissionsExt;
    let sb = Sandbox::new();
    sb.ok(&["init"]);
    let public_key = raw_value(&sb.read(".env"), "DOTENV_PUBLIC_KEY").unwrap();
    // no front matter, so `doctor --fix` rewrites the file
    sb.write(
        ".env",
        &format!("DOTENV_PUBLIC_KEY=\"{public_key}\"\nFOO=bar\n"),
    );
    fs::set_permissions(sb.path(".env"), fs::Permissions::from_mode(0o644)).unwrap();
    let output = sb.run(&["doctor", "--fix"]);
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(sb.read(".env").starts_with("# ---\n# uuid: "));
    let mode = fs::metadata(sb.path(".env")).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o644);
}

/// Run with a timeout: `None` if the command was still running after `secs` (it is killed).
fn run_with_timeout(sb: &Sandbox, args: &[&str], secs: u64) -> Option<Output> {
    let mut child = sb
        .command(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(secs);
    while std::time::Instant::now() < deadline {
        if child.try_wait().unwrap().is_some() {
            return Some(child.wait_with_output().unwrap());
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    let _ = child.kill();
    let _ = child.wait();
    None
}

#[test]
fn env_directory_does_not_hang() {
    let sb = Sandbox::new();
    fs::create_dir_all(sb.path(".env")).unwrap();
    sb.write("app.env", "A=1\n");
    for args in [
        &["get", "A", "-f", "app.env"][..],
        &["set", "--plain", "B", "2", "-f", "app.env"],
        &["encrypt", "-f", "app.env"],
    ] {
        let output = run_with_timeout(&sb, args, 10)
            .unwrap_or_else(|| panic!("dotenvx {args:?} hangs when .env is a directory"));
        assert!(output.status.success(), "{args:?}: {}", stderr(&output));
    }
}

#[test]
fn parse_errors_are_reported_instead_of_hiding_keys() {
    // review §2.9: an unclosed quote swallows the rest of the file, the keys after it must not
    // be reported as missing, and the error must not echo the swallowed text
    let sb = Sandbox::new();
    sb.write(".env", "A=1\nB=\"secret-value\nC=3\n");
    let output = sb.run(&["get", "C"]);
    let err = stderr(&output);
    assert_eq!(output.status.code(), Some(1), "{err}");
    assert!(err.contains("failed to parse .env"), "{err}");
    assert!(
        err.contains("`B`") && err.contains("unclosed quote"),
        "{err}"
    );
    assert!(!err.contains("not found"), "{err}");
    assert!(!err.contains("secret-value"), "{err}");

    // a bad line in `.env.keys` must not make `set` generate a new key pair
    sb.write(".env", "A=1\n");
    let keys = "X=\"bad\nDOTENV_PRIVATE_KEY=9b3f2e3c6a1d4f5e8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c3d2e1f0a9b8c7d6e5f\n";
    sb.write(".env.keys", keys);
    let output = sb.run(&["set", "K", "v"]);
    let err = stderr(&output);
    assert_eq!(output.status.code(), Some(1), "{err}");
    assert!(
        err.contains("failed to parse") && err.contains(".env.keys"),
        "{err}"
    );
    assert!(!err.contains("9b3f2e3c"), "{err}");
    assert_eq!(sb.read(".env.keys"), keys);
    assert_eq!(sb.read(".env"), "A=1\n");
}

#[test]
fn del_and_set_skip_continuation_lines_of_other_entries() {
    let sb = Sandbox::new();
    let content = "MSG=\"hello\nKEY=inside\"\nKEY=real\nB=1\n";
    sb.write(".env", content);
    sb.ok(&["del", "KEY"]);
    assert_eq!(sb.read(".env"), "MSG=\"hello\nKEY=inside\"\nB=1\n");

    sb.write(".env", content);
    sb.ok(&["set", "--plain", "KEY", "new"]);
    // `set` adds the public key header, the body must be intact
    let updated = sb.read(".env");
    assert!(
        updated.ends_with("\nMSG=\"hello\nKEY=inside\"\nKEY=\"new\"\nB=1\n"),
        "{updated}"
    );

    // `.properties`: `key=inside` is the continuation of `msg`
    let content = "msg=hello \\\nkey=inside\nkey=real\nb=1\n";
    sb.write("application.properties", content);
    sb.ok(&["del", "key", "-f", "application.properties"]);
    assert_eq!(
        sb.read("application.properties"),
        "msg=hello \\\nkey=inside\nb=1\n"
    );
}

/// `DOTENV_PUBLIC_KEY` contains `key`: `set` used to encrypt it as a sensitive value, and every later
/// write failed with `Invalid character 'n' at position 1`
#[test]
fn set_keeps_public_key_in_plaintext() {
    let pk = public_key_of(&"11".repeat(32));
    let sb = Sandbox::new();
    sb.write(".env", "A=1\n");
    sb.ok(&["set", "API_KEY", "one"]);
    let own_pk = raw_value(&sb.read(".env"), "DOTENV_PUBLIC_KEY").unwrap();
    let before = sb.read(".env");
    // surrounding spaces and upper-case hex are normalized
    let typed = format!(" {} ", own_pk.to_uppercase());
    for args in [
        &["set", "DOTENV_PUBLIC_KEY", &own_pk][..],
        &["set", "DOTENV_PUBLIC_KEY", &typed],
        &["set", "--encrypt", "DOTENV_PUBLIC_KEY", &own_pk],
    ] {
        sb.ok(args);
        assert_eq!(sb.read(".env"), before, "{args:?}");
    }
    sb.ok(&["set", "OTHER_KEY", "two"]);
    assert!(sb.ok(&["get", "API_KEY"]).contains("one"));
    assert!(sb.ok(&["get", "OTHER_KEY"]).contains("two"));

    // the key of another profile does not replace the file's own key
    sb.ok(&["set", "DOTENV_PUBLIC_KEY_PROD", &pk]);
    let content = sb.read(".env");
    assert_eq!(raw_value(&content, "DOTENV_PUBLIC_KEY"), Some(own_pk));
    assert_eq!(
        raw_value(&content, "DOTENV_PUBLIC_KEY_PROD"),
        Some(pk.clone())
    );

    // a public key that an older version encrypted can be set again
    sb.write(
        ".env",
        "DOTENV_PUBLIC_KEY=\"encrypted:BAHJsqOdqO0z\"\nA=1\n",
    );
    sb.ok(&["set", "DOTENV_PUBLIC_KEY", &pk]);
    assert_eq!(
        sb.read(".env"),
        format!("DOTENV_PUBLIC_KEY=\"{pk}\"\nA=1\n")
    );

    let out = sb.ok(&["set", "--stdout", "DOTENV_PUBLIC_KEY", &pk]);
    assert_eq!(out, format!("export DOTENV_PUBLIC_KEY='{pk}'\n"));
}

/// The public key being set is the file's key: no other key pair is generated for the file
#[test]
fn set_public_key_does_not_generate_key_pair() {
    let pk = public_key_of(&"11".repeat(32));
    for (file, content, key) in [
        (".env", None, "DOTENV_PUBLIC_KEY"),
        (".env", Some("A=1\n"), "DOTENV_PUBLIC_KEY"),
        (".env.prod", None, "DOTENV_PUBLIC_KEY_PROD"),
        ("application.properties", Some("a=1\n"), "dotenv.public.key"),
    ] {
        let sb = Sandbox::new();
        if let Some(content) = content {
            sb.write(file, content);
        }
        sb.ok(&["set", "-f", file, key, &pk]);
        let text = sb.read(file);
        assert_eq!(raw_value(&text, key), Some(pk.clone()), "{file}: {text}");
        assert_eq!(text.matches(key).count(), 1, "{file}: {text}");
        assert!(!sb.path(".env.keys").exists(), "{file}");
        // later values are encrypted with that key
        sb.ok(&["set", "-f", file, "api_token", "x"]);
        assert!(sb.read(file).contains("encrypted:"), "{file}");
        assert!(!sb.path(".env.keys").exists(), "{file}");
    }
}

#[test]
fn set_rejects_invalid_public_key() {
    let private_key = "11".repeat(32);
    // no curve point has this x coordinate
    let not_a_point = format!("02{}", "ff".repeat(32));
    let sb = Sandbox::new();
    sb.write(".env", "A=1\n");
    for value in ["nonsense", &private_key, &not_a_point] {
        for args in [
            &["set", "DOTENV_PUBLIC_KEY", value][..],
            &["set", "--plain", "DOTENV_PUBLIC_KEY", value],
            &["set", "--stdout", "DOTENV_PUBLIC_KEY", value],
        ] {
            let output = sb.run(args);
            let err = stderr(&output);
            assert_eq!(output.status.code(), Some(1), "{args:?}: {err}");
            assert!(err.contains("not a valid public key"), "{args:?}: {err}");
            // it may be a private key pasted by mistake
            assert!(!err.contains(value), "{args:?}: {err}");
            assert_eq!(sb.read(".env"), "A=1\n");
            assert!(!sb.path(".env.keys").exists());
        }
    }
}

/// `encrypt -f .env.keys` encrypted the private key with its own public key, and it was lost unless the
/// global key store had a copy: no command that encrypts accepts a `.env.keys`
#[test]
fn env_keys_file_is_never_encrypted() {
    let (sk, other) = ("11".repeat(32), "22".repeat(32));
    // CRLF, a comment and no final newline: the file must stay the same byte for byte
    let keys = format!("# my keys\r\nDOTENV_PRIVATE_KEY=\"{sk}\"\r\nOTHER_TOKEN=abc");
    let cases: [&[&str]; 13] = [
        &["encrypt", "-f", ".env.keys"],
        &["encrypt", "-f", "./sub/.env.keys"],
        &["encrypt", "-f", ".env.keys", "--stdout"],
        &["encrypt", "-f", ".env.keys", "--sign"],
        &["encrypt", "-f", ".env.keys", "--keys", "OTHER*"],
        // the profile `keys` maps to the same file
        &["-p", "keys", "encrypt"],
        &["set", "-f", ".env.keys", "DOTENV_PRIVATE_KEY_PROD", &other],
        &["set", "-f", ".env.keys", "--plain", "HOST", "localhost"],
        &["set", "-f", ".env.keys", "--stdout", "HOST", "localhost"],
        &["rotate", "-f", ".env.keys"],
        &["sync", ".env.b", ".env.keys"],
        &["sync", ".env.keys", ".env.b"],
        &["sync", ".env.keys", ".env.new"],
    ];
    for args in cases {
        let sb = Sandbox::new();
        sb.write(".env.keys", &keys);
        sb.write("sub/.env.keys", &keys);
        sb.write(".env.b", "B=1\n");
        let output = sb.run(args);
        let err = stderr(&output);
        assert_eq!(output.status.code(), Some(1), "{args:?}: {err}");
        assert!(err.contains("holds private keys"), "{args:?}: {err}");
        assert!(stdout(&output).is_empty(), "{args:?}: {output:?}");
        assert_eq!(sb.read(".env.keys"), keys, "{args:?}");
        assert_eq!(sb.read("sub/.env.keys"), keys, "{args:?}");
        assert_eq!(sb.read(".env.b"), "B=1\n", "{args:?}");
        assert!(!sb.path(".env.new").exists(), "{args:?}");
        assert!(!sb.dotenvx_dir().exists(), "{args:?}");
    }

    // a missing `.env.keys` is not created as an env file with a public key
    let sb = Sandbox::new();
    for args in [
        &["encrypt", "-f", ".env.keys"][..],
        &["set", "-f", ".env.keys", "A", "1"],
    ] {
        assert_eq!(sb.run(args).status.code(), Some(1), "{args:?}");
        assert!(!sb.path(".env.keys").exists(), "{args:?}");
    }
}

/// A `.env.keys` that an older version encrypted can be decrypted while the global key store has the key
#[test]
fn encrypted_env_keys_file_is_recovered_by_decrypt() {
    let sb = Sandbox::new();
    sb.ok(&["set", "API_TOKEN", "abc"]);
    let sk = raw_value(&sb.read(".env.keys"), "DOTENV_PRIVATE_KEY").unwrap();
    // what the older version wrote: the private key encrypted with its own public key
    sb.ok(&["set", "API_TOKEN", &sk]);
    let encrypted = sb.read(".env").replace("API_TOKEN", "DOTENV_PRIVATE_KEY");
    assert!(!encrypted.contains(&sk), "{encrypted}");
    sb.write(".env.keys", &encrypted);
    sb.ok(&["decrypt", "-f", ".env.keys"]);
    assert_eq!(
        raw_value(&sb.read(".env.keys"), "DOTENV_PRIVATE_KEY"),
        Some(sk)
    );
}

#[test]
fn encrypt_keeps_private_keys_in_plaintext() {
    let sk = "22".repeat(32);
    for (file, private_key, token) in [
        (".env", "DOTENV_PRIVATE_KEY_PROD", "API_TOKEN"),
        (".env.keys.bak", "DOTENV_PRIVATE_KEY", "API_TOKEN"),
        (
            "application.properties",
            "dotenv.private.key.prod",
            "api.token",
        ),
    ] {
        for keys in [&[][..], &["--keys", "*"]] {
            let sb = Sandbox::new();
            sb.write(file, &format!("{token}=abc\n{private_key}={sk}\n"));
            let output = sb.run(&[&["encrypt", "-f", file], keys].concat());
            let err = stderr(&output);
            assert!(output.status.success(), "{file}: {err}");
            let content = sb.read(file);
            assert!(
                content.contains(&format!("\n{private_key}={sk}\n")),
                "{file}: {content}"
            );
            assert!(!content.contains("=abc"), "{file}: {content}");
            // it is not protected, so the user is told, without printing it
            assert!(err.contains("Warning"), "{file}: {err}");
            assert!(err.contains(private_key), "{file}: {err}");
            assert!(!err.contains(&sk), "{file}: {err}");
        }
    }
    // no warning without a private key
    let sb = Sandbox::new();
    sb.write(".env", "API_TOKEN=abc\n");
    let output = sb.run(&["encrypt"]);
    assert!(!stderr(&output).contains("Warning"), "{output:?}");
}

/// A private key is not encrypted, and only written in plaintext to an env file on request
#[test]
fn set_refuses_private_keys_unless_plain() {
    let sk = "22".repeat(32);
    let original = "A=1\n";
    for (file, key) in [
        (".env", "DOTENV_PRIVATE_KEY"),
        (".env", "DOTENV_PRIVATE_KEY_PROD"),
        // normalized to `DOTENV_PRIVATE_KEY_PROD`
        (".env", "dotenv.private-key.prod"),
        ("application.properties", "dotenv.private.key.prod"),
    ] {
        let sb = Sandbox::new();
        sb.write(file, original);
        for flags in [&[][..], &["--encrypt"], &["--stdout"]] {
            let args = [&["set", "-f", file], flags, &[key, &sk]].concat();
            let output = sb.run(&args);
            let err = stderr(&output);
            assert_eq!(output.status.code(), Some(1), "{args:?}: {err}");
            assert!(err.contains("is a private key"), "{args:?}: {err}");
            assert!(!err.contains(&sk), "{args:?}: {err}");
            assert_eq!(sb.read(file), original, "{args:?}");
            assert!(!sb.path(".env.keys").exists(), "{args:?}");
        }
        sb.ok(&["set", "-f", file, "--plain", key, &sk]);
        let content = sb.read(file);
        assert!(content.contains(&sk), "{file} {key}: {content}");
        assert!(!content.contains("encrypted:"), "{file} {key}: {content}");
    }
}

/// `sync` neither encrypts a plaintext private key nor copies it to an env file that may be committed
#[test]
fn sync_does_not_copy_plaintext_private_keys() {
    let sk = "22".repeat(32);
    for target_exists in [false, true] {
        let sb = Sandbox::new();
        sb.write(
            ".env",
            &format!("API_TOKEN=abc\nDOTENV_PRIVATE_KEY_PROD={sk}\nHOST=localhost\n"),
        );
        if target_exists {
            sb.write(".env.test", "B=1\n");
            sb.ok(&["encrypt", "-f", ".env.test"]);
        }
        let output = sb.run(&["sync", ".env", ".env.test"]);
        let err = stderr(&output);
        assert!(output.status.success(), "{err}");
        assert!(err.contains("DOTENV_PRIVATE_KEY_PROD"), "{err}");
        assert!(!err.contains(&sk), "{err}");
        let content = sb.read(".env.test");
        assert!(!content.contains("DOTENV_PRIVATE_KEY"), "{content}");
        assert!(content.contains("HOST="), "{content}");
        assert!(content.contains("API_TOKEN=\"encrypted:"), "{content}");
    }

    // a value that is encrypted in the source stays encrypted
    for target_exists in [false, true] {
        let sb = Sandbox::new();
        sb.ok(&["set", "TOKEN", &sk]);
        let content = sb.read(".env").replace("TOKEN", "DOTENV_PRIVATE_KEY_PROD");
        sb.write(".env", &content);
        if target_exists {
            sb.write(".env.test", "B=1\n");
            sb.ok(&["encrypt", "-f", ".env.test"]);
        }
        sb.ok(&["sync", ".env", ".env.test"]);
        let content = sb.read(".env.test");
        assert!(
            content.contains("DOTENV_PRIVATE_KEY_PROD=\"encrypted:"),
            "{content}"
        );
        let value = sb.ok(&["get", "-f", ".env.test", "DOTENV_PRIVATE_KEY_PROD"]);
        assert!(value.contains(&sk), "{value}");
    }
}

#[test]
fn doctor_warns_about_private_keys_in_env_files() {
    let pk = public_key_of(&"11".repeat(32));
    let sk = "22".repeat(32);
    let sb = Sandbox::new();
    sb.write(
        ".env",
        &format!("DOTENV_PUBLIC_KEY=\"{pk}\"\nDOTENV_PRIVATE_KEY_PROD={sk}\n"),
    );
    let output = sb.run(&["doctor"]);
    let err = stderr(&output);
    assert!(output.status.success(), "{err}");
    assert!(
        err.contains("Private key 'DOTENV_PRIVATE_KEY_PROD'"),
        "{err}"
    );
    assert!(!err.contains(&sk), "{err}");
}

#[test]
fn encrypt_decrypt_keep_crlf_line_endings() {
    let sb = Sandbox::new();
    let only_crlf = |content: &str| {
        content.matches('\n').count() == content.matches("\r\n").count()
            && content.ends_with("\r\n")
    };
    sb.write(
        ".env",
        "# comment\r\nA=1\r\nB=\"two\r\nlines\"\r\nC_PLAIN=3\r\n",
    );
    sb.ok(&["encrypt"]);
    let encrypted = sb.read(".env");
    assert!(only_crlf(&encrypted), "{encrypted:?}");
    assert!(encrypted.contains("\r\nC_PLAIN=3\r\n"), "{encrypted:?}");
    sb.ok(&["decrypt"]);
    let decrypted = sb.read(".env");
    assert!(only_crlf(&decrypted), "{decrypted:?}");
    assert!(decrypted.contains("\r\nA=\"1\"\r\n"), "{decrypted:?}");
    // signing keeps CRLF too, and the signature stays valid
    sb.ok(&["encrypt", "--sign"]);
    let signed = sb.read(".env");
    assert!(only_crlf(&signed), "{signed:?}");
    sb.ok(&["verify"]);
    sb.ok(&["decrypt"]);
    let decrypted = sb.read(".env");
    assert!(only_crlf(&decrypted), "{decrypted:?}");
    sb.ok(&["verify"]);
    // the multi-line value of a CRLF file holds `\r\n`, and survives the round trip unchanged
    let json = sb.ok(&["get", "B", "--format", "json"]);
    assert!(json.contains(r#""two\r\nlines""#), "{json}");
}

#[test]
fn run_plain_file_mentioning_encrypted_needs_no_private_key() {
    let sb = Sandbox::new();
    sb.write(
        ".env",
        "# values are encrypted: later\nDOC_URL=https://x/encrypted:foo\nA=1\n",
    );
    let out = sb.ok(&[
        "run",
        "--",
        "sh",
        "-c",
        "printf '%s|%s' \"$A\" \"$DOC_URL\"",
    ]);
    assert_eq!(out, "1|https://x/encrypted:foo");
}

/// review §1.4: `dotenvx get | head -1` must not panic (or abort in release builds) when the
/// reader closes the pipe early; the process ends quietly by `SIGPIPE` like other unix tools.
#[test]
fn get_to_closed_pipe_does_not_panic() {
    use std::io::{BufRead, BufReader};
    use std::os::unix::process::ExitStatusExt;

    const SIGPIPE: i32 = 13;
    const SIGABRT: i32 = 6;
    let sandbox = Sandbox::new();
    // well over the 64 KiB pipe buffer, so dotenvx is still writing when the pipe closes
    let content: String = (0..10000).map(|i| format!("KEY_{i}=value_{i}\n")).collect();
    sandbox.write(".env", &content);
    for args in [vec!["get"], vec!["get", "--format", "csv"]] {
        let mut child = sandbox
            .command(&args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("failed to run dotenvx");
        let mut reader = BufReader::new(child.stdout.take().unwrap());
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        assert!(!line.is_empty(), "dotenvx {args:?} printed nothing");
        drop(reader);
        let output = child.wait_with_output().unwrap();
        let err = stderr(&output);
        assert!(
            !err.contains("panicked"),
            "dotenvx {args:?} panicked: {err}"
        );
        assert_ne!(
            output.status.signal(),
            Some(SIGABRT),
            "dotenvx {args:?} aborted"
        );
        assert!(
            output.status.success() || output.status.signal() == Some(SIGPIPE),
            "dotenvx {args:?} ended with {:?}: {err}",
            output.status
        );
    }
}

/// `encrypt`, `verify`, `rotate` and `sync` color their messages only when the other commands do:
/// they used to write ANSI codes to pipes and log files too, even with `NO_COLOR` or `--no-color`
#[test]
fn messages_are_not_colored_when_piped() {
    let sb = Sandbox::new();
    sb.write(".env", "API_KEY=abc\n");
    sb.write("tampered.env", "API_KEY=abc\n");
    sb.ok(&["encrypt", "--sign", "-f", "tampered.env"]);
    let tampered = sb.read("tampered.env") + "ADDED=1\n";
    sb.write("tampered.env", &tampered);
    // (arguments, exit code), every command runs twice: piped, then with forced colors
    let cases: [(&[&str], i32); 7] = [
        (&["encrypt", "--sign"], 0),
        (&["encrypt"], 0),
        (&["verify"], 0),
        (&["verify", "-f", "tampered.env"], 1),
        (&["rotate"], 0),
        (&["sync", ".env", ".env"], 0),
        (&["sync", "missing.env", ".env"], 1),
    ];
    for (args, code) in cases {
        let run = |force_color: bool| {
            let mut cmd = sb.command(args);
            cmd.env_remove("NO_COLOR").env_remove("CLICOLOR_FORCE");
            if force_color {
                cmd.env("CLICOLOR_FORCE", "1");
            }
            let output = cmd.output().unwrap();
            let all = format!("{}{}", stdout(&output), stderr(&output));
            assert_eq!(output.status.code(), Some(code), "{args:?}: {all}");
            all
        };
        let piped = run(false);
        assert!(!piped.trim().is_empty(), "{args:?} printed nothing");
        assert!(!piped.contains('\x1b'), "{args:?}: {piped:?}");
        // still colored on request
        let forced = run(true);
        assert!(forced.contains('\x1b'), "{args:?}: {forced:?}");
    }
}

/// review §3.7: `diff`/`doctor` in a deleted working directory print an error and exit with 1
/// instead of panicking on `current_dir().unwrap()`
#[cfg(target_os = "linux")]
#[test]
fn diff_and_doctor_in_deleted_cwd_exit_with_error() {
    use std::os::unix::ffi::OsStrExt;
    let sb = Sandbox::new();
    for args in [&["diff", "A"][..], &["doctor"]] {
        let gone = sb.path("gone");
        fs::create_dir_all(&gone).unwrap();
        let gone_c = std::ffi::CString::new(gone.as_os_str().as_bytes()).unwrap();
        let mut cmd = sb.command(args);
        cmd.current_dir(&gone);
        // remove the working directory in the child, after `chdir` and before `exec`
        // SAFETY: `rmdir` is async-signal-safe, `gone_c` is allocated before the fork
        unsafe {
            cmd.pre_exec(move || {
                libc::rmdir(gone_c.as_ptr());
                Ok(())
            });
        }
        let output = cmd.output().unwrap();
        let err = stderr(&output);
        assert_eq!(output.status.code(), Some(1), "{args:?}: {err}");
        assert!(!err.contains("panicked"), "{args:?}: {err}");
        assert!(
            err.contains("failed to read the current directory"),
            "{args:?}: {err}"
        );
    }
}
