use std::collections::HashMap;
use std::env;
use totp_rs::{Algorithm, Secret, Totp};

/// the private key of `.env` is read from the repository's `.env.keys` (a test-only key pair)
#[test]
fn test_dotenv_load() {
    // Load the .env file, overriding a `HELLO` of the developer's shell
    dotenvx_rs::dotenvx::dotenv_override().unwrap();
    // Check if the environment variable is set
    assert_eq!(env::var("HELLO").unwrap(), "World");
}

/// the private key of `.env.example` is `DOTENV_PRIVATE_KEY_EXAMPLE` of the repository's `.env.keys`.
/// The iterator does not touch the process environment, so it can not race with `test_dotenv_load`.
#[test]
fn test_dotenv_load_example() {
    let items: HashMap<String, String> = dotenvx_rs::dotenvx::from_path_iter(".env.example")
        .unwrap()
        .into_iter()
        .collect();
    assert_eq!(items.get("HELLO").map(String::as_str), Some("World"));
}

#[test]
fn test_totp() {
    let totp_url = "otpauth://totp/Dotenvx:demo@example.com?secret=VZOQR7AGS6KWMOOKUWFLSTETI74BW4VT&issuer=Dotenvx";
    let totp = Totp::from_url(totp_url).unwrap();
    let code = totp.generate_current().to_string();
    assert_eq!(code.len(), 6);
    assert!(code.chars().all(|c| c.is_ascii_digit()));
    assert!(totp.check_current(&code).is_some());
}

#[test]
fn test_generate_secret() {
    let totp = totp_rs::Builder::new()
        .with_algorithm(Algorithm::SHA1)
        .with_digits(6)
        .with_skew(1)
        .with_step_duration(30)
        .with_secret(Secret::default().as_bytes())
        .with_account_name("john@example.com".to_string())
        .build()
        .unwrap();
    let url = totp.to_url().unwrap();
    assert!(url.starts_with("otpauth://totp/"), "{url}");
    assert!(
        url.contains("john%40example.com") || url.contains("john@example.com"),
        "{url}"
    );
}
