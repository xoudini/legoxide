//! Shared test fixtures for the legoxide integration test binary.

use legoxide::{Account, AccountBuilder, X509Certificate};
use std::sync::LazyLock;

#[cfg(feature = "dns-01")]
pub mod dns;

/// The pebble test server URL.
pub static PEBBLE_URL: LazyLock<String> = LazyLock::new(|| {
    std::env::var("PEBBLE_URL").unwrap_or_else(|_| "https://localhost:14000/dir".to_string())
});

/// The challenge test server base URL.
pub static CHALLTESTSRV_URL: LazyLock<String> = LazyLock::new(|| {
    std::env::var("CHALLTESTSRV_URL").unwrap_or_else(|_| "http://localhost:8055".to_string())
});

/// The IP address that Pebble uses to reach the challenge server (internal Docker network).
pub const CHALLENGE_SERVER_IP: &str = "10.30.50.3";

/// A builder for an account at the local Pebble, whose certificate comes from Pebble's test CA.
pub fn builder() -> AccountBuilder {
    let pem = std::fs::read("pebble/data/pebble.minica.pem").expect("read Pebble's root");
    let roots = X509Certificate::from_pem_chain(&pem).expect("parse Pebble's root");

    Account::builder(&*PEBBLE_URL)
        .root_certificates(roots)
        .terms_of_service_agreed(true)
}

/// Create a new account on the server.
pub async fn account() -> Account {
    builder()
        .contacts(["mailto:test@user.com"])
        .create()
        .await
        .expect("create account")
}
