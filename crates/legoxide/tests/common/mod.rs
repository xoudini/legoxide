//! What the tests of both crates need to talk to the local Pebble.

use legoxide::{Account, AccountBuilder, Certificate, X509Certificate};
use std::{env, fs, sync::LazyLock};

static PEBBLE_URL: LazyLock<String> = LazyLock::new(|| {
    env::var("PEBBLE_URL").unwrap_or_else(|_| "https://localhost:14000/dir".to_owned())
});

pub static CHALLTESTSRV_URL: LazyLock<String> = LazyLock::new(|| {
    env::var("CHALLTESTSRV_URL").unwrap_or_else(|_| "http://localhost:8055".to_owned())
});

/// Trusts Pebble, whose own certificate comes from a test CA.
pub fn builder() -> AccountBuilder {
    let pem = fs::read("../../pebble/data/pebble.minica.pem").unwrap();
    let roots = X509Certificate::from_pem_chain(&pem).unwrap();

    Account::builder(&*PEBBLE_URL)
        .root_certificates(roots)
        .terms_of_service_agreed(true)
}

/// A new account.
pub async fn account() -> Account {
    builder().create().await.unwrap()
}

/// The names of a certificate, sorted, because the CA puts them in an order of its own.
pub fn names(certificate: &Certificate) -> Vec<String> {
    let mut names = certificate.x509().subject_alt_names().to_vec();
    names.sort_unstable();
    names
}
