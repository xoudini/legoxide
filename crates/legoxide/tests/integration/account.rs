use super::builder;
use legoxide::{Account, Error, ErrorType, PrivateKey};
use std::{fs, path::PathBuf};
use test_log::test;

const EXTERNAL_ACCOUNT_HMAC: &str =
    "zWNDZM6eQGHWpSRTPal5eIUYFTu7EajVIoguysqZ9wG44nMEtx3MUAsUDkMTQ12W";

/// [`PrivateKey`] is deliberately not `Clone`, so a test that presents an account's key again
/// parses a copy of it.
fn key_of(account: &Account) -> PrivateKey {
    PrivateKey::from_der(&account.private_key().to_der()).unwrap()
}

/// A path for a key file that does not exist yet.
fn key_file(name: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!("legoxide-{}-{name}.pem", std::process::id()));
    drop(fs::remove_file(&path));
    path
}

fn assert_does_not_exist(result: Result<Account, Error>) {
    let Error::Server(error) = result.unwrap_err() else {
        panic!("must be server error")
    };
    assert_eq!(error.type_, ErrorType::AccountDoesNotExist);
    assert_eq!(error.status, Some(400));
    assert!(error.subproblems.is_empty());
}

#[test(tokio::test)]
async fn load_when_exists() {
    let created = builder()
        .contacts(["mailto:exists@load.test"])
        .create()
        .await
        .unwrap();

    let loaded = builder().load(key_of(&created)).await.unwrap();

    assert_eq!(loaded.id(), created.id());
}

#[test(tokio::test)]
async fn load_when_does_not_exist() {
    let key = PrivateKey::generate_ec_p256().unwrap();

    assert_does_not_exist(builder().load(key).await);
}

#[test(tokio::test)]
async fn create_makes_a_new_account_each_time() {
    let first = builder().create().await.unwrap();
    let second = builder().create().await.unwrap();

    assert_ne!(first.id(), "");
    assert_ne!(first.id(), second.id());
    assert_ne!(first.private_key().to_der(), second.private_key().to_der());
}

#[test(tokio::test)]
async fn create_with_external_account() {
    let created = builder()
        .contacts(["mailto:external-account@create.test"])
        .external_account("V6iRR0p3", EXTERNAL_ACCOUNT_HMAC)
        .create()
        .await
        .unwrap();

    // The bound account is registered under its key, so a plain load resolves to it.
    let loaded = builder().load(key_of(&created)).await.unwrap();

    assert_eq!(loaded.id(), created.id());
}

#[test(tokio::test)]
async fn create_with_non_existent_external_account() {
    let result = builder()
        .external_account("this-does-not-exist", EXTERNAL_ACCOUNT_HMAC)
        .create()
        .await;

    let Error::Server(error) = result.unwrap_err() else {
        panic!("must be server error")
    };
    assert_eq!(error.type_, ErrorType::Unauthorized);
    assert_eq!(error.status, Some(403));
    assert!(error.subproblems.is_empty());
}

/// Whatever a deactivated account asks for is refused, and to be deactivated is no exception.
#[test(tokio::test)]
async fn deactivate_once() {
    let account = builder().create().await.unwrap();
    let same = builder().load(key_of(&account)).await.unwrap();

    account.deactivate().await.unwrap();

    let Error::Server(error) = same.deactivate().await.unwrap_err() else {
        panic!("must be server error")
    };
    assert_eq!(error.type_, ErrorType::Unauthorized);
}

#[test(tokio::test)]
async fn load_or_create_keeps_one_account_in_a_key_file() {
    let path = key_file("one-account");

    let created = builder().load_or_create(&path).await.unwrap();

    let stored = PrivateKey::from_pem(&fs::read(&path).unwrap()).unwrap();
    assert_eq!(stored.to_der(), created.private_key().to_der());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    let loaded = builder().load_or_create(&path).await.unwrap();

    assert_eq!(loaded.id(), created.id());
    fs::remove_file(&path).unwrap();
}

/// Both callers find no file, and both make an account. One key is kept, and both get its account.
#[test(tokio::test)]
async fn load_or_create_called_twice_at_once_keeps_one_account() {
    let path = key_file("at-once");

    let (first, second) = tokio::join!(
        builder().load_or_create(&path),
        builder().load_or_create(&path)
    );

    let (first, second) = (first.unwrap(), second.unwrap());
    assert_eq!(first.id(), second.id());
    let stored = PrivateKey::from_pem(&fs::read(&path).unwrap()).unwrap();
    assert_eq!(stored.to_der(), first.private_key().to_der());
    assert_eq!(stored.to_der(), second.private_key().to_der());
    fs::remove_file(&path).unwrap();
}

/// A key file belongs to one CA: a key the CA does not know is not registered there.
#[test(tokio::test)]
async fn load_or_create_does_not_register_a_key_the_ca_does_not_know() {
    let path = key_file("unknown-key");
    PrivateKey::generate_ec_p256().unwrap().save(&path).unwrap();
    let stored = fs::read(&path).unwrap();

    assert_does_not_exist(builder().load_or_create(&path).await);

    assert_eq!(fs::read(&path).unwrap(), stored);
    fs::remove_file(&path).unwrap();
}
