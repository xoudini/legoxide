use super::{account, builder, problem};
use legoxide::{Account, ErrorType, PrivateKey};
use std::fs;
use test_log::test;

/// [`PrivateKey`] is deliberately not `Clone`, so a test that presents an account's key again
/// parses a copy of it.
fn key_of(account: &Account) -> PrivateKey {
    PrivateKey::from_der(&account.private_key().to_der()).unwrap()
}

#[test(tokio::test)]
async fn load_an_account_by_its_key() {
    let created = account().await;

    let loaded = builder().load(key_of(&created)).await.unwrap();

    assert_eq!(loaded.id(), created.id());
}

/// A key file belongs to one CA: a key that the CA does not know is not registered there.
#[test(tokio::test)]
async fn a_key_that_the_ca_does_not_know() {
    let folder = tempfile::tempdir().unwrap();
    let path = folder.path().join("key.pem");
    let key = PrivateKey::generate_ec_p256().unwrap();
    key.save(&path).unwrap();
    let stored = fs::read(&path).unwrap();

    let results = [
        builder().load_or_create(&path).await,
        builder().load(key).await,
    ];

    for result in results {
        let problem = problem(result.unwrap_err());
        assert_eq!(problem.type_, ErrorType::AccountDoesNotExist);
        assert_eq!(problem.status, Some(400));
    }
    assert_eq!(fs::read(&path).unwrap(), stored);
}

/// The first two calls find no file, and each makes an account. One key is kept, and all get its
/// account.
#[test(tokio::test)]
async fn load_or_create_keeps_one_account_in_a_key_file() {
    let folder = tempfile::tempdir().unwrap();
    let path = folder.path().join("key.pem");
    let load_or_create = || builder().load_or_create(&path);

    let (first, second) = tokio::join!(load_or_create(), load_or_create());
    let third = load_or_create().await;

    let [first, second, third] = [first, second, third].map(Result::unwrap);
    let stored = PrivateKey::from_pem(&fs::read(&path).unwrap()).unwrap();
    for account in [&first, &second, &third] {
        assert_eq!(account.id(), first.id());
        assert_eq!(account.private_key().to_der(), stored.to_der());
    }
}

/// The CA refuses either, so it is told of both.
#[test(tokio::test)]
async fn create_without_the_terms_or_with_a_bad_contact() {
    let without_terms = builder().terms_of_service_agreed(false);
    let bad_contact = builder().contacts(["mailto:nobody"]);

    for (builder, type_) in [
        (without_terms, ErrorType::UserActionRequired),
        (bad_contact, ErrorType::InvalidContact),
    ] {
        let error = builder.create().await.unwrap_err();
        assert_eq!(problem(error).type_, type_);
    }
}

#[test(tokio::test)]
async fn create_with_an_external_account() {
    let create = |id| {
        let hmac = "zWNDZM6eQGHWpSRTPal5eIUYFTu7EajVIoguysqZ9wG44nMEtx3MUAsUDkMTQ12W";
        builder().external_account(id, hmac).create()
    };

    create("V6iRR0p3").await.unwrap();

    let problem = problem(create("unknown").await.unwrap_err());
    assert_eq!(problem.type_, ErrorType::Unauthorized);
    assert_eq!(problem.status, Some(403));
}

/// Whatever a deactivated account asks for is refused, and to be deactivated is no exception.
#[test(tokio::test)]
async fn deactivate_once() {
    let account = account().await;
    let same = builder().load(key_of(&account)).await.unwrap();

    account.deactivate().await.unwrap();

    let problem = problem(same.deactivate().await.unwrap_err());
    assert_eq!(problem.type_, ErrorType::Unauthorized);
}
