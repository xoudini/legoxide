use super::{ExternalHttp01Solver, account};
use legoxide::{Error, ErrorType, PrivateKey, RevocationReason, X509Certificate};
use std::time::Duration;
use test_log::test;

macro_rules! check_subjects {
        ($cert:expr => $($name:expr),+ $(,)?) => {
            {
                let expected = {
                    let mut set = std::collections::HashSet::new();
                    $( set.insert($name.to_owned()); )+
                    set
                };
                let names = $cert
                    .subject_alt_names()
                    .iter()
                    .cloned()
                    .collect::<std::collections::HashSet<_>>();
                assert_eq!(names, expected);
            }
        };
    }

/// Verify the issuer of `cert` matches the subject of `issuer`.
fn check_issuer(cert: &X509Certificate, issuer: &X509Certificate) {
    let issued_by = cert.issuer_common_name();
    let issuer_subject = issuer.subject_common_name();

    assert!(
        issuer_subject.is_some(),
        "the intermediate must carry a subject CN"
    );
    assert_eq!(
        issued_by, issuer_subject,
        "the leaf's issuer must be the intermediate's subject"
    );
}

/// Assert the server rejected the request with the given ACME error type.
fn assert_server_error(error: &Error, expected: &ErrorType) {
    let Error::Server(error) = error else {
        panic!("expected Error::Server, got {error:?}")
    };
    assert_eq!(&error.type_, expected);
}

#[test(tokio::test)]
async fn obtain_no_names() {
    let account = account().await;

    let error = account.order([""; 0]).obtain().await.unwrap_err();
    assert!(matches!(error, Error::NoNames), "{error:?}");
}

#[test(tokio::test)]
async fn obtain_missing_solvers() {
    let account = account().await;

    let error = account.order(["domain.com"]).obtain().await.unwrap_err();
    assert!(matches!(error, Error::NoSolver { .. }), "{error:?}");
}

#[test(tokio::test)]
async fn obtain_blocked_domain() {
    let account = account().await;

    let error = account
        .order(["blocked-domain.example"])
        .obtain()
        .await
        .unwrap_err();

    let Error::Server(error) = error else {
        panic!("expected Error::Server")
    };
    assert_eq!(error.type_, ErrorType::RejectedIdentifier);
    assert_eq!(error.status.unwrap(), 400);
    assert!(error.detail.unwrap().contains("blocked-domain.example"));
}

#[test(tokio::test)]
async fn obtain_single_domain() {
    let account = account().await;

    let certificate = account
        .order(["single.com"])
        .solver(ExternalHttp01Solver)
        .obtain()
        .await
        .unwrap();

    assert_eq!(certificate.x509_chain().len(), 2);
    let leaf = certificate.x509_chain().first().unwrap();
    let issuer = certificate.x509_chain().last().unwrap();

    check_subjects!(leaf => "single.com");
    check_issuer(leaf, issuer);
}

#[test(tokio::test)]
async fn obtain_multiple_domains() {
    let account = account().await;

    let certificate = account
        .order(["one.multiple.com", "two.multiple.com", "three.multiple.com"])
        .solver(ExternalHttp01Solver)
        .obtain()
        .await
        .unwrap();

    assert_eq!(certificate.x509_chain().len(), 2);
    let leaf = certificate.x509_chain().first().unwrap();
    let issuer = certificate.x509_chain().last().unwrap();

    check_subjects!(leaf => "one.multiple.com", "two.multiple.com", "three.multiple.com");
    check_issuer(leaf, issuer);
}

#[cfg(feature = "dns-01")]
#[test(tokio::test)]
async fn obtain_wildcard() {
    let account = account().await;

    let certificate = account
        .order(["*.wildcard.com"])
        .solver(super::dns01::solver().await)
        .obtain()
        .await
        .unwrap();

    assert_eq!(certificate.x509_chain().len(), 2);
    let leaf = certificate.x509_chain().first().unwrap();
    let issuer = certificate.x509_chain().last().unwrap();

    check_subjects!(leaf => "*.wildcard.com");
    check_issuer(leaf, issuer);
}

/// Two authorizations for one name, and so two TXT values at `_acme-challenge.both.test`.
#[cfg(feature = "dns-01")]
#[test(tokio::test)]
async fn obtain_a_name_with_its_wildcard() {
    let account = account().await;

    let certificate = account
        .order(["both.test", "*.both.test"])
        .solver(super::dns01::solver().await)
        .obtain()
        .await
        .unwrap();

    check_subjects!(certificate.x509() => "both.test", "*.both.test");
}

/// Pebble reads the record where the CNAME points, and nowhere else.
#[cfg(feature = "dns-01")]
#[test(tokio::test)]
async fn obtain_with_a_cname_into_another_zone() {
    let (name, target) = (
        "_acme-challenge.delegated.test.",
        "delegated.challenges.test.",
    );
    let url = format!("{}/set-cname", *super::CHALLTESTSRV_URL);
    let cname = serde_json::json!({ "host": name, "target": target });
    super::request(&url, cname).await.unwrap();
    let cname = move |asked: &str| (asked == name).then(|| target.into());
    let resolver = super::dns::names(&[], cname);

    let certificate = account()
        .await
        .order(["delegated.test"])
        .solver(super::dns01::solver().await.resolvers([resolver.await]))
        .obtain()
        .await
        .unwrap();

    check_subjects!(certificate.x509() => "delegated.test");
}

#[test(tokio::test)]
async fn obtain_wildcard_without_dns01() {
    let account = account().await;

    let error = account
        .order(["*.failure.wildcard.com"])
        .solver(ExternalHttp01Solver)
        .obtain()
        .await
        .unwrap_err();
    assert!(matches!(error, Error::NoSolver { .. }), "{error:?}");
}

fn fixture_key(name: &str) -> PrivateKey {
    PrivateKey::from_pem(&std::fs::read(format!("../../pebble/data/{name}.pem")).unwrap()).unwrap()
}

#[test(tokio::test)]
async fn obtain_with_rsa_and_p384_keys() {
    let account = account().await;

    for name in ["rsa_2048", "ecdsa_p-384"] {
        let domain = format!("{name}.keys.test").replace('_', "-");

        let certificate = account
            .order([&domain])
            .solver(ExternalHttp01Solver)
            .private_key(fixture_key(name))
            .obtain()
            .await
            .unwrap();

        check_subjects!(certificate.x509() => domain);
        assert_eq!(
            certificate.private_key().to_der(),
            fixture_key(name).to_der()
        );
    }
}

#[test(tokio::test)]
async fn obtain_under_a_profile() {
    let account = account().await;
    let order = |profile| {
        let order = account.order(["profile.test"]).profile(profile);
        order.solver(ExternalHttp01Solver).obtain()
    };

    let default = ("default", "The profile you know and love");
    assert!(account.profiles().any(|profile| profile == default));

    for (profile, days) in [("default", 90), ("shortlived", 6)] {
        let certificate = order(profile).await.unwrap();
        let leaf = certificate.x509();
        let validity = leaf.not_after().duration_since(leaf.not_before()).unwrap();
        assert_eq!(validity.as_secs().div_ceil(86_400), days, "{profile}");
    }

    let error = order("unknown").await.unwrap_err();
    let invalid = "urn:ietf:params:acme:error:invalidProfile".to_owned();
    assert_server_error(&error, &ErrorType::Other(invalid));
}

#[test(tokio::test)]
async fn obtain_a_replacement_twice() {
    let account = account().await;
    let order = || account.order(["replace.test"]).solver(ExternalHttp01Solver);
    let replaced = order().obtain().await.unwrap();
    let replaced = replaced.x509();

    let info = account.renewal_info(replaced).await.unwrap().unwrap();
    assert!(replaced.not_before() < info.window.start, "{info:?}");
    assert!(info.window.end < replaced.not_after(), "{info:?}");
    // Less the time that instant-acme took.
    let off = info.retry_after.abs_diff(Duration::from_secs(21600));
    assert!(off < Duration::from_secs(1), "{info:?}");

    // Pebble refuses the second one until it is asked again without the certificate.
    for _ in 0..2 {
        order().replaces(replaced).obtain().await.unwrap();
    }
}

#[test(tokio::test)]
async fn obtain_and_revoke_from_account() {
    let owner = account().await;
    let stranger = account().await;

    let certificate = owner
        .order(["revoke.com"])
        .solver(ExternalHttp01Solver)
        .obtain()
        .await
        .unwrap();
    let reason = Some(RevocationReason::Superseded);

    // Revocation is scoped to the issuing account.
    let error = stranger
        .revoke(certificate.x509(), reason)
        .await
        .unwrap_err();
    assert_server_error(&error, &ErrorType::Unauthorized);

    owner.revoke(certificate.x509(), reason).await.unwrap();
}
