use super::{ExternalHttp01Solver, account, names, problem};
use legoxide::{
    Error, ErrorType, PrivateKey, RevocationReason,
    solver::{ChallengeType, Http01Solver},
};
use std::{fs, time::Duration};
use test_log::test;

#[test(tokio::test)]
async fn obtain_several_names() {
    let account = account().await;

    let order = account.order(["one.test", "two.test"]);
    let certificate = order.solver(ExternalHttp01Solver).obtain().await.unwrap();

    assert_eq!(names(&certificate), ["one.test", "two.test"]);
    let [leaf, issuer] = certificate.x509_chain() else {
        panic!("{certificate:?}")
    };
    assert_eq!(leaf.issuer_common_name(), issuer.subject_common_name());
    assert!(leaf.issuer_common_name().is_some());
}

#[test(tokio::test)]
async fn a_name_that_the_ca_refuses() {
    let account = account().await;

    let error = account.order(["blocked-domain.example"]).obtain().await;

    let problem = problem(error.unwrap_err());
    assert_eq!(problem.type_, ErrorType::RejectedIdentifier);
    assert_eq!(problem.status, Some(400));
    assert!(problem.detail.unwrap().contains("blocked-domain.example"));
}

/// A wildcard can only be validated over DNS-01.
#[test(tokio::test)]
async fn a_wildcard_without_a_dns01_solver() {
    let account = account().await;

    let order = account.order(["*.wildcard.test"]);
    let error = order.solver(ExternalHttp01Solver).obtain().await;

    let error = error.unwrap_err();
    assert!(matches!(error, Error::NoSolver { .. }), "{error:?}");
}

/// The solver is not started, so nothing answers for it.
#[test(tokio::test)]
async fn a_challenge_that_the_ca_refuses() {
    let account = account().await;

    let order = account.order(["refused.test"]).solver(Http01Solver::new());
    let error = order.obtain().await.unwrap_err();

    let Error::ChallengeFailed {
        name,
        type_: ChallengeType::Http01,
        problem: Some(problem),
    } = error
    else {
        panic!("{error:?}")
    };
    assert_eq!(name, "refused.test");
    assert_eq!(problem.type_, ErrorType::Unauthorized);
}

#[test(tokio::test)]
async fn obtain_with_rsa_and_p384_keys() {
    let account = account().await;

    for (name, domain) in [("rsa_2048", "rsa.test"), ("ecdsa_p-384", "p-384.test")] {
        let pem = fs::read(format!("../../pebble/data/{name}.pem")).unwrap();
        let key = PrivateKey::from_pem(&pem).unwrap();
        let der = key.to_der();

        let order = account.order([domain]).private_key(key);
        let certificate = order.solver(ExternalHttp01Solver).obtain().await.unwrap();

        assert_eq!(certificate.private_key().to_der(), der);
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

    let problem = problem(order("unknown").await.unwrap_err());
    let invalid = "urn:ietf:params:acme:error:invalidProfile".to_owned();
    assert_eq!(problem.type_, ErrorType::Other(invalid));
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
    assert!(!account.should_renew(replaced).await);

    // Pebble refuses the second one until it is asked again without the certificate.
    for _ in 0..2 {
        order().replaces(replaced).obtain().await.unwrap();
    }
}

#[test(tokio::test)]
async fn revoke_a_certificate_of_the_account() {
    let (owner, stranger) = (account().await, account().await);
    let order = owner.order(["revoke.test"]).solver(ExternalHttp01Solver);
    let certificate = order.obtain().await.unwrap();
    let reason = Some(RevocationReason::Superseded);

    let error = stranger.revoke(certificate.x509(), reason).await;
    assert_eq!(problem(error.unwrap_err()).type_, ErrorType::Unauthorized);

    owner.revoke(certificate.x509(), reason).await.unwrap();
}
