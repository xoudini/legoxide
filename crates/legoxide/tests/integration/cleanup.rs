//! Order flow cleanup guarantees.
//!
//! Every challenge that was presented must be cleaned up, also when presenting it or
//! validating it fails, and when another name of the order is what failed.

use super::{ExternalHttp01Solver, account};
use legoxide::{
    Error,
    solver::{Challenge, ChallengeType, Solver},
};
use parking_lot::Mutex;
use std::{collections::HashSet, error::Error as StdError, sync::Arc};
use test_log::test;

/// Served instead of the real key authorization, making the CA reject the challenge.
const WRONG_KEY_AUTHORIZATION: &str = "not-the-key-authorization-the-ca-expects";

/// Reported by `present` for the domains that are set up to fail.
const PRESENT_FAILURE: &str = "could not publish the challenge";

/// The domain whose `cleanup` reports an error after cleaning up.
const FAILED_CLEANUP: &str = "failed.cleanup.test";

/// Wraps the challtestsrv-backed HTTP-01 solver, presents a bogus key
/// authorization for the selected domains and records every `cleanup` call.
struct RecordingSolver {
    inner: ExternalHttp01Solver,
    /// Domains presented with [`WRONG_KEY_AUTHORIZATION`].
    failing: HashSet<String>,
    /// Domains whose `present` fails outright.
    failing_present: HashSet<String>,
    /// Tokens the inner solver actually presented, and so has to clean up.
    delegated: Arc<Mutex<HashSet<String>>>,
    /// The domains `cleanup` was called for, in call order.
    cleaned: Arc<Mutex<Vec<String>>>,
}

impl RecordingSolver {
    fn new(failing: &[&str], failing_present: &[&str]) -> (Self, Arc<Mutex<Vec<String>>>) {
        let cleaned = Arc::new(Mutex::new(Vec::new()));
        let solver = Self {
            inner: ExternalHttp01Solver,
            failing: failing.iter().map(|d| (*d).to_owned()).collect(),
            failing_present: failing_present.iter().map(|d| (*d).to_owned()).collect(),
            delegated: Arc::default(),
            cleaned: Arc::clone(&cleaned),
        };

        (solver, cleaned)
    }
}

#[async_trait::async_trait]
impl Solver for RecordingSolver {
    fn challenge_type(&self) -> ChallengeType {
        ChallengeType::Http01
    }

    async fn present(&self, challenge: &Challenge) -> Result<(), Box<dyn StdError + Send + Sync>> {
        let (domain, token) = (challenge.domain(), challenge.token());
        if self.failing_present.contains(domain) {
            return Err(PRESENT_FAILURE.into());
        }

        let presented = if self.failing.contains(domain) {
            Challenge::new(domain, token, WRONG_KEY_AUTHORIZATION)
        } else {
            challenge.clone()
        };

        // Only a challenge the inner solver actually stored is its to clean up.
        let result = self.inner.present(&presented).await;
        if result.is_ok() {
            self.delegated.lock().insert(token.to_owned());
        }

        result
    }

    async fn cleanup(&self, challenge: &Challenge) -> Result<(), Box<dyn StdError + Send + Sync>> {
        self.cleaned.lock().push(challenge.domain().to_owned());

        // Only the inner solver's own challenges are its to clean up.
        let delegated = self.delegated.lock().contains(challenge.token());
        if delegated {
            self.inner.cleanup(challenge).await?;
        }
        if challenge.domain() == FAILED_CLEANUP {
            return Err("could not remove the challenge".into());
        }

        Ok(())
    }
}

/// A cleanup error is logged: it must not fail an order whose challenge was valid.
#[test(tokio::test)]
async fn a_failed_cleanup_does_not_fail_the_order() {
    let (solver, cleaned) = RecordingSolver::new(&[], &[]);
    let account = account().await;

    let result = account
        .order([FAILED_CLEANUP])
        .solver(solver)
        .obtain()
        .await;

    assert!(result.is_ok(), "{result:?}");
    assert_eq!(*cleaned.lock(), vec![FAILED_CLEANUP.to_owned()]);
}

/// A failed challenge must still be cleaned up, and the CA's reason for the
/// failure must reach the caller.
#[test(tokio::test)]
async fn cleanup_runs_when_the_challenge_fails() {
    const DOMAIN: &str = "invalid.cleanup.test";

    let (solver, cleaned) = RecordingSolver::new(&[DOMAIN], &[]);
    let account = account().await;

    let error = account
        .order([DOMAIN])
        .solver(solver)
        .obtain()
        .await
        .unwrap_err();

    assert_eq!(*cleaned.lock(), vec![DOMAIN.to_owned()]);

    let message = error.to_string();
    let Error::ChallengeFailed {
        name,
        type_,
        problem: Some(problem),
    } = error
    else {
        panic!("expected a ChallengeFailed carrying the CA's problem document, got {error:?}")
    };

    assert_eq!(name, DOMAIN);
    assert_eq!(type_, ChallengeType::Http01);
    assert!(
        message.contains(problem.type_.code()),
        "the CA's reason is missing from {message:?}"
    );
}

/// A name that fails must not keep the other names of the order from being cleaned up, and it
/// is the name the error is about.
#[test(tokio::test)]
async fn cleanup_runs_for_sibling_authorizations() {
    const FAILING: &str = "first.siblings.cleanup.test";
    const SIBLING: &str = "second.siblings.cleanup.test";

    let (solver, cleaned) = RecordingSolver::new(&[FAILING], &[]);
    let account = account().await;

    let error = account
        .order([FAILING, SIBLING])
        .solver(solver)
        .obtain()
        .await
        .unwrap_err();

    assert!(
        matches!(&error, Error::ChallengeFailed { name, .. } if name == FAILING),
        "expected the failing authorization to be reported, got {error:?}"
    );

    let mut cleaned = cleaned.lock().clone();
    cleaned.sort();
    assert_eq!(cleaned, vec![FAILING.to_owned(), SIBLING.to_owned()]);
}

/// A solver that fails while presenting may already have published the challenge,
/// so cleanup has to run for it too.
#[test(tokio::test)]
async fn cleanup_runs_when_present_fails() {
    const DOMAIN: &str = "present.fails.cleanup.test";

    let (solver, cleaned) = RecordingSolver::new(&[], &[DOMAIN]);
    let account = account().await;

    let error = account
        .order([DOMAIN])
        .solver(solver)
        .obtain()
        .await
        .unwrap_err();

    assert_eq!(*cleaned.lock(), vec![DOMAIN.to_owned()]);
    assert!(
        matches!(
            &error,
            Error::Solver { name, source }
                if name == DOMAIN && source.to_string().contains(PRESENT_FAILURE)
        ),
        "expected the solver failure to be reported, got {error:?}"
    );
}
