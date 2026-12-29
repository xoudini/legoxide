//! ACME challenge solvers.
//!
//! - DNS-01: publishes a TXT record through a provider API, and is the only way to get a wildcard
//!   certificate — the `dns` module.
//! - HTTP-01: serves the key authorization on port 80 — [`Http01Solver`].
//! - TLS-ALPN-01: answers an [RFC 8737](https://www.rfc-editor.org/rfc/rfc8737.html) handshake on
//!   port 443 — [`TlsAlpn01Solver`].
//!
//! Implement [`Solver`] for custom solvers.

use aws_lc_rs::digest;
use base64::engine::{Engine, general_purpose::URL_SAFE_NO_PAD as BASE64};
use std::{error::Error, sync::Arc};

mod common;
#[cfg(feature = "dns-01")]
pub mod dns;
mod http;
mod tls_alpn;

pub use common::SolverHandle;
pub use http::Http01Solver;
pub use tls_alpn::TlsAlpn01Solver;

pub use async_trait::async_trait;

/// The type of a challenge.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[non_exhaustive]
pub enum ChallengeType {
    /// Prove control of a domain by serving a token at a known path over HTTP.
    Http01,
    /// Prove control of a domain by publishing a TXT record under it.
    Dns01,
    /// Prove control of a domain by answering a TLS handshake that negotiates the `acme-tls/1`
    /// ALPN protocol.
    TlsAlpn01,
    /// A type the CA offers and this crate does not know. No solver answers it.
    Unknown,
}

/// One challenge of an authorization: what the CA will look for, and where.
#[derive(Clone, Debug)]
pub struct Challenge {
    domain: String,
    wildcard: bool,
    token: String,
    key_authorization: String,
}

impl Challenge {
    /// A challenge for `domain`, which is given without `*.`.
    pub fn new(
        domain: impl Into<String>,
        token: impl Into<String>,
        key_authorization: impl Into<String>,
    ) -> Self {
        Self {
            domain: domain.into(),
            wildcard: false,
            token: token.into(),
            key_authorization: key_authorization.into(),
        }
    }

    /// Whether the authorization is for `*.domain`.
    #[must_use]
    pub const fn wildcard(mut self, wildcard: bool) -> Self {
        self.wildcard = wildcard;
        self
    }

    /// The name to prove control of, without `*.`.
    #[must_use]
    pub fn domain(&self) -> &str {
        &self.domain
    }

    /// Whether the authorization is for `*.domain`.
    #[must_use]
    pub const fn is_wildcard(&self) -> bool {
        self.wildcard
    }

    /// The token that identifies the challenge.
    #[must_use]
    pub fn token(&self) -> &str {
        &self.token
    }

    /// What HTTP-01 serves.
    #[must_use]
    pub fn key_authorization(&self) -> &str {
        &self.key_authorization
    }

    /// What DNS-01 publishes in the TXT record.
    #[must_use]
    pub fn dns_value(&self) -> String {
        BASE64.encode(self.tls_alpn_digest())
    }

    /// What TLS-ALPN-01 puts in the certificate's `acmeIdentifier` extension.
    #[must_use]
    pub fn tls_alpn_digest(&self) -> [u8; 32] {
        let digest = digest::digest(&digest::SHA256, self.key_authorization.as_bytes());
        let mut bytes = [0; 32];
        bytes.copy_from_slice(digest.as_ref());
        bytes
    }
}

/// Answers one type of challenge.
///
/// Implement it with the re-exported [`macro@async_trait`]; no `async-trait` dependency is needed.
/// An order presents its challenges one after the other, up to the first that fails. It waits for
/// all of them at the same time, and cleans them up at the same time.
#[async_trait::async_trait]
pub trait Solver: Send + Sync {
    /// The type of challenge this solver answers.
    fn challenge_type(&self) -> ChallengeType;

    /// Makes the answer to `challenge` available to the CA. This is never cut off, so what can
    /// take long belongs in [`Solver::wait`].
    async fn present(&self, challenge: &Challenge) -> Result<(), Box<dyn Error + Send + Sync>>;

    /// Waits until the CA can find the answer, such as a DNS record that takes a while to reach
    /// every nameserver. Cut off if the order is dropped or another challenge fails. By default,
    /// there is nothing to wait for.
    async fn wait(&self, _challenge: &Challenge) -> Result<(), Box<dyn Error + Send + Sync>> {
        Ok(())
    }

    /// Removes the answer again. Called after [`Solver::present`], whether or not it succeeded,
    /// so it must tolerate a challenge that was never stored. An error is logged, and does not
    /// fail the order.
    async fn cleanup(&self, challenge: &Challenge) -> Result<(), Box<dyn Error + Send + Sync>>;
}

#[async_trait::async_trait]
impl<S: Solver + ?Sized> Solver for Arc<S> {
    fn challenge_type(&self) -> ChallengeType {
        (**self).challenge_type()
    }

    async fn present(&self, challenge: &Challenge) -> Result<(), Box<dyn Error + Send + Sync>> {
        (**self).present(challenge).await
    }

    async fn wait(&self, challenge: &Challenge) -> Result<(), Box<dyn Error + Send + Sync>> {
        (**self).wait(challenge).await
    }

    async fn cleanup(&self, challenge: &Challenge) -> Result<(), Box<dyn Error + Send + Sync>> {
        (**self).cleanup(challenge).await
    }
}

#[cfg(test)]
mod tests {
    use super::Challenge;

    #[test]
    fn a_challenge_gives_each_type_its_form_of_the_key_authorization() {
        const KEY_AUTHORIZATION: &str = "abc123.uuIRg-39HHLblKbBUmg1XIT63ZynnLhCXvLJKY9Edew";

        let challenge = Challenge::new("example.com", "abc123", KEY_AUTHORIZATION);

        assert_eq!(challenge.domain(), "example.com");
        assert_eq!(challenge.token(), "abc123");
        assert!(!challenge.is_wildcard());
        assert!(challenge.clone().wildcard(true).is_wildcard());
        assert_eq!(challenge.key_authorization(), KEY_AUTHORIZATION);
        assert_eq!(
            challenge.dns_value(),
            "FDfeIwPOBi-9GALF69Fj5KJjluFgUTyqkkExnPg9Qgg"
        );
        assert_eq!(
            hex::encode(challenge.tls_alpn_digest()),
            "1437de2303ce062fbd1802c5ebd163e4a26396e160513caa9241319cf83d4208"
        );
    }
}
