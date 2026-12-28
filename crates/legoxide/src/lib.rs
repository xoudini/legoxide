#![cfg_attr(docsrs, feature(doc_cfg))]
#![warn(missing_docs)]
// Test code uses `unwrap`/`panic!` freely; production keeps the strict profile.
#![cfg_attr(test, allow(clippy::expect_used, clippy::panic, clippy::unwrap_used))]

//! An async ACME v2 ([RFC 8555](https://www.rfc-editor.org/rfc/rfc8555.html)) client for issuing
//! and revoking certificates. Create or load an [`Account`], then [order](Account::order) a
//! [`Certificate`] with the [solvers](solver) that may answer for its names. The protocol itself
//! is [instant-acme](https://docs.rs/instant-acme)'s.
//!
//! # Example
//!
//! With the `dns-01` feature, which is on by default, and a DNS provider from
//! [`legoxide-dns-update`](https://docs.rs/legoxide-dns-update) or of your own:
//!
//! ```no_run
//! # #[cfg(feature = "dns-01")]
//! # mod example {
//! use legoxide::{
//!     Account, LETS_ENCRYPT_STAGING_URL,
//!     solver::dns::{Dns01Solver, DnsProvider},
//! };
//!
//! async fn obtain(dns: impl DnsProvider + 'static) -> Result<(), Box<dyn std::error::Error>> {
//!     let solver = Dns01Solver::new(dns);
//!     let account = Account::builder(LETS_ENCRYPT_STAGING_URL)
//!         .terms_of_service_agreed(true)
//!         .load_or_create("acme-account.pem")
//!         .await?;
//!
//!     let certificate = account
//!         .order(["example.com", "*.example.com"])
//!         .solver(solver)
//!         .obtain()
//!         .await?;
//!     certificate.private_key().save("key.pem")?;
//!     std::fs::write("cert.pem", certificate.fullchain_to_pem())?;
//!
//!     Ok(())
//! }
//! # }
//! ```
//!
//! # Renewal
//!
//! Ask [`Account::should_renew`] every six hours whether a certificate is due, and name it in
//! the order for the next one with [`Order::replaces`]. The example of
//! [`legoxide-dns-update`](https://docs.rs/legoxide-dns-update) is a program that does so.
//!
//! # Platforms
//!
//! Linux and macOS. Windows is untested, and key files are not restricted to their owner there.
//!
//! # Trust and proxies
//!
//! The CA is verified against the system's trust store, to which
//! [`AccountBuilder::root_certificates`] adds for a CA with a private root. On Linux the store is
//! the certificates in the usual places, or those that `SSL_CERT_FILE` and `SSL_CERT_DIR` name.
//! On a system without any, such as a bare container image, and without added roots, making an
//! account fails with "No CA certificates were loaded from the system".
//!
//! Requests go through the proxy that `HTTPS_PROXY` or `ALL_PROXY` names, unless `NO_PROXY`
//! exempts their host. It has to be an `http://` proxy: another kind is refused.
//!
//! # Crypto
//!
//! Everything runs on [aws-lc-rs](https://docs.rs/aws-lc-rs), rustls's default. It is handed to
//! rustls explicitly, and no process-wide `CryptoProvider` is installed. With two crypto libraries
//! rustls uses neither by itself, so an application that has its `ring` feature on must
//! [install a provider](https://docs.rs/rustls/latest/rustls/crypto/struct.CryptoProvider.html#method.install_default)
//! before it builds a rustls configuration that names none.

mod account;
mod certificate;
mod error;
mod http;
mod key;
mod order;
pub mod solver;
mod x509;

pub(crate) const USER_AGENT: &str = concat!(env!("CARGO_PKG_NAME"), "/", env!("CARGO_PKG_VERSION"));

/// The crypto of every TLS connection, handed to rustls explicitly so that nothing process-wide
/// has to be installed.
pub(crate) fn crypto_provider() -> std::sync::Arc<rustls::crypto::CryptoProvider> {
    std::sync::Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

pub use account::{
    Account, AccountBuilder, LETS_ENCRYPT_PRODUCTION_URL, LETS_ENCRYPT_STAGING_URL, RenewalInfo,
};
pub use certificate::Certificate;
pub use error::{Error, ErrorType, Problem, RevocationReason, SubProblem, TransportError};
pub use key::PrivateKey;
pub use order::Order;
pub use x509::X509Certificate;
