// Integration tests run against a live Pebble instance. The package lint profile
// from Cargo.toml is too strict for unwrap-heavy test code; this list is exactly
// the set that still fires here, so keep it trimmed.
//
// See also the `cfg_attr(test, allow(...))` block in `src/lib.rs`, which does
// the same job for in-source #[cfg(test)] modules.
#![allow(
    clippy::expect_used,
    clippy::must_use_candidate,
    clippy::panic,
    clippy::unwrap_used
)]

use bytes::Bytes;
use http::Request;
use http_body_util::Full;
use hyper_util::{client::legacy::Client, rt::TokioExecutor};
use legoxide::solver::{Challenge, ChallengeType, Solver};
use serde::Serialize;
use std::{error::Error, time::Duration};

#[path = "common/mod.rs"]
mod common;

#[path = "integration/account.rs"]
mod account;
#[path = "integration/certificate.rs"]
mod certificate;
#[path = "integration/cleanup.rs"]
mod cleanup;
#[path = "integration/http01_solver.rs"]
mod http01_solver;
#[path = "integration/tls_alpn.rs"]
mod tls_alpn;

// The shared fixtures, re-exported at the root of the integration test binary
// so every `integration/*.rs` module can reach them via `super::`.
pub use common::{CHALLENGE_SERVER_IP, CHALLTESTSRV_URL, account, builder};

fn add_a_record_url() -> String {
    format!("{}/add-a", *CHALLTESTSRV_URL)
}
fn clear_a_record_url() -> String {
    format!("{}/clear-a", *CHALLTESTSRV_URL)
}
fn add_http01_url() -> String {
    format!("{}/add-http01", *CHALLTESTSRV_URL)
}
fn delete_http01_url() -> String {
    format!("{}/del-http01", *CHALLTESTSRV_URL)
}

/// The address at which the Pebble container reaches this process, for the tests that run the
/// crate's own listeners. They are skipped without it, except in CI: a skipped test reports
/// `ok`, so nothing else would show that those solvers are no longer validated.
fn host_ip() -> Option<String> {
    let host_ip = std::env::var("LEGOXIDE_HOST_IP").ok();
    assert!(
        host_ip.is_some() || std::env::var_os("CI").is_none(),
        "LEGOXIDE_HOST_IP must be set in CI"
    );
    host_ip
}

/// A domain no earlier run has used, so no stale A record or cached
/// authorization can make the test pass without a live challenge.
fn fresh_domain() -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("system clock after the unix epoch")
        .as_nanos();
    format!("real-solver-{nanos}.com")
}

async fn add_a_record(domain: &str, address: &str) {
    request(
        &add_a_record_url(),
        DnsRequest {
            host: domain,
            addresses: Some(&[address]),
        },
    )
    .await
    .unwrap_or_else(|e| panic!("add an A record for {domain}: {e}"));
}

async fn clear_a_record(domain: &str) {
    request(
        &clear_a_record_url(),
        DnsRequest {
            host: domain,
            addresses: None,
        },
    )
    .await
    .unwrap_or_else(|e| panic!("clear the A record for {domain}: {e}"));
}

/// The external HTTP-01 solver delegates responsibility to the
/// [Pebble Challenge Test Server](https://github.com/letsencrypt/pebble/tree/main/cmd/pebble-challtestsrv).
#[derive(Debug)]
struct ExternalHttp01Solver;

#[async_trait::async_trait]
impl Solver for ExternalHttp01Solver {
    fn challenge_type(&self) -> ChallengeType {
        ChallengeType::Http01
    }

    async fn present(&self, challenge: &Challenge) -> Result<(), Box<dyn Error + Send + Sync>> {
        request(
            &add_a_record_url(),
            DnsRequest {
                host: challenge.domain(),
                addresses: Some(&[CHALLENGE_SERVER_IP]),
            },
        )
        .await?;

        request(
            &add_http01_url(),
            Http01Request {
                token: challenge.token(),
                content: Some(challenge.key_authorization()),
            },
        )
        .await?;

        Ok(())
    }

    async fn cleanup(&self, challenge: &Challenge) -> Result<(), Box<dyn Error + Send + Sync>> {
        request(
            &clear_a_record_url(),
            DnsRequest {
                host: challenge.domain(),
                addresses: None,
            },
        )
        .await?;

        request(
            &delete_http01_url(),
            Http01Request {
                token: challenge.token(),
                content: None,
            },
        )
        .await?;

        Ok(())
    }
}

/// DNS-01 through the
/// [Pebble Challenge Test Server](https://github.com/letsencrypt/pebble/tree/main/cmd/pebble-challtestsrv),
/// whose DNS server is the one Pebble asks.
#[cfg(feature = "dns-01")]
mod dns01 {
    use super::{CHALLTESTSRV_URL, common::dns::cnames, request};
    use legoxide::solver::dns::{Dns01Solver, DnsProvider, Zone};
    use serde::Serialize;
    use std::{error::Error, time::Duration};

    /// No nameserver is known for the test names, so the propagation check is off.
    pub async fn solver() -> Dns01Solver<ChallTestSrv> {
        Dns01Solver::new(ChallTestSrv)
            .resolvers([cnames(|_| None).await])
            .propagation_timeout(Duration::ZERO)
    }

    /// Every name is a zone, and a record is known by its name.
    #[derive(Debug)]
    pub struct ChallTestSrv;

    #[async_trait::async_trait]
    impl DnsProvider for ChallTestSrv {
        async fn zone_id(
            &self,
            name: &str,
        ) -> Result<Option<String>, Box<dyn Error + Send + Sync>> {
            Ok(Some(name.to_owned()))
        }

        async fn create_record(
            &self,
            _zone: &Zone,
            fqdn: &str,
            value: &str,
        ) -> Result<String, Box<dyn Error + Send + Sync>> {
            let host = format!("{fqdn}.");
            let record = Record {
                host: &host,
                value: Some(value),
            };
            request(&format!("{}/set-txt", *CHALLTESTSRV_URL), record).await?;

            Ok(host)
        }

        async fn delete_record(
            &self,
            _zone: &Zone,
            record: &str,
        ) -> Result<(), Box<dyn Error + Send + Sync>> {
            let record = Record {
                host: record,
                value: None,
            };
            request(&format!("{}/clear-txt", *CHALLTESTSRV_URL), record).await
        }
    }

    #[derive(Debug, Serialize)]
    struct Record<'s> {
        host: &'s str,
        value: Option<&'s str>,
    }
}

#[derive(Debug, Serialize)]
struct DnsRequest<'s> {
    host: &'s str,
    #[serde(skip_serializing_if = "Option::is_none")]
    addresses: Option<&'s [&'s str]>,
}

#[derive(Debug, Serialize)]
struct Http01Request<'s> {
    token: &'s str,
    #[serde(skip_serializing_if = "Option::is_none")]
    content: Option<&'s str>,
}

/// POST `body` to a challtestsrv management endpoint.
///
/// Every call asserts a 2xx: challtestsrv answers 404 for an unknown path, so a
/// mistyped endpoint would otherwise leave challenge state behind silently.
///
/// Each call builds its own client: a pooled connection dies with the test runtime that opened it.
async fn request<S>(url: &str, body: S) -> Result<(), Box<dyn Error + Send + Sync>>
where
    S: Serialize,
{
    let request = Request::post(url).body(Full::<Bytes>::from(serde_json::to_vec(&body)?))?;
    let client = Client::builder(TokioExecutor::new()).build_http();
    let response = tokio::time::timeout(Duration::from_secs(30), client.request(request)).await??;
    if !response.status().is_success() {
        return Err(format!("{url}: {}", response.status()).into());
    }

    Ok(())
}
