//! Against a CA: the local Pebble that `docker compose up -d --wait` starts.
#![allow(clippy::panic, clippy::unwrap_used)]

#[path = "../common/mod.rs"]
mod common;
#[cfg(feature = "dns-01")]
#[path = "../common/dns.rs"]
mod dns;

mod account;
mod certificate;
#[cfg(feature = "dns-01")]
mod dns01;
mod listeners;

use bytes::Bytes;
use common::{CHALLTESTSRV_URL, account, builder, names};
use http::Request;
use http_body_util::Full;
use hyper_util::{client::legacy::Client, rt::TokioExecutor};
use legoxide::{
    Error, Problem,
    solver::{Challenge, ChallengeType, Solver},
};
use serde_json::{Value, json};
use std::{error::Error as StdError, time::Duration};

/// Sends a command to Pebble's
/// [challenge test server](https://github.com/letsencrypt/pebble/tree/main/cmd/pebble-challtestsrv).
/// In the DNS that it serves to Pebble, every name leads to itself unless it is told otherwise.
async fn challtestsrv(command: &str, body: Value) -> Result<(), Box<dyn StdError + Send + Sync>> {
    let request = Request::post(format!("{}/{command}", *CHALLTESTSRV_URL))
        .body(Full::<Bytes>::from(body.to_string()))?;
    // Not shared: a connection that is kept dies with the runtime of the test that opened it.
    let client = Client::builder(TokioExecutor::new()).build_http();
    let response = tokio::time::timeout(Duration::from_secs(30), client.request(request)).await??;
    if !response.status().is_success() {
        return Err(format!("{command}: {}", response.status()).into());
    }

    Ok(())
}

/// Has the challenge test server answer HTTP-01 challenges.
struct ExternalHttp01Solver;

#[async_trait::async_trait]
impl Solver for ExternalHttp01Solver {
    fn challenge_type(&self) -> ChallengeType {
        ChallengeType::Http01
    }

    async fn present(&self, challenge: &Challenge) -> Result<(), Box<dyn StdError + Send + Sync>> {
        let (token, content) = (challenge.token(), challenge.key_authorization());
        challtestsrv("add-http01", json!({ "token": token, "content": content })).await
    }

    async fn cleanup(&self, challenge: &Challenge) -> Result<(), Box<dyn StdError + Send + Sync>> {
        challtestsrv("del-http01", json!({ "token": challenge.token() })).await
    }
}

/// What the CA said, if that is the error.
fn problem(error: Error) -> Problem {
    match error {
        Error::Server(problem) => *problem,
        error => panic!("{error:?}"),
    }
}
