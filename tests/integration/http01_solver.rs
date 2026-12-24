//! Validates the crate's own [`Http01Solver`] against a real ACME server. The other HTTP-01
//! tests hand the challenge to challtestsrv.
//!
//! Pebble validates a challenge by connecting back to the address its DNS
//! server hands out, which means the test only works when the Pebble container
//! has a route to the process running the solver. `LEGOXIDE_HOST_IP` carries
//! that address: CI sets it to `10.30.50.1`, the compose network gateway.
//! Docker Desktop on macOS gives containers no route to the host at all, so
//! locally the test has to run inside a container on `legoxide_acmenet` with a
//! fixed address (`--ip 10.30.50.200 -e LEGOXIDE_HOST_IP=10.30.50.200`) and
//! with `PEBBLE_URL` and `CHALLTESTSRV_URL` naming the two containers.
//!
//! When the variable is unset the test returns at once, except in CI, where
//! it fails. That silent skip is deliberate: the alternative is a test that
//! fails on every machine without the route, which would train everyone to
//! ignore a red `cargo test`.

use super::{account, add_a_record, clear_a_record, fresh_domain, host_ip};
use legoxide::solver::Http01Solver;
use std::net::SocketAddr;
use test_log::test;

/// Pebble's `httpPort` from `pebble/config.json`: the port its validator
/// connects to for HTTP-01, and the port it names in the `Host` header.
const HTTP01_PORT: u16 = 5002;

#[test(tokio::test)]
async fn obtain_with_real_http01_solver() {
    let Some(host_ip) = host_ip() else {
        return;
    };

    let domain = fresh_domain();
    let address = SocketAddr::from(([0, 0, 0, 0], HTTP01_PORT));

    let solver = Http01Solver::new();
    let handle = solver
        .start(address)
        .await
        .unwrap_or_else(|e| panic!("bind the HTTP-01 solver on {address}: {e}"));

    // Hand Pebble's resolver the address of this process so its validator
    // connects to the solver started above instead of to challtestsrv.
    add_a_record(&domain, &host_ip).await;

    let certificate = account()
        .await
        .order([&domain])
        .solver(solver)
        .obtain()
        .await;

    // Tear down before asserting so a failed issuance does not leak the A
    // record or the listener into the rest of the suite.
    clear_a_record(&domain).await;
    handle.stop().await;

    let certificate =
        certificate.unwrap_or_else(|e| panic!("obtain a certificate for {domain}: {e}"));
    assert!(
        certificate.x509_chain().len() >= 2,
        "expected a leaf and at least one issuer, got {}",
        certificate.x509_chain().len()
    );
}
