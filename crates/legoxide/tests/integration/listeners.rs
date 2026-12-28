//! The crate's own listeners. The other tests leave HTTP-01 to the challenge test server.
//!
//! Pebble connects to them, so its container needs a route to this process. `LEGOXIDE_HOST_IP` is
//! the address it takes: in CI the gateway of the compose network. Docker Desktop on macOS gives
//! containers no route to the host. There the tests have to run in a container on
//! `legoxide_acmenet` with a fixed address (`--ip 10.30.50.200 -e LEGOXIDE_HOST_IP=10.30.50.200`),
//! and with `PEBBLE_URL` and `CHALLTESTSRV_URL` naming the two others. Without the variable the
//! tests are skipped, except in CI.

use super::{account, challtestsrv, names};
use legoxide::solver::{Http01Solver, Solver, TlsAlpn01Solver};
use serde_json::json;
use std::env;
use test_log::test;

/// A skipped test passes, so nothing else would show that CI no longer runs them.
fn host_ip() -> Option<String> {
    let host_ip = env::var("LEGOXIDE_HOST_IP").ok();
    let in_ci = env::var_os("CI").is_some();
    assert!(host_ip.is_some() || !in_ci, "LEGOXIDE_HOST_IP is not set");
    host_ip
}

/// Obtains a certificate for `domain`, whose challenge Pebble looks for at `host_ip`.
async fn obtain(domain: &str, solver: impl Solver + 'static, host_ip: &str) {
    // An address is added to those of earlier runs.
    let host = json!({ "host": domain });
    challtestsrv("clear-a", host).await.unwrap();
    let a = json!({ "host": domain, "addresses": [host_ip] });
    challtestsrv("add-a", a).await.unwrap();

    let account = account().await;
    let order = account.order([domain]).solver(solver);
    let certificate = order.obtain().await.unwrap();

    assert_eq!(names(&certificate), [domain]);
}

#[test(tokio::test)]
async fn obtain_through_the_http01_solver() {
    let Some(host_ip) = host_ip() else { return };
    let solver = Http01Solver::new();
    // The `httpPort` in `pebble/config.json`.
    let _handle = solver.start(([0, 0, 0, 0], 5002).into()).await.unwrap();

    obtain("http-01.listener.test", solver, &host_ip).await;
}

#[test(tokio::test)]
async fn obtain_through_the_tls_alpn01_solver() {
    let Some(host_ip) = host_ip() else { return };
    let solver = TlsAlpn01Solver::new();
    // The `tlsPort` in `pebble/config.json`.
    let _handle = solver.start(([0, 0, 0, 0], 5001).into()).await.unwrap();

    obtain("tls-alpn-01.listener.test", solver, &host_ip).await;
}
