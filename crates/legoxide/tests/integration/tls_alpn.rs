//! Validates the crate's own [`TlsAlpn01Solver`] against a real ACME server.
//!
//! Gated on `LEGOXIDE_HOST_IP` exactly like `http01_solver.rs`, which explains
//! why and how to set it.

use super::{account, add_a_record, clear_a_record, fresh_domain, host_ip};
use legoxide::solver::TlsAlpn01Solver;
use std::net::SocketAddr;
use test_log::test;

/// Pebble's `tlsPort` from `pebble/config.json`: the port its validator
/// connects to for TLS-ALPN-01.
const TLS_ALPN01_PORT: u16 = 5001;

#[test(tokio::test)]
async fn obtain_with_real_tls_alpn01_solver() {
    let Some(host_ip) = host_ip() else {
        return;
    };

    let domain = fresh_domain();
    let address = SocketAddr::from(([0, 0, 0, 0], TLS_ALPN01_PORT));

    let solver = TlsAlpn01Solver::new();
    let handle = solver
        .start(address)
        .await
        .unwrap_or_else(|e| panic!("bind the TLS-ALPN-01 solver on {address}: {e}"));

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
    assert_eq!(certificate.x509().subject_alt_names(), [domain]);
}
