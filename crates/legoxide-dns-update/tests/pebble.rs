//! A certificate from the local Pebble, through the provider that dns-update has for its challenge
//! test server.
#![allow(clippy::expect_used, clippy::unwrap_used)]

use dns_update::DnsUpdater;
use legoxide::solver::dns::Dns01Solver;
use legoxide_dns_update::DnsUpdate;
use std::time::Duration;

#[allow(dead_code)]
#[path = "../../legoxide/tests/common/mod.rs"]
mod common;
#[path = "../../legoxide/tests/common/dns.rs"]
mod dns;

#[tokio::test]
async fn obtain_a_name_with_its_wildcard() {
    let updater = DnsUpdater::new_pebble(&*common::CHALLTESTSRV_URL, None);
    // The challenge test server answers neither for a zone nor for its nameservers.
    let solver = Dns01Solver::new(DnsUpdate::new(updater))
        .resolvers([dns::names(&[], |_| None).await])
        .zones(["test"])
        .propagation_timeout(Duration::ZERO);

    let account = common::account().await;
    let order = account.order(["adapter.test", "*.adapter.test"]);
    let certificate = order.solver(solver).obtain().await.unwrap();

    let mut names = certificate.x509().subject_alt_names().to_vec();
    names.sort_unstable();
    assert_eq!(names, ["*.adapter.test", "adapter.test"]);
}
