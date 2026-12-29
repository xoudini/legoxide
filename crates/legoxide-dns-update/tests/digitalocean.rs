//! Live, against the real DigitalOcean API, and ignored by default. It needs an API token in
//! `DO_AUTH_TOKEN`, and the name of a domain of that account in `DNS01_DO_ZONE`. The records are
//! made under `legoxide-dns-update.$DNS01_DO_ZONE`, and deleted again.
#![allow(clippy::expect_used, clippy::unwrap_used)]

use dns_update::{DnsRecordType, DnsUpdater};
use legoxide::solver::{Challenge, Solver as _, dns::Dns01Solver};
use legoxide_dns_update::DnsUpdate;
use std::env;
use tokio::join;

/// Every step of the solver, the zone and the propagation included, with two records at one name.
#[tokio::test]
#[ignore = "talks to the real DigitalOcean API; run with --ignored"]
async fn present_and_clean_up_a_name_with_its_wildcard() {
    let [token, zone] = ["DO_AUTH_TOKEN", "DNS01_DO_ZONE"].map(|name| env::var(name).expect(name));
    let domain = format!("legoxide-dns-update.{zone}");
    let fqdn = format!("_acme-challenge.{domain}");
    let updater = DnsUpdater::new_digitalocean(token, None).unwrap();
    let records = || updater.list_rrset(&fqdn, DnsRecordType::TXT, &zone);
    let solver = Dns01Solver::new(DnsUpdate::new(updater.clone()));
    let [name, wildcard] = ["name", "wildcard"].map(|t| Challenge::new(&domain, t, t));

    let presented = join!(solver.present(&name), solver.present(&wildcard));
    let waited = join!(solver.wait(&name), solver.wait(&wildcard));
    let both = records().await;
    let first = solver.cleanup(&name).await;
    let one = records().await;
    let second = solver.cleanup(&wildcard).await;
    let none = records().await;

    // Not before now, so that a failure leaves no record behind.
    presented.0.and(presented.1).unwrap();
    waited.0.and(waited.1).unwrap();
    first.and(second).unwrap();
    let counts = [both, one, none].map(|records| records.unwrap().len());
    assert_eq!(counts, [2, 1, 0]);
}
