use super::{account, challtestsrv, dns, names};
use legoxide::solver::dns::{Dns01Solver, DnsProvider};
use serde_json::json;
use std::{error::Error, time::Duration};
use test_log::test;

/// The challenge test server, whose DNS server is the one that Pebble asks.
struct ChallTestSrv;

#[async_trait::async_trait]
impl DnsProvider for ChallTestSrv {
    async fn create_record(
        &self,
        _: &str,
        fqdn: &str,
        value: &str,
    ) -> Result<String, Box<dyn Error + Send + Sync>> {
        let host = format!("{fqdn}.");
        challtestsrv("set-txt", json!({ "host": host, "value": value })).await?;

        Ok(host)
    }

    async fn delete_record(&self, _: &str, host: &str) -> Result<(), Box<dyn Error + Send + Sync>> {
        challtestsrv("clear-txt", json!({ "host": host })).await
    }
}

/// A solver that finds `cname` in DNS and nothing else, not even a nameserver to ask for the
/// record.
async fn solver(
    cname: impl Fn(&str) -> Option<String> + Send + 'static,
) -> Dns01Solver<ChallTestSrv> {
    Dns01Solver::new(ChallTestSrv)
        .resolvers([dns::names(&[], cname).await])
        .zones(["test"])
        .propagation_timeout(Duration::ZERO)
}

/// Two authorizations for one name, and so two TXT values at `_acme-challenge.both.test`.
#[test(tokio::test)]
async fn obtain_a_name_with_its_wildcard() {
    let account = account().await;

    let order = account.order(["both.test", "*.both.test"]);
    let certificate = order.solver(solver(|_| None).await).obtain().await.unwrap();

    assert_eq!(names(&certificate), ["*.both.test", "both.test"]);
}

/// Pebble reads the record where the CNAME points, and nowhere else.
#[test(tokio::test)]
async fn obtain_with_a_cname_into_another_zone() {
    const NAME: &str = "_acme-challenge.delegated.test.";
    const TARGET: &str = "delegated.challenges.test.";
    let account = account().await;
    let cname = json!({ "host": NAME, "target": TARGET });
    challtestsrv("set-cname", cname).await.unwrap();
    let solver = solver(|asked| (asked == NAME).then(|| TARGET.to_owned()));

    let order = account.order(["delegated.test"]).solver(solver.await);
    let certificate = order.obtain().await.unwrap();

    assert_eq!(names(&certificate), ["delegated.test"]);
}
