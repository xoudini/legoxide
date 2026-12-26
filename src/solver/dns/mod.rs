//! The DNS-01 solver, and the DNS providers it publishes challenges through.
//!
//! [`Dns01Solver`] works with any [`DnsProvider`]. Two come with the crate: [`Cloudflare`] and
//! [`DigitalOcean`].

use super::{Challenge, ChallengeType, Solver};
use hickory_resolver::{
    TokioResolver,
    config::{NameServerConfig, ResolverConfig},
    net::{NetError, runtime::TokioRuntimeProvider},
    proto::rr::{
        Name, Record, RecordData, RecordType,
        rdata::{CNAME, NS, TXT},
    },
};
use parking_lot::Mutex;
use std::{
    collections::HashMap,
    error::Error,
    fmt::{Display, Formatter},
    net::SocketAddr,
    sync::Arc,
    time::Duration,
};
use tokio::time;
use tracing::{debug, instrument};

mod cloudflare;
mod digitalocean;

pub use cloudflare::{Cloudflare, CloudflareError};
pub use digitalocean::{DigitalOcean, DigitalOceanError};

/// A DNS provider's API, as far as the DNS-01 challenge needs it.
///
/// ```
/// use legoxide::solver::{
///     async_trait,
///     dns::{Dns01Solver, DnsProvider, Zone},
/// };
/// use std::error::Error;
///
/// struct MyDns;
///
/// #[async_trait]
/// impl DnsProvider for MyDns {
///     async fn zone_id(&self, name: &str) -> Result<Option<String>, Box<dyn Error + Send + Sync>> {
///         // Ask the API for a zone called `name`.
///         Ok((name == "example.com").then(|| "zone-1".to_owned()))
///     }
///
///     async fn create_record(
///         &self,
///         zone: &Zone,
///         fqdn: &str,
///         value: &str,
///     ) -> Result<String, Box<dyn Error + Send + Sync>> {
///         // Create a TXT record in `zone.id`, named `fqdn` or `zone.relative_name(fqdn)`.
///         Ok("record-1".to_owned())
///     }
///
///     async fn delete_record(
///         &self,
///         zone: &Zone,
///         record: &str,
///     ) -> Result<(), Box<dyn Error + Send + Sync>> {
///         Ok(())
///     }
/// }
///
/// let solver = Dns01Solver::new(MyDns);
/// ```
#[async_trait::async_trait]
pub trait DnsProvider: Send + Sync {
    /// The provider's ID for the zone named `name`, or `None` if the account has no such zone.
    /// Called for the record's name and each of its parents, most specific first.
    async fn zone_id(&self, name: &str) -> Result<Option<String>, Box<dyn Error + Send + Sync>>;

    /// Creates a TXT record holding `value` at `fqdn`, and returns a handle for deleting it:
    /// the record's ID, or whatever else `delete_record` needs to find the record again.
    ///
    /// The challenges of an order are published at the same time, and two of them can share a
    /// name: `example.com` and `*.example.com` both answer at `_acme-challenge.example.com`. So
    /// the record is added to those already at `fqdn`, and replaces none of them.
    async fn create_record(
        &self,
        zone: &Zone,
        fqdn: &str,
        value: &str,
    ) -> Result<String, Box<dyn Error + Send + Sync>>;

    /// Deletes a record that `create_record` made, succeeding if it is already gone.
    async fn delete_record(
        &self,
        zone: &Zone,
        record: &str,
    ) -> Result<(), Box<dyn Error + Send + Sync>>;

    /// How long to wait between propagation checks. 2 seconds.
    fn interval(&self) -> Duration {
        Duration::from_secs(2)
    }
}

/// A zone at a DNS provider.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct Zone {
    /// The zone's name, such as `example.com`.
    pub name: String,
    /// The provider's ID for the zone, as [`DnsProvider::zone_id`] returned it.
    pub id: String,
}

impl Zone {
    /// The zone called `name`, which the provider knows as `id`.
    pub fn new(name: impl Into<String>, id: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            id: id.into(),
        }
    }

    /// `fqdn` relative to the zone, which is how most APIs want a record named: `@` for the zone
    /// itself, and `fqdn` unchanged if it is not in the zone.
    #[must_use]
    pub fn relative_name(&self, fqdn: &str) -> String {
        let fqdn = fqdn.trim_end_matches('.');
        let zone = self.name.trim_end_matches('.');

        let mut labels = Vec::new();
        let mut rest = fqdn;

        loop {
            if rest.eq_ignore_ascii_case(zone) {
                return if labels.is_empty() {
                    String::from("@")
                } else {
                    labels.join(".")
                };
            }

            let Some((label, parent)) = rest.split_once('.') else {
                return fqdn.to_owned();
            };

            labels.push(label);
            rest = parent;
        }
    }
}

/// Why [`Dns01Solver`] could not publish a challenge, other than an error of the provider's.
#[derive(Debug)]
#[non_exhaustive]
pub enum Dns01Error {
    /// Neither the record's name nor a parent of it is a zone at the provider.
    UnknownZone(String),
    /// A name that the CA or a CNAME gave is not a domain name.
    InvalidDomain(String),
    /// DNS did not say where the record belongs.
    Resolve {
        /// The name that was asked about.
        name: String,
        /// What went wrong.
        error: Box<dyn Error + Send + Sync>,
    },
}

impl Error for Dns01Error {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Resolve { error, .. } => Some(error.as_ref()),
            Self::UnknownZone(_) | Self::InvalidDomain(_) => None,
        }
    }
}

impl Display for Dns01Error {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownZone(fqdn) => write!(f, "no zone at the provider contains {fqdn:?}"),
            Self::InvalidDomain(domain) => write!(f, "{domain:?} is not a domain name"),
            Self::Resolve { name, .. } => write!(f, "could not look up {name:?}"),
        }
    }
}

/// Answers DNS-01 challenges through a [`DnsProvider`], and waits until every authoritative
/// nameserver of the zone serves the record. Clones share their challenges.
///
/// Where `_acme-challenge.<domain>` is a CNAME, the record is made where that points, so the
/// provider needs no access to the domain's own zone. The CNAME of a wildcard is not followed: the
/// record takes its place.
///
/// To choose the provider at run time, box the solver: a `Box<dyn Solver>` is a [`Solver`] too.
#[derive(Clone, Debug)]
pub struct Dns01Solver<P> {
    provider: P,
    // The zone and the record of each token.
    records: Arc<Mutex<HashMap<String, (Zone, String)>>>,
    // None are the system's.
    resolvers: Vec<SocketAddr>,
    propagation_timeout: Duration,
    propagation_interval: Duration,
}

impl<P: DnsProvider> Dns01Solver<P> {
    /// A solver that publishes its challenges through `provider`.
    pub fn new(provider: P) -> Self {
        Self {
            propagation_interval: provider.interval(),
            provider,
            records: Arc::default(),
            resolvers: Vec::new(),
            propagation_timeout: Duration::from_secs(120),
        }
    }

    /// The recursive resolvers to ask for CNAMEs and nameservers, in place of the system's.
    ///
    /// They are asked about the challenge's name before the record is there, and can remember that
    /// nothing was. A CA that uses the same resolver is then told so too, and refuses the
    /// challenge: name one here that it does not use.
    #[must_use]
    pub fn resolvers(mut self, addresses: impl IntoIterator<Item = SocketAddr>) -> Self {
        self.resolvers = addresses.into_iter().collect();
        self
    }

    /// How long to wait for the challenge record to reach every authoritative nameserver of
    /// the zone before giving up. Defaults to 120 seconds; [`Duration::ZERO`] skips the check.
    #[must_use]
    pub const fn propagation_timeout(mut self, timeout: Duration) -> Self {
        self.propagation_timeout = timeout;
        self
    }

    /// How long to wait before each propagation check. Defaults to [`DnsProvider::interval`].
    #[must_use]
    pub const fn propagation_interval(mut self, interval: Duration) -> Self {
        self.propagation_interval = interval;
        self
    }

    /// The name at which the CA reads the record for `domain`: the challenge's own, or the one
    /// that the CNAMEs from there lead to.
    async fn record_name(&self, domain: &str) -> Result<String, Dns01Error> {
        let mut name = format!("_acme-challenge.{domain}");

        for _ in 0..=10 {
            // The name comes from the CA or from DNS, and goes into DNS queries and API paths.
            let in_a_name = |byte: u8| byte.is_ascii_alphanumeric() || b"-_.".contains(&byte);
            if !name.bytes().all(in_a_name) {
                return Err(Dns01Error::InvalidDomain(name));
            }

            let Some(target) = self.cname(&name).await? else {
                return Ok(name);
            };

            // A wildcard answers for names that do not exist, and the record makes this one exist.
            let (_, parent) = name.split_once('.').unwrap_or_default();
            if self.cname(&format!("*.{parent}")).await?.as_ref() == Some(&target) {
                return Ok(name);
            }

            name = target;
        }

        Err(Dns01Error::Resolve {
            name,
            error: "more than ten CNAMEs lead to it".into(),
        })
    }

    /// Where the CNAME at `name` points, if there is one.
    async fn cname(&self, name: &str) -> Result<Option<String>, Dns01Error> {
        let records = records(&self.resolvers, name, RecordType::CNAME).await?;

        Ok(records.iter().find_map(|record| {
            let CNAME(target) = CNAME::try_borrow(&record.data)?;
            Some(target.to_ascii().trim_end_matches('.').to_ascii_lowercase())
        }))
    }

    /// The zone holding `fqdn`, found by asking the provider about it and each of its parents.
    async fn zone_for(&self, fqdn: &str) -> Result<Zone, Box<dyn Error + Send + Sync>> {
        let mut first_error = None;
        for name in zone_candidates(fqdn) {
            match self.provider.zone_id(name).await {
                Ok(Some(id)) => return Ok(Zone::new(name, id)),
                Ok(None) => {}
                Err(error) => {
                    debug!(zone = name, %error, "zone lookup failed");
                    first_error.get_or_insert(error);
                }
            }
        }

        Err(first_error.unwrap_or_else(|| Dns01Error::UnknownZone(fqdn.to_owned()).into()))
    }
}

#[async_trait::async_trait]
impl<P: DnsProvider> Solver for Dns01Solver<P> {
    fn challenge_type(&self) -> ChallengeType {
        ChallengeType::Dns01
    }

    #[instrument(skip_all, err, fields(domain = %challenge.domain(), token = %challenge.token()))]
    async fn present(&self, challenge: &Challenge) -> Result<(), Box<dyn Error + Send + Sync>> {
        let value = challenge.dns_value();
        let fqdn = self.record_name(challenge.domain()).await?;
        let zone = self.zone_for(&fqdn).await?;
        let record = self.provider.create_record(&zone, &fqdn, &value).await?;

        // Kept before waiting, so that the record is cleaned up if the wait fails.
        self.records
            .lock()
            .insert(challenge.token().to_owned(), (zone.clone(), record));

        if !self.propagation_timeout.is_zero() {
            poll(
                || authorities(&self.resolvers, &zone.name),
                &fqdn,
                &value,
                self.propagation_timeout,
                self.propagation_interval,
            )
            .await?;
        }

        Ok(())
    }

    #[instrument(skip_all, err, fields(domain = %challenge.domain(), token = %challenge.token()))]
    async fn cleanup(&self, challenge: &Challenge) -> Result<(), Box<dyn Error + Send + Sync>> {
        let record = self.records.lock().remove(challenge.token());
        let Some((zone, record)) = record else {
            return Ok(());
        };

        self.provider.delete_record(&zone, &record).await
    }
}

/// A provider's API: where it is, and the bearer token for it, which is redacted when printed.
#[derive(Clone, Debug)]
struct Api {
    client: crate::http::Client,
    base_url: String,
    authorization: http::HeaderValue,
}

impl Api {
    fn new(name: &'static str, base_url: &str, token: &str) -> Result<Self, crate::Error> {
        let mut authorization =
            http::HeaderValue::try_from(format!("Bearer {token}")).map_err(|e| {
                crate::Error::InvalidSolverConfiguration {
                    name,
                    error: e.to_string().into(),
                }
            })?;
        authorization.set_sensitive(true);

        Ok(Self {
            client: crate::http::Client::new(&[])?,
            base_url: base_url.to_owned(),
            authorization,
        })
    }

    /// Sends a request with `body` as its JSON, or without a body if that is empty.
    async fn send(
        &self,
        method: http::Method,
        path: &str,
        body: Vec<u8>,
    ) -> Result<http::Response<bytes::Bytes>, Box<dyn Error + Send + Sync>> {
        let request = http::Request::builder()
            .method(method)
            .uri(format!("{}{path}", self.base_url))
            .header(http::header::AUTHORIZATION, &self.authorization)
            .header(http::header::CONTENT_TYPE, "application/json")
            .body(body.into())
            .map_err(|e| e.to_string())?;

        Ok(self.client.send(request).await?)
    }
}

/// The requests a canned server received, each as `"{method} {target} {authorization} {body}"`.
/// All of them must be marked as JSON.
#[cfg(test)]
async fn requests(server: tokio::task::JoinHandle<Vec<String>>) -> Vec<String> {
    let summary = |request: String| -> String {
        let (head, body) = request.split_once("\r\n\r\n").unwrap();
        let (line, head) = head.split_once(" HTTP/1.1\r\n").unwrap();
        assert!(head.contains("content-type: application/json"), "{head}");
        let (_, authorization) = head.split_once("authorization: ").unwrap();
        let authorization = authorization.lines().next().unwrap();
        format!("{line} {authorization} {body}").trim_end().into()
    };
    // The server finishes only once every response is taken, so a missing request must fail
    // the test rather than hang it.
    let received = time::timeout(Duration::from_secs(5), server).await;
    let received = received.expect("the server is still waiting for a request");
    received.unwrap().into_iter().map(summary).collect()
}

/// Candidate zone names for `fqdn`: itself and its parents, stopping before the TLD.
fn zone_candidates(fqdn: &str) -> impl Iterator<Item = &str> {
    std::iter::successors(Some(fqdn.trim_end_matches('.')), |name| {
        Some(name.split_once('.')?.1)
    })
    .filter(|candidate| candidate.contains('.'))
}

/// Why the propagation wait of [`Dns01Solver`] failed.
#[derive(Debug)]
#[non_exhaustive]
pub enum PropagationError {
    /// The zone's authoritative nameservers could not be determined.
    Resolve(Box<dyn Error + Send + Sync>),
    /// The record was not served by every authoritative nameserver in time.
    Timeout {
        /// The name that was polled.
        fqdn: String,
    },
}

impl Error for PropagationError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Resolve(e) => Some(e.as_ref()),
            Self::Timeout { .. } => None,
        }
    }
}

impl Display for PropagationError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Resolve(_) => write!(f, "could not resolve the zone's nameservers"),
            Self::Timeout { fqdn } => write!(f, "timed out waiting for {fqdn} to propagate"),
        }
    }
}

type Nameservers = Vec<(Name, Vec<NameServerConfig>)>;

fn name_server(address: SocketAddr) -> NameServerConfig {
    let mut server = NameServerConfig::udp_and_tcp(address.ip());
    for connection in &mut server.connections {
        connection.port = address.port();
    }
    server
}

/// A resolver that asks `addresses`, or the system's if there are none.
fn resolver(addresses: &[SocketAddr]) -> Result<TokioResolver, NetError> {
    if addresses.is_empty() {
        return TokioResolver::builder_tokio()?.build();
    }

    let servers = addresses.iter().copied().map(name_server).collect();
    let config = ResolverConfig::from_parts(None, vec![], servers);
    TokioResolver::builder_with_config(config, TokioRuntimeProvider::default()).build()
}

/// The records of one type at `name`. That there are none is not an error.
async fn records(
    resolvers: &[SocketAddr],
    name: &str,
    record_type: RecordType,
) -> Result<Vec<Record>, Dns01Error> {
    let lookup = async {
        resolver(resolvers)?
            .lookup(absolute(name), record_type)
            .await
    };

    match lookup.await {
        Ok(lookup) => Ok(lookup.answers().to_vec()),
        Err(error) if error.is_no_records_found() => Ok(Vec::new()),
        Err(error) => Err(Dns01Error::Resolve {
            name: name.to_owned(),
            error: error.to_string().into(),
        }),
    }
}

/// Keeps the resolver's error as text, so that its type is not exposed.
#[expect(clippy::needless_pass_by_value, reason = "an argument of `map_err`")]
fn unresolved(error: NetError) -> PropagationError {
    PropagationError::Resolve(error.to_string().into())
}

/// The zone's authoritative nameservers and their addresses.
async fn authorities(
    resolvers: &[SocketAddr],
    zone: &str,
) -> Result<Nameservers, PropagationError> {
    let resolver = resolver(resolvers).map_err(unresolved)?;
    let nameservers = resolver
        .ns_lookup(absolute(zone))
        .await
        .map_err(unresolved)?;

    let mut authorities = Vec::new();
    for record in nameservers.answers() {
        let Some(NS(nameserver)) = NS::try_borrow(&record.data) else {
            continue;
        };

        // The CA may ask a nameserver this machine cannot find, so it cannot be skipped.
        let addresses = resolver
            .lookup_ip(nameserver.clone())
            .await
            .map_err(unresolved)?;
        let server_configs = addresses.iter().map(NameServerConfig::udp_and_tcp);
        authorities.push((nameserver.clone(), server_configs.collect()));
    }

    if authorities.is_empty() {
        return Err(PropagationError::Resolve(
            "the zone has no nameservers".into(),
        ));
    }

    Ok(authorities)
}

/// Asks each nameserver, at any of its addresses, once per `interval` until all of them serve
/// `expected` as a TXT record at `fqdn`, or `timeout` elapses. Finding the nameservers counts
/// towards `timeout`, and is tried again after `interval` if it fails: a resolver that has a bad
/// moment is no reason to give the order up.
async fn poll<F: Future<Output = Result<Nameservers, PropagationError>>>(
    nameservers: impl Fn() -> F + Sync,
    fqdn: &str,
    expected: &str,
    timeout: Duration,
    interval: Duration,
) -> Result<(), PropagationError> {
    let name = absolute(fqdn);
    // Why the nameservers are not found yet, which is the error if time runs out before they are.
    let mut not_found = None;
    let polled = time::timeout(timeout, async {
        let found = loop {
            match nameservers().await {
                Ok(found) => break found,
                Err(error) => {
                    debug!(?error, "nameserver lookup failed");
                    not_found = Some(error);
                }
            }
            time::sleep(interval).await;
        };
        not_found = None;

        let mut authorities = Vec::new();
        for (nameserver, server_configs) in found {
            let config = ResolverConfig::from_parts(None, vec![], server_configs);
            let mut resolver =
                TokioResolver::builder_with_config(config, TokioRuntimeProvider::default());
            // The nameserver is asked for its own answer, as the CA asks it.
            resolver.options_mut().recursion_desired = false;
            authorities.push((nameserver, resolver.build().map_err(unresolved)?));
        }

        // A nameserver can keep giving the answer it gave first for a while, so the first
        // question waits too: asked before the record is there, it delays seeing the record.
        loop {
            time::sleep(interval).await;
            if served_by_all(&authorities, &name, expected).await {
                return Ok(());
            }
        }
    })
    .await;

    polled.unwrap_or_else(|_| {
        Err(not_found.unwrap_or_else(|| PropagationError::Timeout {
            fqdn: fqdn.to_owned(),
        }))
    })
}

/// Whether every authoritative nameserver currently serves `expected` at `name`.
async fn served_by_all(authorities: &[(Name, TokioResolver)], name: &str, expected: &str) -> bool {
    for (nameserver, authority) in authorities {
        // The record was just created, so never answer from cache.
        authority.clear_cache();

        let served = match authority.txt_lookup(name).await {
            Ok(lookup) => txt_matches(
                lookup
                    .answers()
                    .iter()
                    .filter_map(|record| TXT::try_borrow(&record.data)),
                expected,
            ),
            // The record may simply not be there yet, but it may also be REFUSED or unreachable.
            Err(error) => {
                debug!(%error, %nameserver, "TXT lookup failed");
                false
            }
        };

        if !served {
            return false;
        }
    }

    true
}

/// `name` with a trailing dot, so lookups skip the resolver's search list.
fn absolute(name: &str) -> String {
    format!("{}.", name.trim_end_matches('.'))
}

/// Whether any of `records` carries exactly `expected`.
fn txt_matches<'a>(records: impl IntoIterator<Item = &'a TXT>, expected: &str) -> bool {
    // A TXT record is a sequence of character strings; the value is their concatenation.
    records
        .into_iter()
        .any(|record| record.txt_data.concat() == expected.as_bytes())
}

#[cfg(test)]
#[path = "../../../tests/common/dns.rs"]
mod dns_server;

#[cfg(test)]
mod tests {
    use super::{
        Dns01Error, Dns01Solver, DnsProvider, Nameservers, PropagationError, Zone,
        dns_server::{cnames, serve},
        name_server, poll, txt_matches, zone_candidates,
    };
    use crate::solver::{Challenge, Solver};
    use hickory_resolver::{
        config::NameServerConfig,
        proto::{
            op::ResponseCode,
            rr::{Name, RData, Record, rdata::TXT},
        },
    };
    use parking_lot::Mutex;
    use std::{
        error::Error,
        future::{Ready, pending, ready},
        sync::atomic::{AtomicBool, Ordering},
        time::{Duration, Instant},
    };
    use tokio::time;

    /// The TXT value of [`challenge`].
    const VALUE: &str = "hbBEMhGF92AesrFUNPnnzcVQvFzJ-pqyfJrhRpGkT_8";

    fn challenge(domain: &str) -> Challenge {
        Challenge::new(domain, "token", "key-authorization")
    }

    /// A provider with the zones named in `zones`, whose lookups fail for the names in `failing`,
    /// and which logs what it is asked.
    struct Memory {
        zones: &'static [&'static str],
        failing: &'static [&'static str],
        log: Mutex<Vec<String>>,
    }

    #[async_trait::async_trait]
    impl DnsProvider for Memory {
        async fn zone_id(
            &self,
            name: &str,
        ) -> Result<Option<String>, Box<dyn Error + Send + Sync>> {
            self.log.lock().push(format!("zone {name}"));
            if self.failing.contains(&name) {
                return Err("the lookup failed".into());
            }
            Ok(self.zones.contains(&name).then(|| name.to_uppercase()))
        }

        async fn create_record(
            &self,
            zone: &Zone,
            fqdn: &str,
            value: &str,
        ) -> Result<String, Box<dyn Error + Send + Sync>> {
            let Zone { name, id } = zone;
            self.log
                .lock()
                .push(format!("create {fqdn} {value} in {name} {id}"));
            Ok(format!("record-in-{name}"))
        }

        async fn delete_record(
            &self,
            zone: &Zone,
            record: &str,
        ) -> Result<(), Box<dyn Error + Send + Sync>> {
            let Zone { name, id } = zone;
            self.log
                .lock()
                .push(format!("delete {record} in {name} {id}"));
            Ok(())
        }
    }

    /// A solver in whose DNS there is nothing.
    async fn solver(
        zones: &'static [&'static str],
        failing: &'static [&'static str],
    ) -> Dns01Solver<Memory> {
        let provider = Memory {
            zones,
            failing,
            log: Mutex::default(),
        };
        Dns01Solver::new(provider)
            .propagation_timeout(Duration::ZERO)
            .resolvers([cnames(|_| None).await])
    }

    #[tokio::test]
    async fn present_then_cleanup_deletes_the_created_record() {
        let solver = solver(&["example.com"], &[]).await;

        solver.present(&challenge("www.example.com")).await.unwrap();
        solver.cleanup(&challenge("www.example.com")).await.unwrap();

        assert_eq!(
            *solver.provider.log.lock(),
            [
                "zone _acme-challenge.www.example.com",
                "zone www.example.com",
                "zone example.com",
                &format!(
                    "create _acme-challenge.www.example.com {VALUE} in example.com EXAMPLE.COM"
                ),
                "delete record-in-example.com in example.com EXAMPLE.COM",
            ]
        );
    }

    #[tokio::test]
    async fn the_record_is_made_where_a_cname_points() {
        let resolver = cnames(|name| match name {
            "_acme-challenge.www.example.com." => Some("www.challenges.test.".into()),
            "www.challenges.test." => Some("WWW.Example.NET.".into()),
            _ => None,
        });
        let solver = solver(&["example.com", "www.example.net"], &[]).await;
        let solver = solver.resolvers([resolver.await]);

        solver.present(&challenge("www.example.com")).await.unwrap();

        assert_eq!(
            *solver.provider.log.lock(),
            [
                "zone www.example.net",
                &format!("create www.example.net {VALUE} in www.example.net WWW.EXAMPLE.NET"),
            ]
        );
    }

    /// The record makes the challenge's name exist, and a wildcard gives way to that.
    #[tokio::test]
    async fn the_cname_of_a_wildcard_is_not_followed() {
        let resolver = cnames(|name| {
            let wildcard = name.ends_with(".example.com.");
            wildcard.then(|| "lb.example.net.".into())
        });
        let solver = solver(&["example.com"], &[]).await;
        let solver = solver.resolvers([resolver.await]);

        solver.present(&challenge("example.com")).await.unwrap();

        let log = solver.provider.log.lock();
        let created = log.last().unwrap();
        assert!(
            created.starts_with("create _acme-challenge.example.com "),
            "{created}"
        );
    }

    #[tokio::test]
    async fn ten_cnames_are_followed_and_no_more() {
        // Each number leads to the one below it.
        let resolver = cnames(|name| {
            let name = name.trim_start_matches("_acme-challenge.");
            let number: u8 = name.split('.').next()?.parse().ok()?;
            Some(format!("{}.example.com.", number.checked_sub(1)?))
        });
        let solver = solver(&["example.com"], &[]).await;
        let solver = solver.resolvers([resolver.await]);

        solver.present(&challenge("10.example.com")).await.unwrap();
        let error = solver
            .present(&challenge("11.example.com"))
            .await
            .unwrap_err();

        assert!(
            matches!(error.downcast_ref(), Some(Dns01Error::Resolve { .. })),
            "{error}"
        );
    }

    #[tokio::test]
    async fn a_failed_lookup_is_not_the_absence_of_a_cname() {
        let resolver = serve(|_| Err(ResponseCode::ServFail)).await;
        let solver = solver(&["example.com"], &[]).await.resolvers([resolver]);

        let error = solver.present(&challenge("example.com")).await.unwrap_err();

        assert!(
            matches!(
                error.downcast_ref(),
                Some(Dns01Error::Resolve { name, .. }) if name == "_acme-challenge.example.com"
            ),
            "{error}"
        );
        assert_eq!(*solver.provider.log.lock(), [""; 0]);
    }

    #[tokio::test]
    async fn a_record_that_does_not_propagate_is_still_cleaned_up() {
        // The zone has no nameservers in DNS, so the record cannot be seen to propagate.
        let solver = solver(&["example.com"], &[])
            .await
            .propagation_timeout(Duration::from_millis(1));

        let presented = solver.present(&challenge("example.com")).await;
        solver.cleanup(&challenge("example.com")).await.unwrap();

        assert!(presented.is_err());
        assert!(solver.provider.log.lock()[3].starts_with("delete "));
    }

    #[tokio::test]
    async fn the_zone_walk_continues_past_a_failing_candidate() {
        let solver = solver(&["example.com"], &["www.example.com"]).await;

        solver.present(&challenge("www.example.com")).await.unwrap();

        assert!(solver.provider.log.lock()[3].starts_with("create "));
    }

    #[tokio::test]
    async fn a_more_specific_zone_wins_after_its_parent_was_used() {
        let solver = solver(&["example.com", "sub.example.com"], &[]).await;

        for (domain, token) in [("example.com", "parent"), ("host.sub.example.com", "child")] {
            let challenge = Challenge::new(domain, token, "key-authorization");
            solver.present(&challenge).await.unwrap();
        }

        let log = solver.provider.log.lock();
        let created = log.last().unwrap();
        assert!(
            created.ends_with(" in sub.example.com SUB.EXAMPLE.COM"),
            "{created}"
        );
    }

    #[tokio::test]
    async fn a_walk_that_finds_no_zone_reports_the_lookup_that_failed() {
        let solver = solver(&[], &["example.com"]).await;

        let error = solver
            .present(&challenge("www.example.com"))
            .await
            .unwrap_err();

        assert_eq!(error.to_string(), "the lookup failed");
    }

    #[tokio::test]
    async fn no_zone_at_the_provider_is_an_unknown_zone() {
        let solver = solver(&[], &[]).await;

        let error = solver
            .present(&challenge("www.example.com"))
            .await
            .unwrap_err();

        assert!(
            matches!(
                error.downcast_ref(),
                Some(Dns01Error::UnknownZone(fqdn)) if fqdn == "_acme-challenge.www.example.com"
            ),
            "{error}"
        );
    }

    #[tokio::test]
    async fn a_name_that_is_not_a_domain_is_refused_before_any_request() {
        let solver = solver(&[], &[]).await;

        let error = solver
            .present(&challenge("x/../../account"))
            .await
            .unwrap_err();

        assert!(
            matches!(error.downcast_ref(), Some(Dns01Error::InvalidDomain(_))),
            "{error}"
        );
        assert_eq!(
            error.to_string(),
            r#""_acme-challenge.x/../../account" is not a domain name"#
        );
        assert_eq!(*solver.provider.log.lock(), [""; 0]);
    }

    #[tokio::test]
    async fn cleanup_of_an_unknown_token_asks_nothing() {
        let solver = solver(&[], &[]).await;

        solver.cleanup(&challenge("example.com")).await.unwrap();

        assert_eq!(*solver.provider.log.lock(), [""; 0]);
    }

    #[test]
    fn relative_name_of_the_apex() {
        let zone = Zone::new("example.com", "id");

        assert_eq!(
            zone.relative_name("_acme-challenge.example.com."),
            "_acme-challenge"
        );
    }

    #[test]
    fn relative_name_ignores_case_and_trailing_dots() {
        let zone = Zone::new("example.com.", "id");

        assert_eq!(
            zone.relative_name("_acme-challenge.Example.COM."),
            "_acme-challenge"
        );
    }

    #[test]
    fn relative_name_of_the_zone_itself() {
        let zone = Zone::new("example.com", "id");

        assert_eq!(zone.relative_name("example.com"), "@");
    }

    #[test]
    fn relative_name_outside_the_zone_is_unchanged() {
        let zone = Zone::new("example.com", "id");

        assert_eq!(
            zone.relative_name("_acme-challenge.example.net"),
            "_acme-challenge.example.net"
        );
    }

    #[test]
    fn zone_candidates_are_the_name_and_its_parents_without_the_tld() {
        assert_eq!(
            zone_candidates("_acme-challenge.example.com.").collect::<Vec<_>>(),
            ["_acme-challenge.example.com", "example.com"]
        );
        assert_eq!(zone_candidates("localhost").collect::<Vec<_>>(), [""; 0]);
    }

    /// A nameserver that answers every query with a TXT record holding `value`, unless the query
    /// asks it to recurse.
    async fn nameserver(value: &'static str) -> (Name, Vec<NameServerConfig>) {
        let address = serve(move |query| {
            let value = if query.metadata.recursion_desired {
                "recursion desired"
            } else {
                value
            };
            let name = query.queries[0].name().clone();
            let txt = RData::TXT(TXT::try_from(value.to_owned()).unwrap());
            Ok(vec![Record::from_rdata(name, 0, txt)])
        });

        (Name::root(), vec![name_server(address.await)])
    }

    #[tokio::test]
    async fn poll_succeeds_once_every_nameserver_serves_the_value() {
        let nameservers = vec![nameserver("digest").await, nameserver("digest").await];

        let result = poll(
            || ready(Ok(nameservers.clone())),
            "_acme-challenge.example.com",
            "digest",
            Duration::from_secs(5),
            Duration::from_millis(10),
        )
        .await;

        assert!(result.is_ok(), "{result:?}");
    }

    #[tokio::test]
    async fn the_first_question_waits_one_interval() {
        let interval = Duration::from_millis(50);
        let nameservers = vec![nameserver("digest").await];
        let started = Instant::now();

        poll(
            || ready(Ok(nameservers.clone())),
            "_acme-challenge.example.com",
            "digest",
            Duration::from_secs(5),
            interval,
        )
        .await
        .unwrap();

        assert!(started.elapsed() >= interval);
    }

    #[tokio::test]
    async fn poll_times_out_while_a_nameserver_lacks_the_value() {
        let nameservers = vec![nameserver("digest").await, nameserver("stale").await];

        let result = poll(
            || ready(Ok(nameservers.clone())),
            "_acme-challenge.example.com",
            "digest",
            Duration::from_millis(100),
            Duration::from_millis(10),
        )
        .await;

        assert!(
            matches!(result, Err(PropagationError::Timeout { .. })),
            "{result:?}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn poll_times_out_while_the_nameservers_are_being_found() {
        let result = poll(
            pending,
            "_acme-challenge.example.com",
            "digest",
            Duration::from_secs(120),
            Duration::from_secs(2),
        )
        .await;

        assert!(
            matches!(result, Err(PropagationError::Timeout { .. })),
            "{result:?}"
        );
    }

    /// A lookup that fails the first time it is made, and finds `nameservers` after that.
    fn found_at_the_second_try(
        nameservers: Nameservers,
    ) -> impl Fn() -> Ready<Result<Nameservers, PropagationError>> {
        let failed = AtomicBool::new(false);
        move || {
            ready(if failed.swap(true, Ordering::Relaxed) {
                Ok(nameservers.clone())
            } else {
                Err(PropagationError::Resolve("no answer".into()))
            })
        }
    }

    #[tokio::test]
    async fn poll_looks_for_the_nameservers_again_after_a_failed_lookup() {
        let nameservers = vec![nameserver("digest").await];

        let result = poll(
            found_at_the_second_try(nameservers),
            "_acme-challenge.example.com",
            "digest",
            Duration::from_secs(5),
            Duration::from_millis(10),
        )
        .await;

        assert!(result.is_ok(), "{result:?}");
    }

    #[tokio::test]
    async fn a_failed_lookup_is_not_the_error_once_the_nameservers_are_found() {
        let nameservers = vec![nameserver("stale").await];

        let result = poll(
            found_at_the_second_try(nameservers),
            "_acme-challenge.example.com",
            "digest",
            Duration::from_millis(100),
            Duration::from_millis(10),
        )
        .await;

        assert!(
            matches!(result, Err(PropagationError::Timeout { .. })),
            "{result:?}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn nameservers_that_are_never_found_are_the_error_once_time_is_up() {
        let timeout = Duration::from_secs(120);
        let started = time::Instant::now();

        let result = poll(
            || ready(Err(PropagationError::Resolve("no answer".into()))),
            "_acme-challenge.example.com",
            "digest",
            timeout,
            Duration::from_secs(2),
        )
        .await;

        assert!(
            matches!(result, Err(PropagationError::Resolve(_))),
            "{result:?}"
        );
        assert!(started.elapsed() >= timeout, "{:?}", started.elapsed());
    }

    #[test]
    fn txt_matches_joins_character_strings() {
        let record = TXT::try_new(["abc", "def"].map(str::as_bytes).into_iter()).unwrap();

        assert!(txt_matches([&record], "abcdef"));
        assert!(!txt_matches([&record], "abc"));
    }

    #[test]
    fn txt_matches_any_record_at_the_name() {
        let other = TXT::try_from(String::from("other")).unwrap();
        let wanted = TXT::try_from(String::from("wanted")).unwrap();

        assert!(txt_matches([&other, &wanted], "wanted"));
        assert!(!txt_matches([&other], "wanted"));
    }

    #[tokio::test]
    async fn credentials_are_never_printed() {
        const TOKEN: &str = "token-0123456789";

        let api = super::Api::new("test", "https://api.test", TOKEN).unwrap();
        let output = format!("{api:?}");

        assert!(!output.contains(TOKEN), "the token leaked into {output}");
        assert!(super::Api::new("test", "https://api.test", "not\na token").is_err());
    }
}
