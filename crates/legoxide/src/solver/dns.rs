//! The DNS-01 solver.
//!
//! [`Dns01Solver`] publishes its challenges through a [`DnsProvider`]: one of your own, or one of
//! the many in [`legoxide-dns-update`](https://docs.rs/legoxide-dns-update).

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
use std::{
    collections::HashMap,
    error::Error,
    fmt::{Display, Formatter},
    iter,
    net::SocketAddr,
    sync::Arc,
    time::Duration,
};
use tokio::{sync::Mutex, time};
use tracing::{debug, instrument};

/// A DNS provider's API, as far as the DNS-01 challenge needs it.
///
/// Give its client a timeout: the solver waits for a call as long as it takes, and makes the next
/// one only then.
///
/// ```
/// use legoxide::solver::{
///     async_trait,
///     dns::{Dns01Solver, DnsProvider},
/// };
/// use std::error::Error;
///
/// struct MyDns;
///
/// #[async_trait]
/// impl DnsProvider for MyDns {
///     async fn create_record(
///         &self,
///         zone: &str,
///         fqdn: &str,
///         value: &str,
///     ) -> Result<String, Box<dyn Error + Send + Sync>> {
///         // Ask the API for a TXT record in `zone`.
///         Ok("record-1".to_owned())
///     }
///
///     async fn delete_record(
///         &self,
///         zone: &str,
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
    /// Creates a TXT record holding `value` at `fqdn`, in the zone named `zone`, and returns a
    /// handle for deleting it: the record's ID, or whatever else `delete_record` needs to find the
    /// record again. For an API that names a record relative to its zone, `fqdn` ends in `zone`.
    ///
    /// Two challenges of an order can share a name: `example.com` and `*.example.com` both answer
    /// at `_acme-challenge.example.com`. So the record is added to those already at `fqdn`, and
    /// replaces none of them. For an API that only replaces them all, read them first: a solver
    /// and its clones make one call at a time.
    async fn create_record(
        &self,
        zone: &str,
        fqdn: &str,
        value: &str,
    ) -> Result<String, Box<dyn Error + Send + Sync>>;

    /// Deletes a record that `create_record` made in `zone`, succeeding if it is already gone.
    async fn delete_record(
        &self,
        zone: &str,
        record: &str,
    ) -> Result<(), Box<dyn Error + Send + Sync>>;

    /// How long to wait between propagation checks. 2 seconds.
    fn interval(&self) -> Duration {
        Duration::from_secs(2)
    }
}

/// Why [`Dns01Solver`] could not publish a challenge, other than an error of the provider's.
#[derive(Debug)]
#[non_exhaustive]
pub enum Dns01Error {
    /// The record's name lies in no zone.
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
            Self::UnknownZone(fqdn) => write!(f, "no zone contains {fqdn:?}"),
            Self::InvalidDomain(domain) => write!(f, "{domain:?} is not a domain name"),
            Self::Resolve { name, .. } => write!(f, "could not look up {name:?}"),
        }
    }
}

/// Answers DNS-01 challenges through a [`DnsProvider`], and waits until every authoritative
/// nameserver of the zone serves the record.
///
/// Give each order a clone of the same solver. Clones share their challenges, and make one call to
/// the provider at a time: with some APIs, calls that overlap can lose a record.
///
/// Where `_acme-challenge.<domain>` is a CNAME, the record is made where that points, so the
/// provider needs no access to the domain's own zone. The CNAME of a wildcard is not followed: the
/// record takes its place.
///
/// To choose the provider at run time, box the solver: a `Box<dyn Solver>` is a [`Solver`] too.
#[derive(Clone, Debug)]
pub struct Dns01Solver<P> {
    provider: P,
    // The zone and the record of each token. Locked for as long as the provider is called.
    records: Arc<Mutex<HashMap<String, (String, String)>>>,
    // None are the system's.
    resolvers: Vec<SocketAddr>,
    // None are looked for in DNS.
    zones: Vec<String>,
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
            zones: Vec::new(),
            propagation_timeout: Duration::from_secs(120),
        }
    }

    /// The recursive resolvers to ask for CNAMEs, zones and nameservers, in place of the system's.
    ///
    /// They are asked about the challenge's name before the record is there, and can remember that
    /// nothing was. A CA that uses the same resolver is then told so too, and refuses the
    /// challenge: name one here that it does not use.
    #[must_use]
    pub fn resolvers(mut self, addresses: impl IntoIterator<Item = SocketAddr>) -> Self {
        self.resolvers = addresses.into_iter().collect();
        self
    }

    /// The provider's zones, where DNS shows others or none. By default DNS is asked, and a record
    /// goes into the nearest name that has an SOA record. With these it goes into the longest that
    /// holds it.
    #[must_use]
    pub fn zones<Z: Into<String>>(mut self, zones: impl IntoIterator<Item = Z>) -> Self {
        self.zones = zones.into_iter().map(Into::into).collect();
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
        let mut name = format!("_acme-challenge.{}", domain.trim_end_matches('.'));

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

    /// The zone that holds `fqdn`: the nearest name that is one, from `fqdn` itself upwards.
    async fn zone(&self, fqdn: &str) -> Result<String, Dns01Error> {
        for name in iter::successors(Some(fqdn), |name| Some(name.split_once('.')?.1)) {
            let is_zone = if self.zones.is_empty() {
                let soa = || records(&self.resolvers, name, RecordType::SOA);
                // A TLD is a zone too, but nobody's to make records in.
                name.contains('.') && !soa().await?.is_empty()
            } else {
                let is_name = |zone: &String| zone.trim_end_matches('.').eq_ignore_ascii_case(name);
                self.zones.iter().any(is_name)
            };
            if is_zone {
                return Ok(name.to_owned());
            }
        }

        Err(Dns01Error::UnknownZone(fqdn.to_owned()))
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
        let zone = self.zone(&fqdn).await?;

        let mut records = self.records.lock().await;
        let record = self.provider.create_record(&zone, &fqdn, &value).await?;
        // Kept before waiting, so that the record is cleaned up if the wait fails.
        records.insert(challenge.token().to_owned(), (zone.clone(), record));
        drop(records);

        if !self.propagation_timeout.is_zero() {
            poll(
                || authorities(&self.resolvers, &zone),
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
        let mut records = self.records.lock().await;
        let Some((zone, record)) = records.remove(challenge.token()) else {
            return Ok(());
        };

        self.provider.delete_record(&zone, &record).await
    }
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
        let name = Name::from_ascii(absolute(name))?;
        let resolver = resolver(resolvers)?;
        let lookup = resolver.lookup(name.clone(), record_type).await?;
        // A CNAME at `name` comes along, and so do the records of the name it points to.
        let asked = |r: &&Record| r.name == name && r.record_type() == record_type;
        Ok::<_, NetError>(lookup.answers().iter().filter(asked).cloned().collect())
    };

    match lookup.await {
        Ok(records) => Ok(records),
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
    format!("{name}.")
}

/// Whether any of `records` carries exactly `expected`.
fn txt_matches<'a>(records: impl IntoIterator<Item = &'a TXT>, expected: &str) -> bool {
    // A TXT record is a sequence of character strings; the value is their concatenation.
    records
        .into_iter()
        .any(|record| record.txt_data.concat() == expected.as_bytes())
}

#[cfg(test)]
#[path = "../../tests/common/dns.rs"]
mod dns_server;

#[cfg(test)]
mod tests {
    use super::{
        Dns01Error, Dns01Solver, DnsProvider, Nameservers, PropagationError,
        dns_server::{names, serve},
        name_server, poll, txt_matches,
    };
    use crate::solver::{Challenge, Solver};
    use hickory_resolver::{
        config::NameServerConfig,
        proto::{
            op::ResponseCode,
            rr::{Name, RData, Record, RecordType, rdata::TXT},
        },
    };
    use parking_lot::Mutex;
    use std::{
        error::Error,
        future::{Ready, pending, ready},
        net::SocketAddr,
        sync::atomic::{AtomicBool, Ordering},
        time::{Duration, Instant},
    };
    use tokio::{join, time};

    /// The TXT value of [`challenge`].
    const VALUE: &str = "hbBEMhGF92AesrFUNPnnzcVQvFzJ-pqyfJrhRpGkT_8";

    fn challenge(domain: &str) -> Challenge {
        Challenge::new(domain, "token", "key-authorization")
    }

    /// Logs what it is asked. The log is read and written back whole, as the records of a name are
    /// with an API that only replaces them all.
    #[derive(Default)]
    struct Memory(Mutex<Vec<String>>);

    impl Memory {
        async fn log(&self, request: String) {
            let mut log = self.0.lock().clone();
            log.push(request);
            time::sleep(Duration::from_millis(10)).await;
            *self.0.lock() = log;
        }
    }

    #[async_trait::async_trait]
    impl DnsProvider for Memory {
        async fn create_record(
            &self,
            zone: &str,
            fqdn: &str,
            value: &str,
        ) -> Result<String, Box<dyn Error + Send + Sync>> {
            self.log(format!("create {fqdn} {value} in {zone}")).await;
            Ok("record".to_owned())
        }

        async fn delete_record(
            &self,
            zone: &str,
            record: &str,
        ) -> Result<(), Box<dyn Error + Send + Sync>> {
            self.log(format!("delete {record} in {zone}")).await;
            Ok(())
        }
    }

    fn solver(resolver: SocketAddr) -> Dns01Solver<Memory> {
        Dns01Solver::new(Memory::default())
            .propagation_timeout(Duration::ZERO)
            .resolvers([resolver])
    }

    #[tokio::test]
    async fn present_then_cleanup_deletes_the_created_record() {
        let solver = solver(names(&["example.com"], |_| None).await);

        solver.present(&challenge("www.example.com")).await.unwrap();
        solver.cleanup(&challenge("www.example.com")).await.unwrap();

        assert_eq!(
            *solver.provider.0.lock(),
            [
                &format!("create _acme-challenge.www.example.com {VALUE} in example.com"),
                "delete record in example.com",
            ]
        );
    }

    #[tokio::test]
    async fn calls_to_the_provider_do_not_overlap() {
        let solver = solver(names(&["example.com"], |_| None).await);
        let [name, wildcard] = ["name", "wildcard"].map(|t| Challenge::new("example.com", t, t));

        let (first, second) = join!(solver.present(&name), solver.present(&wildcard));
        first.and(second).unwrap();
        assert_eq!(solver.provider.0.lock().len(), 2);

        let (first, second) = join!(solver.cleanup(&name), solver.cleanup(&wildcard));
        first.and(second).unwrap();
        assert_eq!(solver.provider.0.lock().len(), 4);
    }

    #[tokio::test]
    async fn the_record_is_made_where_a_cname_points() {
        let resolver = names(&["example.com", "www.example.net"], |name| match name {
            "_acme-challenge.www.example.com." => Some("www.challenges.test.".into()),
            "www.challenges.test." => Some("WWW.Example.NET.".into()),
            _ => None,
        });
        let solver = solver(resolver.await);

        solver.present(&challenge("www.example.com")).await.unwrap();

        assert_eq!(
            *solver.provider.0.lock(),
            [format!("create www.example.net {VALUE} in www.example.net")]
        );
    }

    /// The record makes the challenge's name exist, and a wildcard gives way to that.
    #[tokio::test]
    async fn the_cname_of_a_wildcard_is_not_followed() {
        let resolver = names(&["example.com"], |name| {
            let wildcard = name.ends_with(".example.com.");
            wildcard.then(|| "lb.example.net.".into())
        });
        let solver = solver(resolver.await);

        solver.present(&challenge("example.com")).await.unwrap();

        assert_eq!(
            *solver.provider.0.lock(),
            [format!(
                "create _acme-challenge.example.com {VALUE} in example.com"
            )]
        );
    }

    #[tokio::test]
    async fn ten_cnames_are_followed_and_no_more() {
        // Each number leads to the one below it.
        let resolver = names(&["example.com"], |name| {
            let name = name.trim_start_matches("_acme-challenge.");
            let number: u8 = name.split('.').next()?.parse().ok()?;
            Some(format!("{}.example.com.", number.checked_sub(1)?))
        });
        let solver = solver(resolver.await);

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
    async fn a_failed_lookup_is_an_error() {
        for (record_type, name) in [
            (RecordType::CNAME, "_acme-challenge.www.example.com"),
            (RecordType::SOA, "www.example.com"),
        ] {
            let resolver = serve(move |query| {
                let query = &query.queries[0];
                let fails = query.query_type() == record_type
                    && query.name().to_ascii().trim_end_matches('.') == name;
                if fails {
                    Err(ResponseCode::ServFail)
                } else {
                    Ok(Vec::new())
                }
            });
            let solver = solver(resolver.await);

            let error = solver.present(&challenge("www.example.com")).await;

            let error = error.unwrap_err();
            assert!(
                matches!(
                    error.downcast_ref(),
                    Some(Dns01Error::Resolve { name: failed, .. }) if failed == name
                ),
                "{error}"
            );
            assert_eq!(*solver.provider.0.lock(), [""; 0]);
        }
    }

    #[tokio::test]
    async fn a_record_that_does_not_propagate_is_still_cleaned_up() {
        // The zone has nameservers, but not by the resolver that the solver is told to ask.
        let solver = solver(names(&["example.com"], |_| None).await)
            .propagation_timeout(Duration::from_millis(200))
            .propagation_interval(Duration::from_millis(10));

        let presented = solver.present(&challenge("example.com")).await;
        solver.cleanup(&challenge("example.com")).await.unwrap();

        let error = presented.unwrap_err();
        assert!(
            matches!(error.downcast_ref(), Some(PropagationError::Resolve(_))),
            "{error}"
        );
        assert!(solver.provider.0.lock()[1].starts_with("delete "));
    }

    #[tokio::test]
    async fn the_record_goes_into_the_nearest_zone() {
        // `www` is no zone, but asking for its SOA is answered with the one of `example.com`.
        let resolver = names(&["example.com", "sub.example.com"], |name| {
            (name == "www.example.com.").then(|| "example.com.".into())
        });
        let found = solver(resolver.await);
        // Fails if it is asked for a zone.
        let resolver = serve(|query| match query.queries[0].query_type() {
            RecordType::SOA => Err(ResponseCode::ServFail),
            _ => Ok(Vec::new()),
        });
        let named = solver(resolver.await).zones(["Example.com.", "sub.example.com"]);

        for solver in [found, named] {
            for (domain, zone) in [
                ("www.example.com.", "example.com"),
                ("host.sub.example.com", "sub.example.com"),
            ] {
                solver.present(&challenge(domain)).await.unwrap();

                let log = solver.provider.0.lock();
                let created = log.last().unwrap();
                assert!(created.ends_with(&format!(" in {zone}")), "{created}");
            }
        }
    }

    #[tokio::test]
    async fn a_name_in_no_zone_is_an_unknown_zone() {
        // A TLD is a zone, but not one to make records in.
        let resolver = names(&["com"], |_| None).await;

        for solver in [solver(resolver), solver(resolver).zones(["ample.com"])] {
            let error = solver.present(&challenge("example.com")).await.unwrap_err();

            assert!(
                matches!(
                    error.downcast_ref(),
                    Some(Dns01Error::UnknownZone(fqdn)) if fqdn == "_acme-challenge.example.com"
                ),
                "{error}"
            );
        }
    }

    #[tokio::test]
    async fn a_name_that_is_not_a_domain_is_refused_before_any_request() {
        let solver = solver(names(&[], |_| None).await);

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
        assert_eq!(*solver.provider.0.lock(), [""; 0]);
    }

    #[tokio::test]
    async fn cleanup_of_an_unknown_token_asks_nothing() {
        let solver = solver(names(&[], |_| None).await);

        solver.cleanup(&challenge("example.com")).await.unwrap();

        assert_eq!(*solver.provider.0.lock(), [""; 0]);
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
}
