//! The DNS-01 solver.
//!
//! [`Dns01Solver`] publishes its challenges through a [`DnsProvider`]: one of your own, or one of
//! the many in [`legoxide-dns-update`](https://docs.rs/legoxide-dns-update).

use super::{Challenge, ChallengeType, Solver};
use hickory_resolver::{
    ResolverBuilder, TokioResolver,
    config::{NameServerConfig, ResolverConfig},
    net::{NetError, runtime::TokioRuntimeProvider},
    proto::rr::{
        Name, RecordData, RecordType,
        rdata::{CNAME, NS, SOA, TXT},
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
use tracing::{debug, info, instrument};

/// How long the provider gets to answer a call.
const PATIENCE: Duration = Duration::from_secs(300);

/// A DNS provider's API, as far as the DNS-01 challenge needs it.
///
/// A solver and its clones make one call at a time, and give up on one after five minutes.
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
    /// replaces none of them. For an API that only replaces them all, read them first.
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
        reason: String,
    },
    /// A nameserver of the zone did not serve the record in time.
    Timeout {
        /// The record's name.
        fqdn: String,
        /// What the last check found missing, and at which nameserver.
        reason: String,
    },
}

impl Error for Dns01Error {}

impl Display for Dns01Error {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownZone(fqdn) => write!(f, "no zone contains {fqdn:?}"),
            Self::InvalidDomain(domain) => write!(f, "{domain:?} is not a domain name"),
            Self::Resolve { name, reason } => write!(f, "could not look up {name:?}: {reason}"),
            Self::Timeout { fqdn, reason } => {
                write!(f, "timed out waiting for {fqdn} to propagate: {reason}")
            }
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
/// To choose the provider at run time, use an `Arc<dyn Solver>`: it is a [`Solver`] too.
#[derive(Clone, Debug)]
pub struct Dns01Solver<P> {
    provider: P,
    // By their challenge's token. Locked for as long as the provider is called.
    records: Arc<Mutex<HashMap<String, Record>>>,
    // None are the system's.
    resolvers: Vec<SocketAddr>,
    // None are looked for in DNS.
    zones: Vec<String>,
    // Where the zone's nameservers listen: 53, but for the tests.
    nameserver_port: u16,
    propagation_timeout: Duration,
    propagation_interval: Duration,
}

/// A record that the provider made, and the handle it gave for deleting it.
#[derive(Clone, Debug, Default)]
struct Record {
    zone: String,
    fqdn: String,
    handle: String,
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
            nameserver_port: 53,
            propagation_timeout: Duration::from_secs(600),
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
    /// the zone before giving up. Defaults to ten minutes; [`Duration::ZERO`] skips the check.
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
            reason: "more than ten CNAMEs lead to it".to_owned(),
        })
    }

    /// Where the CNAME at `name` points, if there is one.
    async fn cname(&self, name: &str) -> Result<Option<String>, Dns01Error> {
        let records: Vec<CNAME> = self.resolve(name, RecordType::CNAME).await?;

        Ok(records.first().map(|CNAME(target)| {
            let target = target.to_ascii();
            target.trim_end_matches('.').to_ascii_lowercase()
        }))
    }

    /// The zone that holds `fqdn`: the nearest name that is one, from `fqdn` itself upwards.
    async fn zone(&self, fqdn: &str) -> Result<String, Dns01Error> {
        for name in iter::successors(Some(fqdn), |name| Some(name.split_once('.')?.1)) {
            let is_zone = if self.zones.is_empty() {
                let soa = || self.resolve::<SOA>(name, RecordType::SOA);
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

    /// Waits until every nameserver of `zone` serves `value` at `fqdn`.
    async fn propagated(&self, zone: &str, fqdn: &str, value: &str) -> Result<(), Dns01Error> {
        let mut reason = "no nameserver was asked yet".to_owned();
        let served = async {
            // A nameserver can keep giving the answer it gave first for a while, so the first
            // question waits too: asked before the record is there, it delays seeing the record.
            time::sleep(self.propagation_interval).await;
            while let Err(missing) = self.check(zone, fqdn, value).await {
                debug!(%missing, "the record has not propagated yet");
                reason = missing.to_string();
                time::sleep(self.propagation_interval).await;
            }
        };

        let served = time::timeout(self.propagation_timeout, served).await;
        served.map_err(|_| Dns01Error::Timeout {
            fqdn: fqdn.to_owned(),
            reason,
        })
    }

    /// Fails with what is missing, unless every nameserver of `zone` serves `value` at `fqdn`.
    async fn check(
        &self,
        zone: &str,
        fqdn: &str,
        value: &str,
    ) -> Result<(), Box<dyn Error + Send + Sync>> {
        let nameservers: Vec<NS> = self.resolve(zone, RecordType::NS).await?;
        if nameservers.is_empty() {
            return Err("the zone has no nameservers".into());
        }

        // The CA may ask a nameserver that this machine cannot find, so none is skipped.
        for NS(nameserver) in nameservers {
            match self.serves(&nameserver, fqdn, value).await {
                Ok(true) => {}
                Ok(false) => return Err(format!("{nameserver} does not have it").into()),
                Err(error) => return Err(format!("asking {nameserver} failed: {error}").into()),
            }
        }

        Ok(())
    }

    /// Whether `nameserver` serves `value` at `fqdn`.
    async fn serves(&self, nameserver: &Name, fqdn: &str, value: &str) -> Result<bool, NetError> {
        let addresses = self.resolver()?.lookup_ip(nameserver.clone()).await?;
        let addresses = addresses.iter().map(|ip| (ip, self.nameserver_port).into());
        let mut resolver = asking(addresses);
        // It is asked for its own answer, as the CA asks it.
        resolver.options_mut().recursion_desired = false;
        let records: Vec<TXT> = records(&resolver.build()?, fqdn, RecordType::TXT).await?;

        // A TXT record is a sequence of character strings; the value is their concatenation.
        let is_value = |record: &TXT| record.txt_data.concat() == value.as_bytes();
        Ok(records.iter().any(is_value))
    }

    /// The records of one type at `name`, from the resolvers.
    async fn resolve<D: RecordData>(
        &self,
        name: &str,
        record_type: RecordType,
    ) -> Result<Vec<D>, Dns01Error> {
        let records = async { records(&self.resolver()?, name, record_type).await };
        let unresolved = |error: NetError| Dns01Error::Resolve {
            name: name.to_owned(),
            reason: error.to_string(),
        };

        records.await.map_err(unresolved)
    }

    fn resolver(&self) -> Result<TokioResolver, NetError> {
        if self.resolvers.is_empty() {
            return TokioResolver::builder_tokio()?.build();
        }

        asking(self.resolvers.iter().copied()).build()
    }
}

#[async_trait::async_trait]
impl<P: DnsProvider> Solver for Dns01Solver<P> {
    fn challenge_type(&self) -> ChallengeType {
        ChallengeType::Dns01
    }

    #[instrument(skip_all, fields(domain = %challenge.domain(), token = %challenge.token()))]
    async fn present(&self, challenge: &Challenge) -> Result<(), Box<dyn Error + Send + Sync>> {
        let value = challenge.dns_value();
        let fqdn = self.record_name(challenge.domain()).await?;
        let zone = self.zone(&fqdn).await?;

        let mut records = self.records.lock().await;
        let handle = in_time(self.provider.create_record(&zone, &fqdn, &value)).await?;
        let record = Record { zone, fqdn, handle };
        records.insert(challenge.token().to_owned(), record);

        Ok(())
    }

    #[instrument(skip_all, fields(domain = %challenge.domain(), token = %challenge.token()))]
    async fn wait(&self, challenge: &Challenge) -> Result<(), Box<dyn Error + Send + Sync>> {
        let record = self.records.lock().await.get(challenge.token()).cloned();
        if let Some(Record { zone, fqdn, .. }) = record
            && !self.propagation_timeout.is_zero()
        {
            info!(%fqdn, "waiting for the zone's nameservers to serve the record");
            let value = challenge.dns_value();
            self.propagated(&zone, &fqdn, &value).await?;
        }

        Ok(())
    }

    #[instrument(skip_all, fields(domain = %challenge.domain(), token = %challenge.token()))]
    async fn cleanup(&self, challenge: &Challenge) -> Result<(), Box<dyn Error + Send + Sync>> {
        let mut records = self.records.lock().await;
        let Some(record) = records.remove(challenge.token()) else {
            return Ok(());
        };

        in_time(self.provider.delete_record(&record.zone, &record.handle)).await
    }
}

/// What the provider answers to `call`, if it does so in time.
async fn in_time<T>(
    call: impl Future<Output = Result<T, Box<dyn Error + Send + Sync>>>,
) -> Result<T, Box<dyn Error + Send + Sync>> {
    let answer = time::timeout(PATIENCE, call).await;
    answer.map_err(|_| format!("the provider did not answer within {PATIENCE:?}"))?
}

/// A resolver that asks `servers`.
fn asking(servers: impl Iterator<Item = SocketAddr>) -> ResolverBuilder<TokioRuntimeProvider> {
    let servers = servers.map(|address| {
        let mut server = NameServerConfig::udp_and_tcp(address.ip());
        for connection in &mut server.connections {
            connection.port = address.port();
        }
        server
    });
    let config = ResolverConfig::from_parts(None, vec![], servers.collect());

    TokioResolver::builder_with_config(config, TokioRuntimeProvider::default())
}

/// The records of one type at `name`. That there are none is not an error.
async fn records<D: RecordData>(
    resolver: &TokioResolver,
    name: &str,
    record_type: RecordType,
) -> Result<Vec<D>, NetError> {
    // The trailing dot keeps the resolver's search list out of it.
    let name = Name::from_ascii(format!("{name}."))?;
    let lookup = match resolver.lookup(name.clone(), record_type).await {
        Err(error) if error.is_no_records_found() => return Ok(Vec::new()),
        lookup => lookup?,
    };

    // A CNAME at `name` comes along, and so do the records of the name it points to.
    let at_name = lookup.answers().iter().filter(|record| record.name == name);
    let of_type = at_name.filter_map(|record| D::try_borrow(&record.data).cloned());
    Ok(of_type.collect())
}

#[cfg(test)]
#[path = "../../tests/common/dns.rs"]
mod dns_server;

#[cfg(test)]
mod tests {
    use super::{
        Dns01Error, Dns01Solver, DnsProvider,
        dns_server::{names, serve},
    };
    use crate::solver::{Challenge, Solver};
    use hickory_resolver::proto::{
        op::ResponseCode,
        rr::{
            Name, RData, Record, RecordType,
            rdata::{A, NS, TXT},
        },
    };
    use parking_lot::Mutex;
    use std::{
        error::Error,
        future::pending,
        net::SocketAddr,
        sync::atomic::{AtomicUsize, Ordering},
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
        Dns01Solver::new(Memory::default()).resolvers([resolver])
    }

    #[tokio::test]
    async fn present_then_cleanup_deletes_the_created_record() {
        let solver = solver(names(&["example.com"], |_| None).await);
        // The zone has no nameserver to ask.
        let solver = solver.propagation_timeout(Duration::ZERO);

        solver.present(&challenge("www.example.com")).await.unwrap();
        solver.wait(&challenge("www.example.com")).await.unwrap();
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

    /// The solver of a zone with two nameservers. Both are at the address of the resolver that
    /// names them, and `has_record` says of each question for the record whether it is there.
    async fn zone(
        has_record: impl Fn(usize) -> Result<bool, ResponseCode> + Send + 'static,
    ) -> Dns01Solver<Memory> {
        let questions = AtomicUsize::new(0);
        let address = serve(move |message| {
            let query = &message.queries[0];
            let nameserver = |name| RData::NS(NS(Name::from_ascii(name).unwrap()));
            let txt = |strings: &[&str]| {
                let strings = strings.iter().map(|string| string.as_bytes());
                RData::TXT(TXT::try_new(strings).unwrap())
            };

            let records = match query.query_type() {
                RecordType::NS => ["ns1.example.com.", "ns2.example.com."]
                    .map(nameserver)
                    .to_vec(),
                RecordType::A => vec![RData::A(A::new(127, 0, 0, 1))],
                // The CA does not ask a nameserver to recurse.
                RecordType::TXT if !message.metadata.recursion_desired => {
                    let mut records = vec![txt(&["another challenge's"])];
                    if has_record(questions.fetch_add(1, Ordering::Relaxed))? {
                        // The strings of a record are one value.
                        let halves: [_; 2] = VALUE.split_at(20).into();
                        records.push(txt(&halves));
                    }
                    records
                }
                _ => Vec::new(),
            };

            let record = |data| Record::from_rdata(query.name().clone(), 0, data);
            Ok(records.into_iter().map(record).collect())
        })
        .await;

        let mut solver = solver(address).zones(["example.com"]);
        solver.nameserver_port = address.port();
        solver
    }

    #[tokio::test]
    async fn wait_ends_once_every_nameserver_has_the_record() {
        // The second nameserver is asked once the first has it, so this takes three checks.
        let solver = zone(|question| Ok([false, true, false, true, true][question])).await;
        let interval = Duration::from_millis(50);
        let solver = solver
            .propagation_timeout(Duration::from_secs(5))
            .propagation_interval(interval);
        solver.present(&challenge("example.com")).await.unwrap();
        let started = Instant::now();

        solver.wait(&challenge("example.com")).await.unwrap();

        // An interval goes before each of them, the first included.
        assert!(started.elapsed() >= 3 * interval);
    }

    #[tokio::test]
    async fn a_timeout_says_what_is_missing_and_the_record_is_still_cleaned_up() {
        for (solver, missing) in [
            (
                zone(|question| Ok(question % 2 == 0)).await,
                "ns2.example.com. does not have it",
            ),
            (
                zone(|_| Err(ResponseCode::Refused)).await,
                "asking ns1.example.com. failed: DNS error: error response: Query Refused",
            ),
            (
                solver(names(&["example.com"], |_| None).await),
                "the zone has no nameservers",
            ),
        ] {
            let solver = solver
                .propagation_timeout(Duration::from_millis(500))
                .propagation_interval(Duration::from_millis(10));

            solver.present(&challenge("example.com")).await.unwrap();
            let waited = solver.wait(&challenge("example.com")).await;
            solver.cleanup(&challenge("example.com")).await.unwrap();

            assert_eq!(
                waited.unwrap_err().to_string(),
                format!(
                    "timed out waiting for _acme-challenge.example.com to propagate: {missing}"
                )
            );
            assert!(solver.provider.0.lock()[1].starts_with("delete "));
        }
    }

    #[tokio::test]
    async fn a_provider_that_never_answers_is_given_up_on() {
        /// Its calls never end. Time, once it is paused, moves on to the next timeout.
        struct Silent;

        #[async_trait::async_trait]
        impl DnsProvider for Silent {
            async fn create_record(
                &self,
                _: &str,
                _: &str,
                _: &str,
            ) -> Result<String, Box<dyn Error + Send + Sync>> {
                time::pause();
                pending().await
            }

            async fn delete_record(
                &self,
                _: &str,
                _: &str,
            ) -> Result<(), Box<dyn Error + Send + Sync>> {
                pending().await
            }
        }

        let resolver = names(&["example.com"], |_| None).await;
        let solver = Dns01Solver::new(Silent).resolvers([resolver]);
        let challenge = challenge("example.com");

        let created = solver.present(&challenge).await;
        let mut records = solver.records.lock().await;
        records.insert(challenge.token().to_owned(), <_>::default());
        drop(records);
        let deleted = solver.cleanup(&challenge).await;

        for answer in [created, deleted] {
            let error = answer.unwrap_err().to_string();
            assert_eq!(error, "the provider did not answer within 300s");
        }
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
    async fn nothing_is_asked_for_an_unknown_token() {
        let solver = solver(names(&[], |_| None).await);

        solver.wait(&challenge("example.com")).await.unwrap();
        solver.cleanup(&challenge("example.com")).await.unwrap();

        assert_eq!(*solver.provider.0.lock(), [""; 0]);
    }
}
