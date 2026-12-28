use crate::{
    Account, Certificate, PrivateKey, X509Certificate,
    error::{Error, Result},
    http,
    solver::{Challenge, ChallengeType, Solver},
};
use futures_util::future::join_all;
use instant_acme::{
    AuthorizationStatus, CertificateIdentifier, ChallengeStatus, Identifier, NewOrder, OrderStatus,
    RetryPolicy,
};
use std::{collections::HashMap, fmt, sync::Arc, time::Duration};
use tokio::{sync::oneshot, time};
use tracing::{Instrument as _, Span, info, instrument, warn};

/// How long the CA gets to validate the challenges, and then again to issue the certificate.
const PATIENCE: Duration = Duration::from_secs(120);

/// Asks once a second, unless the CA says when to ask again.
const POLLING: RetryPolicy = RetryPolicy::new()
    .initial_delay(Duration::from_secs(1))
    .backoff(1.0)
    .timeout(PATIENCE);

/// An order for one certificate, made with [`Account::order`].
pub struct Order<'a> {
    account: &'a Account,
    names: Vec<String>,
    solvers: Vec<Arc<dyn Solver>>,
    private_key: Option<PrivateKey>,
    profile: Option<String>,
    replaces: Option<CertificateIdentifier<'static>>,
}

impl fmt::Debug for Order<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let solvers: Vec<_> = self.solvers.iter().map(Solver::challenge_type).collect();

        f.debug_struct("Order")
            .field("names", &self.names)
            .field("solvers", &solvers)
            .finish_non_exhaustive()
    }
}

impl<'a> Order<'a> {
    pub(crate) const fn new(account: &'a Account, names: Vec<String>) -> Self {
        Self {
            account,
            names,
            solvers: Vec::new(),
            private_key: None,
            profile: None,
            replaces: None,
        }
    }

    /// Adds a solver. For each name, the first solver added whose challenge type the CA offers
    /// for that name answers the challenge.
    #[must_use]
    pub fn solver(mut self, solver: impl Solver + 'static) -> Self {
        self.solvers.push(Arc::new(solver));
        self
    }

    /// The certificate's key. Without it, a new ECDSA P-256 key is made.
    #[must_use]
    pub fn private_key(mut self, key: PrivateKey) -> Self {
        self.private_key = Some(key);
        self
    }

    /// The profile to issue under, one of [`Account::profiles`]. Without it the CA chooses, and so
    /// does a CA that has no profiles.
    #[must_use]
    pub fn profile(mut self, name: impl Into<String>) -> Self {
        self.profile = Some(name.into());
        self
    }

    /// The certificate that the new one replaces, which can exempt the order from the CA's rate
    /// limits. The order does not depend on it: a CA that does not know the certificate, or had it
    /// replaced before, is asked again without it.
    #[must_use]
    pub fn replaces(mut self, certificate: &X509Certificate) -> Self {
        self.replaces = certificate.identifier().ok();
        self
    }

    /// Obtains the certificate: presents a challenge for every name, has the CA validate them,
    /// cleans up, and has the certificate issued.
    ///
    /// The challenges are presented and cleaned up in a task of their own, so dropping this
    /// future does not leave a challenge behind: every `present` that has started runs to its
    /// end and is then cleaned up, unless a solver panics or the runtime shuts down first.
    #[instrument(skip_all, fields(names = ?self.names))]
    pub async fn obtain(self) -> Result<Certificate> {
        if self.names.is_empty() {
            return Err(Error::NoNames);
        }

        let ca = &self.account.inner;
        let identifiers: Vec<_> = self.names.iter().cloned().map(Identifier::Dns).collect();
        let new_order = || match &self.profile {
            Some(profile) => NewOrder::new(&identifiers).profile(profile),
            None => NewOrder::new(&identifiers),
        };
        let order = match self.replaces {
            Some(certificate) => match ca.new_order(&new_order().replaces(certificate)).await {
                // Also if the CA took the order, but did not repeat the certificate as it should.
                Err(error) => {
                    info!(%error, "ordering without the certificate to replace");
                    ca.new_order(&new_order()).await
                }
                order => order,
            },
            None => ca.new_order(&new_order()).await,
        };
        let mut order = order.map_err(http::error)?;

        if let Err(error) = validate(&mut order, &self.solvers).await {
            let refused = settle(&mut order).await;
            // Of an order that the CA failed, the refused challenge is the reason. After any
            // other failure a challenge may be refused only because it was cleaned up.
            return Err(match error {
                Error::OrderFailed(_) => refused.unwrap_or(error),
                error => error,
            });
        }

        let private_key = match self.private_key {
            Some(key) => key,
            None => PrivateKey::generate_ec_p256()?,
        };
        info!("finalizing the order");
        let csr = private_key.csr(&self.names)?;
        order.finalize_csr(&csr).await.map_err(http::error)?;
        let pem = match time::timeout(PATIENCE, order.poll_certificate(&POLLING)).await {
            Ok(Ok(pem)) => pem,
            Ok(Err(error)) => return Err(failed(&mut order, error)),
            Err(_) => return Err(Error::Timeout),
        };

        let chain = X509Certificate::from_pem_chain(pem.as_bytes())?;
        if chain.is_empty() {
            return Err(Error::Protocol("the CA sent no certificate".into()));
        }

        Ok(Certificate { chain, private_key })
    }
}

/// Has the order's pending authorizations validated: a challenge is presented for each of them,
/// then the CA is asked to look, and whatever comes of it, the challenges are cleaned up.
async fn validate(order: &mut instant_acme::Order, solvers: &[Arc<dyn Solver>]) -> Result<()> {
    // The type of the challenge to answer for each authorization, by the authorization's URL.
    let mut chosen = HashMap::new();
    let mut challenges = Vec::new();
    let mut names = Vec::new();

    let mut authorizations = order.authorizations();
    while let Some(authorization) = authorizations.next().await {
        let mut authorization = authorization.map_err(http::error)?;
        if authorization.status != AuthorizationStatus::Pending {
            continue;
        }

        let identifier = authorization.identifier();
        let (name, wildcard) = (identifier.to_string(), identifier.wildcard);
        let domain = identifier.identifier.authorized(false).to_string();
        let offered: Vec<_> = authorization
            .challenges
            .iter()
            .map(|offer| challenge_type(&offer.r#type))
            .collect();
        let pick = solvers.iter().find_map(|solver| {
            let wanted = solver.challenge_type();
            let known = wanted != ChallengeType::Unknown;
            let offer = offered.iter().position(|type_| known && *type_ == wanted)?;
            Some((solver, authorization.challenges[offer].r#type.clone()))
        });
        let Some((solver, type_)) = pick else {
            return Err(Error::NoSolver { name, offered });
        };
        chosen.insert(authorization.url().to_owned(), type_.clone());
        let Some(challenge) = authorization.challenge(type_) else {
            return Err(Error::NoSolver { name, offered });
        };

        let key_authorization = challenge.key_authorization();
        let challenge =
            Challenge::new(domain, &challenge.token, key_authorization.as_str()).wildcard(wildcard);
        challenges.push((Arc::clone(solver), challenge));
        names.push(name);
    }

    // In a task, so that a `present` under way finishes and is cleaned up even if `obtain` is
    // dropped: cut off, it can leave behind what `cleanup` cannot find.
    let (report, reported) = oneshot::channel();
    let (release, released) = oneshot::channel::<()>();
    let present_and_clean_up = async move {
        let presents = challenges.iter().map(|(solver, c)| solver.present(c));
        drop(report.send(join_all(presents).await));
        // Until the CA has looked, or `obtain` is dropped.
        drop(released.await);

        let cleanups = challenges.iter().map(|(solver, c)| solver.cleanup(c));
        for (result, (_, challenge)) in join_all(cleanups).await.into_iter().zip(&challenges) {
            if let Err(error) = result {
                warn!(domain = challenge.domain(), %error, "solver cleanup failed");
            }
        }
    };
    let task = tokio::spawn(present_and_clean_up.instrument(Span::current()));

    let validated = async {
        // Without a report, a solver panicked, which is passed on below, or the runtime is
        // shutting down.
        let Ok(presented) = reported.await else {
            return Err(Error::Timeout);
        };
        let mut failures = presented
            .into_iter()
            .zip(names)
            .filter_map(|(result, name)| {
                let source = result.err()?;
                Some(Error::Solver { name, source })
            });
        if let Some(first) = failures.next() {
            for error in failures {
                warn!(%error, "another challenge could not be presented either");
            }
            return Err(first);
        }

        let mut authorizations = order.authorizations();
        while let Some(authorization) = authorizations.next().await {
            let mut authorization = authorization.map_err(http::error)?;
            let Some(type_) = chosen.remove(authorization.url()) else {
                continue;
            };
            if let Some(mut challenge) = authorization.challenge(type_) {
                challenge.set_ready().await.map_err(http::error)?;
            }
        }

        info!("waiting for the CA to validate the challenges");
        match time::timeout(PATIENCE, order.poll_ready(&POLLING)).await {
            Ok(Ok(OrderStatus::Ready)) => Ok(()),
            Ok(Ok(_)) => Err(Error::OrderFailed(None)),
            Ok(Err(error)) => Err(failed(order, error)),
            Err(_) => Err(Error::Timeout),
        }
    }
    .await;

    drop(release);
    if let Err(error) = task.await
        && let Ok(panic) = error.try_into_panic()
    {
        std::panic::resume_unwind(panic);
    }
    validated
}

/// After a failed order: deactivates the authorizations that nothing was asked of, which would
/// otherwise stay pending and count against the CA's limit, and returns the challenge the CA
/// could not validate, if there is one.
async fn settle(order: &mut instant_acme::Order) -> Option<Error> {
    let mut refused = None;

    let mut authorizations = order.authorizations();
    while let Some(authorization) = authorizations.next().await {
        // One that cannot be read or deactivated does not keep the others from being settled.
        let settled = async {
            let mut authorization = authorization?;
            let state = authorization.refresh().await?;
            // An authorization whose challenge the CA is still validating settles on its own,
            // and Pebble 2.10.1 deadlocks when it is deactivated instead.
            let untouched = |c: &instant_acme::Challenge| c.status == ChallengeStatus::Pending;
            match state.status {
                AuthorizationStatus::Pending if state.challenges.iter().all(untouched) => {
                    authorization.deactivate().await?;
                }
                AuthorizationStatus::Invalid if refused.is_none() => {
                    let invalid =
                        |c: &&instant_acme::Challenge| c.status == ChallengeStatus::Invalid;
                    if let Some(challenge) = state.challenges.iter().find(invalid) {
                        refused = Some(Error::ChallengeFailed {
                            name: state.identifier().to_string(),
                            type_: challenge_type(&challenge.r#type),
                            problem: challenge.error.clone().map(http::problem).map(Box::new),
                        });
                    }
                }
                _ => {}
            }
            Ok::<_, instant_acme::Error>(())
        };
        if let Err(error) = settled.await {
            let error = http::error(error);
            warn!(%error, "could not settle an authorization");
            // Without the CA, each of the others would only wait for its own timeout.
            if matches!(error, Error::Transport(_)) {
                break;
            }
        }
    }

    refused
}

/// An order the CA gave up on is a failed order, however the request that showed it ended.
fn failed(order: &mut instant_acme::Order, error: instant_acme::Error) -> Error {
    let state = order.state();
    if state.status == OrderStatus::Invalid {
        return Error::OrderFailed(state.error.clone().map(http::problem).map(Box::new));
    }

    http::error(error)
}

const fn challenge_type(type_: &instant_acme::ChallengeType) -> ChallengeType {
    match type_ {
        instant_acme::ChallengeType::Http01 => ChallengeType::Http01,
        instant_acme::ChallengeType::Dns01 => ChallengeType::Dns01,
        instant_acme::ChallengeType::TlsAlpn01 => ChallengeType::TlsAlpn01,
        _ => ChallengeType::Unknown,
    }
}

#[cfg(test)]
mod tests {
    use crate::{
        Account, Error, ErrorType, PrivateKey, RevocationReason, X509Certificate,
        error::TransportError,
        solver::{Challenge, ChallengeType, Solver},
    };
    use ::time::{OffsetDateTime, format_description::well_known::Rfc3339};
    use base64::engine::{Engine, general_purpose::URL_SAFE_NO_PAD as BASE64};
    use bytes::Bytes;
    use http::{Request, Response};
    use http_body_util::{BodyExt as _, Full};
    use instant_acme::{BodyWrapper, BytesResponse, HttpClient, NewAccount};
    use parking_lot::Mutex;
    use serde_json::{Value, json};
    use std::{
        error::Error as StdError,
        fs, io,
        pin::Pin,
        sync::Arc,
        time::{Duration, SystemTime, UNIX_EPOCH},
    };
    use tokio::{sync::Notify, time};
    use x509_parser::prelude::{
        FromDer as _, GeneralName, ParsedExtension, X509CertificationRequest,
    };

    /// What the solvers were called for and what the CA was asked, in order.
    type Log = Arc<Mutex<Vec<String>>>;

    const DAY: Duration = Duration::from_secs(86_400);

    const REFUSED: &str =
        r#"{"type":"urn:ietf:params:acme:error:unauthorized","detail":"refused"}"#;

    /// An authorization of the CA's one order.
    struct Authorization {
        /// With `*.` for a wildcard.
        name: &'static str,
        offers: &'static [&'static str],
        status: &'static str,
        /// The status once validation was asked for.
        outcome: &'static str,
        attempted: Option<String>,
        unreadable: bool,
        /// Whether asking for it gets no answer at all.
        unreachable: bool,
    }

    fn pending(name: &'static str, offers: &'static [&'static str]) -> Authorization {
        Authorization {
            name,
            offers,
            status: "pending",
            outcome: "valid",
            attempted: None,
            unreadable: false,
            unreachable: false,
        }
    }

    /// What goes wrong at the CA once the challenges are valid.
    #[derive(Default, PartialEq)]
    enum Fault {
        #[default]
        None,
        /// Finalizing fails the order.
        RejectsTheCsr,
        /// Asking for the order's state is refused.
        RateLimited,
        SendsNoCertificate,
    }

    #[derive(Default)]
    struct State {
        authorizations: Vec<Authorization>,
        finalized: bool,
        fault: Fault,
        /// The start and the end of every window, and how long the answer stands.
        renewal: Option<[&'static str; 3]>,
        /// Whether an order that replaces a certificate is taken without a word about it.
        ignores_replaces: bool,
        log: Log,
    }

    impl State {
        fn order(&self) -> (u16, String) {
            let status = |status| {
                self.authorizations
                    .iter()
                    .filter(move |a| a.status == status)
            };
            let all_valid = status("valid").count() == self.authorizations.len();
            let (status, error) = match (self.finalized, &self.fault) {
                (true, Fault::RejectsTheCsr) => ("invalid", serde_json::from_str(REFUSED).unwrap()),
                (true, _) => ("valid", Value::Null),
                _ if status("invalid").count() > 0 => ("invalid", Value::Null),
                _ if all_valid => ("ready", Value::Null),
                _ => ("pending", Value::Null),
            };
            let authorizations: Vec<_> = (0..self.authorizations.len())
                .map(|index| format!("https://ca.test/authorization/{index}"))
                .collect();

            let order = json!({
                "status": status,
                "error": error,
                "authorizations": authorizations,
                "finalize": "https://ca.test/finalize",
                "certificate": "https://ca.test/certificate",
            });
            (200, order.to_string())
        }

        fn authorization(&self, index: usize) -> (u16, String) {
            let authorization = &self.authorizations[index];
            let challenges: Vec<_> = authorization
                .offers
                .iter()
                .map(|type_| {
                    let attempted = authorization.attempted.as_deref() == Some(type_);
                    let refused = attempted && authorization.status == "invalid";
                    let status = match authorization.status {
                        "invalid" if attempted => "invalid",
                        "pending" if attempted => "processing",
                        _ => "pending",
                    };
                    json!({
                        "type": type_,
                        "url": format!("https://ca.test/challenge/{index}/{type_}"),
                        "token": format!("token-{index}"),
                        "status": status,
                        "error": refused.then(|| serde_json::from_str::<Value>(REFUSED).unwrap()),
                    })
                })
                .collect();

            let authorization = json!({
                "identifier": { "type": "dns", "value": authorization.name.trim_start_matches("*.") },
                "wildcard": authorization.name.starts_with("*."),
                "status": authorization.status,
                "challenges": challenges,
            });
            (200, authorization.to_string())
        }

        fn answer(&mut self, path: &str, payload: &Value) -> (u16, String) {
            let segments: Vec<_> = path.split('/').skip(1).collect();
            match segments[..] {
                ["directory"] => {
                    let directory = json!({
                        "newNonce": "https://ca.test/nonce",
                        "newAccount": "https://ca.test/account",
                        "newOrder": "https://ca.test/order",
                        "renewalInfo": self.renewal.map(|_| "https://ca.test/renewal"),
                        "revokeCert": "https://ca.test/revoke",
                    });
                    (200, directory.to_string())
                }
                ["renewal", _] => {
                    let [start, end, _] = self.renewal.unwrap();
                    let info = json!({ "suggestedWindow": { "start": start, "end": end } });
                    (200, info.to_string())
                }
                ["order"] if payload["replaces"].is_string() && !self.ignores_replaces => {
                    self.log
                        .lock()
                        .push(format!("refuse to replace {}", payload["replaces"]));
                    let problem = r#"{"type":"urn:ietf:params:acme:error:alreadyReplaced"}"#;
                    (409, problem.to_owned())
                }
                ["revoke"] => {
                    let reason = &payload["reason"];
                    self.log.lock().push(format!("revoke for {reason}"));
                    (200, String::new())
                }
                ["nonce" | "account"] => (200, "{}".to_owned()),
                // Created with a payload, and asked for without one.
                ["order"] if self.fault == Fault::RateLimited && payload.is_null() => {
                    let problem = r#"{"type":"urn:ietf:params:acme:error:rateLimited"}"#;
                    (429, problem.to_owned())
                }
                ["order"] => self.order(),
                ["authorization", index] => {
                    let index: usize = index.parse().unwrap();
                    if self.authorizations[index].unreachable {
                        let name = self.authorizations[index].name;
                        self.log.lock().push(format!("unreachable {name}"));
                        return (0, String::new());
                    }
                    if self.authorizations[index].unreadable {
                        let problem = r#"{"type":"urn:ietf:params:acme:error:serverInternal"}"#;
                        return (500, problem.to_owned());
                    }
                    if payload["status"] == "deactivated" {
                        let authorization = &mut self.authorizations[index];
                        authorization.status = "deactivated";
                        self.log
                            .lock()
                            .push(format!("deactivate {}", authorization.name));
                    }
                    self.authorization(index)
                }
                ["challenge", index, type_] => {
                    let authorization = &mut self.authorizations[index.parse::<usize>().unwrap()];
                    authorization.status = authorization.outcome;
                    authorization.attempted = Some(type_.to_owned());
                    self.log
                        .lock()
                        .push(format!("validate {}", authorization.name));
                    let challenge = json!({ "type": type_, "url": "", "status": "processing" });
                    (200, challenge.to_string())
                }
                ["finalize"] => {
                    let csr = BASE64.decode(payload["csr"].as_str().unwrap()).unwrap();
                    let (_, csr) = X509CertificationRequest::from_der(&csr).unwrap();
                    let names: Vec<_> = csr
                        .requested_extensions()
                        .unwrap()
                        .filter_map(|extension| match extension {
                            ParsedExtension::SubjectAlternativeName(san) => Some(san),
                            _ => None,
                        })
                        .flat_map(|san| &san.general_names)
                        .map(|name| match name {
                            GeneralName::DNSName(name) => *name,
                            _ => "not a DNS name",
                        })
                        .collect();
                    self.log
                        .lock()
                        .push(format!("finalize {}", names.join(" ")));
                    self.finalized = true;
                    self.order()
                }
                ["certificate"] if self.fault == Fault::SendsNoCertificate => (200, String::new()),
                ["certificate"] => (
                    200,
                    fs::read_to_string("../../pebble/data/cert-chain.pem").unwrap(),
                ),
                _ => panic!("unexpected request for {path}"),
            }
        }
    }

    /// A CA in memory, with one order.
    #[derive(Clone)]
    struct Ca(Arc<Mutex<State>>);

    impl HttpClient for Ca {
        fn request(
            &self,
            request: Request<BodyWrapper<Bytes>>,
        ) -> Pin<Box<dyn Future<Output = Result<BytesResponse, instant_acme::Error>> + Send>>
        {
            let ca = self.clone();
            Box::pin(async move {
                let (parts, body) = request.into_parts();
                let body = body.collect().await.unwrap().to_bytes();
                // The payload of a signed request, and nothing for any other.
                let jws: Value = serde_json::from_slice(&body).unwrap_or_default();
                let payload = BASE64.decode(jws["payload"].as_str().unwrap_or_default());
                let payload = serde_json::from_slice(&payload.unwrap()).unwrap_or_default();

                let (status, body) = ca.0.lock().answer(parts.uri.path(), &payload);
                let [.., retry_after] = ca.0.lock().renewal.unwrap_or_default();
                if status == 0 {
                    let unreachable = io::Error::from(io::ErrorKind::ConnectionRefused);
                    let unreachable = Error::from(TransportError::new(&unreachable, true));
                    return Err(instant_acme::Error::Other(Box::new(unreachable)));
                }
                let response = Response::builder()
                    .status(status)
                    .header("replay-nonce", "nonce")
                    // The account's and the order's URL, which are the only ones asked for.
                    .header("location", "https://ca.test/order")
                    .header("retry-after", retry_after)
                    .body(Full::new(Bytes::from(body)));
                Ok(response.unwrap().into())
            })
        }
    }

    /// An account at a CA in the given state, and the log the CA shares with the solvers.
    async fn account(state: State) -> (Account, Log) {
        let log = Arc::clone(&state.log);
        let ca = Box::new(Ca(Arc::new(Mutex::new(state))));
        let new_account = NewAccount {
            contact: &[],
            terms_of_service_agreed: true,
            only_return_existing: false,
        };
        let (inner, _) = instant_acme::Account::builder_with_http(ca)
            .create(&new_account, "https://ca.test/directory".to_owned(), None)
            .await
            .unwrap();
        let private_key = PrivateKey::generate_ec_p256().unwrap();

        (Account { inner, private_key }, log)
    }

    async fn account_with(authorizations: Vec<Authorization>) -> (Account, Log) {
        let state = State {
            authorizations,
            ..State::default()
        };
        account(state).await
    }

    /// A CA whose order for `a.test` validates over HTTP-01, and then meets `fault`.
    fn state(fault: Fault) -> State {
        State {
            authorizations: vec![pending("a.test", &["http-01"])],
            fault,
            ..State::default()
        }
    }

    /// Logs what it is asked to do.
    struct Recorder {
        type_: ChallengeType,
        log: Log,
        /// The name it cannot present a challenge for.
        fails_for: &'static str,
        /// What `present` waits for, as it would for a provider.
        provider: Option<Arc<Notify>>,
    }

    fn recorder(type_: ChallengeType, log: &Log) -> Recorder {
        Recorder {
            type_,
            log: Arc::clone(log),
            fails_for: "",
            provider: None,
        }
    }

    #[async_trait::async_trait]
    impl Solver for Recorder {
        fn challenge_type(&self) -> ChallengeType {
            self.type_
        }

        async fn present(
            &self,
            challenge: &Challenge,
        ) -> Result<(), Box<dyn StdError + Send + Sync>> {
            let name = name(challenge);
            assert!(challenge.token().starts_with("token-"));
            let key_authorization = challenge
                .key_authorization()
                .strip_prefix(challenge.token());
            assert!(key_authorization.unwrap().starts_with('.'));

            self.log
                .lock()
                .push(format!("present {name} {:?}", self.type_));
            if let Some(provider) = &self.provider {
                provider.notified().await;
                self.log.lock().push(format!("presented {name}"));
            }
            if name == self.fails_for {
                return Err("cannot present".into());
            }
            Ok(())
        }

        /// Always fails, which no order may fail for.
        async fn cleanup(
            &self,
            challenge: &Challenge,
        ) -> Result<(), Box<dyn StdError + Send + Sync>> {
            self.log.lock().push(format!("cleanup {}", name(challenge)));
            Err("cannot clean up".into())
        }
    }

    fn name(challenge: &Challenge) -> String {
        let wildcard = if challenge.is_wildcard() { "*." } else { "" };
        format!("{wildcard}{}", challenge.domain())
    }

    use ChallengeType::{Dns01, Http01, TlsAlpn01, Unknown};

    #[tokio::test(start_paused = true)]
    async fn everything_is_presented_then_validated_then_cleaned_up() {
        let authorizations = vec![
            pending("a.test", &["http-01"]),
            pending("b.test", &["http-01"]),
        ];
        let (account, log) = account_with(authorizations).await;
        let key = PrivateKey::generate_ec_p256().unwrap();
        let key_der = key.to_der();

        let certificate = account
            .order(["a.test", "b.test"])
            .solver(recorder(Http01, &log))
            .private_key(key)
            .obtain()
            .await
            .unwrap();

        assert_eq!(
            *log.lock(),
            [
                "present a.test Http01",
                "present b.test Http01",
                "validate a.test",
                "validate b.test",
                "cleanup a.test",
                "cleanup b.test",
                "finalize a.test b.test",
            ]
        );
        assert_eq!(certificate.x509_chain().len(), 2);
        assert_eq!(certificate.private_key().to_der(), key_der);
    }

    #[tokio::test(start_paused = true)]
    async fn the_first_solver_added_whose_type_is_offered_answers() {
        for (first, second, answers) in [
            (Dns01, Http01, "Dns01"),
            (Http01, Dns01, "Http01"),
            (TlsAlpn01, Dns01, "Dns01"),
        ] {
            let (account, log) =
                account_with(vec![pending("a.test", &["http-01", "dns-01"])]).await;

            let order = account.order(["a.test"]);
            let order = order
                .solver(recorder(first, &log))
                .solver(recorder(second, &log));
            order.obtain().await.unwrap();

            assert_eq!(log.lock()[0], format!("present a.test {answers}"));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_wildcard_is_told_to_its_solver_and_a_valid_authorization_is_left_alone() {
        let valid = Authorization {
            status: "valid",
            ..pending("a.test", &["http-01"])
        };
        let (account, log) = account_with(vec![valid, pending("*.b.test", &["dns-01"])]).await;

        let order = account.order(["a.test", "*.b.test"]);
        order.solver(recorder(Dns01, &log)).obtain().await.unwrap();

        assert_eq!(
            *log.lock(),
            [
                "present *.b.test Dns01",
                "validate *.b.test",
                "cleanup *.b.test",
                "finalize a.test *.b.test",
            ]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_name_without_a_solver_fails_before_anything_is_presented() {
        let authorizations = vec![
            pending("a.test", &["http-01"]),
            pending("*.a.test", &["dns-01", "device-attest-01", "new-01"]),
        ];
        let (account, log) = account_with(authorizations).await;

        let order = account.order(["a.test", "*.a.test"]);
        // A solver cannot answer the types this crate does not know by calling itself unknown.
        let order = order
            .solver(recorder(Http01, &log))
            .solver(recorder(Unknown, &log));
        let error = order.obtain().await.unwrap_err();

        assert!(
            matches!(
                error,
                Error::NoSolver { ref name, ref offered }
                    if name == "*.a.test" && *offered == [Dns01, Unknown, Unknown]
            ),
            "{error:?}"
        );
        assert_eq!(*log.lock(), ["deactivate a.test", "deactivate *.a.test"]);
    }

    #[tokio::test(start_paused = true)]
    async fn an_authorization_that_cannot_be_read_does_not_keep_the_others_from_being_settled() {
        let unreadable = Authorization {
            unreadable: true,
            ..pending("b.test", &["http-01"])
        };
        let authorizations = vec![
            pending("a.test", &["http-01"]),
            unreadable,
            pending("c.test", &["http-01"]),
        ];
        let (account, log) = account_with(authorizations).await;

        let order = account.order(["a.test", "b.test", "c.test"]);
        let error = order.solver(recorder(Http01, &log)).obtain().await;

        let error = error.unwrap_err();
        assert!(
            matches!(error, Error::Server(ref e) if e.type_ == ErrorType::ServerInternal),
            "{error:?}"
        );
        assert_eq!(*log.lock(), ["deactivate a.test", "deactivate c.test"]);
    }

    #[tokio::test(start_paused = true)]
    async fn solvers_run_in_the_span_of_their_order() {
        /// Logs the span it is called in.
        struct Spy(Log);

        impl Spy {
            fn log(&self) {
                let span = tracing::Span::current();
                let name = span.metadata().map_or("no span", |span| span.name());
                self.0.lock().push(format!("in {name}"));
            }
        }

        #[async_trait::async_trait]
        impl Solver for Spy {
            fn challenge_type(&self) -> ChallengeType {
                Http01
            }

            async fn present(&self, _: &Challenge) -> Result<(), Box<dyn StdError + Send + Sync>> {
                self.log();
                Ok(())
            }

            async fn cleanup(&self, _: &Challenge) -> Result<(), Box<dyn StdError + Send + Sync>> {
                self.log();
                Ok(())
            }
        }

        // tracing asks a subscriber that is the only one whether it wants a span on the thread
        // that first reaches the span, and that may be another test's. It asks two wherever.
        let _second = tracing::Dispatch::new(tracing_subscriber::registry());
        let _subscriber = tracing::subscriber::set_default(tracing_subscriber::registry());
        let (account, log) = account_with(vec![pending("a.test", &["http-01"])]).await;

        let order = account.order(["a.test"]).solver(Spy(Arc::clone(&log)));
        order.obtain().await.unwrap();

        let log = log.lock();
        assert_eq!([&log[0], &log[2]], ["in obtain"; 2]);
    }

    #[tokio::test(start_paused = true)]
    async fn settling_ends_when_the_ca_cannot_be_reached() {
        let unreachable = |name| Authorization {
            unreachable: true,
            ..pending(name, &["http-01"])
        };
        let authorizations = vec![
            pending("a.test", &["http-01"]),
            unreachable("b.test"),
            unreachable("c.test"),
        ];
        let (account, log) = account_with(authorizations).await;

        let order = account.order(["a.test", "b.test", "c.test"]);
        let error = order.solver(recorder(Http01, &log)).obtain().await;

        let error = error.unwrap_err();
        assert!(matches!(error, Error::Transport(_)), "{error:?}");
        // The order's own attempt, then one more on the way out, and none for the third name.
        assert_eq!(
            *log.lock(),
            [
                "unreachable b.test",
                "deactivate a.test",
                "unreachable b.test"
            ]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_failed_present_fails_the_order_after_everything_is_cleaned_up() {
        // The third name's challenge was refused before, which is not why this order fails.
        let refused = Authorization {
            status: "invalid",
            attempted: Some("http-01".to_owned()),
            ..pending("c.test", &["http-01"])
        };
        let authorizations = vec![
            pending("a.test", &["http-01"]),
            pending("b.test", &["http-01"]),
            refused,
        ];
        let (account, log) = account_with(authorizations).await;
        let solver = Recorder {
            fails_for: "b.test",
            ..recorder(Http01, &log)
        };

        let order = account.order(["a.test", "b.test", "c.test"]).solver(solver);
        let error = order.obtain().await.unwrap_err();

        assert!(
            matches!(
                error,
                Error::Solver { ref name, ref source }
                    if name == "b.test" && source.to_string() == "cannot present"
            ),
            "{error:?}"
        );
        assert_eq!(
            *log.lock(),
            [
                "present a.test Http01",
                "present b.test Http01",
                "cleanup a.test",
                "cleanup b.test",
                "deactivate a.test",
                "deactivate b.test",
            ]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_refused_challenge_is_reported_with_the_reason_of_the_ca() {
        let refused = Authorization {
            outcome: "invalid",
            ..pending("b.test", &["http-01", "dns-01"])
        };
        let undecided = Authorization {
            outcome: "pending",
            ..pending("a.test", &["dns-01", "http-01"])
        };
        let (account, log) = account_with(vec![undecided, refused]).await;

        let order = account.order(["a.test", "b.test"]);
        let error = order
            .solver(recorder(Dns01, &log))
            .obtain()
            .await
            .unwrap_err();

        let Error::ChallengeFailed {
            name,
            type_: Dns01,
            problem: Some(problem),
        } = error
        else {
            panic!("{error:?}");
        };
        assert_eq!(name, "b.test");
        assert_eq!(problem.type_, ErrorType::Unauthorized);
        assert_eq!(problem.detail.as_deref(), Some("refused"));
        // The authorization the CA is still validating is left to it.
        assert_eq!(log.lock()[4..], ["cleanup a.test", "cleanup b.test"]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_ca_that_does_not_decide_in_time_is_a_timeout() {
        let undecided = Authorization {
            outcome: "pending",
            ..pending("a.test", &["http-01"])
        };
        let (account, log) = account_with(vec![undecided]).await;
        let started = time::Instant::now();

        let order = account.order(["a.test"]).solver(recorder(Http01, &log));
        let error = order.obtain().await.unwrap_err();

        assert!(matches!(error, Error::Timeout), "{error:?}");
        assert_eq!(started.elapsed(), super::PATIENCE);
        assert_eq!(
            *log.lock(),
            ["present a.test Http01", "validate a.test", "cleanup a.test",]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_present_under_way_finishes_and_is_cleaned_up_when_obtain_is_dropped() {
        let (account, log) = account_with(vec![pending("a.test", &["dns-01"])]).await;
        let provider = Arc::new(Notify::new());
        let solver = Recorder {
            provider: Some(Arc::clone(&provider)),
            ..recorder(Dns01, &log)
        };

        let obtain = account.order(["a.test"]).solver(solver).obtain();
        assert!(time::timeout(Duration::from_secs(1), obtain).await.is_err());
        assert_eq!(*log.lock(), ["present a.test Dns01"]);

        provider.notify_one();
        time::sleep(Duration::from_secs(1)).await;
        assert_eq!(
            *log.lock(),
            ["present a.test Dns01", "presented a.test", "cleanup a.test"]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn an_order_that_fails_at_the_ca_is_told_from_a_request_that_does() {
        let (rejected, log) = account(state(Fault::RejectsTheCsr)).await;
        let order = rejected.order(["a.test"]).solver(recorder(Http01, &log));
        let error = order.obtain().await.unwrap_err();
        assert!(
            matches!(error, Error::OrderFailed(Some(ref e)) if e.type_ == ErrorType::Unauthorized),
            "{error:?}"
        );

        let (limited, log) = account(state(Fault::RateLimited)).await;
        let order = limited.order(["a.test"]).solver(recorder(Http01, &log));
        let error = order.obtain().await.unwrap_err();
        assert!(
            matches!(error, Error::Server(ref e) if e.type_ == ErrorType::RateLimited),
            "{error:?}"
        );
        assert_eq!(log.lock()[2..], ["cleanup a.test"]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_ca_that_sends_no_certificate_is_an_unusable_answer() {
        let (account, log) = account(state(Fault::SendsNoCertificate)).await;

        let order = account.order(["a.test"]).solver(recorder(Http01, &log));
        let error = order.obtain().await.unwrap_err();

        assert!(matches!(error, Error::Protocol(_)), "{error:?}");
    }

    fn certificate() -> X509Certificate {
        let chain = fs::read("../../pebble/data/cert-chain.pem").unwrap();
        X509Certificate::from_pem_chain(&chain)
            .unwrap()
            .swap_remove(0)
    }

    #[tokio::test]
    async fn renewal_information_is_the_window_and_when_to_ask_again() {
        let (start, end) = ("1970-01-02T00:00:00Z", "1970-01-03T01:00:00+01:00");
        let renewal_info = async |renewal| {
            let ca = State {
                renewal,
                ..State::default()
            };
            account(ca).await.0.renewal_info(&certificate()).await
        };

        for (wait, retry_after) in [
            ("0", Duration::from_secs(60)),
            ("21600", Duration::from_secs(21600)),
            ("604800", DAY),
        ] {
            let info = renewal_info(Some([start, end, wait])).await;
            let info = info.unwrap().unwrap();
            assert_eq!(info.window, UNIX_EPOCH + DAY..UNIX_EPOCH + 2 * DAY);
            assert_eq!(info.explanation_url, None);
            // Less the time that instant-acme took.
            let off = info.retry_after.abs_diff(retry_after);
            assert!(off < Duration::from_secs(1), "{info:?}");
        }

        assert!(renewal_info(None).await.unwrap().is_none());
        let backwards = renewal_info(Some([end, start, "21600"])).await.unwrap_err();
        assert!(matches!(backwards, Error::Protocol(_)), "{backwards:?}");
    }

    #[tokio::test]
    async fn a_certificate_is_due_when_the_ca_says_so_or_by_its_age() {
        let now = SystemTime::now();
        // Valid for 90 days.
        let certificate = |age: u32| {
            let mut params = rcgen::CertificateParams::default();
            params.use_authority_key_identifier_extension = true;
            params.not_before = (now - age * DAY).into();
            params.not_after = params.not_before + 90 * DAY;
            let key = rcgen::KeyPair::generate().unwrap();
            let certificate = params.self_signed(&key).unwrap();
            X509Certificate::from_der(certificate.der()).unwrap()
        };
        let time = |time: SystemTime| &*OffsetDateTime::from(time).format(&Rfc3339).unwrap().leak();
        let due = async |window: Option<[_; 2]>, certificate: &_| {
            let ca = State {
                renewal: window.map(|[start, end]| [time(start), time(end), "60"]),
                ..State::default()
            };
            account(ca).await.0.should_renew(certificate).await
        };
        let hour = DAY / 24;
        let later = Some([now + 7 * hour, now + 8 * hour]);

        assert!(due(Some([now - 2 * hour, now - hour]), &certificate(1)).await);
        assert!(!due(later, &certificate(89)).await);
        // Asked again in six hours, it would be too late.
        assert!(due(Some([now + hour, now + 5 * hour]), &certificate(1)).await);

        // Without a window, or one that makes sense, after two thirds of its lifetime.
        for window in [None, Some([now, now - DAY])] {
            assert!(!due(window, &certificate(59)).await);
            assert!(due(window, &certificate(61)).await);
        }

        // The CA is not asked about a certificate that has expired.
        assert!(due(later, &certificate(91)).await);

        // At a random time while the window is open, but at the same one whenever asked.
        let open = Some([now - 30 * DAY, now + 30 * DAY]);
        let mut answers = Vec::new();
        for _ in 0..64 {
            let certificate = certificate(1);
            answers.push(due(open, &certificate).await);
            assert_eq!(due(open, &certificate).await, answers[answers.len() - 1]);
        }
        assert!(answers.contains(&true) && answers.contains(&false));
    }

    #[tokio::test(start_paused = true)]
    async fn an_order_does_not_depend_on_the_certificate_it_replaces() {
        let presented = "present a.test Http01";
        let refused =
            r#"refuse to replace "uuz8mgW8B7IDGxt91fr4kALvx8o.dNk1sarlAHWmC70TCDSV8Q4sq6w""#;
        for (renewal, ignores_replaces, first) in [
            (None, false, presented),
            (Some([""; 3]), false, refused),
            (Some([""; 3]), true, presented),
        ] {
            let ca = State {
                renewal,
                ignores_replaces,
                ..state(Fault::None)
            };
            let (account, log) = account(ca).await;

            let order = account.order(["a.test"]).replaces(&certificate());
            let order = order.solver(recorder(Http01, &log));
            order.obtain().await.unwrap();

            assert_eq!(log.lock()[0], first);
        }
    }

    #[tokio::test]
    async fn a_certificate_is_revoked_for_the_given_reason() {
        let (account, log) = account_with(Vec::new()).await;

        for reason in [Some(RevocationReason::KeyCompromise), None] {
            account.revoke(&certificate(), reason).await.unwrap();
        }

        assert_eq!(*log.lock(), ["revoke for 1", "revoke for null"]);
    }

    #[tokio::test]
    async fn an_order_needs_a_name() {
        let (account, log) = account_with(Vec::new()).await;

        let error = account.order([""; 0]).obtain().await.unwrap_err();

        assert!(matches!(error, Error::NoNames), "{error:?}");
        assert_eq!(*log.lock(), [""; 0]);
    }
}
