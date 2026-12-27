use crate::{
    X509Certificate,
    error::{Error, ErrorType, Problem, SubProblem, TransportError},
};
use bytes::Bytes;
use http::{
    HeaderValue, Method, Request, Response, StatusCode, Uri,
    header::{RETRY_AFTER, USER_AGENT},
};
use http_body_util::{BodyExt as _, Full, Limited};
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::{
    client::{
        legacy::{
            self,
            connect::{HttpConnector, proxy::Tunnel},
        },
        proxy::matcher::Matcher,
    },
    rt::TokioExecutor,
};
use instant_acme::{BodyWrapper, BytesResponse};
use rustls::ClientConfig;
use rustls_platform_verifier::Verifier;
use std::{
    error::Error as StdError,
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};
use tokio::{sync::Mutex, time};
use tower_service::Service;
use tracing::warn;

const MAX_BODY_BYTES: usize = 1 << 20;

/// How much of a response that is not a problem document an error carries.
const MAX_ERROR_BODY_BYTES: usize = 4096;

/// The longest that a CA can make a request wait, in seconds.
const MAX_RETRY_AFTER: u64 = 60;

/// How far apart nonces are asked for. Every order and every revocation starts by asking for
/// one, and a CA limits how often that may be done: Let's Encrypt to twenty times a second.
const NONCE_SPACING: Duration = Duration::from_millis(100);

type BoxError = Box<dyn StdError + Send + Sync>;

#[derive(Clone, Debug)]
pub struct Client {
    inner: legacy::Client<HttpsConnector<Connector>, Full<Bytes>>,
    timeout: Duration,
    // How long to wait before each new attempt at a request that failed.
    backoff: [Duration; 3],
    // RFC 8555 requires `https` of ACME requests. Tests against a local server switch it off.
    https_only: bool,
    // When the next nonce may be asked for.
    nonce_at: Arc<Mutex<time::Instant>>,
}

impl Client {
    /// Trusts `roots` on top of the system's trust store, and takes its proxies from the
    /// environment.
    pub fn new(roots: &[X509Certificate]) -> Result<Self, TransportError> {
        Self::with_proxies(roots, Matcher::from_env())
    }

    fn with_proxies(roots: &[X509Certificate], proxies: Matcher) -> Result<Self, TransportError> {
        let other = |error: rustls::Error| TransportError::new(&error, false);
        let provider = crate::crypto_provider();
        let roots = roots.iter().map(|root| root.to_der().to_vec().into());
        let verifier =
            Verifier::new_with_extra_roots(roots, Arc::clone(&provider)).map_err(other)?;
        let tls = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(other)?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(verifier))
            .with_no_client_auth();

        let mut direct = HttpConnector::new();
        direct.enforce_http(false);
        direct.set_connect_timeout(Some(Duration::from_secs(10)));
        let connector = HttpsConnectorBuilder::new()
            .with_tls_config(tls)
            .https_or_http()
            .enable_http1()
            .wrap_connector(Connector {
                direct,
                proxies: Arc::new(proxies),
            });

        Ok(Self {
            inner: legacy::Client::builder(TokioExecutor::new()).build(connector),
            timeout: Duration::from_secs(30),
            backoff: [1, 2, 4].map(Duration::from_secs),
            https_only: true,
            nonce_at: Arc::new(Mutex::new(time::Instant::now())),
        })
    }

    /// Sends `request` and reads the whole response, naming this crate in front of any
    /// `User-Agent` the request already carries.
    pub async fn send(
        &self,
        mut request: Request<Full<Bytes>>,
    ) -> Result<Response<Bytes>, TransportError> {
        let agent = match request.headers().get(USER_AGENT).map(HeaderValue::to_str) {
            Some(Ok(library)) => format!("{} {library}", crate::USER_AGENT),
            _ => crate::USER_AGENT.to_owned(),
        };
        let agent = HeaderValue::try_from(agent).map_err(|e| TransportError::new(&e, false))?;
        request.headers_mut().insert(USER_AGENT, agent);

        let exchange = async {
            let response = self.inner.request(request).await;
            let response =
                response.map_err(|error| TransportError::new(&error, error.is_connect()))?;
            let (parts, body) = response.into_parts();
            let body = Limited::new(body, MAX_BODY_BYTES)
                .collect()
                .await
                .map_err(|error| TransportError::new(&*error, false))?;
            Ok(Response::from_parts(parts, body.to_bytes()))
        };
        time::timeout(self.timeout, exchange)
            .await
            .unwrap_or_else(|_| {
                let timed_out = io::Error::new(io::ErrorKind::TimedOut, "no answer in time");
                Err(TransportError::new(&timed_out, false))
            })
    }
}

/// A request of instant-acme's, with what instant-acme leaves out: the timeout and the rest of
/// [`Client::send`], `https` only, a request that failed made again, and an error that it would
/// misread or ignore reported as it came.
impl instant_acme::HttpClient for Client {
    fn request(
        &self,
        request: Request<BodyWrapper<Bytes>>,
    ) -> Pin<Box<dyn Future<Output = Result<BytesResponse, instant_acme::Error>> + Send>> {
        let client = self.clone();
        Box::pin(async move {
            // instant-acme hands these back, and `error` unwraps them.
            let ours = |error: Error| instant_acme::Error::Other(Box::new(error));

            let (parts, body) = request.into_parts();
            if client.https_only && parts.uri.scheme_str() != Some("https") {
                let reason = format!("{} is not an https URL", parts.uri);
                return Err(ours(Error::Protocol(reason.into())));
            }
            let method = parts.method.clone();
            let body = match body.collect().await {
                Ok(body) => body.to_bytes(),
                Err(never) => match never {},
            };
            let request = Request::from_parts(parts, Full::new(body));

            if method == Method::HEAD {
                let mut next = client.nonce_at.lock().await;
                time::sleep_until(*next).await;
                *next = time::Instant::now() + NONCE_SPACING;
            }

            // A CA that has seen the request already refuses its nonce and sends a new one, with
            // which instant-acme signs the request again.
            let mut answer = client.send(request.clone()).await;
            for wait in client.backoff {
                let (failure, asked) = match &answer {
                    Err(error) => (error.to_string(), None),
                    Ok(response) if response.status().is_server_error() => {
                        (response.status().to_string(), retry_after(response))
                    }
                    Ok(_) => break,
                };
                warn!(url = %request.uri(), failure, "making a request again");
                let asked = asked.unwrap_or(0).min(MAX_RETRY_AFTER);
                time::sleep(wait.max(Duration::from_secs(asked))).await;
                answer = client.send(request.clone()).await;
            }
            let mut response = answer.map_err(|error| ours(error.into()))?;

            let status = response.status();
            if !status.is_success() {
                let problem = serde_json::from_slice::<instant_acme::Problem>(response.body());
                let refused = status.is_client_error() || status.is_server_error();
                let bad_nonce = Some(ErrorType::BadNonce.code());
                match problem
                    .ok()
                    .filter(|problem| refused && problem.r#type.is_some())
                {
                    // instant-acme signs the request again, with the nonce that comes with this.
                    Some(problem) if problem.r#type.as_deref() == bad_nonce => {}
                    // It does not look at the answer to every request.
                    Some(problem) => return Err(problem.into()),
                    // It takes a redirect for success, and any other body for what it asked for.
                    None => {
                        let mut body = String::from_utf8_lossy(response.body()).into_owned();
                        let mut end = body.len().min(MAX_ERROR_BODY_BYTES);
                        while !body.is_char_boundary(end) {
                            end -= 1;
                        }
                        body.truncate(end);
                        let status = status.as_u16();
                        return Err(ours(Error::UnexpectedResponse { status, body }));
                    }
                }
            }

            // instant-acme gets the directory and renewal information with a `GET`, and nothing
            // else. Only the first of them has this.
            if method == Method::GET
                && let Ok(Directory { new_nonce }) = serde_json::from_slice(response.body())
            {
                check_url(&new_nonce).map_err(ours)?;
            }

            // instant-acme waits as long as the CA says. A wait past its deadline ends the order
            // at once, and a number of seconds too large for a point in time makes it panic. A
            // date is not waited for at all.
            let seconds = retry_after(&response);
            if let Some(after) = response.headers_mut().remove(RETRY_AFTER) {
                let after = match (seconds, method == Method::GET) {
                    (Some(seconds), false) => Some(seconds.min(MAX_RETRY_AFTER).into()),
                    (None, false) => None,
                    // Nothing waits for renewal information, which stands for hours.
                    (Some(seconds), true) => Some(seconds.min(u32::MAX.into()).into()),
                    (None, true) => Some(after),
                };
                if let Some(after) = after {
                    response.headers_mut().insert(RETRY_AFTER, after);
                }
            }

            // RFC 8555 only recommends 200 in answer to a request for a nonce, and instant-acme
            // takes nothing else.
            if method == Method::HEAD {
                *response.status_mut() = StatusCode::OK;
            }

            Ok(response.map(Full::new).into())
        })
    }
}

/// The number of seconds that the CA asks to wait for, unless it names a date.
fn retry_after(response: &Response<Bytes>) -> Option<u64> {
    let after = response.headers().get(RETRY_AFTER)?;
    after.to_str().ok()?.trim().parse().ok()
}

/// The part of a directory that instant-acme uses unchecked.
#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct Directory {
    new_nonce: String,
}

/// instant-acme panics on a directory URL or a `newNonce` URL that is not a URL, so both are
/// looked at before it gets them.
pub fn check_url(url: &str) -> Result<(), Error> {
    match url.parse::<Uri>() {
        Ok(_) => Ok(()),
        Err(_) => Err(Error::Protocol(format!("{url:?} is not a URL").into())),
    }
}

/// An error of instant-acme's as one of this crate's. Its text is kept where there is no closer
/// match, so that none of its types, nor those of its dependencies, can be reached through it.
pub fn error(error: instant_acme::Error) -> Error {
    match error {
        instant_acme::Error::Api(document) => Error::Server(Box::new(problem(document))),
        instant_acme::Error::Timeout(_) => Error::Timeout,
        instant_acme::Error::Other(other) => match other.downcast::<Error>() {
            Ok(ours) => *ours,
            Err(other) => Error::Protocol(other.to_string().into()),
        },
        other => Error::Protocol(other.to_string().into()),
    }
}

pub fn problem(problem: instant_acme::Problem) -> Problem {
    let type_ = |urn: Option<String>| ErrorType::from_urn(urn.as_deref().unwrap_or("about:blank"));

    Problem {
        type_: type_(problem.r#type),
        detail: problem.detail,
        status: problem.status,
        subproblems: problem
            .subproblems
            .into_iter()
            .map(|subproblem| SubProblem {
                type_: type_(subproblem.r#type),
                detail: subproblem.detail,
                identifier: subproblem
                    .identifier
                    .map(|identifier| identifier.authorized(false).to_string()),
            })
            .collect(),
    }
}

/// Connects directly, or through a CONNECT tunnel when a proxy applies to an `https` destination.
#[derive(Clone)]
struct Connector {
    direct: HttpConnector,
    proxies: Arc<Matcher>,
}

impl Service<Uri> for Connector {
    type Response = <HttpConnector as Service<Uri>>::Response;
    type Error = BoxError;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, BoxError>> + Send>>;

    fn poll_ready(&mut self, context: &mut Context<'_>) -> Poll<Result<(), BoxError>> {
        self.direct.poll_ready(context).map_err(Into::into)
    }

    fn call(&mut self, destination: Uri) -> Self::Future {
        match self.proxies.intercept(&destination) {
            Some(proxy) if destination.scheme_str() == Some("https") => {
                // The tunnel is asked for in plain HTTP. A proxy of another kind is refused
                // before anything is sent: one that wants TLS would get its password in the clear.
                if proxy.uri().scheme_str() != Some("http") {
                    let kind = proxy.uri().scheme_str().unwrap_or_default();
                    let refused = format!("{kind} proxies are not supported, only http ones");
                    return Box::pin(async { Err(refused.into()) });
                }
                let mut tunnel = Tunnel::new(proxy.uri().clone(), self.direct.clone());
                if let Some(auth) = proxy.basic_auth() {
                    tunnel = tunnel.with_auth(auth.clone());
                }
                let connecting = tunnel.call(destination);
                Box::pin(async { connecting.await.map_err(Into::into) })
            }
            _ => {
                let connecting = self.direct.call(destination);
                Box::pin(async { connecting.await.map_err(Into::into) })
            }
        }
    }
}

/// A server that answers each request with the next of a list of responses.
#[cfg(test)]
pub mod canned {
    use tokio::{
        io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
        net::{TcpListener, TcpStream},
        task::JoinHandle,
    };

    /// Answer one request with each of `responses` in turn. Returns the server's base URL and a
    /// handle yielding the requests it received.
    pub async fn serve(responses: Vec<String>) -> (String, JoinHandle<Vec<String>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());

        let server = tokio::spawn(async move {
            let mut requests = Vec::new();
            for response in responses {
                let mut stream = BufReader::new(listener.accept().await.unwrap().0);
                requests.push(read_request(&mut stream).await);
                stream.write_all(response.as_bytes()).await.unwrap();
            }
            requests
        });

        (url, server)
    }

    /// Read one request, head and body.
    pub async fn read_request(stream: &mut BufReader<TcpStream>) -> String {
        let mut request = String::new();
        let mut length = 0;
        loop {
            let start = request.len();
            stream.read_line(&mut request).await.unwrap();
            let line = request[start..].to_ascii_lowercase();
            if line.trim().is_empty() {
                break;
            }
            if let Some(value) = line.strip_prefix("content-length:") {
                length = value.trim().parse().unwrap();
            }
        }
        let mut body = vec![0; length];
        stream.read_exact(&mut body).await.unwrap();
        request + &String::from_utf8(body).unwrap()
    }

    /// An HTTP response that closes its connection.
    pub fn response(status: u16, headers: &[(&str, &str)], body: &str) -> String {
        let headers = headers.iter().fold(String::new(), |all, (name, value)| {
            all + name + ": " + value + "\r\n"
        });
        format!(
            "HTTP/1.1 {status} \r\nconnection: close\r\ncontent-length: {}\r\n{headers}\r\n{body}",
            body.len()
        )
    }
}

#[cfg(test)]
mod tests {
    use super::{Client, MAX_BODY_BYTES, MAX_ERROR_BODY_BYTES, NONCE_SPACING, canned, error};
    use crate::{
        X509Certificate,
        error::{Error, ErrorType, TransportError},
    };
    use bytes::Bytes;
    use http::{Method, Request, Response, header::USER_AGENT};
    use http_body_util::Full;
    use hyper_util::client::proxy::matcher::Matcher;
    use instant_acme::{BodyWrapper, BytesResponse, HttpClient};
    use parking_lot::Mutex;
    use rcgen::{
        BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    };
    use rustls::ServerConfig;
    use std::{
        sync::Arc,
        time::{Duration, Instant, SystemTime},
    };
    use tokio::{
        io::{AsyncReadExt as _, AsyncWriteExt as _, BufReader, copy_bidirectional},
        net::{TcpListener, TcpStream},
    };
    use tokio_rustls::TlsAcceptor;

    async fn get(client: &Client, url: &str) -> Result<Response<Bytes>, TransportError> {
        let request = Request::get(url).body(Full::default()).unwrap();
        client.send(request).await
    }

    /// A TLS server on localhost that answers every request with an empty 200, as its URL and
    /// the root that issued its certificate.
    async fn tls_server() -> (String, X509Certificate) {
        // macOS refuses a server certificate that is valid for more than 825 days.
        let day = Duration::from_secs(24 * 60 * 60);
        let (not_before, not_after) = (SystemTime::now() - day, SystemTime::now() + day);

        let ca_key = KeyPair::generate().unwrap();
        let mut ca = CertificateParams::default();
        ca.distinguished_name
            .push(DnType::CommonName, "legoxide test CA");
        ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        (ca.not_before, ca.not_after) = (not_before.into(), not_after.into());
        let root = ca.self_signed(&ca_key).unwrap();
        let ca = Issuer::new(ca, ca_key);

        let key = KeyPair::generate().unwrap();
        let mut leaf = CertificateParams::new(["localhost".to_owned()]).unwrap();
        leaf.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        (leaf.not_before, leaf.not_after) = (not_before.into(), not_after.into());
        let certificate = leaf.signed_by(&key, &ca).unwrap();

        let config = ServerConfig::builder_with_provider(crate::crypto_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![certificate.into()], key.into())
            .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                // A client that does not trust the certificate ends the handshake.
                let Ok(mut stream) = acceptor.accept(stream).await else {
                    continue;
                };
                if stream.read(&mut [0; 1024]).await.is_ok() {
                    let response = canned::response(200, &[], "");
                    drop(stream.write_all(response.as_bytes()).await);
                    drop(stream.shutdown().await);
                }
            }
        });

        let root = X509Certificate::from_der(root.der()).unwrap();
        (format!("https://localhost:{port}"), root)
    }

    /// A CONNECT proxy that wants `user:secret`, as its URL and the requests it tunnelled.
    async fn proxy() -> (String, Arc<Mutex<Vec<String>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://user:secret@{}", listener.local_addr().unwrap());
        let tunnelled = Arc::new(Mutex::new(Vec::new()));
        let requests = Arc::clone(&tunnelled);

        tokio::spawn(async move {
            loop {
                let mut client = BufReader::new(listener.accept().await.unwrap().0);
                let request = canned::read_request(&mut client).await;
                let target = request.strip_prefix("CONNECT ").unwrap();
                let target = target.split(' ').next().unwrap();
                let mut server = TcpStream::connect(target).await.unwrap();
                requests.lock().push(request);
                client.write_all(b"HTTP/1.1 200 \r\n\r\n").await.unwrap();
                tokio::spawn(async move {
                    drop(copy_bidirectional(&mut client, &mut server).await);
                });
            }
        });

        (url, tunnelled)
    }

    /// What instant-acme gets for a request through a client that also speaks plain `http`.
    async fn acme(method: Method, url: &str) -> Result<BytesResponse, Error> {
        let mut client = Client::new(&[]).unwrap();
        client.https_only = false;
        client.backoff = [Duration::ZERO; 3];
        let request = Request::builder().method(method).uri(url);
        let request = request.body(BodyWrapper::default()).unwrap();
        client.request(request).await.map_err(error)
    }

    #[tokio::test]
    async fn an_error_instant_acme_would_misread_is_reported_as_it_came() {
        let long = "€".repeat(1400);
        let responses = [
            canned::response(404, &[], "not found"),
            canned::response(403, &[], "<html>forbidden</html>"),
            canned::response(301, &[("location", "https://elsewhere.test/")], ""),
            canned::response(307, &[], r#"{"type":"about:blank","status":307}"#),
            canned::response(400, &[], "{}"),
            canned::response(400, &[], &long),
        ];
        let (url, _) = canned::serve(responses.to_vec()).await;

        let mut errors = Vec::new();
        for method in [
            Method::GET,
            Method::POST,
            Method::POST,
            Method::POST,
            Method::POST,
            Method::POST,
        ] {
            match acme(method, &url).await {
                Err(Error::UnexpectedResponse { status, body }) => errors.push((status, body)),
                other => panic!("{:?}", other.map(|response| response.parts)),
            }
        }

        // `€` is three bytes wide, and the limit is not a multiple of three.
        assert_eq!(errors.remove(5).1.len(), MAX_ERROR_BODY_BYTES - 1);
        assert_eq!(
            errors,
            [
                (404, "not found".to_owned()),
                (403, "<html>forbidden</html>".to_owned()),
                (301, String::new()),
                // A redirect is not a refusal, whatever its body looks like.
                (307, r#"{"type":"about:blank","status":307}"#.to_owned()),
                (400, "{}".to_owned()),
            ]
        );
    }

    #[tokio::test]
    async fn a_request_that_fails_is_made_again() {
        let responses = [
            // The server hangs up.
            String::new(),
            canned::response(503, &[("retry-after", "1")], "busy"),
            canned::response(200, &[], ""),
        ];
        let (url, _) = canned::serve(responses.to_vec()).await;
        let started = Instant::now();

        let response = acme(Method::POST, &url).await.unwrap();

        assert_eq!(response.parts.status, 200);
        assert!(started.elapsed() >= Duration::from_secs(1));
    }

    #[tokio::test]
    async fn a_request_that_keeps_failing_is_given_up() {
        let bad_gateway = canned::response(502, &[], "<html>bad gateway</html>");
        let (url, server) = canned::serve(vec![bad_gateway; 4]).await;

        let result = acme(Method::POST, &url).await.map(|answer| answer.parts);

        assert!(
            matches!(result, Err(Error::UnexpectedResponse { status: 502, .. })),
            "{result:?}"
        );
        assert_eq!(server.await.unwrap().len(), 4);
    }

    /// It tries again after a bad nonce, but does not look at every other answer.
    #[tokio::test]
    async fn of_all_problems_only_a_bad_nonce_reaches_instant_acme() {
        let refusal = |type_| {
            let problem = format!(r#"{{"type":"urn:ietf:params:acme:error:{type_}"}}"#);
            canned::response(400, &[], &problem)
        };
        let responses = vec![refusal("malformed"), refusal("badNonce")];
        let (url, _) = canned::serve(responses).await;

        let malformed = acme(Method::POST, &url).await.map(|answer| answer.parts);
        let bad_nonce = acme(Method::POST, &url).await.map(|answer| answer.parts);

        assert!(
            matches!(malformed, Err(Error::Server(ref e)) if e.type_ == ErrorType::Malformed),
            "{malformed:?}"
        );
        assert_eq!(bad_nonce.unwrap().status, 400);
    }

    #[tokio::test]
    async fn a_directory_whose_nonce_url_is_not_one_is_refused() {
        let directory = r#"{"newNonce":"not a url","newAccount":"a","newOrder":"o"}"#;
        let (url, _) = canned::serve(vec![canned::response(200, &[], directory)]).await;

        let result = acme(Method::GET, &url).await.map(|response| response.parts);

        assert!(
            matches!(result, Err(Error::Protocol(ref e)) if e.to_string() == r#""not a url" is not a URL"#),
            "{result:?}"
        );
    }

    #[tokio::test]
    async fn a_retry_after_is_a_minute_at_most_for_a_poll() {
        const DATE: &str = "Wed, 21 Oct 2026 07:28:00 GMT";

        let waits = [
            (Method::POST, "5", Some("5")),
            (Method::POST, "3600", Some("60")),
            (Method::POST, "18446744073709551615", Some("60")),
            (Method::POST, DATE, None),
            // How long renewal information stands, which nothing waits for.
            (Method::GET, "21600", Some("21600")),
            (Method::GET, "18446744073709551615", Some("4294967295")),
            (Method::GET, DATE, Some(DATE)),
        ];
        let responses = waits
            .each_ref()
            .map(|(_, wait, _)| canned::response(200, &[("retry-after", wait)], ""));
        let (url, _) = canned::serve(responses.to_vec()).await;

        for (method, wait, expected) in waits {
            let response = acme(method, &url).await.unwrap();
            let handed_on = response.parts.headers.get("retry-after");
            assert_eq!(
                handed_on.map(|wait| wait.to_str().unwrap()),
                expected,
                "{wait}"
            );
        }
    }

    #[tokio::test]
    async fn nonces_are_asked_for_some_time_apart() {
        let nonce = canned::response(200, &[("replay-nonce", "nonce")], "");
        let (url, _) = canned::serve(vec![nonce; 3]).await;
        let mut client = Client::new(&[]).unwrap();
        client.https_only = false;
        let ask = || {
            let request = Request::head(&url).body(BodyWrapper::default());
            client.request(request.unwrap())
        };
        let started = Instant::now();

        let (first, second, third) = tokio::join!(ask(), ask(), ask());

        assert!(first.is_ok() && second.is_ok() && third.is_ok());
        assert!(started.elapsed() >= 2 * NONCE_SPACING);
    }

    #[tokio::test]
    async fn a_nonce_may_come_with_any_success() {
        let no_content = canned::response(204, &[("replay-nonce", "nonce")], "");
        let (url, _) = canned::serve(vec![no_content]).await;

        let response = acme(Method::HEAD, &url).await.unwrap();

        assert_eq!(response.parts.status, 200);
        assert_eq!(response.parts.headers["replay-nonce"], "nonce");
    }

    #[tokio::test]
    async fn acme_requests_are_https_only() {
        let (url, _) = canned::serve(Vec::new()).await;
        let client = Client::new(&[]).unwrap();

        let request = Request::get(&url).body(BodyWrapper::default()).unwrap();
        let result = client.request(request).await.map(|response| response.parts);

        let result = result.map_err(error);
        assert!(
            matches!(result, Err(Error::Protocol(ref e)) if e.to_string().contains("not an https URL")),
            "{result:?}"
        );
    }

    #[test]
    fn errors_of_instant_acme_become_errors_of_this_crate() {
        let problem = r#"{
            "type": "urn:ietf:params:acme:error:compound",
            "detail": "two problems",
            "status": 400,
            "subproblems": [
                {
                    "type": "urn:ietf:params:acme:error:rejectedIdentifier",
                    "detail": "blocked",
                    "identifier": { "type": "dns", "value": "blocked.example" }
                },
                { "type": "urn:ietf:params:acme:error:newKind" }
            ]
        }"#;
        let api = serde_json::from_str::<instant_acme::Problem>(problem).unwrap();
        let Error::Server(server) = error(api.into()) else {
            panic!("a problem is a server error");
        };
        assert_eq!(
            server.to_string(),
            "urn:ietf:params:acme:error:compound: two problems (status 400); \
             urn:ietf:params:acme:error:rejectedIdentifier: blocked for blocked.example; \
             urn:ietf:params:acme:error:newKind: A non-standard error"
        );
        let untyped = serde_json::from_str::<instant_acme::Problem>("{}").unwrap();
        assert!(
            matches!(error(untyped.into()), Error::Server(e) if e.type_ == ErrorType::Other("about:blank".to_owned()))
        );

        let timeout = error(instant_acme::Error::Timeout(None));
        assert!(matches!(timeout, Error::Timeout), "{timeout:?}");

        // An error this crate's client reported comes back as it was.
        let ours = Error::UnexpectedResponse {
            status: 502,
            body: String::new(),
        };
        let ours = error(instant_acme::Error::Other(Box::new(ours)));
        assert!(
            matches!(ours, Error::UnexpectedResponse { status: 502, .. }),
            "{ours:?}"
        );

        // Any other is kept as text, so that no type of a dependency can be reached through it.
        let json = serde_json::from_str::<u8>("?").unwrap_err();
        let text = json.to_string();
        for foreign in [
            instant_acme::Error::Json(json),
            instant_acme::Error::Other(Box::new(std::io::Error::other("refused"))),
            instant_acme::Error::Str("no order URL found"),
        ] {
            let Error::Protocol(cause) = error(foreign) else {
                panic!("anything else is a protocol error");
            };
            assert!(cause.downcast_ref::<serde_json::Error>().is_none());
            assert!(cause.downcast_ref::<std::io::Error>().is_none());
            assert!(
                [&*text, "refused", "missing data: no order URL found"]
                    .iter()
                    .any(|expected| cause.to_string().contains(expected)),
                "{cause}"
            );
        }
    }

    #[tokio::test]
    async fn a_stalled_server_times_out() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let mut client = Client::new(&[]).unwrap();
        client.timeout = Duration::from_millis(50);

        let error = get(&client, &url).await.unwrap_err();

        assert!(error.is_timeout(), "{error}");
    }

    #[tokio::test]
    async fn a_body_over_the_limit_is_refused() {
        let bodies = ["x".repeat(MAX_BODY_BYTES), "x".repeat(MAX_BODY_BYTES + 1)];
        let responses = bodies.iter().map(|body| canned::response(200, &[], body));
        let (url, _) = canned::serve(responses.collect()).await;
        let client = Client::new(&[]).unwrap();

        let accepted = get(&client, &url).await.unwrap();
        let refused = get(&client, &url).await.unwrap_err();

        assert_eq!(accepted.body().len(), MAX_BODY_BYTES);
        assert_eq!(refused.to_string(), "length limit exceeded");
    }

    #[tokio::test]
    async fn names_the_crate_in_front_of_another_user_agent() {
        let (url, server) = canned::serve(vec![canned::response(200, &[], ""); 2]).await;
        let client = Client::new(&[]).unwrap();

        get(&client, &url).await.unwrap();
        let request = Request::get(&url).header(USER_AGENT, "library/1");
        let request = request.body(Full::default()).unwrap();
        client.send(request).await.unwrap();

        let requests = server.await.unwrap();
        let agent = format!("user-agent: {}", crate::USER_AGENT);
        assert!(
            requests[0].contains(&format!("{agent}\r\n")),
            "{}",
            requests[0]
        );
        assert!(
            requests[1].contains(&format!("{agent} library/1\r\n")),
            "{}",
            requests[1]
        );
    }

    #[tokio::test]
    async fn a_private_ca_is_trusted_once_its_root_is_added() {
        let (url, root) = tls_server().await;
        let client = |roots| Client::with_proxies(roots, Matcher::builder().build()).unwrap();

        let refused = get(&client(&[]), &url).await.unwrap_err();
        let accepted = get(&client(&[root]), &url).await.unwrap();

        assert!(refused.is_connect(), "{refused}");
        assert!(
            refused.to_string().contains("invalid peer certificate"),
            "{refused}"
        );
        assert_eq!(accepted.status(), 200);
    }

    #[tokio::test]
    async fn a_proxy_that_is_not_spoken_to_in_plain_http_is_sent_nothing() {
        let (tls_url, root) = tls_server().await;
        let (proxy_url, tunnelled) = proxy().await;
        let roots = [root];

        for kind in ["https", "socks5"] {
            let proxies = Matcher::builder().all(proxy_url.replace("http", kind));
            let client = Client::with_proxies(&roots, proxies.build()).unwrap();

            let refused = get(&client, &tls_url).await.unwrap_err();

            let expected = format!("{kind} proxies are not supported");
            assert!(refused.to_string().contains(&expected), "{refused}");
            assert_eq!(*tunnelled.lock(), [""; 0]);
        }
    }

    #[tokio::test]
    async fn a_proxy_carries_only_https_requests() {
        let (tls_url, root) = tls_server().await;
        let (plain_url, _) = canned::serve(vec![canned::response(200, &[], "")]).await;
        let (proxy_url, tunnelled) = proxy().await;
        let proxies = Matcher::builder().all(proxy_url).build();
        let client = Client::with_proxies(&[root], proxies).unwrap();

        get(&client, &plain_url).await.unwrap();
        assert_eq!(*tunnelled.lock(), [""; 0]);

        get(&client, &tls_url).await.unwrap();
        let host = tls_url.strip_prefix("https://").unwrap();
        assert_eq!(
            *tunnelled.lock(),
            [format!(
                "CONNECT {host} HTTP/1.1\r\nHost: {host}\r\n\
                 Proxy-Authorization: Basic dXNlcjpzZWNyZXQ=\r\n\r\n"
            )]
        );
    }
}
