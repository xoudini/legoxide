use super::{
    Challenge, ChallengeType, Solver,
    common::{Challenges, SolverHandle, serve},
};
use bytes::Bytes;
use http_body_util::Full;
use hyper::{
    Method, Request, Response, StatusCode, header, http::uri::Authority, server::conn::http1,
    service::service_fn,
};
use hyper_util::rt::TokioIo;
use std::{convert::Infallible, error::Error, future, net::SocketAddr, time::Duration};
use tokio::net::TcpListener;
use tracing::{debug, instrument};

/// Answers HTTP-01 challenges. Clones share their challenges, and only a started solver answers:
/// keep the [`SolverHandle`] that [`Http01Solver::start`] returns for as long as certificates
/// are obtained.
#[derive(Clone, Debug, Default)]
pub struct Http01Solver {
    challenges: Challenges<Challenge>,
}

impl Http01Solver {
    /// Create a new solver
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Start the solver in a separate task listening on the given address
    pub async fn start(&self, address: SocketAddr) -> std::io::Result<SolverHandle> {
        Ok(self.start_with_listener(TcpListener::bind(address).await?))
    }

    /// How long a single connection may live. The listener is public, so a peer
    /// that connects and then stalls must not hold a task and a file descriptor
    /// indefinitely. An ACME validation request completes in milliseconds.
    const CONNECTION_TIMEOUT: Duration = Duration::from_secs(30);

    /// Start the solver in a separate task using the given listener
    pub fn start_with_listener(&self, listener: TcpListener) -> SolverHandle {
        let challenges = Challenges::clone(&self.challenges);

        serve(listener, move |stream, _| {
            let challenges = Challenges::clone(&challenges);
            async move {
                let service = service_fn(move |req| {
                    let response = handle_request(&req, &challenges);
                    debug!(
                        host = req
                            .headers()
                            .get(header::HOST)
                            .and_then(|h| h.to_str().ok()),
                        path = req.uri().path(),
                        status = response.status().as_u16(),
                        "served a request"
                    );
                    future::ready(Ok::<_, Infallible>(response))
                });
                let connection =
                    http1::Builder::new().serve_connection(TokioIo::new(stream), service);

                match tokio::time::timeout(Self::CONNECTION_TIMEOUT, connection).await {
                    // Connection errors are expected (client disconnect, etc.)
                    Ok(result) => drop(result),
                    // Dropping the timed-out future closes the connection.
                    Err(_elapsed) => debug!(
                        timeout = ?Self::CONNECTION_TIMEOUT,
                        "connection timed out"
                    ),
                }
            }
        })
    }
}

#[async_trait::async_trait]
impl Solver for Http01Solver {
    fn challenge_type(&self) -> ChallengeType {
        ChallengeType::Http01
    }

    #[instrument(skip_all, err, fields(domain = %challenge.domain(), token = %challenge.token()))]
    async fn present(&self, challenge: &Challenge) -> Result<(), Box<dyn Error + Send + Sync>> {
        let mut challenges = self.challenges.write();
        challenges.insert(challenge.token().to_owned(), challenge.clone());

        Ok(())
    }

    #[instrument(skip_all, err, fields(domain = %challenge.domain(), token = %challenge.token()))]
    async fn cleanup(&self, challenge: &Challenge) -> Result<(), Box<dyn Error + Send + Sync>> {
        let mut challenges = self.challenges.write();
        challenges.remove(challenge.token());

        Ok(())
    }
}

fn handle_request(
    req: &Request<hyper::body::Incoming>,
    challenges: &Challenges<Challenge>,
) -> Response<Full<Bytes>> {
    fn response(body: &'static str, status: StatusCode) -> Response<Full<Bytes>> {
        // hyper Response::builder() with a &'static str body and valid StatusCode
        // is not expected to fail, but if it ever does (e.g. after a hyper
        // upgrade that changes internal invariants), degrade gracefully: a
        // manually-constructed Response with the intended status preserves the
        // connection rather than panicking in a service_fn handler.
        Response::builder()
            .status(status)
            .body(Full::new(Bytes::from(body)))
            .unwrap_or_else(|_| {
                let mut fallback = Response::new(Full::new(Bytes::from(body)));
                *fallback.status_mut() = status;
                fallback
            })
    }

    if req.method() != Method::GET {
        return response("method not allowed", StatusCode::METHOD_NOT_ALLOWED);
    }

    // RFC 7230 §5.4 allows the Host header to carry a port, and ACME servers
    // send one whenever they validate on a non-standard port: Pebble probes
    // `Host: <domain>:5002` for its configured `httpPort`. Parse the header as
    // an authority so only its host component is matched against the domain.
    let host = req
        .headers()
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<Authority>().ok());

    let token = req
        .uri()
        .path()
        .strip_prefix("/.well-known/acme-challenge/");

    if let (Some(token), Some(host)) = (token, host) {
        let challenges = challenges.read();

        if let Some(challenge) = challenges.get(token)
            && challenge.domain().eq_ignore_ascii_case(host.host())
        {
            let body = Full::new(Bytes::from(challenge.key_authorization().to_owned()));
            // Builder with a static Content-Type and a ready Bytes body is not
            // expected to fail, but fall back to a header-less Response on the
            // off chance it does — the body is still correct so the ACME
            // server can validate the challenge.
            return Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "application/octet-stream")
                .body(body.clone())
                .unwrap_or_else(|_| Response::new(body));
        }
    }

    response("not found", StatusCode::NOT_FOUND)
}

#[cfg(test)]
mod tests {
    use super::{Challenge, Http01Solver, Solver, SolverHandle};
    use crate::http::Client;
    use bytes::Bytes;
    use http_body_util::Full;
    use hyper::{Method, Request, Response, StatusCode, header};
    use std::net::SocketAddr;
    use test_log::test;
    use tokio::net::TcpListener;

    macro_rules! assert_challenges_size {
        ($solver:expr, $expected:expr) => {{
            let challenges = $solver.challenges.read();
            assert_eq!(challenges.len(), $expected);
        }};
    }

    const DOMAIN: &str = "domain.com";
    const TOKEN: &str = "testing-token";
    const KEY_AUTHZ: &str = "testing-key-authorization";

    async fn solver() -> (Http01Solver, SolverHandle, SocketAddr) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let solver = Http01Solver::new();
        let handle = solver.start_with_listener(listener);

        (solver, handle, addr)
    }

    fn challenge() -> Challenge {
        Challenge::new(DOMAIN, TOKEN, KEY_AUTHZ)
    }

    async fn send(method: Method, url: &str, host: &str) -> Response<Bytes> {
        let request = Request::builder()
            .method(method)
            .uri(url)
            .header(header::HOST, host)
            .body(Full::default())
            .unwrap();
        Client::new(&[]).unwrap().send(request).await.unwrap()
    }

    fn request_url(addr: &SocketAddr, token: &str) -> String {
        format!("http://{addr}/.well-known/acme-challenge/{token}")
    }

    #[test(tokio::test)]
    async fn valid() {
        let (solver, handle, addr) = solver().await;

        solver.present(&challenge()).await.unwrap();
        assert_challenges_size!(solver, 1);

        let response = send(Method::GET, &request_url(&addr, TOKEN), DOMAIN).await;

        assert_eq!(response.status(), StatusCode::OK);

        assert_eq!(response.body(), KEY_AUTHZ);

        solver.cleanup(&challenge()).await.unwrap();
        assert_challenges_size!(solver, 0);

        handle.stop().await;
    }

    #[test(tokio::test(start_paused = true))]
    async fn connection_timeout_drops_a_silent_client() {
        use tokio::io::AsyncReadExt as _;

        let (_solver, handle, addr) = solver().await;

        // Paused time auto-advances to CONNECTION_TIMEOUT as soon as the
        // runtime idles, so waiting out a client that never sends a byte costs
        // no wall clock.
        let started = tokio::time::Instant::now();
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut buf = Vec::new();
        stream.read_to_end(&mut buf).await.unwrap();

        assert!(
            buf.is_empty(),
            "the server should drop a silent connection without writing a response, got {buf:?}"
        );
        assert!(started.elapsed() >= Http01Solver::CONNECTION_TIMEOUT);

        handle.stop().await;
    }

    #[test(tokio::test)]
    async fn post() {
        let (_solver, handle, addr) = solver().await;

        let response = send(Method::POST, &request_url(&addr, TOKEN), DOMAIN).await;

        assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);

        handle.stop().await;
    }

    #[test(tokio::test)]
    async fn missing_token() {
        let (solver, handle, addr) = solver().await;

        solver.present(&challenge()).await.unwrap();
        assert_challenges_size!(solver, 1);

        let response = send(Method::GET, &format!("http://{addr}/no/token"), DOMAIN).await;

        assert_eq!(response.status(), StatusCode::NOT_FOUND);

        handle.stop().await;
    }

    #[test(tokio::test)]
    async fn wrong_token() {
        let (solver, handle, addr) = solver().await;

        solver.present(&challenge()).await.unwrap();
        assert_challenges_size!(solver, 1);

        let response = send(Method::GET, &request_url(&addr, "wrong-token"), DOMAIN).await;

        assert_eq!(response.status(), StatusCode::NOT_FOUND);

        handle.stop().await;
    }

    #[test(tokio::test)]
    async fn wrong_host_header() {
        let (solver, handle, addr) = solver().await;

        solver.present(&challenge()).await.unwrap();
        assert_challenges_size!(solver, 1);

        let response = send(Method::GET, &request_url(&addr, TOKEN), "wrong.domain").await;

        assert_eq!(response.status(), StatusCode::NOT_FOUND);

        handle.stop().await;
    }

    #[test(tokio::test)]
    async fn case_insensitive_host() {
        let (solver, handle, addr) = solver().await;

        solver.present(&challenge()).await.unwrap();

        let response = send(Method::GET, &request_url(&addr, TOKEN), "DOMAIN.COM").await;

        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.body(), KEY_AUTHZ);

        solver.cleanup(&challenge()).await.unwrap();
        handle.stop().await;
    }

    #[test(tokio::test)]
    async fn host_with_port() {
        let (solver, handle, addr) = solver().await;

        solver.present(&challenge()).await.unwrap();

        // RFC 7230 §5.4 allows the Host header to carry a port, and ACME
        // validators send one whenever they probe a non-standard port: Pebble
        // uses `Host: <domain>:5002` for its configured `httpPort`.
        let response = send(
            Method::GET,
            &request_url(&addr, TOKEN),
            &format!("{DOMAIN}:5002"),
        )
        .await;

        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.body(), KEY_AUTHZ);

        solver.cleanup(&challenge()).await.unwrap();
        handle.stop().await;
    }

    #[test(tokio::test)]
    async fn wrong_host_with_port() {
        let (solver, handle, addr) = solver().await;

        solver.present(&challenge()).await.unwrap();

        // Stripping the port must not turn into matching a prefix: a different
        // host is still a miss even when it carries a port.
        let response = send(Method::GET, &request_url(&addr, TOKEN), "other.com:80").await;

        assert_eq!(response.status(), StatusCode::NOT_FOUND);

        solver.cleanup(&challenge()).await.unwrap();
        handle.stop().await;
    }

    #[tokio::test]
    async fn spans_record_domain_and_token() {
        use parking_lot::Mutex;
        use std::sync::Arc;
        use tracing::{Subscriber, span};
        use tracing_subscriber::layer::{Context, Layer, SubscriberExt as _};

        #[derive(Clone, Default)]
        struct Spans(Arc<Mutex<Vec<String>>>);

        impl<S: Subscriber> Layer<S> for Spans {
            fn on_new_span(&self, span: &span::Attributes<'_>, _: &span::Id, _: Context<'_, S>) {
                let name = span.metadata().name();
                self.0.lock().push(format!("{name} {}", span.values()));
            }
        }

        let spans = Spans::default();
        let subscriber = tracing_subscriber::registry().with(spans.clone());
        let _default = tracing::subscriber::set_default(subscriber);

        let solver = Http01Solver::new();
        solver.present(&challenge()).await.unwrap();
        solver.cleanup(&challenge()).await.unwrap();

        let fields = format!("{{domain: {DOMAIN}, token: {TOKEN}}}");
        assert_eq!(
            *spans.0.lock(),
            [format!("present {fields}"), format!("cleanup {fields}")]
        );
    }
}
