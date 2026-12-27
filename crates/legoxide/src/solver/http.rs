use super::{
    Challenge, ChallengeType, Solver,
    common::{Challenges, SolverHandle, serve},
};
use bytes::Bytes;
use http_body_util::Full;
use hyper::{
    Request, Response, StatusCode, body::Incoming, server::conn::http1, service::service_fn,
};
use hyper_util::rt::TokioIo;
use std::{convert::Infallible, error::Error, future, net::SocketAddr, time::Duration};
use tokio::net::TcpListener;
use tracing::debug;

/// Answers HTTP-01 challenges. Clones share their challenges, and only a started solver answers:
/// keep the [`SolverHandle`] that [`Http01Solver::start`] returns for as long as certificates
/// are obtained.
///
/// Where a reverse proxy has port 80, let it forward `/.well-known/acme-challenge/` to the solver.
#[derive(Clone, Debug, Default)]
pub struct Http01Solver {
    // The key authorizations, by their tokens.
    challenges: Challenges<String>,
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
        let solver = self.clone();

        serve(listener, move |stream, _| {
            let solver = solver.clone();
            async move {
                let service = service_fn(|request: Request<Incoming>| {
                    let response = solver.answer(request.uri().path());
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

    fn answer(&self, path: &str) -> Response<Full<Bytes>> {
        let token = path.strip_prefix("/.well-known/acme-challenge/");
        let key_authorization = token.and_then(|token| self.challenges.read().get(token).cloned());
        let (status, body) = match key_authorization {
            Some(key_authorization) => (StatusCode::OK, key_authorization),
            None => (StatusCode::NOT_FOUND, String::new()),
        };
        debug!(path, status = status.as_u16(), "served a request");

        let mut response = Response::new(body.into());
        *response.status_mut() = status;
        response
    }
}

#[async_trait::async_trait]
impl Solver for Http01Solver {
    fn challenge_type(&self) -> ChallengeType {
        ChallengeType::Http01
    }

    async fn present(&self, challenge: &Challenge) -> Result<(), Box<dyn Error + Send + Sync>> {
        let token = challenge.token().to_owned();
        let key_authorization = challenge.key_authorization().to_owned();
        self.challenges.write().insert(token, key_authorization);

        Ok(())
    }

    async fn cleanup(&self, challenge: &Challenge) -> Result<(), Box<dyn Error + Send + Sync>> {
        self.challenges.write().remove(challenge.token());

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{Challenge, Http01Solver, Solver};
    use crate::http::Client;
    use http_body_util::Full;
    use hyper::Request;
    use tokio::{
        io::AsyncReadExt as _,
        net::{TcpListener, TcpStream},
        time::Instant,
    };

    #[tokio::test]
    async fn a_challenge_is_answered_until_it_is_cleaned_up() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let solver = Http01Solver::new();
        let _handle = solver.start_with_listener(listener);
        let challenge = Challenge::new("domain.test", "token", "key-authorization");
        // The `Host` is the listener's address, as it is behind a reverse proxy.
        let get = async |path| {
            let request = Request::get(format!("http://{address}{path}"));
            let request = request.body(Full::default()).unwrap();
            let response = Client::new(&[]).unwrap().send(request).await.unwrap();
            (response.status().as_u16(), response.into_body())
        };

        solver.present(&challenge).await.unwrap();

        let (status, body) = get("/.well-known/acme-challenge/token").await;
        assert_eq!((status, &*body), (200, &b"key-authorization"[..]));
        assert_eq!(get("/.well-known/acme-challenge/other").await.0, 404);
        assert_eq!(get("/token").await.0, 404);

        solver.cleanup(&challenge).await.unwrap();

        assert_eq!(get("/.well-known/acme-challenge/token").await.0, 404);
    }

    #[tokio::test(start_paused = true)]
    async fn connection_timeout_drops_a_silent_client() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let _handle = Http01Solver::new().start_with_listener(listener);

        // Paused time moves on by itself once nothing else is left to do.
        let started = Instant::now();
        let mut stream = TcpStream::connect(address).await.unwrap();
        let received = stream.read_to_end(&mut Vec::new()).await.unwrap();

        assert_eq!(received, 0);
        assert!(started.elapsed() >= Http01Solver::CONNECTION_TIMEOUT);
    }
}
