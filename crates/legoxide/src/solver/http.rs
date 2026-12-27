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
use std::{convert::Infallible, error::Error, future, net::SocketAddr};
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

    /// Start the solver in a separate task using the given listener
    pub fn start_with_listener(&self, listener: TcpListener) -> SolverHandle {
        let solver = self.clone();

        serve(listener, move |stream| {
            let solver = solver.clone();
            async move {
                let service = service_fn(|request: Request<Incoming>| {
                    let response = solver.answer(request.uri().path());
                    future::ready(Ok::<_, Infallible>(response))
                });
                let http = http1::Builder::new();
                // An error is the client's, such as hanging up early.
                drop(http.serve_connection(TokioIo::new(stream), service).await);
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
    use tokio::net::TcpListener;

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
}
