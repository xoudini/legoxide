// End-to-end issuance against the local Pebble stack from `docker compose up -d --wait`.
// No real domain, DNS or CA account is involved.
//
//     docker compose up -d --wait
//     cargo run --example pebble
//
// Optional: PEBBLE_URL and CHALLTESTSRV_URL, defaulting to the compose ports on localhost.
//
// Every run makes a new account, because Pebble forgets its accounts when it restarts; the other
// examples keep theirs in a key file. The issued certificate and its key are written to
// ./cert.pem and ./key.pem.
use bytes::Bytes;
use http::Request;
use http_body_util::Full;
use hyper_util::{client::legacy::Client, rt::TokioExecutor};
use legoxide::{
    Account, X509Certificate,
    solver::{Challenge, ChallengeType, Solver},
};
use serde::Serialize;
use std::{error::Error, fs, time::SystemTime};

const DOMAIN: &str = "example.test";

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let pebble_url =
        std::env::var("PEBBLE_URL").unwrap_or_else(|_| "https://localhost:14000/dir".to_owned());
    let challtestsrv_url =
        std::env::var("CHALLTESTSRV_URL").unwrap_or_else(|_| "http://localhost:8055".to_owned());

    // Pebble's certificate comes from its own test CA, whose root no system trusts.
    let root = include_bytes!("../../../pebble/data/pebble.minica.pem");

    let account = Account::builder(pebble_url)
        .root_certificates(X509Certificate::from_pem_chain(root)?)
        .terms_of_service_agreed(true)
        .create()
        .await?;
    println!("account: {}", account.id());

    let certificate = account
        .order([DOMAIN])
        .solver(ChallTestSrvSolver(challtestsrv_url))
        .obtain()
        .await?;
    fs::write("cert.pem", certificate.fullchain_to_pem())?;
    certificate.private_key().save("key.pem")?;

    let validity = certificate
        .x509()
        .not_after()
        .duration_since(SystemTime::now())?;
    println!(
        "cert.pem for {DOMAIN} expires in {} days",
        validity.as_secs() / 86_400
    );

    Ok(())
}

/// A custom [`Solver`] that hands the key authorization to the Pebble challenge test server at
/// this URL, which answers the CA's HTTP-01 request on our behalf.
struct ChallTestSrvSolver(String);

impl ChallTestSrvSolver {
    async fn post(
        &self,
        path: &str,
        body: &Http01Request<'_>,
    ) -> Result<(), Box<dyn Error + Send + Sync>> {
        let request = Request::post(format!("{}{path}", self.0))
            .body(Full::<Bytes>::from(serde_json::to_vec(body)?))?;
        let client = Client::builder(TokioExecutor::new()).build_http();
        let response = client.request(request).await?;
        if !response.status().is_success() {
            return Err(format!("{path}: {}", response.status()).into());
        }

        Ok(())
    }
}

#[legoxide::solver::async_trait]
impl Solver for ChallTestSrvSolver {
    fn challenge_type(&self) -> ChallengeType {
        ChallengeType::Http01
    }

    async fn present(&self, challenge: &Challenge) -> Result<(), Box<dyn Error + Send + Sync>> {
        let request = Http01Request {
            token: challenge.token(),
            content: Some(challenge.key_authorization()),
        };
        self.post("/add-http01", &request).await
    }

    // `cleanup` runs whether or not `present` succeeded, so it must tolerate an unknown token.
    async fn cleanup(&self, challenge: &Challenge) -> Result<(), Box<dyn Error + Send + Sync>> {
        let request = Http01Request {
            token: challenge.token(),
            content: None,
        };
        self.post("/del-http01", &request).await
    }
}

#[derive(Serialize)]
struct Http01Request<'s> {
    token: &'s str,
    #[serde(skip_serializing_if = "Option::is_none")]
    content: Option<&'s str>,
}
