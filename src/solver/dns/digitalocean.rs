use super::{Api, DnsProvider, Zone};
use crate::error::{Error, Result};
use http::{Method, StatusCode};
use serde::{Deserialize, Serialize};
use std::{
    env,
    error::Error as StdError,
    fmt::{Display, Formatter},
    time::Duration,
};

const API_BASE_URL: &str = "https://api.digitalocean.com/v2";

/// Errors of the [`DigitalOcean`] provider.
#[derive(Debug)]
#[non_exhaustive]
pub enum DigitalOceanError {
    /// The `DO_AUTH_TOKEN` environment variable is missing.
    MissingAuthToken,
    /// The API returned an error.
    Api {
        /// The error identifier from DigitalOcean.
        id: String,
        /// The error message from DigitalOcean.
        message: String,
    },
}

impl StdError for DigitalOceanError {}

impl Display for DigitalOceanError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MissingAuthToken => write!(f, "DO_AUTH_TOKEN environment variable not set"),
            Self::Api { id, message } => write!(f, "{id}: {message}"),
        }
    }
}

/// The DigitalOcean API, for a [`Dns01Solver`](super::Dns01Solver).
#[derive(Clone, Debug)]
pub struct DigitalOcean(Api);

impl DigitalOcean {
    /// The provider for the API token in the `DO_AUTH_TOKEN` environment variable.
    pub fn from_env() -> Result<Self> {
        match env::var("DO_AUTH_TOKEN") {
            Ok(token) => Self::new(&token),
            Err(_) => Err(Error::InvalidSolverConfiguration {
                name: "digitalocean dns-01",
                error: Box::new(DigitalOceanError::MissingAuthToken),
            }),
        }
    }

    /// The provider for an API token, which needs the `domain:read` and `domain:update` scopes.
    pub fn new(token: &str) -> Result<Self> {
        Ok(Self(Api::new("digitalocean dns-01", API_BASE_URL, token)?))
    }
}

/// DigitalOcean knows a zone by its name, so that is also its ID.
#[async_trait::async_trait]
impl DnsProvider for DigitalOcean {
    async fn zone_id(&self, name: &str) -> Result<Option<String>, Box<dyn StdError + Send + Sync>> {
        let path = format!("/domains/{name}");
        let response = self.0.send(Method::GET, &path, Vec::new()).await?;

        let status = response.status();
        if status == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if status.is_success() {
            return Ok(Some(name.to_owned()));
        }

        Err(api_error(status, response.body()).into())
    }

    async fn create_record(
        &self,
        zone: &Zone,
        fqdn: &str,
        value: &str,
    ) -> Result<String, Box<dyn StdError + Send + Sync>> {
        let path = format!("/domains/{}/records", zone.name);
        let body = serde_json::to_vec(&CreateRecord {
            type_: "TXT",
            name: &zone.relative_name(fqdn),
            data: value,
            ttl: 30,
        })
        .map_err(|e| e.to_string())?;
        let response = self.0.send(Method::POST, &path, body).await?;

        let status = response.status();
        if !status.is_success() {
            return Err(api_error(status, response.body()).into());
        }

        let created: RecordResponse =
            serde_json::from_slice(response.body()).map_err(|e| e.to_string())?;
        Ok(created.domain_record.id.to_string())
    }

    async fn delete_record(
        &self,
        zone: &Zone,
        record: &str,
    ) -> Result<(), Box<dyn StdError + Send + Sync>> {
        let path = format!("/domains/{}/records/{record}", zone.name);
        let response = self.0.send(Method::DELETE, &path, Vec::new()).await?;

        // The record may already be gone, which is exactly what cleanup wants.
        let status = response.status();
        if status.is_success() || status == StatusCode::NOT_FOUND {
            return Ok(());
        }

        Err(api_error(status, response.body()).into())
    }

    fn interval(&self) -> Duration {
        Duration::from_secs(5)
    }
}

#[derive(Serialize)]
struct CreateRecord<'a> {
    #[serde(rename = "type")]
    type_: &'static str,
    name: &'a str,
    data: &'a str,
    ttl: u32,
}

#[derive(Deserialize)]
struct RecordResponse {
    domain_record: Record,
}

#[derive(Deserialize)]
struct Record {
    id: i64,
}

#[derive(Deserialize)]
struct ApiError {
    id: String,
    message: String,
}

/// Builds a [`DigitalOceanError::Api`] from a response body, falling back to the status text.
fn api_error(status: StatusCode, body: &[u8]) -> DigitalOceanError {
    serde_json::from_slice::<ApiError>(body).map_or_else(
        |_| DigitalOceanError::Api {
            id: status.as_str().to_owned(),
            message: status
                .canonical_reason()
                .unwrap_or("unknown error")
                .to_owned(),
        },
        |ApiError { id, message }| DigitalOceanError::Api { id, message },
    )
}

#[cfg(test)]
mod tests {
    use super::{DigitalOcean, DigitalOceanError, api_error};
    use crate::{
        http::canned,
        solver::dns::{DnsProvider, Zone, requests},
    };
    use http::StatusCode;
    use std::time::Duration;
    use tokio::task::JoinHandle;

    const RECORD: &str = r#"{"domain_record":{"id":28448433}}"#;

    async fn provider(responses: Vec<(u16, &str)>) -> (DigitalOcean, JoinHandle<Vec<String>>) {
        let responses = responses
            .into_iter()
            .map(|(status, body)| canned::response(status, &[], body));
        let (base_url, server) = canned::serve(responses.collect()).await;
        let mut provider = DigitalOcean::new("secret").unwrap();
        provider.0.base_url = base_url;

        (provider, server)
    }

    #[tokio::test]
    async fn sends_what_the_api_expects() {
        let responses = vec![(404, ""), (200, "{}"), (201, RECORD), (204, ""), (404, "")];
        let (provider, server) = provider(responses).await;
        let zone = Zone::new("example.com", "example.com");
        let fqdn = "_acme-challenge.www.example.com";

        assert_eq!(provider.zone_id("www.example.com").await.unwrap(), None);
        let id = provider.zone_id("example.com").await.unwrap();
        assert_eq!(id.as_deref(), Some("example.com"));
        let record = provider.create_record(&zone, fqdn, "value").await.unwrap();
        provider.delete_record(&zone, &record).await.unwrap();
        // A record that is already gone.
        provider.delete_record(&zone, &record).await.unwrap();

        assert_eq!(
            requests(server).await,
            [
                "GET /domains/www.example.com Bearer secret",
                "GET /domains/example.com Bearer secret",
                r#"POST /domains/example.com/records Bearer secret {"type":"TXT","name":"_acme-challenge.www","data":"value","ttl":30}"#,
                "DELETE /domains/example.com/records/28448433 Bearer secret",
                "DELETE /domains/example.com/records/28448433 Bearer secret",
            ]
        );
        assert_eq!(provider.interval(), Duration::from_secs(5));
    }

    #[tokio::test]
    async fn an_api_error_carries_the_server_message() {
        let failure = r#"{"id":"unauthorized","message":"Unable to authenticate you"}"#;
        let (provider, _) = provider(vec![(401, failure), (401, failure), (401, failure)]).await;
        let zone = Zone::new("example.com", "example.com");

        let errors = [
            provider.zone_id("example.com").await.unwrap_err(),
            provider.create_record(&zone, "a", "b").await.unwrap_err(),
            provider.delete_record(&zone, "1").await.unwrap_err(),
        ];

        for error in errors {
            assert!(
                matches!(error.downcast_ref(), Some(DigitalOceanError::Api { message, .. }) if message == "Unable to authenticate you"),
                "{error}"
            );
        }
    }

    #[test]
    fn api_error_falls_back_to_the_status_text() {
        let DigitalOceanError::Api { id, message } =
            api_error(StatusCode::BAD_GATEWAY, b"<html>nope</html>")
        else {
            panic!("expected an API error");
        };

        assert_eq!(id, "502");
        assert_eq!(message, "Bad Gateway");
    }
}

// Live tests against the real DigitalOcean API. They are `#[ignore]`d and require:
//
//   DO_AUTH_TOKEN  an API token with read and write access to the test domain
//   DNS01_DO_ZONE  the name of a domain in that account, e.g. "example.com"
//
// The tests create TXT records under `legoxide-solver.$DNS01_DO_ZONE` and
// `legoxide-record.$DNS01_DO_ZONE`, and clean up after themselves.
#[cfg(test)]
mod live {
    use super::DigitalOcean;
    use crate::solver::{
        Challenge, Solver,
        dns::{Dns01Solver, DnsProvider, Zone},
    };
    use http::Method;
    use serde::Deserialize;
    use std::env;
    use test_log::test;

    const API_TOKEN: &str = "DO_AUTH_TOKEN";
    const ZONE: &str = "DNS01_DO_ZONE";
    // Separate names, because the two tests may run concurrently.
    const SOLVER_SUBDOMAIN: &str = "legoxide-solver";
    const RECORD_SUBDOMAIN: &str = "legoxide-record";

    #[derive(Deserialize)]
    struct StoredResponse {
        domain_record: StoredRecord,
    }

    #[derive(Deserialize)]
    struct StoredRecord {
        name: String,
    }

    fn required(name: &str) -> String {
        env::var(name).unwrap_or_else(|_| {
            panic!("{name} is not set; these tests require {API_TOKEN} and {ZONE}")
        })
    }

    fn provider() -> DigitalOcean {
        let _token = required(API_TOKEN);

        DigitalOcean::from_env().unwrap()
    }

    /// Exercises the solver end to end, the zone walk and the propagation wait included.
    #[test(tokio::test)]
    #[ignore = "talks to the real DigitalOcean API; run with --ignored"]
    async fn present_and_cleanup() {
        let domain = format!("{SOLVER_SUBDOMAIN}.{}", required(ZONE));
        let solver = Dns01Solver::new(provider());
        let challenge = Challenge::new(
            domain,
            "present-and-cleanup",
            "legoxide-present-and-cleanup",
        );

        solver.present(&challenge).await.unwrap();
        solver.cleanup(&challenge).await.unwrap();
    }

    /// DigitalOcean stores the record name relative to the domain.
    #[test(tokio::test)]
    #[ignore = "talks to the real DigitalOcean API; run with --ignored"]
    async fn created_record_is_relative_to_the_zone() {
        let name = required(ZONE);
        let provider = provider();
        let fqdn = format!("_acme-challenge.{RECORD_SUBDOMAIN}.{name}");
        let id = provider.zone_id(&name).await.unwrap();
        let zone = Zone::new(name, id.expect("the domain is in the account"));

        let record = provider
            .create_record(&zone, &fqdn, "legoxide-name-check")
            .await
            .unwrap();
        let path = format!("/domains/{}/records/{record}", zone.name);
        let response = provider.0.send(Method::GET, &path, Vec::new()).await;
        let stored: StoredResponse = serde_json::from_slice(response.unwrap().body()).unwrap();
        provider.delete_record(&zone, &record).await.unwrap();

        assert_eq!(
            stored.domain_record.name,
            format!("_acme-challenge.{RECORD_SUBDOMAIN}")
        );
    }
}
