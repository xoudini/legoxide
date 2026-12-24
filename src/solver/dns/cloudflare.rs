use super::{Api, DnsProvider, Zone};
use crate::error::{Error, Result};
use bytes::Bytes;
use http::{Method, StatusCode};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{
    env,
    error::Error as StdError,
    fmt::{Display, Formatter},
};

const API_BASE_URL: &str = "https://api.cloudflare.com/client/v4";

/// Errors of the [`Cloudflare`] provider.
#[derive(Debug)]
#[non_exhaustive]
pub enum CloudflareError {
    /// The `CLOUDFLARE_API_TOKEN` environment variable is missing
    MissingApiToken,
    /// The API reported a failure
    Api {
        /// The error code reported by Cloudflare
        code: i64,
        /// The error message reported by Cloudflare
        message: String,
    },
}

impl StdError for CloudflareError {}

impl Display for CloudflareError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MissingApiToken => write!(f, "CLOUDFLARE_API_TOKEN environment variable not set"),
            Self::Api { code, message } => write!(f, "the API returned {code}: {message}"),
        }
    }
}

/// The Cloudflare API, for a [`Dns01Solver`](super::Dns01Solver).
#[derive(Clone, Debug)]
pub struct Cloudflare(Api);

impl Cloudflare {
    /// The provider for the API token in the `CLOUDFLARE_API_TOKEN` environment variable.
    pub fn from_env() -> Result<Self> {
        if let Ok(token) = env::var("CLOUDFLARE_API_TOKEN") {
            Self::new(&token)
        } else {
            Err(Error::InvalidSolverConfiguration {
                name: "cloudflare dns-01",
                error: Box::new(CloudflareError::MissingApiToken),
            })
        }
    }

    /// The provider for an API token, which needs the `Zone:Read` and `DNS:Edit` permissions.
    pub fn new(token: &str) -> Result<Self> {
        Ok(Self(Api::new("cloudflare dns-01", API_BASE_URL, token)?))
    }

    /// Unwraps the Cloudflare response envelope.
    fn read<T: DeserializeOwned>(
        response: &http::Response<Bytes>,
    ) -> Result<T, Box<dyn StdError + Send + Sync>> {
        let status = response.status();

        match serde_json::from_slice::<Response<T>>(response.body()) {
            Ok(envelope) => Ok(envelope.into_result()?),
            // A body that is not an envelope only matters if the request itself failed.
            Err(e) if status.is_success() => Err(e.to_string().into()),
            Err(_) => Err(CloudflareError::Api {
                code: i64::from(status.as_u16()),
                message: status
                    .canonical_reason()
                    .unwrap_or("unknown error")
                    .to_owned(),
            }
            .into()),
        }
    }
}

#[async_trait::async_trait]
impl DnsProvider for Cloudflare {
    async fn zone_id(&self, name: &str) -> Result<Option<String>, Box<dyn StdError + Send + Sync>> {
        let path = format!("/zones?name={name}&status=active");
        let response = self.0.send(Method::GET, &path, Vec::new()).await?;
        let zones: Vec<Identified> = Self::read(&response)?;

        Ok(zones.into_iter().next().map(|zone| zone.id))
    }

    async fn create_record(
        &self,
        zone: &Zone,
        fqdn: &str,
        value: &str,
    ) -> Result<String, Box<dyn StdError + Send + Sync>> {
        let path = format!("/zones/{}/dns_records", zone.id);
        let body = serde_json::to_vec(&CreateRecordBody {
            // TXT content is a quoted string; the API takes it bare, with a warning.
            content: &format!("\"{value}\""),
            name: fqdn,
            type_: "TXT",
            ttl: 120,
        })
        .map_err(|e| e.to_string())?;
        let response = self.0.send(Method::POST, &path, body).await?;
        let record: Identified = Self::read(&response)?;

        Ok(record.id)
    }

    async fn delete_record(
        &self,
        zone: &Zone,
        record: &str,
    ) -> Result<(), Box<dyn StdError + Send + Sync>> {
        let path = format!("/zones/{}/dns_records/{record}", zone.id);
        let response = self.0.send(Method::DELETE, &path, Vec::new()).await?;

        // The record may already be gone, which is exactly what cleanup wants.
        let status = response.status();
        if status.is_success() || status == StatusCode::NOT_FOUND {
            return Ok(());
        }

        Self::read::<Identified>(&response).map(drop)
    }
}

#[derive(Debug, Serialize)]
struct CreateRecordBody<'n> {
    content: &'n str,
    name: &'n str,
    #[serde(rename = "type")]
    type_: &'static str,
    ttl: usize,
}

#[derive(Debug, Deserialize)]
struct Response<T> {
    success: bool,
    result: Option<T>,
    #[serde(default)]
    errors: Vec<ApiError>,
}

impl<T> Response<T> {
    /// The payload, or the first error the API reported.
    fn into_result(self) -> std::result::Result<T, CloudflareError> {
        let Self {
            success,
            result,
            errors,
        } = self;

        match result.filter(|_| success) {
            Some(result) => Ok(result),
            None => Err(errors.into_iter().next().map_or_else(
                || CloudflareError::Api {
                    code: 0,
                    message: String::from("the API reported a failure without an error"),
                },
                |ApiError { code, message }| CloudflareError::Api { code, message },
            )),
        }
    }
}

#[derive(Debug, Deserialize)]
struct ApiError {
    code: i64,
    message: String,
}

/// A zone or a record, of which only the ID matters.
#[derive(Debug, Deserialize)]
struct Identified {
    id: String,
}

#[cfg(test)]
mod tests {
    use super::{Cloudflare, CloudflareError, Identified, Response};
    use crate::{
        http::canned,
        solver::dns::{DnsProvider, Zone, requests},
    };
    use tokio::task::JoinHandle;

    const ZONE: &str = r#"{"success":true,"result":[{"id":"zone-id"}]}"#;
    const NO_ZONE: &str = r#"{"success":true,"result":[]}"#;
    const RECORD: &str = r#"{"success":true,"result":{"id":"record-id"}}"#;

    async fn provider(responses: Vec<(u16, &str)>) -> (Cloudflare, JoinHandle<Vec<String>>) {
        let responses = responses
            .into_iter()
            .map(|(status, body)| canned::response(status, &[], body));
        let (base_url, server) = canned::serve(responses.collect()).await;
        let mut provider = Cloudflare::new("secret").unwrap();
        provider.0.base_url = base_url;

        (provider, server)
    }

    #[tokio::test]
    async fn sends_what_the_api_expects() {
        let responses = vec![
            (200, NO_ZONE),
            (200, ZONE),
            (200, RECORD),
            (200, RECORD),
            (404, ""),
        ];
        let (provider, server) = provider(responses).await;
        let zone = Zone::new("example.com", "zone-id");
        let fqdn = "_acme-challenge.www.example.com";

        assert_eq!(provider.zone_id("www.example.com").await.unwrap(), None);
        let id = provider.zone_id("example.com").await.unwrap();
        assert_eq!(id.as_deref(), Some("zone-id"));
        let record = provider.create_record(&zone, fqdn, "value").await.unwrap();
        provider.delete_record(&zone, &record).await.unwrap();
        // A record that is already gone.
        provider.delete_record(&zone, &record).await.unwrap();

        assert_eq!(
            requests(server).await,
            [
                "GET /zones?name=www.example.com&status=active Bearer secret",
                "GET /zones?name=example.com&status=active Bearer secret",
                r#"POST /zones/zone-id/dns_records Bearer secret {"content":"\"value\"","name":"_acme-challenge.www.example.com","type":"TXT","ttl":120}"#,
                "DELETE /zones/zone-id/dns_records/record-id Bearer secret",
                "DELETE /zones/zone-id/dns_records/record-id Bearer secret",
            ]
        );
    }

    #[tokio::test]
    async fn an_api_error_carries_the_server_message() {
        let failure = r#"{"success":false,"errors":[{"code":9109,"message":"Invalid access token"}],"result":null}"#;
        let (provider, _) = provider(vec![(403, failure), (500, "")]).await;
        let zone = Zone::new("example.com", "zone-id");

        let error = provider.zone_id("example.com").await.unwrap_err();
        assert!(
            matches!(error.downcast_ref(), Some(CloudflareError::Api { message, .. }) if message == "Invalid access token"),
            "{error}"
        );
        provider.delete_record(&zone, "id").await.unwrap_err();
    }

    #[test]
    fn failed_response_without_errors_still_fails() {
        let body = r#"{"success":false,"errors":[],"result":null}"#;
        let response: Response<Identified> = serde_json::from_str(body).unwrap();

        assert!(matches!(
            response.into_result(),
            Err(CloudflareError::Api { .. })
        ));
    }
}

// Live tests against the real Cloudflare API. They are `#[ignore]`d and require:
//
//   CLOUDFLARE_API_TOKEN  an API token with Zone:Read and DNS:Edit on the test zone
//   DNS01_CF_ZONE         the name of an active zone in that account, e.g. "example.com"
//
// The tests create TXT records under `legoxide-solver.$DNS01_CF_ZONE` and
// `legoxide-record.$DNS01_CF_ZONE`, and clean up after themselves.
#[cfg(test)]
mod live {
    use super::Cloudflare;
    use crate::solver::{
        Challenge, Solver,
        dns::{Dns01Solver, DnsProvider, Zone},
    };
    use http::Method;
    use serde::Deserialize;
    use std::env;
    use test_log::test;

    const API_TOKEN: &str = "CLOUDFLARE_API_TOKEN";
    const ZONE: &str = "DNS01_CF_ZONE";
    // Separate names, because the two tests may run concurrently.
    const SOLVER_SUBDOMAIN: &str = "legoxide-solver";
    const RECORD_SUBDOMAIN: &str = "legoxide-record";

    #[derive(Deserialize)]
    struct StoredRecord {
        name: String,
        content: String,
    }

    fn required(name: &str) -> String {
        env::var(name).unwrap_or_else(|_| {
            panic!("{name} is not set; these tests require {API_TOKEN} and {ZONE}")
        })
    }

    fn provider() -> Cloudflare {
        let _token = required(API_TOKEN);

        Cloudflare::from_env().unwrap()
    }

    /// Exercises the solver end to end, the zone walk and the propagation wait included.
    #[test(tokio::test)]
    #[ignore = "talks to the real Cloudflare API; run with --ignored"]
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

    /// Cloudflare stores the complete record name, including the zone, and the quoted content.
    #[test(tokio::test)]
    #[ignore = "talks to the real Cloudflare API; run with --ignored"]
    async fn created_record_keeps_the_full_name() {
        let name = required(ZONE);
        let provider = provider();
        let fqdn = format!("_acme-challenge.{RECORD_SUBDOMAIN}.{name}");
        let id = provider.zone_id(&name).await.unwrap();
        let zone = Zone::new(name, id.expect("the zone is in the account"));

        let record = provider
            .create_record(&zone, &fqdn, "legoxide-name-check")
            .await
            .unwrap();
        let path = format!("/zones/{}/dns_records/{record}", zone.id);
        let response = provider.0.send(Method::GET, &path, Vec::new()).await;
        let stored: StoredRecord = Cloudflare::read(&response.unwrap()).unwrap();
        provider.delete_record(&zone, &record).await.unwrap();

        assert_eq!(stored.name, fqdn);
        assert_eq!(stored.content, "\"legoxide-name-check\"");
    }
}
