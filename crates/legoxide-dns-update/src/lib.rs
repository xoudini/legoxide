#![warn(missing_docs)]
#![cfg_attr(test, allow(clippy::unwrap_used))]

//! The DNS providers of [`dns_update`], for the DNS-01 solver of [`legoxide`].
//!
//! # Example
//!
//! ```no_run
#![doc = include_str!("../examples/dns-01.rs")]
//! ```
//!
//! # Crypto
//!
//! dns-update brings `aws-lc-rs`, next to legoxide's ring. With both of them, a program has to
//! [install a provider](https://docs.rs/rustls/latest/rustls/crypto/struct.CryptoProvider.html#method.install_default)
//! before it builds a rustls configuration that names none.

use dns_update::{DnsRecord, DnsRecordType, DnsUpdater};
use legoxide::solver::{async_trait, dns::DnsProvider};
use std::{error::Error, time::Duration};

// So that a program names one crate, and has one version of dns-update.
pub use dns_update;

// In seconds. Some providers refuse less, such as GoDaddy, and dns-update passes it on to them.
const TTL: u32 = 600;

/// A provider of [`dns_update`], as a [`DnsProvider`].
///
/// DuckDNS, DDNSS and Hurricane Electric cannot be used: they hold one record for each name, and
/// dns-update refuses to add to it.
#[derive(Clone)]
pub struct DnsUpdate(DnsUpdater);

impl DnsUpdate {
    /// The provider that `updater` was made for.
    #[must_use]
    pub const fn new(updater: DnsUpdater) -> Self {
        Self(updater)
    }
}

#[async_trait]
impl DnsProvider for DnsUpdate {
    async fn create_record(
        &self,
        zone: &str,
        fqdn: &str,
        value: &str,
    ) -> Result<String, Box<dyn Error + Send + Sync>> {
        let record = vec![DnsRecord::TXT(value.to_owned())];
        self.0
            .add_to_rrset(fqdn, DnsRecordType::TXT, TTL, record, zone)
            .await
            // Some of its errors are as short as "Not found".
            .map_err(|error| format!("could not add {fqdn:?} to the zone {zone:?}: {error}"))?;

        // There is no ID to return, but these two find the record again.
        Ok(format!("{fqdn} {value}"))
    }

    async fn delete_record(
        &self,
        zone: &str,
        record: &str,
    ) -> Result<(), Box<dyn Error + Send + Sync>> {
        let (fqdn, value) = record.split_once(' ').ok_or("not a record made here")?;
        let record = vec![DnsRecord::TXT(value.to_owned())];
        self.0
            .remove_from_rrset(fqdn, DnsRecordType::TXT, record, zone)
            .await?;

        Ok(())
    }

    // DigitalOcean's nameservers, for one, remember for about a minute that they had no record.
    fn interval(&self) -> Duration {
        Duration::from_secs(5)
    }
}

#[cfg(test)]
mod tests {
    use super::DnsUpdate;
    use dns_update::{DnsRecord, DnsUpdater, NamedDnsRecord};
    use legoxide::solver::dns::DnsProvider as _;
    use std::sync::Arc;

    /// An order for `example.com` and `*.example.com` has two records at one name.
    #[tokio::test]
    async fn records_at_one_name_are_kept_apart() {
        let (zone, name) = ("example.com", "_acme-challenge.example.com");
        let record = |value: &str| NamedDnsRecord {
            name: format!("{name}."),
            record: DnsRecord::TXT(value.to_owned()),
        };
        let stored = Arc::default();
        let provider = DnsUpdate::new(DnsUpdater::new_in_memory(Arc::clone(&stored)));

        let first = provider.create_record(zone, name, "first").await.unwrap();
        provider.create_record(zone, name, "second").await.unwrap();
        assert_eq!(*stored.lock().unwrap(), [record("first"), record("second")]);

        // The second time it is gone already.
        for _ in 0..2 {
            provider.delete_record(zone, &first).await.unwrap();
            assert_eq!(*stored.lock().unwrap(), [record("second")]);
        }
    }

    #[tokio::test]
    async fn an_error_says_which_record_could_not_be_made() {
        // It refuses before it asks its server.
        let provider = DnsUpdate::new(DnsUpdater::new_duckdns("token", None).unwrap());
        let created = provider
            .create_record("a.test", "www.a.test", "value")
            .await;

        let error = created.unwrap_err().to_string();
        let start = r#"could not add "www.a.test" to the zone "a.test": Unsupported"#;
        assert!(error.starts_with(start), "{error}");
    }
}
