use crate::error::{Error, Result};
use aws_lc_rs::digest;
use instant_acme::CertificateIdentifier;
use rustls::pki_types::CertificateDer;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use x509_parser::prelude::GeneralName;

/// An X.509 certificate, parsed when it is made.
#[derive(Clone, Debug)]
pub struct X509Certificate {
    der: Vec<u8>,
    subject_common_name: Option<String>,
    issuer_common_name: Option<String>,
    subject_alt_names: Vec<String>,
    not_before: SystemTime,
    not_after: SystemTime,
}

impl X509Certificate {
    /// Parse a certificate from DER-encoded bytes.
    pub fn from_der(der: &[u8]) -> Result<Self> {
        let invalid = |reason: String| Error::Crypto(format!("invalid X.509 DER: {reason}").into());
        let (rest, certificate) =
            x509_parser::parse_x509_certificate(der).map_err(|e| invalid(e.to_string()))?;
        if !rest.is_empty() {
            return Err(invalid("trailing bytes after the certificate".into()));
        }

        let common_name = |name: &x509_parser::x509::X509Name<'_>| {
            let common_name = name.iter_common_name().next()?;
            common_name.as_str().ok().map(String::from)
        };
        let subject_alt_names = match certificate.subject_alternative_name() {
            Ok(Some(san)) => san.value.general_names.iter(),
            _ => [].iter(),
        }
        .filter_map(|name| match name {
            GeneralName::DNSName(dns) => Some((*dns).to_owned()),
            _ => None,
        })
        .collect();
        // Counted from 1970, which a certificate may start before.
        let time = |seconds: i64| {
            let from_1970 = Duration::from_secs(seconds.unsigned_abs());
            let time = if seconds < 0 {
                UNIX_EPOCH.checked_sub(from_1970)
            } else {
                UNIX_EPOCH.checked_add(from_1970)
            };
            time.ok_or_else(|| invalid("the validity is out of range".into()))
        };
        let validity = certificate.validity();

        Ok(Self {
            der: der.to_vec(),
            subject_common_name: common_name(certificate.subject()),
            issuer_common_name: common_name(certificate.issuer()),
            subject_alt_names,
            not_before: time(validity.not_before.timestamp())?,
            not_after: time(validity.not_after.timestamp())?,
        })
    }

    /// Parse a PEM-encoded certificate chain. Returns one [`X509Certificate`] per
    /// `CERTIFICATE` block, in the order they appear.
    pub fn from_pem_chain(pem: &[u8]) -> Result<Vec<Self>> {
        let blocks = pem::parse_many(pem)
            .map_err(|e| Error::Crypto(format!("failed to parse PEM: {e}").into()))?;
        blocks
            .into_iter()
            .filter(|b| b.tag() == "CERTIFICATE")
            .map(|b| Self::from_der(b.contents()))
            .collect()
    }

    /// The raw DER bytes.
    #[must_use]
    pub fn to_der(&self) -> &[u8] {
        &self.der
    }

    /// Export as PEM.
    #[must_use]
    pub fn to_pem(&self) -> Vec<u8> {
        let config = pem::EncodeConfig::new().set_line_ending(pem::LineEnding::LF);
        pem::encode_config(&pem::Pem::new("CERTIFICATE", self.der.clone()), config).into_bytes()
    }

    /// The subject's Common Name, if it has one.
    #[must_use]
    pub fn subject_common_name(&self) -> Option<&str> {
        self.subject_common_name.as_deref()
    }

    /// The issuer's Common Name, if it has one.
    #[must_use]
    pub fn issuer_common_name(&self) -> Option<&str> {
        self.issuer_common_name.as_deref()
    }

    /// The DNS names in the Subject Alternative Name extension.
    #[must_use]
    pub fn subject_alt_names(&self) -> &[String] {
        &self.subject_alt_names
    }

    /// SHA-256 fingerprint as a hex string.
    #[must_use]
    pub fn digest_sha256(&self) -> String {
        hex::encode(digest::digest(&digest::SHA256, &self.der))
    }

    /// What [RFC 9773](https://www.rfc-editor.org/rfc/rfc9773.html#section-4.1) knows it by.
    pub(crate) fn identifier(&self) -> Result<CertificateIdentifier<'static>> {
        let der = CertificateDer::from(self.to_der());
        CertificateIdentifier::try_from(&der).map_err(|reason| Error::Crypto(reason.into()))
    }

    /// Start of validity (`notBefore`).
    #[must_use]
    pub const fn not_before(&self) -> SystemTime {
        self.not_before
    }

    /// Certificate expiry (`notAfter`).
    #[must_use]
    pub const fn not_after(&self) -> SystemTime {
        self.not_after
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A committed two-certificate chain: a leaf for `example.com` /
    /// `www.example.com` followed by the self-signed CA that issued it.
    /// See `pebble/data/README.md` for how it was generated.
    const CHAIN_PEM: &[u8] = include_bytes!("../../../pebble/data/cert-chain.pem");

    /// SHA-256 of the leaf's DER encoding.
    const LEAF_DIGEST: &str = "aba3a87ea0db8e100165cacc20d6998c25d7d3965eec46e80ae65bd29c11bde3";

    fn chain() -> Vec<X509Certificate> {
        X509Certificate::from_pem_chain(CHAIN_PEM).unwrap()
    }

    fn leaf() -> X509Certificate {
        chain().swap_remove(0)
    }

    #[test]
    fn from_pem_chain_preserves_order() {
        let chain = chain();
        assert_eq!(chain.len(), 2);
        assert_eq!(chain[0].subject_common_name(), Some("example.com"));
        assert_eq!(chain[1].subject_common_name(), Some("legoxide test CA"));
    }

    #[test]
    fn round_trip_der() {
        let der = leaf().to_der().to_vec();
        let cert = X509Certificate::from_der(&der).unwrap();
        assert_eq!(cert.to_der(), &der);
    }

    #[test]
    fn round_trip_pem() {
        let leaf = leaf();
        let pem = leaf.to_pem();
        assert!(!pem.contains(&b'\r'));
        let chain = X509Certificate::from_pem_chain(&pem).unwrap();
        assert_eq!(chain.len(), 1);
        assert_eq!(chain[0].to_der(), leaf.to_der());
    }

    #[test]
    fn issuer_common_name() {
        let chain = chain();
        assert_eq!(chain[0].issuer_common_name(), Some("legoxide test CA"));
        // The CA is self-signed, so its issuer is its own subject.
        assert_eq!(
            chain[1].issuer_common_name(),
            chain[1].subject_common_name()
        );
    }

    #[test]
    fn subject_alt_names() {
        assert_eq!(
            leaf().subject_alt_names(),
            ["example.com", "www.example.com"]
        );
    }

    #[test]
    fn subject_alt_names_absent_yields_empty() {
        // The CA carries no SAN extension.
        assert_eq!(chain()[1].subject_alt_names(), [""; 0]);
    }

    #[test]
    fn digest_sha256() {
        assert_eq!(leaf().digest_sha256(), LEAF_DIGEST);
    }

    #[test]
    fn not_before() {
        // 2026-09-18T16:49:59Z
        assert_eq!(
            leaf().not_before(),
            UNIX_EPOCH + Duration::from_secs(1_789_750_199)
        );
    }

    #[test]
    fn not_after() {
        // 2046-09-13T16:49:59Z
        assert_eq!(
            leaf().not_after(),
            UNIX_EPOCH + Duration::from_secs(2_420_470_199)
        );
    }

    #[test]
    fn the_identifier_is_the_authority_key_identifier_and_the_serial() {
        // Worked out with openssl.
        assert_eq!(
            leaf().identifier().unwrap().to_string(),
            "uuz8mgW8B7IDGxt91fr4kALvx8o.dNk1sarlAHWmC70TCDSV8Q4sq6w"
        );

        let key = rcgen::KeyPair::generate().unwrap();
        let without = rcgen::CertificateParams::default().self_signed(&key);
        let without = X509Certificate::from_der(without.unwrap().der()).unwrap();
        assert!(matches!(without.identifier(), Err(Error::Crypto(_))));
    }

    #[test]
    fn a_validity_before_1970_is_read() {
        const DAY: Duration = Duration::from_secs(86_400);
        let mut params = rcgen::CertificateParams::default();
        params.not_before = rcgen::date_time_ymd(1960, 1, 1);
        params.not_after = rcgen::date_time_ymd(1969, 12, 31);
        let key = rcgen::KeyPair::generate().unwrap();
        let certificate = params.self_signed(&key).unwrap();

        let certificate = X509Certificate::from_der(certificate.der()).unwrap();

        assert_eq!(certificate.not_before(), UNIX_EPOCH - 3653 * DAY);
        assert_eq!(certificate.not_after(), UNIX_EPOCH - DAY);
    }

    #[test]
    fn invalid_der_rejected() {
        assert!(matches!(
            X509Certificate::from_der(b"not a certificate"),
            Err(Error::Crypto(_))
        ));
    }

    #[test]
    fn trailing_bytes_rejected() {
        let chain = chain();
        let der = [chain[0].to_der(), chain[1].to_der()].concat();
        assert!(X509Certificate::from_der(&der).is_err());
    }

    #[test]
    fn empty_pem_produces_empty_chain() {
        let chain = X509Certificate::from_pem_chain(b"").unwrap();
        assert!(chain.is_empty());
    }

    #[test]
    fn non_certificate_pem_blocks_are_skipped() {
        let mut pem = b"-----BEGIN PRIVATE KEY-----\nMC4=\n-----END PRIVATE KEY-----\n".to_vec();
        pem.extend_from_slice(CHAIN_PEM);
        assert_eq!(X509Certificate::from_pem_chain(&pem).unwrap().len(), 2);
    }
}
