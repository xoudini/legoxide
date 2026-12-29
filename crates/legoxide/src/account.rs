use crate::{
    Order, PrivateKey, RevocationReason, X509Certificate,
    error::{Error, Result},
    http::{self, Client},
};
use aws_lc_rs::digest::{SHA256, digest};
use base64::engine::{Engine, general_purpose::URL_SAFE_NO_PAD as BASE64};
use instant_acme::{ExternalAccountKey, Key, NewAccount, RevocationRequest};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use secrecy::{ExposeSecret, SecretString};
use std::{
    fmt, fs, io,
    ops::Range,
    path::Path,
    time::{Duration, SystemTime},
};
use tracing::{instrument, warn};
use zeroize::Zeroizing;

/// The Let's Encrypt production ACMEv2 API
pub const LETS_ENCRYPT_PRODUCTION_URL: &str = "https://acme-v02.api.letsencrypt.org/directory";

/// The Let's Encrypt staging ACMEv2 API
pub const LETS_ENCRYPT_STAGING_URL: &str = "https://acme-staging-v02.api.letsencrypt.org/directory";

/// Creates an account at a CA, or loads the one a key belongs to.
#[derive(Debug)]
pub struct AccountBuilder {
    directory_url: String,
    terms_of_service_agreed: bool,
    contacts: Vec<String>,
    external_account: Option<(String, SecretString)>,
    roots: Vec<X509Certificate>,
}

impl AccountBuilder {
    /// Whether the CA's terms of service are agreed to. A new account needs it.
    #[must_use]
    pub const fn terms_of_service_agreed(mut self, agreed: bool) -> Self {
        self.terms_of_service_agreed = agreed;
        self
    }

    /// The contacts of a new account, as URLs such as `mailto:admin@example.com`.
    #[must_use]
    pub fn contacts<C: Into<String>>(mut self, contacts: impl IntoIterator<Item = C>) -> Self {
        self.contacts = contacts.into_iter().map(Into::into).collect();
        self
    }

    /// The account at the CA that a new ACME account is bound to. The HMAC key is Base64
    /// URL-encoded without padding, as CAs hand it out, and is not printed by `Debug`.
    #[must_use]
    pub fn external_account(mut self, key_id: impl Into<String>, hmac: impl Into<String>) -> Self {
        self.external_account = Some((key_id.into(), SecretString::from(hmac.into())));
        self
    }

    /// Certificates to trust on top of the system's trust store, for a CA with a private root.
    #[must_use]
    pub fn root_certificates(mut self, roots: impl IntoIterator<Item = X509Certificate>) -> Self {
        self.roots = roots.into_iter().collect();
        self
    }

    /// A new account, with a new ECDSA P-256 key. Keep [`Account::private_key`]: it is the only
    /// way back to the account.
    #[instrument(skip_all)]
    pub async fn create(self) -> Result<Account> {
        self.new_account().await
    }

    async fn new_account(&self) -> Result<Account> {
        let external_account = match &self.external_account {
            Some((id, hmac)) => {
                let hmac = BASE64.decode(hmac.expose_secret());
                let hmac =
                    Zeroizing::new(hmac.map_err(|_| Error::InvalidExternalAccountBindingHmac)?);
                Some(ExternalAccountKey::new(id.clone(), &hmac))
            }
            None => None,
        };
        let contacts: Vec<&str> = self.contacts.iter().map(String::as_str).collect();
        let new_account = NewAccount {
            contact: &contacts,
            terms_of_service_agreed: self.terms_of_service_agreed,
            only_return_existing: false,
        };

        let (inner, credentials) = instant_acme::Account::builder_with_http(self.client()?)
            .create(
                &new_account,
                self.directory_url.clone(),
                external_account.as_ref(),
            )
            .await
            .map_err(http::error)?;
        let private_key = PrivateKey::from_der(credentials.private_key().secret_pkcs8_der())?;

        Ok(Account { inner, private_key })
    }

    /// The account that `key` belongs to, which is an ECDSA P-256 key. An account the CA does
    /// not know is its `accountDoesNotExist` error, and nothing is created. Contacts, terms of
    /// service and the external account are for new accounts, and unused here.
    #[instrument(skip_all)]
    pub async fn load(self, key: PrivateKey) -> Result<Account> {
        if !key.is_ec_p256() {
            return Err(Error::UnsupportedKeyType);
        }
        let signer =
            Key::from_pkcs8_der(PrivatePkcs8KeyDer::from(key.pkcs8_der())).map_err(http::error)?;
        // instant-acme signs with the first of the two, and only puts the second into the
        // credentials it returns, which are not used. So no copy of the key is made for it.
        let unused = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(Vec::new()));

        let (inner, _) = instant_acme::Account::builder_with_http(self.client()?)
            .from_key((signer, unused), self.directory_url)
            .await
            .map_err(http::error)?;

        Ok(Account {
            inner,
            private_key: key,
        })
    }

    /// [`load`](Self::load) with the key in `key_file`, or [`create`](Self::create) and write
    /// the new key there, as PKCS#8 PEM in a file only its owner can read. Of several callers
    /// that find no file at the same time, one's key is kept, and all get its account.
    ///
    /// Use a key file of its own for each CA: with a key that the CA does not know this fails as
    /// `load` does, and creates nothing.
    pub async fn load_or_create(self, key_file: impl AsRef<Path>) -> Result<Account> {
        let path = key_file.as_ref();
        let key = |pem: Vec<u8>| PrivateKey::from_pem(&Zeroizing::new(pem));

        match fs::read(path) {
            Ok(pem) => self.load(key(pem)?).await,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                // Found out first: an account whose key cannot be kept is lost.
                PrivateKey::check_new(path).map_err(Error::Io)?;
                let account = self.new_account().await?;
                match account.private_key.save_new(path) {
                    Ok(()) => Ok(account),
                    // Another caller's key got there first: the file is its account's now.
                    Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                        self.load(key(fs::read(path).map_err(Error::Io)?)?).await
                    }
                    Err(error) => Err(Error::Io(error)),
                }
            }
            Err(error) => Err(Error::Io(error)),
        }
    }

    fn client(&self) -> Result<Box<Client>> {
        http::check_url(&self.directory_url)?;
        Ok(Box::new(Client::new(&self.roots)?))
    }
}

/// An account at a CA: what certificates are ordered and revoked with.
pub struct Account {
    pub(crate) inner: instant_acme::Account,
    pub(crate) private_key: PrivateKey,
}

impl fmt::Debug for Account {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Account")
            .field("id", &self.id())
            .finish_non_exhaustive()
    }
}

impl Account {
    /// Starts with the URL of the CA's directory, such as [`LETS_ENCRYPT_PRODUCTION_URL`].
    pub fn builder(directory_url: impl Into<String>) -> AccountBuilder {
        AccountBuilder {
            directory_url: directory_url.into(),
            terms_of_service_agreed: false,
            contacts: Vec::new(),
            external_account: None,
            roots: Vec::new(),
        }
    }

    /// The account's URL at the CA.
    #[must_use]
    pub fn id(&self) -> &str {
        self.inner.id()
    }

    /// The key that signs the account's requests.
    #[must_use]
    pub const fn private_key(&self) -> &PrivateKey {
        &self.private_key
    }

    /// An order for one certificate for `names`. A name that starts with `*.` is a wildcard.
    pub fn order<N: Into<String>>(&self, names: impl IntoIterator<Item = N>) -> Order<'_> {
        Order::new(self, names.into_iter().map(Into::into).collect())
    }

    /// The profiles that the CA offers, each with its description.
    pub fn profiles(&self) -> impl Iterator<Item = (&str, &str)> {
        let profiles = self.inner.profiles();
        profiles.map(|profile| (profile.name, profile.description))
    }

    /// When the CA wants `certificate` renewed: its ACME renewal information (ARI,
    /// [RFC 9773](https://www.rfc-editor.org/rfc/rfc9773.html)). `None` if the CA has none.
    #[instrument(skip_all, fields(certificate = %certificate.digest_sha256()))]
    pub async fn renewal_info(&self, certificate: &X509Certificate) -> Result<Option<RenewalInfo>> {
        let (info, retry_after) = match self.inner.renewal_info(&certificate.identifier()?).await {
            Err(instant_acme::Error::Unsupported(_)) => return Ok(None),
            answer => answer.map_err(http::error)?,
        };

        let window = info.suggested_window.start.into()..info.suggested_window.end.into();
        if window.is_empty() {
            return Err(Error::Protocol("the renewal window is empty".to_owned()));
        }

        Ok(Some(RenewalInfo {
            window,
            explanation_url: info.explanation_url,
            // The limits that the RFC suggests.
            retry_after: retry_after.clamp(Duration::from_secs(60), Duration::from_secs(86_400)),
        }))
    }

    /// Whether to replace `certificate` now. Its time is a random one in the window that the CA
    /// wants it renewed in, or two thirds into its lifetime if the CA does not say.
    ///
    /// Ask every six hours: a time that comes before the next question counts as now, and the CA
    /// can move the window, to the past if it has to revoke the certificate. Name the certificate
    /// in the order for the next one with [`Order::replaces`].
    #[instrument(skip_all, fields(certificate = %certificate.digest_sha256()))]
    pub async fn should_renew(&self, certificate: &X509Certificate) -> bool {
        let now = SystemTime::now();
        let expiry = certificate.not_after();
        // The CA is not to be asked about a certificate that has expired.
        if expiry <= now {
            return true;
        }

        let time = match self.renewal_info(certificate).await {
            Ok(Some(RenewalInfo { window, .. })) => {
                let length = window.end.duration_since(window.start).unwrap_or_default();
                // As good as random, and the same each time: what is due stays due.
                let share = digest(&SHA256, certificate.to_der()).as_ref()[0];
                window.start + length * share.into() / 256
            }
            unknown => {
                if let Err(error) = unknown {
                    warn!(%error, "no renewal information, so the certificate's age decides");
                }
                let lifetime = expiry.duration_since(certificate.not_before());
                expiry - lifetime.unwrap_or_default() / 3
            }
        };

        time <= now + Duration::from_secs(6 * 60 * 60)
    }

    /// Revokes a certificate that this account obtained, optionally giving the reason.
    #[instrument(
        skip_all,
        fields(account = %self.id(), certificate = %certificate.digest_sha256(), ?reason),
    )]
    pub async fn revoke(
        &self,
        certificate: &X509Certificate,
        reason: Option<RevocationReason>,
    ) -> Result<()> {
        let certificate = CertificateDer::from(certificate.to_der());
        let request = RevocationRequest {
            certificate: &certificate,
            reason: reason.map(acme_reason),
        };

        self.inner.revoke(&request).await.map_err(http::error)
    }

    /// Deactivates the account for good: the CA refuses whatever it asks for from then on. The
    /// certificates it obtained are not revoked.
    #[instrument(skip_all, fields(account = %self.id()))]
    pub async fn deactivate(self) -> Result<()> {
        self.inner.deactivate().await.map_err(http::error)
    }
}

/// When a CA wants a certificate renewed, from [`Account::renewal_info`].
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct RenewalInfo {
    /// Renew at a random time in this window: at once, if that time has passed.
    pub window: Range<SystemTime>,
    /// A page that explains the window, if the CA has one.
    pub explanation_url: Option<String>,
    /// How long to wait before asking again, because the window can move. Between a minute and a
    /// day.
    pub retry_after: Duration,
}

const fn acme_reason(reason: RevocationReason) -> instant_acme::RevocationReason {
    use instant_acme::RevocationReason as Acme;

    match reason {
        RevocationReason::Unspecified => Acme::Unspecified,
        RevocationReason::KeyCompromise => Acme::KeyCompromise,
        RevocationReason::CaCompromise => Acme::CaCompromise,
        RevocationReason::AffiliationChanged => Acme::AffiliationChanged,
        RevocationReason::Superseded => Acme::Superseded,
        RevocationReason::CessationOfOperation => Acme::CessationOfOperation,
        RevocationReason::CertificateHold => Acme::CertificateHold,
        RevocationReason::RemoveFromCrl => Acme::RemoveFromCrl,
        RevocationReason::PrivilegeWithdrawn => Acme::PrivilegeWithdrawn,
        RevocationReason::AaCompromise => Acme::AaCompromise,
    }
}

#[cfg(test)]
mod tests {
    use super::{Account, acme_reason};
    use crate::{Error, PrivateKey, RevocationReason};
    use std::{fs, io};

    #[tokio::test]
    async fn a_bad_setting_is_refused_before_any_request() {
        let builder = || Account::builder("https://ca.test/directory");
        let rsa = fs::read("../../pebble/data/rsa_2048.pem").unwrap();

        let hmac = builder().external_account("kid", "not base64").create();
        let key = builder().load(PrivateKey::from_pem(&rsa).unwrap());

        let (hmac, key) = (hmac.await.unwrap_err(), key.await.unwrap_err());
        assert!(
            matches!(hmac, Error::InvalidExternalAccountBindingHmac),
            "{hmac:?}"
        );
        assert!(matches!(key, Error::UnsupportedKeyType), "{key:?}");

        // Nothing is asked of a CA whose account's key could not be kept.
        let key_file = std::env::temp_dir().join("legoxide-no-such-directory/key.pem");
        let unkept = builder().load_or_create(key_file).await.unwrap_err();
        assert!(
            matches!(unkept, Error::Io(ref e) if e.kind() == io::ErrorKind::NotFound),
            "{unkept:?}"
        );

        for url in ["", " ", "https://ca.test/directory\n", "https://cä.test"] {
            let created = Account::builder(url).create().await.unwrap_err();
            let loaded = PrivateKey::generate_ec_p256().unwrap();
            let loaded = Account::builder(url).load(loaded).await.unwrap_err();

            assert!(
                matches!(created, Error::Protocol(_)),
                "{url:?}: {created:?}"
            );
            assert!(matches!(loaded, Error::Protocol(_)), "{url:?}: {loaded:?}");
        }
    }

    #[test]
    fn the_external_account_hmac_is_not_printed() {
        let builder = Account::builder("https://ca.test/directory");

        let printed = format!("{:?}", builder.external_account("kid", "SECRET-HMAC"));

        assert!(printed.contains("kid"), "{printed}");
        assert!(!printed.contains("SECRET-HMAC"), "{printed}");
    }

    #[test]
    fn revocation_reasons_are_sent_as_their_rfc_5280_codes() {
        let reasons = [
            (RevocationReason::Unspecified, "0"),
            (RevocationReason::KeyCompromise, "1"),
            (RevocationReason::CaCompromise, "2"),
            (RevocationReason::AffiliationChanged, "3"),
            (RevocationReason::Superseded, "4"),
            (RevocationReason::CessationOfOperation, "5"),
            (RevocationReason::CertificateHold, "6"),
            (RevocationReason::RemoveFromCrl, "8"),
            (RevocationReason::PrivilegeWithdrawn, "9"),
            (RevocationReason::AaCompromise, "10"),
        ];

        for (reason, code) in reasons {
            let sent = serde_json::to_string(&acme_reason(reason)).unwrap();
            assert_eq!(sent, code, "{reason:?}");
        }
    }
}
