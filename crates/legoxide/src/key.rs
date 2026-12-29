use crate::error::{Error, Result};
use rcgen::{
    CertificateParams, DistinguishedName, KeyPair, PKCS_ECDSA_P256_SHA256, PKCS_ECDSA_P384_SHA384,
    PKCS_RSA_SHA256,
};
use rustls::pki_types::PrivatePkcs8KeyDer;
use std::{
    fs::{self, File},
    io::{self, Write as _},
    path::Path,
};
use tempfile::NamedTempFile;
use zeroize::Zeroizing;

/// An ECDSA P-256, ECDSA P-384 or RSA private key, read and written as PKCS#8 only.
///
/// The buffers returned by [`PrivateKey::to_pem`] and [`PrivateKey::to_der`] are
/// unprotected key material, so zeroize them once they are no longer needed.
#[derive(Debug)]
pub struct PrivateKey(Zeroizing<KeyPair>);

impl PrivateKey {
    /// Generate a new ECDSA P-256 key pair.
    pub fn generate_ec_p256() -> Result<Self> {
        let key_pair = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
            .map_err(|e| Error::Crypto(e.to_string()))?;
        Ok(Self(Zeroizing::new(key_pair)))
    }

    /// The key stored at `path` as PKCS#8 PEM. On first use, an ECDSA P-256 key is generated and
    /// stored there, in a file only its owner can read.
    pub fn load_or_generate(path: impl AsRef<Path>) -> io::Result<Self> {
        match fs::read(&path) {
            Ok(pem) => Self::from_pem(&Zeroizing::new(pem)).map_err(io::Error::other),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                let key = Self::generate_ec_p256().map_err(io::Error::other)?;
                key.save_new(path.as_ref())?;
                Ok(key)
            }
            Err(error) => Err(error),
        }
    }

    /// Writes the key as PKCS#8 PEM to `path`, in a file only its owner can read. A file that
    /// is already there is replaced once the key is written in full, and kept if that fails.
    pub fn save(&self, path: impl AsRef<Path>) -> io::Result<()> {
        let path = path.as_ref();
        self.temporary(path)?.persist(path)?;
        sync_directory(path);
        Ok(())
    }

    /// As [`save`](Self::save), but a file that is already there is kept, and is the error
    /// `AlreadyExists`.
    pub(crate) fn save_new(&self, path: &Path) -> io::Result<()> {
        self.temporary(path)?.persist_noclobber(path)?;
        sync_directory(path);
        Ok(())
    }

    /// Whether a new key file could be put at `path`, for a caller who cannot afford to find
    /// out afterwards: nothing is there, not even a link to nothing, and its directory takes a
    /// key under that name.
    pub(crate) fn check_new(path: &Path) -> io::Result<()> {
        if path.is_symlink() {
            let dangling = "the key file is a link to a file that is not there";
            return Err(io::Error::new(io::ErrorKind::NotFound, dangling));
        }

        // Tried out in a directory that removes itself.
        let name = path.file_name().ok_or(io::ErrorKind::InvalidInput)?;
        let trial = tempfile::tempdir_in(directory(path))?;
        let key = Self::generate_ec_p256().map_err(io::Error::other)?;
        key.save_new(&trial.path().join(name))
    }

    /// The key in a file next to `path`, to be moved into place. It is on disk by then: a file
    /// moved before that can be empty after a power loss.
    fn temporary(&self, path: &Path) -> io::Result<NamedTempFile> {
        let mut file = NamedTempFile::new_in(directory(path))?;
        file.write_all(&Zeroizing::new(self.to_pem()))?;
        file.as_file().sync_all()?;
        Ok(file)
    }

    /// Load from PEM bytes (`BEGIN PRIVATE KEY`).
    ///
    /// SEC1 (`BEGIN EC PRIVATE KEY`) and PKCS#1 (`BEGIN RSA PRIVATE KEY`) are not supported.
    pub fn from_pem(pem_bytes: &[u8]) -> Result<Self> {
        let pem_block =
            pem::parse(pem_bytes).map_err(|e| Error::Crypto(format!("invalid PEM: {e}")))?;
        let tag = pem_block.tag();
        if tag != "PRIVATE KEY" {
            return Err(Error::Crypto(format!(
                "expected a PKCS#8 key (`BEGIN PRIVATE KEY`), not `BEGIN {tag}`. \
                 Another private key can be converted: openssl pkey -in key.pem -out pkcs8.pem"
            )));
        }

        Self::from_der(&Zeroizing::new(pem_block.into_contents()))
    }

    /// Load from DER bytes (PKCS#8 format).
    pub fn from_der(der: &[u8]) -> Result<Self> {
        let der = PrivatePkcs8KeyDer::from(der);
        let parse = |algorithm| KeyPair::from_pkcs8_der_and_sign_algo(&der, algorithm);
        let key_pair = parse(&PKCS_ECDSA_P256_SHA256)
            .or_else(|_| parse(&PKCS_ECDSA_P384_SHA384))
            .or_else(|_| parse(&PKCS_RSA_SHA256))
            .map_err(|_| Error::UnsupportedKeyType)?;

        Ok(Self(Zeroizing::new(key_pair)))
    }

    /// Export as PEM PKCS#8.
    #[must_use]
    pub fn to_pem(&self) -> Vec<u8> {
        let pem_block = pem::Pem::new("PRIVATE KEY", self.to_der());
        let config = pem::EncodeConfig::new().set_line_ending(pem::LineEnding::LF);
        let encoded = pem::encode_config(&pem_block, config).into_bytes();
        drop(Zeroizing::new(pem_block.into_contents()));
        encoded
    }

    /// Export as DER (PKCS#8).
    #[must_use]
    pub fn to_der(&self) -> Vec<u8> {
        self.0.serialize_der()
    }

    /// The key as PKCS#8 DER, without a copy being made.
    pub(crate) fn pkcs8_der(&self) -> &[u8] {
        self.0.serialized_der()
    }

    /// The public key, as a certificate holds it.
    pub(crate) fn public_key(&self) -> &[u8] {
        self.0.public_key_raw()
    }

    /// Whether this can be an account key.
    pub(crate) fn is_ec_p256(&self) -> bool {
        self.0.is_compatible(&PKCS_ECDSA_P256_SHA256)
    }

    /// A CSR for `names`, as DER. The names go only in the SAN extension, which is all RFC 8555
    /// §7.4 requires: a Common Name cannot hold a name longer than 64 characters.
    pub(crate) fn csr(&self, names: &[String]) -> Result<Vec<u8>> {
        let crypto = |e: rcgen::Error| Error::Crypto(e.to_string());

        let mut params = CertificateParams::new(names.to_vec()).map_err(crypto)?;
        // Drop rcgen's placeholder Common Name.
        params.distinguished_name = DistinguishedName::new();
        let csr = params.serialize_request(&*self.0).map_err(crypto)?;

        Ok(csr.der().to_vec())
    }
}

fn directory(path: &Path) -> &Path {
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    }
}

/// Has the directory of `path` written out, so that a file put there keeps its name through a
/// power loss. Not every file system can, and the file is in place either way.
fn sync_directory(path: &Path) {
    drop(File::open(directory(path)).and_then(|directory| directory.sync_all()));
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt as _, symlink};
    use tempfile::tempdir;

    fn fixture(name: &str) -> PrivateKey {
        let pem = fs::read(format!("../../pebble/data/{name}.pem")).unwrap();
        PrivateKey::from_pem(&pem).unwrap()
    }

    fn mode(path: &Path) -> u32 {
        fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    #[test]
    fn a_key_survives_the_round_trip_through_pem() {
        for (name, is_ec_p256) in [
            ("ecdsa_p-256", true),
            ("ecdsa_p-384", false),
            ("rsa_2048", false),
        ] {
            let key = fixture(name);

            let pem = key.to_pem();
            assert!(!pem.contains(&b'\r'));
            let read = PrivateKey::from_pem(&pem).unwrap();
            assert_eq!(read.to_der(), key.to_der());
            assert_eq!(read.is_ec_p256(), is_ec_p256, "{name}");
        }
    }

    #[test]
    fn a_key_that_is_not_pkcs8_is_refused() {
        const SEC1: &str = "-----BEGIN EC PRIVATE KEY-----
MHcCAQEEIMwFRj56Klm+nM7bXcQcNEPftUc1VEw8LYF8qSx9JHNfoAoGCCqGSM49
AwEHoUQDQgAE67u8EBltHJt5TKnTJnNAQ0CbovIHyNY7qzKoN7KWASkU0xrBIGME
MWWT4NCi8WWw8jBJVjx2irqxeupP6qYB1Q==
-----END EC PRIVATE KEY-----";
        const PKCS1: &str = "-----BEGIN RSA PRIVATE KEY-----
MIIBOwIBAAJBANieUCFqEsbEMG5uv57iZICwekT3+eDGdasDOvy+x1pIaP78BcQ6
ng/C1HrBX6M+ypRVCB3cw0DD1J+7H39XB50CAwEAAQJAClKI+P6oBGbG9Aw8/2JE
bcl7GhxDAQ4T/2E5B2BD+a5RONV1tZcNIDjZXM0k53w1RTyATf9QoH4gx52XTXKl
AQIhAO1uNbxjopPYjw7G2B0peGk5SlYeqWHCVyI38qrX7MxdAiEA6Y9oOD2xeYMH
YJPRgwS1g5VsxaEgo9NJQzCVzaxBdEECIDFNpnj1U6hR2vsdjXkYyHlJPUd+3HuB
aKihZ5HUfsa9AiEA38J/g5o/ZH3O3IzhpVcmm0jV68UBo1JyFwf+DQyhrMECIQCe
Ax1Ajanh2TUP8cWIhxv/uUpFAI8OQ+1xI+P37F/BFg==
-----END RSA PRIVATE KEY-----";

        for (tag, key) in [("EC PRIVATE KEY", SEC1), ("RSA PRIVATE KEY", PKCS1)] {
            let error = PrivateKey::from_pem(key.as_bytes()).unwrap_err();
            let error = error.to_string();
            assert!(error.contains(&format!("not `BEGIN {tag}`")), "{error}");
            assert!(error.contains("openssl pkey"), "{error}");

            let error = PrivateKey::from_der(pem::parse(key).unwrap().contents()).unwrap_err();
            assert!(matches!(error, Error::UnsupportedKeyType), "{error}");
        }
    }

    #[test]
    fn csr_names_every_domain_in_the_san_only() {
        use x509_parser::prelude::{
            FromDer as _, GeneralName, ParsedExtension, X509CertificationRequest,
        };

        // Longer than the 64 characters a Common Name allows.
        let domains = [
            format!("{}.example.com", "a".repeat(60)),
            "www.example.com".to_owned(),
        ];
        for key in ["ecdsa_p-256", "ecdsa_p-384", "rsa_2048"] {
            let der = fixture(key).csr(&domains).unwrap();

            let (rest, csr) = X509CertificationRequest::from_der(&der).unwrap();
            assert_eq!(rest, b"");
            assert_eq!(csr.certification_request_info.subject.iter().count(), 0);

            let mut sans = Vec::new();
            for extension in csr.requested_extensions().unwrap() {
                if let ParsedExtension::SubjectAlternativeName(san) = extension {
                    for name in &san.general_names {
                        if let GeneralName::DNSName(dns) = name {
                            sans.push((*dns).to_owned());
                        }
                    }
                }
            }
            assert_eq!(sans, domains, "{key}");
        }
    }

    #[test]
    fn load_or_generate_stores_one_private_key() {
        let directory = tempdir().unwrap();
        let path = directory.path().join("key.pem");

        let generated = PrivateKey::load_or_generate(&path).unwrap();
        let loaded = PrivateKey::load_or_generate(&path).unwrap();

        assert!(generated.is_ec_p256());
        assert_eq!(loaded.to_der(), generated.to_der());
        assert_eq!(mode(&path), 0o600);

        fs::write(&path, "not a key").unwrap();
        assert!(PrivateKey::load_or_generate(&path).is_err());
        assert_eq!(fs::read(&path).unwrap(), b"not a key");
    }

    #[test]
    fn save_replaces_a_file_with_a_private_one() {
        let directory = tempdir().unwrap();
        let path = directory.path().join("key.pem");
        let key = PrivateKey::generate_ec_p256().unwrap();
        fs::write(&path, "readable by everyone").unwrap();

        key.save(&path).unwrap();

        assert_eq!(mode(&path), 0o600);
        assert_eq!(fs::read(&path).unwrap(), key.to_pem());
    }

    #[test]
    fn a_new_key_file_does_not_replace_one_that_is_there() {
        let directory = tempdir().unwrap();
        let path = directory.path().join("key.pem");
        let (first, second) = (
            PrivateKey::generate_ec_p256().unwrap(),
            PrivateKey::generate_ec_p256().unwrap(),
        );

        first.save_new(&path).unwrap();
        let refused = second.save_new(&path).unwrap_err();

        assert_eq!(refused.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read(&path).unwrap(), first.to_pem());
        assert_eq!(mode(&path), 0o600);
        assert_eq!(fs::read_dir(&directory).unwrap().count(), 1);
    }

    #[test]
    fn a_place_that_cannot_take_a_new_key_file_is_found_out() {
        let directory = tempdir().unwrap();
        let path = |name: &str| directory.path().join(name);

        PrivateKey::check_new(&path("key.pem")).unwrap();
        assert_eq!(fs::read_dir(&directory).unwrap().count(), 0);

        let missing = PrivateKey::check_new(&path("missing/key.pem"));
        assert_eq!(missing.unwrap_err().kind(), io::ErrorKind::NotFound);

        // Here a file can be made, but not under the name that it is to have.
        assert!(PrivateKey::check_new(Path::new("")).is_err());
        assert!(PrivateKey::check_new(&path(&"long".repeat(64))).is_err());
        assert_eq!(fs::read_dir(&directory).unwrap().count(), 0);

        symlink(path("nothing"), path("link.pem")).unwrap();
        let dangling = PrivateKey::check_new(&path("link.pem")).unwrap_err();
        assert!(
            dangling.to_string().contains("a link to a file"),
            "{dangling}"
        );
    }

    #[test]
    fn a_save_that_cannot_finish_leaves_nothing_behind() {
        // A directory cannot be replaced by a file.
        let directory = tempdir().unwrap();
        let path = directory.path().join("key.pem");
        fs::create_dir(&path).unwrap();

        let saved = PrivateKey::generate_ec_p256().unwrap().save(path);

        assert!(saved.is_err());
        assert_eq!(fs::read_dir(&directory).unwrap().count(), 1);
    }
}
