use crate::error::{Error, Result};
use ring::{
    rand::{SecureRandom as _, SystemRandom},
    signature::{self, EcdsaKeyPair, RsaKeyPair},
};
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt as _;
use std::{
    fs::{self, OpenOptions},
    io::{self, Write as _},
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

/// An ECDSA P-256, ECDSA P-384 or RSA private key, read and written as PKCS#8 only.
///
/// The buffers returned by [`PrivateKey::to_pem`] and [`PrivateKey::to_der`] are
/// unprotected key material, so zeroize them once they are no longer needed.
pub struct PrivateKey {
    algorithm: Algorithm,
    pkcs8_der: Zeroizing<Vec<u8>>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Algorithm {
    EcdsaP256,
    EcdsaP384,
    Rsa,
}

impl std::fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PrivateKey")
            .field("algorithm", &self.algorithm)
            .finish_non_exhaustive()
    }
}

impl PrivateKey {
    /// Generate a new ECDSA P-256 key pair.
    pub fn generate_ec_p256() -> Result<Self> {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&signature::ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
            .map_err(|e| Error::Crypto(e.to_string().into()))?;
        Ok(Self {
            algorithm: Algorithm::EcdsaP256,
            pkcs8_der: Zeroizing::new(pkcs8.as_ref().to_vec()),
        })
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
        let temporary = self.temporary(path)?;
        fs::rename(&temporary, path).inspect_err(|_| drop(fs::remove_file(&temporary)))?;
        sync_directory(path);
        Ok(())
    }

    /// As [`save`](Self::save), but a file that is already there is kept, and is the error
    /// `AlreadyExists`.
    pub(crate) fn save_new(&self, path: &Path) -> io::Result<()> {
        let temporary = self.temporary(path)?;
        // A link appears with the whole key in it, or not at all. A file system without links
        // gets the file written in place.
        let placed = fs::hard_link(&temporary, path).or_else(|error| match error.kind() {
            io::ErrorKind::AlreadyExists => Err(error),
            _ => self.create(path),
        });
        drop(fs::remove_file(&temporary));
        placed?;
        sync_directory(path);
        Ok(())
    }

    /// Whether a new key file could be put at `path`, for a caller who cannot afford to find
    /// out afterwards: nothing is there, not even a link to nothing, and its directory takes a
    /// file.
    pub(crate) fn check_new(path: &Path) -> io::Result<()> {
        if fs::symlink_metadata(path).is_ok_and(|found| found.is_symlink()) {
            let dangling = "the key file is a link to a file that is not there";
            return Err(io::Error::new(io::ErrorKind::NotFound, dangling));
        }

        let probe = beside(path)?;
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&probe)?;
        fs::remove_file(probe)
    }

    /// Writes the key to a file of this call's own next to `path`, to be moved into place.
    fn temporary(&self, path: &Path) -> io::Result<PathBuf> {
        let temporary = beside(path)?;
        self.create(&temporary)?;
        Ok(temporary)
    }

    /// Writes the key to a new file at `path`, and removes the file again if that fails. The key
    /// is on disk when this returns: a file moved into place before that can be empty after a
    /// power loss.
    fn create(&self, path: &Path) -> io::Result<()> {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        options.mode(0o600);
        let mut file = options.open(path)?;

        file.write_all(&Zeroizing::new(self.to_pem()))
            .and_then(|()| file.sync_all())
            .inspect_err(|_| drop(fs::remove_file(path)))
    }

    /// Load from PEM bytes.
    ///
    /// **Note:** ring only supports PKCS#8 format (`BEGIN PRIVATE KEY`).
    /// SEC1 (`BEGIN EC PRIVATE KEY`) and PKCS#1 (`BEGIN RSA PRIVATE KEY`)
    /// are not supported.
    pub fn from_pem(pem_bytes: &[u8]) -> Result<Self> {
        let pem_block =
            pem::parse(pem_bytes).map_err(|e| Error::Crypto(format!("invalid PEM: {e}").into()))?;

        match pem_block.tag() {
            "PRIVATE KEY" => Self::from_der(&Zeroizing::new(pem_block.into_contents())),
            tag @ ("EC PRIVATE KEY" | "RSA PRIVATE KEY" | "DSA PRIVATE KEY" | "EC PARAMETERS") => {
                Err(Error::Crypto(
                    format!(
                        "unsupported PEM format `{tag}`: only PKCS#8 (`BEGIN PRIVATE KEY`) is \
                         supported. Convert with: openssl pkey -in key.pem -out key_pkcs8.pem"
                    )
                    .into(),
                ))
            }
            tag => Err(Error::Crypto(
                format!("unexpected PEM tag `{tag}`, expected `PRIVATE KEY`").into(),
            )),
        }
    }

    /// Load from DER bytes (PKCS#8 format).
    pub fn from_der(der: &[u8]) -> Result<Self> {
        let rng = SystemRandom::new();
        let ecdsa = |curve| EcdsaKeyPair::from_pkcs8(curve, der, &rng).is_ok();

        let algorithm = if ecdsa(&signature::ECDSA_P256_SHA256_FIXED_SIGNING) {
            Algorithm::EcdsaP256
        } else if ecdsa(&signature::ECDSA_P384_SHA384_FIXED_SIGNING) {
            Algorithm::EcdsaP384
        } else if RsaKeyPair::from_pkcs8(der).is_ok() {
            Algorithm::Rsa
        } else {
            return Err(Error::UnsupportedKeyType);
        };

        Ok(Self {
            algorithm,
            pkcs8_der: Zeroizing::new(der.to_vec()),
        })
    }

    /// Export as PEM PKCS#8.
    #[must_use]
    pub fn to_pem(&self) -> Vec<u8> {
        let pem_block = pem::Pem::new("PRIVATE KEY", (*self.pkcs8_der).clone());
        let config = pem::EncodeConfig::new().set_line_ending(pem::LineEnding::LF);
        let encoded = pem::encode_config(&pem_block, config).into_bytes();
        drop(Zeroizing::new(pem_block.into_contents()));
        encoded
    }

    /// Export as DER (PKCS#8).
    #[must_use]
    pub fn to_der(&self) -> Vec<u8> {
        (*self.pkcs8_der).clone()
    }

    /// The key as PKCS#8 DER, without a copy being made.
    pub(crate) fn pkcs8_der(&self) -> &[u8] {
        &self.pkcs8_der
    }

    /// Whether this can be an account key.
    pub(crate) fn is_ec_p256(&self) -> bool {
        self.algorithm == Algorithm::EcdsaP256
    }

    /// A CSR for `names`, as DER. The names go only in the SAN extension, which is all RFC 8555
    /// §7.4 requires: a Common Name cannot hold a name longer than 64 characters.
    pub(crate) fn csr(&self, names: &[String]) -> Result<Vec<u8>> {
        let crypto = |e: rcgen::Error| Error::Crypto(e.to_string().into());
        let key_pair = rcgen::KeyPair::try_from(self.pkcs8_der.as_slice()).map_err(crypto)?;
        let key_pair = Zeroizing::new(key_pair);

        let mut params = rcgen::CertificateParams::new(names.to_vec()).map_err(crypto)?;
        // Drop rcgen's placeholder Common Name.
        params.distinguished_name = rcgen::DistinguishedName::new();

        let csr = params.serialize_request(&*key_pair).map_err(crypto)?;

        Ok(csr.der().to_vec())
    }
}

/// Has the directory of `path` written out, so that a file put there keeps its name through a
/// power loss. Not every file system can, and the file is in place either way.
#[cfg(unix)]
fn sync_directory(path: &Path) {
    let directory = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    drop(fs::File::open(directory).and_then(|directory| directory.sync_all()));
}

#[cfg(not(unix))]
fn sync_directory(_: &Path) {}

/// A name for a file of one call's own next to `path`. It is random: process IDs repeat across
/// containers that share a directory.
fn beside(path: &Path) -> io::Result<PathBuf> {
    let mut unique = [0; 8];
    let random = SystemRandom::new().fill(&mut unique);
    random.map_err(|e| io::Error::other(e.to_string()))?;

    let mut name = path.as_os_str().to_owned();
    name.push(format!(".{}.tmp", hex::encode(unique)));
    Ok(PathBuf::from(name))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(name: &str) -> PrivateKey {
        let pem = fs::read(format!("../../pebble/data/{name}.pem")).unwrap();
        PrivateKey::from_pem(&pem).unwrap()
    }

    /// Strip a DER tag-and-length header, returning the value bytes.
    fn der_value(der: &[u8]) -> &[u8] {
        let length = der[1];
        let header = if length & 0x80 == 0 {
            2
        } else {
            2 + usize::from(length & 0x7f)
        };
        &der[header..]
    }

    #[test]
    fn to_der_is_pkcs8() {
        let key = PrivateKey::generate_ec_p256().unwrap();
        let der = key.to_der();

        // PKCS#8 `PrivateKeyInfo` ::= SEQUENCE { version INTEGER (0),
        // privateKeyAlgorithm SEQUENCE, privateKey OCTET STRING }. The SEC1
        // `ECPrivateKey` alternative carries version 1 and an OCTET STRING
        // where the algorithm identifier sits here.
        assert_eq!(der.first(), Some(&0x30), "outer type must be a SEQUENCE");
        assert_eq!(
            &der_value(&der)[..4],
            &[0x02, 0x01, 0x00, 0x30],
            "to_der must emit a PKCS#8 PrivateKeyInfo"
        );

        assert!(PrivateKey::from_der(&der).unwrap().is_ec_p256());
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

    /// A path for a file that does not exist yet.
    fn scratch(name: &str) -> std::path::PathBuf {
        let path = std::env::temp_dir().join(format!("legoxide-{}-{name}", std::process::id()));
        drop(fs::remove_file(&path));
        path
    }

    #[cfg(unix)]
    fn mode(path: &Path) -> u32 {
        use std::os::unix::fs::PermissionsExt as _;
        fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    #[test]
    fn load_or_generate_stores_one_private_key() {
        let path = scratch("load.pem");

        let generated = PrivateKey::load_or_generate(&path).unwrap();
        let loaded = PrivateKey::load_or_generate(&path).unwrap();

        assert_eq!(loaded.to_der(), generated.to_der());
        #[cfg(unix)]
        assert_eq!(mode(&path), 0o600);

        fs::write(&path, "not a key").unwrap();
        assert!(PrivateKey::load_or_generate(&path).is_err());
        assert_eq!(fs::read(&path).unwrap(), b"not a key");
        fs::remove_file(&path).unwrap();
    }

    #[test]
    fn save_writes_a_private_file_and_replaces_it() {
        let path = scratch("save.pem");
        let (first, second) = (
            PrivateKey::generate_ec_p256().unwrap(),
            PrivateKey::generate_ec_p256().unwrap(),
        );

        first.save(&path).unwrap();
        #[cfg(unix)]
        assert_eq!(mode(&path), 0o600);
        assert_eq!(fs::read(&path).unwrap(), first.to_pem());

        // A file that everyone can read is replaced by a private one.
        fs::write(&path, "readable by everyone").unwrap();
        second.save(&path).unwrap();
        #[cfg(unix)]
        assert_eq!(mode(&path), 0o600);
        assert_eq!(fs::read(&path).unwrap(), second.to_pem());
        fs::remove_file(&path).unwrap();
    }

    #[test]
    fn a_new_key_file_does_not_replace_one_that_is_there() {
        let directory = scratch("new");
        drop(fs::remove_dir_all(&directory));
        fs::create_dir(&directory).unwrap();
        let path = directory.join("key.pem");
        let (first, second) = (
            PrivateKey::generate_ec_p256().unwrap(),
            PrivateKey::generate_ec_p256().unwrap(),
        );

        first.save_new(&path).unwrap();
        let refused = second.save_new(&path).unwrap_err();

        assert_eq!(refused.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read(&path).unwrap(), first.to_pem());
        #[cfg(unix)]
        assert_eq!(mode(&path), 0o600);
        assert_eq!(fs::read_dir(&directory).unwrap().count(), 1);
        fs::remove_dir_all(&directory).unwrap();
    }

    #[test]
    fn a_place_that_cannot_take_a_new_key_file_is_found_out() {
        let directory = scratch("place");
        drop(fs::remove_dir_all(&directory));
        fs::create_dir(&directory).unwrap();

        PrivateKey::check_new(&directory.join("key.pem")).unwrap();
        assert_eq!(fs::read_dir(&directory).unwrap().count(), 0);

        let missing = PrivateKey::check_new(&directory.join("missing/key.pem"));
        assert_eq!(missing.unwrap_err().kind(), io::ErrorKind::NotFound);

        #[cfg(unix)]
        {
            let link = directory.join("link.pem");
            std::os::unix::fs::symlink(directory.join("nothing"), &link).unwrap();
            let dangling = PrivateKey::check_new(&link).unwrap_err();
            assert!(
                dangling.to_string().contains("a link to a file"),
                "{dangling}"
            );
        }
        fs::remove_dir_all(&directory).unwrap();
    }

    #[test]
    fn a_save_that_cannot_finish_leaves_nothing_behind() {
        // A directory that is not empty cannot be replaced by a file.
        let directory = scratch("blocked");
        drop(fs::remove_dir_all(&directory));
        fs::create_dir_all(directory.join("key.pem/kept")).unwrap();

        let saved = PrivateKey::generate_ec_p256()
            .unwrap()
            .save(directory.join("key.pem"));

        assert!(saved.is_err());
        assert_eq!(fs::read_dir(&directory).unwrap().count(), 1);
        fs::remove_dir_all(&directory).unwrap();
    }

    #[test]
    fn generate_and_round_trip_pem() {
        let key = PrivateKey::generate_ec_p256().unwrap();
        let pem = key.to_pem();
        assert!(!pem.contains(&b'\r'));
        let loaded = PrivateKey::from_pem(&pem).unwrap();
        assert_eq!(loaded.to_der(), key.to_der());
    }

    #[test]
    fn a_key_knows_its_algorithm() {
        let algorithms = [
            ("ecdsa_p-256", Algorithm::EcdsaP256),
            ("ecdsa_p-384", Algorithm::EcdsaP384),
            ("rsa_2048", Algorithm::Rsa),
        ];
        for (name, algorithm) in algorithms {
            let pem = std::fs::read(format!("../../pebble/data/{name}.pem")).unwrap();
            let key = PrivateKey::from_pem(&pem).unwrap();

            assert_eq!(key.algorithm, algorithm);
            assert_eq!(key.is_ec_p256(), name == "ecdsa_p-256");
        }
        assert!(matches!(
            PrivateKey::from_der(b"not a key"),
            Err(Error::UnsupportedKeyType)
        ));
    }

    #[test]
    fn from_pem_rejects_sec1_ec_key() {
        let sec1_pem = b"-----BEGIN EC PRIVATE KEY-----
MHcCAQEEIMwFRj56Klm+nM7bXcQcNEPftUc1VEw8LYF8qSx9JHNfoAoGCCqGSM49
AwEHoUQDQgAE67u8EBltHJt5TKnTJnNAQ0CbovIHyNY7qzKoN7KWASkU0xrBIGME
MWWT4NCi8WWw8jBJVjx2irqxeupP6qYB1Q==
-----END EC PRIVATE KEY-----";
        let err = PrivateKey::from_pem(sec1_pem).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("EC PRIVATE KEY"),
            "error should name the format: {msg}"
        );
        assert!(msg.contains("PKCS#8"), "error should mention PKCS#8: {msg}");
        assert!(
            msg.contains("openssl pkey"),
            "error should include conversion hint: {msg}"
        );
    }

    #[test]
    fn from_pem_rejects_pkcs1_rsa_key() {
        let pkcs1_pem = b"-----BEGIN RSA PRIVATE KEY-----
MIIBOwIBAAJBANieUCFqEsbEMG5uv57iZICwekT3+eDGdasDOvy+x1pIaP78BcQ6
ng/C1HrBX6M+ypRVCB3cw0DD1J+7H39XB50CAwEAAQJAClKI+P6oBGbG9Aw8/2JE
bcl7GhxDAQ4T/2E5B2BD+a5RONV1tZcNIDjZXM0k53w1RTyATf9QoH4gx52XTXKl
AQIhAO1uNbxjopPYjw7G2B0peGk5SlYeqWHCVyI38qrX7MxdAiEA6Y9oOD2xeYMH
YJPRgwS1g5VsxaEgo9NJQzCVzaxBdEECIDFNpnj1U6hR2vsdjXkYyHlJPUd+3HuB
aKihZ5HUfsa9AiEA38J/g5o/ZH3O3IzhpVcmm0jV68UBo1JyFwf+DQyhrMECIQCe
Ax1Ajanh2TUP8cWIhxv/uUpFAI8OQ+1xI+P37F/BFg==
-----END RSA PRIVATE KEY-----";
        let err = PrivateKey::from_pem(pkcs1_pem).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("RSA PRIVATE KEY"),
            "error should name the format: {msg}"
        );
        assert!(msg.contains("PKCS#8"), "error should mention PKCS#8: {msg}");
    }

    #[test]
    fn from_pem_rejects_ec_parameters() {
        let ec_params_pem = b"-----BEGIN EC PARAMETERS-----
BggqhkjOPQMBBw==
-----END EC PARAMETERS-----";
        let err = PrivateKey::from_pem(ec_params_pem).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("EC PARAMETERS"),
            "error should name the format: {msg}"
        );
    }
}
