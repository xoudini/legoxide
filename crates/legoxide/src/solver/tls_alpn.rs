use super::{
    Challenge, ChallengeType, Solver,
    common::{Challenges, SolverHandle, serve},
};
use rcgen::{CertificateParams, CustomExtension, KeyPair};
use std::{error::Error, io, net::SocketAddr, sync::Arc};
use tokio::{
    io::AsyncWriteExt,
    net::{TcpListener, TcpStream},
};
use tokio_rustls::{
    TlsAcceptor,
    rustls::{
        ServerConfig,
        server::{ClientHello, ResolvesServerCert},
        sign::CertifiedKey,
    },
};
use tracing::debug;

const ACME_TLS_1: &[u8] = b"acme-tls/1";

/// Answers TLS-ALPN-01 challenges. Clones share their challenges, and only a started solver
/// answers: keep the [`SolverHandle`] that [`TlsAlpn01Solver::start`] returns for as long as
/// certificates are obtained.
#[derive(Clone, Debug, Default)]
pub struct TlsAlpn01Solver {
    challenges: Challenges<(String, Arc<CertifiedKey>)>,
}

impl TlsAlpn01Solver {
    /// Create a new solver
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Start the solver in a separate task listening on the given address
    pub async fn start(&self, address: SocketAddr) -> io::Result<SolverHandle> {
        let listener = TcpListener::bind(address).await?;
        self.start_with_listener(listener)
    }

    /// Start the solver in a separate task using the given listener.
    pub fn start_with_listener(&self, listener: TcpListener) -> io::Result<SolverHandle> {
        let mut config = ServerConfig::builder_with_provider(crate::crypto_provider())
            .with_safe_default_protocol_versions()
            .map_err(|e| io::Error::other(e.to_string()))?
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(Resolver(Challenges::clone(&self.challenges))));
        config.alpn_protocols = vec![ACME_TLS_1.to_vec()];
        let acceptor = TlsAcceptor::from(Arc::new(config));

        Ok(serve(listener, move |stream| {
            handshake(acceptor.clone(), stream)
        }))
    }
}

#[async_trait::async_trait]
impl Solver for TlsAlpn01Solver {
    fn challenge_type(&self) -> ChallengeType {
        ChallengeType::TlsAlpn01
    }

    async fn present(&self, challenge: &Challenge) -> Result<(), Box<dyn Error + Send + Sync>> {
        let certificate = generate_certificate(challenge).map_err(|e| e.to_string())?;
        let domain = challenge.domain().to_ascii_lowercase();
        let answer = (challenge.token().to_owned(), Arc::new(certificate));
        self.challenges.write().insert(domain, answer);

        Ok(())
    }

    async fn cleanup(&self, challenge: &Challenge) -> Result<(), Box<dyn Error + Send + Sync>> {
        // A later challenge for the same domain stays.
        let mut challenges = self.challenges.write();
        challenges.retain(|_, (token, _)| token != challenge.token());

        Ok(())
    }
}

#[derive(Debug)]
struct Resolver(Challenges<(String, Arc<CertifiedKey>)>);

impl ResolvesServerCert for Resolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        if !client_hello.alpn()?.any(|protocol| protocol == ACME_TLS_1) {
            return None;
        }
        let domain = client_hello.server_name()?.to_ascii_lowercase();

        self.0.read().get(&domain).map(|(_, key)| Arc::clone(key))
    }
}

/// The CA only looks at the certificate, so the connection is closed after the handshake.
async fn handshake(acceptor: TlsAcceptor, stream: TcpStream) {
    match acceptor.accept(stream).await {
        Ok(mut stream) => drop(stream.shutdown().await),
        Err(error) => debug!(%error, "a TLS handshake failed"),
    }
}

fn generate_certificate(
    challenge: &Challenge,
) -> Result<CertifiedKey, Box<dyn Error + Send + Sync>> {
    let mut params = CertificateParams::new([challenge.domain().to_owned()])?;
    let identifier = CustomExtension::new_acme_identifier(&challenge.tls_alpn_digest());
    params.custom_extensions.push(identifier);

    let key_pair = KeyPair::generate()?;
    let certificate = params.self_signed(&key_pair)?;
    // Not `CertifiedKey::from_der`: its key check parses the certificate with
    // webpki, which rejects the critical acmeIdentifier extension.
    let key = crate::crypto_provider()
        .key_provider
        .load_private_key(key_pair.into())?;

    Ok(CertifiedKey::new(vec![certificate.into()], key))
}

#[cfg(test)]
mod tests {
    use super::{ACME_TLS_1, Challenge, Solver, SolverHandle, TlsAlpn01Solver};
    use std::{io, net::SocketAddr, sync::Arc};
    use test_log::test;
    use tokio::net::{TcpListener, TcpStream};
    use tokio_rustls::{
        TlsConnector,
        rustls::{
            ClientConfig, DigitallySignedStruct, Error, SignatureScheme,
            client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
            pki_types::{CertificateDer, ServerName, UnixTime},
        },
    };
    use x509_parser::{
        der_parser::parse_der,
        extensions::GeneralName,
        oid_registry::asn1_rs::{Oid, oid},
        parse_x509_certificate,
    };

    const ACME_IDENTIFIER_OID: Oid<'static> = oid!(1.3.6.1.5.5.7.1.31);

    const DOMAIN: &str = "domain.com";
    const TOKEN: &str = "testing-token";
    const KEY_AUTHZ: &str = "testing-key-authorization-abcdef";

    fn challenge() -> Challenge {
        Challenge::new(DOMAIN, TOKEN, KEY_AUTHZ)
    }

    async fn solver() -> (TlsAlpn01Solver, SolverHandle, SocketAddr) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let solver = TlsAlpn01Solver::new();
        let handle = solver.start_with_listener(listener).unwrap();

        (solver, handle, addr)
    }

    #[derive(Debug)]
    struct AcceptAnyCertificate;

    impl ServerCertVerifier for AcceptAnyCertificate {
        fn verify_server_cert(
            &self,
            _: &CertificateDer<'_>,
            _: &[CertificateDer<'_>],
            _: &ServerName<'_>,
            _: &[u8],
            _: UnixTime,
        ) -> Result<ServerCertVerified, Error> {
            Ok(ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            _: &[u8],
            _: &CertificateDer<'_>,
            _: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            Ok(HandshakeSignatureValid::assertion())
        }

        fn verify_tls13_signature(
            &self,
            _: &[u8],
            _: &CertificateDer<'_>,
            _: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            Ok(HandshakeSignatureValid::assertion())
        }

        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            crate::crypto_provider()
                .signature_verification_algorithms
                .supported_schemes()
        }
    }

    /// Complete a handshake and return the certificate the solver presented.
    async fn connect(
        address: SocketAddr,
        domain: &str,
        use_alpn: bool,
        use_sni: bool,
    ) -> io::Result<CertificateDer<'static>> {
        let mut config = ClientConfig::builder_with_provider(crate::crypto_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAnyCertificate))
            .with_no_client_auth();
        if use_alpn {
            config.alpn_protocols = vec![ACME_TLS_1.to_vec()];
        }
        config.enable_sni = use_sni;

        let socket = TcpStream::connect(address).await?;
        let server_name = ServerName::try_from(domain.to_owned()).unwrap();
        let stream = TlsConnector::from(Arc::new(config))
            .connect(server_name, socket)
            .await?;

        let (_, connection) = stream.get_ref();
        assert_eq!(connection.alpn_protocol(), Some(ACME_TLS_1));
        Ok(connection.peer_certificates().unwrap()[0].clone())
    }

    fn assert_challenge_certificate(certificate: &CertificateDer<'_>, challenge: &Challenge) {
        let (_, certificate) = parse_x509_certificate(certificate).unwrap();

        let names = &certificate
            .subject_alternative_name()
            .unwrap()
            .unwrap()
            .value
            .general_names;
        assert_eq!(names, &[GeneralName::DNSName(challenge.domain())]);

        let extension = certificate
            .get_extension_unique(&ACME_IDENTIFIER_OID)
            .unwrap()
            .unwrap();
        assert!(extension.critical);

        let (_, parsed) = parse_der(extension.value).unwrap();
        assert_eq!(parsed.as_slice().unwrap(), challenge.tls_alpn_digest());
    }

    #[test(tokio::test)]
    async fn valid() {
        let (solver, handle, addr) = solver().await;

        solver.present(&challenge()).await.unwrap();

        let certificate = connect(addr, DOMAIN, true, true).await.unwrap();
        assert_challenge_certificate(&certificate, &challenge());

        solver.cleanup(&challenge()).await.unwrap();
        connect(addr, DOMAIN, true, true).await.unwrap_err();

        handle.stop().await;
    }

    #[test(tokio::test)]
    async fn cleanup_removes_only_its_own_challenge() {
        let (solver, handle, addr) = solver().await;

        let stale = Challenge::new(DOMAIN, "stale-token", "stale-key-authz");
        solver.present(&stale).await.unwrap();
        solver.present(&challenge()).await.unwrap();

        solver.cleanup(&stale).await.unwrap();
        let certificate = connect(addr, DOMAIN, true, true).await.unwrap();
        assert_challenge_certificate(&certificate, &challenge());

        solver.cleanup(&challenge()).await.unwrap();
        connect(addr, DOMAIN, true, true).await.unwrap_err();

        handle.stop().await;
    }

    #[test(tokio::test)]
    async fn case_insensitive_domain() {
        let (solver, handle, addr) = solver().await;

        let mixed_case = Challenge::new("Domain.Com", TOKEN, KEY_AUTHZ);
        solver.present(&mixed_case).await.unwrap();
        connect(addr, "DOMAIN.COM", true, true).await.unwrap();

        solver.cleanup(&mixed_case).await.unwrap();
        connect(addr, "DOMAIN.COM", true, true).await.unwrap_err();

        handle.stop().await;
    }

    #[test(tokio::test)]
    async fn refuses_wrong_domain_or_missing_sni_or_alpn() {
        let (solver, handle, addr) = solver().await;

        solver.present(&challenge()).await.unwrap();

        for (domain, use_alpn, use_sni) in [
            ("wrong.domain", true, true),
            (DOMAIN, true, false),
            (DOMAIN, false, true),
        ] {
            let error = connect(addr, domain, use_alpn, use_sni).await.unwrap_err();
            assert_eq!(
                error.kind(),
                io::ErrorKind::InvalidData,
                "{domain}, alpn: {use_alpn}, sni: {use_sni}: {error}"
            );
        }

        handle.stop().await;
    }
}
