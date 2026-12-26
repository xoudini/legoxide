use crate::{PrivateKey, X509Certificate};

/// A certificate as the CA issued it, with the key it was issued for.
#[derive(Debug)]
pub struct Certificate {
    // Never empty: `Order::obtain` rejects an empty chain.
    pub(crate) chain: Vec<X509Certificate>,
    pub(crate) private_key: PrivateKey,
}

impl Certificate {
    /// The certificate itself.
    #[must_use]
    pub fn x509(&self) -> &X509Certificate {
        &self.chain[0]
    }

    /// The certificate, followed by the chain of its issuers.
    #[must_use]
    pub const fn x509_chain(&self) -> &[X509Certificate] {
        self.chain.as_slice()
    }

    /// The certificate's private key.
    #[must_use]
    pub const fn private_key(&self) -> &PrivateKey {
        &self.private_key
    }

    /// The certificate and its chain in PEM format, which is what a server is configured with.
    #[must_use]
    pub fn fullchain_to_pem(&self) -> Vec<u8> {
        self.chain
            .iter()
            .flat_map(X509Certificate::to_pem)
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::Certificate;
    use crate::{PrivateKey, X509Certificate};
    use std::fs;

    #[test]
    fn exports_the_chain_and_key_it_holds() {
        let pem = fs::read("../../pebble/data/cert-chain.pem").unwrap();
        let chain = X509Certificate::from_pem_chain(&pem).unwrap();
        let ders = |chain: &[X509Certificate]| -> Vec<Vec<u8>> {
            chain.iter().map(|x509| x509.to_der().to_vec()).collect()
        };
        let private_key = PrivateKey::generate_ec_p256().unwrap();
        let key_der = private_key.to_der();

        let certificate = Certificate {
            chain: chain.clone(),
            private_key,
        };

        assert_eq!(certificate.x509().to_der(), chain[0].to_der());
        assert_eq!(ders(certificate.x509_chain()), ders(&chain));
        let full = X509Certificate::from_pem_chain(&certificate.fullchain_to_pem()).unwrap();
        assert_eq!(ders(&full), ders(&chain));
        assert_eq!(certificate.private_key().to_der(), key_der);
    }
}
