// Obtain a certificate using the TLS-ALPN-01 challenge.
//
// Required: ACME_DOMAIN.
// Optional: ACME_DIRECTORY_URL, defaulting to Let's Encrypt staging.
//
// The solver owns port 443 while the challenge runs, so nothing else may be listening there. The
// account key is kept in ./acme-account.pem and reused on later runs; it belongs to one CA, so
// use another file for another directory. The certificate and its key are written to ./cert.pem
// and ./key.pem.
use anyhow::Context as _;
use legoxide::{Account, LETS_ENCRYPT_STAGING_URL, solver::TlsAlpn01Solver};
use std::fs;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let directory_url =
        std::env::var("ACME_DIRECTORY_URL").unwrap_or_else(|_| LETS_ENCRYPT_STAGING_URL.to_owned());
    let domain = std::env::var("ACME_DOMAIN").context("ACME_DOMAIN must be set")?;

    let solver = TlsAlpn01Solver::new();
    let handle = solver.start("0.0.0.0:443".parse()?).await?;

    let account = Account::builder(directory_url)
        .terms_of_service_agreed(true)
        .load_or_create("acme-account.pem")
        .await?;

    let certificate = account.order([domain]).solver(solver).obtain().await?;
    fs::write("cert.pem", certificate.fullchain_to_pem())?;
    certificate.private_key().save("key.pem")?;
    println!("wrote cert.pem and key.pem");

    handle.stop().await;
    Ok(())
}
