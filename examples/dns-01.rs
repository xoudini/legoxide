// Obtain a wildcard certificate using the DNS-01 challenge, solved through DigitalOcean.
//
// Required: DO_AUTH_TOKEN, ACME_DOMAIN.
// Optional: ACME_DIRECTORY_URL, defaulting to Let's Encrypt staging.
//
// The account key is kept in ./acme-account.pem and reused on later runs; it belongs to one CA,
// so use another file for another directory. The certificate and its key are written to
// ./cert.pem and ./key.pem.
use anyhow::Context as _;
use legoxide::{
    Account, LETS_ENCRYPT_STAGING_URL,
    solver::dns::{DigitalOcean, Dns01Solver},
};
use std::fs;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let directory_url =
        std::env::var("ACME_DIRECTORY_URL").unwrap_or_else(|_| LETS_ENCRYPT_STAGING_URL.to_owned());
    let domain = std::env::var("ACME_DOMAIN").context("ACME_DOMAIN must be set")?;

    // Or, for Cloudflare: `Dns01Solver::new(Cloudflare::from_env()?)`.
    let solver = Dns01Solver::new(DigitalOcean::from_env()?);

    let account = Account::builder(directory_url)
        .terms_of_service_agreed(true)
        .load_or_create("acme-account.pem")
        .await?;

    let certificate = account
        .order([format!("*.{domain}")])
        .solver(solver)
        .obtain()
        .await?;
    fs::write("cert.pem", certificate.fullchain_to_pem())?;
    certificate.private_key().save("key.pem")?;
    println!("wrote cert.pem and key.pem");

    Ok(())
}
