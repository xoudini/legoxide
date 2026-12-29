// Obtain a wildcard certificate using the DNS-01 challenge, solved through DigitalOcean, and renew
// it when it is due. Run this every six hours, with cron for example.
//
// Required: DO_AUTH_TOKEN, ACME_DOMAIN.
// Optional: ACME_DIRECTORY_URL, defaulting to Let's Encrypt staging.
//
// The account key is kept in ./acme-account.pem, and the certificate and its key in ./cert.pem and
// ./key.pem. All three belong to one domain and one CA: run this in another folder for another.
use anyhow::Context as _;
use legoxide::{Account, LETS_ENCRYPT_STAGING_URL, X509Certificate, solver::dns::Dns01Solver};
use legoxide_dns_update::{DnsUpdate, dns_update::DnsUpdater};
use std::fs;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let directory_url =
        std::env::var("ACME_DIRECTORY_URL").unwrap_or_else(|_| LETS_ENCRYPT_STAGING_URL.to_owned());
    let domain = std::env::var("ACME_DOMAIN").context("ACME_DOMAIN must be set")?;
    let token = std::env::var("DO_AUTH_TOKEN").context("DO_AUTH_TOKEN must be set")?;

    // `DnsUpdater` has a constructor for each of its providers.
    let solver = Dns01Solver::new(DnsUpdate::new(DnsUpdater::new_digitalocean(token, None)?));

    let account = Account::builder(directory_url)
        .terms_of_service_agreed(true)
        .load_or_create("acme-account.pem")
        .await?;

    let mut order = account.order([format!("*.{domain}")]).solver(solver);
    // An empty file, which a power loss can leave, counts as none.
    if fs::exists("cert.pem")? && fs::metadata("cert.pem")?.len() > 0 {
        let chain = X509Certificate::from_pem_chain(&fs::read("cert.pem")?)?;
        let current = chain.first().context("cert.pem holds no certificate")?;
        if !account.should_renew(current).await {
            println!("cert.pem is not due for renewal");
            return Ok(());
        }
        order = order.replaces(current);
    }

    let certificate = order.obtain().await?;
    // cert.pem is replaced last, and by a whole file: if this fails before, the old one is still
    // due the next time.
    fs::write("cert.pem.new", certificate.fullchain_to_pem())?;
    certificate.private_key().save("key.pem")?;
    fs::rename("cert.pem.new", "cert.pem")?;
    println!("wrote cert.pem and key.pem");

    Ok(())
}
