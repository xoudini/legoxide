# legoxide

An async ACME v2 ([RFC 8555](https://www.rfc-editor.org/rfc/rfc8555.html)) client for issuing
and revoking certificates: a DNS-01 solver with CNAME delegation, for the more than 70 DNS
providers of [dns-update](https://github.com/stalwartlabs/dns-update) or one of your own, HTTP-01
and TLS-ALPN-01 solvers, a trait for a solver of your own, external account bindings, certificate
profiles, and renewal information (ARI). The protocol is
[instant-acme](https://github.com/djc/instant-acme)'s. Crypto and TLS run on
[aws-lc-rs](https://github.com/aws/aws-lc-rs) and rustls, with the system's trust store. There is no
OpenSSL to install.

## Status

Pre-1.0: the public API may change in breaking ways between minor versions. Linux and macOS are
supported. Windows is untested, and key files are not restricted to their owner there. Not
supported yet: account key rollover, alternate chains, IP identifiers, and revocation with the
certificate's key.

## Install

```toml
[dependencies]
legoxide = "0.6"
legoxide-dns-update = "0.6"
```

The second crate has the DNS providers. A provider of your own, HTTP-01 and TLS-ALPN-01 do without
it.

## Example

```rust
let token = env::var("DO_AUTH_TOKEN")?;
let solver = Dns01Solver::new(DnsUpdate::new(DnsUpdater::new_digitalocean(token, None)?));

let account = Account::builder(LETS_ENCRYPT_STAGING_URL)
    .terms_of_service_agreed(true)
    .load_or_create("acme-account.pem")
    .await?;
let certificate = account
    .order(["example.com", "*.example.com"])
    .solver(solver)
    .obtain()
    .await?;

certificate.private_key().save("key.pem")?;
fs::write("cert.pem", certificate.fullchain_to_pem())?;
```

This runs on tokio. `DnsUpdater` has a constructor for each of its providers, and any type that
implements `DnsProvider` can take the place of `DnsUpdate`. Let's Encrypt's staging environment
issues untrusted certificates: use `LETS_ENCRYPT_PRODUCTION_URL`, with a key file of its own, for
real ones. There are complete programs for
[DNS-01](https://github.com/xoudini/legoxide/tree/master/crates/legoxide-dns-update/examples) and for
[HTTP-01 and TLS-ALPN-01](https://github.com/xoudini/legoxide/tree/master/crates/legoxide/examples).

## Renewal

Ask `account.should_renew(&certificate)` every six hours, from a program that cron runs for
example. The CA decides (ARI), or the certificate's age if the CA does not say. The order for the
next certificate names the old one with `replaces`, which can exempt it from the CA's rate limits.
The program for DNS-01 above does all of this.

## Features

`dns-01`, on by default, is the DNS-01 solver and its resolver. Without it the HTTP-01 and
TLS-ALPN-01 solvers remain:

```toml
[dependencies]
legoxide = { version = "0.6", default-features = false }
```

## Testing

```sh
docker compose up -d --wait
cargo test --all-features
```

The unit tests alone need no Docker: `cargo test --lib --all-features`. Behind an HTTP proxy, set
`NO_PROXY=127.0.0.1,localhost` for either.
`cargo run --example pebble` issues a certificate end-to-end against that same local stack. The live
test against DigitalOcean is `#[ignore]`d, and names the environment variables it needs. The tests
that drive the crate's own `Http01Solver` and `TlsAlpn01Solver` against Pebble run only when
`LEGOXIDE_HOST_IP` is set to an address at which the containers reach the test process (CI uses the
compose network gateway), and are skipped otherwise.

## MSRV

Rust 1.88, and 1.91 for `legoxide-dns-update`.

## License

Apache-2.0. Third-party notices are in `NOTICE`.
