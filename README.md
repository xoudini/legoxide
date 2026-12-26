# legoxide

An async ACME v2 ([RFC 8555](https://www.rfc-editor.org/rfc/rfc8555.html)) client for issuing
and revoking certificates: a DNS-01 solver with CNAME delegation for Cloudflare, DigitalOcean or a
DNS provider of your own, HTTP-01 and TLS-ALPN-01 solvers, a trait for a solver of your own,
external account bindings, certificate profiles, and renewal information (ARI). The protocol is
[instant-acme](https://github.com/djc/instant-acme)'s. Crypto and TLS run on
[ring](https://github.com/briansmith/ring) and rustls, with the system's trust store: no OpenSSL.

## Status

Pre-1.0: the public API may change in breaking ways between minor versions. Linux and macOS are
supported. Windows is untested, and key files are not restricted to their owner there. Not
supported yet: account key rollover and deactivation, alternate chains, IP identifiers, and
revocation with the certificate's key.

## Install

```toml
[dependencies]
legoxide = "0.1"
```

## Example

```rust
// The API token is read from `DO_AUTH_TOKEN`.
let dns = Dns01Solver::new(DigitalOcean::from_env()?);

let account = Account::builder(LETS_ENCRYPT_STAGING_URL)
    .terms_of_service_agreed(true)
    .load_or_create("acme-account.pem")
    .await?;
let certificate = account
    .order(["example.com", "*.example.com"])
    .solver(dns)
    .obtain()
    .await?;

fs::write("cert.pem", certificate.fullchain_to_pem())?;
certificate.private_key().save("key.pem")?;
```

This runs on tokio. `Cloudflare` takes the place of `DigitalOcean`, and so does any type that
implements `DnsProvider`. Let's Encrypt's staging environment issues untrusted certificates: use
`LETS_ENCRYPT_PRODUCTION_URL`, with a key file of its own, for real ones. See
[`examples/`](examples) for the complete programs, HTTP-01 and TLS-ALPN-01 among them.

## Features

`dns-01`, on by default, is the DNS-01 solver, its providers and the resolver that checks
propagation. Without it the HTTP-01 and TLS-ALPN-01 solvers remain:

```toml
[dependencies]
legoxide = { version = "0.1", default-features = false }
```

## Testing

```sh
docker compose up -d --wait
cargo test --all-features
```

The unit tests alone need no Docker: `cargo test --lib --all-features`. Behind an HTTP proxy, set
`NO_PROXY=127.0.0.1,localhost` for either.
`cargo run --example pebble` issues a certificate end-to-end against that same local stack. The live
Cloudflare and DigitalOcean tests are `#[ignore]`d and need the environment variables named in their
test modules. The tests that drive the crate's own `Http01Solver` and `TlsAlpn01Solver` against
Pebble run only when `LEGOXIDE_HOST_IP` is set to an address at which the containers reach the test
process (CI uses the compose network gateway), and are skipped otherwise.

## MSRV

Rust 1.88.

## License

Apache-2.0. Third-party notices are in [NOTICE](NOTICE).
