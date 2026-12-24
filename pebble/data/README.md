# Test fixtures

These PEM files are test fixtures: the private keys are fixtures of the key
tests and the certificate keys of one Pebble test. `cert-chain.pem` is a
throwaway chain for the parsing tests in `src/x509.rs` and
`src/certificate.rs`. They are **not** secrets and protect nothing.

`pebble.minica.pem` is the public root of the test CA that Pebble publishes. It
signed the certificate built into the Pebble image, so the Pebble suite and
`examples/pebble.rs` trust it instead of switching certificate checks off.

That certificate expires: the one in the pinned image, 2.10.1, on 2027-10-03,
and the suite fails from that day. To move on, raise both image tags in
`docker-compose.yml` to a release with a later certificate, and copy its root
here in case it changed:

```sh
docker compose up -d --wait
docker compose cp pebble:/test/certs/pebble.minica.pem pebble/data/pebble.minica.pem
openssl s_client -connect localhost:14000 </dev/null 2>/dev/null | openssl x509 -noout -enddate
```

The last line prints the new expiry, which belongs in the paragraph above.

`cert-chain.pem` (leaf for `example.com` / `www.example.com`, then the
self-signed CA that issued it) was generated once with:

```sh
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -noenc \
    -keyout ca.key -out ca.pem -days 7300 -subj "/CN=legoxide test CA"
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -noenc \
    -keyout leaf.key -out leaf.csr -subj "/CN=example.com"
printf "subjectAltName=DNS:example.com,DNS:www.example.com\n" > ext.cnf
openssl x509 -req -in leaf.csr -CA ca.pem -CAkey ca.key -CAcreateserial \
    -days 7300 -sha256 -extfile ext.cnf -out leaf.pem
cat leaf.pem ca.pem > cert-chain.pem
```

Regenerating it changes the leaf's serial, digest and validity, so the
`digest_sha256`, `not_before` and `not_after` vectors in `src/x509.rs`
must be updated to match.
