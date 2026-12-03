# TLS Lens

**See what your browser offers during TLS negotiation—and what the server actually selects.**

TLS Lens is a lightweight HTTPS service that turns a connection's TLS ClientHello into a readable capability report. It highlights recognized post-quantum algorithms in green and classical public-key algorithms in red, explains the distinction, and provides the same findings as JSON.

One Go executable. Standard library only. No JavaScript, database, analytics, cookies, or external page assets.

![TLS Lens showing a negotiated hybrid post-quantum key exchange](docs/preview.png)

*Example report from a test connection. Your results depend on the client and network making the request.*

## Features

- **Offered capabilities:** TLS versions, cipher suites, key-exchange groups, signature schemes, ALPN protocols, TLS extension IDs, and EC point formats.
- **Negotiated result:** actual TLS version, cipher suite, key-exchange group, and ALPN protocol.
- **Post-quantum context:** color labels that distinguish public-key algorithms from symmetric encryption and protocol metadata.
- **JSON export:** a live API and a download of the exact report displayed on the page.
- **Connection isolation:** reports stay attached to their TLS connection, including when visitors share an IP address.
- **Small container:** a static binary in a non-root `scratch` image, with Linux AMD64 and ARM64 builds.

## Quick start

You need Docker with BuildKit, a hostname pointing at your server, inbound TCP port 443, and a valid TLS certificate for that hostname.

**The browser's TLS connection must reach TLS Lens directly.** Use direct DNS or a TCP pass-through load balancer. A CDN or HTTPS reverse proxy that terminates TLS replaces the browser's handshake, so the report would describe the intermediary.

### 1. Build or load the image

Run from the project directory containing the Dockerfile:

```sh
docker build --pull -t tls-lens:0.1.0 .
```

If you already have a prebuilt image archive, load it instead:

```sh
docker load -i tls-lens-linux-amd64.tar.gz
```

Use `tls-lens-linux-arm64.tar.gz` for an ARM64 Linux host. Both archives use the tag `tls-lens:0.1.0`; load only the architecture you intend to run.

### 2. Prepare the certificate

Place the full certificate chain in `fullchain.pem` and its matching private key in `privkey.pem`, inside a dedicated directory. The container runs as UID/GID **65532:65532** and must be able to read both files. Keep the private key restricted, and copy actual files rather than symlinks whose targets are outside the mount.

For a typical Linux Docker host, prepare dedicated copies as follows. Replace the two input paths with your existing certificate files:

```sh
sudo install -d -m 0750 -o 65532 -g 65532 /srv/tls-lens-certs
sudo install -m 0444 /path/to/fullchain.pem /srv/tls-lens-certs/fullchain.pem
sudo install -m 0400 -o 65532 -g 65532 /path/to/privkey.pem /srv/tls-lens-certs/privkey.pem
```

TLS Lens does not obtain certificates automatically. It exits if the certificate or key cannot be loaded, do not match, or the leaf certificate is outside its validity period. It does not fall back to HTTP or generate a self-signed certificate.

### 3. Start the container

```sh
docker run -d --name tls-lens --restart unless-stopped \
  --read-only --cap-drop=ALL --security-opt=no-new-privileges \
  --pids-limit=64 --memory=128m --cpus=1 \
  -p 443:8443 \
  --mount type=bind,src=/srv/tls-lens-certs,dst=/certs,readonly \
  tls-lens:0.1.0
```

Replace the mount's `src` if you chose another certificate directory. Open `https://your-hostname/` in the browser you want to inspect.

Check the HTTPS endpoint from a terminal:

```sh
curl --fail --silent --show-error https://your-hostname/healthz
```

A successful response is `ok`. Fetching a report with curl measures **curl's TLS connection**, not an open browser's connection.

## Understanding the colors

| Color | Meaning |
| --- | --- |
| **Green — post-quantum** | A recognized post-quantum or hybrid key-exchange group, or a recognized ML-DSA signature scheme. |
| **Red — classical** | Classical public-key key exchange or authentication, including the public-key components of recognized TLS 1.2 cipher suites. These mechanisms are vulnerable to a sufficiently capable future quantum computer. |
| **Neutral / unclassified** | TLS 1.3 symmetric-only cipher suites, protocol metadata, GREASE placeholders, unknown identifiers, or obsolete/unrated PQ drafts. |

An **offered** algorithm is an advertised option. It does not mean that algorithm was selected or that every possible combination was tested. Classical fallbacks can appear in red even when the negotiated key exchange is green.

A green key exchange can help protect recorded traffic against future quantum decryption. It does **not** establish post-quantum authentication of the entire connection. TLS Lens uses ordinary certificate authentication and does not report a measured handshake signature algorithm.

TLS 1.3 cipher suites specify symmetric encryption and hashing; key exchange and authentication are negotiated separately. AES and ChaCha20 are not marked quantum-broken merely because they are symmetric algorithms. Red is not evidence that a browser is compromised, and green is not a security certification.

Identifiers were checked against the [IANA TLS registries](https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml) on 2026-12-03. Classification references include [hybrid ML-KEM key agreement](https://www.rfc-editor.org/rfc/rfc10024.html) and [NIST's post-quantum cryptography guidance](https://csrc.nist.gov/projects/post-quantum-cryptography/faqs). Unknown future identifiers remain unclassified.

## API and report downloads

All endpoints use HTTPS and accept `GET` and `HEAD` without request bodies.

| Endpoint | Response |
| --- | --- |
| `/` | Readable connection report |
| `/api/tls` | JSON describing that request's TLS connection |
| `/healthz` | Plain-text `ok` health response |

The JSON document has `schema_version: 1` and contains `captured_at`, `server_name`, `http_protocol`, `offered`, `negotiated`, `summary`, and explanatory `notes`. Each classified option includes its numeric `id`, hexadecimal `code`, readable `name`, `status`, `label`, and `detail`. Status values are `pq`, `classical`, `neutral`, and `unknown`.

`pq_groups` counts recognized PQ groups offered; `classical_algorithms` counts offered classical groups and signature schemes. These counts are not security scores or a count of every colored row.

**Download this report** embeds the exact JSON snapshot shown on the page and makes no additional request. **Open live JSON** may use a different TLS connection. HTTP/2 requests reusing one connection share its original offer.

## Configuration and operations

| Environment variable | Default | Purpose |
| --- | --- | --- |
| `LISTEN_ADDR` | `:8443` | HTTPS listening address and port |
| `TLS_CERT_FILE` | `/certs/fullchain.pem` | PEM certificate-chain path inside the container |
| `TLS_KEY_FILE` | `/certs/privkey.pem` | PEM private-key path inside the container |

For a different certificate filename, pass an option such as `-e TLS_CERT_FILE=/certs/server.pem` to `docker run`. Mount keys at runtime; never put private keys in an image or commit them to the repository.

### Certificate renewal

Replace the dedicated mounted certificate copies, retain their restricted permissions, and restart:

```sh
docker restart tls-lens
```

Certificates are loaded at startup. TLS Lens does not watch files or renew certificates itself.

### Troubleshooting

| Symptom | Check |
| --- | --- |
| Container exits immediately | Run `docker logs tls-lens`. Check paths, UID 65532 read access, certificate/key matching, and certificate validity. |
| Browser reports an untrusted certificate | Check the hostname and full certificate chain. Use a certificate trusted by the intended clients. |
| Report appears to describe a proxy | Check for CDN TLS termination, an HTTPS reverse proxy, or HTTPS inspection on the visitor's network. |
| PQ is offered but classical key exchange is selected | Compare the offered and negotiated sections. Advertising an option does not force the server to choose it. |
| A new algorithm is unclassified | Its numeric identifier is preserved. Update the verified mappings in `findings.go`; unknown values are not automatically marked green. |

## Security and privacy

- **TLS:** minimum version 1.2. TLS 1.2 permits ECDHE with AEAD suites only; CBC, static RSA key exchange, RC4, and 3DES are not enabled. TLS 1.3 and group selection use the bundled Go version's defaults, including supported hybrid ML-KEM groups.
- **Fresh observations:** session tickets are disabled. New connections perform full handshakes; HTTP keep-alive remains enabled.
- **Isolated data:** metadata belongs to its connection and is never looked up by IP address. Reports are not persisted. There are no visitor access logs, analytics, or cookies; startup and fatal operational errors are logged to stderr.
- **Browser controls:** escaped HTML, no scripts, restrictive CSP, denied framing, no CORS access, and `no-store` responses. HSTS is set without subdomain or preload directives.
- **Bounded work:** timeouts, a 16 KiB HTTP header limit, 256 simultaneous TCP connections, and 16 HTTP/2 streams per connection. Offers exceeding 128 entries in any list, 256 combined entries, or 2 KiB of SNI/ALPN text are rejected before reporting. Reports are never silently truncated.
- **Minimal runtime:** a static binary and Go license in a `scratch` image, with no shell or package manager. The recommended run command drops capabilities, prevents privilege escalation, and makes the filesystem and certificate mount read-only.

Host firewall and resource controls remain part of operating a public endpoint. Update the pinned Go build image when patched releases become available, and retain the previous image for rollback.

## Scope and limitations

- Reports describe the offer observed on **one connection**, rather than everything a browser might support in another context.
- Offered order is preserved. Extension order does not necessarily express preference.
- The initial ClientHello is retained if a HelloRetryRequest occurs; JSON records the retry.
- When a client omits `supported_versions`, Go's extrapolated version list is explicitly labeled as inferred from the legacy maximum.
- Extension payloads and key-share bytes are not exported. Extension presence does not prove feature negotiation; an ECH extension can itself be GREASE.
- HTTP/3/QUIC, ECH negotiation, client-certificate testing, and an active matrix of all algorithm combinations are outside this MVP.
- A TLS-terminating intermediary can substitute its own offer, even when the page is viewed in a browser.

## Development

Use Go 1.27.4 or a compatible newer patched version. The application has no third-party Go module dependencies.

```sh
go test -race ./...
go vet ./...
go build -o tls-lens .
```

Run the native binary with existing certificates:

```sh
TLS_CERT_FILE=/path/to/fullchain.pem \
TLS_KEY_FILE=/path/to/privkey.pem \
LISTEN_ADDR=127.0.0.1:8443 \
./tls-lens
```

Tests exercise real TLS 1.2/1.3 handshakes, hybrid and classical negotiation, HTTP/2, concurrent visitor isolation, JSON snapshots, escaping, rejected legacy configurations, resource limits, and missing-certificate startup failures. Test certificates are generated in memory and explicitly trusted by the test client; certificate verification is never disabled.

The Dockerfile uses BuildKit's target architecture. To build for another platform:

```sh
docker buildx build --platform linux/arm64 --load -t tls-lens:0.1.0 .
```

Replace `linux/arm64` with `linux/amd64` as needed. The build stage pins Go 1.27.4 and its multi-platform image digest.

See [VERIFICATION.md](VERIFICATION.md) for the checks performed and their limits. The initial release passed native integration/race tests, static checks, vulnerability scans, and layout checks; its image archives were validated. Docker execution was not tested on the build machine because no container runtime was installed. Perform a smoke test on the deployment host.

## Project layout

| File | Purpose |
| --- | --- |
| [`main.go`](main.go) | TLS capture, connection reports, HTTPS routes, and startup |
| [`findings.go`](findings.go) | Identifier names and post-quantum classifications |
| [`page.html`](page.html), [`style.css`](style.css) | Embedded report template and styles |
| [`main_test.go`](main_test.go) | Integration and security-boundary tests |
| [`Dockerfile`](Dockerfile) | Static build and non-root runtime image |
| [`GO-LICENSE`](GO-LICENSE) | License notice for the Go standard library included in the binary |
