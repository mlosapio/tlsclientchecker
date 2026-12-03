# Verification — 2026-12-03

- Go 1.27.4 toolchain archive verified against the checksum published by go.dev.
- `gofmt` clean and `go vet ./...` passed.
- `go test -race -count=1 -v ./...` passed: real TLS 1.3 hybrid/classical negotiation, TLS 1.2, HTTP/2, concurrent connection isolation, JSON snapshot identity, HTML escaping, refused obsolete TLS/CBC, oversized-offer rejection and missing-certificate startup failures.
- `govulncheck` 1.10.0 source scan and Linux AMD64 binary scan: **No vulnerabilities found.** The scanner's direct network request timed out, so the complete official vulnerability module index and database metadata were downloaded from `https://vuln.go.dev/` with curl and used through the scanner's supported local-database interface. No index entries or security checks were removed. All indexed standard-library issues were already fixed by Go 1.27.4.
- Headless Chrome rendered an integration-test report at 1440 × 1100 and an emulated 390 × 1000 viewport. DOM measurements confirmed no horizontal overflow at either width; screenshots were visually reviewed. Screenshots show a test client's report, not a measurement of the viewer's browser.
- Linux AMD64 and ARM64 binaries confirmed statically linked ELF executables of the correct architecture.
- Both container archives validated using `crane validate`, including layer content digests. Image configuration checked for Linux architecture, UID/GID 65532, `/tls-lens` entrypoint, TLS file defaults, and only the application binary plus Go license. Gzip round trips matched the validated archives byte for byte.
- Independent source review checked PQ classification, TLS capture, escaping and Docker configuration. Findings for platform targeting and oversized-offer expansion were fixed before final builds.

**Not run:** Docker/Podman container execution and `docker build`, because this Mac has no container runtime. The native server was exercised through real trusted TLS connections; the cross-compiled image archives were structurally validated, but a target-host `docker run` smoke test is still required. Public DNS/certificate deployment was not performed.

The images were assembled locally using the verified Go toolchain and Google's `crane` tool against a temporary registry bound only to 127.0.0.1; nothing was pushed to an external registry. The included Dockerfile provides the standard rebuild path and uses the same Go version and runtime configuration.
