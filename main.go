package main

import (
	"bytes"
	"context"
	"crypto/tls"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"
)

const version = "0.1.0"

//go:embed page.html
var pageHTML string

//go:embed style.css
var styleCSS string

type finding struct {
	ID     uint16 `json:"id"`
	Code   string `json:"code"`
	Name   string `json:"name"`
	Status string `json:"status"`
	Label  string `json:"label"`
	Detail string `json:"detail"`
}

type offered struct {
	Versions         []finding `json:"versions"`
	CipherSuites     []finding `json:"cipher_suites"`
	Groups           []finding `json:"groups"`
	SignatureSchemes []finding `json:"signature_schemes"`
	ALPN             []string  `json:"alpn"`
	Extensions       []finding `json:"extensions"`
	PointFormats     []finding `json:"point_formats"`
}

type negotiated struct {
	Version     finding `json:"version"`
	CipherSuite finding `json:"cipher_suite"`
	KeyExchange finding `json:"key_exchange"`
	ALPN        string  `json:"alpn"`
	Resumed     bool    `json:"resumed"`
	HelloRetry  bool    `json:"hello_retry_request"`
}

type report struct {
	SchemaVersion       int        `json:"schema_version"`
	CapturedAt          string     `json:"captured_at"`
	ServerName          string     `json:"server_name"`
	HTTPProtocol        string     `json:"http_protocol"`
	Summary             finding    `json:"summary"`
	PQGroups            int        `json:"pq_groups"`
	ClassicalAlgorithms int        `json:"classical_algorithms"`
	Negotiated          negotiated `json:"negotiated"`
	Offered             offered    `json:"offered"`
	Notes               []string   `json:"notes"`
}

type pageData struct {
	Report       report
	JSON         string
	JSONDownload template.URL
	Version      string
}

type captureKey struct{}

// Each accepted connection owns its capture. There is no IP-keyed lookup or
// cross-request global cache that could mix two visitors' reports.
type capture struct {
	mu    sync.Mutex
	hello *tls.ClientHelloInfo
	at    time.Time
}

func captureHello(hello *tls.ClientHelloInfo) (*tls.Config, error) {
	if err := validateHello(hello); err != nil {
		return nil, err
	}
	if hello.Context() == nil {
		return nil, errors.New("missing handshake context")
	}
	c, ok := hello.Context().Value(captureKey{}).(*capture)
	if !ok {
		return nil, errors.New("missing connection capture")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.hello != nil {
		return nil, nil // Preserve the original offer if a retry occurs.
	}
	c.at = time.Now().UTC()
	c.hello = &tls.ClientHelloInfo{
		ServerName:        hello.ServerName,
		CipherSuites:      append([]uint16{}, hello.CipherSuites...),
		SupportedCurves:   append([]tls.CurveID{}, hello.SupportedCurves...),
		SupportedPoints:   append([]uint8{}, hello.SupportedPoints...),
		SignatureSchemes:  append([]tls.SignatureScheme{}, hello.SignatureSchemes...),
		SupportedProtos:   append([]string{}, hello.SupportedProtos...),
		SupportedVersions: append([]uint16{}, hello.SupportedVersions...),
		Extensions:        append([]uint16{}, hello.Extensions...),
	}
	return nil, nil
}

func validateHello(h *tls.ClientHelloInfo) error {
	// Browser offers contain tens of entries. Bound attacker-controlled list
	// expansion into repeated HTML/JSON descriptions, without truncating reports.
	total := 0
	for _, count := range []int{len(h.CipherSuites), len(h.SupportedCurves), len(h.SignatureSchemes), len(h.SupportedVersions), len(h.SupportedProtos), len(h.Extensions), len(h.SupportedPoints)} {
		if count > 128 {
			return errors.New("too many ClientHello entries in one list")
		}
		total += count
	}
	if total > 256 {
		return errors.New("too many combined ClientHello entries")
	}
	bytes := len(h.ServerName)
	for _, protocol := range h.SupportedProtos {
		bytes += len(protocol)
	}
	if bytes > 2048 {
		return errors.New("ClientHello text exceeds reporting limit")
	}
	return nil
}

func newServer(cert tls.Certificate) (*http.Server, error) {
	page, err := template.New("page.html").Parse(pageHTML)
	if err != nil {
		return nil, err
	}
	return &http.Server{
		Handler:           handler(page),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       20 * time.Second,
		MaxHeaderBytes:    16 << 10,
		HTTP2: &http.HTTP2Config{
			MaxConcurrentStreams:          16,
			MaxReadFrameSize:              16 << 10,
			MaxReceiveBufferPerConnection: 64 << 10,
			MaxReceiveBufferPerStream:     64 << 10,
			WriteByteTimeout:              10 * time.Second,
		},
		// Avoid recording IP addresses or browser fingerprints in error logs.
		ErrorLog: log.New(io.Discard, "", 0),
		ConnContext: func(ctx context.Context, _ net.Conn) context.Context {
			return context.WithValue(ctx, captureKey{}, &capture{})
		},
		TLSConfig: &tls.Config{
			Certificates:           []tls.Certificate{cert},
			MinVersion:             tls.VersionTLS12,
			GetConfigForClient:     captureHello,
			SessionTicketsDisabled: true,
			// Keep TLS 1.2 compatibility without accepting CBC, static RSA,
			// RC4 or 3DES. Capturing an offered suite does not enable it.
			CipherSuites: []uint16{
				tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
				tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
				tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
				tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
				tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
				tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
			},
			// Go's current defaults prefer supported hybrid ML-KEM groups.
		},
	}, nil
}

func handler(page *template.Template) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
		w.Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		if r.TLS != nil {
			w.Header().Set("Strict-Transport-Security", "max-age=31536000")
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
			http.Error(w, "Request bodies are not accepted", http.StatusRequestEntityTooLarge)
			return
		}
		switch r.URL.Path {
		case "/style.css":
			w.Header().Set("Content-Type", "text/css; charset=utf-8")
			io.WriteString(w, styleCSS)
			return
		case "/healthz":
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			io.WriteString(w, "ok\n")
			return
		case "/", "/api/tls":
		default:
			http.NotFound(w, r)
			return
		}
		result, err := reportFor(r)
		if err != nil {
			http.Error(w, "TLS handshake metadata unavailable", http.StatusServiceUnavailable)
			return
		}
		raw, err := json.MarshalIndent(result, "", "  ")
		if err != nil {
			http.Error(w, "Cannot encode report", http.StatusInternalServerError)
			return
		}
		raw = append(raw, '\n')
		if r.URL.Path == "/api/tls" {
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.Write(raw)
			return
		}
		var body bytes.Buffer
		data := pageData{
			Report: result, JSON: string(raw), Version: version,
			// Only our own base64-encoded JSON can enter this URL. A data URL
			// downloads this exact snapshot, without opening a different TLS connection.
			JSONDownload: template.URL("data:application/json;base64," + base64.StdEncoding.EncodeToString(raw)),
		}
		if err := page.Execute(&body, data); err != nil {
			http.Error(w, "Cannot render report", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write(body.Bytes())
	})
}

func reportFor(r *http.Request) (report, error) {
	c, ok := r.Context().Value(captureKey{}).(*capture)
	if !ok || r.TLS == nil || !r.TLS.HandshakeComplete {
		return report{}, errors.New("missing TLS connection")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.hello == nil {
		return report{}, errors.New("missing ClientHello")
	}
	h := c.hello
	result := report{
		SchemaVersion: 1,
		CapturedAt:    c.at.Format(time.RFC3339Nano),
		ServerName:    h.ServerName, HTTPProtocol: r.Proto,
		Negotiated: negotiated{
			Version: protocolFinding(r.TLS.Version), CipherSuite: cipherFinding(r.TLS.CipherSuite),
			KeyExchange: groupFinding(uint16(r.TLS.CurveID)), ALPN: r.TLS.NegotiatedProtocol,
			Resumed: r.TLS.DidResume, HelloRetry: r.TLS.HelloRetryRequest,
		},
		Offered: offered{
			Versions: []finding{}, CipherSuites: []finding{}, Groups: []finding{},
			SignatureSchemes: []finding{}, ALPN: append([]string{}, h.SupportedProtos...),
			Extensions: []finding{}, PointFormats: []finding{},
		},
		Notes: []string{
			"Observed offer on this connection, not an exhaustive test of browser capability. Offered order is preserved; extension order need not indicate preference.",
			"Green identifies recognized post-quantum algorithms or hybrid key exchange. Red identifies classical public-key algorithms; it does not mean the connection is broken today.",
			"TLS 1.3 cipher suites specify symmetric encryption and a hash, not key exchange or authentication. They are neutral, not a post-quantum verdict. AES is not made insecure simply by being symmetric.",
			"Post-quantum key exchange does not imply post-quantum authentication. This service uses ordinary certificate authentication; it does not report a measured handshake signature algorithm.",
			"A TLS-terminating proxy can replace the browser's offer. HTTP/3, ECH negotiation and individual configuration compatibility are not tested. An extension's presence alone does not prove feature support.",
		},
	}
	for _, id := range h.SupportedVersions {
		result.Offered.Versions = append(result.Offered.Versions, protocolFinding(id))
	}
	for _, id := range h.CipherSuites {
		result.Offered.CipherSuites = append(result.Offered.CipherSuites, cipherFinding(id))
	}
	for _, id := range h.SupportedCurves {
		f := groupFinding(uint16(id))
		result.Offered.Groups = append(result.Offered.Groups, f)
		if f.Status == "pq" {
			result.PQGroups++
		}
		if f.Status == "classical" {
			result.ClassicalAlgorithms++
		}
	}
	for _, id := range h.SignatureSchemes {
		f := signatureFinding(uint16(id))
		result.Offered.SignatureSchemes = append(result.Offered.SignatureSchemes, f)
		if f.Status == "classical" {
			result.ClassicalAlgorithms++
		}
	}
	hasVersions := false
	for _, id := range h.Extensions {
		result.Offered.Extensions = append(result.Offered.Extensions, extensionFinding(id))
		if id == 43 {
			hasVersions = true
		}
	}
	for _, id := range h.SupportedPoints {
		name := map[uint8]string{0: "uncompressed", 1: "ansiX962_compressed_prime", 2: "ansiX962_compressed_char2"}[id]
		if name == "" {
			name = "Unknown point format"
		}
		result.Offered.PointFormats = append(result.Offered.PointFormats, makeFinding(uint16(id), name, "neutral", "Encoding", "EC point encoding is not a quantum-security classification."))
	}
	if !hasVersions {
		result.Notes = append(result.Notes, "No supported_versions extension was sent. The version list is extrapolated by Go from the legacy maximum; lower versions are not confirmed offers.")
		for i := range result.Offered.Versions {
			result.Offered.Versions[i].Label = "Inferred from legacy maximum"
		}
	}
	result.Summary = result.Negotiated.KeyExchange
	switch result.Summary.Status {
	case "pq":
		result.Summary.Label = "Post-quantum key exchange negotiated"
		result.Summary.Detail = "This connection selected a recognized post-quantum or hybrid key exchange. Certificate authentication is a separate property."
	case "classical":
		result.Summary.Label = "Classical key exchange negotiated"
		result.Summary.Detail = "This connection selected classical key exchange. A sufficiently capable future quantum computer could break this public-key mechanism."
	default:
		result.Summary.Label = "Key exchange not classified"
		result.Summary.Detail = "This service cannot establish a post-quantum classification for the selected key exchange."
	}
	return result, nil
}

type limitedListener struct {
	net.Listener
	slots chan struct{}
}
type limitedConn struct {
	net.Conn
	once    sync.Once
	release func()
}

func (l *limitedListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		select {
		case l.slots <- struct{}{}:
			return &limitedConn{Conn: c, release: func() { <-l.slots }}, nil
		default:
			c.Close()
		}
	}
}

func (c *limitedConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(c.release)
	return err
}

func env(name, fallback string) string {
	if value := os.Getenv(name); value != "" {
		return value
	}
	return fallback
}

func run() error {
	cert, err := tls.LoadX509KeyPair(env("TLS_CERT_FILE", "/certs/fullchain.pem"), env("TLS_KEY_FILE", "/certs/privkey.pem"))
	if err != nil {
		return fmt.Errorf("load TLS certificate and key: %w", err)
	}
	if cert.Leaf == nil || time.Now().Before(cert.Leaf.NotBefore) || !time.Now().Before(cert.Leaf.NotAfter) {
		return errors.New("TLS certificate is not currently valid")
	}
	server, err := newServer(cert)
	if err != nil {
		return err
	}
	listener, err := net.Listen("tcp", env("LISTEN_ADDR", ":8443"))
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	done := make(chan struct{})
	go func() {
		defer close(done)
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := server.Shutdown(shutdownCtx); err != nil {
			server.Close()
		}
	}()
	log.Printf("TLS Lens %s listening on %s", version, listener.Addr())
	err = server.ServeTLS(&limitedListener{Listener: listener, slots: make(chan struct{}, 256)}, "", "")
	stop()
	<-done
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}
