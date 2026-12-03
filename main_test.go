package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

func testCertificate(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"localhost", "classical.test", "hybrid.test"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, leaf, leaf, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(parsed)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: parsed}, pool
}

func startTestServer(t *testing.T) (string, *x509.CertPool) {
	t.Helper()
	cert, pool := testCertificate(t)
	server, err := newServer(cert)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		done <- server.ServeTLS(&limitedListener{Listener: listener, slots: make(chan struct{}, 256)}, "", "")
	}()
	t.Cleanup(func() { server.Close(); <-done })
	return "https://" + listener.Addr().String(), pool
}

func testClient(t *testing.T, pool *x509.CertPool, name string, groups []tls.CurveID, protocol uint16, h2 bool) *http.Client {
	t.Helper()
	transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: name, CurvePreferences: groups, MinVersion: protocol, MaxVersion: protocol}, ForceAttemptHTTP2: h2}
	t.Cleanup(transport.CloseIdleConnections)
	return &http.Client{Transport: transport, Timeout: 5 * time.Second}
}

func getReport(client *http.Client, url string) (report, *http.Response, error) {
	response, err := client.Get(url + "/api/tls")
	if err != nil {
		return report{}, nil, err
	}
	defer response.Body.Close()
	var result report
	err = json.NewDecoder(response.Body).Decode(&result)
	if response.StatusCode != http.StatusOK {
		return result, response, fmt.Errorf("status %d", response.StatusCode)
	}
	return result, response, err
}

func TestRealTLSReports(t *testing.T) {
	url, pool := startTestServer(t)
	for _, tc := range []struct {
		name    string
		groups  []tls.CurveID
		version uint16
		h2      bool
		status  string
	}{
		{"hybrid-http2", []tls.CurveID{tls.X25519MLKEM768, tls.X25519}, tls.VersionTLS13, true, "pq"},
		{"classical-http1", []tls.CurveID{tls.X25519}, tls.VersionTLS13, false, "classical"},
		{"tls12-http2", []tls.CurveID{tls.CurveP256}, tls.VersionTLS12, true, "classical"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := testClient(t, pool, "localhost", tc.groups, tc.version, tc.h2)
			result, response, err := getReport(client, url)
			if err != nil {
				t.Fatal(err)
			}
			if result.Summary.Status != tc.status || result.Negotiated.KeyExchange.ID != uint16(tc.groups[0]) {
				t.Fatalf("wrong negotiated group: %+v", result.Negotiated)
			}
			if result.Negotiated.Version.ID != tc.version || result.Negotiated.Resumed {
				t.Fatalf("wrong TLS state: %+v", result.Negotiated)
			}
			if result.ServerName != "localhost" || len(result.Offered.Groups) != len(tc.groups) || len(result.Offered.CipherSuites) == 0 || len(result.Offered.SignatureSchemes) == 0 || len(result.Offered.Extensions) == 0 {
				t.Fatalf("incomplete offer: %+v", result.Offered)
			}
			for i, group := range tc.groups {
				if result.Offered.Groups[i].ID != uint16(group) {
					t.Fatal("offered order changed")
				}
			}
			if tc.h2 && (response.ProtoMajor != 2 || result.Negotiated.ALPN != "h2") {
				t.Fatal("HTTP/2 was not exercised")
			}
			for key, expected := range map[string]string{"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer"} {
				if response.Header.Get(key) != expected {
					t.Errorf("missing %s", key)
				}
			}
			if !strings.Contains(response.Header.Get("Content-Security-Policy"), "default-src 'none'") || response.Header.Get("Strict-Transport-Security") == "" {
				t.Fatal("missing security headers")
			}
			page, err := client.Get(url)
			if err != nil {
				t.Fatal(err)
			}
			body, err := io.ReadAll(page.Body)
			page.Body.Close()
			if err != nil || page.StatusCode != 200 || !strings.Contains(string(body), "What the colors mean") {
				t.Fatalf("page failed: %v, status %d", err, page.StatusCode)
			}
			matches := regexp.MustCompile(`href="data:application/json;base64,([A-Za-z0-9+/=]+)"`).FindSubmatch(body)
			if len(matches) != 2 {
				t.Fatal("missing snapshot JSON download")
			}
			raw, err := base64.StdEncoding.DecodeString(string(matches[1]))
			if err != nil {
				t.Fatal(err)
			}
			var snapshot report
			if err := json.Unmarshal(raw, &snapshot); err != nil {
				t.Fatal(err)
			}
			if snapshot.CapturedAt != result.CapturedAt || snapshot.Summary.Status != tc.status {
				t.Fatal("snapshot not bound to page connection")
			}
			if dir := os.Getenv("TLS_LENS_TEST_ARTIFACTS"); dir != "" {
				if err := os.WriteFile(dir+"/"+tc.name+".html", body, 0600); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(dir+"/"+tc.name+".json", raw, 0600); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}

func TestConcurrentConnectionIsolation(t *testing.T) {
	url, pool := startTestServer(t)
	var wg sync.WaitGroup
	for i := 0; i < 12; i++ {
		name, groups, status := "hybrid.test", []tls.CurveID{tls.X25519MLKEM768}, "pq"
		if i%2 != 0 {
			name, groups, status = "classical.test", []tls.CurveID{tls.X25519}, "classical"
		}
		client := testClient(t, pool, name, groups, tls.VersionTLS13, true)
		wg.Go(func() {
			for j := 0; j < 3; j++ {
				r, _, err := getReport(client, url)
				if err != nil {
					t.Error(err)
					return
				}
				if r.ServerName != name || r.Summary.Status != status || len(r.Offered.Groups) != 1 {
					t.Errorf("connection data mixed: %+v", r)
					return
				}
			}
		})
	}
	wg.Wait()
}

func TestRejectsObsoleteTLSAndWeakCiphers(t *testing.T) {
	url, pool := startTestServer(t)
	address := strings.TrimPrefix(url, "https://")
	for _, config := range []*tls.Config{
		{RootCAs: pool, ServerName: "localhost", MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS11},
		{RootCAs: pool, ServerName: "localhost", MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12, CipherSuites: []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA}},
	} {
		conn, err := tls.DialWithDialer(&net.Dialer{Timeout: time.Second}, "tcp", address, config)
		if err == nil {
			conn.Close()
			t.Fatal("accepted an obsolete or weak configuration")
		}
	}
}

func TestEscapingAndFailClosed(t *testing.T) {
	cert, _ := testCertificate(t)
	server, err := newServer(cert)
	if err != nil {
		t.Fatal(err)
	}
	attack := `<script>alert("x")</script>`
	request := httptest.NewRequest("GET", "https://localhost/", nil)
	request.TLS = &tls.ConnectionState{HandshakeComplete: true, Version: tls.VersionTLS13, CurveID: tls.X25519, CipherSuite: tls.TLS_AES_128_GCM_SHA256}
	request = request.WithContext(context.WithValue(request.Context(), captureKey{}, &capture{at: time.Now(), hello: &tls.ClientHelloInfo{ServerName: attack, SupportedProtos: []string{attack}, SupportedVersions: []uint16{tls.VersionTLS12}}}))
	response := httptest.NewRecorder()
	server.Handler.ServeHTTP(response, request)
	if response.Code != 200 || strings.Contains(response.Body.String(), "<script>") || !strings.Contains(response.Body.String(), "&lt;script&gt;") {
		t.Fatal("untrusted offer was not safely escaped")
	}
	for _, tc := range []struct {
		method, path, body string
		expected           int
	}{
		{"GET", "/api/tls", "", 503}, {"POST", "/", "", 405}, {"GET", "/", "body", 413}, {"GET", "/missing", "", 404},
	} {
		r := httptest.NewRequest(tc.method, "https://localhost"+tc.path, strings.NewReader(tc.body))
		w := httptest.NewRecorder()
		server.Handler.ServeHTTP(w, r)
		if w.Code != tc.expected {
			t.Errorf("%s %s: got %d, want %d", tc.method, tc.path, w.Code, tc.expected)
		}
	}
	if _, err := captureHello(&tls.ClientHelloInfo{}); err == nil {
		t.Fatal("accepted capture without connection context")
	}
}

func TestClassificationBoundaries(t *testing.T) {
	for _, tc := range []struct {
		f      finding
		status string
	}{
		{groupFinding(4588), "pq"}, {groupFinding(4587), "pq"}, {groupFinding(4589), "pq"},
		{groupFinding(29), "classical"}, {signatureFinding(0x0807), "classical"}, {signatureFinding(0x0904), "pq"},
		{groupFinding(25497), "unknown"}, {groupFinding(0x9999), "unknown"}, {groupFinding(0x1a1a), "neutral"},
		{cipherFinding(tls.TLS_AES_256_GCM_SHA384), "neutral"}, {cipherFinding(tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384), "classical"},
		{cipherFinding(0x00ff), "neutral"}, {protocolFinding(tls.VersionTLS13), "neutral"}, {extensionFinding(0xfe0d), "neutral"},
	} {
		if tc.f.Status != tc.status {
			t.Errorf("%s: got %s, want %s", tc.f.Name, tc.f.Status, tc.status)
		}
	}
	for _, id := range []uint16{0x0a0a, 0xfafa} {
		if !isGREASE(id) {
			t.Fatal("missed GREASE")
		}
	}
	if isGREASE(0x1a2a) {
		t.Fatal("classified unequal bytes as GREASE")
	}
}

func TestCertificateStartupFailsClosed(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("TLS_CERT_FILE", dir+"/missing.pem")
	t.Setenv("TLS_KEY_FILE", dir+"/key.pem")
	if err := run(); err == nil {
		t.Fatal("started without certificates")
	}
	cert, _ := testCertificate(t)
	if err := os.WriteFile(dir+"/cert.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]}), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TLS_CERT_FILE", dir+"/cert.pem")
	if err := run(); err == nil {
		t.Fatal("started without a private key")
	}
}

func TestOversizedOffersAreRejected(t *testing.T) {
	for _, hello := range []*tls.ClientHelloInfo{
		{CipherSuites: make([]uint16, 129)},
		{CipherSuites: make([]uint16, 128), Extensions: make([]uint16, 128), SupportedVersions: []uint16{tls.VersionTLS13}},
		{SupportedProtos: []string{strings.Repeat("x", 2049)}},
	} {
		if err := validateHello(hello); err == nil {
			t.Fatal("accepted an offer that exceeds the reporting resource limits")
		}
	}
	if err := validateHello(&tls.ClientHelloInfo{CipherSuites: []uint16{tls.TLS_AES_128_GCM_SHA256}, SupportedCurves: []tls.CurveID{tls.X25519MLKEM768, tls.X25519}, SupportedProtos: []string{"h2", "http/1.1"}}); err != nil {
		t.Fatal(err)
	}
}
