package main

import (
	"crypto/tls"
	"fmt"
	"strings"
)

// IDs checked against IANA TLS registries on 2026-12-03. Unknown values remain
// unclassified; GREASE and obsolete experimental PQ groups are never green.
func makeFinding(id uint16, name, status, label, detail string) finding {
	return finding{ID: id, Code: fmt.Sprintf("0x%04X", id), Name: name, Status: status, Label: label, Detail: detail}
}

func isGREASE(id uint16) bool { return id&0x0f0f == 0x0a0a && byte(id) == byte(id>>8) }

func unknownFinding(id uint16, kind string) finding {
	if isGREASE(id) {
		return makeFinding(id, "GREASE", "neutral", "Compatibility placeholder", "Reserved test value; not an offered usable cryptographic algorithm.")
	}
	return makeFinding(id, "Unknown "+kind, "unknown", "Unclassified", "The identifier is preserved, but this version has no verified classification for it.")
}

func protocolFinding(id uint16) finding {
	switch id {
	case tls.VersionTLS13, tls.VersionTLS12:
		return makeFinding(id, tls.VersionName(id), "neutral", "Protocol version", "A TLS version alone does not establish post-quantum protection.")
	case tls.VersionTLS10, tls.VersionTLS11, 0x0300:
		return makeFinding(id, tls.VersionName(id), "neutral", "Obsolete protocol", "This server does not negotiate this obsolete TLS/SSL version.")
	default:
		return unknownFinding(id, "version")
	}
}

func cipherFinding(id uint16) finding {
	if isGREASE(id) {
		return unknownFinding(id, "cipher suite")
	}
	if id == 0x00ff || id == 0x5600 {
		name := "TLS_EMPTY_RENEGOTIATION_INFO_SCSV"
		if id == 0x5600 {
			name = "TLS_FALLBACK_SCSV"
		}
		return makeFinding(id, name, "neutral", "Signaling value", "Signals protocol behavior; not a usable cipher suite.")
	}
	modern := map[uint16]string{
		0x1301: "TLS_AES_128_GCM_SHA256", 0x1302: "TLS_AES_256_GCM_SHA384",
		0x1303: "TLS_CHACHA20_POLY1305_SHA256", 0x1304: "TLS_AES_128_CCM_SHA256",
		0x1305: "TLS_AES_128_CCM_8_SHA256",
	}
	if name, ok := modern[id]; ok {
		return makeFinding(id, name, "neutral", "Symmetric encryption + hash", "TLS 1.3 negotiates key exchange and authentication separately. This suite is compatible with classical or post-quantum key exchange; check the selected group.")
	}
	name := tls.CipherSuiteName(id)
	if strings.HasPrefix(name, "0x") {
		return unknownFinding(id, "cipher suite")
	}
	return makeFinding(id, name, "classical", "Classical public-key suite", "This pre-TLS 1.3 suite uses classical public-key key exchange and/or authentication. Red describes that component, not a weakness in AES or ChaCha20.")
}

func groupFinding(id uint16) finding {
	if name, ok := map[uint16]string{
		4587: "SecP256r1MLKEM768", 4588: "X25519MLKEM768", 4589: "SecP384r1MLKEM1024",
	}[id]; ok {
		return makeFinding(id, name, "pq", "Hybrid post-quantum", "Combines classical ECDH with standardized ML-KEM for key establishment. This does not establish post-quantum certificate authentication.")
	}
	if name, ok := map[uint16]string{512: "MLKEM512", 513: "MLKEM768", 514: "MLKEM1024"}[id]; ok {
		return makeFinding(id, name, "pq", "Post-quantum KEM", "Recognized ML-KEM key establishment based on NIST FIPS 203. This is an algorithm classification, not certification of the complete TLS configuration.")
	}
	if name, ok := map[uint16]string{
		25497: "X25519Kyber768Draft00", 25498: "SecP256r1Kyber768Draft00",
	}[id]; ok {
		return makeFinding(id, name, "unknown", "Obsolete PQ experiment", "This obsolete pre-standard Kyber experiment is not treated as a current post-quantum recommendation.")
	}
	if name, ok := map[uint16]string{
		4585: "SecP256r1MLKEM512", 4586: "MLKEM512X25519", 4590: "curveSM2MLKEM768", 4591: "MLKEM1024X448",
	}[id]; ok {
		return makeFinding(id, name, "unknown", "PQ draft; not rated", "Registered draft hybrid mechanism; this MVP does not rate it as an established configuration.")
	}
	classical := map[uint16]string{
		1: "sect163k1", 2: "sect163r1", 3: "sect163r2", 4: "sect193r1", 5: "sect193r2",
		6: "sect233k1", 7: "sect233r1", 8: "sect239k1", 9: "sect283k1", 10: "sect283r1",
		11: "sect409k1", 12: "sect409r1", 13: "sect571k1", 14: "sect571r1",
		15: "secp160k1", 16: "secp160r1", 17: "secp160r2", 18: "secp192k1",
		19: "secp192r1", 20: "secp224k1", 21: "secp224r1", 22: "secp256k1",
		23: "secp256r1 (P-256)", 24: "secp384r1 (P-384)", 25: "secp521r1 (P-521)",
		26: "brainpoolP256r1", 27: "brainpoolP384r1", 28: "brainpoolP512r1", 29: "X25519", 30: "X448",
		31: "brainpoolP256r1tls13", 32: "brainpoolP384r1tls13", 33: "brainpoolP512r1tls13", 41: "curveSM2",
		256: "ffdhe2048", 257: "ffdhe3072", 258: "ffdhe4096", 259: "ffdhe6144", 260: "ffdhe8192",
	}
	if name, ok := classical[id]; ok {
		return makeFinding(id, name, "classical", "Classical key exchange", "Classical Diffie-Hellman or elliptic-curve key establishment is vulnerable to a sufficiently capable future quantum computer. An offer does not mean it was selected.")
	}
	return unknownFinding(id, "group")
}

func signatureFinding(id uint16) finding {
	if name, ok := map[uint16]string{0x0904: "mldsa44", 0x0905: "mldsa65", 0x0906: "mldsa87"}[id]; ok {
		return makeFinding(id, name, "pq", "Post-quantum signature", "Recognized ML-DSA signature algorithm based on NIST FIPS 204. An offered signature scheme is not proof it authenticated this connection.")
	}
	classical := map[uint16]string{
		0x0201: "rsa_pkcs1_sha1", 0x0202: "dsa_sha1", 0x0203: "ecdsa_sha1",
		0x0401: "rsa_pkcs1_sha256", 0x0402: "dsa_sha256", 0x0403: "ecdsa_secp256r1_sha256",
		0x0501: "rsa_pkcs1_sha384", 0x0502: "dsa_sha384", 0x0503: "ecdsa_secp384r1_sha384",
		0x0601: "rsa_pkcs1_sha512", 0x0602: "dsa_sha512", 0x0603: "ecdsa_secp521r1_sha512",
		0x0708: "sm2sig_sm3", 0x0804: "rsa_pss_rsae_sha256", 0x0805: "rsa_pss_rsae_sha384",
		0x0806: "rsa_pss_rsae_sha512", 0x0807: "ed25519", 0x0808: "ed448",
		0x0809: "rsa_pss_pss_sha256", 0x080a: "rsa_pss_pss_sha384", 0x080b: "rsa_pss_pss_sha512",
		0x081a: "ecdsa_brainpoolP256r1tls13_sha256", 0x081b: "ecdsa_brainpoolP384r1tls13_sha384",
		0x081c: "ecdsa_brainpoolP512r1tls13_sha512",
	}
	if name, ok := classical[id]; ok {
		return makeFinding(id, name, "classical", "Classical signature", "Classical RSA, DSA or elliptic-curve authentication is not resistant to a sufficiently capable future quantum computer.")
	}
	return unknownFinding(id, "signature scheme")
}

func extensionFinding(id uint16) finding {
	names := map[uint16]string{
		0: "server_name", 1: "max_fragment_length", 5: "status_request", 10: "supported_groups",
		11: "ec_point_formats", 13: "signature_algorithms", 16: "application_layer_protocol_negotiation",
		18: "signed_certificate_timestamp", 21: "padding", 22: "encrypt_then_mac", 23: "extended_master_secret",
		27: "compress_certificate", 28: "record_size_limit", 34: "delegated_credentials", 35: "session_ticket",
		41: "pre_shared_key", 42: "early_data", 43: "supported_versions", 44: "cookie",
		45: "psk_key_exchange_modes", 47: "certificate_authorities", 49: "post_handshake_auth",
		50: "signature_algorithms_cert", 51: "key_share", 57: "quic_transport_parameters",
		0x4469: "application_settings (old code point)", 0x44cd: "application_settings",
		0xfe0d: "encrypted_client_hello", 0xff01: "renegotiation_info",
	}
	if name, ok := names[id]; ok {
		return makeFinding(id, name, "neutral", "Extension offered", "Presence only; extension payloads and successful feature negotiation are not measured here. ECH offers can be GREASE.")
	}
	return unknownFinding(id, "extension")
}
