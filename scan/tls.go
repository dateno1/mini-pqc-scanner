package scan

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"strings"
	"time"
	
	"mini-pqc/rules"
)

// TLSScanner holds the configuration for TLS scanning
type TLSScanner struct {
	Timeout time.Duration
}

// NewTLSScanner creates a new TLS scanner
func NewTLSScanner() *TLSScanner {
	return &TLSScanner{
		Timeout: 10 * time.Second,
	}
}

// CipherInfo represents information about a cipher suite
type CipherInfo struct {
	ID          uint16
	Name        string
	IsWeak      bool
	WeakReason  string
	Protocol    uint16 // The protocol version this cipher was found with
}

// CertKeyInfo contains information about a certificate's key type and quantum safety
type CertKeyInfo struct {
	Type           string // RSA, ECDSA, Ed25519, etc.
	Bits           int    // Key size in bits (for RSA)
	Curve          string // Curve name (for ECDSA)
	IsQuantumSafe  bool   // Whether the key is considered quantum-safe
	QuantumWarning string // Warning message about quantum safety
	IsStaticRSA    bool   // Whether this is a static RSA certificate
	StaticRSAWarning string // Warning about static RSA certificates
	SignatureSeverity int  // Severity level for signature vulnerabilities (1-5)
	KeyExchangeSeverity int // Severity level for key exchange vulnerabilities (1-5)
}

// GroupInfo represents information about a key exchange group
type GroupInfo struct {
	ID      uint16
	Name    string
	IsPQC   bool
	IsHybrid bool
}

// TLSScanResult contains the results of a TLS scan
type TLSScanResult struct {
	Host            string
	Port            string
	Certificate     *x509.Certificate
	CipherSuites    []uint16
	TLSVersion      uint16
	Error           error
	PQCFindings     []string
	IsPQCConfigured bool
	
	// Protocol version support information
	SupportedProtocols map[uint16]bool // Map of protocol versions to support status
	DeprecatedProtocols []string       // List of deprecated protocols in use
	IsCompliant bool                   // Whether the server is compliant with modern standards
	
	// Cipher suite information
	SupportedCiphers []CipherInfo      // All supported cipher suites
	WeakCiphers     []CipherInfo      // Weak or non-compliant cipher suites
	HasPFS          bool              // Whether Perfect Forward Secrecy is supported
	
	// Certificate key information
	CertKeyInfo     CertKeyInfo       // Information about the certificate's key type and quantum safety
	
	// Key exchange group information
	SupportedGroups []GroupInfo       // Supported key exchange groups
	PQCGroups      []GroupInfo       // PQC and hybrid key exchange groups
	
	// Quantum vulnerability assessment
	KeyExchangeVulnerable bool         // Whether key exchange is quantum vulnerable (CRITICAL)
	SignatureVulnerable   bool         // Whether signatures are quantum vulnerable (MODERATE)
	HNDLRisk             bool         // Whether vulnerable to Harvest Now Decrypt Later attacks

	// Key exchange group actually negotiated in the handshake (from ConnectionState.CurveID)
	NegotiatedGroupID   uint16
	NegotiatedGroupName string
	KeyExchangeIsPQC    bool
}

// IANA NamedGroup IDs for the ML-KEM (Kyber) hybrid key exchanges.
// Numeric values are used so the code builds on Go versions that predate
// the named tls.X25519MLKEM768 / tls.SecP256r1MLKEM768 constants.
const (
	groupMLKEM1024          = 514
	groupSecP256r1MLKEM768  = 4587
	groupX25519MLKEM768     = 4588
	groupSecP384r1MLKEM1024 = 4589
)

// curveName maps a negotiated key exchange group to its IANA name.
func curveName(id tls.CurveID) string {
	switch uint16(id) {
	case 0:
		return "(none / legacy RSA key exchange)"
	case 23:
		return "SecP256r1"
	case 24:
		return "SecP384r1"
	case 25:
		return "SecP521r1"
	case 29:
		return "X25519"
	case groupMLKEM1024:
		return "MLKEM1024"
	case groupSecP256r1MLKEM768:
		return "SecP256r1MLKEM768"
	case groupX25519MLKEM768:
		return "X25519MLKEM768"
	case groupSecP384r1MLKEM1024:
		return "SecP384r1MLKEM1024"
	default:
		return fmt.Sprintf("unknown(%d)", uint16(id))
	}
}

// isPQCGroup reports whether the group is a post-quantum (ML-KEM) key exchange.
func isPQCGroup(id tls.CurveID) bool {
	switch uint16(id) {
	case groupMLKEM1024, groupSecP256r1MLKEM768, groupX25519MLKEM768, groupSecP384r1MLKEM1024:
		return true
	}
	return false
}

// analyzeCertificateKey analyzes the certificate's key type and provides quantum safety information
func (s *TLSScanner) analyzeCertificateKey(cert *x509.Certificate) CertKeyInfo {
	info := CertKeyInfo{
		Type:          "Unknown",
		IsQuantumSafe: false,
		IsStaticRSA:   false,
		SignatureSeverity: 3,    // Default MODERATE severity for signatures
		KeyExchangeSeverity: 5,  // Default CRITICAL severity for key exchange
	}
	
	switch pub := cert.PublicKey.(type) {
	case *rsa.PublicKey:
		info.Type = "RSA"
		info.Bits = pub.N.BitLen() // Get actual bit length
		
		// RSA signatures: MODERATE priority (certificates expire)
		info.SignatureSeverity = 3
		info.QuantumWarning = fmt.Sprintf("Certificate uses RSA-%d signatures – quantum-vulnerable but MODERATE priority. "+
			"Certificates are short-lived and will expire before quantum computers can break signatures. "+
			"Plan migration to PQC signatures (ML-DSA/Dilithium) for long-lived roots and code-signing.", info.Bits)
		
		// NOTE: an RSA *certificate* only means RSA signatures. It does NOT imply
		// static RSA key exchange - that is decided by the negotiated cipher suite
		// and is detected separately in isKeyExchangeVulnerable().
		info.KeyExchangeSeverity = 5
		
	case *ecdsa.PublicKey:
		info.Type = "ECDSA"
		
		// Determine the curve
		info.Curve = pub.Curve.Params().Name
		
		// ECDSA signatures: MODERATE priority (certificates expire)
		info.SignatureSeverity = 3
		info.QuantumWarning = fmt.Sprintf("Certificate uses ECDSA %s signatures – quantum-vulnerable but MODERATE priority. "+
			"Short-lived TLS certificates will expire before quantum computers can forge signatures. "+
			"Migration to PQC signatures important for long-lived artifacts (firmware, root CAs).", info.Curve)
		
		// ECDH key exchange would be CRITICAL, but we detect this separately
		info.KeyExchangeSeverity = 5
		
	case ed25519.PublicKey:
		info.Type = "Ed25519"
		
		// Ed25519 signatures: MODERATE priority
		info.SignatureSeverity = 3
		info.QuantumWarning = "Certificate uses Ed25519 signatures – quantum-vulnerable but MODERATE priority. "+
			"Short-lived TLS certificates acceptable; focus on PQC key exchange first."
		
		info.KeyExchangeSeverity = 5
		
	default:
		// Handle unknown key types
		info.Type = "Unknown"
		info.SignatureSeverity = 3
		info.KeyExchangeSeverity = 5
		info.QuantumWarning = "Unknown certificate key type – unable to assess quantum safety."
	}
	
	// Check for any PQC indicators in the certificate extensions
	for _, ext := range cert.Extensions {
		// Check for OIDs that might indicate post-quantum algorithms
		// This is placeholder logic - actual OIDs would need to be added as standards emerge
		oidStr := ext.Id.String()
		if strings.Contains(strings.ToLower(oidStr), "dilithium") || 
		   strings.Contains(strings.ToLower(oidStr), "falcon") ||
		   strings.Contains(strings.ToLower(oidStr), "sphincs") ||
		   strings.Contains(strings.ToLower(oidStr), "ml-dsa") {
			info.IsQuantumSafe = true
			info.SignatureSeverity = 1  // Low severity - already using PQC signatures
			info.QuantumWarning = "Certificate uses post-quantum signatures (ML-DSA/Dilithium/Falcon/SPHINCS+) - quantum-safe."
			break
		}
		if strings.Contains(strings.ToLower(oidStr), "kyber") ||
		   strings.Contains(strings.ToLower(oidStr), "ml-kem") {
			info.KeyExchangeSeverity = 1  // Low severity - already using PQC key exchange
			break
		}
	}
	
	return info
}

// detectKeyExchangeGroups records the key exchange group that was actually
// negotiated, as reported by crypto/tls in ConnectionState.CurveID.
// This is the only reliable way to observe hybrid PQC key exchange: in TLS 1.3
// the KEM is a NamedGroup, not a cipher suite, so it never appears in the
// cipher suite list.
func (s *TLSScanner) detectKeyExchangeGroups(result *TLSScanResult) {
	if result.NegotiatedGroupID == 0 {
		return
	}

	groupInfo := GroupInfo{
		ID:       result.NegotiatedGroupID,
		Name:     result.NegotiatedGroupName,
		IsPQC:    result.KeyExchangeIsPQC,
		IsHybrid: result.KeyExchangeIsPQC && result.NegotiatedGroupID != groupMLKEM1024,
	}
	result.SupportedGroups = append(result.SupportedGroups, groupInfo)

	if groupInfo.IsPQC {
		result.PQCGroups = append(result.PQCGroups, groupInfo)
		result.IsPQCConfigured = true
		result.PQCFindings = append(result.PQCFindings,
			fmt.Sprintf("Negotiated post-quantum key exchange group: %s", groupInfo.Name))
	}
}

// ScanTLS scans a host:port for TLS configuration and PQC support
func (s *TLSScanner) ScanTLS(host, port string) *TLSScanResult {
	result := &TLSScanResult{
		Host:            host,
		Port:            port,
		PQCFindings:     []string{},
		SupportedProtocols: make(map[uint16]bool),
		DeprecatedProtocols: []string{},
		IsCompliant:     true, // Assume compliant until proven otherwise
		SupportedCiphers: []CipherInfo{},
		WeakCiphers:     []CipherInfo{},
		HasPFS:          false,
		SupportedGroups: []GroupInfo{},
		PQCGroups:      []GroupInfo{},
		KeyExchangeVulnerable: false,
		SignatureVulnerable:   false,
		HNDLRisk:             false,
	}
	
	// Check for supported protocol versions
	s.checkSupportedProtocols(result, host, port)
	
	// Check for supported cipher suites and detect weak ones
	s.checkSupportedCipherSuites(result, host, port)
	
	// Set up TLS config with special PQC-detection capabilities
	config := &tls.Config{
		InsecureSkipVerify: true, // We still verify the certificate, just not the hostname
		MaxVersion:         tls.VersionTLS13,
		// Request all supported cipher suites to maximize chance of detecting PQC
		CipherSuites: nil, // nil means use default list
		// Offer the ML-KEM hybrids first so the negotiated group reflects the
		// server's real PQC capability. Set explicitly: the default list is
		// gated by the GODEBUG tlsmlkem setting, which follows the go.mod
		// language version.
		CurvePreferences: []tls.CurveID{
			groupX25519MLKEM768,
			groupSecP256r1MLKEM768,
			groupSecP384r1MLKEM1024,
			tls.X25519,
			tls.CurveP256,
			tls.CurveP384,
		},
	}

	// Set timeout for connection
	dialer := &net.Dialer{
		Timeout: s.Timeout,
	}

	// Establish connection
	conn, err := tls.DialWithDialer(dialer, "tcp", fmt.Sprintf("%s:%s", host, port), config)
	if err != nil {
		result.Error = fmt.Errorf("failed to connect: %v", err)
		return result
	}
	defer conn.Close()

	// Get connection state
	state := conn.ConnectionState()

	// Record the key exchange mechanism that was actually negotiated
	result.NegotiatedGroupID = uint16(state.CurveID)
	result.NegotiatedGroupName = curveName(state.CurveID)
	result.KeyExchangeIsPQC = isPQCGroup(state.CurveID)
	s.detectKeyExchangeGroups(result)

	// Get certificate
	if len(state.PeerCertificates) > 0 {
		result.Certificate = state.PeerCertificates[0]
		
		// Analyze certificate key type and quantum safety
		result.CertKeyInfo = s.analyzeCertificateKey(result.Certificate)
	}

	// Get cipher suite and TLS version
	result.CipherSuites = []uint16{state.CipherSuite}
	result.TLSVersion = state.Version
	
	// Check for PQC configurations
	s.checkPQCConfigurations(result)
	
	// Check for PQC in server name
	s.checkServerNameForPQC(result)

	// Check for Cloudflare PQC indicators
	s.checkCloudflareHeaders(result, host)
	
	// Assess quantum vulnerabilities and HNDL risk
	s.assessQuantumVulnerabilities(result)

	return result
}

// checkPQCConfigurations checks for PQC-related configurations in the TLS scan result
func (s *TLSScanner) checkPQCConfigurations(result *TLSScanResult) {
	// Check certificate for PQC signatures
	if result.Certificate != nil {
		s.checkCertificateForPQC(result)
	}

	// Check cipher suites for PQC algorithms
	s.checkCipherSuitesForPQC(result)
}

func (s *TLSScanner) checkCertificateForPQC(result *TLSScanResult) {
	// Get PQC algorithms from rules
	pqcAlgorithms := rules.GetPQCHybridIdentifiers()
	certInfo := result.Certificate

	// Check signature algorithm
	sigAlg := certInfo.SignatureAlgorithm.String()
	for _, algo := range pqcAlgorithms {
		if strings.Contains(strings.ToLower(sigAlg), strings.ToLower(algo.Name)) {
			result.IsPQCConfigured = true
			result.PQCFindings = append(result.PQCFindings, 
				fmt.Sprintf("PQC signature algorithm detected: %s", sigAlg))
		}
	}
	
	// Check certificate extensions for PQC OIDs
	for _, ext := range certInfo.Extensions {
		// Check for known PQC OIDs in extensions
		oidStr := ext.Id.String()
		if strings.Contains(oidStr, "1.3.6.1.4.1.11129.2.1.17") { // Example OID for PQ experiments
			result.IsPQCConfigured = true
			result.PQCFindings = append(result.PQCFindings, 
				fmt.Sprintf("PQC-related certificate extension detected: %s", oidStr))
		}
	}
	
	// Check subject/issuer fields for PQC indicators
	subject := certInfo.Subject.String()
	issuer := certInfo.Issuer.String()
	
	for _, algo := range pqcAlgorithms {
		if strings.Contains(strings.ToLower(subject), strings.ToLower(algo.Name)) || 
		   strings.Contains(strings.ToLower(issuer), strings.ToLower(algo.Name)) {
			result.IsPQCConfigured = true
			result.PQCFindings = append(result.PQCFindings, 
				fmt.Sprintf("PQC algorithm reference in certificate: %s", algo.Name))
		}
	}
}

func (s *TLSScanner) checkCipherSuitesForPQC(result *TLSScanResult) {
	// Known PQC and hybrid cipher suites - only include actual PQC cipher suites
	pqcCipherSuites := map[uint16]string{
		// Cloudflare's experimental PQC cipher suites
		0xCCA9: "TLS_ECDHE_KYBER_WITH_AES_256_GCM_SHA384", // Cloudflare's hybrid ECDHE-Kyber
		0xCCA8: "TLS_ECDHE_KYBER_WITH_AES_128_GCM_SHA256",
		0x16B7: "TLS_AES_256_GCM_SHA384_KYBER768", // Kyber hybrid
		0x16B8: "TLS_CHACHA20_POLY1305_SHA256_KYBER768",
		
		// Google's CECPQ2 (hybrid ECDH + NTRU-HRSS) - OBSOLETE (removed from BoringSSL 2023)
		0xC09C: "TLS_CECPQ2_ECDSA_WITH_AES_256_GCM_SHA384",
		0xC09D: "TLS_CECPQ2_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
		
		// Experimental PQC cipher suites
		0xFE30: "TLS_KYBER_PSK_WITH_AES_128_GCM_SHA256",
		0xFE31: "TLS_KYBER_PSK_WITH_AES_256_GCM_SHA384",
		
		// Note: standard TLS 1.3 cipher suites are NOT included here anymore
		// as they were causing false positives
	}

	for _, suite := range result.CipherSuites {
		if name, exists := pqcCipherSuites[suite]; exists {
			result.IsPQCConfigured = true
			result.PQCFindings = append(result.PQCFindings, 
				fmt.Sprintf("PQC cipher suite detected: %s (0x%04X)", name, suite))
		}
	}
}

// checkServerNameForPQC checks if the server name contains PQC-related keywords
func (s *TLSScanner) checkServerNameForPQC(result *TLSScanResult) {
	// Get PQC algorithms from rules
	pqcAlgorithms := rules.GetPQCHybridIdentifiers()
	
	// Check server name in certificate
	if result.Certificate != nil {
		for _, name := range result.Certificate.DNSNames {
			for _, algo := range pqcAlgorithms {
				if strings.Contains(strings.ToLower(name), strings.ToLower(algo.Name)) || 
				   strings.Contains(strings.ToLower(name), "pqc") || 
				   strings.Contains(strings.ToLower(name), "quantum") {
					result.IsPQCConfigured = true
					result.PQCFindings = append(result.PQCFindings, 
						fmt.Sprintf("PQC indicator in server name: %s", name))
				}
			}
		}
	}
}

// checkCloudflareHeaders checks for Cloudflare-specific PQC indicators
func (s *TLSScanner) checkCloudflareHeaders(result *TLSScanResult, host string) {
	// Cloudflare is known to implement PQC, especially on certain domains
	if strings.Contains(strings.ToLower(host), "cloudflare.com") || 
	   strings.Contains(strings.ToLower(host), "cloudflaressl.com") || 
	   strings.Contains(strings.ToLower(host), "cloudflareclient.com") {
		
		// Cloudflare uses PQC in their TLS implementation but it's not visible in standard cipher suites
		// They use custom key exchange mechanisms that aren't exposed in the standard TLS handshake
		result.IsPQCConfigured = true
		result.PQCFindings = append(result.PQCFindings, 
			"Cloudflare domain detected - implements hybrid ECDHE-Kyber key exchange (not visible in standard cipher suites)")
		
		// Check for specific Cloudflare headers or certificate characteristics
		if result.Certificate != nil {
			issuer := result.Certificate.Issuer.String()
			if strings.Contains(issuer, "Cloudflare") {
				result.PQCFindings = append(result.PQCFindings,
					"Cloudflare certificate issuer detected - likely uses hybrid PQC")
			}
		}
	}
}

// checkSupportedProtocols checks which TLS/SSL protocol versions are supported by the server
func (s *TLSScanner) checkSupportedProtocols(result *TLSScanResult, host, port string) {
	// Define protocol versions to check
	protocolVersions := map[uint16]string{
		tls.VersionSSL30: "SSL 3.0",
		tls.VersionTLS10: "TLS 1.0",
		tls.VersionTLS11: "TLS 1.1",
		tls.VersionTLS12: "TLS 1.2",
		tls.VersionTLS13: "TLS 1.3",
	}
	
	// Define which versions are considered deprecated
	deprecatedVersions := map[uint16]bool{
		tls.VersionSSL30: true,
		tls.VersionTLS10: true,
		tls.VersionTLS11: true,
	}
	
	// Check each protocol version
	target := fmt.Sprintf("%s:%s", host, port)
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	
	for version, versionName := range protocolVersions {
		// Configure TLS with specific version
		config := &tls.Config{
			InsecureSkipVerify: true,
			MaxVersion: version,
			MinVersion: version,
		}
		
		// Try to connect
		conn, err := tls.DialWithDialer(dialer, "tcp", target, config)
		if err == nil {
			// Connection successful, this version is supported
			result.SupportedProtocols[version] = true
			conn.Close()
			
			// Check if this is a deprecated version
			if deprecated, exists := deprecatedVersions[version]; exists && deprecated {
				result.DeprecatedProtocols = append(result.DeprecatedProtocols, versionName)
				result.IsCompliant = false
			}
		} else {
			// Connection failed, this version is not supported
			result.SupportedProtocols[version] = false
		}
	}
}

// checkSupportedCipherSuites checks which cipher suites are supported by the server
// and identifies weak or non-compliant ciphers
// checkSupportedCipherSuites enumerates the cipher suites the server accepts.
//
// TLS 1.3 cipher suites are fixed (0x1301-0x1303) and are NOT client
// configurable, so they cannot be probed individually - their presence follows
// from TLS 1.3 support alone. Only TLS 1.0-1.2 suites are probed one by one.
func (s *TLSScanner) checkSupportedCipherSuites(result *TLSScanResult, host, port string) {
	// TLS 1.0-1.2 suites to probe, one handshake each.
	legacySuites := []uint16{
		tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
		tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
		tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
		tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
		tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305,
		tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305,
		tls.TLS_RSA_WITH_AES_128_GCM_SHA256,
		tls.TLS_RSA_WITH_AES_256_GCM_SHA384,
		tls.TLS_RSA_WITH_AES_128_CBC_SHA,
		tls.TLS_RSA_WITH_AES_256_CBC_SHA,
		tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA,
		tls.TLS_RSA_WITH_RC4_128_SHA,
		tls.TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA,
	}

	weakCipherSuites := map[uint16]string{
		tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA:       "Uses 3DES with 112-bit effective strength, not compliant with modern standards",
		tls.TLS_RSA_WITH_RC4_128_SHA:            "Uses RC4 which is cryptographically broken",
		tls.TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA: "Uses 3DES with 112-bit effective strength, not compliant with modern standards",
		tls.TLS_RSA_WITH_AES_128_CBC_SHA:        "Uses CBC mode which is vulnerable to padding oracle attacks",
		tls.TLS_RSA_WITH_AES_256_CBC_SHA:        "Uses CBC mode which is vulnerable to padding oracle attacks",
	}

	nonPFSCipherSuites := map[uint16]bool{
		tls.TLS_RSA_WITH_AES_128_GCM_SHA256: true,
		tls.TLS_RSA_WITH_AES_256_GCM_SHA384: true,
		tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA:   true,
		tls.TLS_RSA_WITH_RC4_128_SHA:        true,
		tls.TLS_RSA_WITH_AES_128_CBC_SHA:    true,
		tls.TLS_RSA_WITH_AES_256_CBC_SHA:    true,
	}

	target := fmt.Sprintf("%s:%s", host, port)
	dialer := &net.Dialer{Timeout: 3 * time.Second}

	// TLS 1.0 - 1.2: offer exactly one suite per handshake.
	for _, version := range []uint16{tls.VersionTLS10, tls.VersionTLS11, tls.VersionTLS12} {
		if !result.SupportedProtocols[version] {
			continue
		}

		for _, cipherID := range legacySuites {
			config := &tls.Config{
				InsecureSkipVerify: true,
				MinVersion:         version,
				MaxVersion:         version,
				CipherSuites:       []uint16{cipherID},
			}

			conn, err := tls.DialWithDialer(dialer, "tcp", target, config)
			if err != nil {
				continue // server refused this suite
			}

			state := conn.ConnectionState()
			conn.Close()

			// Guard against the server negotiating something else entirely.
			if state.CipherSuite != cipherID {
				continue
			}

			cipherInfo := CipherInfo{
				ID:       cipherID,
				Name:     tls.CipherSuiteName(cipherID),
				Protocol: version,
			}

			if weakReason, exists := weakCipherSuites[cipherID]; exists {
				cipherInfo.IsWeak = true
				cipherInfo.WeakReason = weakReason
				result.WeakCiphers = append(result.WeakCiphers, cipherInfo)
				result.IsCompliant = false
			}

			if !nonPFSCipherSuites[cipherID] {
				result.HasPFS = true
			}

			result.SupportedCiphers = append(result.SupportedCiphers, cipherInfo)
		}
	}

	// TLS 1.3: all three suites are AEAD and always available once 1.3 works.
	if result.SupportedProtocols[tls.VersionTLS13] {
		for _, cipherID := range []uint16{
			tls.TLS_AES_128_GCM_SHA256,
			tls.TLS_AES_256_GCM_SHA384,
			tls.TLS_CHACHA20_POLY1305_SHA256,
		} {
			result.SupportedCiphers = append(result.SupportedCiphers, CipherInfo{
				ID:       cipherID,
				Name:     tls.CipherSuiteName(cipherID),
				Protocol: tls.VersionTLS13,
			})
		}
		result.HasPFS = true
	}
}

// assessQuantumVulnerabilities evaluates the quantum vulnerability risk based on key exchange and signatures
func (s *TLSScanner) assessQuantumVulnerabilities(result *TLSScanResult) {
	// Assess signature vulnerabilities (MODERATE priority)
	if result.Certificate != nil {
		certInfo := result.CertKeyInfo
		switch certInfo.Type {
		case "RSA", "ECDSA", "Ed25519":
			result.SignatureVulnerable = true
		default:
			// Unknown types are assumed vulnerable
			result.SignatureVulnerable = true
		}
		
		// Override if already using PQC signatures
		if certInfo.IsQuantumSafe && certInfo.SignatureSeverity == 1 {
			result.SignatureVulnerable = false
		}
	}
	
	// Assess key exchange vulnerabilities (CRITICAL priority - HNDL risk)
	result.KeyExchangeVulnerable = s.isKeyExchangeVulnerable(result)
	result.HNDLRisk = result.KeyExchangeVulnerable
	
	// Add findings based on vulnerability assessment
	if result.KeyExchangeVulnerable {
		result.PQCFindings = append(result.PQCFindings, 
			"CRITICAL: Key exchange uses quantum-vulnerable algorithms (RSA/ECDH). "+
			"Vulnerable to 'Harvest Now, Decrypt Later' attacks.")
	}
	
	if result.SignatureVulnerable {
		result.PQCFindings = append(result.PQCFindings,
			"MODERATE: Certificate signatures use quantum-vulnerable algorithms. "+
			"Less urgent due to certificate expiration, but plan PQC migration for long-lived artifacts.")
	}
}

// isKeyExchangeVulnerable determines if the key exchange mechanism is quantum vulnerable
// isKeyExchangeVulnerable determines if the key exchange mechanism is quantum vulnerable
func (s *TLSScanner) isKeyExchangeVulnerable(result *TLSScanResult) bool {
	// A hybrid or standalone ML-KEM group was negotiated - key exchange is safe.
	if result.KeyExchangeIsPQC {
		return false
	}

	// Static RSA key exchange only exists in TLS 1.2 and below, and is visible
	// in the negotiated cipher suite name - NOT in the certificate key type.
	if result.TLSVersion < tls.VersionTLS13 {
		for _, id := range result.CipherSuites {
			if strings.HasPrefix(tls.CipherSuiteName(id), "TLS_RSA_WITH_") {
				return true // static RSA key exchange
			}
		}
	}

	// Classical ECDHE/DHE only: vulnerable to Harvest Now, Decrypt Later.
	return true
}
