package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"fleet-panel/internal/acme"
	"fleet-panel/internal/store"
	"fleet-panel/pkg/tunnel"

	"github.com/gorilla/websocket"
	"github.com/hashicorp/yamux"
)

func generateSelfSignedCertPEM(t *testing.T, domain string) (string, string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: domain},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		DNSNames:     []string{domain},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("MarshalECPrivateKey: %v", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return string(certPEM), string(keyPEM)
}

func TestP0BruteForceLockoutAndProxyHeaders(t *testing.T) {
	cp, _, adminPass := setupTestControlPlane(t)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/nodes", cp.handleListNodes)
	srv := httptest.NewServer(securityHeadersMiddleware(adminAuthMiddleware(cp, adminPass, true, mux)))
	defer srv.Close()

	// 1. 5 consecutive bad auth attempts from the same IP must trigger 429 lockout on the 6th
	for i := 0; i < 5; i++ {
		req, _ := http.NewRequest(http.MethodGet, srv.URL+"/api/v1/nodes", nil)
		req.Header.Set("X-Admin-Key", "wrong-pass")
		req.Header.Set("X-Real-IP", "203.0.113.10")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("attempt %d failed: %v", i+1, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("attempt %d: expected 401, got %d", i+1, resp.StatusCode)
		}
	}

	// 6th attempt even with valid password must be blocked with 429 Too Many Requests
	reqLocked, _ := http.NewRequest(http.MethodGet, srv.URL+"/api/v1/nodes", nil)
	reqLocked.Header.Set("X-Admin-Key", adminPass)
	reqLocked.Header.Set("X-Real-IP", "203.0.113.10")
	respLocked, err := http.DefaultClient.Do(reqLocked)
	if err != nil {
		t.Fatalf("locked check failed: %v", err)
	}
	respLocked.Body.Close()
	if respLocked.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected 429 Too Many Requests after 5 failures, got %d", respLocked.StatusCode)
	}

	// 2. X-Forwarded-For spoofing: rightmost valid hop wins, not spoofable leftmost
	spoofReq, _ := http.NewRequest(http.MethodGet, srv.URL+"/api/v1/nodes", nil)
	spoofReq.Header.Set("X-Forwarded-For", "1.2.3.4, 198.51.100.77")
	gotIP := cp.extractClientIP(spoofReq, true)
	if gotIP != "198.51.100.77" {
		t.Fatalf("expected rightmost XFF IP 198.51.100.77, got %q", gotIP)
	}

	// 3. X-Real-IP takes precedence over X-Forwarded-For
	spoofReq.Header.Set("X-Real-IP", "198.51.100.99")
	gotIP = cp.extractClientIP(spoofReq, true)
	if gotIP != "198.51.100.99" {
		t.Fatalf("expected X-Real-IP 198.51.100.99 to take precedence, got %q", gotIP)
	}
}

func TestP0BasicAuthRemovedAndSecurityHeadersPresent(t *testing.T) {
	cp, _, adminPass := setupTestControlPlane(t)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/nodes", cp.handleListNodes)
	srv := httptest.NewServer(securityHeadersMiddleware(adminAuthMiddleware(cp, adminPass, false, mux)))
	defer srv.Close()

	// HTTP Basic Auth must no longer be accepted
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/api/v1/nodes", nil)
	req.SetBasicAuth("admin", adminPass)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("basic auth req failed: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 when using HTTP Basic Auth, got %d", resp.StatusCode)
	}
	if resp.Header.Get("WWW-Authenticate") != "" {
		t.Fatalf("expected empty WWW-Authenticate header, got %q", resp.Header.Get("WWW-Authenticate"))
	}
	if !strings.Contains(resp.Header.Get("Content-Security-Policy"), "default-src 'self'") {
		t.Fatalf("expected CSP header, got %q", resp.Header.Get("Content-Security-Policy"))
	}
	if resp.Header.Get("X-Frame-Options") != "DENY" {
		t.Fatalf("expected X-Frame-Options: DENY, got %q", resp.Header.Get("X-Frame-Options"))
	}
}

func TestP0PTYStripsCredentialsAndValidatesOrigin(t *testing.T) {
	cp, srv, adminPass := setupTestControlPlane(t)

	// Register a node and establish a reversed Yamux tunnel
	bootToken, err := cp.store.CreateBootstrapToken(time.Hour)
	if err != nil {
		t.Fatalf("CreateBootstrapToken: %v", err)
	}
	regResp, err := http.Post(srv.URL+"/api/v1/agent/register", "application/json",
		strings.NewReader(`{"bootstrap_token":"`+bootToken+`","hostname":"pty-test","os":"linux","arch":"amd64"}`))
	if err != nil || regResp.StatusCode != 200 {
		t.Fatalf("register failed: err=%v", err)
	}
	var reg struct {
		NodeID     string `json:"node_id"`
		NodeSecret string `json:"node_secret"`
	}
	_ = json.NewDecoder(regResp.Body).Decode(&reg)
	regResp.Body.Close()

	var seenPath, seenQuery, seenAdminKey, seenAuth string
	agentMux := http.NewServeMux()
	agentMux.HandleFunc("GET /rpc/pty", func(w http.ResponseWriter, r *http.Request) {
		seenPath = r.URL.Path
		seenQuery = r.URL.RawQuery
		seenAdminKey = r.Header.Get("X-Admin-Key")
		seenAuth = r.Header.Get("Authorization")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("pty-ok"))
	})

	wsURL := strings.Replace(srv.URL, "http://", "ws://", 1) + "/api/v1/agent/tunnel"
	ws, _, err := websocket.DefaultDialer.Dial(wsURL, http.Header{
		"X-Node-ID":     []string{reg.NodeID},
		"X-Node-Secret": []string{reg.NodeSecret},
	})
	if err != nil {
		t.Fatalf("ws dial: %v", err)
	}
	sess, err := yamux.Server(tunnel.NewWSConn(ws), yamux.DefaultConfig())
	if err != nil {
		t.Fatalf("yamux server: %v", err)
	}
	defer sess.Close()
	go func() { _ = http.Serve(sess, agentMux) }()
	time.Sleep(100 * time.Millisecond)

	// 1. Cross-origin request to /pty must be rejected with 403
	badOriginReq, _ := http.NewRequest(http.MethodGet, srv.URL+"/api/v1/nodes/"+reg.NodeID+"/pty", nil)
	badOriginReq.Header.Set("X-Admin-Key", adminPass)
	badOriginReq.Header.Set("Origin", "https://evil.example.com")
	badOriginResp, err := http.DefaultClient.Do(badOriginReq)
	if err != nil {
		t.Fatalf("bad origin req: %v", err)
	}
	badOriginResp.Body.Close()
	if badOriginResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-origin PTY request, got %d", badOriginResp.StatusCode)
	}

	// 2. Same-origin request via one-time ticket must rewrite path to /rpc/pty and strip all credentials & query
	tReq, _ := http.NewRequest(http.MethodPost, srv.URL+"/api/v1/nodes/"+reg.NodeID+"/pty-ticket", nil)
	tReq.Header.Set("X-Admin-Key", adminPass)
	tResp, err := http.DefaultClient.Do(tReq)
	if err != nil || tResp.StatusCode != 200 {
		t.Fatalf("pty-ticket failed: err=%v", err)
	}
	var td struct {
		Ticket string `json:"ticket"`
	}
	_ = json.NewDecoder(tResp.Body).Decode(&td)
	tResp.Body.Close()

	ptyReq, _ := http.NewRequest(http.MethodGet, srv.URL+"/api/v1/nodes/"+reg.NodeID+"/pty?ticket="+td.Ticket, nil)
	ptyReq.Header.Set("Origin", srv.URL)
	ptyResp, err := http.DefaultClient.Do(ptyReq)
	if err != nil {
		t.Fatalf("pty req: %v", err)
	}
	ptyResp.Body.Close()
	if ptyResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 from agent /rpc/pty, got %d", ptyResp.StatusCode)
	}
	if seenPath != "/rpc/pty" {
		t.Fatalf("expected rewritten path /rpc/pty, got %q", seenPath)
	}
	if seenQuery != "" || seenAdminKey != "" || seenAuth != "" {
		t.Fatalf("credentials leaked to agent: query=%q adminKey=%q auth=%q", seenQuery, seenAdminKey, seenAuth)
	}
}

func TestP0SecretsRedactedInAPIAndEncryptedAtRest(t *testing.T) {
	store.ResetEncryptionKeyForTest()
	t.Cleanup(store.ResetEncryptionKeyForTest)

	dbPath := filepath.Join(t.TempDir(), "sec_test.db")
	db, err := store.NewSQLiteStore(dbPath)
	if err != nil {
		t.Fatalf("NewSQLiteStore: %v", err)
	}
	cp := &ControlPlane{store: db, issuer: acme.NewDefaultIssuer()}
	adminPass := "sec-test-pass"

	// Verify no personal seed data was auto-inserted
	resources, err := db.ListFreeResources(nil, nil)
	if err != nil {
		t.Fatalf("ListFreeResources: %v", err)
	}
	if len(resources) != 0 {
		t.Fatalf("expected 0 default seeded resources (no personal data), got %d", len(resources))
	}

	// Create DNS provider and Certificate
	if _, err := db.CreateDNSProvider("cf-prod", "cloudflare", `{"CF_DNS_API_TOKEN":"super-secret-cf-token"}`); err != nil {
		t.Fatalf("CreateDNSProvider: %v", err)
	}
	certPEM, keyPEM := generateSelfSignedCertPEM(t, "secure.example.com")
	certID, err := db.CreateCertificate("secure.example.com", "prov-1", "production", certPEM, keyPEM)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}

	// Verify store decrypts keyPEM internally for Caddy sync
	gotCert, err := db.GetCertificate(certID)
	if err != nil || gotCert.KeyPEM != keyPEM {
		t.Fatalf("expected decrypted keyPEM internally, err=%v match=%v", err, gotCert != nil && gotCert.KeyPEM == keyPEM)
	}

	// Verify HTTP endpoints redact credentials_json and key_pem
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/dns-providers", cp.handleDNSProviders)
	mux.HandleFunc("/api/v1/certificates", cp.handleCertificates)
	srv := httptest.NewServer(adminAuthMiddleware(cp, adminPass, false, mux))
	defer srv.Close()

	dnsReq, _ := http.NewRequest(http.MethodGet, srv.URL+"/api/v1/dns-providers", nil)
	dnsReq.Header.Set("X-Admin-Key", adminPass)
	dnsResp, err := http.DefaultClient.Do(dnsReq)
	if err != nil || dnsResp.StatusCode != 200 {
		t.Fatalf("GET dns-providers: err=%v status=%d", err, dnsResp.StatusCode)
	}
	var dnsViews []map[string]any
	_ = json.NewDecoder(dnsResp.Body).Decode(&dnsViews)
	dnsResp.Body.Close()
	if len(dnsViews) != 1 {
		t.Fatalf("expected 1 dns provider, got %d", len(dnsViews))
	}
	if _, leaked := dnsViews[0]["credentials_json"]; leaked {
		t.Fatalf("credentials_json must not be returned by GET /api/v1/dns-providers")
	}
	if configured, _ := dnsViews[0]["credentials_configured"].(bool); !configured {
		t.Fatalf("expected credentials_configured=true")
	}

	certReq, _ := http.NewRequest(http.MethodGet, srv.URL+"/api/v1/certificates", nil)
	certReq.Header.Set("X-Admin-Key", adminPass)
	certResp, err := http.DefaultClient.Do(certReq)
	if err != nil || certResp.StatusCode != 200 {
		t.Fatalf("GET certificates: err=%v status=%d", err, certResp.StatusCode)
	}
	var certViews []store.CertificateRecord
	_ = json.NewDecoder(certResp.Body).Decode(&certViews)
	certResp.Body.Close()
	if len(certViews) != 1 || certViews[0].KeyPEM != "" {
		t.Fatalf("expected key_pem to be redacted in GET /api/v1/certificates, got len=%d keyLen=%d", len(certViews), len(certViews[0].KeyPEM))
	}

	// Verify decryption fails loudly with wrong encryption key instead of silently returning ciphertext
	encVal, err := store.EncryptCredentials(`{"token":"abc"}`)
	if err != nil {
		t.Fatalf("EncryptCredentials: %v", err)
	}
	store.ResetEncryptionKeyForTest()
	t.Setenv("FLEET_ENCRYPTION_KEY", "0000000000000000000000000000000000000000000000000000000000000001")
	if _, err := store.DecryptCredentials(encVal); err == nil {
		t.Fatalf("expected DecryptCredentials to fail with wrong key instead of silent fallback")
	}
}

func TestP0FrontendXSSAndTicketMarkers(t *testing.T) {
	rawHTML, err := webFS.ReadFile("web/index.html")
	if err != nil {
		t.Fatalf("read web/index.html: %v", err)
	}
	html := string(rawHTML)

	for _, mustHave := range []string{
		"function escapeHTML(",
		"function safeHTTPURL(",
		"/pty-ticket",
		"?ticket=",
		"data-node-action",
		"data-sync-resource-id",
		"data-pve-action",
	} {
		if !strings.Contains(html, mustHave) {
			t.Fatalf("expected web/index.html to contain %q", mustHave)
		}
	}

	for _, mustNotHave := range []string{
		"?admin_key=",
		"onclick=\"openTerminal(",
		"onclick=\"syncSingleResourceToNotion(",
		"onclick=\"pveGuestAction(",
	} {
		if strings.Contains(html, mustNotHave) {
			t.Fatalf("web/index.html must not contain unsafe pattern %q", mustNotHave)
		}
	}
}

func TestP0KeepaliveStripsCredentialsAndFixesPath(t *testing.T) {
	cp, srv, adminPass := setupTestControlPlane(t)

	// Register handleNodeKeepalive on a dedicated server with auth middleware
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/v1/agent/register", cp.handleRegister)
	mux.HandleFunc("GET /api/v1/agent/tunnel", cp.handleTunnel)
	mux.HandleFunc("POST /api/v1/nodes/{id}/keepalive", cp.handleNodeKeepalive)
	kaSrv := httptest.NewServer(adminAuthMiddleware(cp, adminPass, false, mux))
	defer kaSrv.Close()
	_ = srv

	bootToken, err := cp.store.CreateBootstrapToken(time.Hour)
	if err != nil {
		t.Fatalf("CreateBootstrapToken: %v", err)
	}
	regResp, err := http.Post(kaSrv.URL+"/api/v1/agent/register", "application/json",
		strings.NewReader(`{"bootstrap_token":"`+bootToken+`","hostname":"ka-test","os":"linux","arch":"amd64"}`))
	if err != nil || regResp.StatusCode != 200 {
		t.Fatalf("register failed: err=%v", err)
	}
	var reg struct {
		NodeID     string `json:"node_id"`
		NodeSecret string `json:"node_secret"`
	}
	_ = json.NewDecoder(regResp.Body).Decode(&reg)
	regResp.Body.Close()

	var seenPath, seenAdminKey, seenAuth string
	var seenEnabled bool
	var seenTargetCPU float64
	agentMux := http.NewServeMux()
	agentMux.HandleFunc("POST /rpc/keepalive/config", func(w http.ResponseWriter, r *http.Request) {
		seenPath = r.URL.Path
		seenAdminKey = r.Header.Get("X-Admin-Key")
		seenAuth = r.Header.Get("Authorization")
		var body struct {
			Enabled          bool    `json:"enabled"`
			TargetCPUPercent float64 `json:"target_cpu_percent"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		seenEnabled = body.Enabled
		seenTargetCPU = body.TargetCPUPercent
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"success":true,"message":"ok"}`))
	})

	wsURL := strings.Replace(kaSrv.URL, "http://", "ws://", 1) + "/api/v1/agent/tunnel"
	ws, _, err := websocket.DefaultDialer.Dial(wsURL, http.Header{
		"X-Node-ID":     []string{reg.NodeID},
		"X-Node-Secret": []string{reg.NodeSecret},
	})
	if err != nil {
		t.Fatalf("ws dial: %v", err)
	}
	sess, err := yamux.Server(tunnel.NewWSConn(ws), yamux.DefaultConfig())
	if err != nil {
		t.Fatalf("yamux server: %v", err)
	}
	defer sess.Close()
	go func() { _ = http.Serve(sess, agentMux) }()
	time.Sleep(100 * time.Millisecond)

	// Send keepalive request with admin header and omitted target_cpu_percent
	req, _ := http.NewRequest(http.MethodPost, kaSrv.URL+"/api/v1/nodes/"+reg.NodeID+"/keepalive", strings.NewReader(`{"enabled":true}`))
	req.Header.Set("X-Admin-Key", adminPass)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("keepalive POST failed: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 from keepalive, got %d", resp.StatusCode)
	}
	if seenPath != "/rpc/keepalive/config" {
		t.Fatalf("expected exact path /rpc/keepalive/config, got %q", seenPath)
	}
	if seenAdminKey != "" || seenAuth != "" {
		t.Fatalf("admin credentials leaked to agent on keepalive: X-Admin-Key=%q Authorization=%q", seenAdminKey, seenAuth)
	}
	if !seenEnabled || seenTargetCPU <= 0 {
		t.Fatalf("expected enabled=true and positive default target_cpu_percent, got enabled=%v cpu=%v", seenEnabled, seenTargetCPU)
	}
}

func TestP0ListResilientToUndecryptableRecords(t *testing.T) {
	store.ResetEncryptionKeyForTest()
	t.Cleanup(store.ResetEncryptionKeyForTest)

	dbPath := filepath.Join(t.TempDir(), "resilient_test.db")
	t.Setenv("FLEET_ENCRYPTION_KEY", "1111111111111111111111111111111111111111111111111111111111111111")
	db, err := store.NewSQLiteStore(dbPath)
	if err != nil {
		t.Fatalf("NewSQLiteStore: %v", err)
	}

	// Create 1 record under key #1
	if _, err := db.CreateDNSProvider("old-key-prov", "cloudflare", `{"token":"old"}`); err != nil {
		t.Fatalf("CreateDNSProvider old: %v", err)
	}
	certPEM1, keyPEM1 := generateSelfSignedCertPEM(t, "old.example.com")
	if _, err := db.CreateCertificate("old.example.com", "prov-1", "production", certPEM1, keyPEM1); err != nil {
		t.Fatalf("CreateCertificate old: %v", err)
	}

	// Switch to key #2 and add healthy records
	store.ResetEncryptionKeyForTest()
	t.Setenv("FLEET_ENCRYPTION_KEY", "2222222222222222222222222222222222222222222222222222222222222222")
	if _, err := db.CreateDNSProvider("new-key-prov", "cloudflare", `{"token":"new"}`); err != nil {
		t.Fatalf("CreateDNSProvider new: %v", err)
	}
	certPEM2, keyPEM2 := generateSelfSignedCertPEM(t, "new.example.com")
	if _, err := db.CreateCertificate("new.example.com", "prov-2", "production", certPEM2, keyPEM2); err != nil {
		t.Fatalf("CreateCertificate new: %v", err)
	}

	// ListDNSProviders & ListCertificates must succeed instead of 500
	provs, err := db.ListDNSProviders()
	if err != nil || len(provs) != 2 {
		t.Fatalf("expected ListDNSProviders to tolerate undecryptable row and return 2, got err=%v len=%d", err, len(provs))
	}
	certs, err := db.ListCertificates()
	if err != nil || len(certs) != 2 {
		t.Fatalf("expected ListCertificates to tolerate undecryptable row and return 2, got err=%v len=%d", err, len(certs))
	}

	// ListExpiringCertificates must return both expiring certs (clearing undecryptable key so ACME renewal regenerates & re-encrypts it)
	expiring, err := db.ListExpiringCertificates(48 * time.Hour)
	if err != nil || len(expiring) != 2 {
		t.Fatalf("expected ListExpiringCertificates to return 2 expiring certs (including broken-key cert for renewal), got err=%v list=%+v", err, expiring)
	}
	for _, c := range expiring {
		if c.Domain == "old.example.com" && c.KeyPEM != "" {
			t.Fatalf("expected undecryptable expiring cert to have cleared KeyPEM, got %q", c.KeyPEM)
		}
		if c.Domain == "new.example.com" && c.KeyPEM == "" {
			t.Fatalf("expected healthy expiring cert to retain decrypted KeyPEM")
		}
	}
}
