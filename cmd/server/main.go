package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log"
	"math"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"text/template"
	"time"

	"fleet-panel/internal/acme"
	"fleet-panel/internal/alerts"
	"fleet-panel/internal/circuit"
	"fleet-panel/internal/pve"
	"fleet-panel/internal/store"
	"fleet-panel/pkg/protocol"
	"fleet-panel/pkg/tunnel"

	"github.com/gorilla/websocket"
	"github.com/hashicorp/yamux"
)

//go:embed web/*
var webFS embed.FS

var configuredServerURL string

var upgrader = websocket.Upgrader{
	CheckOrigin: checkWebSocketOrigin,
}

func checkWebSocketOrigin(r *http.Request) bool {
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" {
		return true
	}
	u, err := url.Parse(origin)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return false
	}
	if strings.EqualFold(u.Host, r.Host) {
		return true
	}
	if configuredServerURL != "" {
		if cfgURL, err := url.Parse(configuredServerURL); err == nil && cfgURL.Host != "" && strings.EqualFold(u.Host, cfgURL.Host) {
			return true
		}
	}
	return false
}

type ptyTicket struct {
	nodeID    string
	expiresAt time.Time
}

type ControlPlane struct {
	store             *store.Store
	issuer            acme.Issuer
	breaker           *circuit.Registry
	breakerOnce       sync.Once
	renewingCerts     sync.Map
	sessions          sync.Map // key: nodeID (string), value: *yamux.Session
	agentClients      sync.Map // key: nodeID (string), value: *http.Client (reused per session)
	metricsCache      sync.Map // key: nodeID (string), value: protocol.NodeMetrics
	telemetryCache    sync.Map // key: nodeID (string), value: cachedTelemetry
	lastHistoryWrite  sync.Map // key: nodeID (string), value: int64 (unix timestamp)
	lastOnlineState   sync.Map // key: nodeID (string), value: bool
	lastCaddySync     sync.Map // key: nodeID (string), value: int64 (unix timestamp)
	caddySyncInFlight sync.Map // key: nodeID (string), value: bool
	authAttempts      sync.Map // key: client IP (string), value: *authAttempt
	ptyTickets        sync.Map // key: ticket (string), value: ptyTicket
	notionAPIKey      string
	notionDBID        string
	notionBaseURL     string
	agentAMD64Path    string
	agentARM64Path    string
	trustProxy        bool
	alertDispatcher   *alerts.Dispatcher
	alertBreachSince  sync.Map // key: ruleID:targetID, value: time.Time
	ptySlotsMu        sync.Mutex
	ptySlots          map[string]int
	ptyActiveTotal    int
	maxPTYPerNode     int
	maxPTYGlobal      int
	composeJobCancels sync.Map // key: jobID (string), value: context.CancelFunc
}

type authAttempt struct {
	mu          sync.Mutex
	failCount   int
	lastFail    time.Time
	lockedUntil time.Time
}

func (cp *ControlPlane) issuePTYTicket(nodeID string) (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	ticket := hex.EncodeToString(b)
	cp.ptyTickets.Store(ticket, ptyTicket{
		nodeID:    nodeID,
		expiresAt: time.Now().Add(30 * time.Second),
	})
	return ticket, nil
}

func (cp *ControlPlane) consumePTYTicket(ticket, nodeID string) bool {
	if ticket == "" || nodeID == "" {
		return false
	}
	val, ok := cp.ptyTickets.LoadAndDelete(ticket)
	if !ok {
		return false
	}
	t := val.(ptyTicket)
	return t.nodeID == nodeID && time.Now().Before(t.expiresAt)
}

func extractPTYNodeID(path string) (string, bool) {
	const prefix = "/api/v1/nodes/"
	const suffix = "/pty"
	if !strings.HasPrefix(path, prefix) || !strings.HasSuffix(path, suffix) {
		return "", false
	}
	nodeID := strings.TrimSuffix(strings.TrimPrefix(path, prefix), suffix)
	if nodeID == "" || strings.Contains(nodeID, "/") {
		return "", false
	}
	return nodeID, true
}

func securityHeadersMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline' https://cdn.tailwindcss.com https://cdn.jsdelivr.net; style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; connect-src 'self' ws: wss:; img-src 'self' data:; object-src 'none'; base-uri 'self'; frame-ancestors 'none'")
		next.ServeHTTP(w, r)
	})
}

func generateRandomPassword(length int) string {
	const charset = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	b := make([]byte, length)
	_, err := rand.Read(b)
	if err != nil {
		for i := range b {
			b[i] = charset[i%len(charset)]
		}
	} else {
		for i := range b {
			b[i] = charset[b[i]%byte(len(charset))]
		}
	}
	return string(b)
}

func (cp *ControlPlane) extractClientIP(r *http.Request, trustProxy bool) string {
	if trustProxy {
		if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
			if net.ParseIP(xri) != nil {
				return xri
			}
		}
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			parts := strings.Split(xff, ",")
			for i := len(parts) - 1; i >= 0; i-- {
				ipStr := strings.TrimSpace(parts[i])
				if net.ParseIP(ipStr) != nil {
					return ipStr
				}
			}
		}
	}
	clientIP, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil || clientIP == "" {
		return r.RemoteAddr
	}
	return clientIP
}

func adminAuthMiddleware(cp *ControlPlane, adminPassword string, trustProxy bool, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Public agent endpoints and install script do not require admin auth
		if strings.HasPrefix(r.URL.Path, "/api/v1/agent/") || r.URL.Path == "/install.sh" {
			next.ServeHTTP(w, r)
			return
		}

		// Allow unauthenticated access ONLY to static web root UI assets (index.html, js, css, etc.)
		if !strings.HasPrefix(r.URL.Path, "/api/v1/") {
			next.ServeHTTP(w, r)
			return
		}

		clientIP := cp.extractClientIP(r, trustProxy)

		// Check IP-based rate limiting / lockout
		if locked, retryAfter := cp.checkAuthLockout(clientIP); locked {
			w.Header().Set("Retry-After", fmt.Sprintf("%d", retryAfter))
			http.Error(w, "Too Many Requests", http.StatusTooManyRequests)
			return
		}

		// Verify API requests via Authorization: Bearer <adminPassword> or X-Admin-Key
		authenticated := false
		authHeader := r.Header.Get("Authorization")
		if strings.HasPrefix(authHeader, "Bearer ") {
			token := strings.TrimPrefix(authHeader, "Bearer ")
			if subtle.ConstantTimeCompare([]byte(token), []byte(adminPassword)) == 1 {
				authenticated = true
			}
		}

		if !authenticated {
			adminKeyHeader := r.Header.Get("X-Admin-Key")
			if adminKeyHeader != "" && subtle.ConstantTimeCompare([]byte(adminKeyHeader), []byte(adminPassword)) == 1 {
				authenticated = true
			}
		}

		// Browser WebSocket connections (WebSSH /api/v1/nodes/{id}/pty) authenticate via a short-lived
		// single-use ticket issued by POST /api/v1/nodes/{id}/pty-ticket instead of passing admin_key in URLs.
		if !authenticated {
			if ptyNodeID, ok := extractPTYNodeID(r.URL.Path); ok {
				if qTicket := r.URL.Query().Get("ticket"); cp.consumePTYTicket(qTicket, ptyNodeID) {
					authenticated = true
				}
			}
		}

		if authenticated {
			cp.resetAuthAttempt(clientIP)
			next.ServeHTTP(w, r)
			return
		}

		cp.recordAuthFailure(clientIP)
		http.Error(w, "Unauthorized: Admin Authentication Required", http.StatusUnauthorized)
	})
}

func (cp *ControlPlane) checkAuthLockout(ip string) (bool, int) {
	val, ok := cp.authAttempts.Load(ip)
	if !ok {
		return false, 0
	}
	attempt := val.(*authAttempt)
	attempt.mu.Lock()
	defer attempt.mu.Unlock()

	now := time.Now()
	if !attempt.lockedUntil.IsZero() {
		if now.Before(attempt.lockedUntil) {
			retryAfter := int(time.Until(attempt.lockedUntil).Seconds()) + 1
			if retryAfter < 1 {
				retryAfter = 1
			}
			return true, retryAfter
		}
		// Lockout window expired; clear counter
		attempt.failCount = 0
		attempt.lockedUntil = time.Time{}
	}
	return false, 0
}

func (cp *ControlPlane) recordAuthFailure(ip string) {
	now := time.Now()
	val, _ := cp.authAttempts.LoadOrStore(ip, &authAttempt{})
	attempt := val.(*authAttempt)

	attempt.mu.Lock()
	defer attempt.mu.Unlock()

	if !attempt.lastFail.IsZero() && now.Sub(attempt.lastFail) > 15*time.Minute {
		attempt.failCount = 0
	}

	attempt.failCount++
	attempt.lastFail = now

	if attempt.failCount >= 5 {
		attempt.lockedUntil = now.Add(15 * time.Minute)
	}
}

func (cp *ControlPlane) resetAuthAttempt(ip string) {
	cp.authAttempts.Delete(ip)
}

func startAuthAttemptCleaner(cp *ControlPlane) {
	ticker := time.NewTicker(10 * time.Minute)
	defer ticker.Stop()

	for range ticker.C {
		now := time.Now()
		cp.authAttempts.Range(func(key, value any) bool {
			attempt := value.(*authAttempt)
			attempt.mu.Lock()
			lastFail := attempt.lastFail
			attempt.mu.Unlock()

			if !lastFail.IsZero() && now.Sub(lastFail) > 1*time.Hour {
				cp.authAttempts.Delete(key)
			}
			return true
		})
		cp.ptyTickets.Range(func(key, value any) bool {
			t := value.(ptyTicket)
			if now.After(t.expiresAt) {
				cp.ptyTickets.Delete(key)
			}
			return true
		})
	}
}

func envOrDefault(keys []string, fallback string) string {
	for _, k := range keys {
		if v := strings.TrimSpace(os.Getenv(k)); v != "" {
			return v
		}
	}
	return fallback
}

func main() {
	addr := flag.String("listen", envOrDefault([]string{"FLEET_LISTEN_ADDR", "LISTEN_ADDR"}, ":8080"), "listen addr")
	dbPath := flag.String("db", envOrDefault([]string{"FLEET_DB_PATH", "DATABASE_PATH"}, "fleet.db"), "sqlite path")
	tlsCert := flag.String("tls-cert", os.Getenv("FLEET_TLS_CERT"), "TLS certificate file path")
	tlsKey := flag.String("tls-key", os.Getenv("FLEET_TLS_KEY"), "TLS key file path")
	trustProxyFlag := flag.Bool("trust-proxy-headers", false, "trust X-Forwarded-For and X-Real-IP headers from reverse proxy (default false)")
	agentAMD64 := flag.String("agent-amd64", "/opt/fleet-management/fleet-agent-linux-amd64", "Linux amd64 Agent binary path")
	agentARM64 := flag.String("agent-arm64", "/opt/fleet-management/fleet-agent-linux-arm64", "Linux arm64 Agent binary path")
	flag.Parse()

	configuredServerURL = strings.TrimRight(strings.TrimSpace(os.Getenv("FLEET_SERVER_URL")), "/")
	trustProxy := *trustProxyFlag
	if envVal := os.Getenv("FLEET_TRUST_PROXY_HEADERS"); envVal != "" {
		if b, err := strconv.ParseBool(envVal); err == nil {
			trustProxy = b
		}
	}

	adminPass := strings.TrimSpace(os.Getenv("FLEET_ADMIN_PASS"))
	if adminPass == "" && strings.TrimSpace(os.Getenv("ADMIN_PASSWORD")) != "" {
		log.Println("[WARN] Legacy env var ADMIN_PASSWORD is deprecated and ignored (to avoid weak docker-compose defaults); set FLEET_ADMIN_PASS instead.")
	}
	if strings.EqualFold(adminPass, "admin123") {
		log.Fatal("[FATAL] Refusing to start with weak default password 'admin123'. Please set a strong FLEET_ADMIN_PASS.")
	}
	generatedAdminPass := false
	if adminPass == "" {
		adminPass = generateRandomPassword(16)
		generatedAdminPass = true
		log.Println("[INFO] No FLEET_ADMIN_PASS set, auto-generated random admin password. Keep it safe!")
	}

	db, err := store.NewSQLiteStore(*dbPath)
	if err != nil {
		log.Fatalf("sqlite err: %v", err)
	}

	notionAPIKey := os.Getenv("NOTION_API_KEY")
	notionDBID := strings.TrimSpace(os.Getenv("NOTION_DATABASE_ID"))
	if notionAPIKey == "" {
		log.Println("[INFO] NOTION_API_KEY not set; /api/v1/resources/sync-notion will return 503 until it is configured.")
	}

	cp := &ControlPlane{
		agentAMD64Path:  *agentAMD64,
		agentARM64Path:  *agentARM64,
		store:           db,
		issuer:          acme.NewDefaultIssuer(),
		notionAPIKey:    notionAPIKey,
		notionDBID:      notionDBID,
		trustProxy:      trustProxy,
		alertDispatcher: alerts.NewDispatcher(),
	}

	go startMetricsCollector(cp)
	go startFailoverInspector(cp)
	go startCertRenewalInspector(cp)
	go startAuthAttemptCleaner(cp)
	go startAlertInspector(cp)

	log.Println("====================================================")
	if generatedAdminPass {
		log.Printf("Auto-generated Admin Password: %s", adminPass)
	} else {
		log.Println("Admin Password: loaded from FLEET_ADMIN_PASS (redacted from logs)")
	}
	if strings.EqualFold(os.Getenv("FLEET_PRINT_BOOTSTRAP_TOKEN"), "true") {
		bootToken, err := db.CreateBootstrapToken(1 * time.Hour)
		if err != nil {
			log.Fatalf("token err: %v", err)
		}
		log.Printf("Bootstrap Token (1h): %s", bootToken)
	} else {
		log.Println("Bootstrap Token: create one via POST /api/v1/tokens or the Dashboard UI")
	}
	log.Printf("Control Plane listening on %s", *addr)

	tlsCertPath := *tlsCert
	tlsKeyPath := *tlsKey

	if tlsCertPath != "" && tlsKeyPath != "" {
		log.Println("Starting Control Plane with TLS (HTTPS)")
		log.Println("====================================================")
	} else if tlsCertPath != "" || tlsKeyPath != "" {
		log.Println("[WARNING] Only one of -tls-cert or -tls-key provided. Falling back to HTTP.")
		log.Println("[WARNING] For production use, configure both -tls-cert and -tls-key,")
		log.Println("[WARNING] or use Caddy/Nginx as TLS termination proxy in front of this server.")
		log.Println("[WARNING] If using Caddy/Nginx, bind this server to 127.0.0.1 only!")
		log.Println("====================================================")
	} else {
		log.Println("====================================================")
		log.Println("[WARNING] Running Control Plane with raw HTTP (no TLS)!")
		log.Println("[WARNING] This is fine for development, but NOT for production!")
		log.Println("[WARNING] Generate a self-signed cert or use a real cert:")
		log.Printf("[WARNING]   -tls-cert /path/to/cert.pem -tls-key /path/to/key.pem")
		log.Println("[WARNING] Or use Caddy/Nginx as TLS termination proxy in front of this server!")
		log.Println("[WARNING] If using Caddy/Nginx, bind this server to 127.0.0.1 only!")
		log.Println("====================================================")
	}

	subFS, err := fs.Sub(webFS, "web")
	if err != nil {
		log.Fatalf("fs sub err: %v", err)
	}

	mux := http.NewServeMux()
	mux.Handle("/", liveOrEmbeddedWebHandler(subFS))
	mux.HandleFunc("GET /fleet-agent-linux-amd64", func(w http.ResponseWriter, r *http.Request) { http.ServeFile(w, r, *agentAMD64) })
	mux.HandleFunc("GET /fleet-agent-linux-arm64", func(w http.ResponseWriter, r *http.Request) { http.ServeFile(w, r, *agentARM64) })
	mux.HandleFunc("GET /install.sh", cp.handleInstallScript)
	mux.HandleFunc("GET /api/v1/server-info", cp.handleServerInfo)
	mux.HandleFunc("POST /api/v1/agent/register", cp.handleRegister)
	mux.HandleFunc("GET /api/v1/agent/tunnel", cp.handleTunnel)
	mux.HandleFunc("GET /api/v1/tokens", cp.handleListTokens)
	mux.HandleFunc("POST /api/v1/tokens", cp.handleCreateToken)
	mux.HandleFunc("DELETE /api/v1/tokens/{token}", cp.handleDeleteToken)
	mux.HandleFunc("GET /api/v1/nodes", cp.handleListNodes)
	mux.HandleFunc("DELETE /api/v1/nodes/{id}", cp.handleDeleteNode)
	mux.HandleFunc("GET /api/v1/nodes/{id}/metrics", cp.handleNodeMetrics)
	mux.HandleFunc("GET /api/v1/nodes/{id}/history", cp.handleNodeHistory)
	mux.HandleFunc("GET /api/v1/nodes/{id}/telemetry", cp.handleNodeTelemetry)
	mux.HandleFunc("GET /api/v1/nodes/{id}/service-logs", cp.handleNodeServiceLogs)
	mux.HandleFunc("GET /api/v1/pve/overview", cp.handlePVEOverview)
	mux.HandleFunc("POST /api/v1/pve/config", cp.handlePVEConfig)
	mux.HandleFunc("POST /api/v1/pve/guests/{node}/{type}/{vmid}/action", cp.handlePVEGuestAction)
	mux.HandleFunc("POST /api/v1/nodes/{id}/exec", cp.handleNodeExec)
	mux.HandleFunc("POST /api/v1/nodes/{id}/pty-ticket", cp.handleCreatePTYTicket)
	mux.HandleFunc("GET /api/v1/nodes/{id}/pty", cp.handleNodePTY)
	mux.HandleFunc("/api/v1/dns-providers", cp.handleDNSProviders)
	mux.HandleFunc("/api/v1/certificates", cp.handleCertificates)
	mux.HandleFunc("/api/v1/routes", cp.handleProxyRoutes)
	mux.HandleFunc("DELETE /api/v1/routes/{id}", cp.handleDeleteProxyRoute)
	mux.HandleFunc("/api/v1/resources", cp.handleResources)
	mux.HandleFunc("/api/v1/resources/notion-config", cp.handleNotionConfig)
	mux.HandleFunc("POST /api/v1/resources/sync-notion", cp.handleNotionSync)
	mux.HandleFunc("POST /api/v1/resources/probe", cp.handleProbeResources)
	mux.HandleFunc("GET /api/v1/backup", cp.handleHotBackup)
	mux.HandleFunc("PUT /api/v1/nodes/{id}/tags", cp.handleNodeTags)
	mux.HandleFunc("GET /api/v1/stacks", cp.handleListStacks)
	mux.HandleFunc("POST /api/v1/stacks", cp.handleCreateStack)
	mux.HandleFunc("GET /api/v1/stacks/jobs/{id}", cp.handleGetComposeJob)
	mux.HandleFunc("POST /api/v1/stacks/jobs/{id}/cancel", cp.handleCancelComposeJob)
	mux.HandleFunc("GET /api/v1/stacks/item/{id}/status", cp.handleStackStatus)
	mux.HandleFunc("GET /api/v1/stacks/item/{id}/logs", cp.handleStackLogs)
	mux.HandleFunc("POST /api/v1/stacks/item/{id}/down", cp.handleStackDown)
	mux.HandleFunc("DELETE /api/v1/stacks/item/{id}", cp.handleDeleteStack)
	mux.HandleFunc("POST /api/v1/nodes/{id}/keepalive", cp.handleNodeKeepalive)
	mux.HandleFunc("/api/v1/alerts/channels", cp.handleAlertChannels)
	mux.HandleFunc("DELETE /api/v1/alerts/channels/{id}", cp.handleDeleteAlertChannel)
	mux.HandleFunc("POST /api/v1/alerts/channels/{id}/test", cp.handleTestAlertChannel)
	mux.HandleFunc("/api/v1/alerts/rules", cp.handleAlertRules)
	mux.HandleFunc("DELETE /api/v1/alerts/rules/{id}", cp.handleDeleteAlertRule)
	mux.HandleFunc("GET /api/v1/alerts/events", cp.handleListAlertEvents)
	mux.HandleFunc("GET /api/v1/audit-logs", cp.handleListAuditLogs)

	handler := securityHeadersMiddleware(adminAuthMiddleware(cp, adminPass, trustProxy, mux))

	httpSrv := &http.Server{
		Addr:              *addr,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	go func() {
		var serveErr error
		if tlsCertPath != "" && tlsKeyPath != "" {
			serveErr = httpSrv.ListenAndServeTLS(tlsCertPath, tlsKeyPath)
		} else {
			serveErr = httpSrv.ListenAndServe()
		}
		if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			log.Fatal(serveErr)
		}
	}()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)

	<-stop
	log.Println("[INFO] Shutting down Control Plane gracefully...")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := httpSrv.Shutdown(shutdownCtx); err != nil {
		log.Printf("[WARN] Graceful HTTP shutdown error: %v", err)
	}
	if err := db.Close(); err != nil {
		log.Printf("[WARN] SQLite close error: %v", err)
	}
}

func (cp *ControlPlane) handleResources(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		resources, err := cp.store.ListFreeResources(nil, nil)
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resources)
	case http.MethodPost:
		var req struct {
			Name     string `json:"name"`
			Category string `json:"category"`
			Status   string `json:"status"`
			Quota    string `json:"quota"`
			Note     string `json:"note"`
			Link     string `json:"link"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		id, err := cp.store.CreateFreeResource(req.Name, req.Category, req.Status, nil, req.Quota, req.Note, req.Link)
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"id": id})
	}
}

func (cp *ControlPlane) handleServerInfo(w http.ResponseWriter, r *http.Request) {
	serverURL := configuredServerURL
	if serverURL == "" {
		scheme := "http"
		if r.TLS != nil || r.Header.Get("X-Forwarded-Proto") == "https" {
			scheme = "https"
		}
		serverURL = fmt.Sprintf("%s://%s", scheme, r.Host)
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{"server_url": serverURL})
}

type cachedFileHash struct {
	modTime int64
	size    int64
	sha256  string
}

var (
	fileHashCacheMu sync.Mutex
	fileHashCache   = map[string]cachedFileHash{}
	bootTokenRe     = regexp.MustCompile(`^boot_[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
)

func fileSHA256Hex(path string) string {
	path = strings.TrimSpace(path)
	if path == "" {
		return ""
	}
	info, err := os.Stat(path)
	if err != nil || info.IsDir() {
		return ""
	}
	modTime := info.ModTime().UnixNano()
	size := info.Size()

	fileHashCacheMu.Lock()
	if cached, ok := fileHashCache[path]; ok && cached.modTime == modTime && cached.size == size {
		fileHashCacheMu.Unlock()
		return cached.sha256
	}
	fileHashCacheMu.Unlock()

	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return ""
	}
	sum := hex.EncodeToString(h.Sum(nil))

	fileHashCacheMu.Lock()
	fileHashCache[path] = cachedFileHash{modTime: modTime, size: size, sha256: sum}
	fileHashCacheMu.Unlock()
	return sum
}

func (cp *ControlPlane) handleInstallScript(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	token := strings.TrimSpace(r.URL.Query().Get("token"))
	if !bootTokenRe.MatchString(token) {
		http.Error(w, "Invalid bootstrap token format (expected boot_<UUID>)", http.StatusBadRequest)
		return
	}

	shaAMD64 := fileSHA256Hex(cp.agentAMD64Path)
	shaARM64 := fileSHA256Hex(cp.agentARM64Path)
	if shaAMD64 == "" && shaARM64 == "" {
		http.Error(w, "Agent binaries unavailable on control plane; cannot generate verified install script", http.StatusInternalServerError)
		return
	}

	scheme := "http"
	if r.TLS != nil || r.Header.Get("X-Forwarded-Proto") == "https" {
		scheme = "https"
	}
	serverURL := configuredServerURL
	if serverURL == "" {
		serverURL = fmt.Sprintf("%s://%s", scheme, r.Host)
	}

	scriptTmpl := `#!/bin/sh
set -e

echo "[+] Installing Fleet Agent..."

ARCH=$(uname -m)

case "$ARCH" in
    x86_64|amd64)
        AGENT_ARCH="amd64"
        EXPECTED_SHA256="{{.SHA256AMD64}}"
        ;;
    aarch64|arm64)
        AGENT_ARCH="arm64"
        EXPECTED_SHA256="{{.SHA256ARM64}}"
        ;;
    *)
        echo "[-] Unsupported architecture: $ARCH"
        exit 1
        ;;
esac

if [ -z "$EXPECTED_SHA256" ]; then
    echo "[-] SHA-256 checksum for ${AGENT_ARCH} is unavailable on control plane; aborting installation."
    exit 1
fi

DOWNLOAD_URL="{{.ServerURL}}/fleet-agent-linux-${AGENT_ARCH}"
mkdir -p /usr/local/bin
TMP_BIN=$(mktemp /usr/local/bin/.fleet-agent.XXXXXX)
trap 'rm -f "$TMP_BIN"' EXIT

echo "[+] Downloading fleet-agent (${AGENT_ARCH}) from ${DOWNLOAD_URL}..."
curl -fsSL "$DOWNLOAD_URL" -o "$TMP_BIN"

if command -v sha256sum >/dev/null 2>&1; then
    ACTUAL_SHA256=$(sha256sum "$TMP_BIN" | awk '{print $1}')
elif command -v shasum >/dev/null 2>&1; then
    ACTUAL_SHA256=$(shasum -a 256 "$TMP_BIN" | awk '{print $1}')
else
    echo "[-] Neither sha256sum nor shasum found to verify binary checksum"
    exit 1
fi

if [ "$ACTUAL_SHA256" != "$EXPECTED_SHA256" ]; then
    echo "[-] Checksum mismatch! expected=${EXPECTED_SHA256} actual=${ACTUAL_SHA256}"
    exit 1
fi
echo "[+] Binary SHA-256 verified: ${ACTUAL_SHA256}"

chmod 755 "$TMP_BIN"
mv "$TMP_BIN" /usr/local/bin/fleet-agent

mkdir -p /etc/systemd/system

cat <<EOF > /etc/systemd/system/fleet-agent.service
[Unit]
Description=Fleet Management Agent
After=network.target

[Service]
Type=simple
ExecStart=/usr/local/bin/fleet-agent -server {{.ServerURL}} -bootstrap {{.Token}}
Restart=always
RestartSec=5
WorkingDirectory=/var/lib/fleet-agent

[Install]
WantedBy=multi-user.target
EOF

mkdir -p /var/lib/fleet-agent

echo "[+] Enabling and restarting fleet-agent service..."
systemctl daemon-reload
systemctl enable fleet-agent
systemctl restart fleet-agent

echo "[+] Fleet Agent installation complete!"
`

	tmpl, err := template.New("install").Parse(scriptTmpl)
	if err != nil {
		http.Error(w, "Failed to generate script", http.StatusInternalServerError)
		return
	}

	data := map[string]string{
		"ServerURL":   serverURL,
		"Token":       token,
		"SHA256AMD64": shaAMD64,
		"SHA256ARM64": shaARM64,
	}

	var buf bytes.Buffer
	if err := tmpl.Execute(&buf, data); err != nil {
		http.Error(w, "Failed to generate script", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="install.sh"`)
	_, _ = w.Write(buf.Bytes())
}

func liveOrEmbeddedWebHandler(embeddedSubFS fs.FS) http.Handler {
	embeddedServer := http.FileServer(http.FS(embeddedSubFS))
	diskDirs := []string{
		"cmd/server/web",
		"/opt/fleet-management/cmd/server/web",
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate")
		if r.URL.Path == "/" || r.URL.Path == "/index.html" {
			for _, dir := range diskDirs {
				p := filepath.Join(dir, "index.html")
				if info, err := os.Stat(p); err == nil && !info.IsDir() {
					http.ServeFile(w, r, p)
					return
				}
			}
		}
		embeddedServer.ServeHTTP(w, r)
	})
}

func NormalizeNotionDatabaseID(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if qIdx := strings.Index(s, "?"); qIdx >= 0 {
		s = s[:qIdx]
	}
	if hIdx := strings.Index(s, "#"); hIdx >= 0 {
		s = s[:hIdx]
	}
	s = strings.TrimRight(s, "/")
	if slashIdx := strings.LastIndex(s, "/"); slashIdx >= 0 {
		s = s[slashIdx+1:]
	}
	// Strip dashes to look for trailing 32 hex chars (Notion page/database slug format: Title-32hex)
	noDash := strings.ReplaceAll(s, "-", "")
	if len(noDash) >= 32 {
		tail := noDash[len(noDash)-32:]
		isHex := true
		for _, ch := range tail {
			if !((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F')) {
				isHex = false
				break
			}
		}
		if isHex {
			low := strings.ToLower(tail)
			return fmt.Sprintf("%s-%s-%s-%s-%s", low[0:8], low[8:12], low[12:16], low[16:20], low[20:32])
		}
	}
	return s
}

func MaskNotionKey(key string) string {
	k := strings.TrimSpace(key)
	if k == "" {
		return ""
	}
	if len(k) <= 10 {
		return "****"
	}
	return k[:7] + "..." + k[len(k)-4:]
}

func (cp *ControlPlane) resolveNotionConfig() (string, string, bool) {
	dbID := NormalizeNotionDatabaseID(cp.notionDBID)
	apiKey := strings.TrimSpace(cp.notionAPIKey)
	if rec, err := cp.store.GetNotionConfig(); err == nil && rec != nil {
		if strings.TrimSpace(rec.DatabaseID) != "" {
			dbID = NormalizeNotionDatabaseID(rec.DatabaseID)
		}
		if strings.TrimSpace(rec.APIKey) != "" {
			apiKey = strings.TrimSpace(rec.APIKey)
		}
	}
	return dbID, apiKey, apiKey != "" && dbID != ""
}

func (cp *ControlPlane) handleNotionConfig(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		dbID, apiKey, configured := cp.resolveNotionConfig()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"configured":     configured,
			"database_id":    dbID,
			"api_key_masked": MaskNotionKey(apiKey),
		})
	case http.MethodPost:
		var req struct {
			DatabaseID string `json:"database_id"`
			APIKey     string `json:"api_key"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		normDBID := NormalizeNotionDatabaseID(req.DatabaseID)
		if err := cp.store.SaveNotionConfig(normDBID, strings.TrimSpace(req.APIKey)); err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		dbID, apiKey, configured := cp.resolveNotionConfig()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"configured":     configured,
			"database_id":    dbID,
			"api_key_masked": MaskNotionKey(apiKey),
		})
	default:
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
	}
}

func (cp *ControlPlane) handleNotionSync(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req struct {
		ResourceID   string `json:"resource_id"`
		NotionPageID string `json:"notion_page_id"`
		DatabaseID   string `json:"database_id"`
		APIKey       string `json:"api_key"`
		Direction    string `json:"direction"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), 400)
		return
	}

	if strings.TrimSpace(req.DatabaseID) != "" || strings.TrimSpace(req.APIKey) != "" {
		_ = cp.store.SaveNotionConfig(NormalizeNotionDatabaseID(req.DatabaseID), strings.TrimSpace(req.APIKey))
	}

	dbID, apiKey, configured := cp.resolveNotionConfig()
	if !configured {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusServiceUnavailable)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "notion not configured: set NOTION_API_KEY or configure Notion Database ID & API Key in the Free Resources panel"})
		return
	}

	syncOne := func(res *store.FreeResourceRecord, pageID string) (string, string, error) {
		if pageID == "" {
			foundID, err := cp.notionFindPageByNameWithConfig(dbID, apiKey, res.Name)
			if err != nil {
				return "", "", err
			}
			pageID = foundID
		}

		props := cp.notionBuildProperties(res)
		if pageID == "" {
			newID, err := cp.notionCreatePageWithConfig(dbID, apiKey, props)
			if err != nil {
				return "", "", err
			}
			return newID, "created", nil
		}
		if err := cp.notionUpdatePageWithConfig(apiKey, pageID, props); err != nil {
			return "", "", err
		}
		return pageID, "updated", nil
	}

	if req.ResourceID == "" || req.ResourceID == "all" {
		dir := strings.ToLower(strings.TrimSpace(req.Direction))
		if dir == "" {
			dir = "push"
		}

		var pulled, pullCreated, pullUpdated int
		var synced, created, updated int
		var failed []map[string]string

		if dir == "pull" || dir == "both" {
			pCount, pCreated, pUpdated, pErr := cp.notionPullFromDatabase(dbID, apiKey)
			pulled = pCount
			pullCreated = pCreated
			pullUpdated = pUpdated
			if pErr != nil {
				failed = append(failed, map[string]string{"name": "notion_pull", "error": pErr.Error()})
			}
		}

		if dir == "push" || dir == "both" {
			resources, err := cp.store.ListFreeResources(nil, nil)
			if err != nil {
				http.Error(w, err.Error(), 500)
				return
			}
			for _, res := range resources {
				id, action, err := syncOne(&res, "")
				if err != nil {
					failed = append(failed, map[string]string{"name": res.Name, "error": err.Error()})
					continue
				}
				synced++
				if action == "created" {
					created++
				} else {
					updated++
				}
				_ = id
			}
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status":       "synced",
			"database_id":  dbID,
			"direction":    dir,
			"pulled":       pulled,
			"pull_created": pullCreated,
			"pull_updated": pullUpdated,
			"synced":       synced,
			"created":      created,
			"updated":      updated,
			"failed":       failed,
		})
		return
	}

	res, err := cp.store.GetFreeResource(req.ResourceID)
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}

	id, action, err := syncOne(res, req.NotionPageID)
	if err != nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadGateway)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "notion api error: " + err.Error()})
		return
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{
		"status":         "synced",
		"database_id":    dbID,
		"notion_page_id": id,
		"action":         action,
	})
}

func (cp *ControlPlane) notionRequestWithKey(apiKey, method, path string, body any) ([]byte, int, error) {
	base := strings.TrimRight(cp.notionBaseURL, "/")
	if base == "" {
		base = "https://api.notion.com/v1"
	}
	u := base + path
	var bodyReader io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, 0, err
		}
		bodyReader = bytes.NewReader(b)
	}

	req, err := http.NewRequest(method, u, bodyReader)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Authorization", "Bearer "+apiKey)
	req.Header.Set("Notion-Version", "2022-06-28")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "Mozilla/5.0 (compatible; Google-Agent; +https://developers.google.com/crawling/docs/crawlers-fetchers/google-agent)")

	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()

	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode >= 400 {
		return nil, resp.StatusCode, fmt.Errorf("%d %s", resp.StatusCode, string(respBody))
	}
	return respBody, resp.StatusCode, nil
}

func (cp *ControlPlane) notionFindPageByNameWithConfig(dbID, apiKey, name string) (string, error) {
	filter := map[string]any{
		"property": "名称",
		"title": map[string]any{
			"equals": name,
		},
	}
	body := map[string]any{
		"filter":    filter,
		"page_size": 1,
	}
	respBody, _, err := cp.notionRequestWithKey(apiKey, "POST", "/databases/"+dbID+"/query", body)
	if err != nil {
		return "", err
	}
	var result struct {
		Results []struct {
			ID string `json:"id"`
		} `json:"results"`
	}
	if err := json.Unmarshal(respBody, &result); err != nil {
		return "", err
	}
	if len(result.Results) == 0 {
		return "", nil
	}
	return result.Results[0].ID, nil
}

func (cp *ControlPlane) notionCreatePageWithConfig(dbID, apiKey string, props map[string]any) (string, error) {
	body := map[string]any{
		"parent": map[string]any{
			"database_id": dbID,
		},
		"properties": props,
	}
	respBody, statusCode, err := cp.notionRequestWithKey(apiKey, "POST", "/pages", body)
	if err != nil {
		if statusCode == 400 && strings.Contains(err.Error(), "data_source") {
			body["parent"] = map[string]any{
				"type":           "data_source_id",
				"data_source_id": dbID,
			}
			respBody, _, err = cp.notionRequestWithKey(apiKey, "POST", "/pages", body)
			if err != nil {
				return "", err
			}
		} else {
			return "", err
		}
	}
	var result struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(respBody, &result); err != nil {
		return "", err
	}
	return result.ID, nil
}

func (cp *ControlPlane) notionUpdatePageWithConfig(apiKey, pageID string, props map[string]any) error {
	body := map[string]any{
		"properties": props,
	}
	_, _, err := cp.notionRequestWithKey(apiKey, "PATCH", "/pages/"+pageID, body)
	return err
}

func (cp *ControlPlane) notionPullFromDatabase(dbID, apiKey string) (int, int, int, error) {
	respBody, _, err := cp.notionRequestWithKey(apiKey, "POST", "/databases/"+dbID+"/query", map[string]any{"page_size": 100})
	if err != nil {
		return 0, 0, 0, err
	}
	var payload struct {
		Results []struct {
			Properties map[string]map[string]any `json:"properties"`
		} `json:"results"`
	}
	if err := json.Unmarshal(respBody, &payload); err != nil {
		return 0, 0, 0, err
	}

	extractText := func(prop map[string]any) string {
		if prop == nil {
			return ""
		}
		for _, key := range []string{"title", "rich_text"} {
			if arr, ok := prop[key].([]any); ok {
				var parts []string
				for _, item := range arr {
					if m, ok := item.(map[string]any); ok {
						if pt, ok := m["plain_text"].(string); ok && pt != "" {
							parts = append(parts, pt)
						} else if txt, ok := m["text"].(map[string]any); ok {
							if c, ok := txt["content"].(string); ok {
								parts = append(parts, c)
							}
						}
					}
				}
				return strings.TrimSpace(strings.Join(parts, ""))
			}
		}
		if sel, ok := prop["select"].(map[string]any); ok {
			if n, ok := sel["name"].(string); ok {
				return strings.TrimSpace(n)
			}
		}
		if st, ok := prop["status"].(map[string]any); ok {
			if n, ok := st["name"].(string); ok {
				return strings.TrimSpace(n)
			}
		}
		if u, ok := prop["url"].(string); ok {
			return strings.TrimSpace(u)
		}
		return ""
	}

	var pulled, created, updated int
	for _, page := range payload.Results {
		props := page.Properties
		name := extractText(props["名称"])
		if name == "" {
			name = extractText(props["Name"])
		}
		if name == "" {
			for _, v := range props {
				if t, ok := v["type"].(string); ok && t == "title" {
					name = extractText(v)
					if name != "" {
						break
					}
				}
			}
		}
		if name == "" {
			continue
		}
		category := extractText(props["类别"])
		if category == "" {
			category = extractText(props["Category"])
		}
		if category == "" {
			category = "其他"
		}
		status := extractText(props["状态"])
		if status == "" {
			status = extractText(props["Status"])
		}
		if status == "" {
			status = "正常"
		}
		quota := extractText(props["免费额度"])
		if quota == "" {
			quota = extractText(props["Quota"])
		}
		note := extractText(props["备注"])
		if note == "" {
			note = extractText(props["Note"])
		}
		link := extractText(props["链接"])
		if link == "" {
			link = extractText(props["Link"])
		}

		var expPtr *time.Time
		if dateProp := props["到期日"]; dateProp != nil {
			if dObj, ok := dateProp["date"].(map[string]any); ok {
				if startStr, ok := dObj["start"].(string); ok && len(startStr) >= 10 {
					if t, err := time.Parse("2006-01-02", startStr[:10]); err == nil {
						expPtr = &t
					}
				}
			}
		}

		_, action, uErr := cp.store.UpsertFreeResourceByName(name, category, status, expPtr, quota, note, link)
		if uErr == nil {
			pulled++
			if action == "created" {
				created++
			} else {
				updated++
			}
		}
	}
	return pulled, created, updated, nil
}

func (cp *ControlPlane) notionBuildProperties(res *store.FreeResourceRecord) map[string]any {
	props := map[string]any{
		"名称": map[string]any{
			"title": []map[string]any{
				{"text": map[string]any{"content": res.Name}},
			},
		},
		"类别": map[string]any{
			"select": map[string]any{"name": res.Category},
		},
		"状态": map[string]any{
			"select": map[string]any{"name": res.Status},
		},
		"免费额度": map[string]any{
			"rich_text": []map[string]any{
				{"text": map[string]any{"content": res.Quota}},
			},
		},
		"备注": map[string]any{
			"rich_text": []map[string]any{
				{"text": map[string]any{"content": res.Note}},
			},
		},
	}

	if res.ExpiresAt > 0 {
		t := time.Unix(res.ExpiresAt, 0).UTC()
		props["到期日"] = map[string]any{
			"date": map[string]any{
				"start": t.Format("2006-01-02"),
			},
		}
	} else {
		props["到期日"] = map[string]any{
			"date": nil,
		}
	}

	if res.Link != "" {
		props["链接"] = map[string]any{
			"url": res.Link,
		}
	}

	return props
}

func (cp *ControlPlane) handleRegister(w http.ResponseWriter, r *http.Request) {
	var req protocol.RegisterRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	id, sec, err := cp.store.ExchangeBootstrapToken(
		req.BootstrapToken, req.Hostname, req.OS, req.Arch, r.RemoteAddr,
	)
	if err != nil {
		http.Error(w, err.Error(), 401)
		return
	}
	log.Printf("[+] Node registered (UUIDv7): %s (%s)", id, req.Hostname)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(protocol.RegisterResponse{
		NodeID:     id,
		NodeSecret: sec,
	})
}

func buildSessionHTTPClient(session *yamux.Session) (*http.Client, *http.Transport) {
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return session.Open()
		},
		MaxIdleConns:        8,
		MaxIdleConnsPerHost: 8,
		IdleConnTimeout:     60 * time.Second,
	}
	return &http.Client{
		Timeout:   15 * time.Second,
		Transport: tr,
	}, tr
}

func (cp *ControlPlane) handleTunnel(w http.ResponseWriter, r *http.Request) {
	nodeID := r.Header.Get("X-Node-ID")
	secret := r.Header.Get("X-Node-Secret")
	if !cp.store.AuthenticateNode(nodeID, secret, r.RemoteAddr) {
		http.Error(w, "unauthorized", 401)
		return
	}

	ws, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	cfg := yamux.DefaultConfig()
	cfg.KeepAliveInterval = 20 * time.Second
	session, err := yamux.Client(tunnel.NewWSConn(ws), cfg)
	if err != nil {
		_ = ws.Close()
		return
	}

	// Evict and close any stale half-open Yamux session from a restarted agent instance (per tailcat commit 1fde774)
	if prevSess, loaded := cp.sessions.LoadAndDelete(nodeID); loaded && prevSess != nil {
		_ = prevSess.(*yamux.Session).Close()
	}
	client, tr := buildSessionHTTPClient(session)
	cp.sessions.Store(nodeID, session)
	cp.agentClients.Store(nodeID, client)
	cp.lastOnlineState.Store(nodeID, true)
	log.Printf("[+] Tunnel connected (reversed): %s", nodeID)

	// Immediately collect first metrics snapshot, re-sync Caddy routes & restore persisted Keepalive on connect
	go func() {
		_, _ = cp.pollSingleNodeMetrics(nodeID)
		_ = cp.syncCaddyToNode(nodeID)
		cp.syncKeepaliveToNode(nodeID)
	}()

	<-session.CloseChan()
	tr.CloseIdleConnections()
	cp.sessions.CompareAndDelete(nodeID, session)
	cp.agentClients.CompareAndDelete(nodeID, client)
	log.Printf("[-] Tunnel disconnected: %s", nodeID)
}

func (cp *ControlPlane) newAgentClient(nodeID string) (*http.Client, error) {
	if c, ok := cp.agentClients.Load(nodeID); ok {
		if s, sOk := cp.sessions.Load(nodeID); sOk && !s.(*yamux.Session).IsClosed() {
			return c.(*http.Client), nil
		}
	}
	val, ok := cp.sessions.Load(nodeID)
	if !ok {
		return nil, io.EOF
	}
	session := val.(*yamux.Session)
	if session.IsClosed() {
		return nil, io.EOF
	}
	client, _ := buildSessionHTTPClient(session)
	cp.agentClients.Store(nodeID, client)
	return client, nil
}

func (cp *ControlPlane) newAgentClientWithTimeout(nodeID string, timeout time.Duration) (*http.Client, error) {
	base, err := cp.newAgentClient(nodeID)
	if err != nil {
		return nil, err
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: base.Transport,
	}, nil
}

func (cp *ControlPlane) getBreaker() *circuit.Registry {
	cp.breakerOnce.Do(func() {
		if cp.breaker == nil {
			cp.breaker = circuit.NewRegistry(3, 60*time.Second)
		}
	})
	return cp.breaker
}

func (cp *ControlPlane) pollSingleNodeMetrics(nodeID string) (*protocol.NodeMetrics, error) {
	c, err := cp.newAgentClient(nodeID)
	if err != nil {
		cp.getBreaker().ObserveFailure(nodeID)
		return nil, err
	}
	start := time.Now()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://agent/rpc/metrics", nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.Do(req)
	if err != nil {
		cp.getBreaker().ObserveFailure(nodeID)
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		cp.getBreaker().ObserveFailure(nodeID)
		return nil, fmt.Errorf("agent metrics status %d", resp.StatusCode)
	}
	var m protocol.NodeMetrics
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&m); err != nil {
		cp.getBreaker().ObserveFailure(nodeID)
		return nil, err
	}
	cp.getBreaker().ObserveSuccess(nodeID, time.Since(start))
	cp.metricsCache.Store(nodeID, m)
	_ = cp.store.TouchNodeLastSeen(nodeID)

	nowUnix := time.Now().Unix()
	if m.Timestamp > 0 {
		nowUnix = m.Timestamp
	}
	shouldRecord := true
	if prevVal, ok := cp.lastHistoryWrite.Load(nodeID); ok {
		if nowUnix-prevVal.(int64) < 60 {
			shouldRecord = false
		}
	}
	if shouldRecord {
		cp.lastHistoryWrite.Store(nodeID, nowUnix)
		_ = cp.store.RecordNodeMetricsSample(nodeID, m.CPUPercent, m.MemPercent, m.MemUsedMB, m.NetRxBps, m.NetTxBps, m.CPUTempC, nowUnix)
	}
	return &m, nil
}

func startMetricsCollector(cp *ControlPlane) {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()

	for range ticker.C {
		var wg sync.WaitGroup
		cp.sessions.Range(func(key, value any) bool {
			nodeID := key.(string)
			sess := value.(*yamux.Session)
			if sess.IsClosed() {
				return true
			}
			wg.Add(1)
			go func(id string) {
				defer wg.Done()
				_, _ = cp.pollSingleNodeMetrics(id)
			}(nodeID)
			return true
		})
		wg.Wait()
		_ = cp.store.PruneMetricsHistoryBefore(time.Now().Add(-24 * time.Hour).Unix())
	}
}

func (cp *ControlPlane) syncCaddyToNode(nodeID string) error {
	client, err := cp.newAgentClient(nodeID)
	if err != nil {
		return fmt.Errorf("node %s not connected", nodeID)
	}

	routes, err := cp.store.ListProxyRoutes()
	if err != nil {
		return fmt.Errorf("failed to list proxy routes: %w", err)
	}

	var routeRules []protocol.RouteRule
	var certs []protocol.CertPair
	certMap := make(map[string]bool)

	for _, r := range routes {
		if r.NodeID == nodeID {
			routeRules = append(routeRules, protocol.RouteRule{
				ID:       r.ID,
				Domain:   r.Domain,
				Upstream: r.Upstream,
			})
			if r.CertID != "" && !certMap[r.CertID] {
				certMap[r.CertID] = true
				cert, err := cp.store.GetCertificate(r.CertID)
				if err != nil {
					log.Printf("[ERROR] Failed to load certificate %s for route %s (%s): %v", r.CertID, r.ID, r.Domain, err)
				} else if cert != nil {
					certs = append(certs, protocol.CertPair{
						CertPEM: cert.CertPEM,
						KeyPEM:  cert.KeyPEM,
					})
				}
			}
		}
	}

	payload := protocol.CaddySyncPayload{
		Routes:       routeRules,
		Certificates: certs,
		DryRun:       false,
	}
	payloadJSON, _ := json.Marshal(payload)
	// Record sync attempt timestamp on both success and failure so failing nodes back off to the 5m interval.
	cp.lastCaddySync.Store(nodeID, time.Now().Unix())
	resp, err := client.Post("http://agent/rpc/caddy/sync", "application/json", bytes.NewReader(payloadJSON))
	if err != nil {
		_ = cp.store.UpdateProxyRouteSyncStatusByNode(nodeID, "degraded")
		return fmt.Errorf("failed to sync caddy to agent %s: %w", nodeID, err)
	}
	defer resp.Body.Close()

	var syncRes protocol.CaddySyncResponse
	_ = json.NewDecoder(resp.Body).Decode(&syncRes)
	if syncRes.Success {
		_ = cp.store.UpdateProxyRouteSyncStatusByNode(nodeID, "synced")
	} else {
		_ = cp.store.UpdateProxyRouteSyncStatusByNode(nodeID, "degraded")
	}
	log.Printf("[+] Caddy sync sent to agent %s (success=%v)", nodeID, syncRes.Success)
	return nil
}

func (cp *ControlPlane) handleCreateToken(w http.ResponseWriter, r *http.Request) {
	tok, err := cp.store.CreateBootstrapToken(time.Hour)
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{"bootstrap_token": tok})
}

func (cp *ControlPlane) handleListTokens(w http.ResponseWriter, r *http.Request) {
	tokens, err := cp.store.ListBootstrapTokens()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(tokens)
}

func (cp *ControlPlane) handleDeleteToken(w http.ResponseWriter, r *http.Request) {
	tok := r.PathValue("token")
	if err := cp.store.DeleteBootstrapToken(tok); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			http.Error(w, "token not found", http.StatusNotFound)
			return
		}
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{"revoked": tok})
}

func (cp *ControlPlane) handleDeleteNode(w http.ResponseWriter, r *http.Request) {
	nodeID := r.PathValue("id")
	if err := cp.store.DeleteNode(nodeID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			http.Error(w, "node not found", http.StatusNotFound)
			return
		}
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if sessVal, ok := cp.sessions.LoadAndDelete(nodeID); ok {
		_ = sessVal.(*yamux.Session).Close()
	}
	cp.agentClients.Delete(nodeID)
	cp.metricsCache.Delete(nodeID)
	cp.telemetryCache.Delete(nodeID)
	cp.lastHistoryWrite.Delete(nodeID)
	cp.lastCaddySync.Delete(nodeID)
	cp.lastOnlineState.Delete(nodeID)
	cp.recordAudit(r, "node_delete", nodeID, "", "", "ok")
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{"deleted": nodeID})
}

func applyCachedMetrics(node *store.NodeRecord, m protocol.NodeMetrics) {
	node.CPUPercent = m.CPUPercent
	node.MemUsedMB = m.MemUsedMB
	node.MemTotalMB = m.MemTotalMB
	node.MemPercent = m.MemPercent
	node.DiskUsedGB = m.DiskUsedGB
	node.DiskTotalGB = m.DiskTotalGB
	node.NetRxBps = m.NetRxBps
	node.NetTxBps = m.NetTxBps
	node.CPUTempC = m.CPUTempC
	node.Load1 = m.Load1
	node.UptimeSec = m.UptimeSec
}

func (cp *ControlPlane) enrichNodesWithMetrics(nodes []store.NodeRecord) []store.NodeRecord {
	since24h := time.Now().Add(-24 * time.Hour).Unix()
	for i := range nodes {
		if s, ok := cp.sessions.Load(nodes[i].ID); ok && !s.(*yamux.Session).IsClosed() {
			nodes[i].Online = true
			if cached, mOk := cp.metricsCache.Load(nodes[i].ID); mOk {
				applyCachedMetrics(&nodes[i], cached.(protocol.NodeMetrics))
			} else if fresh, err := cp.pollSingleNodeMetrics(nodes[i].ID); err == nil && fresh != nil {
				applyCachedMetrics(&nodes[i], *fresh)
			}
		}
		cb := cp.getBreaker().Snapshot(nodes[i].ID)
		nodes[i].CircuitState = string(cb.State)
		nodes[i].ConsecutiveFailures = cb.ConsecutiveFailures
		nodes[i].LatencyMs = cb.LatencyMs
		nodes[i].AdaptiveWeight = cb.AdaptiveWeight
		if hist, err := cp.store.GetNodeMetricsHistory(nodes[i].ID, since24h, 36); err == nil && len(hist) > 0 {
			nodes[i].History = hist
		}
	}
	return nodes
}

func (cp *ControlPlane) handleListNodes(w http.ResponseWriter, r *http.Request) {
	nodes, err := cp.store.ListNodes()
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	nodes = cp.enrichNodesWithMetrics(nodes)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(nodes)
}

func (cp *ControlPlane) handleNodeMetrics(w http.ResponseWriter, r *http.Request) {
	nodeID := r.PathValue("id")
	m, err := cp.pollSingleNodeMetrics(nodeID)
	if err != nil {
		if errors.Is(err, io.EOF) {
			http.Error(w, "node offline", 503)
			return
		}
		http.Error(w, err.Error(), 502)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(m)
}

func (cp *ControlPlane) handleNodeExec(w http.ResponseWriter, r *http.Request) {
	nodeID := r.PathValue("id")
	body, _ := io.ReadAll(io.LimitReader(r.Body, 4<<20))
	var execReq protocol.ExecRequest
	_ = json.Unmarshal(body, &execReq)
	cmdSummary := strings.TrimSpace(execReq.Command)
	if len(cmdSummary) > 200 {
		cmdSummary = cmdSummary[:200] + "..."
	}

	c, err := cp.newAgentClientWithTimeout(nodeID, 5*time.Minute)
	if err != nil {
		cp.recordAudit(r, "exec", nodeID, "", cmdSummary, "error")
		http.Error(w, "node offline", 503)
		return
	}
	req, err := http.NewRequestWithContext(r.Context(), http.MethodPost, "http://agent/rpc/exec", bytes.NewReader(body))
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.Do(req)
	if err != nil {
		cp.recordAudit(r, "exec", nodeID, "", cmdSummary, "error")
		http.Error(w, err.Error(), 502)
		return
	}
	defer resp.Body.Close()
	status := "ok"
	if resp.StatusCode >= 400 {
		status = "error"
	}
	cp.recordAudit(r, "exec", nodeID, "", cmdSummary, status)
	w.Header().Set("Content-Type", "application/json")
	_, _ = io.Copy(w, io.LimitReader(resp.Body, 4<<20))
}

func (cp *ControlPlane) handleCreatePTYTicket(w http.ResponseWriter, r *http.Request) {
	nodeID := r.PathValue("id")
	if nodeID == "" {
		http.Error(w, "missing node id", http.StatusBadRequest)
		return
	}
	ticket, err := cp.issuePTYTicket(nodeID)
	if err != nil {
		http.Error(w, "failed to issue pty ticket", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"ticket":     ticket,
		"expires_in": 30,
	})
}

func (cp *ControlPlane) handleNodePTY(w http.ResponseWriter, r *http.Request) {
	if !checkWebSocketOrigin(r) {
		http.Error(w, "Forbidden: invalid WebSocket Origin", http.StatusForbidden)
		return
	}
	nodeID := r.PathValue("id")
	val, ok := cp.sessions.Load(nodeID)
	if !ok {
		http.Error(w, "node offline", 503)
		return
	}
	if allowed, reason := cp.acquirePTYSlot(nodeID); !allowed {
		cp.recordAudit(r, "pty_rejected", nodeID, "", reason, "rejected")
		http.Error(w, "Too Many PTY Sessions: "+reason, http.StatusTooManyRequests)
		return
	}
	startedAt := time.Now()
	cp.recordAudit(r, "pty_open", nodeID, "", "", "ok")
	defer func() {
		cp.releasePTYSlot(nodeID)
		cp.recordAudit(r, "pty_close", nodeID, "", fmt.Sprintf("duration=%s", time.Since(startedAt).Round(time.Second)), "ok")
	}()
	session := val.(*yamux.Session)

	proxy := &httputil.ReverseProxy{
		Director: func(req *http.Request) {
			req.URL.Scheme = "http"
			req.URL.Host = "agent"
			req.URL.Path = "/rpc/pty"
			req.URL.RawPath = ""
			req.URL.RawQuery = ""
			req.Host = "agent"
			req.Header.Del("Authorization")
			req.Header.Del("X-Admin-Key")
			req.Header.Del("Cookie")
		},
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return session.Open()
			},
		},
	}
	proxy.ServeHTTP(w, r)
}

type dnsProviderPublicView struct {
	ID                    string `json:"id"`
	Name                  string `json:"name"`
	ProviderType          string `json:"provider_type"`
	CredentialsConfigured bool   `json:"credentials_configured"`
	CreatedAt             int64  `json:"created_at"`
}

func (cp *ControlPlane) handleDNSProviders(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		providers, err := cp.store.ListDNSProviders()
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		views := make([]dnsProviderPublicView, 0, len(providers))
		for _, p := range providers {
			views = append(views, dnsProviderPublicView{
				ID:                    p.ID,
				Name:                  p.Name,
				ProviderType:          p.ProviderType,
				CredentialsConfigured: strings.TrimSpace(p.CredentialsJSON) != "",
				CreatedAt:             p.CreatedAt,
			})
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(views)
	case http.MethodPost:
		var req struct {
			Name            string `json:"name"`
			ProviderType    string `json:"provider_type"`
			CredentialsJSON string `json:"credentials_json"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		id, err := cp.store.CreateDNSProvider(req.Name, req.ProviderType, req.CredentialsJSON)
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"id": id})
	}
}

func (cp *ControlPlane) handleCertificates(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		certs, err := cp.store.ListCertificates()
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		for i := range certs {
			certs[i].KeyPEM = ""
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(certs)
	case http.MethodPost:
		var req struct {
			Domain        string `json:"domain"`
			DNSProviderID string `json:"dns_provider_id"`
			ACMEEnv       string `json:"acme_env"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		dnsProvider, err := cp.store.GetDNSProvider(req.DNSProviderID)
		if err != nil {
			http.Error(w, "DNS provider not found", 404)
			return
		}
		result, err := cp.issuer.IssueCertificate(req.Domain, dnsProvider.ProviderType, dnsProvider.CredentialsJSON, req.ACMEEnv)
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		id, err := cp.store.CreateCertificate(req.Domain, req.DNSProviderID, req.ACMEEnv, result.CertPEM, result.KeyPEM)
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"id": id})
	}
}

func (cp *ControlPlane) handleProxyRoutes(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		routes, err := cp.store.ListProxyRoutes()
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(routes)
	case http.MethodPost:
		var req struct {
			NodeID   string `json:"node_id"`
			Domain   string `json:"domain"`
			Upstream string `json:"upstream"`
			CertID   string `json:"cert_id"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		routeID, err := cp.store.CreateProxyRoute(req.NodeID, req.Domain, req.Upstream, &req.CertID)
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		if err := cp.syncCaddyToNode(req.NodeID); err != nil {
			log.Printf("[!] Failed to sync caddy to agent %s: %v", req.NodeID, err)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"id": routeID})
	}
}

func (cp *ControlPlane) handleDeleteProxyRoute(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	route, err := cp.store.GetProxyRoute(id)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			http.Error(w, "route not found", http.StatusNotFound)
			return
		}
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if err := cp.store.DeleteProxyRoute(id); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if err := cp.syncCaddyToNode(route.NodeID); err != nil {
		log.Printf("[!] Failed to sync caddy after deleting route %s on agent %s: %v", id, route.NodeID, err)
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{"deleted": id})
}

func (cp *ControlPlane) handleNodeTags(w http.ResponseWriter, r *http.Request) {
	nodeID := r.PathValue("id")
	var req struct {
		Tags []string `json:"tags"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	tagsStr, _ := json.Marshal(req.Tags)
	err := cp.store.UpdateNodeTags(nodeID, string(tagsStr))
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	nodes, _ := cp.store.ListNodes()
	nodes = cp.enrichNodesWithMetrics(nodes)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(nodes)
}

func (cp *ControlPlane) handleListStacks(w http.ResponseWriter, r *http.Request) {
	stacks, err := cp.store.ListComposeStacks()
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(stacks)
}

func nodeMatchesTargetTag(node store.NodeRecord, targetTag string) bool {
	t := strings.TrimSpace(targetTag)
	if t == "" || strings.EqualFold(t, "all") || t == "*" {
		return true
	}
	if node.ID == t || strings.EqualFold(node.Hostname, t) {
		return true
	}
	var parsedTags []string
	if err := json.Unmarshal([]byte(node.Tags), &parsedTags); err == nil {
		for _, tag := range parsedTags {
			if strings.EqualFold(strings.TrimSpace(tag), t) {
				return true
			}
		}
		return false
	}
	// Legacy non-JSON comma-separated tag list: match exact tokens only, never substrings
	raw := strings.TrimSpace(node.Tags)
	if raw == "" || raw == "{}" || raw == "[]" {
		return false
	}
	for _, part := range strings.Split(raw, ",") {
		if strings.EqualFold(strings.TrimSpace(part), t) {
			return true
		}
	}
	return false
}

func (cp *ControlPlane) runComposeDeployJob(ctx context.Context, cancel context.CancelFunc, jobID, stackID, name, yamlContent, envContent string, clearEnv bool, targets []store.NodeRecord) {
	defer func() {
		cancel()
		cp.composeJobCancels.Delete(jobID)
	}()

	payload, _ := json.Marshal(protocol.ComposeDeployRequest{
		Name:        name,
		YAMLContent: yamlContent,
		EnvContent:  envContent,
		ClearEnv:    clearEnv,
	})

	var mu sync.Mutex
	var deployedNodes []string
	var deployErrors []string
	completed := 0

	sem := make(chan struct{}, 8)
	var wg sync.WaitGroup
	for _, node := range targets {
		wg.Add(1)
		go func(n store.NodeRecord) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				return
			}

			var errStr string
			var okNode bool
			client, err := cp.newAgentClientWithTimeout(n.ID, 11*time.Minute)
			if err != nil {
				errStr = fmt.Sprintf("%s: node offline (%v)", n.Hostname, err)
			} else {
				httpReq, reqErr := http.NewRequestWithContext(ctx, http.MethodPost, "http://agent/rpc/compose/deploy", bytes.NewReader(payload))
				if reqErr != nil {
					errStr = fmt.Sprintf("%s: %v", n.Hostname, reqErr)
				} else {
					httpReq.Header.Set("Content-Type", "application/json")
					resp, err := client.Do(httpReq)
					if err != nil {
						errStr = fmt.Sprintf("%s: %v", n.Hostname, err)
					} else {
						var deployRes protocol.ComposeDeployResponse
						_ = json.NewDecoder(resp.Body).Decode(&deployRes)
						resp.Body.Close()
						if deployRes.Success {
							okNode = true
						} else {
							errMsg := deployRes.Error
							if errMsg == "" {
								errMsg = deployRes.Output
							}
							errStr = fmt.Sprintf("%s: %s", n.Hostname, errMsg)
						}
					}
				}
			}

			mu.Lock()
			completed++
			if okNode {
				deployedNodes = append(deployedNodes, n.ID)
			} else if errStr != "" {
				deployErrors = append(deployErrors, errStr)
			}
			if ctx.Err() == nil {
				_ = cp.store.UpdateComposeDeployJob(jobID, "running", completed, deployedNodes, deployErrors)
			}
			mu.Unlock()
		}(node)
	}
	wg.Wait()

	if ctx.Err() != nil {
		return
	}

	status := "pending"
	if len(deployedNodes) > 0 && len(deployErrors) == 0 {
		status = "deployed"
	} else if len(deployErrors) > 0 {
		status = "failed"
	}
	_ = cp.store.UpdateComposeDeployJob(jobID, status, completed, deployedNodes, deployErrors)
	_ = cp.store.UpdateComposeStackStatus(stackID, status)
}

func (cp *ControlPlane) handleCreateStack(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name        string `json:"name"`
		TargetTag   string `json:"target_tag"`
		YAMLContent string `json:"yaml_content"`
		EnvContent  string `json:"env_content"`
		ClearEnv    bool   `json:"clear_env"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4<<20)).Decode(&req); err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" {
		http.Error(w, "stack name is required", http.StatusBadRequest)
		return
	}
	running, err := cp.store.HasRunningComposeJobByName(req.Name)
	if err != nil {
		http.Error(w, "failed to check running deployments: "+err.Error(), http.StatusInternalServerError)
		return
	}
	if running {
		http.Error(w, "a deployment for stack "+req.Name+" is already running", http.StatusConflict)
		return
	}
	id, created, resolvedEnv, err := cp.store.UpsertComposeStack(req.Name, req.TargetTag, req.YAMLContent, req.EnvContent, req.ClearEnv)
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}

	targets, err := cp.matchingOnlineNodes(req.TargetTag)
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}

	jobID, err := cp.store.CreateComposeDeployJob(id, req.Name, req.TargetTag, len(targets))
	if err != nil {
		if created {
			_ = cp.store.DeleteComposeStack(id)
		}
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			http.Error(w, "a deployment for stack "+req.Name+" is already running", http.StatusConflict)
			return
		}
		http.Error(w, err.Error(), 500)
		return
	}
	cp.store.PruneOldComposeDeployJobs(id, 20)
	cp.recordAudit(r, "compose_deploy", id, req.Name, fmt.Sprintf("target=%s nodes=%d has_env=%v", req.TargetTag, len(targets), resolvedEnv != ""), "ok")

	if len(targets) == 0 {
		_ = cp.store.UpdateComposeDeployJob(jobID, "pending", 0, nil, nil)
		_ = cp.store.UpdateComposeStackStatus(id, "pending")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusAccepted)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":             id,
			"job_id":         jobID,
			"status":         "pending",
			"total_nodes":    0,
			"deployed_nodes": []string{},
			"errors":         []string{},
		})
		return
	}

	_ = cp.store.UpdateComposeStackStatus(id, "deploying")
	deployCtx, deployCancel := context.WithCancel(context.Background())
	cp.composeJobCancels.Store(jobID, deployCancel)
	go cp.runComposeDeployJob(deployCtx, deployCancel, jobID, id, req.Name, req.YAMLContent, resolvedEnv, req.ClearEnv, targets)

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusAccepted)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"id":             id,
		"job_id":         jobID,
		"status":         "running",
		"total_nodes":    len(targets),
		"deployed_nodes": []string{},
		"errors":         []string{},
	})
}

func (cp *ControlPlane) handleGetComposeJob(w http.ResponseWriter, r *http.Request) {
	jobID := r.PathValue("id")
	job, err := cp.store.GetComposeDeployJob(jobID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			http.Error(w, "compose deploy job not found", http.StatusNotFound)
			return
		}
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(job)
}

func (cp *ControlPlane) syncKeepaliveToNode(nodeID string) {
	enabled, cpuPct, err := cp.store.GetNodeKeepalive(nodeID)
	if err != nil || !enabled {
		return
	}
	client, err := cp.newAgentClient(nodeID)
	if err != nil {
		return
	}
	payload, _ := json.Marshal(protocol.KeepaliveConfigRequest{
		Enabled:          true,
		TargetCPUPercent: float64(cpuPct),
	})
	resp, err := client.Post("http://agent/rpc/keepalive/config", "application/json", bytes.NewReader(payload))
	if err != nil {
		log.Printf("[!] Failed to replay keepalive config to node %s: %v", nodeID, err)
		return
	}
	resp.Body.Close()
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		log.Printf("[+] Replayed persisted Keepalive config to node %s (target_cpu=%d%%)", nodeID, cpuPct)
	}
}

func (cp *ControlPlane) handleNodeKeepalive(w http.ResponseWriter, r *http.Request) {
	nodeID := r.PathValue("id")
	var req protocol.KeepaliveConfigRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		http.Error(w, "invalid keepalive payload: "+err.Error(), http.StatusBadRequest)
		return
	}
	if req.Enabled {
		if req.TargetCPUPercent <= 0 {
			req.TargetCPUPercent = 20
		} else {
			rounded := math.Round(req.TargetCPUPercent)
			if rounded < 1 {
				rounded = 1
			} else if rounded > 95 {
				rounded = 95
			}
			req.TargetCPUPercent = rounded
		}
	}

	client, err := cp.newAgentClient(nodeID)
	if err != nil {
		http.Error(w, "node offline", http.StatusServiceUnavailable)
		return
	}

	payload, err := json.Marshal(req)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	resp, err := client.Post("http://agent/rpc/keepalive/config", "application/json", bytes.NewReader(payload))
	if err != nil {
		http.Error(w, "failed to reach agent: "+err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		if err := cp.store.UpdateNodeKeepalive(nodeID, req.Enabled, int(req.TargetCPUPercent)); err != nil {
			log.Printf("[WARN] Failed to persist keepalive state for node %s: %v", nodeID, err)
		}
		cp.recordAudit(r, "keepalive_update", nodeID, "", fmt.Sprintf("enabled=%v cpu=%.0f%%", req.Enabled, req.TargetCPUPercent), "ok")
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, io.LimitReader(resp.Body, 1<<20))
}

func startCertRenewalInspector(cp *ControlPlane) {
	ticker := time.NewTicker(6 * time.Hour)
	defer ticker.Stop()

	for range ticker.C {
		expiringCerts, err := cp.store.ListExpiringCertificates(20 * 24 * time.Hour)
		if err != nil {
			log.Printf("[!] Failed to list expiring certificates: %v", err)
			continue
		}

		for _, cert := range expiringCerts {
			if _, renewing := cp.renewingCerts.Load(cert.Domain); renewing {
				continue
			}

			cp.renewingCerts.Store(cert.Domain, true)

			go func(certRecord store.CertificateRecord) {
				defer cp.renewingCerts.Delete(certRecord.Domain)

				dnsProvider, err := cp.store.GetDNSProvider(certRecord.DNSProviderID)
				if err != nil {
					log.Printf("[!] Failed to get DNS provider %s for domain %s: %v", certRecord.DNSProviderID, certRecord.Domain, err)
					return
				}

				result, err := cp.issuer.IssueCertificate(certRecord.Domain, dnsProvider.ProviderType, dnsProvider.CredentialsJSON, certRecord.ACMEEnv)
				if err != nil {
					log.Printf("[!] Failed to auto-renew certificate for domain %s: %v", certRecord.Domain, err)
					return
				}

				if err := cp.store.UpdateCertificate(certRecord.ID, certRecord.Domain, certRecord.DNSProviderID, certRecord.ACMEEnv, result.CertPEM, result.KeyPEM); err != nil {
					log.Printf("[!] Failed to update renewed certificate for domain %s: %v", certRecord.Domain, err)
					return
				}

				routes, err := cp.store.ListProxyRoutes()
				if err != nil {
					log.Printf("[!] Failed to list routes during cert renewal for domain %s: %v", certRecord.Domain, err)
					return
				}

				syncedNodes := make(map[string]bool)
				for _, route := range routes {
					if route.CertID == certRecord.ID && !syncedNodes[route.NodeID] {
						syncedNodes[route.NodeID] = true
						if err := cp.syncCaddyToNode(route.NodeID); err != nil {
							log.Printf("[!] Failed to sync renewed cert to node %s: %v", route.NodeID, err)
						}
					}
				}
				log.Printf("[+] Certificate auto-renewed successfully for domain %s", certRecord.Domain)
			}(cert)
		}
	}
}

func startFailoverInspector(cp *ControlPlane) {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()

	for range ticker.C {
		cp.handleFailoverCheck()
	}
}

func (cp *ControlPlane) handleFailoverCheck() {
	nodes, err := cp.store.ListNodes()
	if err != nil {
		log.Printf("[!] Failover check error: %v", err)
		return
	}
	nodesWithRoutes := make(map[string]bool)
	if allRoutes, err := cp.store.ListProxyRoutes(); err == nil {
		for _, r := range allRoutes {
			nodesWithRoutes[r.NodeID] = true
		}
	}
	now := time.Now().Unix()
	for _, node := range nodes {
		online := false
		if s, ok := cp.sessions.Load(node.ID); ok && !s.(*yamux.Session).IsClosed() {
			online = true
		}
		prevVal, hadPrev := cp.lastOnlineState.Load(node.ID)
		cp.lastOnlineState.Store(node.ID, online)

		if !online {
			if !hadPrev || prevVal.(bool) {
				log.Printf("[!] Node %s (%s) detected offline, marking associated proxy routes degraded", node.ID, node.Hostname)
				_ = cp.store.UpdateProxyRouteSyncStatusByNode(node.ID, "degraded")
			}
			continue
		}

		// Node is online: trigger non-blocking async Caddy sync on recovery or every 5m reconciliation
		triggerAsyncCaddySync := func(targetID string) {
			if _, loaded := cp.caddySyncInFlight.LoadOrStore(targetID, true); loaded {
				return
			}
			go func() {
				defer cp.caddySyncInFlight.Delete(targetID)
				_ = cp.syncCaddyToNode(targetID)
			}()
		}

		if hadPrev && !prevVal.(bool) {
			log.Printf("[+] Node %s (%s) recovered online, re-syncing Caddy routes", node.ID, node.Hostname)
			triggerAsyncCaddySync(node.ID)
			continue
		}

		if nodesWithRoutes[node.ID] {
			lastSync, _ := cp.lastCaddySync.Load(node.ID)
			lastTS, _ := lastSync.(int64)
			if now-lastTS >= 300 {
				triggerAsyncCaddySync(node.ID)
			}
		}
	}
}

func (cp *ControlPlane) handleNodeHistory(w http.ResponseWriter, r *http.Request) {
	nodeID := r.PathValue("id")
	hours := 24
	if hStr := r.URL.Query().Get("hours"); hStr != "" {
		if v, err := strconv.Atoi(hStr); err == nil && v > 0 && v <= 168 {
			hours = v
		}
	}
	points := 48
	if pStr := r.URL.Query().Get("points"); pStr != "" {
		if v, err := strconv.Atoi(pStr); err == nil && v > 0 && v <= 240 {
			points = v
		}
	}
	since := time.Now().Add(-time.Duration(hours) * time.Hour).Unix()
	history, err := cp.store.GetNodeMetricsHistory(nodeID, since, points)
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"node_id": nodeID,
		"hours":   hours,
		"points":  history,
	})
}

func (cp *ControlPlane) resolvePVEConfig() pve.Config {
	if rec, err := cp.store.GetPVEConfig(); err == nil && rec != nil && rec.APIURL != "" && rec.APIToken != "" {
		return pve.Config{
			Name:        rec.Name,
			APIURL:      rec.APIURL,
			APIToken:    rec.APIToken,
			TokenMasked: pve.MaskAPIToken(rec.APIToken),
			InsecureTLS: rec.InsecureTLS,
			Configured:  true,
		}
	}
	envURL := strings.TrimSpace(os.Getenv("PVE_API_URL"))
	envToken := strings.TrimSpace(os.Getenv("PVE_API_TOKEN"))
	insec := true
	if envInsec := os.Getenv("PVE_INSECURE_TLS"); envInsec != "" {
		if b, err := strconv.ParseBool(envInsec); err == nil {
			insec = b
		}
	}
	if envURL != "" && envToken != "" {
		return pve.Config{
			Name:        "Home PVE Host",
			APIURL:      envURL,
			APIToken:    envToken,
			TokenMasked: pve.MaskAPIToken(envToken),
			InsecureTLS: insec,
			Configured:  true,
		}
	}
	return pve.Config{
		Name:        "Proxmox VE Host",
		APIURL:      "https://127.0.0.1:8006",
		InsecureTLS: true,
		Configured:  false,
	}
}

func (cp *ControlPlane) handlePVEOverview(w http.ResponseWriter, r *http.Request) {
	cfg := cp.resolvePVEConfig()
	res := pve.OverviewResponse{
		Configured:  cfg.Configured,
		APIURL:      cfg.APIURL,
		TokenMasked: cfg.TokenMasked,
		InsecureTLS: cfg.InsecureTLS,
		Hosts:       []pve.HostSummary{},
		Guests:      []pve.GuestResource{},
		CheckedAt:   time.Now().Unix(),
	}

	if !cfg.Configured {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(res)
		return
	}

	client, err := pve.NewClient(cfg.APIURL, cfg.APIToken, cfg.InsecureTLS)
	if err != nil {
		res.Error = err.Error()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(res)
		return
	}

	hosts, guests, err := client.FetchOverview(r.Context())
	if err != nil {
		res.Error = err.Error()
	} else {
		res.Hosts = hosts
		res.Guests = guests
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(res)
}

func (cp *ControlPlane) handlePVEConfig(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name        string `json:"name"`
		APIURL      string `json:"api_url"`
		APIToken    string `json:"api_token"`
		InsecureTLS *bool  `json:"insecure_tls"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		name = "Proxmox VE Host"
	}
	insec := true
	if req.InsecureTLS != nil {
		insec = *req.InsecureTLS
	}
	if err := cp.store.SavePVEConfig(name, pve.NormalizeBaseURL(req.APIURL), strings.TrimSpace(req.APIToken), insec); err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	cfg := cp.resolvePVEConfig()
	cfg.APIToken = ""
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(cfg)
}

func (cp *ControlPlane) handlePVEGuestAction(w http.ResponseWriter, r *http.Request) {
	node := r.PathValue("node")
	guestType := r.PathValue("type")
	vmid, err := strconv.Atoi(r.PathValue("vmid"))
	if err != nil || vmid <= 0 {
		http.Error(w, "invalid vmid", 400)
		return
	}

	var req struct {
		Action   string `json:"action"`
		SnapName string `json:"snap_name"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), 400)
		return
	}

	cfg := cp.resolvePVEConfig()
	if !cfg.Configured {
		http.Error(w, "PVE API not configured", 503)
		return
	}
	client, err := pve.NewClient(cfg.APIURL, cfg.APIToken, cfg.InsecureTLS)
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}

	upid, err := client.GuestAction(r.Context(), node, guestType, vmid, req.Action, req.SnapName)
	if err != nil {
		http.Error(w, err.Error(), 502)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"success": true,
		"node":    node,
		"type":    guestType,
		"vmid":    vmid,
		"action":  req.Action,
		"upid":    upid,
	})
}

type ResourceProbeItem struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	Category      string `json:"category"`
	Status        string `json:"status"`
	Quota         string `json:"quota"`
	Note          string `json:"note"`
	Link          string `json:"link"`
	HTTPStatus    int    `json:"http_status"`
	LatencyMs     int64  `json:"latency_ms"`
	Reachable     bool   `json:"reachable"`
	RemainingDays *int   `json:"remaining_days,omitempty"`
	Expired       bool   `json:"expired"`
}

func (cp *ControlPlane) handleProbeResources(w http.ResponseWriter, r *http.Request) {
	resources, err := cp.store.ListFreeResources(nil, nil)
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}

	now := time.Now()
	client := &http.Client{Timeout: 5 * time.Second}
	results := make([]ResourceProbeItem, len(resources))

	var wg sync.WaitGroup
	for idx, res := range resources {
		wg.Add(1)
		go func(i int, item store.FreeResourceRecord) {
			defer wg.Done()
			out := ResourceProbeItem{
				ID:       item.ID,
				Name:     item.Name,
				Category: item.Category,
				Status:   item.Status,
				Quota:    item.Quota,
				Note:     item.Note,
				Link:     item.Link,
			}
			if item.ExpiresAt > 0 {
				expTime := time.Unix(item.ExpiresAt, 0)
				days := int(expTime.Sub(now).Hours() / 24)
				out.RemainingDays = &days
				if now.After(expTime) {
					out.Expired = true
				}
			}
			if strings.TrimSpace(item.Link) != "" {
				start := time.Now()
				req, reqErr := http.NewRequestWithContext(r.Context(), http.MethodGet, item.Link, nil)
				if reqErr == nil {
					req.Header.Set("User-Agent", "Mozilla/5.0 (compatible; Google-Agent; +https://developers.google.com/crawling/docs/crawlers-fetchers/google-agent)")
					resp, doErr := client.Do(req)
					if doErr == nil {
						out.HTTPStatus = resp.StatusCode
						out.LatencyMs = time.Since(start).Milliseconds()
						out.Reachable = resp.StatusCode >= 200 && resp.StatusCode < 500
						resp.Body.Close()
					}
				}
			}
			results[i] = out
		}(idx, res)
	}
	wg.Wait()

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"checked_at": now.Unix(),
		"count":      len(results),
		"items":      results,
	})
}

func (cp *ControlPlane) handleHotBackup(w http.ResponseWriter, r *http.Request) {
	tmpDir, err := os.MkdirTemp("", "fleet-backup-*")
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	defer os.RemoveAll(tmpDir)

	snapPath := filepath.Join(tmpDir, "fleet-backup.db")
	if err := cp.store.CreateHotBackup(snapPath); err != nil {
		http.Error(w, "hot backup failed: "+err.Error(), 500)
		return
	}

	filename := fmt.Sprintf("fleet-backup-%s.db", time.Now().UTC().Format("20060102-150405"))
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, filename))
	http.ServeFile(w, r, snapPath)
}
