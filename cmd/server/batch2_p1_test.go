package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"fleet-panel/internal/store"
	"fleet-panel/pkg/protocol"
	"fleet-panel/pkg/tunnel"

	"github.com/gorilla/websocket"
	"github.com/hashicorp/yamux"
)

func TestBatch2ExactTagMatchingAndDefaultTags(t *testing.T) {
	t.Setenv("FLEET_ENCRYPTION_KEY", "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	db, err := store.NewSQLiteStore(filepath.Join(t.TempDir(), "tags.db"))
	if err != nil {
		t.Fatalf("NewSQLiteStore: %v", err)
	}
	tok, err := db.CreateBootstrapToken(time.Hour)
	if err != nil {
		t.Fatalf("CreateBootstrapToken: %v", err)
	}
	nodeID, _, err := db.ExchangeBootstrapToken(tok, "edge-01", "linux", "amd64", "127.0.0.1")
	if err != nil {
		t.Fatalf("ExchangeBootstrapToken: %v", err)
	}
	nodes, err := db.ListNodes()
	if err != nil || len(nodes) != 1 {
		t.Fatalf("ListNodes: %v (len=%d)", err, len(nodes))
	}
	if nodes[0].Tags != "[]" {
		t.Fatalf("expected default node tags to be '[]', got %q", nodes[0].Tags)
	}

	// Exact tag matching must not fall back to substring matching
	nWebhook := store.NodeRecord{ID: nodeID, Hostname: "edge-01", Tags: `["webhook-test","prod"]`}
	if nodeMatchesTargetTag(nWebhook, "web") {
		t.Fatal("target tag 'web' must NOT match 'webhook-test'")
	}
	if !nodeMatchesTargetTag(nWebhook, "webhook-test") {
		t.Fatal("target tag 'webhook-test' should match exact tag")
	}
	if !nodeMatchesTargetTag(nWebhook, "PROD") {
		t.Fatal("target tag matching should be case-insensitive")
	}
	if nodeMatchesTargetTag(store.NodeRecord{ID: "x", Hostname: "h", Tags: "{}"}, "{") {
		t.Fatal("legacy '{}' tags must not match '{'")
	}
}

func TestBatch2EnvOrDefaultAndLongTimeoutHelper(t *testing.T) {
	t.Setenv("DATABASE_PATH", "/legacy/fleet.db")
	if got := envOrDefault([]string{"FLEET_DB_PATH", "DATABASE_PATH"}, "fleet.db"); got != "/legacy/fleet.db" {
		t.Fatalf("expected fallback to DATABASE_PATH, got %q", got)
	}
	t.Setenv("FLEET_DB_PATH", "/data/fleet.db")
	if got := envOrDefault([]string{"FLEET_DB_PATH", "DATABASE_PATH"}, "fleet.db"); got != "/data/fleet.db" {
		t.Fatalf("expected FLEET_DB_PATH precedence, got %q", got)
	}
}

func TestBatch2DeleteRevokeNodeTokenAndRoute(t *testing.T) {
	t.Setenv("FLEET_ENCRYPTION_KEY", "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	db, err := store.NewSQLiteStore(filepath.Join(t.TempDir(), "revoke.db"))
	if err != nil {
		t.Fatalf("NewSQLiteStore: %v", err)
	}
	adminPass := "batch2-admin-pass"
	cp := &ControlPlane{store: db}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/tokens", cp.handleListTokens)
	mux.HandleFunc("POST /api/v1/tokens", cp.handleCreateToken)
	mux.HandleFunc("DELETE /api/v1/tokens/{token}", cp.handleDeleteToken)
	mux.HandleFunc("GET /api/v1/nodes", cp.handleListNodes)
	mux.HandleFunc("DELETE /api/v1/nodes/{id}", cp.handleDeleteNode)
	mux.HandleFunc("/api/v1/routes", cp.handleProxyRoutes)
	mux.HandleFunc("DELETE /api/v1/routes/{id}", cp.handleDeleteProxyRoute)
	mux.HandleFunc("GET /api/v1/agent/tunnel", cp.handleTunnel)

	srv := httptest.NewServer(adminAuthMiddleware(cp, adminPass, false, mux))
	defer srv.Close()

	// 1. Create & revoke a bootstrap token
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/api/v1/tokens", nil)
	req.Header.Set("X-Admin-Key", adminPass)
	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("create token failed: %v status=%v", err, resp)
	}
	var tokRes struct {
		BootstrapToken string `json:"bootstrap_token"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&tokRes)
	resp.Body.Close()

	delTokReq, _ := http.NewRequest(http.MethodDelete, srv.URL+"/api/v1/tokens/"+tokRes.BootstrapToken, nil)
	delTokReq.Header.Set("X-Admin-Key", adminPass)
	delTokResp, err := http.DefaultClient.Do(delTokReq)
	if err != nil || delTokResp.StatusCode != 200 {
		t.Fatalf("delete token failed: %v status=%v", err, delTokResp)
	}
	delTokResp.Body.Close()

	if _, _, err := db.ExchangeBootstrapToken(tokRes.BootstrapToken, "bad", "linux", "amd64", "127.0.0.1"); err == nil {
		t.Fatal("revoked bootstrap token must not be exchangeable")
	}

	// 2. Register a node, connect yamux tunnel with mock Caddy sync handler, create & delete last route
	tok2, _ := db.CreateBootstrapToken(time.Hour)
	nodeID, nodeSec, err := db.ExchangeBootstrapToken(tok2, "revoke-node", "linux", "amd64", "127.0.0.1")
	if err != nil {
		t.Fatalf("ExchangeBootstrapToken: %v", err)
	}

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/api/v1/agent/tunnel"
	hdr := http.Header{"X-Node-ID": {nodeID}, "X-Node-Secret": {nodeSec}}
	wsConn, _, err := websocket.DefaultDialer.Dial(wsURL, hdr)
	if err != nil {
		t.Fatalf("tunnel dial: %v", err)
	}
	defer wsConn.Close()

	agentSess, err := yamux.Server(tunnel.NewWSConn(wsConn), nil)
	if err != nil {
		t.Fatalf("yamux server: %v", err)
	}
	defer agentSess.Close()

	var mu sync.Mutex
	var syncedRouteCounts []int
	agentMux := http.NewServeMux()
	agentMux.HandleFunc("/rpc/caddy/sync", func(w http.ResponseWriter, r *http.Request) {
		var p protocol.CaddySyncPayload
		_ = json.NewDecoder(r.Body).Decode(&p)
		mu.Lock()
		syncedRouteCounts = append(syncedRouteCounts, len(p.Routes))
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(protocol.CaddySyncResponse{Success: true})
	})
	go func() { _ = (&http.Server{Handler: agentMux}).Serve(agentSess) }()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if _, ok := cp.sessions.Load(nodeID); ok {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	// Verify long-timeout helper returns custom timeout while preserving transport
	longClient, err := cp.newAgentClientWithTimeout(nodeID, 10*time.Minute)
	if err != nil || longClient.Timeout != 10*time.Minute {
		t.Fatalf("newAgentClientWithTimeout: err=%v timeout=%v", err, longClient)
	}

	// Create a route -> triggers caddy sync with 1 route
	routeBody, _ := json.Marshal(map[string]string{
		"node_id":  nodeID,
		"domain":   "app.example.com",
		"upstream": "127.0.0.1:3000",
	})
	cRouteReq, _ := http.NewRequest(http.MethodPost, srv.URL+"/api/v1/routes", bytes.NewReader(routeBody))
	cRouteReq.Header.Set("X-Admin-Key", adminPass)
	cRouteResp, err := http.DefaultClient.Do(cRouteReq)
	if err != nil || cRouteResp.StatusCode != 200 {
		t.Fatalf("create route failed: %v", err)
	}
	var routeRes struct {
		ID string `json:"id"`
	}
	_ = json.NewDecoder(cRouteResp.Body).Decode(&routeRes)
	cRouteResp.Body.Close()

	// Delete the last route -> must trigger caddy sync with 0 routes
	dRouteReq, _ := http.NewRequest(http.MethodDelete, srv.URL+"/api/v1/routes/"+routeRes.ID, nil)
	dRouteReq.Header.Set("X-Admin-Key", adminPass)
	dRouteResp, err := http.DefaultClient.Do(dRouteReq)
	if err != nil || dRouteResp.StatusCode != 200 {
		t.Fatalf("delete route failed: %v", err)
	}
	dRouteResp.Body.Close()

	mu.Lock()
	gotCounts := append([]int(nil), syncedRouteCounts...)
	mu.Unlock()
	if len(gotCounts) < 2 || gotCounts[len(gotCounts)-1] != 0 {
		t.Fatalf("expected at least 2 caddy syncs ending with 0 routes after deleting last route, got %v", gotCounts)
	}

	// Record a metrics history sample to verify DELETE cleans node_metrics_history
	if err := db.RecordNodeMetricsSample(nodeID, 42.5, 50.0, 512, 100, 200, 45.0, time.Now().Unix()); err != nil {
		t.Fatalf("RecordNodeMetricsSample: %v", err)
	}

	// 3. Delete/revoke node -> closes session and removes node + metrics history from DB
	dNodeReq, _ := http.NewRequest(http.MethodDelete, srv.URL+"/api/v1/nodes/"+nodeID, nil)
	dNodeReq.Header.Set("X-Admin-Key", adminPass)
	dNodeResp, err := http.DefaultClient.Do(dNodeReq)
	if err != nil || dNodeResp.StatusCode != 200 {
		t.Fatalf("delete node failed: %v status=%v", err, dNodeResp)
	}
	dNodeResp.Body.Close()

	if _, ok := cp.sessions.Load(nodeID); ok {
		t.Fatal("deleted node session must be removed from active sessions")
	}
	if db.AuthenticateNode(nodeID, nodeSec, "127.0.0.1") {
		t.Fatal("deleted node must no longer authenticate")
	}
	hist, err := db.GetNodeMetricsHistory(nodeID, time.Now().Add(-time.Hour).Unix(), 100)
	if err != nil {
		t.Fatalf("GetNodeMetricsHistory: %v", err)
	}
	if len(hist) != 0 {
		t.Fatalf("expected node_metrics_history to be cleared on node delete, got %d rows", len(hist))
	}
}
