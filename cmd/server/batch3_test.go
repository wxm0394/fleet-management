package main

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"fleet-panel/internal/store"
	"fleet-panel/pkg/protocol"
	"fleet-panel/pkg/tunnel"

	"github.com/gorilla/websocket"
	"github.com/hashicorp/yamux"
)

func connectMockAgent(t *testing.T, wsURL, nodeID, nodeSecret string, handler http.Handler) (*yamux.Session, func()) {
	t.Helper()
	hdr := http.Header{}
	hdr.Set("X-Node-ID", nodeID)
	hdr.Set("X-Node-Secret", nodeSecret)
	wsConn, _, err := websocket.DefaultDialer.Dial(wsURL, hdr)
	if err != nil {
		t.Fatalf("dial tunnel %s failed: %v", nodeID, err)
	}
	sess, err := yamux.Server(tunnel.NewWSConn(wsConn), nil)
	if err != nil {
		_ = wsConn.Close()
		t.Fatalf("yamux.Server failed: %v", err)
	}
	go func() {
		_ = http.Serve(sess, handler)
	}()
	return sess, func() {
		_ = sess.Close()
		_ = wsConn.Close()
	}
}

func TestBatch3AsyncComposeJobPollingAndConcurrentDispatch(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "batch3_compose.db")
	st, err := store.NewSQLiteStore(dbPath)
	if err != nil {
		t.Fatalf("NewSQLiteStore failed: %v", err)
	}
	cp := &ControlPlane{store: st}
	const adminPass = "batch3-secret"

	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/agent/tunnel", cp.handleTunnel)
	mux.HandleFunc("GET /api/v1/stacks", cp.handleListStacks)
	mux.HandleFunc("POST /api/v1/stacks", cp.handleCreateStack)
	mux.HandleFunc("GET /api/v1/stacks/jobs/{id}", cp.handleGetComposeJob)
	srv := httptest.NewServer(adminAuthMiddleware(cp, adminPass, false, mux))
	defer srv.Close()
	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/api/v1/agent/tunnel"

	var deployCalls atomic.Int32
	agentHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/rpc/metrics":
			_ = json.NewEncoder(w).Encode(protocol.NodeMetrics{CPUPercent: 10})
		case "/rpc/caddy/sync":
			_ = json.NewEncoder(w).Encode(protocol.CaddySyncResponse{Success: true})
		case "/rpc/compose/deploy":
			time.Sleep(80 * time.Millisecond)
			deployCalls.Add(1)
			_ = json.NewEncoder(w).Encode(protocol.ComposeDeployResponse{Success: true, Output: "started"})
		default:
			w.WriteHeader(http.StatusOK)
		}
	})

	// Register & connect 2 nodes tagged "web"
	for _, host := range []string{"web-1", "web-2"} {
		tok, _ := st.CreateBootstrapToken(time.Hour)
		nodeID, nodeSecret, err := st.ExchangeBootstrapToken(tok, host, "linux", "amd64", "10.0.0.1")
		if err != nil {
			t.Fatalf("register %s failed: %v", host, err)
		}
		_ = st.UpdateNodeTags(nodeID, `["web"]`)
		_, cleanup := connectMockAgent(t, wsURL, nodeID, nodeSecret, agentHandler)
		defer cleanup()
	}

	// Wait until both sessions are registered on ControlPlane
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		count := 0
		cp.sessions.Range(func(_, _ any) bool { count++; return true })
		if count == 2 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}

	// Trigger async deploy: must return 202 immediately without blocking on 80ms agents
	body := `{"name":"nginx-web","target_tag":"web","yaml_content":"services:\n  web:\n    image: nginx:alpine\n"}`
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/api/v1/stacks", strings.NewReader(body))
	req.Header.Set("X-Admin-Key", adminPass)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("POST /api/v1/stacks failed: %v", err)
	}
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("expected 202 Accepted, got %d", resp.StatusCode)
	}
	var createRes struct {
		ID         string `json:"id"`
		JobID      string `json:"job_id"`
		Status     string `json:"status"`
		TotalNodes int    `json:"total_nodes"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&createRes)
	resp.Body.Close()
	if createRes.JobID == "" || createRes.Status != "running" || createRes.TotalNodes != 2 {
		t.Fatalf("unexpected 202 response: %+v", createRes)
	}

	// Concurrent deploy of the same stack name while running must return 409 Conflict
	dupReq, _ := http.NewRequest(http.MethodPost, srv.URL+"/api/v1/stacks", strings.NewReader(body))
	dupReq.Header.Set("X-Admin-Key", adminPass)
	dupResp, err := http.DefaultClient.Do(dupReq)
	if err != nil {
		t.Fatalf("duplicate POST /api/v1/stacks failed: %v", err)
	}
	dupResp.Body.Close()
	if dupResp.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 Conflict for concurrent same-name stack deploy, got %d", dupResp.StatusCode)
	}

	// Poll job until finished
	var job store.ComposeDeployJobRecord
	for i := 0; i < 60; i++ {
		jReq, _ := http.NewRequest(http.MethodGet, srv.URL+"/api/v1/stacks/jobs/"+createRes.JobID, nil)
		jReq.Header.Set("X-Admin-Key", adminPass)
		jResp, err := http.DefaultClient.Do(jReq)
		if err != nil {
			t.Fatalf("GET job failed: %v", err)
		}
		_ = json.NewDecoder(jResp.Body).Decode(&job)
		jResp.Body.Close()
		if job.Status != "running" {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if job.Status != "deployed" || job.CompletedNodes != 2 || len(job.DeployedNodes) != 2 || len(job.Errors) != 0 {
		t.Fatalf("expected deployed job on 2 nodes, got %+v", job)
	}
	if deployCalls.Load() != 2 {
		t.Fatalf("expected 2 agent compose deploys, got %d", deployCalls.Load())
	}
}

func TestBatch3KeepalivePersistenceAndReconnectReplay(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "batch3_keepalive.db")
	st, err := store.NewSQLiteStore(dbPath)
	if err != nil {
		t.Fatalf("NewSQLiteStore failed: %v", err)
	}
	cp := &ControlPlane{store: st}
	const adminPass = "batch3-secret"

	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/agent/tunnel", cp.handleTunnel)
	mux.HandleFunc("/api/v1/nodes", cp.handleListNodes)
	mux.HandleFunc("POST /api/v1/nodes/{id}/keepalive", cp.handleNodeKeepalive)
	srv := httptest.NewServer(adminAuthMiddleware(cp, adminPass, false, mux))
	defer srv.Close()
	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/api/v1/agent/tunnel"

	tok, _ := st.CreateBootstrapToken(time.Hour)
	nodeID, nodeSecret, err := st.ExchangeBootstrapToken(tok, "ka-persist-node", "linux", "amd64", "10.0.0.2")
	if err != nil {
		t.Fatalf("register failed: %v", err)
	}

	var mu sync.Mutex
	var received []protocol.KeepaliveConfigRequest
	kaHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/rpc/metrics":
			_ = json.NewEncoder(w).Encode(protocol.NodeMetrics{})
		case "/rpc/caddy/sync":
			_ = json.NewEncoder(w).Encode(protocol.CaddySyncResponse{Success: true})
		case "/rpc/keepalive/config":
			var cfg protocol.KeepaliveConfigRequest
			_ = json.NewDecoder(r.Body).Decode(&cfg)
			mu.Lock()
			received = append(received, cfg)
			mu.Unlock()
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"status":"ok"}`))
		}
	})

	_, closeFirst := connectMockAgent(t, wsURL, nodeID, nodeSecret, kaHandler)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if _, ok := cp.sessions.Load(nodeID); ok {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}

	// Enable Keepalive with 35% CPU
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/api/v1/nodes/"+nodeID+"/keepalive", strings.NewReader(`{"enabled":true,"target_cpu_percent":500}`))
	req.Header.Set("X-Admin-Key", adminPass)
	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("POST keepalive failed: err=%v resp=%v", err, resp)
	}
	resp.Body.Close()

	// Verify persisted state is returned by GET /api/v1/nodes
	listReq, _ := http.NewRequest(http.MethodGet, srv.URL+"/api/v1/nodes", nil)
	listReq.Header.Set("X-Admin-Key", adminPass)
	listResp, err := http.DefaultClient.Do(listReq)
	if err != nil {
		t.Fatalf("GET /api/v1/nodes failed: %v", err)
	}
	var nodes []store.NodeRecord
	_ = json.NewDecoder(listResp.Body).Decode(&nodes)
	listResp.Body.Close()
	if len(nodes) != 1 || !nodes[0].KeepaliveEnabled || nodes[0].KeepaliveCPUPercent != 95 {
		t.Fatalf("expected persisted keepalive (true, 95) in GET /api/v1/nodes, got %+v", nodes)
	}

	// Simulate Agent restart/reconnect and verify ControlPlane replays Keepalive automatically
	closeFirst()
	time.Sleep(80 * time.Millisecond)
	_, closeSecond := connectMockAgent(t, wsURL, nodeID, nodeSecret, kaHandler)
	defer closeSecond()

	replayDeadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(replayDeadline) {
		mu.Lock()
		n := len(received)
		mu.Unlock()
		if n >= 2 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(received) < 2 || !received[1].Enabled || received[1].TargetCPUPercent != 95 {
		t.Fatalf("expected Keepalive config replayed on reconnect, got %+v", received)
	}
}

func TestBatch3CaddySyncFailureBackoff(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "batch3_backoff.db")
	st, err := store.NewSQLiteStore(dbPath)
	if err != nil {
		t.Fatalf("NewSQLiteStore failed: %v", err)
	}
	cp := &ControlPlane{store: st}
	const adminPass = "batch3-secret"

	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/agent/tunnel", cp.handleTunnel)
	srv := httptest.NewServer(adminAuthMiddleware(cp, adminPass, false, mux))
	defer srv.Close()
	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/api/v1/agent/tunnel"

	tok, _ := st.CreateBootstrapToken(time.Hour)
	nodeID, nodeSecret, err := st.ExchangeBootstrapToken(tok, "caddy-down-node", "linux", "amd64", "10.0.0.3")
	if err != nil {
		t.Fatalf("register failed: %v", err)
	}
	_, _ = st.CreateProxyRoute(nodeID, "down.example.com", "127.0.0.1:9000", nil)

	var syncCalls atomic.Int32
	failingHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/rpc/metrics":
			_ = json.NewEncoder(w).Encode(protocol.NodeMetrics{})
		case "/rpc/caddy/sync":
			syncCalls.Add(1)
			_ = json.NewEncoder(w).Encode(protocol.CaddySyncResponse{Success: false, Message: "caddy stopped"})
		}
	})

	_, cleanup := connectMockAgent(t, wsURL, nodeID, nodeSecret, failingHandler)
	defer cleanup()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if syncCalls.Load() >= 1 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	before := syncCalls.Load()
	if before == 0 {
		t.Fatal("expected initial Caddy sync attempt on connect")
	}

	// Immediate failover check must respect 5m backoff even though the previous sync failed!
	cp.handleFailoverCheck()
	time.Sleep(100 * time.Millisecond)
	after := syncCalls.Load()
	if after != before {
		t.Fatalf("expected failed Caddy sync to back off for 5m, calls grew from %d to %d", before, after)
	}
}

func TestBatch4AtomicRunningJobIndexAndInstallScriptChecksum(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "batch4.db")
	st, err := store.NewSQLiteStore(dbPath)
	if err != nil {
		t.Fatalf("NewSQLiteStore failed: %v", err)
	}

	// 1. Unique stack name index rejects duplicate stack rows, and partial unique index rejects concurrent 'running' jobs
	s1, err := st.CreateComposeStack("app-a", "all", "services: {}")
	if err != nil {
		t.Fatalf("CreateComposeStack(app-a) failed: %v", err)
	}
	if _, err := st.CreateComposeStack("app-a", "all", "services: {}"); err == nil {
		t.Fatal("expected unique index on compose_stacks(name) to reject duplicate app-a")
	}
	j1, err := st.CreateComposeDeployJob(s1, "app-a", "all", 1)
	if err != nil {
		t.Fatalf("first CreateComposeDeployJob failed: %v", err)
	}
	if _, err := st.CreateComposeDeployJob(s1, "app-a", "all", 1); err == nil {
		t.Fatal("expected partial unique index to reject second concurrent running job for app-a")
	}
	// Once finished, a new job for the same stack name must be allowed
	if err := st.UpdateComposeDeployJob(j1, "deployed", 1, []string{"n1"}, nil); err != nil {
		t.Fatalf("UpdateComposeDeployJob failed: %v", err)
	}
	if _, err := st.CreateComposeDeployJob(s1, "app-a", "all", 1); err != nil {
		t.Fatalf("expected new job after prior finished, got error: %v", err)
	}

	// 2. Keepalive disable preserves previously stored target CPU
	tok, _ := st.CreateBootstrapToken(time.Hour)
	nodeID, _, err := st.ExchangeBootstrapToken(tok, "ka-node", "linux", "amd64", "10.0.0.9")
	if err != nil {
		t.Fatalf("register failed: %v", err)
	}
	_ = st.UpdateNodeKeepalive(nodeID, true, 42)
	_ = st.UpdateNodeKeepalive(nodeID, false, 0)
	enabled, cpuPct, err := st.GetNodeKeepalive(nodeID)
	if err != nil || enabled || cpuPct != 42 {
		t.Fatalf("expected disabled keepalive to preserve cpu=42, got enabled=%v cpu=%d err=%v", enabled, cpuPct, err)
	}

	// 3. install.sh embeds SHA-256 of served agent binary
	binPath := filepath.Join(t.TempDir(), "fleet-agent-linux-amd64")
	if err := os.WriteFile(binPath, []byte("mock-agent-binary-bytes"), 0755); err != nil {
		t.Fatalf("write mock binary failed: %v", err)
	}
	cp := &ControlPlane{store: st, agentAMD64Path: binPath}

	// Reject malformed/injectable token with 400
	badRec := httptest.NewRecorder()
	cp.handleInstallScript(badRec, httptest.NewRequest(http.MethodGet, "/install.sh?token=boot_test%3Bid", nil))
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid token format, got %d", badRec.Code)
	}

	// Fail closed (500) when no agent binary is readable on server
	cpMissing := &ControlPlane{store: st, agentAMD64Path: "/nonexistent/agent-amd64"}
	missRec := httptest.NewRecorder()
	cpMissing.handleInstallScript(missRec, httptest.NewRequest(http.MethodGet, "/install.sh?token=boot_0193a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b", nil))
	if missRec.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 when agent binaries unavailable, got %d", missRec.Code)
	}

	// Valid boot_<UUID> token returns verified install.sh using mktemp and systemctl restart
	rec := httptest.NewRecorder()
	cp.handleInstallScript(rec, httptest.NewRequest(http.MethodGet, "/install.sh?token=boot_0193a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /install.sh failed: %d (%s)", rec.Code, rec.Body.String())
	}
	expectedHash := fileSHA256Hex(binPath)
	body := rec.Body.String()
	if expectedHash == "" || !strings.Contains(body, expectedHash) || !strings.Contains(body, "mktemp /usr/local/bin/.fleet-agent.XXXXXX") || !strings.Contains(body, "chmod 755") || !strings.Contains(body, "systemctl restart fleet-agent") {
		t.Fatalf("expected install.sh to embed SHA-256 %s, mktemp, and systemctl restart", expectedHash)
	}
}

func TestBatch4LegacyDuplicateRunningJobsUpgradeAndHashCache(t *testing.T) {
	legacyPath := filepath.Join(t.TempDir(), "legacy_dup_running.db")
	rawDB, err := sql.Open("sqlite", legacyPath)
	if err != nil {
		t.Fatalf("open legacy sqlite failed: %v", err)
	}
	_, err = rawDB.Exec(`
		CREATE TABLE compose_deploy_jobs (
			id TEXT PRIMARY KEY NOT NULL,
			stack_id TEXT NOT NULL,
			name TEXT NOT NULL,
			target_tag TEXT,
			status TEXT NOT NULL DEFAULT 'running',
			total_nodes INTEGER DEFAULT 0,
			completed_nodes INTEGER DEFAULT 0,
			deployed_nodes_json TEXT DEFAULT '[]',
			errors_json TEXT DEFAULT '[]',
			created_at INTEGER NOT NULL,
			updated_at INTEGER NOT NULL
		) WITHOUT ROWID;
		INSERT INTO compose_deploy_jobs (id, stack_id, name, status, created_at, updated_at) VALUES ('j1', 's1', 'dup-app', 'running', 1, 1);
		INSERT INTO compose_deploy_jobs (id, stack_id, name, status, created_at, updated_at) VALUES ('j2', 's2', 'dup-app', 'running', 2, 2);
	`)
	if err != nil {
		t.Fatalf("seed legacy duplicate running jobs failed: %v", err)
	}
	_ = rawDB.Close()

	// NewSQLiteStore must recover legacy running rows BEFORE creating the partial unique index.
	st, err := store.NewSQLiteStore(legacyPath)
	if err != nil {
		t.Fatalf("NewSQLiteStore failed on legacy DB with duplicate running jobs: %v", err)
	}
	defer st.Close()

	j1, err := st.GetComposeDeployJob("j1")
	if err != nil || j1.Status != "failed" {
		t.Fatalf("expected legacy j1 recovered to failed, got %+v err=%v", j1, err)
	}
	j2, err := st.GetComposeDeployJob("j2")
	if err != nil || j2.Status != "failed" {
		t.Fatalf("expected legacy j2 recovered to failed, got %+v err=%v", j2, err)
	}

	// Verify fileSHA256Hex caches and invalidates when file content changes.
	p := filepath.Join(t.TempDir(), "agent.bin")
	_ = os.WriteFile(p, []byte("v1"), 0644)
	h1 := fileSHA256Hex(p)
	h1Cached := fileSHA256Hex(p)
	if h1 == "" || h1 != h1Cached {
		t.Fatalf("expected stable cached hash, got %q vs %q", h1, h1Cached)
	}
	_ = os.WriteFile(p, []byte("v2-longer-binary"), 0644)
	h2 := fileSHA256Hex(p)
	if h2 == "" || h2 == h1 {
		t.Fatalf("expected hash cache to invalidate on file update, got %q == %q", h2, h1)
	}
}
