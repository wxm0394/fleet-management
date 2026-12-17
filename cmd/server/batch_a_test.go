package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"fleet-panel/internal/acme"
	"fleet-panel/internal/store"
	"fleet-panel/pkg/protocol"
	"fleet-panel/pkg/tunnel"

	"github.com/gorilla/websocket"
	"github.com/hashicorp/yamux"
)

func setupTestControlPlane(t *testing.T) (*ControlPlane, *httptest.Server, string) {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "test_fleet.db")
	db, err := store.NewSQLiteStore(dbPath)
	if err != nil {
		t.Fatalf("NewSQLiteStore failed: %v", err)
	}
	cp := &ControlPlane{
		store:  db,
		issuer: acme.NewDefaultIssuer(),
	}
	adminPass := "test-admin-secret-2026"

	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/v1/agent/register", cp.handleRegister)
	mux.HandleFunc("GET /api/v1/agent/tunnel", cp.handleTunnel)
	mux.HandleFunc("GET /api/v1/nodes", cp.handleListNodes)
	mux.HandleFunc("GET /api/v1/nodes/{id}/metrics", cp.handleNodeMetrics)
	mux.HandleFunc("POST /api/v1/nodes/{id}/pty-ticket", cp.handleCreatePTYTicket)
	mux.HandleFunc("GET /api/v1/nodes/{id}/pty", cp.handleNodePTY)
	mux.HandleFunc("PUT /api/v1/nodes/{id}/tags", cp.handleNodeTags)
	mux.HandleFunc("/api/v1/routes", cp.handleProxyRoutes)
	mux.HandleFunc("GET /api/v1/stacks", cp.handleListStacks)
	mux.HandleFunc("POST /api/v1/stacks", cp.handleCreateStack)
	mux.HandleFunc("GET /api/v1/stacks/jobs/{id}", cp.handleGetComposeJob)

	srv := httptest.NewServer(adminAuthMiddleware(cp, adminPass, false, mux))
	t.Cleanup(srv.Close)
	return cp, srv, adminPass
}

func TestWebSSHQueryTokenAuth(t *testing.T) {
	_, srv, adminPass := setupTestControlPlane(t)

	// 1. Without ticket or header -> 401 Unauthorized (and no WWW-Authenticate: Basic header)
	res1, err := http.Get(srv.URL + "/api/v1/nodes/non-existent/pty")
	if err != nil {
		t.Fatalf("GET failed: %v", err)
	}
	res1.Body.Close()
	if res1.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without ticket, got %d", res1.StatusCode)
	}
	if res1.Header.Get("WWW-Authenticate") != "" {
		t.Fatalf("expected no WWW-Authenticate header, got %q", res1.Header.Get("WWW-Authenticate"))
	}

	// 2. Legacy ?admin_key= on /pty must be rejected (401)
	resLegacy, err := http.Get(srv.URL + "/api/v1/nodes/non-existent/pty?admin_key=" + adminPass)
	if err != nil {
		t.Fatalf("GET with legacy admin_key failed: %v", err)
	}
	resLegacy.Body.Close()
	if resLegacy.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for legacy ?admin_key= on /pty, got %d", resLegacy.StatusCode)
	}

	// 3. Issue a one-time PTY ticket bound to "non-existent"
	ticketReq, _ := http.NewRequest(http.MethodPost, srv.URL+"/api/v1/nodes/non-existent/pty-ticket", nil)
	ticketReq.Header.Set("X-Admin-Key", adminPass)
	ticketResp, err := http.DefaultClient.Do(ticketReq)
	if err != nil || ticketResp.StatusCode != http.StatusOK {
		t.Fatalf("POST pty-ticket failed: err=%v status=%d", err, ticketResp.StatusCode)
	}
	var td struct {
		Ticket string `json:"ticket"`
	}
	_ = json.NewDecoder(ticketResp.Body).Decode(&td)
	ticketResp.Body.Close()
	if td.Ticket == "" {
		t.Fatalf("expected non-empty pty ticket")
	}

	// 4. First use of ?ticket= passes auth (returns 503 node offline)
	res2, err := http.Get(srv.URL + "/api/v1/nodes/non-existent/pty?ticket=" + td.Ticket)
	if err != nil {
		t.Fatalf("GET with ticket failed: %v", err)
	}
	res2.Body.Close()
	if res2.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 (passed auth, node offline), got %d", res2.StatusCode)
	}

	// 5. Reusing the same one-time ticket must fail (401)
	res3, err := http.Get(srv.URL + "/api/v1/nodes/non-existent/pty?ticket=" + td.Ticket)
	if err != nil {
		t.Fatalf("GET with reused ticket failed: %v", err)
	}
	res3.Body.Close()
	if res3.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on reused one-time ticket, got %d", res3.StatusCode)
	}
}

func TestEndToEndYamuxMetricsAggregationComposeDispatchAndFailover(t *testing.T) {
	cp, srv, adminPass := setupTestControlPlane(t)

	// 1. Create bootstrap token & register node
	bootToken, err := cp.store.CreateBootstrapToken(time.Hour)
	if err != nil {
		t.Fatalf("CreateBootstrapToken: %v", err)
	}

	regBody, _ := json.Marshal(protocol.RegisterRequest{
		BootstrapToken: bootToken,
		Hostname:       "pve-home-node",
		OS:             "linux",
		Arch:           "amd64",
	})
	regResp, err := http.Post(srv.URL+"/api/v1/agent/register", "application/json", bytes.NewReader(regBody))
	if err != nil || regResp.StatusCode != 200 {
		t.Fatalf("register failed: err=%v status=%d", err, regResp.StatusCode)
	}
	var reg protocol.RegisterResponse
	_ = json.NewDecoder(regResp.Body).Decode(&reg)
	regResp.Body.Close()

	//Tag the node with ["pve", "gpu"]
	tagReq, _ := http.NewRequest(http.MethodPut, srv.URL+"/api/v1/nodes/"+reg.NodeID+"/tags", strings.NewReader(`{"tags":["pve","gpu"]}`))
	tagReq.Header.Set("X-Admin-Key", adminPass)
	tagResp, err := http.DefaultClient.Do(tagReq)
	if err != nil || tagResp.StatusCode != 200 {
		t.Fatalf("update tags failed: %v", err)
	}
	tagResp.Body.Close()

	// 2. Start simulated Agent reversed Yamux session over WebSocket
	var composeDeployedName string
	var caddySynced bool
	agentMux := http.NewServeMux()
	agentMux.HandleFunc("GET /rpc/metrics", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(protocol.NodeMetrics{
			NodeID:      reg.NodeID,
			Hostname:    "pve-home-node",
			OS:          "linux",
			Arch:        "amd64",
			CPUPercent:  23.5,
			MemUsedMB:   4096,
			MemTotalMB:  16384,
			MemPercent:  25.0,
			DiskUsedGB:  180,
			DiskTotalGB: 1000,
			NetRxBps:    524288,
			NetTxBps:    262144,
			CPUTempC:    48.5,
			UptimeSec:   86400,
			Timestamp:   time.Now().Unix(),
		})
	})
	agentMux.HandleFunc("POST /rpc/compose/deploy", func(w http.ResponseWriter, r *http.Request) {
		var req protocol.ComposeDeployRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		composeDeployedName = req.Name
		_ = json.NewEncoder(w).Encode(protocol.ComposeDeployResponse{
			Success: true,
			Output:  "Container started",
		})
	})
	agentMux.HandleFunc("POST /rpc/caddy/sync", func(w http.ResponseWriter, r *http.Request) {
		caddySynced = true
		_ = json.NewEncoder(w).Encode(protocol.CaddySyncResponse{
			Success: true,
			Message: "Synced",
		})
	})

	wsURL := strings.Replace(srv.URL, "http://", "ws://", 1) + "/api/v1/agent/tunnel"
	hdr := http.Header{
		"X-Node-ID":     []string{reg.NodeID},
		"X-Node-Secret": []string{reg.NodeSecret},
	}
	ws, _, err := websocket.DefaultDialer.Dial(wsURL, hdr)
	if err != nil {
		t.Fatalf("websocket dial failed: %v", err)
	}
	sess, err := yamux.Server(tunnel.NewWSConn(ws), yamux.DefaultConfig())
	if err != nil {
		t.Fatalf("yamux server failed: %v", err)
	}
	go func() {
		_ = http.Serve(sess, agentMux)
	}()

	// Wait briefly for server tunnel registration & initial metrics poll
	time.Sleep(120 * time.Millisecond)

	// Verify singleton *http.Client reuse
	c1, err1 := cp.newAgentClient(reg.NodeID)
	c2, err2 := cp.newAgentClient(reg.NodeID)
	if err1 != nil || err2 != nil || c1 != c2 {
		t.Fatalf("expected newAgentClient to reuse singleton *http.Client per session")
	}

	// 3. Verify GET /api/v1/nodes returns inline aggregated metrics without N+1 calls
	nodesReq, _ := http.NewRequest(http.MethodGet, srv.URL+"/api/v1/nodes", nil)
	nodesReq.Header.Set("X-Admin-Key", adminPass)
	nodesResp, err := http.DefaultClient.Do(nodesReq)
	if err != nil || nodesResp.StatusCode != 200 {
		t.Fatalf("GET /api/v1/nodes failed: %v", err)
	}
	var nodes []store.NodeRecord
	_ = json.NewDecoder(nodesResp.Body).Decode(&nodes)
	nodesResp.Body.Close()

	if len(nodes) != 1 || !nodes[0].Online {
		t.Fatalf("expected 1 online node, got %+v", nodes)
	}
	if nodes[0].CPUPercent != 23.5 || nodes[0].MemUsedMB != 4096 || nodes[0].NetRxBps != 524288 || nodes[0].CPUTempC != 48.5 {
		t.Fatalf("expected inline aggregated metrics on node record, got %+v", nodes[0])
	}

	// 4. Verify POST /api/v1/stacks dispatches Compose stack to node matching target_tag="pve"
	stackPayload := `{"name":"monitoring-stack","target_tag":"pve","yaml_content":"services:\n  redis:\n    image: redis:alpine\n"}`
	stackReq, _ := http.NewRequest(http.MethodPost, srv.URL+"/api/v1/stacks", strings.NewReader(stackPayload))
	stackReq.Header.Set("X-Admin-Key", adminPass)
	stackResp, err := http.DefaultClient.Do(stackReq)
	if err != nil || stackResp.StatusCode != http.StatusAccepted {
		t.Fatalf("POST /api/v1/stacks expected 202 Accepted, got err=%v status=%v", err, stackResp)
	}
	var stackResult struct {
		ID     string `json:"id"`
		JobID  string `json:"job_id"`
		Status string `json:"status"`
	}
	_ = json.NewDecoder(stackResp.Body).Decode(&stackResult)
	stackResp.Body.Close()
	if stackResult.JobID == "" {
		t.Fatalf("expected non-empty job_id, got %+v", stackResult)
	}

	var jobResult struct {
		Status        string   `json:"status"`
		DeployedNodes []string `json:"deployed_nodes"`
	}
	for i := 0; i < 40; i++ {
		jReq, _ := http.NewRequest(http.MethodGet, srv.URL+"/api/v1/stacks/jobs/"+stackResult.JobID, nil)
		jReq.Header.Set("X-Admin-Key", adminPass)
		jResp, err := http.DefaultClient.Do(jReq)
		if err != nil {
			t.Fatalf("GET compose job failed: %v", err)
		}
		_ = json.NewDecoder(jResp.Body).Decode(&jobResult)
		jResp.Body.Close()
		if jobResult.Status != "running" {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}

	if jobResult.Status != "deployed" || composeDeployedName != "monitoring-stack" || len(jobResult.DeployedNodes) != 1 {
		t.Fatalf("expected compose stack deployed to pve node, got job=%+v deployedName=%s", jobResult, composeDeployedName)
	}

	// 5. Verify proxy route sync & failover degraded status on disconnect
	_, err = cp.store.CreateProxyRoute(reg.NodeID, "pve.example.com", "http://127.0.0.1:8006", nil)
	if err != nil {
		t.Fatalf("CreateProxyRoute failed: %v", err)
	}
	if err := cp.syncCaddyToNode(reg.NodeID); err != nil || !caddySynced {
		t.Fatalf("syncCaddyToNode failed: err=%v synced=%v", err, caddySynced)
	}

	// Close agent session and run failover check
	_ = sess.Close()
	_ = ws.Close()
	time.Sleep(80 * time.Millisecond)
	cp.handleFailoverCheck()

	routes, _ := cp.store.ListProxyRoutes()
	if len(routes) != 1 || routes[0].SyncStatus != "degraded" {
		t.Fatalf("expected route sync_status='degraded' after node offline, got %+v", routes)
	}
}
