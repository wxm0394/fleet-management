package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"fleet-panel/internal/alerts"
	"fleet-panel/internal/store"
	"fleet-panel/pkg/protocol"

	"github.com/hashicorp/yamux"
)

func newTestAlertsControlPlane(t *testing.T) *ControlPlane {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "alerts_test.db")
	st, err := store.NewSQLiteStore(dbPath)
	if err != nil {
		t.Fatalf("NewSQLiteStore: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return &ControlPlane{
		store:           st,
		alertDispatcher: alerts.NewDispatcher(),
		maxPTYPerNode:   2,
		maxPTYGlobal:    3,
	}
}

func TestAlertChannelRedactionAndSSRFRejection(t *testing.T) {
	cp := newTestAlertsControlPlane(t)

	// 1. SSRF URL must be rejected
	badBody := `{"name":"meta","type":"webhook","config_json":"{\"url\":\"http://169.254.169.254/latest/meta-data/\"}"}`
	req := httptest.NewRequest(http.MethodPost, "/api/v1/alerts/channels", strings.NewReader(badBody))
	rec := httptest.NewRecorder()
	cp.handleAlertChannels(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for metadata SSRF URL, got %d: %s", rec.Code, rec.Body.String())
	}

	// 2. Valid Telegram channel succeeds, and GET redacts bot_token
	okBody := `{"name":"ops-tg","type":"telegram","config_json":"{\"bot_token\":\"123456:SECRET_BOT_TOKEN\",\"chat_id\":\"-100123\"}"}`
	req2 := httptest.NewRequest(http.MethodPost, "/api/v1/alerts/channels", strings.NewReader(okBody))
	rec2 := httptest.NewRecorder()
	cp.handleAlertChannels(rec2, req2)
	if rec2.Code != http.StatusOK {
		t.Fatalf("expected 200 for valid telegram channel, got %d: %s", rec2.Code, rec2.Body.String())
	}

	reqGet := httptest.NewRequest(http.MethodGet, "/api/v1/alerts/channels", nil)
	recGet := httptest.NewRecorder()
	cp.handleAlertChannels(recGet, reqGet)
	if recGet.Code != http.StatusOK {
		t.Fatalf("expected 200 on list channels, got %d", recGet.Code)
	}
	if strings.Contains(recGet.Body.String(), "SECRET_BOT_TOKEN") {
		t.Fatalf("bot token leaked in GET /api/v1/alerts/channels: %s", recGet.Body.String())
	}
}

func TestAlertEvaluatorDurationAndCooldown(t *testing.T) {
	cp := newTestAlertsControlPlane(t)

	var received atomic.Int32
	webhookSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		received.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer webhookSrv.Close()
	cp.alertDispatcher = alerts.NewTestDispatcher(webhookSrv.Client())

	// Register a test node and attach a dummy open yamux session
	boot, err := cp.store.CreateBootstrapToken(time.Hour)
	if err != nil {
		t.Fatalf("CreateBootstrapToken: %v", err)
	}
	nodeID, _, err := cp.store.ExchangeBootstrapToken(boot, "edge-node-1", "linux", "amd64", "1.2.3.4")
	if err != nil {
		t.Fatalf("RegisterNode: %v", err)
	}

	// Store channel directly (test URL is loopback so bypass public validator)
	if _, err := cp.store.CreateAlertChannel("test-hook", "webhook", `{"url":"`+webhookSrv.URL+`"}`, true); err != nil {
		t.Fatalf("CreateAlertChannel: %v", err)
	}
	// Rule: CPU >= 80% for 60s, cooldown 1800s
	if _, err := cp.store.CreateAlertRule("High CPU", "cpu_percent", 80, 60, 1800, "", true); err != nil {
		t.Fatalf("CreateAlertRule: %v", err)
	}

	// Mark node online with a dummy session pointer (only Load presence is checked in evaluateAlerts)
	cp.sessions.Store(nodeID, (*yamux.Session)(nil))
	cp.metricsCache.Store(nodeID, protocol.NodeMetrics{
		NodeID:     nodeID,
		Hostname:   "edge-node-1",
		CPUPercent: 92.5,
	})

	t0 := time.Now()
	// First check starts breach timer; duration=60s not yet reached
	cp.evaluateAlerts(t0)
	if received.Load() != 0 {
		t.Fatalf("expected 0 alerts before duration_sec elapsed, got %d", received.Load())
	}

	// 65s later: should fire once
	cp.evaluateAlerts(t0.Add(65 * time.Second))
	if received.Load() != 1 {
		t.Fatalf("expected 1 alert after duration_sec elapsed, got %d", received.Load())
	}

	// 120s later: still within 1800s cooldown, should NOT fire again
	cp.evaluateAlerts(t0.Add(120 * time.Second))
	if received.Load() != 1 {
		t.Fatalf("expected cooldown to suppress duplicate alert, got %d", received.Load())
	}

	events, err := cp.store.ListAlertEvents(10)
	if err != nil || len(events) != 1 {
		t.Fatalf("expected 1 recorded alert event, got %d (err=%v)", len(events), err)
	}
	if !events[0].Notified {
		t.Fatalf("expected event.Notified=true, got false (err=%q)", events[0].NotifyError)
	}
}

func TestPTYConcurrencyLimitsAndAuditLog(t *testing.T) {
	cp := newTestAlertsControlPlane(t)

	// Per-node limit is 2, global limit is 3
	if ok, _ := cp.acquirePTYSlot("node-a"); !ok {
		t.Fatal("expected slot 1 on node-a")
	}
	if ok, _ := cp.acquirePTYSlot("node-a"); !ok {
		t.Fatal("expected slot 2 on node-a")
	}
	if ok, reason := cp.acquirePTYSlot("node-a"); ok {
		t.Fatal("expected 3rd slot on node-a to be rejected by per-node limit")
	} else if !strings.Contains(reason, "per-node") {
		t.Fatalf("unexpected rejection reason: %s", reason)
	}

	// node-b can take the 3rd global slot
	if ok, _ := cp.acquirePTYSlot("node-b"); !ok {
		t.Fatal("expected slot 1 on node-b (global 3/3)")
	}
	// node-c must be rejected by global limit
	if ok, reason := cp.acquirePTYSlot("node-c"); ok {
		t.Fatal("expected slot on node-c to be rejected by global limit")
	} else if !strings.Contains(reason, "global") {
		t.Fatalf("unexpected rejection reason: %s", reason)
	}

	// Verify HTTP handler returns 429 Too Many Requests and writes audit log
	cp.sessions.Store("node-a", (*yamux.Session)(nil))
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/nodes/{id}/pty", cp.handleNodePTY)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/nodes/node-a/pty", nil)
	req.RemoteAddr = "203.0.113.5:54321"
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 Too Many Requests, got %d: %s", rec.Code, rec.Body.String())
	}

	logs, err := cp.store.ListAuditLogs(10)
	if err != nil || len(logs) == 0 {
		t.Fatalf("expected audit log entry for pty_rejected, got %v (err=%v)", logs, err)
	}
	if logs[0].Action != "pty_rejected" || logs[0].Status != "rejected" || logs[0].ActorIP != "203.0.113.5" {
		t.Fatalf("unexpected audit log entry: %+v", logs[0])
	}

	// Releasing frees slots cleanly
	cp.releasePTYSlot("node-a")
	if ok, _ := cp.acquirePTYSlot("node-a"); !ok {
		t.Fatal("expected slot to be available after release")
	}
}

func TestAuditLogsEndpointReturnsExecEntries(t *testing.T) {
	cp := newTestAlertsControlPlane(t)
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/v1/nodes/{id}/exec", cp.handleNodeExec)
	mux.HandleFunc("GET /api/v1/audit-logs", cp.handleListAuditLogs)

	// Offline node exec still records an audit entry
	req := httptest.NewRequest(http.MethodPost, "/api/v1/nodes/node-missing/exec", bytes.NewBufferString(`{"command":"uname -a"}`))
	req.RemoteAddr = "198.51.100.7:12345"
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 for offline node, got %d", rec.Code)
	}

	reqList := httptest.NewRequest(http.MethodGet, "/api/v1/audit-logs", nil)
	recList := httptest.NewRecorder()
	mux.ServeHTTP(recList, reqList)
	if recList.Code != http.StatusOK {
		t.Fatalf("expected 200 on /api/v1/audit-logs, got %d", recList.Code)
	}
	var entries []store.AuditLogRecord
	if err := json.NewDecoder(recList.Body).Decode(&entries); err != nil {
		t.Fatalf("decode audit logs: %v", err)
	}
	if len(entries) != 1 || entries[0].Action != "exec" || entries[0].Detail != "uname -a" {
		t.Fatalf("unexpected audit log entries: %+v", entries)
	}
}
