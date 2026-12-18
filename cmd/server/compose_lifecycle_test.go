package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"fleet-panel/internal/store"
	"fleet-panel/pkg/protocol"

	"github.com/hashicorp/yamux"
)

func attachMockComposeAgent(t *testing.T, cp *ControlPlane, hostname string, h http.Handler) string {
	t.Helper()
	boot, err := cp.store.CreateBootstrapToken(time.Hour)
	if err != nil {
		t.Fatalf("CreateBootstrapToken: %v", err)
	}
	nodeID, _, err := cp.store.ExchangeBootstrapToken(boot, hostname, "linux", "amd64", "10.0.0.2")
	if err != nil {
		t.Fatalf("ExchangeBootstrapToken: %v", err)
	}
	c1, c2 := net.Pipe()
	agentSess, err := yamux.Server(c2, yamux.DefaultConfig())
	if err != nil {
		t.Fatalf("yamux.Server: %v", err)
	}
	ctrlSess, err := yamux.Client(c1, yamux.DefaultConfig())
	if err != nil {
		t.Fatalf("yamux.Client: %v", err)
	}
	t.Cleanup(func() {
		_ = ctrlSess.Close()
		_ = agentSess.Close()
	})
	go func() {
		_ = http.Serve(agentSess, h)
	}()
	cp.sessions.Store(nodeID, ctrlSess)
	return nodeID
}

func TestComposeUpsertEncryptedEnvAndReuseStackID(t *testing.T) {
	cp := newTestAlertsControlPlane(t)

	var mu sync.Mutex
	var received []protocol.ComposeDeployRequest
	agentMux := http.NewServeMux()
	agentMux.HandleFunc("POST /rpc/compose/deploy", func(w http.ResponseWriter, r *http.Request) {
		var req protocol.ComposeDeployRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		mu.Lock()
		received = append(received, req)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(protocol.ComposeDeployResponse{Success: true, Output: "ok"})
	})
	attachMockComposeAgent(t, cp, "docker-host-1", agentMux)

	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/stacks", cp.handleListStacks)
	mux.HandleFunc("POST /api/v1/stacks", cp.handleCreateStack)
	mux.HandleFunc("GET /api/v1/stacks/jobs/{id}", cp.handleGetComposeJob)

	deploy := func(body string) map[string]any {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/stacks", strings.NewReader(body)))
		if rec.Code != http.StatusAccepted {
			t.Fatalf("expected 202, got %d: %s", rec.Code, rec.Body.String())
		}
		var out map[string]any
		_ = json.NewDecoder(rec.Body).Decode(&out)
		jobID := out["job_id"].(string)
		for i := 0; i < 40; i++ {
			jRec := httptest.NewRecorder()
			mux.ServeHTTP(jRec, httptest.NewRequest(http.MethodGet, "/api/v1/stacks/jobs/"+jobID, nil))
			var j store.ComposeDeployJobRecord
			_ = json.NewDecoder(jRec.Body).Decode(&j)
			if j.Status != "running" {
				break
			}
			time.Sleep(25 * time.Millisecond)
		}
		return out
	}

	// 1. Initial deploy with .env secret
	r1 := deploy(`{"name":"demo-app","target_tag":"all","yaml_content":"services:\n  web:\n    image: nginx\n","env_content":"DB_PASS=supersecret\nPORT=8080\n"}`)
	id1 := r1["id"].(string)

	// List must redact secret value and expose only env_keys
	listRec := httptest.NewRecorder()
	mux.ServeHTTP(listRec, httptest.NewRequest(http.MethodGet, "/api/v1/stacks", nil))
	if strings.Contains(listRec.Body.String(), "supersecret") {
		t.Fatalf("secret leaked in GET /api/v1/stacks: %s", listRec.Body.String())
	}
	var stacks []store.ComposeStackRecord
	_ = json.NewDecoder(listRec.Body).Decode(&stacks)
	if len(stacks) != 1 || !stacks[0].HasEnv || len(stacks[0].EnvKeys) != 2 {
		t.Fatalf("expected 1 stack with 2 env keys, got %+v", stacks)
	}

	// 2. Redeploy same name without env_content -> reuses stack ID and preserves saved .env
	r2 := deploy(`{"name":"demo-app","target_tag":"all","yaml_content":"services:\n  web:\n    image: nginx:alpine\n"}`)
	id2 := r2["id"].(string)
	if id1 != id2 {
		t.Fatalf("expected redeploy to reuse stack ID %s, got %s", id1, id2)
	}

	mu.Lock()
	if len(received) != 2 || !strings.Contains(received[1].EnvContent, "DB_PASS=supersecret") {
		mu.Unlock()
		t.Fatalf("expected preserved .env on redeploy, got %+v", received)
	}
	mu.Unlock()

	// 3. Redeploy with clear_env=true -> clears stored .env
	deploy(`{"name":"demo-app","target_tag":"all","yaml_content":"services:\n  web:\n    image: nginx:alpine\n","clear_env":true}`)
	listRec2 := httptest.NewRecorder()
	mux.ServeHTTP(listRec2, httptest.NewRequest(http.MethodGet, "/api/v1/stacks", nil))
	var stacks2 []store.ComposeStackRecord
	_ = json.NewDecoder(listRec2.Body).Decode(&stacks2)
	if len(stacks2) != 1 || stacks2[0].HasEnv {
		t.Fatalf("expected 1 stack with cleared env, got %+v", stacks2)
	}
}

func TestComposeCancelInFlightDeployAndDownLifecycle(t *testing.T) {
	cp := newTestAlertsControlPlane(t)

	agentStarted := make(chan struct{}, 1)
	agentCanceled := make(chan struct{}, 1)
	var lastDownReq protocol.ComposeDownRequest
	agentMux := http.NewServeMux()
	agentMux.HandleFunc("POST /rpc/compose/deploy", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		select {
		case agentStarted <- struct{}{}:
		default:
		}
		<-r.Context().Done()
		select {
		case agentCanceled <- struct{}{}:
		default:
		}
	})
	agentMux.HandleFunc("GET /rpc/compose/status", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(protocol.ComposeStatusResponse{
			Name: r.URL.Query().Get("name"),
			Services: []protocol.ComposeServiceStatus{
				{Name: "app-web-1", Service: "web", State: "running", Status: "Up 5m"},
			},
		})
	})
	agentMux.HandleFunc("GET /rpc/compose/logs", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(protocol.ComposeLogsResponse{
			Name:  r.URL.Query().Get("name"),
			Lines: 100,
			Logs:  "web | listening on :80\n",
		})
	})
	agentMux.HandleFunc("POST /rpc/compose/down", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&lastDownReq)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(protocol.ComposeDownResponse{Success: true, Output: "Removed"})
	})
	attachMockComposeAgent(t, cp, "docker-host-2", agentMux)

	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/v1/stacks", cp.handleCreateStack)
	mux.HandleFunc("GET /api/v1/stacks/jobs/{id}", cp.handleGetComposeJob)
	mux.HandleFunc("POST /api/v1/stacks/jobs/{id}/cancel", cp.handleCancelComposeJob)
	mux.HandleFunc("GET /api/v1/stacks/item/{id}/status", cp.handleStackStatus)
	mux.HandleFunc("GET /api/v1/stacks/item/{id}/logs", cp.handleStackLogs)
	mux.HandleFunc("POST /api/v1/stacks/item/{id}/down", cp.handleStackDown)
	mux.HandleFunc("DELETE /api/v1/stacks/item/{id}", cp.handleDeleteStack)

	// Start blocking deploy
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/stacks", strings.NewReader(`{"name":"slow-app","target_tag":"all","yaml_content":"services:\n  web:\n    image: nginx\n"}`)))
	if rec.Code != http.StatusAccepted {
		t.Fatalf("expected 202, got %d", rec.Code)
	}
	var startResp map[string]any
	_ = json.NewDecoder(rec.Body).Decode(&startResp)
	stackID := startResp["id"].(string)
	jobID := startResp["job_id"].(string)

	select {
	case <-agentStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("expected agent deploy handler to start")
	}

	// Down while running must be rejected with 409
	downBusy := httptest.NewRecorder()
	mux.ServeHTTP(downBusy, httptest.NewRequest(http.MethodPost, "/api/v1/stacks/item/"+stackID+"/down", bytes.NewBufferString(`{}`)))
	if downBusy.Code != http.StatusConflict {
		t.Fatalf("expected 409 when tearing down running deploy, got %d", downBusy.Code)
	}

	// Cancel in-flight deploy
	cancelRec := httptest.NewRecorder()
	mux.ServeHTTP(cancelRec, httptest.NewRequest(http.MethodPost, "/api/v1/stacks/jobs/"+jobID+"/cancel", nil))
	if cancelRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on cancel, got %d: %s", cancelRec.Code, cancelRec.Body.String())
	}

	select {
	case <-agentCanceled:
	case <-time.After(2 * time.Second):
		t.Fatal("expected agent deploy request context to be canceled")
	}

	// Status & Logs endpoints work
	stRec := httptest.NewRecorder()
	mux.ServeHTTP(stRec, httptest.NewRequest(http.MethodGet, "/api/v1/stacks/item/"+stackID+"/status", nil))
	if stRec.Code != http.StatusOK || !strings.Contains(stRec.Body.String(), "app-web-1") {
		t.Fatalf("unexpected stack status response (%d): %s", stRec.Code, stRec.Body.String())
	}

	logRec := httptest.NewRecorder()
	mux.ServeHTTP(logRec, httptest.NewRequest(http.MethodGet, "/api/v1/stacks/item/"+stackID+"/logs", nil))
	if logRec.Code != http.StatusOK || !strings.Contains(logRec.Body.String(), "listening on :80") {
		t.Fatalf("unexpected stack logs response (%d): %s", logRec.Code, logRec.Body.String())
	}

	// Safe Down defaults to remove_volumes=false
	downRec := httptest.NewRecorder()
	mux.ServeHTTP(downRec, httptest.NewRequest(http.MethodPost, "/api/v1/stacks/item/"+stackID+"/down", bytes.NewBufferString(`{}`)))
	if downRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on down, got %d: %s", downRec.Code, downRec.Body.String())
	}
	if lastDownReq.Name != "slow-app" || lastDownReq.RemoveVolumes {
		t.Fatalf("expected safe down with remove_volumes=false, got %+v", lastDownReq)
	}

	// Delete stack record
	delRec := httptest.NewRecorder()
	mux.ServeHTTP(delRec, httptest.NewRequest(http.MethodDelete, "/api/v1/stacks/item/"+stackID, nil))
	if delRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on delete stack, got %d: %s", delRec.Code, delRec.Body.String())
	}
}
