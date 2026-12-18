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
	nodeID := attachMockComposeAgent(t, cp, "docker-host-2", agentMux)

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

	// Mark node as deployed so Down targets it explicitly
	_ = cp.store.MergeComposeStackDeployedNodes(stackID, []string{nodeID})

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

func TestComposeDownReportsOfflineDeployedNodesAndPreservesRecord(t *testing.T) {
	cp := newTestAlertsControlPlane(t)

	agentMux := http.NewServeMux()
	agentMux.HandleFunc("POST /rpc/compose/deploy", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(protocol.ComposeDeployResponse{Success: true, Output: "ok"})
	})
	nodeID := attachMockComposeAgent(t, cp, "offline-target-host", agentMux)

	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/v1/stacks", cp.handleCreateStack)
	mux.HandleFunc("GET /api/v1/stacks/jobs/{id}", cp.handleGetComposeJob)
	mux.HandleFunc("POST /api/v1/stacks/item/{id}/down", cp.handleStackDown)

	// Deploy while node is online
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/stacks", strings.NewReader(`{"name":"offline-test","target_tag":"all","yaml_content":"services:\n  a:\n    image: alpine\n"}`)))
	if rec.Code != http.StatusAccepted {
		t.Fatalf("expected 202, got %d", rec.Code)
	}
	var start map[string]any
	_ = json.NewDecoder(rec.Body).Decode(&start)
	stackID := start["id"].(string)
	jobID := start["job_id"].(string)
	for i := 0; i < 40; i++ {
		jRec := httptest.NewRecorder()
		mux.ServeHTTP(jRec, httptest.NewRequest(http.MethodGet, "/api/v1/stacks/jobs/"+jobID, nil))
		var j store.ComposeDeployJobRecord
		_ = json.NewDecoder(jRec.Body).Decode(&j)
		if j.Status != "running" {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	// Simulate node going offline AND tag changing
	cp.sessions.Delete(nodeID)
	_ = cp.store.UpdateNodeTags(nodeID, `["other-tag"]`)

	// Down with delete_record=true must report offline node and NOT delete stack record
	downRec := httptest.NewRecorder()
	mux.ServeHTTP(downRec, httptest.NewRequest(http.MethodPost, "/api/v1/stacks/item/"+stackID+"/down", strings.NewReader(`{"delete_record":true}`)))
	if downRec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", downRec.Code, downRec.Body.String())
	}
	var downResp struct {
		OK     bool     `json:"ok"`
		Errors []string `json:"errors"`
	}
	_ = json.NewDecoder(downRec.Body).Decode(&downResp)
	if downResp.OK || len(downResp.Errors) == 0 || !strings.Contains(downResp.Errors[0], "offline-target-host") {
		t.Fatalf("expected ok=false with offline host error, got %+v", downResp)
	}
	if _, err := cp.store.GetComposeStackByID(stackID); err != nil {
		t.Fatalf("expected stack record to be preserved when offline node failed, got err=%v", err)
	}
}

func TestComposeCancelProgressRaceCannotRevertToRunning(t *testing.T) {
	cp := newTestAlertsControlPlane(t)
	stackID, jobID, _, err := cp.store.UpsertComposeStackAndCreateJob("race-stack", "all", "v1", "", false, 1)
	if err != nil {
		t.Fatalf("UpsertComposeStackAndCreateJob: %v", err)
	}
	// Simulate cancel transition
	if err := cp.store.UpdateComposeDeployJob(jobID, "canceled", 0, nil, []string{"canceled by admin"}); err != nil {
		t.Fatalf("cancel update: %v", err)
	}
	// Simulate stale worker goroutine writing running progress AFTER cancel
	if err := cp.store.UpdateComposeDeployJob(jobID, "running", 1, []string{"n1"}, nil); err != nil {
		t.Fatalf("stale progress update: %v", err)
	}
	job, err := cp.store.GetComposeDeployJob(jobID)
	if err != nil {
		t.Fatalf("GetComposeDeployJob: %v", err)
	}
	if job.Status != "canceled" {
		t.Fatalf("expected job status to remain canceled (not reverted to running), got %q", job.Status)
	}
	// A new deploy of the same stack must succeed (unique running index not stuck)
	newStackID, _, _, err := cp.store.UpsertComposeStackAndCreateJob("race-stack", "all", "v2", "", false, 1)
	if err != nil || newStackID != stackID {
		t.Fatalf("expected redeploy after cancel to succeed and reuse stack ID, got id=%s err=%v", newStackID, err)
	}
}

func TestComposeConflictDoesNotOverwriteStoredYAML(t *testing.T) {
	cp := newTestAlertsControlPlane(t)
	stackID, _, _, err := cp.store.UpsertComposeStackAndCreateJob("lock-stack", "all", "ORIGINAL_YAML", "K=OLD", false, 1)
	if err != nil {
		t.Fatalf("initial upsert: %v", err)
	}
	// Second concurrent upsert while job is still running must fail and roll back YAML/.env changes
	_, _, _, err = cp.store.UpsertComposeStackAndCreateJob("lock-stack", "all", "MUTATED_YAML", "K=NEW", false, 1)
	if err == nil {
		t.Fatal("expected unique constraint error while job is running")
	}
	stack, err := cp.store.GetComposeStackByID(stackID)
	if err != nil {
		t.Fatalf("GetComposeStackByID: %v", err)
	}
	if stack.YAMLContent != "ORIGINAL_YAML" {
		t.Fatalf("expected YAML to remain ORIGINAL_YAML after 409 rollback, got %q", stack.YAMLContent)
	}
}

func TestComposeJobPruningKeepsLatest20(t *testing.T) {
	cp := newTestAlertsControlPlane(t)
	stackID, jobID, _, err := cp.store.UpsertComposeStackAndCreateJob("prune-stack", "all", "v1", "", false, 1)
	if err != nil {
		t.Fatalf("initial upsert: %v", err)
	}
	_ = cp.store.UpdateComposeDeployJob(jobID, "deployed", 1, []string{"n1"}, nil)
	for i := 0; i < 24; i++ {
		jid, err := cp.store.CreateComposeDeployJob(stackID, "prune-stack", "all", 1)
		if err != nil {
			t.Fatalf("create job %d: %v", i, err)
		}
		_ = cp.store.UpdateComposeDeployJob(jid, "deployed", 1, []string{"n1"}, nil)
	}
	cp.store.PruneOldComposeDeployJobs(stackID, 20)
	// Verify via SQLite store that only 20 remain by checking latest job still exists and count is bounded
	// Create one more and prune again to confirm no errors
	jid, err := cp.store.CreateComposeDeployJob(stackID, "prune-stack", "all", 1)
	if err != nil {
		t.Fatalf("create final job: %v", err)
	}
	_ = cp.store.UpdateComposeDeployJob(jid, "deployed", 1, []string{"n1"}, nil)
	cp.store.PruneOldComposeDeployJobs(stackID, 20)
	if _, err := cp.store.GetComposeDeployJob(jid); err != nil {
		t.Fatalf("expected newest job to survive pruning: %v", err)
	}
	// Oldest job (jobID) must have been pruned
	if _, err := cp.store.GetComposeDeployJob(jobID); err == nil {
		t.Fatal("expected oldest job (26th) to be pruned when keeping latest 20")
	}
}

func TestComposeDownMixedOnlineOfflineRevokedAndNoResurrection(t *testing.T) {
	cp := newTestAlertsControlPlane(t)

	downCalls := make(map[string]int)
	var downMu sync.Mutex
	makeMux := func(host string) *http.ServeMux {
		m := http.NewServeMux()
		m.HandleFunc("POST /rpc/compose/deploy", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(protocol.ComposeDeployResponse{Success: true, Output: "ok"})
		})
		m.HandleFunc("POST /rpc/compose/down", func(w http.ResponseWriter, r *http.Request) {
			downMu.Lock()
			downCalls[host]++
			downMu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(protocol.ComposeDownResponse{Success: true, Output: "stopped"})
		})
		return m
	}

	onlineID := attachMockComposeAgent(t, cp, "host-online", makeMux("host-online"))
	offlineID := attachMockComposeAgent(t, cp, "host-offline", makeMux("host-offline"))
	revokedID := attachMockComposeAgent(t, cp, "host-revoked", makeMux("host-revoked"))

	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/v1/stacks", cp.handleCreateStack)
	mux.HandleFunc("GET /api/v1/stacks/jobs/{id}", cp.handleGetComposeJob)
	mux.HandleFunc("POST /api/v1/stacks/item/{id}/down", cp.handleStackDown)

	// Deploy to all 3 nodes
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/stacks", strings.NewReader(`{"name":"mixed-stack","target_tag":"all","yaml_content":"services:\n  a:\n    image: alpine\n"}`)))
	if rec.Code != http.StatusAccepted {
		t.Fatalf("expected 202, got %d: %s", rec.Code, rec.Body.String())
	}
	var start map[string]any
	_ = json.NewDecoder(rec.Body).Decode(&start)
	stackID := start["id"].(string)
	jobID := start["job_id"].(string)
	for i := 0; i < 40; i++ {
		jRec := httptest.NewRecorder()
		mux.ServeHTTP(jRec, httptest.NewRequest(http.MethodGet, "/api/v1/stacks/jobs/"+jobID, nil))
		var j store.ComposeDeployJobRecord
		_ = json.NewDecoder(jRec.Body).Decode(&j)
		if j.Status != "running" {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	// Take host-offline offline, and revoke (delete) host-revoked from nodes table
	cp.sessions.Delete(offlineID)
	cp.sessions.Delete(revokedID)
	if err := cp.store.DeleteNode(revokedID); err != nil {
		t.Fatalf("DeleteNode(revokedID): %v", err)
	}

	// 1st Down with delete_record=true: online node stopped concurrently while offline node is reported and revoked node is dropped with note
	downRec := httptest.NewRecorder()
	mux.ServeHTTP(downRec, httptest.NewRequest(http.MethodPost, "/api/v1/stacks/item/"+stackID+"/down", strings.NewReader(`{"delete_record":true}`)))
	if downRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on mixed down, got %d: %s", downRec.Code, downRec.Body.String())
	}
	var resp struct {
		OK           bool     `json:"ok"`
		StoppedNodes []string `json:"stopped_nodes"`
		Errors       []string `json:"errors"`
		Notes        []string `json:"notes"`
	}
	_ = json.NewDecoder(downRec.Body).Decode(&resp)
	if resp.OK {
		t.Fatalf("expected ok=false due to offline node, got %+v", resp)
	}
	if len(resp.StoppedNodes) != 1 || resp.StoppedNodes[0] != onlineID {
		t.Fatalf("expected onlineID stopped, got %+v", resp.StoppedNodes)
	}
	if len(resp.Errors) != 1 || !strings.Contains(resp.Errors[0], "host-offline") {
		t.Fatalf("expected single offline error for host-offline, got %+v", resp.Errors)
	}
	if len(resp.Notes) != 1 || !strings.Contains(resp.Notes[0], "已吊销") {
		t.Fatalf("expected revoked note, got %+v", resp.Notes)
	}
	// Stack record must still exist, with only offlineID remaining
	remaining, err := cp.store.GetStackDeployedNodes(stackID)
	if err != nil {
		t.Fatalf("GetStackDeployedNodes: %v", err)
	}
	if len(remaining) != 1 || remaining[0] != offlineID {
		t.Fatalf("expected only offlineID remaining, got %v", remaining)
	}

	// Now revoke offlineID too and Down again without delete_record -> deployed_nodes becomes [] and MUST NOT resurrect old job nodes
	if err := cp.store.DeleteNode(offlineID); err != nil {
		t.Fatalf("DeleteNode(offlineID): %v", err)
	}
	downRec2 := httptest.NewRecorder()
	mux.ServeHTTP(downRec2, httptest.NewRequest(http.MethodPost, "/api/v1/stacks/item/"+stackID+"/down", strings.NewReader(`{}`)))
	if downRec2.Code != http.StatusOK {
		t.Fatalf("expected 200 on 2nd down, got %d", downRec2.Code)
	}
	afterEmpty, err := cp.store.GetStackDeployedNodes(stackID)
	if err != nil {
		t.Fatalf("GetStackDeployedNodes after full down: %v", err)
	}
	if len(afterEmpty) != 0 {
		t.Fatalf("expected deployed_nodes to stay empty after full down (no resurrection), got %v", afterEmpty)
	}
}

func TestComposeCancelAfterNaturalCompletionReturns409(t *testing.T) {
	cp := newTestAlertsControlPlane(t)
	stackID, jobID, _, err := cp.store.UpsertComposeStackAndCreateJob("done-stack", "all", "v1", "", false, 1)
	if err != nil {
		t.Fatalf("UpsertComposeStackAndCreateJob: %v", err)
	}
	if err := cp.store.UpdateComposeDeployJob(jobID, "deployed", 1, []string{"n1"}, nil); err != nil {
		t.Fatalf("UpdateComposeDeployJob(deployed): %v", err)
	}
	if err := cp.store.UpdateComposeStackStatus(stackID, "deployed"); err != nil {
		t.Fatalf("UpdateComposeStackStatus: %v", err)
	}

	// Direct atomic cancel check must return canceled=false
	canceled, err := cp.store.CancelComposeDeployJob(jobID, 0, nil, []string{"canceled by admin"})
	if err != nil || canceled {
		t.Fatalf("expected CancelComposeDeployJob to return (false, nil) for deployed job, got (%v, %v)", canceled, err)
	}

	// HTTP cancel handler must return 409 and preserve stack status as 'deployed'
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/v1/stacks/jobs/{id}/cancel", cp.handleCancelComposeJob)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/stacks/jobs/"+jobID+"/cancel", nil))
	if rec.Code != http.StatusConflict {
		t.Fatalf("expected 409 when canceling already-deployed job, got %d: %s", rec.Code, rec.Body.String())
	}
	stack, err := cp.store.GetComposeStackByID(stackID)
	if err != nil {
		t.Fatalf("GetComposeStackByID: %v", err)
	}
	if stack.Status != "deployed" {
		t.Fatalf("expected stack status to remain deployed, got %q", stack.Status)
	}
}
