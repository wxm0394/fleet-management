package main

import (
	"encoding/json"
	"io"
	"strings"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"fleet-panel/internal/circuit"
)

func TestCircuitBreakerAndMABAdaptiveWeights(t *testing.T) {
	reg := circuit.NewRegistry(3, 80*time.Millisecond)
	nodeID := "node-mab-test"

	// 1. Record 4 fast successes -> circuit closed, weight > 1.0
	var st circuit.Status
	for i := 0; i < 4; i++ {
		st = reg.ObserveSuccess(nodeID, 12*time.Millisecond)
	}
	if st.State != circuit.StateClosed || st.AdaptiveWeight < 1.0 || st.AdaptiveWeight > 2.0 {
		t.Fatalf("expected closed circuit with elevated MAB weight in [1.0, 2.0], got %+v", st)
	}

	// 2. Record 3 consecutive failures -> circuit opens, weight clamped to floor 0.3
	reg.ObserveFailure(nodeID)
	reg.ObserveFailure(nodeID)
	st = reg.ObserveFailure(nodeID)
	if st.State != circuit.StateOpen || st.ConsecutiveFailures != 3 || st.AdaptiveWeight != 0.3 {
		t.Fatalf("expected open circuit with floor weight 0.3 after 3 failures, got %+v", st)
	}

	// 3. After cooldown elapses -> transitions to half_open
	time.Sleep(100 * time.Millisecond)
	st = reg.Snapshot(nodeID)
	if st.State != circuit.StateHalfOpen {
		t.Fatalf("expected half_open after cooldown, got %+v", st)
	}

	// 4. Single success in half_open -> closes circuit immediately
	st = reg.ObserveSuccess(nodeID, 18*time.Millisecond)
	if st.State != circuit.StateClosed || st.ConsecutiveFailures != 0 {
		t.Fatalf("expected closed circuit after recovery probe success, got %+v", st)
	}
}

func TestSQLiteHotBackupAndFreeResourcesLiveProbe(t *testing.T) {
	cp, _, adminPass := setupTestControlPlane(t)

	// Create a local mock target for one free resource
	mockResourceTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("OK"))
	}))
	defer mockResourceTarget.Close()

	expFuture := time.Now().Add(7 * 24 * time.Hour)
	_, err := cp.store.CreateFreeResource("Local Test GPU", "云电脑", "正常", &expFuture, "100h", "Test", mockResourceTarget.URL)
	if err != nil {
		t.Fatalf("CreateFreeResource failed: %v", err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/backup", cp.handleHotBackup)
	mux.HandleFunc("POST /api/v1/resources/probe", cp.handleProbeResources)
	srv := httptest.NewServer(adminAuthMiddleware(cp, adminPass, false, mux))
	defer srv.Close()

	// 1. Test GET /api/v1/backup returns a valid SQLite 3 binary file ("SQLite format 3\x00")
	bakReq, _ := http.NewRequest(http.MethodGet, srv.URL+"/api/v1/backup", nil)
	bakReq.Header.Set("X-Admin-Key", adminPass)
	bakResp, err := http.DefaultClient.Do(bakReq)
	if err != nil || bakResp.StatusCode != 200 {
		t.Fatalf("GET /api/v1/backup failed: err=%v status=%d", err, bakResp.StatusCode)
	}
	rawDB, _ := io.ReadAll(bakResp.Body)
	bakResp.Body.Close()

	if len(rawDB) < 100 || string(rawDB[:15]) != "SQLite format 3" {
		t.Fatalf("expected valid SQLite 3 database header from hot backup, got len=%d", len(rawDB))
	}

	// 2. Test POST /api/v1/resources/probe probes resource links & computes remaining days
	probeReq, _ := http.NewRequest(http.MethodPost, srv.URL+"/api/v1/resources/probe", nil)
	probeReq.Header.Set("X-Admin-Key", adminPass)
	probeResp, err := http.DefaultClient.Do(probeReq)
	if err != nil || probeResp.StatusCode != 200 {
		t.Fatalf("POST /api/v1/resources/probe failed: err=%v status=%d", err, probeResp.StatusCode)
	}
	var probeData struct {
		Count int                 `json:"count"`
		Items []ResourceProbeItem `json:"items"`
	}
	if err := json.NewDecoder(probeResp.Body).Decode(&probeData); err != nil {
		t.Fatalf("decode probe response: %v", err)
	}
	probeResp.Body.Close()

	var foundLocal *ResourceProbeItem
	for i := range probeData.Items {
		if probeData.Items[i].Name == "Local Test GPU" {
			foundLocal = &probeData.Items[i]
			break
		}
	}
	if foundLocal == nil || !foundLocal.Reachable || foundLocal.HTTPStatus != 200 || foundLocal.RemainingDays == nil || *foundLocal.RemainingDays < 6 {
		t.Fatalf("expected Local Test GPU reachable with >=6 remaining days, got %+v", foundLocal)
	}
}

func TestModalCloseHotkeysAndFreeResourcesScrollbarUI(t *testing.T) {
	rawHTML, err := webFS.ReadFile("web/index.html")
	if err != nil {
		t.Fatalf("failed to read embedded web/index.html: %v", err)
	}
	html := string(rawHTML)

	requiredMarkers := []string{
		"data-modal-close",
		"e.key === 'Escape'",
		"closeAllModals()",
		"modal-backdrop",
		"free-resources-scroll",
		"overflow-y-scroll",
		"custom-scrollbar",
		"scroll-resources-top",
		"scroll-resources-bottom",
		"✕ Close (Esc)",
	}
	for _, marker := range requiredMarkers {
		if !strings.Contains(html, marker) {
			t.Fatalf("expected embedded web/index.html to contain %q", marker)
		}
	}
}
