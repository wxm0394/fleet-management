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
		"sync-notion-btn",
		"notion-db-id",
		"notion-save-sync-btn",
	}
	for _, marker := range requiredMarkers {
		if !strings.Contains(html, marker) {
			t.Fatalf("expected embedded web/index.html to contain %q", marker)
		}
	}
}

func TestNotionConfigNormalizationAndBidirectionalSync(t *testing.T) {
	cp, _, adminPass := setupTestControlPlane(t)

	// 1. Verify NormalizeNotionDatabaseID handles full Notion URLs with slugs and query params
	gotID := NormalizeNotionDatabaseID("https://www.notion.so/wxm0394/Free-Resources-20261205aabbccddeeff001122334455?v=998877")
	wantID := "20261205-aabb-ccdd-eeff-001122334455"
	if gotID != wantID {
		t.Fatalf("expected normalized Notion DB ID %q, got %q", wantID, gotID)
	}

	// 2. Spin up a mock Notion v1 API server
	var queriedDBPath string
	var createdPages int
	mockNotion := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer ntn_test_secret_key_123456" {
			http.Error(w, "unauthorized notion token", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if strings.HasSuffix(r.URL.Path, "/query") && r.Method == http.MethodPost {
			queriedDBPath = r.URL.Path
			bodyBytes, _ := io.ReadAll(r.Body)
			// If querying full database (no filter), return 1 remote Notion page to test Pull -> SQLite
			if !strings.Contains(string(bodyBytes), `"filter"`) {
				_, _ = w.Write([]byte(`{
					"results": [
						{
							"id": "page-remote-1",
							"properties": {
								"名称": {"type": "title", "title": [{"plain_text": "Notion Pulled VPS"}]},
								"类别": {"select": {"name": "自有设备"}},
								"状态": {"select": {"name": "正常"}},
								"免费额度": {"rich_text": [{"plain_text": "2C2G 永久"}]},
								"备注": {"rich_text": [{"plain_text": "从新 Database ID 拉取"}]},
								"链接": {"url": "https://switched.cloud"}
							}
						}
					]
				}`))
				return
			}
			// Filtered query by name -> return empty so Push creates page
			_, _ = w.Write([]byte(`{"results": []}`))
			return
		}
		if r.URL.Path == "/pages" && r.Method == http.MethodPost {
			createdPages++
			_, _ = w.Write([]byte(`{"id": "page-created-123"}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer mockNotion.Close()
	cp.notionBaseURL = mockNotion.URL

	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/resources/notion-config", cp.handleNotionConfig)
	mux.HandleFunc("POST /api/v1/resources/sync-notion", cp.handleNotionSync)
	srv := httptest.NewServer(adminAuthMiddleware(cp, adminPass, false, mux))
	defer srv.Close()

	if _, err := cp.store.CreateFreeResource("Local Test VPS", "自有设备", "正常", nil, "1C1G", "test fixture", "https://example.com"); err != nil {
		t.Fatalf("CreateFreeResource fixture failed: %v", err)
	}

	// 3. Trigger POST /api/v1/resources/sync-notion with inline new Database URL, API key, and direction="both"
	syncPayload := `{
		"resource_id": "all",
		"database_id": "https://www.notion.so/wxm0394/Free-Resources-20261205aabbccddeeff001122334455?v=998877",
		"api_key": "ntn_test_secret_key_123456",
		"direction": "both"
	}`
	syncReq, _ := http.NewRequest(http.MethodPost, srv.URL+"/api/v1/resources/sync-notion", strings.NewReader(syncPayload))
	syncReq.Header.Set("X-Admin-Key", adminPass)
	syncResp, err := http.DefaultClient.Do(syncReq)
	if err != nil || syncResp.StatusCode != 200 {
		t.Fatalf("POST /api/v1/resources/sync-notion failed: err=%v status=%d", err, syncResp.StatusCode)
	}
	var syncRes struct {
		Status     string `json:"status"`
		DatabaseID string `json:"database_id"`
		Pulled     int    `json:"pulled"`
		Synced     int    `json:"synced"`
		Created    int    `json:"created"`
	}
	if err := json.NewDecoder(syncResp.Body).Decode(&syncRes); err != nil {
		t.Fatalf("decode sync response: %v", err)
	}
	syncResp.Body.Close()

	if syncRes.Status != "synced" || syncRes.DatabaseID != wantID || syncRes.Pulled != 1 || syncRes.Synced < 2 {
		t.Fatalf("unexpected sync result: %+v (queriedDBPath=%s)", syncRes, queriedDBPath)
	}
	if queriedDBPath != "/databases/"+wantID+"/query" {
		t.Fatalf("expected Notion query against new database ID %s, got %s", wantID, queriedDBPath)
	}
}
