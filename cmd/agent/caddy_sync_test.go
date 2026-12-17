package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"fleet-panel/pkg/protocol"
)

func TestAgentCaddyIncrementalSyncPreservesExistingServersAndDeletesEmpty(t *testing.T) {
	var mu sync.Mutex
	servers := map[string]any{
		"srv0": map[string]any{"listen": []string{":8080"}, "routes": []any{}},
	}
	loadCalled := false

	mockCaddy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.URL.Path == "/load":
			loadCalled = true
			http.Error(w, "full /load must not be used", http.StatusBadRequest)
		case r.Method == http.MethodGet && r.URL.Path == "/config/apps/http/servers":
			_ = json.NewEncoder(w).Encode(servers)
		case r.Method == http.MethodPut && r.URL.Path == "/config/apps/http/servers/fleet_srv":
			var cfg any
			_ = json.NewDecoder(r.Body).Decode(&cfg)
			servers["fleet_srv"] = cfg
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodDelete && r.URL.Path == "/config/apps/http/servers/fleet_srv":
			if _, ok := servers["fleet_srv"]; !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			delete(servers, "fleet_srv")
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer mockCaddy.Close()

	origURL := caddyAdminBaseURL
	caddyAdminBaseURL = mockCaddy.URL
	defer func() { caddyAdminBaseURL = origURL }()

	// 1. Sync 1 route: adds fleet_srv without touching srv0 or calling /load
	p1, _ := json.Marshal(protocol.CaddySyncPayload{
		Routes: []protocol.RouteRule{{ID: "r1", Domain: "app.example.com", Upstream: "127.0.0.1:3000"}},
	})
	rec1 := httptest.NewRecorder()
	handleCaddySync(rec1, httptest.NewRequest(http.MethodPost, "/rpc/caddy/sync", bytes.NewReader(p1)))
	var res1 protocol.CaddySyncResponse
	_ = json.NewDecoder(rec1.Body).Decode(&res1)
	if !res1.Success {
		t.Fatalf("expected incremental sync success, got: %+v", res1)
	}
	if loadCalled {
		t.Fatal("handleCaddySync must not call /load")
	}
	mu.Lock()
	_, hasSrv0 := servers["srv0"]
	_, hasFleet := servers["fleet_srv"]
	mu.Unlock()
	if !hasSrv0 || !hasFleet {
		t.Fatalf("expected both srv0 and fleet_srv to exist, got srv0=%v fleet_srv=%v", hasSrv0, hasFleet)
	}

	// 2. Sync 0 routes: deletes fleet_srv while preserving srv0
	p2, _ := json.Marshal(protocol.CaddySyncPayload{Routes: nil})
	rec2 := httptest.NewRecorder()
	handleCaddySync(rec2, httptest.NewRequest(http.MethodPost, "/rpc/caddy/sync", bytes.NewReader(p2)))
	var res2 protocol.CaddySyncResponse
	_ = json.NewDecoder(rec2.Body).Decode(&res2)
	if !res2.Success {
		t.Fatalf("expected 0-route cleanup success, got: %+v", res2)
	}
	mu.Lock()
	_, hasSrv0 = servers["srv0"]
	_, hasFleet = servers["fleet_srv"]
	mu.Unlock()
	if !hasSrv0 || hasFleet {
		t.Fatalf("expected srv0 preserved and fleet_srv deleted, got srv0=%v fleet_srv=%v", hasSrv0, hasFleet)
	}
}
