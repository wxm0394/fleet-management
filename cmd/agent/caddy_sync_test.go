package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"fleet-panel/pkg/protocol"
)

// newStrictMockCaddy simulates real Caddy Admin API semantics:
// - PUT on an existing key returns 409 Conflict (strict create)
// - POST on an object key creates or replaces
// - PATCH replaces an existing key (404 if missing)
// - Rejects duplicate listen ports (:443/:80) across servers with 400 Bad Request
func newStrictMockCaddy(t *testing.T, initialServers map[string]map[string]any, initialLoadPEM []map[string]any) (*httptest.Server, *sync.Mutex, *map[string]map[string]any, *[]map[string]any) {
	t.Helper()
	var mu sync.Mutex
	servers := initialServers
	loadPEM := initialLoadPEM
	hasLoadPEM := initialLoadPEM != nil

	hasPortConflict := func(newName string, newSrv map[string]any) bool {
		newPorts := map[string]bool{}
		if raw, ok := newSrv["listen"].([]any); ok {
			for _, p := range raw {
				if ps, ok := p.(string); ok {
					newPorts[ps] = true
				}
			}
		}
		for name, srv := range servers {
			if name == newName {
				continue
			}
			if raw, ok := srv["listen"].([]any); ok {
				for _, p := range raw {
					if ps, ok := p.(string); ok && newPorts[ps] {
						return true
					}
				}
			}
		}
		return false
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.URL.Path == "/load":
			http.Error(w, "full /load must not be used", http.StatusBadRequest)
		case r.Method == http.MethodGet && r.URL.Path == "/config/apps/http/servers":
			_ = json.NewEncoder(w).Encode(servers)
		case strings.HasPrefix(r.URL.Path, "/config/apps/http/servers/") && strings.HasSuffix(r.URL.Path, "/routes"):
			srvName := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/config/apps/http/servers/"), "/routes")
			target, ok := servers[srvName]
			if !ok {
				http.Error(w, "server not found", http.StatusNotFound)
				return
			}
			_, hadRoutes := target["routes"]
			if r.Method == http.MethodPut && hadRoutes {
				http.Error(w, "key already exists", http.StatusConflict)
				return
			}
			if r.Method == http.MethodPatch && !hadRoutes {
				http.Error(w, "key does not exist", http.StatusNotFound)
				return
			}
			var routes []any
			_ = json.NewDecoder(r.Body).Decode(&routes)
			target["routes"] = routes
			w.WriteHeader(http.StatusOK)
		case r.URL.Path == "/config/apps/http/servers/fleet_srv":
			switch r.Method {
			case http.MethodPut:
				if _, exists := servers["fleet_srv"]; exists {
					http.Error(w, "key already exists", http.StatusConflict)
					return
				}
				var cfg map[string]any
				_ = json.NewDecoder(r.Body).Decode(&cfg)
				if hasPortConflict("fleet_srv", cfg) {
					http.Error(w, "listen port conflict", http.StatusBadRequest)
					return
				}
				servers["fleet_srv"] = cfg
				w.WriteHeader(http.StatusOK)
			case http.MethodPost:
				var cfg map[string]any
				_ = json.NewDecoder(r.Body).Decode(&cfg)
				if hasPortConflict("fleet_srv", cfg) {
					http.Error(w, "listen port conflict", http.StatusBadRequest)
					return
				}
				servers["fleet_srv"] = cfg
				w.WriteHeader(http.StatusOK)
			case http.MethodDelete:
				if _, ok := servers["fleet_srv"]; !ok {
					w.WriteHeader(http.StatusNotFound)
					return
				}
				delete(servers, "fleet_srv")
				w.WriteHeader(http.StatusOK)
			default:
				w.WriteHeader(http.StatusMethodNotAllowed)
			}
		case r.Method == http.MethodGet && r.URL.Path == "/config/apps/tls/certificates":
			_ = json.NewEncoder(w).Encode(map[string]any{"load_pem": loadPEM})
		case r.URL.Path == "/config/apps/tls/certificates/load_pem":
			switch r.Method {
			case http.MethodGet:
				if !hasLoadPEM {
					w.WriteHeader(http.StatusNotFound)
					return
				}
				_ = json.NewEncoder(w).Encode(loadPEM)
			case http.MethodPut:
				if hasLoadPEM {
					http.Error(w, "load_pem already exists", http.StatusConflict)
					return
				}
				var certs []map[string]any
				_ = json.NewDecoder(r.Body).Decode(&certs)
				loadPEM = certs
				hasLoadPEM = true
				w.WriteHeader(http.StatusOK)
			case http.MethodPatch:
				if !hasLoadPEM {
					http.Error(w, "load_pem does not exist", http.StatusNotFound)
					return
				}
				var certs []map[string]any
				_ = json.NewDecoder(r.Body).Decode(&certs)
				loadPEM = certs
				w.WriteHeader(http.StatusOK)
			default:
				w.WriteHeader(http.StatusMethodNotAllowed)
			}
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	return srv, &mu, &servers, &loadPEM
}

func TestAgentCaddyIncrementalSyncStandaloneRepeatedAndCleanup(t *testing.T) {
	initialServers := map[string]map[string]any{
		"srv0": {"listen": []any{":8080"}, "routes": []any{}},
	}
	mockCaddy, mu, servers, loadPEM := newStrictMockCaddy(t, initialServers, nil)
	defer mockCaddy.Close()

	origURL := caddyAdminBaseURL
	caddyAdminBaseURL = mockCaddy.URL
	defer func() { caddyAdminBaseURL = origURL }()

	// 1st sync: creates fleet_srv (POST) and load_pem (PUT)
	p1, _ := json.Marshal(protocol.CaddySyncPayload{
		Routes:       []protocol.RouteRule{{ID: "r1", Domain: "app1.example.com", Upstream: "127.0.0.1:3001"}},
		Certificates: []protocol.CertPair{{CertPEM: "CERT1", KeyPEM: "KEY1"}},
	})
	rec1 := httptest.NewRecorder()
	handleCaddySync(rec1, httptest.NewRequest(http.MethodPost, "/rpc/caddy/sync", bytes.NewReader(p1)))
	var res1 protocol.CaddySyncResponse
	_ = json.NewDecoder(rec1.Body).Decode(&res1)
	if !res1.Success {
		t.Fatalf("1st sync failed: %+v", res1)
	}

	// 2nd sync: must succeed without 409 Conflict on fleet_srv or load_pem!
	p2, _ := json.Marshal(protocol.CaddySyncPayload{
		Routes: []protocol.RouteRule{
			{ID: "r1", Domain: "app1.example.com", Upstream: "127.0.0.1:3001"},
			{ID: "r2", Domain: "app2.example.com", Upstream: "127.0.0.1:3002"},
		},
		Certificates: []protocol.CertPair{{CertPEM: "CERT2", KeyPEM: "KEY2"}},
	})
	rec2 := httptest.NewRecorder()
	handleCaddySync(rec2, httptest.NewRequest(http.MethodPost, "/rpc/caddy/sync", bytes.NewReader(p2)))
	var res2 protocol.CaddySyncResponse
	_ = json.NewDecoder(rec2.Body).Decode(&res2)
	if !res2.Success {
		t.Fatalf("2nd sync failed (likely PUT 409 regression): %+v", res2)
	}

	// 3rd sync (0 routes, 0 certs): deletes fleet_srv and cleans fleet-managed certs while keeping srv0
	p3, _ := json.Marshal(protocol.CaddySyncPayload{})
	rec3 := httptest.NewRecorder()
	handleCaddySync(rec3, httptest.NewRequest(http.MethodPost, "/rpc/caddy/sync", bytes.NewReader(p3)))
	var res3 protocol.CaddySyncResponse
	_ = json.NewDecoder(rec3.Body).Decode(&res3)
	if !res3.Success {
		t.Fatalf("0-route sync failed: %+v", res3)
	}

	mu.Lock()
	_, hasSrv0 := (*servers)["srv0"]
	_, hasFleet := (*servers)["fleet_srv"]
	certCount := len(*loadPEM)
	mu.Unlock()
	if !hasSrv0 || hasFleet || certCount != 0 {
		t.Fatalf("expected srv0 preserved, fleet_srv deleted, 0 certs; got srv0=%v fleet=%v certs=%d", hasSrv0, hasFleet, certCount)
	}
}

func TestAgentCaddyIncrementalSyncSharesExisting443ServerAndHostCerts(t *testing.T) {
	initialServers := map[string]map[string]any{
		"srv0": {
			"listen": []any{":443", ":80"},
			"routes": []any{
				map[string]any{
					"match": []any{map[string]any{"host": []any{"host-site.example.org"}}},
				},
			},
		},
	}
	initialCerts := []map[string]any{
		{"certificate": "HOST_CERT", "key": "HOST_KEY"},
	}
	mockCaddy, mu, servers, loadPEM := newStrictMockCaddy(t, initialServers, initialCerts)
	defer mockCaddy.Close()

	origURL := caddyAdminBaseURL
	caddyAdminBaseURL = mockCaddy.URL
	defer func() { caddyAdminBaseURL = origURL }()

	// 1. Sync 1 fleet route + 1 fleet cert onto host with existing :443 srv0 and host cert
	p1, _ := json.Marshal(protocol.CaddySyncPayload{
		Routes:       []protocol.RouteRule{{ID: "r1", Domain: "fleet.example.com", Upstream: "127.0.0.1:4000"}},
		Certificates: []protocol.CertPair{{CertPEM: "FLEET_CERT", KeyPEM: "FLEET_KEY"}},
	})
	rec1 := httptest.NewRecorder()
	handleCaddySync(rec1, httptest.NewRequest(http.MethodPost, "/rpc/caddy/sync", bytes.NewReader(p1)))
	var res1 protocol.CaddySyncResponse
	_ = json.NewDecoder(rec1.Body).Decode(&res1)
	if !res1.Success {
		t.Fatalf("shared-server sync failed: %+v", res1)
	}

	mu.Lock()
	_, hasFleetSrv := (*servers)["fleet_srv"]
	srv0Routes, _ := (*servers)["srv0"]["routes"].([]any)
	certsAfterAdd := len(*loadPEM)
	mu.Unlock()
	if hasFleetSrv {
		t.Fatal("must not create conflicting fleet_srv when srv0 already listens on :443")
	}
	if len(srv0Routes) != 2 {
		t.Fatalf("expected 2 routes in srv0 (1 host + 1 fleet), got %d", len(srv0Routes))
	}
	if certsAfterAdd != 2 {
		t.Fatalf("expected 2 certs in load_pem (1 host + 1 fleet), got %d", certsAfterAdd)
	}

	// 2. Sync 0 routes: removes only fleet_route_* and fleet-managed cert, preserving host route & host cert
	p2, _ := json.Marshal(protocol.CaddySyncPayload{})
	rec2 := httptest.NewRecorder()
	handleCaddySync(rec2, httptest.NewRequest(http.MethodPost, "/rpc/caddy/sync", bytes.NewReader(p2)))
	var res2 protocol.CaddySyncResponse
	_ = json.NewDecoder(rec2.Body).Decode(&res2)
	if !res2.Success {
		t.Fatalf("shared-server 0-route cleanup failed: %+v", res2)
	}

	mu.Lock()
	srv0RoutesAfter, _ := (*servers)["srv0"]["routes"].([]any)
	certsAfterClean := *loadPEM
	mu.Unlock()
	if len(srv0RoutesAfter) != 1 {
		t.Fatalf("expected host route preserved after 0-route cleanup, got %d routes", len(srv0RoutesAfter))
	}
	if len(certsAfterClean) != 1 || certsAfterClean[0]["certificate"] != "HOST_CERT" {
		t.Fatalf("expected only HOST_CERT preserved in load_pem, got %+v", certsAfterClean)
	}
}
