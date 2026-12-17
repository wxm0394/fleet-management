package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"fleet-panel/pkg/protocol"
)

// newStrictMockCaddy simulates real Caddy Admin API semantics (admin.go & caddy.go:305):
// - GET on missing intermediate path returns 400 Bad Request
// - GET on missing leaf key returns 200 OK with body "null" (admin.go:1303-1304)
// - PUT auto-creates missing intermediate maps (admin.go:1355), and returns 409 Conflict if leaf key already exists
// - POST does NOT auto-create missing intermediate maps (returns 400 if parent missing), creates or replaces leaf key
// - PATCH returns 400 if parent missing, 404 Not Found if leaf key is missing/nil (admin.go:1333-1337)
// - Rejects duplicate listen ports across servers (400) and duplicate @id across all routes in all servers (400, caddy.go:305)
func newStrictMockCaddy(t *testing.T, initialConfig map[string]any) (*httptest.Server, *sync.Mutex, *map[string]any) {
	t.Helper()
	var mu sync.Mutex
	cfg := deepCopyMap(initialConfig)

	validateConfig := func(candidate map[string]any) error {
		apps, _ := candidate["apps"].(map[string]any)
		if apps == nil {
			return nil
		}
		httpApp, _ := apps["http"].(map[string]any)
		if httpApp == nil {
			return nil
		}
		servers, _ := httpApp["servers"].(map[string]any)
		if servers == nil {
			return nil
		}
		usedPorts := make(map[string]string)
		usedIDs := make(map[string]string)
		for srvName, rawSrv := range servers {
			srv, _ := rawSrv.(map[string]any)
			if srv == nil {
				continue
			}
			if listens, ok := srv["listen"].([]any); ok {
				for _, l := range listens {
					addr, _ := l.(string)
					if prev, exists := usedPorts[addr]; exists && prev != srvName {
						return fmt.Errorf("listen port conflict on %s between %s and %s", addr, prev, srvName)
					}
					usedPorts[addr] = srvName
				}
			}
			if routes, ok := srv["routes"].([]any); ok {
				for _, r := range routes {
					rm, _ := r.(map[string]any)
					if rm == nil {
						continue
					}
					if id, _ := rm["@id"].(string); id != "" {
						if prev, exists := usedIDs[id]; exists {
							return fmt.Errorf("duplicate ID %q (already in %s, also in %s)", id, prev, srvName)
						}
						usedIDs[id] = srvName
					}
				}
			}
		}
		return nil
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()

		if r.URL.Path == "/load" {
			http.Error(w, "full /load must not be used", http.StatusBadRequest)
			return
		}
		if !strings.HasPrefix(r.URL.Path, "/config/") {
			w.WriteHeader(http.StatusNotFound)
			return
		}

		rel := strings.Trim(strings.TrimPrefix(r.URL.Path, "/config/"), "/")
		parts := strings.Split(rel, "/")
		if len(parts) == 0 || parts[0] == "" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}

		switch r.Method {
		case http.MethodGet:
			cur := cfg
			for i := 0; i < len(parts)-1; i++ {
				next, ok := cur[parts[i]].(map[string]any)
				if !ok {
					http.Error(w, "invalid traversal path: "+parts[i], http.StatusBadRequest)
					return
				}
				cur = next
			}
			val, exists := cur[parts[len(parts)-1]]
			if !exists || val == nil {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte("null\n"))
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(val)

		case http.MethodPut:
			var incoming any
			if err := json.NewDecoder(r.Body).Decode(&incoming); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			candidate := deepCopyMap(cfg)
			cur := candidate
			for i := 0; i < len(parts)-1; i++ {
				next, ok := cur[parts[i]].(map[string]any)
				if !ok {
					next = map[string]any{}
					cur[parts[i]] = next
				}
				cur = next
			}
			leaf := parts[len(parts)-1]
			if _, exists := cur[leaf]; exists {
				http.Error(w, "key already exists: "+leaf, http.StatusConflict)
				return
			}
			cur[leaf] = incoming
			if err := validateConfig(candidate); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			cfg = candidate
			w.WriteHeader(http.StatusOK)

		case http.MethodPost:
			var incoming any
			if err := json.NewDecoder(r.Body).Decode(&incoming); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			candidate := deepCopyMap(cfg)
			cur := candidate
			for i := 0; i < len(parts)-1; i++ {
				next, ok := cur[parts[i]].(map[string]any)
				if !ok {
					http.Error(w, "invalid traversal path for POST: "+parts[i], http.StatusBadRequest)
					return
				}
				cur = next
			}
			cur[parts[len(parts)-1]] = incoming
			if err := validateConfig(candidate); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			cfg = candidate
			w.WriteHeader(http.StatusOK)

		case http.MethodPatch:
			var incoming any
			if err := json.NewDecoder(r.Body).Decode(&incoming); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			candidate := deepCopyMap(cfg)
			cur := candidate
			for i := 0; i < len(parts)-1; i++ {
				next, ok := cur[parts[i]].(map[string]any)
				if !ok {
					http.Error(w, "invalid traversal path for PATCH: "+parts[i], http.StatusBadRequest)
					return
				}
				cur = next
			}
			leaf := parts[len(parts)-1]
			if _, exists := cur[leaf]; !exists {
				http.Error(w, "key does not exist for PATCH: "+leaf, http.StatusNotFound)
				return
			}
			cur[leaf] = incoming
			if err := validateConfig(candidate); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			cfg = candidate
			w.WriteHeader(http.StatusOK)

		case http.MethodDelete:
			candidate := deepCopyMap(cfg)
			cur := candidate
			for i := 0; i < len(parts)-1; i++ {
				next, ok := cur[parts[i]].(map[string]any)
				if !ok {
					w.WriteHeader(http.StatusNotFound)
					return
				}
				cur = next
			}
			leaf := parts[len(parts)-1]
			if _, exists := cur[leaf]; !exists {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			delete(cur, leaf)
			cfg = candidate
			w.WriteHeader(http.StatusOK)

		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	return srv, &mu, &cfg
}

func deepCopyMap(src map[string]any) map[string]any {
	if src == nil {
		return map[string]any{}
	}
	b, _ := json.Marshal(src)
	var out map[string]any
	_ = json.Unmarshal(b, &out)
	if out == nil {
		return map[string]any{}
	}
	return out
}

func sendCaddySync(t *testing.T, payload protocol.CaddySyncPayload) protocol.CaddySyncResponse {
	t.Helper()
	b, _ := json.Marshal(payload)
	rec := httptest.NewRecorder()
	handleCaddySync(rec, httptest.NewRequest(http.MethodPost, "/rpc/caddy/sync", bytes.NewReader(b)))
	var res protocol.CaddySyncResponse
	_ = json.NewDecoder(rec.Body).Decode(&res)
	return res
}

func TestAgentCaddyIncrementalSyncDefaultPort80OnlyCreates443FleetSrv(t *testing.T) {
	// Default Caddy package Caddyfile: ":80 { file_server }" (catch-all route, no HTTPS)
	initial := map[string]any{
		"apps": map[string]any{
			"http": map[string]any{
				"servers": map[string]any{
					"srv0": map[string]any{
						"listen": []any{":80"},
						"routes": []any{
							map[string]any{
								"handle": []any{map[string]any{"handler": "file_server"}},
							},
						},
					},
				},
			},
		},
	}
	mockCaddy, mu, cfg := newStrictMockCaddy(t, initial)
	defer mockCaddy.Close()

	origURL := caddyAdminBaseURL
	caddyAdminBaseURL = mockCaddy.URL
	defer func() { caddyAdminBaseURL = origURL }()

	// 1st sync: must NOT inject into :80-only srv0; must create fleet_srv listening ONLY on :443
	res1 := sendCaddySync(t, protocol.CaddySyncPayload{
		Routes:       []protocol.RouteRule{{ID: "r1", Domain: "app1.example.com", Upstream: "127.0.0.1:3001"}},
		Certificates: []protocol.CertPair{{CertPEM: "CERT1", KeyPEM: "KEY1"}},
	})
	if !res1.Success {
		t.Fatalf("1st sync failed: %+v", res1)
	}

	mu.Lock()
	servers := (*cfg)["apps"].(map[string]any)["http"].(map[string]any)["servers"].(map[string]any)
	srv0Routes := servers["srv0"].(map[string]any)["routes"].([]any)
	fleetSrv, hasFleet := servers["fleet_srv"].(map[string]any)
	mu.Unlock()

	if len(srv0Routes) != 1 {
		t.Fatalf("must not inject fleet routes into :80-only srv0, got %d routes", len(srv0Routes))
	}
	if !hasFleet {
		t.Fatal("expected standalone fleet_srv listening on :443")
	}
	listens := fleetSrv["listen"].([]any)
	if len(listens) != 1 || listens[0] != ":443" {
		t.Fatalf("expected fleet_srv to listen only on [:443] when :80 is occupied, got %v", listens)
	}

	// 2nd sync (POST update on existing fleet_srv + PATCH update on load_pem)
	res2 := sendCaddySync(t, protocol.CaddySyncPayload{
		Routes: []protocol.RouteRule{
			{ID: "r1", Domain: "app1.example.com", Upstream: "127.0.0.1:3001"},
			{ID: "r2", Domain: "app2.example.com", Upstream: "127.0.0.1:3002"},
		},
		Certificates: []protocol.CertPair{{CertPEM: "CERT2", KeyPEM: "KEY2"}},
	})
	if !res2.Success {
		t.Fatalf("2nd sync failed: %+v", res2)
	}

	// 3rd sync (0 routes, 0 certs): removes fleet_srv & fleet certs while preserving srv0
	res3 := sendCaddySync(t, protocol.CaddySyncPayload{})
	if !res3.Success {
		t.Fatalf("0-route sync failed: %+v", res3)
	}

	mu.Lock()
	serversAfter := (*cfg)["apps"].(map[string]any)["http"].(map[string]any)["servers"].(map[string]any)
	_, hasSrv0 := serversAfter["srv0"]
	_, hasFleetAfter := serversAfter["fleet_srv"]
	loadPEM := (*cfg)["apps"].(map[string]any)["tls"].(map[string]any)["certificates"].(map[string]any)["load_pem"].([]any)
	mu.Unlock()
	if !hasSrv0 || hasFleetAfter || len(loadPEM) != 0 {
		t.Fatalf("expected srv0 preserved, fleet_srv deleted, 0 certs; got srv0=%v fleet=%v certs=%d", hasSrv0, hasFleetAfter, len(loadPEM))
	}
}

func TestAgentCaddyIncrementalSyncDeterministic443PrependsRoutesAndCleansStaleIDs(t *testing.T) {
	// Multiple servers: srv0 (:443), srv1 (:80 with a stale fleet_route_r1!), srv2 (:443)
	// Also host has tls.certificates.load_files (NO load_pem -> GET returns 200 null!)
	initial := map[string]any{
		"apps": map[string]any{
			"http": map[string]any{
				"servers": map[string]any{
					"srv0": map[string]any{
						"listen": []any{":443"},
						"routes": []any{
							map[string]any{"handle": []any{map[string]any{"handler": "static_response"}}},
						},
					},
					"srv1": map[string]any{
						"listen": []any{":80"},
						"routes": []any{
							map[string]any{"@id": "fleet_route_r1", "match": []any{map[string]any{"host": []any{"old.example.com"}}}},
							map[string]any{"handle": []any{map[string]any{"handler": "file_server"}}},
						},
					},
					"srv2": map[string]any{
						"listen": []any{"0.0.0.0:443"},
						"routes": []any{},
					},
				},
			},
			"tls": map[string]any{
				"certificates": map[string]any{
					"load_files": []any{
						map[string]any{"certificate": "/etc/ssl/host.crt", "key": "/etc/ssl/host.key"},
					},
				},
			},
		},
	}
	mockCaddy, mu, cfg := newStrictMockCaddy(t, initial)
	defer mockCaddy.Close()

	origURL := caddyAdminBaseURL
	caddyAdminBaseURL = mockCaddy.URL
	defer func() { caddyAdminBaseURL = origURL }()

	// Run 10 repeated syncs to verify deterministic srv0 choice, stale @id cleanup in srv1,
	// prepended fleet route ordering, and load_files preservation when load_pem was null.
	for i := 0; i < 10; i++ {
		res := sendCaddySync(t, protocol.CaddySyncPayload{
			Routes:       []protocol.RouteRule{{ID: "r1", Domain: "fleet.example.com", Upstream: "127.0.0.1:4000"}},
			Certificates: []protocol.CertPair{{CertPEM: "FLEET_CERT", KeyPEM: "FLEET_KEY"}},
		})
		if !res.Success {
			t.Fatalf("iteration %d failed: %+v", i, res)
		}
	}

	mu.Lock()
	servers := (*cfg)["apps"].(map[string]any)["http"].(map[string]any)["servers"].(map[string]any)
	srv0Routes := servers["srv0"].(map[string]any)["routes"].([]any)
	srv1Routes := servers["srv1"].(map[string]any)["routes"].([]any)
	srv2Routes := servers["srv2"].(map[string]any)["routes"].([]any)
	certsMap := (*cfg)["apps"].(map[string]any)["tls"].(map[string]any)["certificates"].(map[string]any)
	loadFiles := certsMap["load_files"].([]any)
	loadPEM := certsMap["load_pem"].([]any)
	mu.Unlock()

	if len(srv0Routes) != 2 {
		t.Fatalf("expected 2 routes in srv0, got %d", len(srv0Routes))
	}
	if srv0Routes[0].(map[string]any)["@id"] != "fleet_route_r1" {
		t.Fatalf("expected fleet route prepended at index 0 of srv0, got %+v", srv0Routes[0])
	}
	if len(srv1Routes) != 1 {
		t.Fatalf("expected stale fleet_route_r1 cleaned from srv1, got %d routes", len(srv1Routes))
	}
	if len(srv2Routes) != 0 {
		t.Fatalf("expected srv2 untouched, got %d routes", len(srv2Routes))
	}
	if len(loadFiles) != 1 || len(loadPEM) != 1 {
		t.Fatalf("expected load_files preserved (1) and load_pem created (1), got load_files=%d load_pem=%d", len(loadFiles), len(loadPEM))
	}

	// 0-route cleanup removes fleet_route_r1 from srv0 and fleet cert from load_pem
	resClean := sendCaddySync(t, protocol.CaddySyncPayload{})
	if !resClean.Success {
		t.Fatalf("0-route cleanup failed: %+v", resClean)
	}
	mu.Lock()
	srv0After := (*cfg)["apps"].(map[string]any)["http"].(map[string]any)["servers"].(map[string]any)["srv0"].(map[string]any)["routes"].([]any)
	loadPEMAfter := (*cfg)["apps"].(map[string]any)["tls"].(map[string]any)["certificates"].(map[string]any)["load_pem"].([]any)
	mu.Unlock()
	if len(srv0After) != 1 || len(loadPEMAfter) != 0 {
		t.Fatalf("expected host route preserved (1) and load_pem emptied (0), got routes=%d certs=%d", len(srv0After), len(loadPEMAfter))
	}
}

func TestAgentCaddyIncrementalSyncEmptyConfigAndSiblingPreservation(t *testing.T) {
	// Case A: Completely empty Caddy config (caddy run without Caddyfile)
	mockEmpty, muEmpty, cfgEmpty := newStrictMockCaddy(t, map[string]any{})
	defer mockEmpty.Close()

	origURL := caddyAdminBaseURL
	caddyAdminBaseURL = mockEmpty.URL
	defer func() { caddyAdminBaseURL = origURL }()

	res := sendCaddySync(t, protocol.CaddySyncPayload{
		Routes:       []protocol.RouteRule{{ID: "r1", Domain: "empty.example.com", Upstream: "127.0.0.1:5000"}},
		Certificates: []protocol.CertPair{{CertPEM: "C1", KeyPEM: "K1"}},
	})
	if !res.Success {
		t.Fatalf("sync on empty Caddy config failed: %+v", res)
	}
	muEmpty.Lock()
	_, hasFleet := (*cfgEmpty)["apps"].(map[string]any)["http"].(map[string]any)["servers"].(map[string]any)["fleet_srv"]
	muEmpty.Unlock()
	if !hasFleet {
		t.Fatal("expected fleet_srv created on empty Caddy config via PUT")
	}

	// Case B: apps.http exists with sibling http_port but no servers key (GET /servers returns 200 null)
	mockSibling, muSib, cfgSib := newStrictMockCaddy(t, map[string]any{
		"apps": map[string]any{
			"http": map[string]any{
				"http_port": 8080,
			},
		},
	})
	defer mockSibling.Close()
	caddyAdminBaseURL = mockSibling.URL

	resSib := sendCaddySync(t, protocol.CaddySyncPayload{
		Routes: []protocol.RouteRule{{ID: "r1", Domain: "sib.example.com", Upstream: "127.0.0.1:5001"}},
	})
	if !resSib.Success {
		t.Fatalf("sync with sibling http_port failed: %+v", resSib)
	}
	muSib.Lock()
	httpApp := (*cfgSib)["apps"].(map[string]any)["http"].(map[string]any)
	httpPort := httpApp["http_port"]
	muSib.Unlock()
	if httpPort != float64(8080) {
		t.Fatalf("expected sibling http_port=8080 preserved, got %v", httpPort)
	}
}

func TestAgentCaddyIncrementalSyncConcurrentSerialization(t *testing.T) {
	initial := map[string]any{
		"apps": map[string]any{
			"http": map[string]any{
				"servers": map[string]any{
					"srv0": map[string]any{
						"listen": []any{":443"},
						"routes": []any{},
					},
				},
			},
		},
	}
	mockCaddy, _, _ := newStrictMockCaddy(t, initial)
	defer mockCaddy.Close()

	origURL := caddyAdminBaseURL
	caddyAdminBaseURL = mockCaddy.URL
	defer func() { caddyAdminBaseURL = origURL }()

	var wg sync.WaitGroup
	errs := make(chan string, 10)
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			res := sendCaddySync(t, protocol.CaddySyncPayload{
				Routes:       []protocol.RouteRule{{ID: "r1", Domain: "concurrent.example.com", Upstream: "127.0.0.1:6000"}},
				Certificates: []protocol.CertPair{{CertPEM: fmt.Sprintf("CERT-%d", idx), KeyPEM: "KEY"}},
			})
			if !res.Success {
				errs <- res.Message
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for msg := range errs {
		t.Fatalf("concurrent Caddy sync failed: %s", msg)
	}
}

func TestAgentCaddyExcludesLoopback443AndHandlesNullRoutesAndPreDeletesFleetSrv(t *testing.T) {
	// Case 1: loopback 127.0.0.1:443 must NOT be treated as a public :443 shared server
	initialLoopback := map[string]any{
		"apps": map[string]any{
			"http": map[string]any{
				"servers": map[string]any{
					"srv_local": map[string]any{
						"listen": []any{"127.0.0.1:443", "[::1]:443", "tcp/127.0.0.1:443"},
						"routes": []any{},
					},
				},
			},
		},
	}
	mockLB, muLB, cfgLB := newStrictMockCaddy(t, initialLoopback)
	defer mockLB.Close()
	origURL := caddyAdminBaseURL
	caddyAdminBaseURL = mockLB.URL
	defer func() { caddyAdminBaseURL = origURL }()

	resLB := sendCaddySync(t, protocol.CaddySyncPayload{
		Routes: []protocol.RouteRule{{ID: "r1", Domain: "pub.example.com", Upstream: "127.0.0.1:7000"}},
	})
	if !resLB.Success {
		t.Fatalf("sync with loopback-only :443 failed: %+v", resLB)
	}
	muLB.Lock()
	serversLB := (*cfgLB)["apps"].(map[string]any)["http"].(map[string]any)["servers"].(map[string]any)
	_, hasFleetLB := serversLB["fleet_srv"]
	lbRoutes := serversLB["srv_local"].(map[string]any)["routes"].([]any)
	muLB.Unlock()
	if !hasFleetLB || len(lbRoutes) != 0 {
		t.Fatalf("expected standalone fleet_srv created and loopback srv_local untouched, got fleet=%v lbRoutes=%d", hasFleetLB, len(lbRoutes))
	}

	// Case 2: shared :443 server has `"routes": null` AND stale fleet_srv holds same @id fleet_route_r1
	initialNullAndStale := map[string]any{
		"apps": map[string]any{
			"http": map[string]any{
				"servers": map[string]any{
					"srv0": map[string]any{
						"listen": []any{":443"},
						"routes": nil,
					},
					"fleet_srv": map[string]any{
						"listen": []any{":8443"},
						"routes": []any{
							map[string]any{"@id": "fleet_route_r1"},
						},
					},
				},
			},
		},
	}
	mockNS, muNS, cfgNS := newStrictMockCaddy(t, initialNullAndStale)
	defer mockNS.Close()
	caddyAdminBaseURL = mockNS.URL

	resNS := sendCaddySync(t, protocol.CaddySyncPayload{
		Routes: []protocol.RouteRule{{ID: "r1", Domain: "nullroutes.example.com", Upstream: "127.0.0.1:7001"}},
	})
	if !resNS.Success {
		t.Fatalf("sync with routes:null + stale fleet_srv failed: %+v", resNS)
	}
	muNS.Lock()
	serversNS := (*cfgNS)["apps"].(map[string]any)["http"].(map[string]any)["servers"].(map[string]any)
	_, stillHasFleet := serversNS["fleet_srv"]
	srv0Routes := serversNS["srv0"].(map[string]any)["routes"].([]any)
	muNS.Unlock()
	if stillHasFleet || len(srv0Routes) != 1 {
		t.Fatalf("expected fleet_srv deleted before write and srv0 updated via PATCH, got fleet=%v srv0Routes=%d", stillHasFleet, len(srv0Routes))
	}
}
