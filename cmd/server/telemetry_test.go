package main

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"fleet-panel/pkg/protocol"

	"github.com/hashicorp/yamux"
)

func TestHandleNodeTelemetryCachingAndRefresh(t *testing.T) {
	cp := newTestAlertsControlPlane(t)

	var agentCalls atomic.Int32
	agentMux := http.NewServeMux()
	agentMux.HandleFunc("GET /rpc/telemetry", func(w http.ResponseWriter, r *http.Request) {
		n := agentCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(protocol.NodeTelemetry{
			NodeID:         "node-pve",
			Virtualization: "bare-metal",
			ZFSPools: []protocol.ZFSPool{
				{Name: "rpool", Health: "ONLINE", CapacityPct: int(n * 10)},
			},
			Containers: []protocol.ContainerStat{},
			Services:   []protocol.SystemdService{},
			Disks:      []protocol.SmartDisk{},
		})
	})

	serverConn, clientConn := net.Pipe()
	agentSess, err := yamux.Server(agentConnWrapper(clientConn), yamux.DefaultConfig())
	if err != nil {
		t.Fatalf("yamux.Server: %v", err)
	}
	ctrlSess, err := yamux.Client(serverConn, yamux.DefaultConfig())
	if err != nil {
		t.Fatalf("yamux.Client: %v", err)
	}
	t.Cleanup(func() {
		_ = ctrlSess.Close()
		_ = agentSess.Close()
	})
	go func() {
		_ = http.Serve(agentSess, agentMux)
	}()

	cp.sessions.Store("node-pve", ctrlSess)

	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/nodes/{id}/telemetry", cp.handleNodeTelemetry)
	mux.HandleFunc("GET /api/v1/nodes/{id}/service-logs", cp.handleNodeServiceLogs)

	// 1st call hits agent
	rec1 := httptest.NewRecorder()
	mux.ServeHTTP(rec1, httptest.NewRequest(http.MethodGet, "/api/v1/nodes/node-pve/telemetry", nil))
	if rec1.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec1.Code, rec1.Body.String())
	}
	if agentCalls.Load() != 1 {
		t.Fatalf("expected 1 agent call, got %d", agentCalls.Load())
	}

	// 2nd call hits 15s cache
	rec2 := httptest.NewRecorder()
	mux.ServeHTTP(rec2, httptest.NewRequest(http.MethodGet, "/api/v1/nodes/node-pve/telemetry", nil))
	if rec2.Code != http.StatusOK || agentCalls.Load() != 1 {
		t.Fatalf("expected cached response (calls=1), got code=%d calls=%d", rec2.Code, agentCalls.Load())
	}

	// 3rd call with ?refresh=1 bypasses cache
	rec3 := httptest.NewRecorder()
	mux.ServeHTTP(rec3, httptest.NewRequest(http.MethodGet, "/api/v1/nodes/node-pve/telemetry?refresh=1", nil))
	if rec3.Code != http.StatusOK || agentCalls.Load() != 2 {
		t.Fatalf("expected refresh to hit agent (calls=2), got code=%d calls=%d", rec3.Code, agentCalls.Load())
	}

	// Service logs rejects invalid unit name before reaching agent
	recBad := httptest.NewRecorder()
	mux.ServeHTTP(recBad, httptest.NewRequest(http.MethodGet, "/api/v1/nodes/node-pve/service-logs?unit=--evil", nil))
	if recBad.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid unit, got %d", recBad.Code)
	}
}

func agentConnWrapper(c net.Conn) net.Conn { return c }
