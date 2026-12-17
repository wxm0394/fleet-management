package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"fleet-panel/pkg/protocol"
)

var serverValidUnitRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9@_.:-]{0,127}$`)

type cachedTelemetry struct {
	data      protocol.NodeTelemetry
	fetchedAt time.Time
}

func (cp *ControlPlane) handleNodeTelemetry(w http.ResponseWriter, r *http.Request) {
	nodeID := strings.TrimSpace(r.PathValue("id"))
	if nodeID == "" {
		http.Error(w, "missing node id", http.StatusBadRequest)
		return
	}

	refresh := r.URL.Query().Get("refresh") == "1"
	if !refresh {
		if raw, ok := cp.telemetryCache.Load(nodeID); ok {
			entry := raw.(cachedTelemetry)
			if time.Since(entry.fetchedAt) < 15*time.Second {
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(entry.data)
				return
			}
		}
	}

	c, err := cp.newAgentClientWithTimeout(nodeID, 15*time.Second)
	if err != nil {
		http.Error(w, "node offline", http.StatusServiceUnavailable)
		return
	}
	req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, "http://agent/rpc/telemetry", nil)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	resp, err := c.Do(req)
	if err != nil {
		http.Error(w, "failed to collect telemetry: "+err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		http.Error(w, "agent telemetry endpoint returned error", http.StatusBadGateway)
		return
	}
	var telemetry protocol.NodeTelemetry
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&telemetry); err != nil {
		http.Error(w, "invalid telemetry response: "+err.Error(), http.StatusBadGateway)
		return
	}
	cp.telemetryCache.Store(nodeID, cachedTelemetry{data: telemetry, fetchedAt: time.Now()})
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(telemetry)
}

func (cp *ControlPlane) handleNodeServiceLogs(w http.ResponseWriter, r *http.Request) {
	nodeID := strings.TrimSpace(r.PathValue("id"))
	unit := strings.TrimSpace(r.URL.Query().Get("unit"))
	if nodeID == "" || !serverValidUnitRe.MatchString(unit) {
		http.Error(w, "invalid node id or systemd unit name", http.StatusBadRequest)
		return
	}
	lines := 60
	if q := strings.TrimSpace(r.URL.Query().Get("lines")); q != "" {
		if n, err := strconv.Atoi(q); err == nil {
			if n < 10 {
				n = 10
			} else if n > 200 {
				n = 200
			}
			lines = n
		}
	}

	c, err := cp.newAgentClientWithTimeout(nodeID, 10*time.Second)
	if err != nil {
		http.Error(w, "node offline", http.StatusServiceUnavailable)
		return
	}
	u := "http://agent/rpc/service-logs?unit=" + url.QueryEscape(unit) + "&lines=" + strconv.Itoa(lines)
	req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, u, nil)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	resp, err := c.Do(req)
	if err != nil {
		http.Error(w, "failed to fetch service logs: "+err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, io.LimitReader(resp.Body, 2<<20))
}
