package main

import (
	"context"
	"encoding/json"
	"errors"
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

const (
	telemetryCacheTTL      = 15 * time.Second
	telemetryMinRefreshTTL = 3 * time.Second
)

type cachedTelemetry struct {
	data      protocol.NodeTelemetry
	fetchedAt time.Time
}

type telemetryFlight struct {
	done chan struct{}
	data protocol.NodeTelemetry
	err  error
	code int
}

func (cp *ControlPlane) fetchTelemetrySingleflight(ctx context.Context, nodeID string, refresh bool) (protocol.NodeTelemetry, int, error) {
	cp.telemetryFlightsMu.Lock()
	if f, ok := cp.telemetryFlights[nodeID]; ok {
		cp.telemetryFlightsMu.Unlock()
		select {
		case <-f.done:
			return f.data, f.code, f.err
		case <-ctx.Done():
			return protocol.NodeTelemetry{}, http.StatusRequestTimeout, ctx.Err()
		}
	}
	if raw, ok := cp.telemetryCache.Load(nodeID); ok {
		entry := raw.(cachedTelemetry)
		age := time.Since(entry.fetchedAt)
		if (!refresh && age < telemetryCacheTTL) || (refresh && age < telemetryMinRefreshTTL) {
			cp.telemetryFlightsMu.Unlock()
			return entry.data, http.StatusOK, nil
		}
	}
	if cp.telemetryFlights == nil {
		cp.telemetryFlights = make(map[string]*telemetryFlight)
	}
	f := &telemetryFlight{done: make(chan struct{})}
	cp.telemetryFlights[nodeID] = f
	cp.telemetryFlightsMu.Unlock()

	defer func() {
		cp.telemetryFlightsMu.Lock()
		delete(cp.telemetryFlights, nodeID)
		cp.telemetryFlightsMu.Unlock()
		close(f.done)
	}()

	c, err := cp.newAgentClientWithTimeout(nodeID, 15*time.Second)
	if err != nil {
		f.code = http.StatusServiceUnavailable
		f.err = errors.New("node offline")
		return protocol.NodeTelemetry{}, f.code, f.err
	}
	reqCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, "http://agent/rpc/telemetry", nil)
	if err != nil {
		f.code = http.StatusInternalServerError
		f.err = err
		return protocol.NodeTelemetry{}, f.code, f.err
	}
	resp, err := c.Do(req)
	if err != nil {
		f.code = http.StatusBadGateway
		f.err = errors.New("failed to collect telemetry: " + err.Error())
		return protocol.NodeTelemetry{}, f.code, f.err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		f.code = http.StatusBadGateway
		f.err = errors.New("agent telemetry endpoint returned error")
		return protocol.NodeTelemetry{}, f.code, f.err
	}
	var telemetry protocol.NodeTelemetry
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&telemetry); err != nil {
		f.code = http.StatusBadGateway
		f.err = errors.New("invalid telemetry response: " + err.Error())
		return protocol.NodeTelemetry{}, f.code, f.err
	}
	cp.telemetryCache.Store(nodeID, cachedTelemetry{data: telemetry, fetchedAt: time.Now()})
	f.data = telemetry
	f.code = http.StatusOK
	return telemetry, http.StatusOK, nil
}

func (cp *ControlPlane) handleNodeTelemetry(w http.ResponseWriter, r *http.Request) {
	nodeID := strings.TrimSpace(r.PathValue("id"))
	if nodeID == "" {
		http.Error(w, "missing node id", http.StatusBadRequest)
		return
	}

	refresh := r.URL.Query().Get("refresh") == "1"
	if raw, ok := cp.telemetryCache.Load(nodeID); ok {
		entry := raw.(cachedTelemetry)
		age := time.Since(entry.fetchedAt)
		if (!refresh && age < telemetryCacheTTL) || (refresh && age < telemetryMinRefreshTTL) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(entry.data)
			return
		}
	}

	telemetry, statusCode, err := cp.fetchTelemetrySingleflight(r.Context(), nodeID, refresh)
	if err != nil {
		http.Error(w, err.Error(), statusCode)
		return
	}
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
