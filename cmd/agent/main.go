package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"fleet-panel/pkg/protocol"
	"fleet-panel/pkg/tunnel"

	"github.com/creack/pty"
	"github.com/gorilla/websocket"
	"github.com/hashicorp/yamux"
	"github.com/shirou/gopsutil/v4/cpu"
	"github.com/shirou/gopsutil/v4/disk"
	"github.com/shirou/gopsutil/v4/host"
	"github.com/shirou/gopsutil/v4/load"
	"github.com/shirou/gopsutil/v4/mem"
	gopsnet "github.com/shirou/gopsutil/v4/net"
)

type AgentIdentity struct {
	NodeID     string `json:"node_id"`
	NodeSecret string `json:"node_secret"`
}

var (
	netRateMu   sync.Mutex
	lastNetRx   uint64
	lastNetTx   uint64
	lastNetTime time.Time
)

func main() {
	srv := flag.String("server", "http://127.0.0.1:8080", "server url")
	boot := flag.String("bootstrap", "", "bootstrap token")
	state := flag.String("state", "agent_identity.json", "state file")
	requireTLS := flag.Bool("require-tls", false, "require TLS (wss://) for connection")
	flag.Parse()

	if strings.HasPrefix(*srv, "http://") {
		if *requireTLS {
			log.Fatalf("[FATAL] Plain HTTP/WS connections rejected due to -require-tls flag. Provide an https:// server URL.")
		}
		log.Printf("[WARNING] Agent is connecting via unencrypted HTTP/WS (%s). Pass https:// server URL in production for WSS encryption!", *srv)
	}

	id, err := loadOrRegister(*srv, *boot, *state)
	if err != nil {
		log.Fatalf("Auth failed: %v", err)
	}
	log.Printf("[+] Authenticated NodeID: %s", id.NodeID)

	mux := http.NewServeMux()
	mux.HandleFunc("GET /rpc/metrics", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(collectMetrics(id.NodeID))
	})
	mux.HandleFunc("POST /rpc/exec", handleExec)
	mux.HandleFunc("GET /rpc/pty", handlePTY)
	mux.HandleFunc("POST /rpc/caddy/sync", handleCaddySync)
	mux.HandleFunc("POST /rpc/compose/deploy", handleComposeDeploy)
	mux.HandleFunc("GET /rpc/compose/status", handleComposeStatus)
	mux.HandleFunc("GET /rpc/compose/logs", handleComposeLogs)
	mux.HandleFunc("POST /rpc/compose/down", handleComposeDown)
	mux.HandleFunc("POST /rpc/keepalive/config", handleKeepaliveConfig)
	mux.HandleFunc("GET /rpc/telemetry", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(collectDeepTelemetry(id.NodeID))
	})
	mux.HandleFunc("GET /rpc/service-logs", handleServiceLogs)

	wsURL := strings.Replace(*srv, "http://", "ws://", 1)
	wsURL = strings.Replace(wsURL, "https://", "wss://", 1)
	wsURL += "/api/v1/agent/tunnel"

	for {
		if err := runTunnel(wsURL, id, mux); err != nil {
			log.Printf("[!] Tunnel lost: %v, retry in 5s...", err)
			time.Sleep(5 * time.Second)
		}
	}
}

func runTunnel(wsURL string, id *AgentIdentity, h http.Handler) error {
	hdr := http.Header{
		"X-Node-ID":     []string{id.NodeID},
		"X-Node-Secret": []string{id.NodeSecret},
	}
	ws, _, err := websocket.DefaultDialer.Dial(wsURL, hdr)
	if err != nil {
		return err
	}
	cfg := yamux.DefaultConfig()
	cfg.KeepAliveInterval = 20 * time.Second
	session, err := yamux.Server(tunnel.NewWSConn(ws), cfg)
	if err != nil {
		_ = ws.Close()
		return err
	}
	log.Printf("[+] Outbound tunnel established to %s", wsURL)
	return http.Serve(session, h)
}

func loadOrRegister(srv, boot, state string) (*AgentIdentity, error) {
	if b, err := os.ReadFile(state); err == nil {
		var id AgentIdentity
		if json.Unmarshal(b, &id) == nil && id.NodeID != "" {
			return &id, nil
		}
	}
	if boot == "" {
		return nil, errors.New("missing -bootstrap token")
	}
	hn, _ := os.Hostname()
	body, _ := json.Marshal(protocol.RegisterRequest{
		BootstrapToken: boot,
		Hostname:       hn,
		OS:             runtime.GOOS,
		Arch:           runtime.GOARCH,
	})
	resp, err := http.Post(srv+"/api/v1/agent/register", "application/json", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		msg, _ := io.ReadAll(resp.Body)
		return nil, errors.New(string(msg))
	}
	var reg protocol.RegisterResponse
	if err := json.NewDecoder(resp.Body).Decode(&reg); err != nil {
		return nil, err
	}
	id := &AgentIdentity{NodeID: reg.NodeID, NodeSecret: reg.NodeSecret}
	saved, _ := json.MarshalIndent(id, "", "  ")
	_ = os.WriteFile(state, saved, 0600)
	return id, nil
}

func sampleNetworkRateBps() (uint64, uint64) {
	counters, err := gopsnet.IOCounters(false)
	if err != nil || len(counters) == 0 {
		return 0, 0
	}
	now := time.Now()
	rx := counters[0].BytesRecv
	tx := counters[0].BytesSent

	netRateMu.Lock()
	defer netRateMu.Unlock()

	var rxBps, txBps uint64
	if !lastNetTime.IsZero() {
		elapsed := now.Sub(lastNetTime).Seconds()
		if elapsed >= 0.2 {
			if rx >= lastNetRx {
				rxBps = uint64(float64(rx-lastNetRx) / elapsed)
			}
			if tx >= lastNetTx {
				txBps = uint64(float64(tx-lastNetTx) / elapsed)
			}
		}
	}
	lastNetRx = rx
	lastNetTx = tx
	lastNetTime = now
	return rxBps, txBps
}

func readCPUTempC() float64 {
	paths, _ := filepath.Glob("/sys/class/hwmon/hwmon*/temp*_input")
	if len(paths) == 0 {
		paths, _ = filepath.Glob("/sys/class/thermal/thermal_zone*/temp")
	}
	var maxTemp float64
	for _, p := range paths {
		raw, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		v, err := strconv.ParseFloat(strings.TrimSpace(string(raw)), 64)
		if err != nil || v <= 0 {
			continue
		}
		if v > 1000 {
			v = v / 1000.0
		}
		if v > 10 && v < 130 && v > maxTemp {
			maxTemp = v
		}
	}
	return maxTemp
}

func collectMetrics(nodeID string) protocol.NodeMetrics {
	hn, _ := os.Hostname()
	pct, _ := cpu.Percent(0, false)
	var c float64
	if len(pct) > 0 {
		c = pct[0]
	}
	vm, _ := mem.VirtualMemory()
	du, _ := disk.Usage("/")
	up, _ := host.Uptime()
	avg, _ := load.Avg()
	rxBps, txBps := sampleNetworkRateBps()
	tempC := readCPUTempC()

	var mUsed, mTotal, dUsed, dTotal uint64
	var mPct, load1 float64
	if vm != nil {
		mUsed = vm.Used / 1024 / 1024
		mTotal = vm.Total / 1024 / 1024
		mPct = vm.UsedPercent
	}
	if _, cgUsedMB, cgLimitMB := readCgroupV2Limits(); cgLimitMB > 0 && (mTotal == 0 || cgLimitMB < mTotal) {
		mUsed = cgUsedMB
		mTotal = cgLimitMB
		mPct = float64(cgUsedMB) / float64(cgLimitMB) * 100.0
	}
	if du != nil {
		dUsed = du.Used / 1024 / 1024 / 1024
		dTotal = du.Total / 1024 / 1024 / 1024
	}
	if avg != nil {
		load1 = avg.Load1
	}
	return protocol.NodeMetrics{
		NodeID:      nodeID,
		Hostname:    hn,
		OS:          runtime.GOOS,
		Arch:        runtime.GOARCH,
		CPUPercent:  c,
		MemUsedMB:   mUsed,
		MemTotalMB:  mTotal,
		MemPercent:  mPct,
		DiskUsedGB:  dUsed,
		DiskTotalGB: dTotal,
		NetRxBps:    rxBps,
		NetTxBps:    txBps,
		CPUTempC:    tempC,
		Load1:       load1,
		UptimeSec:   up,
		Timestamp:   time.Now().Unix(),
	}
}

func handleExec(w http.ResponseWriter, r *http.Request) {
	var req protocol.ExecRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	t := time.Duration(req.Timeout) * time.Second
	if t <= 0 {
		t = 15 * time.Second
	}
	ctx, cancel := context.WithTimeout(r.Context(), t)
	defer cancel()

	out, err := exec.CommandContext(ctx, "sh", "-c", req.Command).CombinedOutput()
	res := protocol.ExecResponse{ExitCode: 0, Output: string(out)}
	if err != nil {
		res.Error = err.Error()
		res.ExitCode = 1
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(res)
}

var ptyUpgrader = websocket.Upgrader{
	CheckOrigin: func(r *http.Request) bool { return true },
}

func parsePTYResizeMessage(msg []byte) (uint16, uint16, bool) {
	trimmed := bytes.TrimSpace(msg)
	if len(trimmed) < 15 || trimmed[0] != '{' || !bytes.Contains(trimmed, []byte(`"resize"`)) {
		return 0, 0, false
	}
	var ctrl protocol.PTYControlMessage
	if err := json.Unmarshal(trimmed, &ctrl); err != nil {
		return 0, 0, false
	}
	if ctrl.Type != "resize" || ctrl.Cols == 0 || ctrl.Rows == 0 {
		return 0, 0, false
	}
	return ctrl.Cols, ctrl.Rows, true
}

func handlePTY(w http.ResponseWriter, r *http.Request) {
	ws, err := ptyUpgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	defer ws.Close()

	shell := os.Getenv("SHELL")
	if shell == "" {
		shell = "/bin/sh"
	}

	cmd := exec.Command(shell)
	cmd.Env = append(os.Environ(), "TERM=xterm-256color")

	ptmx, err := pty.Start(cmd)
	if err != nil {
		return
	}
	var waitOnce sync.Once
	waitCmd := func() {
		waitOnce.Do(func() {
			if cmd.Process != nil {
				_ = cmd.Wait()
			}
		})
	}
	// Watch process exit and immediately close ptmx + ws to unblock ws.ReadMessage()
	// (preventing zombie processes and leaked stdin goroutines per tailcat commit 171b9d1)
	go func() {
		waitCmd()
		_ = ptmx.Close()
		_ = ws.Close()
	}()
	defer func() {
		_ = ptmx.Close()
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		waitCmd()
	}()

	// PTY -> WebSocket
	go func() {
		buf := make([]byte, 4096)
		for {
			n, err := ptmx.Read(buf)
			if err != nil {
				_ = ws.Close()
				return
			}
			if err := ws.WriteMessage(websocket.BinaryMessage, buf[:n]); err != nil {
				return
			}
		}
	}()

	// WebSocket -> PTY (supports JSON resize control frames from xterm.js FitAddon)
	for {
		_, msg, err := ws.ReadMessage()
		if err != nil {
			break
		}
		if cols, rows, ok := parsePTYResizeMessage(msg); ok {
			_ = pty.Setsize(ptmx, &pty.Winsize{Cols: cols, Rows: rows})
			continue
		}
		if _, err := ptmx.Write(msg); err != nil {
			break
		}
	}
}

var (
	caddyAdminBaseURL = "http://127.0.0.1:2019"
	caddySyncMu       sync.Mutex
)

const (
	fleetRouteIDPrefix = "fleet_route_"
	fleetCertTag       = "fleet-managed"
)

func caddyAdminRequest(client *http.Client, method, path string, body any) (int, []byte, error) {
	var bodyReader io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, nil, err
		}
		bodyReader = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, strings.TrimRight(caddyAdminBaseURL, "/")+path, bodyReader)
	if err != nil {
		return 0, nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, respBody, nil
}

func isNullOrEmptyJSON(body []byte) bool {
	trimmed := bytes.TrimSpace(body)
	return len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null"))
}

func isLoopbackListenAddr(addr string) bool {
	cleaned := strings.TrimSpace(addr)
	if idx := strings.Index(cleaned, "/"); idx != -1 {
		cleaned = cleaned[idx+1:]
	}
	host, _, err := net.SplitHostPort(cleaned)
	if err != nil {
		return false
	}
	host = strings.TrimSpace(host)
	if host == "" {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return true
	}
	return false
}

func serverListensOnPort(srv map[string]interface{}, port string, excludeLoopback bool) bool {
	rawListen, ok := srv["listen"]
	if !ok {
		return false
	}
	list, ok := rawListen.([]interface{})
	if !ok {
		return false
	}
	suffix := ":" + port
	for _, item := range list {
		addr, _ := item.(string)
		addr = strings.TrimSpace(addr)
		if addr == suffix || strings.HasSuffix(addr, suffix) {
			if excludeLoopback && isLoopbackListenAddr(addr) {
				continue
			}
			return true
		}
	}
	return false
}

func isFleetManagedRoute(route map[string]interface{}) bool {
	id, _ := route["@id"].(string)
	return strings.HasPrefix(id, fleetRouteIDPrefix)
}

func isFleetManagedCert(cert map[string]interface{}) bool {
	rawTags, ok := cert["tags"]
	if !ok {
		return false
	}
	tags, ok := rawTags.([]interface{})
	if !ok {
		return false
	}
	for _, t := range tags {
		if ts, ok := t.(string); ok && ts == fleetCertTag {
			return true
		}
	}
	return false
}

func buildFleetRoutes(payload protocol.CaddySyncPayload) []map[string]interface{} {
	routes := make([]map[string]interface{}, 0, len(payload.Routes))
	for _, r := range payload.Routes {
		routeID := r.ID
		if routeID == "" {
			routeID = r.Domain
		}
		routes = append(routes, map[string]interface{}{
			"@id": fleetRouteIDPrefix + routeID,
			"match": []map[string]interface{}{
				{
					"host": []string{r.Domain},
				},
			},
			"handle": []map[string]interface{}{
				{
					"handler": "reverse_proxy",
					"upstreams": []map[string]interface{}{
						{
							"dial": r.Upstream,
						},
					},
				},
			},
		})
	}
	return routes
}

func buildFleetCerts(payload protocol.CaddySyncPayload) []map[string]interface{} {
	certs := make([]map[string]interface{}, 0, len(payload.Certificates))
	for _, c := range payload.Certificates {
		if c.CertPEM != "" && c.KeyPEM != "" {
			certs = append(certs, map[string]interface{}{
				"certificate": c.CertPEM,
				"key":         c.KeyPEM,
				"tags":        []string{fleetCertTag},
			})
		}
	}
	return certs
}

func handleCaddySync(w http.ResponseWriter, r *http.Request) {
	var payload protocol.CaddySyncPayload
	if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
		http.Error(w, err.Error(), 400)
		return
	}

	caddyConfig := buildCaddyConfig(payload)
	w.Header().Set("Content-Type", "application/json")

	if payload.DryRun {
		_ = json.NewEncoder(w).Encode(protocol.CaddySyncResponse{
			Success: true,
			Message: "Dry-run mode, Caddy configuration generated successfully",
			Config:  caddyConfig,
		})
		return
	}

	// Serialize read-modify-write against Caddy Admin API to avoid lost updates on concurrent syncs.
	caddySyncMu.Lock()
	defer caddySyncMu.Unlock()

	client := &http.Client{Timeout: 5 * time.Second}
	fleetRoutes := buildFleetRoutes(payload)
	fleetCerts := buildFleetCerts(payload)

	// 1. Inspect existing HTTP servers so we never conflict on :443/:80 and never wipe user sites.
	srvStatus, srvBody, err := caddyAdminRequest(client, http.MethodGet, "/config/apps/http/servers", nil)
	if err != nil {
		_ = json.NewEncoder(w).Encode(protocol.CaddySyncResponse{
			Success: false,
			Message: "Caddy Admin API unreachable (" + caddyAdminBaseURL + "): " + err.Error() + ". Check if Caddy is running on host.",
			Config:  caddyConfig,
		})
		return
	}

	var existingServers map[string]map[string]interface{}
	if srvStatus == http.StatusOK && !isNullOrEmptyJSON(srvBody) {
		_ = json.Unmarshal(srvBody, &existingServers)
	}

	// Sort non-fleet servers deterministically so shared server selection is stable across syncs.
	otherNames := make([]string, 0, len(existingServers))
	for name := range existingServers {
		if name != "fleet_srv" {
			otherNames = append(otherNames, name)
		}
	}
	sort.Strings(otherNames)

	// Only share an existing server that listens on :443 (an :80-only server won't serve HTTPS).
	sharedServerName := ""
	port80Occupied := false
	for _, name := range otherNames {
		srv := existingServers[name]
		if serverListensOnPort(srv, "80", true) {
			port80Occupied = true
		}
		if sharedServerName == "" && serverListensOnPort(srv, "443", true) {
			sharedServerName = name
		}
	}

	// Strip stale fleet_route_* entries from any other non-target server first so duplicate @id never occurs.
	for _, name := range otherNames {
		if name == sharedServerName {
			continue
		}
		srv := existingServers[name]
		rawRoutes, ok := srv["routes"].([]interface{})
		if !ok {
			continue
		}
		cleaned := make([]interface{}, 0, len(rawRoutes))
		removedAny := false
		for _, item := range rawRoutes {
			if rm, ok := item.(map[string]interface{}); ok && isFleetManagedRoute(rm) {
				removedAny = true
				continue
			}
			cleaned = append(cleaned, item)
		}
		if removedAny {
			st, body, err := caddyAdminRequest(client, http.MethodPatch, "/config/apps/http/servers/"+name+"/routes", cleaned)
			if err != nil || st < 200 || st >= 300 {
				msg := string(body)
				if err != nil {
					msg = err.Error()
				}
				_ = json.NewEncoder(w).Encode(protocol.CaddySyncResponse{
					Success: false,
					Message: "Caddy Admin API stale-route cleanup error on " + name + ": " + msg,
					Config:  caddyConfig,
				})
				return
			}
		}
	}

	if sharedServerName != "" {
		// Remove stale standalone fleet_srv BEFORE writing to sharedServerName so duplicate @id cannot collide.
		if existingServers != nil && existingServers["fleet_srv"] != nil {
			_, _, _ = caddyAdminRequest(client, http.MethodDelete, "/config/apps/http/servers/fleet_srv", nil)
		}
		// Prepend host-matched fleet routes before existing routes so catch-all routes cannot shadow them.
		srv := existingServers[sharedServerName]
		mergedRoutes := make([]interface{}, 0, len(fleetRoutes))
		for _, fr := range fleetRoutes {
			mergedRoutes = append(mergedRoutes, fr)
		}
		hadFleetRoutes := false
		rawRoutes, hasRoutesKey := srv["routes"]
		if existingList, ok := rawRoutes.([]interface{}); ok {
			for _, item := range existingList {
				if rm, ok := item.(map[string]interface{}); ok && isFleetManagedRoute(rm) {
					hadFleetRoutes = true
					continue
				}
				mergedRoutes = append(mergedRoutes, item)
			}
		}

		if len(fleetRoutes) > 0 || hadFleetRoutes {
			method := http.MethodPut
			if hasRoutesKey {
				method = http.MethodPatch
			}
			st, body, err := caddyAdminRequest(client, method, "/config/apps/http/servers/"+sharedServerName+"/routes", mergedRoutes)
			if err != nil || st < 200 || st >= 300 {
				msg := string(body)
				if err != nil {
					msg = err.Error()
				}
				_ = json.NewEncoder(w).Encode(protocol.CaddySyncResponse{
					Success: false,
					Message: "Caddy Admin API shared-server route sync error: " + msg,
					Config:  caddyConfig,
				})
				return
			}
		}
	} else if len(fleetRoutes) > 0 {
		listen := []string{":443", ":80"}
		if port80Occupied {
			listen = []string{":443"}
		}
		fleetSrv := map[string]interface{}{
			"listen": listen,
			"routes": fleetRoutes,
		}
		// Caddy Admin API: PUT creates missing intermediate objects (apps/http/servers) without touching sibling keys;
		// POST replaces an existing object key without 409 Conflict.
		method := http.MethodPut
		if existingServers != nil && existingServers["fleet_srv"] != nil {
			method = http.MethodPost
		}
		st, body, err := caddyAdminRequest(client, method, "/config/apps/http/servers/fleet_srv", fleetSrv)
		if err != nil || st < 200 || st >= 300 {
			msg := string(body)
			if err != nil {
				msg = err.Error()
			}
			_ = json.NewEncoder(w).Encode(protocol.CaddySyncResponse{
				Success: false,
				Message: "Caddy Admin API HTTP sync error: " + msg,
				Config:  caddyConfig,
			})
			return
		}
	} else {
		// 0 fleet routes: remove only fleet_srv if present.
		if existingServers != nil && existingServers["fleet_srv"] != nil {
			delStatus, delBody, err := caddyAdminRequest(client, http.MethodDelete, "/config/apps/http/servers/fleet_srv", nil)
			if err != nil || (delStatus != http.StatusOK && delStatus != http.StatusNotFound) {
				msg := string(delBody)
				if err != nil {
					msg = err.Error()
				}
				_ = json.NewEncoder(w).Encode(protocol.CaddySyncResponse{
					Success: false,
					Message: "Caddy Admin API delete error: " + msg,
					Config:  caddyConfig,
				})
				return
			}
		}
	}

	// 2. Incrementally merge/clean fleet-managed TLS load_pem certs while preserving host-owned certs.
	// Note: Caddy GET on a missing leaf key returns 200 with body "null", while PATCH on a missing key returns 404.
	// PUT creates missing intermediate paths (apps/tls/certificates) without disturbing sibling keys like load_files.
	pemStatus, pemBody, pemErr := caddyAdminRequest(client, http.MethodGet, "/config/apps/tls/certificates/load_pem", nil)
	if pemErr != nil {
		_ = json.NewEncoder(w).Encode(protocol.CaddySyncResponse{
			Success: false,
			Message: "Caddy Admin API TLS read error: " + pemErr.Error(),
			Config:  caddyConfig,
		})
		return
	}
	loadPEMExists := pemStatus == http.StatusOK && !isNullOrEmptyJSON(pemBody)
	if loadPEMExists {
		var existingPEM []map[string]interface{}
		_ = json.Unmarshal(pemBody, &existingPEM)
		mergedPEM := make([]map[string]interface{}, 0, len(existingPEM)+len(fleetCerts))
		hadFleetCert := false
		for _, item := range existingPEM {
			if isFleetManagedCert(item) {
				hadFleetCert = true
				continue
			}
			mergedPEM = append(mergedPEM, item)
		}
		mergedPEM = append(mergedPEM, fleetCerts...)
		if len(fleetCerts) > 0 || hadFleetCert {
			st, body, err := caddyAdminRequest(client, http.MethodPatch, "/config/apps/tls/certificates/load_pem", mergedPEM)
			if err != nil || st < 200 || st >= 300 {
				msg := string(body)
				if err != nil {
					msg = err.Error()
				}
				_ = json.NewEncoder(w).Encode(protocol.CaddySyncResponse{
					Success: false,
					Message: "Caddy Admin API TLS sync error: " + msg,
					Config:  caddyConfig,
				})
				return
			}
		}
	} else if len(fleetCerts) > 0 {
		st, body, err := caddyAdminRequest(client, http.MethodPut, "/config/apps/tls/certificates/load_pem", fleetCerts)
		if err != nil || st < 200 || st >= 300 {
			msg := string(body)
			if err != nil {
				msg = err.Error()
			}
			_ = json.NewEncoder(w).Encode(protocol.CaddySyncResponse{
				Success: false,
				Message: "Caddy Admin API TLS sync error: " + msg,
				Config:  caddyConfig,
			})
			return
		}
	}

	_ = json.NewEncoder(w).Encode(protocol.CaddySyncResponse{
		Success: true,
		Message: "Caddy configuration incrementally updated in memory",
		Config:  caddyConfig,
	})
}

func buildCaddyConfig(payload protocol.CaddySyncPayload) map[string]interface{} {
	tlsCerts := buildFleetCerts(payload)
	routes := buildFleetRoutes(payload)

	apps := map[string]interface{}{}
	if len(routes) > 0 {
		apps["http"] = map[string]interface{}{
			"servers": map[string]interface{}{
				"fleet_srv": map[string]interface{}{
					"listen": []string{":443", ":80"},
					"routes": routes,
				},
			},
		}
	}
	if len(tlsCerts) > 0 {
		apps["tls"] = map[string]interface{}{
			"certificates": map[string]interface{}{
				"load_pem": tlsCerts,
			},
		}
	}
	return map[string]interface{}{
		"apps": apps,
	}
}

func isValidStackName(name string) bool {
	matched, _ := regexp.MatchString(`^[a-zA-Z0-9_-]+$`, name)
	return matched
}

func handleComposeDeploy(w http.ResponseWriter, r *http.Request) {
	var req protocol.ComposeDeployRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), 400)
		return
	}

	if !isValidStackName(req.Name) {
		http.Error(w, "Invalid stack name: only alphanumeric characters, underscore, and hyphen are allowed", 400)
		return
	}

	dir := "stacks/" + req.Name
	_ = os.MkdirAll(dir, 0755)
	composePath := dir + "/docker-compose.yml"
	if err := os.WriteFile(composePath, []byte(req.YAMLContent), 0644); err != nil {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(protocol.ComposeDeployResponse{
			Success: false,
			Error:   "Failed to save docker-compose.yml: " + err.Error(),
		})
		return
	}
	envPath := dir + "/.env"
	if req.ClearEnv {
		_ = os.Remove(envPath)
	} else if req.EnvContent != "" {
		if err := os.WriteFile(envPath, []byte(req.EnvContent), 0600); err != nil {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(protocol.ComposeDeployResponse{
				Success: false,
				Error:   "Failed to save .env: " + err.Error(),
			})
			return
		}
	}

	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Minute)
	defer cancel()

	out, err := runComposeCmd(ctx, composePath, "up", "-d", "--remove-orphans")
	if err != nil {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(protocol.ComposeDeployResponse{
			Success: false,
			Output:  string(out),
			Error:   err.Error(),
		})
		return
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(protocol.ComposeDeployResponse{
		Success: true,
		Output:  string(out),
	})
}

var (
	keepaliveMu     sync.Mutex
	keepaliveCancel context.CancelFunc
)

func handleKeepaliveConfig(w http.ResponseWriter, r *http.Request) {
	var req protocol.KeepaliveConfigRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), 400)
		return
	}

	keepaliveMu.Lock()
	if keepaliveCancel != nil {
		keepaliveCancel()
		keepaliveCancel = nil
	}
	if req.Enabled && req.TargetCPUPercent > 0 {
		ctx, cancel := context.WithCancel(context.Background())
		keepaliveCancel = cancel
		go startKeepaliveLoop(ctx, req.TargetCPUPercent)
	}
	keepaliveMu.Unlock()

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(protocol.KeepaliveConfigResponse{
		Success: true,
		Message: "Keepalive configuration updated",
	})
}

func startKeepaliveLoop(ctx context.Context, targetPercent float64) {
	if targetPercent > 95 {
		targetPercent = 95
	}
	// Use a 500ms window to reduce /proc/stat syscall overhead by 80% compared to 100ms
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			pct, err := cpu.Percent(0, false)
			if err == nil && len(pct) > 0 {
				currentCPU := pct[0]
				if currentCPU < targetPercent {
					busyDuration := time.Duration(float64(time.Millisecond*500) * ((targetPercent - currentCPU) / 100.0))
					start := time.Now()
					for time.Since(start) < busyDuration {
						_ = 1 + 1
					}
				}
			}
		}
	}
}
