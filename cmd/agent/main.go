package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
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
	mux.HandleFunc("POST /rpc/keepalive/config", handleKeepaliveConfig)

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

var caddyAdminBaseURL = "http://127.0.0.1:2019"

func caddyAdminRequest(client *http.Client, method, path string, body any) (int, string, error) {
	var bodyReader io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, "", err
		}
		bodyReader = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, strings.TrimRight(caddyAdminBaseURL, "/")+path, bodyReader)
	if err != nil {
		return 0, "", err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(respBody), nil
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

	client := &http.Client{Timeout: 5 * time.Second}
	apps, _ := caddyConfig["apps"].(map[string]interface{})

	// 1. Incrementally update only the dedicated "fleet_srv" HTTP server so non-fleet Caddy sites are preserved.
	if httpApp, hasHTTP := apps["http"].(map[string]interface{}); hasHTTP {
		servers, _ := httpApp["servers"].(map[string]interface{})
		fleetSrv := servers["fleet_srv"]

		status, _, err := caddyAdminRequest(client, http.MethodGet, "/config/apps/http/servers", nil)
		if err != nil {
			_ = json.NewEncoder(w).Encode(protocol.CaddySyncResponse{
				Success: false,
				Message: "Caddy Admin API unreachable (" + caddyAdminBaseURL + "): " + err.Error() + ". Check if Caddy is running on host.",
				Config:  caddyConfig,
			})
			return
		}
		var putStatus int
		var putBody string
		if status == http.StatusOK {
			putStatus, putBody, err = caddyAdminRequest(client, http.MethodPut, "/config/apps/http/servers/fleet_srv", fleetSrv)
		} else {
			putStatus, putBody, err = caddyAdminRequest(client, http.MethodPut, "/config/apps/http", httpApp)
		}
		if err != nil || putStatus < 200 || putStatus >= 300 {
			msg := putBody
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
		// 0 fleet routes: remove only fleet_srv, leaving unrelated servers intact.
		delStatus, delBody, err := caddyAdminRequest(client, http.MethodDelete, "/config/apps/http/servers/fleet_srv", nil)
		if err != nil {
			_ = json.NewEncoder(w).Encode(protocol.CaddySyncResponse{
				Success: false,
				Message: "Caddy Admin API unreachable (" + caddyAdminBaseURL + "): " + err.Error(),
				Config:  caddyConfig,
			})
			return
		}
		if delStatus != http.StatusOK && delStatus != http.StatusNotFound {
			_ = json.NewEncoder(w).Encode(protocol.CaddySyncResponse{
				Success: false,
				Message: "Caddy Admin API delete error: " + delBody,
				Config:  caddyConfig,
			})
			return
		}
	}

	// 2. Incrementally sync TLS load_pem certificates when provided.
	if tlsApp, hasTLS := apps["tls"].(map[string]interface{}); hasTLS {
		certsMap, _ := tlsApp["certificates"].(map[string]interface{})
		loadPEM := certsMap["load_pem"]
		status, _, err := caddyAdminRequest(client, http.MethodGet, "/config/apps/tls/certificates", nil)
		if err == nil {
			var tlsStatus int
			var tlsBody string
			if status == http.StatusOK {
				tlsStatus, tlsBody, err = caddyAdminRequest(client, http.MethodPut, "/config/apps/tls/certificates/load_pem", loadPEM)
			} else {
				tlsStatus, tlsBody, err = caddyAdminRequest(client, http.MethodPut, "/config/apps/tls", tlsApp)
			}
			if err != nil || tlsStatus < 200 || tlsStatus >= 300 {
				msg := tlsBody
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
	}

	_ = json.NewEncoder(w).Encode(protocol.CaddySyncResponse{
		Success: true,
		Message: "Caddy configuration incrementally updated in memory (fleet_srv)",
		Config:  caddyConfig,
	})
}

func buildCaddyConfig(payload protocol.CaddySyncPayload) map[string]interface{} {
	// Build Caddy JSON v2 configuration with zero-disk cert loading via tls.certificates.load_pem
	var tlsCerts []map[string]interface{}
	for _, c := range payload.Certificates {
		if c.CertPEM != "" && c.KeyPEM != "" {
			tlsCerts = append(tlsCerts, map[string]interface{}{
				"certificate": c.CertPEM,
				"key":         c.KeyPEM,
			})
		}
	}

	var routes []map[string]interface{}
	for _, r := range payload.Routes {
		routes = append(routes, map[string]interface{}{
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

	ctx, cancel := context.WithTimeout(r.Context(), 120*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, "docker", "compose", "-f", composePath, "up", "-d")
	out, err := cmd.CombinedOutput()
	if err != nil {
		cmdLegacy := exec.CommandContext(ctx, "docker-compose", "-f", composePath, "up", "-d")
		outLegacy, errLegacy := cmdLegacy.CombinedOutput()
		if errLegacy != nil {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(protocol.ComposeDeployResponse{
				Success: false,
				Output:  string(out) + "\n" + string(outLegacy),
				Error:   errLegacy.Error(),
			})
			return
		}
		out = outLegacy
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
