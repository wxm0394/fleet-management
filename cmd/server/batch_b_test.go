package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"fleet-panel/internal/pve"
)

func TestMetricsHistoryDownsamplingAndPruning(t *testing.T) {
	cp, srv, adminPass := setupTestControlPlane(t)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/nodes/{id}/history", cp.handleNodeHistory)
	histSrv := httptest.NewServer(adminAuthMiddleware(cp, adminPass, false, mux))
	defer histSrv.Close()
	_ = srv

	nodeID := "01a24200-0000-7000-8000-000000000001"
	now := time.Now().Unix()

	// Insert 2 old samples (30 hours ago)
	for i := 0; i < 2; i++ {
		if err := cp.store.RecordNodeMetricsSample(nodeID, 10, 20, 1024, 100, 100, 40, now-30*3600+int64(i*60)); err != nil {
			t.Fatalf("RecordNodeMetricsSample old failed: %v", err)
		}
	}

	// Insert 60 recent samples within the last 12 hours
	for i := 0; i < 60; i++ {
		cpu := float64(20 + (i % 50))
		mem := float64(30 + (i % 40))
		ts := now - int64((60-i)*600)
		if err := cp.store.RecordNodeMetricsSample(nodeID, cpu, mem, 4096, 204800, 102400, 45.5, ts); err != nil {
			t.Fatalf("RecordNodeMetricsSample recent failed: %v", err)
		}
	}

	// Prune samples older than 24h
	if err := cp.store.PruneMetricsHistoryBefore(now - 24*3600); err != nil {
		t.Fatalf("PruneMetricsHistoryBefore failed: %v", err)
	}

	// Query downsampled to 24 points via HTTP endpoint
	req, _ := http.NewRequest(http.MethodGet, histSrv.URL+"/api/v1/nodes/"+nodeID+"/history?hours=24&points=24", nil)
	req.Header.Set("X-Admin-Key", adminPass)
	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("GET history failed: err=%v status=%d", err, resp.StatusCode)
	}
	var payload struct {
		NodeID string `json:"node_id"`
		Hours  int    `json:"hours"`
		Points [] /*store.MetricsHistoryPoint*/ struct {
			CPUPercent float64 `json:"cpu_percent"`
			MemPercent float64 `json:"mem_percent"`
			CPUTempC   float64 `json:"cpu_temp_c"`
			Timestamp  int64   `json:"timestamp"`
		} `json:"points"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		t.Fatalf("decode history payload: %v", err)
	}
	resp.Body.Close()

	if len(payload.Points) != 24 {
		t.Fatalf("expected 24 downsampled points, got %d", len(payload.Points))
	}
	if payload.Points[0].CPUTempC != 45.5 {
		t.Fatalf("expected CPUTempC=45.5 preserved in downsampled bucket, got %v", payload.Points[0].CPUTempC)
	}
}

func TestProxmoxVENativeOverviewAndGuestActions(t *testing.T) {
	cp, _, adminPass := setupTestControlPlane(t)

	// Spin up a mock Proxmox VE 8.x /api2/json server
	var lastAuthHeader string
	var lastActionPath string
	var lastSnapName string

	mockPVE := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		lastAuthHeader = r.Header.Get("Authorization")
		if lastAuthHeader != "PVEAPIToken=root@pam!fleet=12345678-abcd-ef00-1122-334455667788" {
			http.Error(w, "401 Unauthorized PVE token", http.StatusUnauthorized)
			return
		}

		if r.URL.Path == "/api2/json/cluster/resources" && r.Method == http.MethodGet {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{
				"data": [
					{
						"id": "node/pve",
						"type": "node",
						"node": "pve",
						"status": "online",
						"cpu": 0.145,
						"maxcpu": 16,
						"mem": 3758096384,
						"maxmem": 17179869184,
						"disk": 128849018880,
						"maxdisk": 1073741824000,
						"uptime": 604800
					},
					{
						"id": "lxc/101",
						"type": "lxc",
						"node": "pve",
						"vmid": 101,
						"name": "fleet-control",
						"status": "running",
						"cpu": 0.02,
						"maxcpu": 2,
						"mem": 41943040,
						"maxmem": 402653184,
						"disk": 1073741824,
						"maxdisk": 8589934592,
						"uptime": 604000
					},
					{
						"id": "qemu/201",
						"type": "qemu",
						"node": "pve",
						"vmid": 201,
						"name": "kali-workstation",
						"status": "stopped",
						"cpu": 0.0,
						"maxcpu": 4,
						"mem": 0,
						"maxmem": 4294967296,
						"disk": 21474836480,
						"maxdisk": 68719476736,
						"uptime": 0
					}
				]
			}`))
			return
		}

		if strings.HasPrefix(r.URL.Path, "/api2/json/nodes/pve/") && r.Method == http.MethodPost {
			lastActionPath = r.URL.Path
			_ = r.ParseForm()
			lastSnapName = r.FormValue("snapname")
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"data":"UPID:pve:00001A2B:00012345:67500000:vzreboot:101:root@pam!fleet:"}`))
			return
		}

		http.NotFound(w, r)
	}))
	defer mockPVE.Close()

	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/pve/overview", cp.handlePVEOverview)
	mux.HandleFunc("POST /api/v1/pve/config", cp.handlePVEConfig)
	mux.HandleFunc("POST /api/v1/pve/guests/{node}/{type}/{vmid}/action", cp.handlePVEGuestAction)
	ctrlSrv := httptest.NewServer(adminAuthMiddleware(cp, adminPass, false, mux))
	defer ctrlSrv.Close()

	// 1. Save PVE config via POST /api/v1/pve/config
	cfgBody := `{"name":"Test PVE Host","api_url":"` + mockPVE.URL + `","api_token":"root@pam!fleet=12345678-abcd-ef00-1122-334455667788","insecure_tls":true}`
	cfgReq, _ := http.NewRequest(http.MethodPost, ctrlSrv.URL+"/api/v1/pve/config", strings.NewReader(cfgBody))
	cfgReq.Header.Set("X-Admin-Key", adminPass)
	cfgResp, err := http.DefaultClient.Do(cfgReq)
	if err != nil || cfgResp.StatusCode != 200 {
		t.Fatalf("POST /api/v1/pve/config failed: err=%v status=%d", err, cfgResp.StatusCode)
	}
	var savedCfg pve.Config
	_ = json.NewDecoder(cfgResp.Body).Decode(&savedCfg)
	cfgResp.Body.Close()

	if !savedCfg.Configured || savedCfg.TokenMasked != "root@pam!fleet=1234...7788" {
		t.Fatalf("unexpected saved PVE config: %+v", savedCfg)
	}

	// 2. Fetch PVE Overview via GET /api/v1/pve/overview
	ovReq, _ := http.NewRequest(http.MethodGet, ctrlSrv.URL+"/api/v1/pve/overview", nil)
	ovReq.Header.Set("X-Admin-Key", adminPass)
	ovResp, err := http.DefaultClient.Do(ovReq)
	if err != nil || ovResp.StatusCode != 200 {
		t.Fatalf("GET /api/v1/pve/overview failed: %v", err)
	}
	var ov pve.OverviewResponse
	_ = json.NewDecoder(ovResp.Body).Decode(&ov)
	ovResp.Body.Close()

	if ov.Error != "" || len(ov.Hosts) != 1 || len(ov.Guests) != 2 {
		t.Fatalf("unexpected overview response: %+v", ov)
	}
	host := ov.Hosts[0]
	if host.MemTotalMB != 16384 || host.RunningLXC != 1 || host.TotalQEMU != 1 || host.AllocatedGuestMemMB != 384 {
		t.Fatalf("unexpected 16GB PVE host summary: %+v", host)
	}
	if ov.Guests[0].VMID != 101 || ov.Guests[0].Type != "lxc" || ov.Guests[1].VMID != 201 || ov.Guests[1].Type != "qemu" {
		t.Fatalf("unexpected PVE guests ordering: %+v", ov.Guests)
	}

	// 3. Trigger LXC reboot & snapshot via POST /api/v1/pve/guests/pve/lxc/101/action
	actReq, _ := http.NewRequest(http.MethodPost, ctrlSrv.URL+"/api/v1/pve/guests/pve/lxc/101/action", strings.NewReader(`{"action":"reboot"}`))
	actReq.Header.Set("X-Admin-Key", adminPass)
	actResp, err := http.DefaultClient.Do(actReq)
	if err != nil || actResp.StatusCode != 200 {
		t.Fatalf("guest reboot action failed: %v", err)
	}
	actResp.Body.Close()
	if lastActionPath != "/api2/json/nodes/pve/lxc/101/status/reboot" {
		t.Fatalf("unexpected PVE reboot path: %s", lastActionPath)
	}

	snapReq, _ := http.NewRequest(http.MethodPost, ctrlSrv.URL+"/api/v1/pve/guests/pve/lxc/101/action", strings.NewReader(`{"action":"snapshot","snap_name":"pre-upgrade"}`))
	snapReq.Header.Set("X-Admin-Key", adminPass)
	snapResp, err := http.DefaultClient.Do(snapReq)
	if err != nil || snapResp.StatusCode != 200 {
		t.Fatalf("guest snapshot action failed: %v", err)
	}
	snapResp.Body.Close()
	if lastActionPath != "/api2/json/nodes/pve/lxc/101/snapshot" || lastSnapName != "pre-upgrade" {
		t.Fatalf("unexpected PVE snapshot call: path=%s snap=%s", lastActionPath, lastSnapName)
	}
}
