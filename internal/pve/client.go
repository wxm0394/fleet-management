package pve

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

// Config holds connection parameters for a Proxmox VE host or cluster.
type Config struct {
	Name        string `json:"name"`
	APIURL      string `json:"api_url"`
	APIToken    string `json:"api_token,omitempty"`
	TokenMasked string `json:"token_masked,omitempty"`
	InsecureTLS bool   `json:"insecure_tls"`
	Configured  bool   `json:"configured"`
}

// HostSummary represents aggregated hardware & memory budget telemetry for a PVE node (e.g. AMD 5700G 16GB).
type HostSummary struct {
	Node                string  `json:"node"`
	Status              string  `json:"status"`
	CPUPercent          float64 `json:"cpu_percent"`
	MaxCPU              int     `json:"max_cpu"`
	MemUsedMB           uint64  `json:"mem_used_mb"`
	MemTotalMB          uint64  `json:"mem_total_mb"`
	MemPercent          float64 `json:"mem_percent"`
	AllocatedGuestMemMB uint64  `json:"allocated_guest_mem_mb"`
	FreeHeadroomMemMB   uint64  `json:"free_headroom_mem_mb"`
	DiskUsedGB          float64 `json:"disk_used_gb"`
	DiskTotalGB         float64 `json:"disk_total_gb"`
	UptimeSec           uint64  `json:"uptime_sec"`
	RunningLXC          int     `json:"running_lxc"`
	TotalLXC            int     `json:"total_lxc"`
	RunningQEMU         int     `json:"running_qemu"`
	TotalQEMU           int     `json:"total_qemu"`
}

// GuestResource represents a single Proxmox LXC container or QEMU VM.
type GuestResource struct {
	VMID       int     `json:"vmid"`
	Name       string  `json:"name"`
	Type       string  `json:"type"` // "lxc" or "qemu"
	Node       string  `json:"node"`
	Status     string  `json:"status"` // "running", "stopped", "paused"
	CPUPercent float64 `json:"cpu_percent"`
	MaxCPU     int     `json:"max_cpu"`
	MemUsedMB  uint64  `json:"mem_used_mb"`
	MemMaxMB   uint64  `json:"mem_max_mb"`
	MemPercent float64 `json:"mem_percent"`
	DiskUsedGB float64 `json:"disk_used_gb"`
	DiskMaxGB  float64 `json:"disk_max_gb"`
	NetInMB    float64 `json:"net_in_mb"`
	NetOutMB   float64 `json:"net_out_mb"`
	UptimeSec  uint64  `json:"uptime_sec"`
	Tags       string  `json:"tags,omitempty"`
	Template   bool    `json:"template,omitempty"`
}

// OverviewResponse is returned by GET /api/v1/pve/overview.
type OverviewResponse struct {
	Configured  bool            `json:"configured"`
	APIURL      string          `json:"api_url"`
	TokenMasked string          `json:"token_masked,omitempty"`
	InsecureTLS bool            `json:"insecure_tls"`
	Hosts       []HostSummary   `json:"hosts"`
	Guests      []GuestResource `json:"guests"`
	CheckedAt   int64           `json:"checked_at"`
	Error       string          `json:"error,omitempty"`
}

// Client interacts with the Proxmox VE /api2/json REST API using PVEAPIToken authentication.
type Client struct {
	baseURL    string
	apiToken   string
	httpClient *http.Client
}

// MaskAPIToken obscures the token secret while preserving user@realm!tokenid for UI verification.
func MaskAPIToken(token string) string {
	t := strings.TrimSpace(token)
	t = strings.TrimPrefix(t, "PVEAPIToken=")
	if t == "" {
		return ""
	}
	parts := strings.SplitN(t, "=", 2)
	if len(parts) == 2 && len(parts[1]) > 8 {
		return fmt.Sprintf("%s=%s...%s", parts[0], parts[1][:4], parts[1][len(parts[1])-4:])
	}
	if len(t) > 10 {
		return t[:6] + "..." + t[len(t)-4:]
	}
	return "***"
}

// NormalizeBaseURL ensures the Proxmox URL ends cleanly without trailing /api2/json duplication.
func NormalizeBaseURL(rawURL string) string {
	u := strings.TrimSpace(rawURL)
	u = strings.TrimRight(u, "/")
	u = strings.TrimSuffix(u, "/api2/json")
	return u
}

func NewClient(rawURL, apiToken string, insecureTLS bool) (*Client, error) {
	base := NormalizeBaseURL(rawURL)
	if base == "" {
		return nil, errors.New("pve api_url is empty")
	}
	cleanToken := strings.TrimSpace(apiToken)
	cleanToken = strings.TrimPrefix(cleanToken, "PVEAPIToken=")
	if cleanToken == "" {
		return nil, errors.New("pve api_token is empty")
	}

	tr := &http.Transport{
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: insecureTLS,
		},
		MaxIdleConns:       4,
		IdleConnTimeout:    30 * time.Second,
		DisableCompression: false,
	}

	return &Client{
		baseURL:  base,
		apiToken: cleanToken,
		httpClient: &http.Client{
			Timeout:   10 * time.Second,
			Transport: tr,
		},
	}, nil
}

type pveClusterResourceRaw struct {
	ID       string  `json:"id"`
	Type     string  `json:"type"` // "node", "lxc", "qemu", "storage"
	Node     string  `json:"node"`
	VMID     int     `json:"vmid"`
	Name     string  `json:"name"`
	Status   string  `json:"status"`
	CPU      float64 `json:"cpu"`
	MaxCPU   int     `json:"maxcpu"`
	Mem      uint64  `json:"mem"`
	MaxMem   uint64  `json:"maxmem"`
	Disk     uint64  `json:"disk"`
	MaxDisk  uint64  `json:"maxdisk"`
	NetIn    uint64  `json:"netin"`
	NetOut   uint64  `json:"netout"`
	Uptime   uint64  `json:"uptime"`
	Tags     string  `json:"tags"`
	Template int     `json:"template"`
}

func round1(v float64) float64 {
	return math.Round(v*10) / 10
}

func round2(v float64) float64 {
	return math.Round(v*100) / 100
}

func (c *Client) doRequest(ctx context.Context, method, apiPath string, form url.Values) ([]byte, error) {
	fullURL := c.baseURL + "/api2/json" + apiPath
	var bodyReader io.Reader
	if form != nil {
		bodyReader = strings.NewReader(form.Encode())
	}
	req, err := http.NewRequestWithContext(ctx, method, fullURL, bodyReader)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "PVEAPIToken="+c.apiToken)
	req.Header.Set("Accept", "application/json")
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("PVE HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	return raw, nil
}

// FetchOverview queries /api2/json/cluster/resources to retrieve all PVE nodes, LXC containers, and QEMU VMs in a single call.
func (c *Client) FetchOverview(ctx context.Context) ([]HostSummary, []GuestResource, error) {
	raw, err := c.doRequest(ctx, http.MethodGet, "/cluster/resources", nil)
	if err != nil {
		return nil, nil, err
	}

	var envelope struct {
		Data []pveClusterResourceRaw `json:"data"`
	}
	if err := json.Unmarshal(raw, &envelope); err != nil {
		return nil, nil, fmt.Errorf("decode pve resources: %w", err)
	}

	hostMap := make(map[string]*HostSummary)
	var guests []GuestResource

	for _, r := range envelope.Data {
		switch r.Type {
		case "node":
			memUsedMB := r.Mem / (1024 * 1024)
			memTotalMB := r.MaxMem / (1024 * 1024)
			var memPct float64
			if memTotalMB > 0 {
				memPct = round1(float64(r.Mem) / float64(r.MaxMem) * 100.0)
			}
			hostMap[r.Node] = &HostSummary{
				Node:        r.Node,
				Status:      r.Status,
				CPUPercent:  round1(r.CPU * 100.0),
				MaxCPU:      r.MaxCPU,
				MemUsedMB:   memUsedMB,
				MemTotalMB:  memTotalMB,
				MemPercent:  memPct,
				DiskUsedGB:  round1(float64(r.Disk) / (1024 * 1024 * 1024)),
				DiskTotalGB: round1(float64(r.MaxDisk) / (1024 * 1024 * 1024)),
				UptimeSec:   r.Uptime,
			}
		case "lxc", "qemu":
			memUsedMB := r.Mem / (1024 * 1024)
			memMaxMB := r.MaxMem / (1024 * 1024)
			var memPct float64
			if r.MaxMem > 0 {
				memPct = round1(float64(r.Mem) / float64(r.MaxMem) * 100.0)
			}
			guestName := r.Name
			if guestName == "" {
				guestName = fmt.Sprintf("%s-%d", r.Type, r.VMID)
			}
			guests = append(guests, GuestResource{
				VMID:       r.VMID,
				Name:       guestName,
				Type:       r.Type,
				Node:       r.Node,
				Status:     r.Status,
				CPUPercent: round1(r.CPU * 100.0),
				MaxCPU:     r.MaxCPU,
				MemUsedMB:  memUsedMB,
				MemMaxMB:   memMaxMB,
				MemPercent: memPct,
				DiskUsedGB: round2(float64(r.Disk) / (1024 * 1024 * 1024)),
				DiskMaxGB:  round2(float64(r.MaxDisk) / (1024 * 1024 * 1024)),
				NetInMB:    round2(float64(r.NetIn) / (1024 * 1024)),
				NetOutMB:   round2(float64(r.NetOut) / (1024 * 1024)),
				UptimeSec:  r.Uptime,
				Tags:       r.Tags,
				Template:   r.Template == 1,
			})
		}
	}

	// Aggregate LXC/QEMU counts and allocated memory per host
	for _, g := range guests {
		h, ok := hostMap[g.Node]
		if !ok {
			h = &HostSummary{Node: g.Node, Status: "online"}
			hostMap[g.Node] = h
		}
		if g.Type == "lxc" {
			h.TotalLXC++
			if g.Status == "running" {
				h.RunningLXC++
				h.AllocatedGuestMemMB += g.MemMaxMB
			}
		} else if g.Type == "qemu" {
			h.TotalQEMU++
			if g.Status == "running" {
				h.RunningQEMU++
				h.AllocatedGuestMemMB += g.MemMaxMB
			}
		}
	}

	var hosts []HostSummary
	for _, h := range hostMap {
		if h.MemTotalMB > h.MemUsedMB {
			h.FreeHeadroomMemMB = h.MemTotalMB - h.MemUsedMB
		}
		hosts = append(hosts, *h)
	}

	sort.Slice(hosts, func(i, j int) bool { return hosts[i].Node < hosts[j].Node })
	sort.Slice(guests, func(i, j int) bool { return guests[i].VMID < guests[j].VMID })

	return hosts, guests, nil
}

// GuestAction executes start, stop, shutdown, reboot, or snapshot on a Proxmox LXC container or QEMU VM.
func (c *Client) GuestAction(ctx context.Context, node, guestType string, vmid int, action, snapName string) (string, error) {
	if node == "" || vmid <= 0 {
		return "", errors.New("invalid node or vmid")
	}
	gt := strings.ToLower(strings.TrimSpace(guestType))
	if gt != "lxc" && gt != "qemu" {
		return "", fmt.Errorf("unsupported guest type %q (must be lxc or qemu)", guestType)
	}

	act := strings.ToLower(strings.TrimSpace(action))
	var apiPath string
	var form url.Values

	switch act {
	case "start", "stop", "shutdown", "reboot":
		apiPath = fmt.Sprintf("/nodes/%s/%s/%d/status/%s", url.PathEscape(node), gt, vmid, act)
	case "snapshot":
		if strings.TrimSpace(snapName) == "" {
			snapName = fmt.Sprintf("fleet-snap-%d", time.Now().Unix())
		}
		apiPath = fmt.Sprintf("/nodes/%s/%s/%d/snapshot", url.PathEscape(node), gt, vmid)
		form = url.Values{
			"snapname":    []string{snapName},
			"description": []string{"Created via Fleet Management Control Plane"},
		}
	default:
		return "", fmt.Errorf("unsupported guest action %q", action)
	}

	raw, err := c.doRequest(ctx, http.MethodPost, apiPath, form)
	if err != nil {
		return "", err
	}
	var env struct {
		Data string `json:"data"`
	}
	_ = json.Unmarshal(raw, &env)
	return env.Data, nil
}
