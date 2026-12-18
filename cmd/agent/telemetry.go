package main

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"fleet-panel/pkg/protocol"
)

var validSystemdUnitRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9@_.:-]{0,127}$`)

var keySystemdPrefixes = []string{
	"fleet-agent",
	"caddy",
	"docker",
	"containerd",
	"tailscaled",
	"pve",
	"corosync",
	"sshd",
	"ssh.service",
	"nginx",
	"postgresql",
	"mariadb",
	"mysql",
	"redis",
	"fail2ban",
	"zfs",
}

func parseCgroupV2CPUMax(raw string) float64 {
	fields := strings.Fields(strings.TrimSpace(raw))
	if len(fields) < 2 || fields[0] == "max" {
		return 0
	}
	quota, err1 := strconv.ParseFloat(fields[0], 64)
	period, err2 := strconv.ParseFloat(fields[1], 64)
	if err1 != nil || err2 != nil || quota <= 0 || period <= 0 {
		return 0
	}
	return quota / period
}

func parseCgroupV2Memory(curRaw, maxRaw string) (uint64, uint64) {
	curStr := strings.TrimSpace(curRaw)
	maxStr := strings.TrimSpace(maxRaw)
	if maxStr == "" || maxStr == "max" {
		return 0, 0
	}
	cur, err1 := strconv.ParseUint(curStr, 10, 64)
	maxVal, err2 := strconv.ParseUint(maxStr, 10, 64)
	if err1 != nil || err2 != nil || maxVal == 0 {
		return 0, 0
	}
	return cur / (1024 * 1024), maxVal / (1024 * 1024)
}

func readCgroupV2Limits() (cpuCores float64, memUsedMB, memLimitMB uint64) {
	if raw, err := os.ReadFile("/sys/fs/cgroup/cpu.max"); err == nil {
		cpuCores = parseCgroupV2CPUMax(string(raw))
	}
	curRaw, err1 := os.ReadFile("/sys/fs/cgroup/memory.current")
	maxRaw, err2 := os.ReadFile("/sys/fs/cgroup/memory.max")
	if err1 == nil && err2 == nil {
		memUsedMB, memLimitMB = parseCgroupV2Memory(string(curRaw), string(maxRaw))
	}
	return cpuCores, memUsedMB, memLimitMB
}

func detectVirtualization() string {
	if _, err := os.Stat("/.dockerenv"); err == nil {
		return "docker"
	}
	if envRaw, err := os.ReadFile("/proc/1/environ"); err == nil {
		if strings.Contains(string(envRaw), "container=lxc") {
			return "lxc"
		}
	}
	if path, err := exec.LookPath("systemd-detect-virt"); err == nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if out, err := exec.CommandContext(ctx, path).Output(); err == nil {
			v := strings.TrimSpace(string(out))
			if v != "" && v != "none" {
				return v
			}
			return "bare-metal"
		}
	}
	if prod, err := os.ReadFile("/sys/class/dmi/id/product_name"); err == nil {
		low := strings.ToLower(strings.TrimSpace(string(prod)))
		switch {
		case strings.Contains(low, "kvm") || strings.Contains(low, "qemu"):
			return "kvm"
		case strings.Contains(low, "vmware"):
			return "vmware"
		}
	}
	return "bare-metal"
}

func parsePercentString(s string) float64 {
	s = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(s), "%"))
	v, err := strconv.ParseFloat(s, 64)
	if err != nil {
		return 0
	}
	return v
}

func parseDockerPsAndStats(psOut, statsOut string) []protocol.ContainerStat {
	type psLine struct {
		ID     string `json:"ID"`
		Names  string `json:"Names"`
		Image  string `json:"Image"`
		State  string `json:"State"`
		Status string `json:"Status"`
	}
	type statLine struct {
		ID       string `json:"ID"`
		Name     string `json:"Name"`
		CPUPerc  string `json:"CPUPerc"`
		MemUsage string `json:"MemUsage"`
		NetIO    string `json:"NetIO"`
	}

	statsByID := make(map[string]statLine)
	statsByName := make(map[string]statLine)
	for _, line := range strings.Split(statsOut, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var sl statLine
		if json.Unmarshal([]byte(line), &sl) == nil {
			if sl.ID != "" {
				statsByID[sl.ID] = sl
			}
			if sl.Name != "" {
				statsByName[sl.Name] = sl
			}
		}
	}

	var out []protocol.ContainerStat
	for _, line := range strings.Split(psOut, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var pl psLine
		if json.Unmarshal([]byte(line), &pl) != nil {
			continue
		}
		st := protocol.ContainerStat{
			ID:     pl.ID,
			Name:   pl.Names,
			Image:  pl.Image,
			State:  pl.State,
			Status: pl.Status,
		}
		if sl, ok := statsByID[pl.ID]; ok {
			st.CPUPercent = parsePercentString(sl.CPUPerc)
			st.MemUsage = sl.MemUsage
			st.NetIO = sl.NetIO
		} else if sl, ok := statsByName[pl.Names]; ok {
			st.CPUPercent = parsePercentString(sl.CPUPerc)
			st.MemUsage = sl.MemUsage
			st.NetIO = sl.NetIO
		}
		out = append(out, st)
	}
	return out
}

func collectDockerContainers() ([]protocol.ContainerStat, string) {
	dockerPath, err := exec.LookPath("docker")
	if err != nil {
		return []protocol.ContainerStat{}, ""
	}
	ctx1, cancel1 := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel1()
	psBytes, err := exec.CommandContext(ctx1, dockerPath, "ps", "-a", "--format", "{{json .}}").Output()
	if err != nil {
		return []protocol.ContainerStat{}, "docker unavailable: " + err.Error()
	}
	ctx2, cancel2 := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel2()
	statsBytes, _ := exec.CommandContext(ctx2, dockerPath, "stats", "--no-stream", "--format", "{{json .}}").Output()
	containers := parseDockerPsAndStats(string(psBytes), string(statsBytes))
	if containers == nil {
		containers = []protocol.ContainerStat{}
	}
	return containers, ""
}

func isKeySystemdUnit(name string) bool {
	low := strings.ToLower(name)
	for _, p := range keySystemdPrefixes {
		if strings.HasPrefix(low, p) {
			return true
		}
	}
	return false
}

func parseSystemdUnitsJSON(raw []byte) []protocol.SystemdService {
	type rawUnit struct {
		Unit        string `json:"unit"`
		Load        string `json:"load"`
		Active      string `json:"active"`
		Sub         string `json:"sub"`
		Description string `json:"description"`
	}
	var units []rawUnit
	if err := json.Unmarshal(raw, &units); err != nil {
		return []protocol.SystemdService{}
	}
	var failed, important, other []protocol.SystemdService
	for _, u := range units {
		svc := protocol.SystemdService{
			Name:        u.Unit,
			LoadState:   u.Load,
			ActiveState: u.Active,
			SubState:    u.Sub,
			Description: u.Description,
		}
		switch {
		case u.Active == "failed":
			failed = append(failed, svc)
		case isKeySystemdUnit(u.Unit):
			important = append(important, svc)
		case u.Active == "active":
			other = append(other, svc)
		}
	}
	sort.Slice(failed, func(i, j int) bool { return failed[i].Name < failed[j].Name })
	sort.Slice(important, func(i, j int) bool { return important[i].Name < important[j].Name })
	sort.Slice(other, func(i, j int) bool { return other[i].Name < other[j].Name })

	const maxServices = 30
	out := make([]protocol.SystemdService, 0, maxServices)
	for _, list := range [][]protocol.SystemdService{failed, important, other} {
		for _, item := range list {
			if len(out) >= maxServices {
				return out
			}
			out = append(out, item)
		}
	}
	return out
}

func collectSystemdServices() ([]protocol.SystemdService, string) {
	systemctlPath, err := exec.LookPath("systemctl")
	if err != nil {
		return []protocol.SystemdService{}, ""
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, systemctlPath, "list-units", "--type=service", "--all", "--no-pager", "--output=json").Output()
	if err != nil {
		return []protocol.SystemdService{}, "systemctl unavailable: " + err.Error()
	}
	return parseSystemdUnitsJSON(out), ""
}

func parseSmartctlJSON(device string, raw []byte) (protocol.SmartDisk, bool) {
	var parsed struct {
		Device struct {
			Name     string `json:"name"`
			Protocol string `json:"protocol"`
		} `json:"device"`
		ModelName    string `json:"model_name"`
		SerialNumber string `json:"serial_number"`
		SmartStatus  *struct {
			Passed bool `json:"passed"`
		} `json:"smart_status"`
		Temperature struct {
			Current int `json:"current"`
		} `json:"temperature"`
		PowerOnTime struct {
			Hours int64 `json:"hours"`
		} `json:"power_on_time"`
		NVMeLog *struct {
			Temperature    int   `json:"temperature"`
			PercentageUsed int   `json:"percentage_used"`
			PowerOnHours   int64 `json:"power_on_hours"`
		} `json:"nvme_smart_health_information_log"`
		ATAAttributes *struct {
			Table []struct {
				Name  string `json:"name"`
				Value int    `json:"value"`
			} `json:"table"`
		} `json:"ata_smart_attributes"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return protocol.SmartDisk{}, false
	}
	if parsed.ModelName == "" && parsed.SmartStatus == nil && parsed.NVMeLog == nil {
		return protocol.SmartDisk{}, false
	}
	devName := parsed.Device.Name
	if devName == "" {
		devName = device
	}
	d := protocol.SmartDisk{
		Device:       devName,
		Model:        parsed.ModelName,
		Serial:       parsed.SerialNumber,
		Protocol:     parsed.Device.Protocol,
		TempC:        parsed.Temperature.Current,
		PowerOnHours: parsed.PowerOnTime.Hours,
		HealthStatus: "unknown",
	}
	if parsed.SmartStatus != nil {
		d.Healthy = parsed.SmartStatus.Passed
		if parsed.SmartStatus.Passed {
			d.HealthStatus = "PASSED"
		} else {
			d.HealthStatus = "FAILED"
		}
	}
	if parsed.NVMeLog != nil {
		if d.TempC == 0 && parsed.NVMeLog.Temperature > 0 {
			d.TempC = parsed.NVMeLog.Temperature
		}
		if d.PowerOnHours == 0 && parsed.NVMeLog.PowerOnHours > 0 {
			d.PowerOnHours = parsed.NVMeLog.PowerOnHours
		}
		d.WearPercent = parsed.NVMeLog.PercentageUsed
	} else if parsed.ATAAttributes != nil {
		for _, attr := range parsed.ATAAttributes.Table {
			switch attr.Name {
			case "Wear_Leveling_Count", "Media_Wearout_Indicator", "Percent_Lifetime_Remain":
				if attr.Value >= 0 && attr.Value <= 100 {
					d.WearPercent = 100 - attr.Value
				}
			}
		}
	}
	return d, true
}

func collectSmartDisks() ([]protocol.SmartDisk, string) {
	smartctlPath, err := exec.LookPath("smartctl")
	if err != nil {
		return []protocol.SmartDisk{}, ""
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	scanOut, err := exec.CommandContext(ctx, smartctlPath, "--scan-open", "-j").Output()
	if err != nil && len(scanOut) == 0 {
		return []protocol.SmartDisk{}, ""
	}
	var scan struct {
		Devices []struct {
			Name string `json:"name"`
		} `json:"devices"`
	}
	if err := json.Unmarshal(scanOut, &scan); err != nil {
		return []protocol.SmartDisk{}, ""
	}
	maxDevs := len(scan.Devices)
	if maxDevs > 12 {
		maxDevs = 12
	}
	results := make([]protocol.SmartDisk, maxDevs)
	valid := make([]bool, maxDevs)
	var timedOut int
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 4)
	for i := 0; i < maxDevs; i++ {
		devName := scan.Devices[i].Name
		if devName == "" {
			continue
		}
		wg.Add(1)
		go func(idx int, name string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			dCtx, dCancel := context.WithTimeout(context.Background(), 4*time.Second)
			defer dCancel()
			raw, cmdErr := exec.CommandContext(dCtx, smartctlPath, "-H", "-A", "-i", "-j", name).Output()
			if dCtx.Err() == context.DeadlineExceeded {
				mu.Lock()
				timedOut++
				mu.Unlock()
				return
			}
			_ = cmdErr // smartctl returns non-zero bitmask exit codes even on valid SMART JSON
			if disk, ok := parseSmartctlJSON(name, raw); ok {
				results[idx] = disk
				valid[idx] = true
			}
		}(i, devName)
	}
	wg.Wait()
	out := make([]protocol.SmartDisk, 0, maxDevs)
	for i := 0; i < maxDevs; i++ {
		if valid[i] {
			out = append(out, results[i])
		}
	}
	note := ""
	if timedOut > 0 {
		note = "smartctl timed out on " + strconv.Itoa(timedOut) + " disk(s)"
	}
	return out, note
}

func parseZpoolScanLines(raw string) map[string]string {
	scans := make(map[string]string)
	var currentPool string
	for _, line := range strings.Split(raw, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "pool:") {
			currentPool = strings.TrimSpace(strings.TrimPrefix(trimmed, "pool:"))
		} else if currentPool != "" && strings.HasPrefix(trimmed, "scan:") {
			scans[currentPool] = strings.TrimSpace(strings.TrimPrefix(trimmed, "scan:"))
		}
	}
	return scans
}

func parseZpoolListOutput(listOut, statusOut string) []protocol.ZFSPool {
	scans := parseZpoolScanLines(statusOut)
	var out []protocol.ZFSPool
	for _, line := range strings.Split(listOut, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		cols := strings.Split(line, "\t")
		if len(cols) < 7 {
			cols = strings.Fields(line)
		}
		if len(cols) < 7 {
			continue
		}
		sizeB, _ := strconv.ParseUint(cols[1], 10, 64)
		allocB, _ := strconv.ParseUint(cols[2], 10, 64)
		freeB, _ := strconv.ParseUint(cols[3], 10, 64)
		capPct, _ := strconv.Atoi(strings.TrimSuffix(cols[4], "%"))
		pool := protocol.ZFSPool{
			Name:          cols[0],
			SizeBytes:     sizeB,
			AllocBytes:    allocB,
			FreeBytes:     freeB,
			CapacityPct:   capPct,
			Fragmentation: cols[5],
			Health:        cols[6],
			ScanStatus:    scans[cols[0]],
		}
		out = append(out, pool)
	}
	if out == nil {
		out = []protocol.ZFSPool{}
	}
	return out
}

func collectZFSPools() ([]protocol.ZFSPool, string) {
	zpoolPath, err := exec.LookPath("zpool")
	if err != nil {
		return []protocol.ZFSPool{}, ""
	}
	ctx1, cancel1 := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel1()
	listOut, err := exec.CommandContext(ctx1, zpoolPath, "list", "-H", "-p", "-o", "name,size,alloc,free,cap,frag,health").Output()
	if err != nil {
		return []protocol.ZFSPool{}, ""
	}
	ctx2, cancel2 := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel2()
	statusOut, _ := exec.CommandContext(ctx2, zpoolPath, "status").Output()
	return parseZpoolListOutput(string(listOut), string(statusOut)), ""
}

func collectDeepTelemetry(nodeID string) protocol.NodeTelemetry {
	cpuLimit, memUsedMB, memLimitMB := readCgroupV2Limits()
	var (
		containers                 []protocol.ContainerStat
		services                   []protocol.SystemdService
		disks                      []protocol.SmartDisk
		pools                      []protocol.ZFSPool
		cNote, sNote, dNote, zNote string
		wg                         sync.WaitGroup
	)
	wg.Add(4)
	go func() { defer wg.Done(); containers, cNote = collectDockerContainers() }()
	go func() { defer wg.Done(); services, sNote = collectSystemdServices() }()
	go func() { defer wg.Done(); disks, dNote = collectSmartDisks() }()
	go func() { defer wg.Done(); pools, zNote = collectZFSPools() }()
	wg.Wait()

	var notes []string
	for _, n := range []string{cNote, sNote, dNote, zNote} {
		if n != "" {
			notes = append(notes, n)
		}
	}

	return protocol.NodeTelemetry{
		NodeID:              nodeID,
		CollectedAt:         time.Now().Unix(),
		Virtualization:      detectVirtualization(),
		CgroupCPULimitCores: cpuLimit,
		CgroupMemUsedMB:     memUsedMB,
		CgroupMemLimitMB:    memLimitMB,
		Containers:          containers,
		Services:            services,
		Disks:               disks,
		ZFSPools:            pools,
		Notes:               notes,
	}
}

func handleServiceLogs(w http.ResponseWriter, r *http.Request) {
	unit := strings.TrimSpace(r.URL.Query().Get("unit"))
	if !validSystemdUnitRe.MatchString(unit) {
		http.Error(w, "invalid systemd unit name", http.StatusBadRequest)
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
	journalctlPath, err := exec.LookPath("journalctl")
	if err != nil {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(protocol.ServiceLogsResponse{
			Unit:  unit,
			Lines: lines,
			Error: "journalctl not available on this host",
		})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, journalctlPath, "-u", unit, "-n", strconv.Itoa(lines), "--no-pager", "-o", "short-iso").CombinedOutput()
	resp := protocol.ServiceLogsResponse{
		Unit:  unit,
		Lines: lines,
		Logs:  string(out),
	}
	if err != nil {
		resp.Error = err.Error()
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}
