package protocol

type RegisterRequest struct {
	BootstrapToken string `json:"bootstrap_token"`
	Hostname       string `json:"hostname"`
	OS             string `json:"os"`
	Arch           string `json:"arch"`
}

type RegisterResponse struct {
	NodeID     string `json:"node_id"`
	NodeSecret string `json:"node_secret"`
}

type NodeMetrics struct {
	NodeID      string  `json:"node_id"`
	Hostname    string  `json:"hostname"`
	OS          string  `json:"os"`
	Arch        string  `json:"arch"`
	CPUPercent  float64 `json:"cpu_percent"`
	MemUsedMB   uint64  `json:"mem_used_mb"`
	MemTotalMB  uint64  `json:"mem_total_mb"`
	MemPercent  float64 `json:"mem_percent"`
	DiskUsedGB  uint64  `json:"disk_used_gb"`
	DiskTotalGB uint64  `json:"disk_total_gb"`
	NetRxBps    uint64  `json:"net_rx_bps"`
	NetTxBps    uint64  `json:"net_tx_bps"`
	CPUTempC    float64 `json:"cpu_temp_c,omitempty"`
	Load1       float64 `json:"load_1,omitempty"`
	UptimeSec   uint64  `json:"uptime_sec"`
	Timestamp   int64   `json:"timestamp"`
}

type PTYControlMessage struct {
	Type string `json:"type"`
	Cols uint16 `json:"cols"`
	Rows uint16 `json:"rows"`
}

type ExecRequest struct {
	Command string `json:"command"`
	Timeout int    `json:"timeout_sec"`
}

type ExecResponse struct {
	ExitCode int    `json:"exit_code"`
	Output   string `json:"output"`
	Error    string `json:"error,omitempty"`
}

type RouteRule struct {
	ID       string `json:"id"`
	Domain   string `json:"domain"`
	Upstream string `json:"upstream"`
}

type CertPair struct {
	CertPEM string `json:"cert_pem"`
	KeyPEM  string `json:"key_pem"`
}

type CaddySyncPayload struct {
	Routes       []RouteRule `json:"routes"`
	Certificates []CertPair  `json:"certificates"`
	DryRun       bool        `json:"dry_run,omitempty"`
}

type CaddySyncResponse struct {
	Success bool   `json:"success"`
	Message string `json:"message,omitempty"`
	Config  any    `json:"config,omitempty"`
}

type ComposeDeployRequest struct {
	Name        string `json:"name"`
	YAMLContent string `json:"yaml_content"`
	EnvContent  string `json:"env_content,omitempty"`
	ClearEnv    bool   `json:"clear_env,omitempty"`
}

type ComposeDeployResponse struct {
	Success bool   `json:"success"`
	Output  string `json:"output"`
	Error   string `json:"error,omitempty"`
}

type KeepaliveConfigRequest struct {
	Enabled          bool    `json:"enabled"`
	TargetCPUPercent float64 `json:"target_cpu_percent"`
}

type KeepaliveConfigResponse struct {
	Success bool   `json:"success"`
	Message string `json:"message,omitempty"`
}

type ContainerStat struct {
	ID         string  `json:"id"`
	Name       string  `json:"name"`
	Image      string  `json:"image"`
	State      string  `json:"state"`
	Status     string  `json:"status"`
	CPUPercent float64 `json:"cpu_percent"`
	MemUsage   string  `json:"mem_usage,omitempty"`
	NetIO      string  `json:"net_io,omitempty"`
}

type SystemdService struct {
	Name        string `json:"name"`
	LoadState   string `json:"load_state"`
	ActiveState string `json:"active_state"`
	SubState    string `json:"sub_state"`
	Description string `json:"description,omitempty"`
}

type SmartDisk struct {
	Device       string `json:"device"`
	Model        string `json:"model,omitempty"`
	Serial       string `json:"serial,omitempty"`
	Protocol     string `json:"protocol,omitempty"`
	Healthy      bool   `json:"healthy"`
	HealthStatus string `json:"health_status"`
	TempC        int    `json:"temp_c,omitempty"`
	WearPercent  int    `json:"wear_percent,omitempty"`
	PowerOnHours int64  `json:"power_on_hours,omitempty"`
}

type ZFSPool struct {
	Name          string `json:"name"`
	SizeBytes     uint64 `json:"size_bytes"`
	AllocBytes    uint64 `json:"alloc_bytes"`
	FreeBytes     uint64 `json:"free_bytes"`
	CapacityPct   int    `json:"capacity_pct"`
	Fragmentation string `json:"fragmentation,omitempty"`
	Health        string `json:"health"`
	ScanStatus    string `json:"scan_status,omitempty"`
}

type NodeTelemetry struct {
	NodeID              string           `json:"node_id"`
	CollectedAt         int64            `json:"collected_at"`
	Virtualization      string           `json:"virtualization,omitempty"`
	CgroupCPULimitCores float64          `json:"cgroup_cpu_limit_cores,omitempty"`
	CgroupMemUsedMB     uint64           `json:"cgroup_mem_used_mb,omitempty"`
	CgroupMemLimitMB    uint64           `json:"cgroup_mem_limit_mb,omitempty"`
	Containers          []ContainerStat  `json:"containers"`
	Services            []SystemdService `json:"services"`
	Disks               []SmartDisk      `json:"disks"`
	ZFSPools            []ZFSPool        `json:"zfs_pools"`
	Notes               []string         `json:"notes,omitempty"`
}

type ServiceLogsResponse struct {
	Unit  string `json:"unit"`
	Lines int    `json:"lines"`
	Logs  string `json:"logs"`
	Error string `json:"error,omitempty"`
}
