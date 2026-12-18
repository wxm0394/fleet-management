package store

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/google/uuid"
	_ "modernc.org/sqlite"
)

type Store struct {
	db *sql.DB
}

type NodeRecord struct {
	ID                  string                `json:"id"`
	Hostname            string                `json:"hostname"`
	OS                  string                `json:"os"`
	Arch                string                `json:"arch"`
	RemoteIP            string                `json:"remote_ip"`
	Tags                string                `json:"tags"`
	KeepaliveEnabled    bool                  `json:"keepalive_enabled"`
	KeepaliveCPUPercent int                   `json:"keepalive_cpu_percent"`
	CreatedAt           int64                 `json:"created_at"`
	LastSeen            int64                 `json:"last_seen"`
	Online              bool                  `json:"online"`
	CPUPercent          float64               `json:"cpu_percent"`
	MemUsedMB           uint64                `json:"mem_used_mb"`
	MemTotalMB          uint64                `json:"mem_total_mb"`
	MemPercent          float64               `json:"mem_percent"`
	DiskUsedGB          uint64                `json:"disk_used_gb"`
	DiskTotalGB         uint64                `json:"disk_total_gb"`
	NetRxBps            uint64                `json:"net_rx_bps"`
	NetTxBps            uint64                `json:"net_tx_bps"`
	CPUTempC            float64               `json:"cpu_temp_c,omitempty"`
	Load1               float64               `json:"load_1,omitempty"`
	UptimeSec           uint64                `json:"uptime_sec"`
	CircuitState        string                `json:"circuit_state,omitempty"`
	ConsecutiveFailures int                   `json:"consecutive_failures,omitempty"`
	LatencyMs           int64                 `json:"latency_ms,omitempty"`
	AdaptiveWeight      float64               `json:"adaptive_weight,omitempty"`
	History             []MetricsHistoryPoint `json:"history,omitempty"`
}

type MetricsHistoryPoint struct {
	CPUPercent float64 `json:"cpu_percent"`
	MemPercent float64 `json:"mem_percent"`
	MemUsedMB  uint64  `json:"mem_used_mb"`
	NetRxBps   uint64  `json:"net_rx_bps"`
	NetTxBps   uint64  `json:"net_tx_bps"`
	CPUTempC   float64 `json:"cpu_temp_c,omitempty"`
	Timestamp  int64   `json:"timestamp"`
}

type PVEConfigRecord struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	APIURL      string `json:"api_url"`
	APIToken    string `json:"api_token"`
	InsecureTLS bool   `json:"insecure_tls"`
	UpdatedAt   int64  `json:"updated_at"`
}

type NotionConfigRecord struct {
	ID         string `json:"id"`
	DatabaseID string `json:"database_id"`
	APIKey     string `json:"api_key"`
	UpdatedAt  int64  `json:"updated_at"`
}

type DNSProviderRecord struct {
	ID              string `json:"id"`
	Name            string `json:"name"`
	ProviderType    string `json:"provider_type"`
	CredentialsJSON string `json:"credentials_json"`
	CreatedAt       int64  `json:"created_at"`
}

type CertificateRecord struct {
	ID            string `json:"id"`
	Domain        string `json:"domain"`
	DNSProviderID string `json:"dns_provider_id"`
	ACMEEnv       string `json:"acme_env"`
	CertPEM       string `json:"cert_pem"`
	KeyPEM        string `json:"key_pem"`
	ExpiresAt     int64  `json:"expires_at"`
	CreatedAt     int64  `json:"created_at"`
}

type ProxyRouteRecord struct {
	ID         string `json:"id"`
	NodeID     string `json:"node_id"`
	Domain     string `json:"domain"`
	Upstream   string `json:"upstream"`
	CertID     string `json:"cert_id"`
	SyncStatus string `json:"sync_status"`
	UpdatedAt  int64  `json:"updated_at"`
}

type ComposeStackRecord struct {
	ID               string   `json:"id"`
	Name             string   `json:"name"`
	TargetTag        string   `json:"target_tag"`
	YAMLContent      string   `json:"yaml_content"`
	Status           string   `json:"status"`
	UpdatedAt        int64    `json:"updated_at"`
	LastJobID        string   `json:"last_job_id,omitempty"`
	LastJobCompleted int      `json:"last_job_completed,omitempty"`
	LastJobTotal     int      `json:"last_job_total,omitempty"`
	LastJobErrors    []string `json:"last_job_errors,omitempty"`
	HasEnv           bool     `json:"has_env,omitempty"`
	EnvKeys          []string `json:"env_keys,omitempty"`
	DeployedNodes    []string `json:"deployed_nodes,omitempty"`
}

type ComposeDeployJobRecord struct {
	ID             string   `json:"job_id"`
	StackID        string   `json:"stack_id"`
	Name           string   `json:"name"`
	TargetTag      string   `json:"target_tag"`
	Status         string   `json:"status"`
	TotalNodes     int      `json:"total_nodes"`
	CompletedNodes int      `json:"completed_nodes"`
	DeployedNodes  []string `json:"deployed_nodes"`
	Errors         []string `json:"errors"`
	CreatedAt      int64    `json:"created_at"`
	UpdatedAt      int64    `json:"updated_at"`
}

type FreeResourceRecord struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Category  string `json:"category"`
	Status    string `json:"status"`
	ExpiresAt int64  `json:"expires_at"`
	Quota     string `json:"quota"`
	Note      string `json:"note"`
	Link      string `json:"link"`
	CreatedAt int64  `json:"created_at"`
	UpdatedAt int64  `json:"updated_at"`
}

func NewSQLiteStore(dbPath string) (*Store, error) {
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		return nil, err
	}
	// 单写连接避免 modernc.org/sqlite 多协程并发写触发 SQLITE_BUSY，同时减小 PVE SSD 写放大
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	// 开启 WAL 模式提升并发性能
	pragmas := []string{
		"PRAGMA journal_mode=WAL;",
		"PRAGMA synchronous=NORMAL;",
		"PRAGMA busy_timeout=5000;",
		"PRAGMA wal_autocheckpoint=1000;",
	}
	for _, p := range pragmas {
		if _, err := db.Exec(p); err != nil {
			return nil, err
		}
	}

	schema := `
	CREATE TABLE IF NOT EXISTS bootstrap_tokens (
		token TEXT PRIMARY KEY NOT NULL,
		expires_at INTEGER NOT NULL,
		used INTEGER DEFAULT 0
	) WITHOUT ROWID;

	CREATE TABLE IF NOT EXISTS nodes (
		id TEXT PRIMARY KEY NOT NULL,
		secret_hash TEXT NOT NULL,
		hostname TEXT NOT NULL,
		os TEXT NOT NULL,
		arch TEXT NOT NULL,
		remote_ip TEXT NOT NULL,
		tags TEXT DEFAULT '[]',
		keepalive_enabled INTEGER DEFAULT 0,
		keepalive_cpu_percent INTEGER DEFAULT 20,
		created_at INTEGER NOT NULL,
		last_seen INTEGER NOT NULL
	) WITHOUT ROWID;

	CREATE TABLE IF NOT EXISTS dns_providers (
		id TEXT PRIMARY KEY NOT NULL,
		name TEXT NOT NULL,
		provider_type TEXT NOT NULL,
		credentials_json TEXT NOT NULL,
		created_at INTEGER NOT NULL
	) WITHOUT ROWID;

	CREATE TABLE IF NOT EXISTS certificates (
		id TEXT PRIMARY KEY NOT NULL,
		domain TEXT NOT NULL,
		dns_provider_id TEXT NOT NULL,
		acme_env TEXT NOT NULL,
		cert_pem TEXT,
		key_pem TEXT,
		expires_at INTEGER NOT NULL,
		created_at INTEGER NOT NULL,
		FOREIGN KEY (dns_provider_id) REFERENCES dns_providers(id)
	) WITHOUT ROWID;

	CREATE TABLE IF NOT EXISTS proxy_routes (
		id TEXT PRIMARY KEY NOT NULL,
		node_id TEXT NOT NULL,
		domain TEXT NOT NULL,
		upstream TEXT NOT NULL,
		cert_id TEXT,
		sync_status TEXT DEFAULT 'pending',
		updated_at INTEGER NOT NULL,
		FOREIGN KEY (cert_id) REFERENCES certificates(id),
		FOREIGN KEY (node_id) REFERENCES nodes(id)
	) WITHOUT ROWID;

	CREATE TABLE IF NOT EXISTS compose_stacks (
		id TEXT PRIMARY KEY NOT NULL,
		name TEXT NOT NULL,
		target_tag TEXT,
		yaml_content TEXT,
		status TEXT DEFAULT 'pending',
		updated_at INTEGER NOT NULL
	) WITHOUT ROWID;

	CREATE TABLE IF NOT EXISTS compose_deploy_jobs (
		id TEXT PRIMARY KEY NOT NULL,
		stack_id TEXT NOT NULL,
		name TEXT NOT NULL,
		target_tag TEXT,
		status TEXT NOT NULL DEFAULT 'running',
		total_nodes INTEGER DEFAULT 0,
		completed_nodes INTEGER DEFAULT 0,
		deployed_nodes_json TEXT DEFAULT '[]',
		errors_json TEXT DEFAULT '[]',
		created_at INTEGER NOT NULL,
		updated_at INTEGER NOT NULL
	) WITHOUT ROWID;

	CREATE INDEX IF NOT EXISTS idx_compose_deploy_jobs_stack_created ON compose_deploy_jobs(stack_id, created_at DESC);

	CREATE TABLE IF NOT EXISTS free_resources (
		id TEXT PRIMARY KEY NOT NULL,
		name TEXT NOT NULL,
		category TEXT NOT NULL,
		status TEXT NOT NULL DEFAULT 'active',
		expires_at INTEGER,
		quota TEXT,
		note TEXT,
		link TEXT,
		created_at INTEGER NOT NULL,
		updated_at INTEGER NOT NULL
	) WITHOUT ROWID;

	CREATE TABLE IF NOT EXISTS node_metrics_history (
		id TEXT PRIMARY KEY NOT NULL,
		node_id TEXT NOT NULL,
		cpu_percent REAL NOT NULL,
		mem_percent REAL NOT NULL,
		mem_used_mb INTEGER NOT NULL,
		net_rx_bps INTEGER NOT NULL,
		net_tx_bps INTEGER NOT NULL,
		cpu_temp_c REAL DEFAULT 0,
		timestamp INTEGER NOT NULL
	) WITHOUT ROWID;

	CREATE INDEX IF NOT EXISTS idx_metrics_history_node_ts ON node_metrics_history(node_id, timestamp);

	CREATE TABLE IF NOT EXISTS pve_configs (
		id TEXT PRIMARY KEY NOT NULL,
		name TEXT NOT NULL,
		api_url TEXT NOT NULL,
		encrypted_token TEXT NOT NULL,
		insecure_tls INTEGER DEFAULT 1,
		updated_at INTEGER NOT NULL
	) WITHOUT ROWID;

	CREATE TABLE IF NOT EXISTS notion_configs (
		id TEXT PRIMARY KEY NOT NULL,
		database_id TEXT NOT NULL,
		encrypted_api_key TEXT NOT NULL,
		updated_at INTEGER NOT NULL
	) WITHOUT ROWID;

	CREATE TABLE IF NOT EXISTS alert_channels (
		id TEXT PRIMARY KEY NOT NULL,
		name TEXT NOT NULL,
		type TEXT NOT NULL,
		config_json TEXT NOT NULL,
		enabled INTEGER DEFAULT 1,
		created_at INTEGER NOT NULL,
		updated_at INTEGER NOT NULL
	) WITHOUT ROWID;

	CREATE TABLE IF NOT EXISTS alert_rules (
		id TEXT PRIMARY KEY NOT NULL,
		name TEXT NOT NULL,
		metric TEXT NOT NULL,
		threshold REAL DEFAULT 0,
		duration_sec INTEGER DEFAULT 0,
		cooldown_sec INTEGER DEFAULT 1800,
		node_id TEXT DEFAULT '',
		enabled INTEGER DEFAULT 1,
		created_at INTEGER NOT NULL,
		updated_at INTEGER NOT NULL
	) WITHOUT ROWID;

	CREATE TABLE IF NOT EXISTS alert_events (
		id TEXT PRIMARY KEY NOT NULL,
		rule_id TEXT NOT NULL,
		target_id TEXT NOT NULL,
		target_name TEXT NOT NULL,
		metric TEXT NOT NULL,
		severity TEXT NOT NULL,
		message TEXT NOT NULL,
		value REAL DEFAULT 0,
		notified INTEGER DEFAULT 0,
		notify_error TEXT DEFAULT '',
		created_at INTEGER NOT NULL
	) WITHOUT ROWID;

	CREATE INDEX IF NOT EXISTS idx_alert_events_created ON alert_events(created_at DESC);
	CREATE INDEX IF NOT EXISTS idx_alert_events_rule_target ON alert_events(rule_id, target_id, created_at DESC);

	CREATE TABLE IF NOT EXISTS audit_logs (
		id TEXT PRIMARY KEY NOT NULL,
		action TEXT NOT NULL,
		actor_ip TEXT NOT NULL,
		target_id TEXT DEFAULT '',
		target_name TEXT DEFAULT '',
		detail TEXT DEFAULT '',
		status TEXT NOT NULL DEFAULT 'ok',
		created_at INTEGER NOT NULL
	) WITHOUT ROWID;

	CREATE INDEX IF NOT EXISTS idx_audit_logs_created ON audit_logs(created_at DESC);
	`
	if _, err := db.Exec(schema); err != nil {
		return nil, err
	}
	_, _ = db.Exec(`UPDATE nodes SET tags = '[]' WHERE tags = '{}' OR tags = ''`)
	_, _ = db.Exec(`ALTER TABLE nodes ADD COLUMN keepalive_enabled INTEGER DEFAULT 0`)
	_, _ = db.Exec(`ALTER TABLE nodes ADD COLUMN keepalive_cpu_percent INTEGER DEFAULT 20`)
	_, _ = db.Exec(`ALTER TABLE compose_stacks ADD COLUMN env_content_encrypted TEXT DEFAULT ''`)
	_, _ = db.Exec(`ALTER TABLE compose_stacks ADD COLUMN deployed_nodes_json TEXT DEFAULT ''`)
	if err := deduplicateLegacyComposeStacks(db); err != nil {
		_ = db.Close()
		return nil, err
	}
	if err := backfillLegacyComposeStackDeployedNodes(db); err != nil {
		_ = db.Close()
		return nil, err
	}
	if _, err := db.Exec(`CREATE UNIQUE INDEX IF NOT EXISTS idx_compose_stacks_name ON compose_stacks(name)`); err != nil {
		_ = db.Close()
		return nil, err
	}
	_, _ = db.Exec(`UPDATE compose_deploy_jobs SET status = 'failed', errors_json = '["interrupted by control plane restart"]', updated_at = ? WHERE status = 'running'`, time.Now().Unix())
	_, _ = db.Exec(`UPDATE compose_stacks SET status = 'failed', updated_at = ? WHERE status = 'deploying'`, time.Now().Unix())
	if _, err := db.Exec(`CREATE UNIQUE INDEX IF NOT EXISTS idx_compose_deploy_jobs_running_name ON compose_deploy_jobs(name) WHERE status = 'running'`); err != nil {
		_ = db.Close()
		return nil, err
	}
	ConfigureEncryptionKeyPath(dbPath)
	if err := InitEncryptionKey(); err != nil {
		_ = db.Close()
		return nil, err
	}
	s := &Store{db: db}
	if err := s.SeedFreeResources(); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) Close() error {
	return s.db.Close()
}

// FreeResource CRUD

func (s *Store) CreateFreeResource(name, category, status string, expiresAt *time.Time, quota, note, link string) (string, error) {
	id, err := uuid.NewV7()
	if err != nil {
		return "", err
	}
	now := time.Now().Unix()
	var expiresAtVal interface{}
	if expiresAt != nil {
		expiresAtVal = expiresAt.Unix()
	}
	_, err = s.db.Exec(
		`INSERT INTO free_resources (id, name, category, status, expires_at, quota, note, link, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		id.String(), name, category, status, expiresAtVal, quota, note, link, now, now,
	)
	if err != nil {
		return "", err
	}
	return id.String(), nil
}

func (s *Store) GetFreeResource(id string) (*FreeResourceRecord, error) {
	row := s.db.QueryRow(`SELECT id, name, category, status, COALESCE(expires_at, 0), COALESCE(quota, ''), COALESCE(note, ''), COALESCE(link, ''), created_at, updated_at FROM free_resources WHERE id = ?`, id)
	var r FreeResourceRecord
	err := row.Scan(&r.ID, &r.Name, &r.Category, &r.Status, &r.ExpiresAt, &r.Quota, &r.Note, &r.Link, &r.CreatedAt, &r.UpdatedAt)
	if err != nil {
		return nil, err
	}
	return &r, nil
}

func (s *Store) ListFreeResources(category, status *string) ([]FreeResourceRecord, error) {
	query := `SELECT id, name, category, status, COALESCE(expires_at, 0), COALESCE(quota, ''), COALESCE(note, ''), COALESCE(link, ''), created_at, updated_at FROM free_resources`
	args := []interface{}{}
	if category != nil {
		query += ` WHERE category = ?`
		args = append(args, *category)
	}
	if status != nil {
		if len(args) > 0 {
			query += ` AND status = ?`
		} else {
			query += ` WHERE status = ?`
		}
		args = append(args, *status)
	}
	query += ` ORDER BY expires_at ASC NULLS LAST`
	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var list []FreeResourceRecord
	for rows.Next() {
		var r FreeResourceRecord
		if err := rows.Scan(&r.ID, &r.Name, &r.Category, &r.Status, &r.ExpiresAt, &r.Quota, &r.Note, &r.Link, &r.CreatedAt, &r.UpdatedAt); err != nil {
			return nil, err
		}
		list = append(list, r)
	}
	return list, nil
}

func (s *Store) UpdateFreeResource(id, name, category, status string, expiresAt *time.Time, quota, note, link string) error {
	now := time.Now().Unix()
	var expiresAtVal interface{}
	if expiresAt != nil {
		expiresAtVal = expiresAt.Unix()
	}
	_, err := s.db.Exec(
		`UPDATE free_resources SET name = ?, category = ?, status = ?, expires_at = ?, quota = ?, note = ?, link = ?, updated_at = ? WHERE id = ?`,
		name, category, status, expiresAtVal, quota, note, link, now, id,
	)
	return err
}

func (s *Store) DeleteFreeResource(id string) error {
	_, err := s.db.Exec(`DELETE FROM free_resources WHERE id = ?`, id)
	return err
}

// CreateBootstrapToken 生成一次性节点注册 Token（基于 UUIDv7）
func (s *Store) CreateBootstrapToken(ttl time.Duration) (string, error) {
	id, err := uuid.NewV7()
	if err != nil {
		return "", err
	}
	token := "boot_" + id.String()
	expires := time.Now().Add(ttl).Unix()
	_, err = s.db.Exec(`INSERT INTO bootstrap_tokens (token, expires_at, used) VALUES (?, ?, 0)`, token, expires)
	return token, err
}

type BootstrapTokenRecord struct {
	Token     string `json:"token"`
	ExpiresAt int64  `json:"expires_at"`
	Used      bool   `json:"used"`
}

func (s *Store) ListBootstrapTokens() ([]BootstrapTokenRecord, error) {
	rows, err := s.db.Query(`SELECT token, expires_at, used FROM bootstrap_tokens ORDER BY expires_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	list := []BootstrapTokenRecord{}
	for rows.Next() {
		var r BootstrapTokenRecord
		var usedInt int
		if err := rows.Scan(&r.Token, &r.ExpiresAt, &usedInt); err != nil {
			return nil, err
		}
		r.Used = usedInt == 1
		list = append(list, r)
	}
	return list, nil
}

func (s *Store) DeleteBootstrapToken(token string) error {
	res, err := s.db.Exec(`DELETE FROM bootstrap_tokens WHERE token = ?`, token)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

func (s *Store) DeleteNode(id string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	res, err := tx.Exec(`DELETE FROM nodes WHERE id = ?`, id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return sql.ErrNoRows
	}
	if _, err := tx.Exec(`DELETE FROM proxy_routes WHERE node_id = ?`, id); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM node_metrics_history WHERE node_id = ?`, id); err != nil {
		return err
	}
	return tx.Commit()
}

// ExchangeBootstrapToken 验证一次性 Token 并签发持久化 UUIDv7 节点身份
func (s *Store) ExchangeBootstrapToken(token, hostname, osName, arch, remoteIP string) (string, string, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return "", "", err
	}
	defer tx.Rollback()

	var expiresAt int64
	var used int
	err = tx.QueryRow(`SELECT expires_at, used FROM bootstrap_tokens WHERE token = ?`, token).Scan(&expiresAt, &used)
	if err != nil {
		return "", "", errors.New("invalid bootstrap token")
	}
	if used == 1 || time.Now().Unix() > expiresAt {
		return "", "", errors.New("bootstrap token expired or already used")
	}

	if _, err := tx.Exec(`UPDATE bootstrap_tokens SET used = 1 WHERE token = ?`, token); err != nil {
		return "", "", err
	}

	nodeUUID, err := uuid.NewV7()
	if err != nil {
		return "", "", err
	}
	nodeID := nodeUUID.String()

	secretBytes := make([]byte, 24)
	_, _ = rand.Read(secretBytes)
	nodeSecret := hex.EncodeToString(secretBytes)

	hashBytes := sha256.Sum256([]byte(nodeSecret))
	secretHash := hex.EncodeToString(hashBytes[:])

	now := time.Now().Unix()
	_, err = tx.Exec(
		`INSERT INTO nodes (id, secret_hash, hostname, os, arch, remote_ip, created_at, last_seen) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		nodeID, secretHash, hostname, osName, arch, remoteIP, now, now,
	)
	if err != nil {
		return "", "", err
	}

	return nodeID, nodeSecret, tx.Commit()
}

func (s *Store) AuthenticateNode(nodeID, secret, remoteIP string) bool {
	var storedHash string
	err := s.db.QueryRow(`SELECT secret_hash FROM nodes WHERE id = ?`, nodeID).Scan(&storedHash)
	if err != nil {
		return false
	}
	hashBytes := sha256.Sum256([]byte(secret))
	computedHash := hex.EncodeToString(hashBytes[:])

	if subtle.ConstantTimeCompare([]byte(storedHash), []byte(computedHash)) != 1 {
		return false
	}
	_, _ = s.db.Exec(`UPDATE nodes SET last_seen = ?, remote_ip = ? WHERE id = ?`, time.Now().Unix(), remoteIP, nodeID)
	return true
}

func (s *Store) ListNodes() ([]NodeRecord, error) {
	rows, err := s.db.Query(`SELECT id, hostname, os, arch, remote_ip, tags, COALESCE(keepalive_enabled, 0), COALESCE(keepalive_cpu_percent, 20), created_at, last_seen FROM nodes ORDER BY id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var list []NodeRecord
	for rows.Next() {
		var n NodeRecord
		var kaEnabled int
		if err := rows.Scan(&n.ID, &n.Hostname, &n.OS, &n.Arch, &n.RemoteIP, &n.Tags, &kaEnabled, &n.KeepaliveCPUPercent, &n.CreatedAt, &n.LastSeen); err != nil {
			return nil, err
		}
		n.KeepaliveEnabled = kaEnabled == 1
		list = append(list, n)
	}
	return list, nil
}

func clampKeepaliveCPU(v int) int {
	if v <= 0 {
		return 20
	}
	if v > 95 {
		return 95
	}
	return v
}

func (s *Store) GetNodeKeepalive(nodeID string) (bool, int, error) {
	var enabledInt, cpuPct int
	err := s.db.QueryRow(`SELECT COALESCE(keepalive_enabled, 0), COALESCE(keepalive_cpu_percent, 20) FROM nodes WHERE id = ?`, nodeID).Scan(&enabledInt, &cpuPct)
	if err != nil {
		return false, 0, err
	}
	return enabledInt == 1, clampKeepaliveCPU(cpuPct), nil
}

func (s *Store) UpdateNodeKeepalive(nodeID string, enabled bool, targetCPU int) error {
	var res sql.Result
	var err error
	if enabled {
		targetCPU = clampKeepaliveCPU(targetCPU)
		res, err = s.db.Exec(`UPDATE nodes SET keepalive_enabled = 1, keepalive_cpu_percent = ? WHERE id = ?`, targetCPU, nodeID)
	} else {
		// Preserve previously configured target CPU percentage when disabling keepalive.
		res, err = s.db.Exec(`UPDATE nodes SET keepalive_enabled = 0 WHERE id = ?`, nodeID)
	}
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// DNS Provider CRUD

func (s *Store) CreateDNSProvider(name, providerType, credentialsJSON string) (string, error) {
	id, err := uuid.NewV7()
	if err != nil {
		return "", err
	}
	now := time.Now().Unix()
	// Encrypt credentials before storing
	encryptedCreds, err := EncryptCredentials(credentialsJSON)
	if err != nil {
		return "", err
	}
	_, err = s.db.Exec(
		`INSERT INTO dns_providers (id, name, provider_type, credentials_json, created_at) VALUES (?, ?, ?, ?, ?)`,
		id.String(), name, providerType, encryptedCreds, now,
	)
	if err != nil {
		return "", err
	}
	return id.String(), nil
}

func (s *Store) GetDNSProvider(id string) (*DNSProviderRecord, error) {
	row := s.db.QueryRow(`SELECT id, name, provider_type, credentials_json, created_at FROM dns_providers WHERE id = ?`, id)
	var r DNSProviderRecord
	err := row.Scan(&r.ID, &r.Name, &r.ProviderType, &r.CredentialsJSON, &r.CreatedAt)
	if err != nil {
		return nil, err
	}
	decryptedCreds, err := DecryptCredentials(r.CredentialsJSON)
	if err != nil {
		return nil, fmt.Errorf("decrypt DNS provider %s credentials: %w", r.ID, err)
	}
	r.CredentialsJSON = decryptedCreds
	return &r, nil
}

func (s *Store) ListDNSProviders() ([]DNSProviderRecord, error) {
	rows, err := s.db.Query(`SELECT id, name, provider_type, credentials_json, created_at FROM dns_providers ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var list []DNSProviderRecord
	for rows.Next() {
		var r DNSProviderRecord
		if err := rows.Scan(&r.ID, &r.Name, &r.ProviderType, &r.CredentialsJSON, &r.CreatedAt); err != nil {
			return nil, err
		}
		decryptedCreds, err := DecryptCredentials(r.CredentialsJSON)
		if err != nil {
			log.Printf("[ERROR] Failed to decrypt DNS provider %s credentials (check FLEET_ENCRYPTION_KEY): %v", r.ID, err)
			r.CredentialsJSON = ""
		} else {
			r.CredentialsJSON = decryptedCreds
		}
		list = append(list, r)
	}
	return list, nil
}

func (s *Store) UpdateDNSProvider(id, name, providerType, credentialsJSON string) error {
	encryptedCreds, err := EncryptCredentials(credentialsJSON)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(
		`UPDATE dns_providers SET name = ?, provider_type = ?, credentials_json = ? WHERE id = ?`,
		name, providerType, encryptedCreds, id,
	)
	return err
}

func (s *Store) DeleteDNSProvider(id string) error {
	_, err := s.db.Exec(`DELETE FROM dns_providers WHERE id = ?`, id)
	return err
}

// Certificate CRUD

func (s *Store) CreateCertificate(domain, dnsProviderID, acmeEnv, certPEM, keyPEM string) (string, error) {
	id, err := uuid.NewV7()
	if err != nil {
		return "", err
	}

	// Parse x509 certificate to get real expiration time
	block, _ := pem.Decode([]byte(certPEM))
	if block == nil {
		return "", fmt.Errorf("failed to decode PEM certificate")
	}

	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return "", fmt.Errorf("failed to parse certificate: %w", err)
	}

	encryptedKey, err := EncryptCredentials(keyPEM)
	if err != nil {
		return "", fmt.Errorf("encrypt certificate key: %w", err)
	}

	expiresAt := cert.NotAfter.Unix()
	now := time.Now().Unix()
	_, err = s.db.Exec(
		`INSERT INTO certificates (id, domain, dns_provider_id, acme_env, cert_pem, key_pem, expires_at, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		id.String(), domain, dnsProviderID, acmeEnv, certPEM, encryptedKey, expiresAt, now,
	)
	if err != nil {
		return "", err
	}
	return id.String(), nil
}

func (s *Store) GetCertificate(id string) (*CertificateRecord, error) {
	row := s.db.QueryRow(`SELECT id, domain, dns_provider_id, acme_env, cert_pem, key_pem, expires_at, created_at FROM certificates WHERE id = ?`, id)
	var r CertificateRecord
	err := row.Scan(&r.ID, &r.Domain, &r.DNSProviderID, &r.ACMEEnv, &r.CertPEM, &r.KeyPEM, &r.ExpiresAt, &r.CreatedAt)
	if err != nil {
		return nil, err
	}
	decKey, err := DecryptCredentials(r.KeyPEM)
	if err != nil {
		return nil, fmt.Errorf("decrypt certificate %s key: %w", r.ID, err)
	}
	r.KeyPEM = decKey
	return &r, nil
}

func (s *Store) ListCertificates() ([]CertificateRecord, error) {
	rows, err := s.db.Query(`SELECT id, domain, dns_provider_id, acme_env, cert_pem, key_pem, expires_at, created_at FROM certificates ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var list []CertificateRecord
	for rows.Next() {
		var r CertificateRecord
		if err := rows.Scan(&r.ID, &r.Domain, &r.DNSProviderID, &r.ACMEEnv, &r.CertPEM, &r.KeyPEM, &r.ExpiresAt, &r.CreatedAt); err != nil {
			return nil, err
		}
		decKey, err := DecryptCredentials(r.KeyPEM)
		if err != nil {
			log.Printf("[ERROR] Failed to decrypt certificate %s key (check FLEET_ENCRYPTION_KEY): %v", r.ID, err)
			r.KeyPEM = ""
		} else {
			r.KeyPEM = decKey
		}
		list = append(list, r)
	}
	return list, nil
}

// ListExpiringCertificates returns certificates expiring within the given threshold
func (s *Store) ListExpiringCertificates(threshold time.Duration) ([]CertificateRecord, error) {
	cutoff := time.Now().Add(threshold).Unix()
	rows, err := s.db.Query(
		`SELECT id, domain, dns_provider_id, acme_env, cert_pem, key_pem, expires_at, created_at FROM certificates WHERE expires_at < ? ORDER BY expires_at ASC`, cutoff,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var list []CertificateRecord
	for rows.Next() {
		var r CertificateRecord
		if err := rows.Scan(&r.ID, &r.Domain, &r.DNSProviderID, &r.ACMEEnv, &r.CertPEM, &r.KeyPEM, &r.ExpiresAt, &r.CreatedAt); err != nil {
			return nil, err
		}
		decKey, err := DecryptCredentials(r.KeyPEM)
		if err != nil {
			log.Printf("[WARN] Expiring certificate %s (%s) key could not be decrypted; returning with empty key for fresh ACME renewal: %v", r.ID, r.Domain, err)
			r.KeyPEM = ""
		} else {
			r.KeyPEM = decKey
		}
		list = append(list, r)
	}
	return list, nil
}

func (s *Store) UpdateCertificate(id, domain, dnsProviderID, acmeEnv, certPEM, keyPEM string) error {
	// Parse x509 certificate to get real expiration time
	block, _ := pem.Decode([]byte(certPEM))
	if block == nil {
		return fmt.Errorf("failed to decode PEM certificate")
	}

	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return fmt.Errorf("failed to parse certificate: %w", err)
	}

	encryptedKey, err := EncryptCredentials(keyPEM)
	if err != nil {
		return fmt.Errorf("encrypt certificate key: %w", err)
	}

	expiresAt := cert.NotAfter.Unix()

	_, err = s.db.Exec(
		`UPDATE certificates SET domain = ?, dns_provider_id = ?, acme_env = ?, cert_pem = ?, key_pem = ?, expires_at = ? WHERE id = ?`,
		domain, dnsProviderID, acmeEnv, certPEM, encryptedKey, expiresAt, id,
	)
	return err
}

func (s *Store) DeleteCertificate(id string) error {
	_, err := s.db.Exec(`DELETE FROM certificates WHERE id = ?`, id)
	return err
}

// Proxy Route CRUD

func (s *Store) CreateProxyRoute(nodeID, domain, upstream string, certID *string) (string, error) {
	id, err := uuid.NewV7()
	if err != nil {
		return "", err
	}
	now := time.Now().Unix()
	var certIDVal interface{}
	if certID != nil {
		certIDVal = *certID
	}
	_, err = s.db.Exec(
		`INSERT INTO proxy_routes (id, node_id, domain, upstream, cert_id, sync_status, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		id.String(), nodeID, domain, upstream, certIDVal, "pending", now,
	)
	if err != nil {
		return "", err
	}
	return id.String(), nil
}

func (s *Store) GetProxyRoute(id string) (*ProxyRouteRecord, error) {
	row := s.db.QueryRow(`SELECT id, node_id, domain, upstream, COALESCE(cert_id, ''), COALESCE(sync_status, 'pending'), updated_at FROM proxy_routes WHERE id = ?`, id)
	var r ProxyRouteRecord
	err := row.Scan(&r.ID, &r.NodeID, &r.Domain, &r.Upstream, &r.CertID, &r.SyncStatus, &r.UpdatedAt)
	if err != nil {
		return nil, err
	}
	return &r, nil
}

func (s *Store) ListProxyRoutes() ([]ProxyRouteRecord, error) {
	rows, err := s.db.Query(`SELECT id, node_id, domain, upstream, COALESCE(cert_id, ''), COALESCE(sync_status, 'pending'), updated_at FROM proxy_routes ORDER BY updated_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var list []ProxyRouteRecord
	for rows.Next() {
		var r ProxyRouteRecord
		if err := rows.Scan(&r.ID, &r.NodeID, &r.Domain, &r.Upstream, &r.CertID, &r.SyncStatus, &r.UpdatedAt); err != nil {
			return nil, err
		}
		list = append(list, r)
	}
	return list, nil
}

func (s *Store) UpdateProxyRoute(id, nodeID, domain, upstream, syncStatus string, certID *string) error {
	_, err := s.db.Exec(
		`UPDATE proxy_routes SET node_id = ?, domain = ?, upstream = ?, sync_status = ?,
		 cert_id = CASE WHEN ? IS NOT NULL THEN ? ELSE cert_id END,
		 updated_at = ? WHERE id = ?`,
		nodeID, domain, upstream, syncStatus, certID, certID, time.Now().Unix(), id,
	)
	return err
}

func (s *Store) DeleteProxyRoute(id string) error {
	_, err := s.db.Exec(`DELETE FROM proxy_routes WHERE id = ?`, id)
	return err
}

// Node Tags Update

func (s *Store) UpdateNodeTags(nodeID string, tags string) error {
	_, err := s.db.Exec(`UPDATE nodes SET tags = ? WHERE id = ?`, tags, nodeID)
	return err
}

// Compose Stack CRUD

func (s *Store) CreateComposeStack(name, targetTag, yamlContent string) (string, error) {
	id, err := uuid.NewV7()
	if err != nil {
		return "", err
	}
	now := time.Now().Unix()
	_, err = s.db.Exec(
		`INSERT INTO compose_stacks (id, name, target_tag, yaml_content, deployed_nodes_json, status, updated_at) VALUES (?, ?, ?, ?, '[]', ?, ?)`,
		id.String(), name, targetTag, yamlContent, "pending", now,
	)
	if err != nil {
		return "", err
	}
	return id.String(), nil
}

func (s *Store) GetComposeStack(id string) (*ComposeStackRecord, error) {
	row := s.db.QueryRow(`SELECT id, name, COALESCE(target_tag, ''), COALESCE(yaml_content, ''), COALESCE(status, 'pending'), updated_at FROM compose_stacks WHERE id = ?`, id)
	var r ComposeStackRecord
	err := row.Scan(&r.ID, &r.Name, &r.TargetTag, &r.YAMLContent, &r.Status, &r.UpdatedAt)
	if err != nil {
		return nil, err
	}
	return &r, nil
}

func (s *Store) ListComposeStacks() ([]ComposeStackRecord, error) {
	rows, err := s.db.Query(`SELECT id, name, COALESCE(target_tag, ''), COALESCE(yaml_content, ''), COALESCE(env_content_encrypted, ''), COALESCE(deployed_nodes_json, '[]'), COALESCE(status, 'pending'), updated_at FROM compose_stacks ORDER BY updated_at DESC`)
	if err != nil {
		return nil, err
	}

	var list []ComposeStackRecord
	for rows.Next() {
		var r ComposeStackRecord
		var encEnv, deployedJSON string
		if err := rows.Scan(&r.ID, &r.Name, &r.TargetTag, &r.YAMLContent, &encEnv, &deployedJSON, &r.Status, &r.UpdatedAt); err != nil {
			_ = rows.Close()
			return nil, err
		}
		if encEnv != "" {
			r.HasEnv = true
			if dec, decErr := DecryptCredentials(encEnv); decErr == nil {
				r.EnvKeys = ExtractEnvKeys(dec)
			}
		}
		_ = json.Unmarshal([]byte(deployedJSON), &r.DeployedNodes)
		list = append(list, r)
	}
	// Must close rows before issuing follow-up queries because MaxOpenConns is 1.
	_ = rows.Close()

	for i := range list {
		var jobID, errsJSON string
		var completed, total int
		err := s.db.QueryRow(
			`SELECT id, completed_nodes, total_nodes, COALESCE(errors_json, '[]') FROM compose_deploy_jobs WHERE stack_id = ? ORDER BY created_at DESC LIMIT 1`,
			list[i].ID,
		).Scan(&jobID, &completed, &total, &errsJSON)
		if err == nil {
			list[i].LastJobID = jobID
			list[i].LastJobCompleted = completed
			list[i].LastJobTotal = total
			var errs []string
			if _ = json.Unmarshal([]byte(errsJSON), &errs); len(errs) > 0 {
				list[i].LastJobErrors = errs
			}
		}
	}
	return list, nil
}

func (s *Store) HasRunningComposeJobByName(name string) (bool, error) {
	var count int
	err := s.db.QueryRow(`SELECT COUNT(1) FROM compose_deploy_jobs WHERE name = ? AND status = 'running'`, name).Scan(&count)
	return count > 0, err
}

func (s *Store) UpdateComposeStackStatus(id string, status string) error {
	_, err := s.db.Exec(`UPDATE compose_stacks SET status = ?, updated_at = ? WHERE id = ?`, status, time.Now().Unix(), id)
	return err
}

func (s *Store) DeleteComposeStack(id string) error {
	_, err := s.db.Exec(`DELETE FROM compose_stacks WHERE id = ?`, id)
	return err
}

func (s *Store) CreateComposeDeployJob(stackID, name, targetTag string, totalNodes int) (string, error) {
	id, err := uuid.NewV7()
	if err != nil {
		return "", err
	}
	now := time.Now().Unix()
	_, err = s.db.Exec(
		`INSERT INTO compose_deploy_jobs (id, stack_id, name, target_tag, status, total_nodes, completed_nodes, deployed_nodes_json, errors_json, created_at, updated_at) VALUES (?, ?, ?, ?, 'running', ?, 0, '[]', '[]', ?, ?)`,
		id.String(), stackID, name, targetTag, totalNodes, now, now,
	)
	if err != nil {
		return "", err
	}
	return id.String(), nil
}

func (s *Store) UpdateComposeDeployJob(jobID, status string, completedNodes int, deployedNodes, deployErrors []string) error {
	if deployedNodes == nil {
		deployedNodes = []string{}
	}
	if deployErrors == nil {
		deployErrors = []string{}
	}
	nodesJSON, _ := json.Marshal(deployedNodes)
	errsJSON, _ := json.Marshal(deployErrors)
	_, err := s.db.Exec(
		`UPDATE compose_deploy_jobs SET status = ?, completed_nodes = ?, deployed_nodes_json = ?, errors_json = ?, updated_at = ? WHERE id = ? AND status = 'running'`,
		status, completedNodes, string(nodesJSON), string(errsJSON), time.Now().Unix(), jobID,
	)
	return err
}

// CancelComposeDeployJob atomically transitions a running job to canceled.
// Returns canceled=false if the job already transitioned out of 'running'.
func (s *Store) CancelComposeDeployJob(jobID string, completedNodes int, deployedNodes, deployErrors []string) (bool, error) {
	if deployedNodes == nil {
		deployedNodes = []string{}
	}
	if deployErrors == nil {
		deployErrors = []string{}
	}
	nodesJSON, _ := json.Marshal(deployedNodes)
	errsJSON, _ := json.Marshal(deployErrors)
	res, err := s.db.Exec(
		`UPDATE compose_deploy_jobs SET status = 'canceled', completed_nodes = ?, deployed_nodes_json = ?, errors_json = ?, updated_at = ? WHERE id = ? AND status = 'running'`,
		completedNodes, string(nodesJSON), string(errsJSON), time.Now().Unix(), jobID,
	)
	if err != nil {
		return false, err
	}
	aff, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return aff > 0, nil
}

func (s *Store) GetComposeDeployJob(jobID string) (*ComposeDeployJobRecord, error) {
	row := s.db.QueryRow(`SELECT id, stack_id, name, COALESCE(target_tag, ''), status, total_nodes, completed_nodes, COALESCE(deployed_nodes_json, '[]'), COALESCE(errors_json, '[]'), created_at, updated_at FROM compose_deploy_jobs WHERE id = ?`, jobID)
	var r ComposeDeployJobRecord
	var nodesJSON, errsJSON string
	if err := row.Scan(&r.ID, &r.StackID, &r.Name, &r.TargetTag, &r.Status, &r.TotalNodes, &r.CompletedNodes, &nodesJSON, &errsJSON, &r.CreatedAt, &r.UpdatedAt); err != nil {
		return nil, err
	}
	r.DeployedNodes = []string{}
	r.Errors = []string{}
	_ = json.Unmarshal([]byte(nodesJSON), &r.DeployedNodes)
	_ = json.Unmarshal([]byte(errsJSON), &r.Errors)
	return &r, nil
}

func (s *Store) UpdateProxyRouteSyncStatusByNode(nodeID, syncStatus string) error {
	_, err := s.db.Exec(
		`UPDATE proxy_routes SET sync_status = ?, updated_at = ? WHERE node_id = ?`,
		syncStatus, time.Now().Unix(), nodeID,
	)
	return err
}

func (s *Store) TouchNodeLastSeen(nodeID string) error {
	_, err := s.db.Exec(`UPDATE nodes SET last_seen = ? WHERE id = ?`, time.Now().Unix(), nodeID)
	return err
}

// RecordNodeMetricsSample inserts a UUIDv7 time-series sample into node_metrics_history.
func (s *Store) RecordNodeMetricsSample(nodeID string, cpuPct, memPct float64, memUsedMB, netRxBps, netTxBps uint64, cpuTempC float64, ts int64) error {
	id, err := uuid.NewV7()
	if err != nil {
		return err
	}
	if ts <= 0 {
		ts = time.Now().Unix()
	}
	_, err = s.db.Exec(
		`INSERT INTO node_metrics_history (id, node_id, cpu_percent, mem_percent, mem_used_mb, net_rx_bps, net_tx_bps, cpu_temp_c, timestamp) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		id.String(), nodeID, cpuPct, memPct, memUsedMB, netRxBps, netTxBps, cpuTempC, ts,
	)
	return err
}

// PruneMetricsHistoryBefore removes samples older than cutoffUnix (e.g. 24h rolling window).
func (s *Store) PruneMetricsHistoryBefore(cutoffUnix int64) error {
	_, err := s.db.Exec(`DELETE FROM node_metrics_history WHERE timestamp < ?`, cutoffUnix)
	return err
}

// GetNodeMetricsHistory returns time-ordered samples for nodeID since sinceUnix, downsampling evenly if len > maxPoints.
func (s *Store) GetNodeMetricsHistory(nodeID string, sinceUnix int64, maxPoints int) ([]MetricsHistoryPoint, error) {
	if maxPoints <= 0 {
		maxPoints = 48
	}
	rows, err := s.db.Query(
		`SELECT cpu_percent, mem_percent, mem_used_mb, net_rx_bps, net_tx_bps, cpu_temp_c, timestamp
		 FROM node_metrics_history
		 WHERE node_id = ? AND timestamp >= ?
		 ORDER BY timestamp ASC`,
		nodeID, sinceUnix,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var raw []MetricsHistoryPoint
	for rows.Next() {
		var pt MetricsHistoryPoint
		if err := rows.Scan(&pt.CPUPercent, &pt.MemPercent, &pt.MemUsedMB, &pt.NetRxBps, &pt.NetTxBps, &pt.CPUTempC, &pt.Timestamp); err != nil {
			return nil, err
		}
		raw = append(raw, pt)
	}
	if len(raw) <= maxPoints {
		return raw, nil
	}

	out := make([]MetricsHistoryPoint, 0, maxPoints)
	bucketSize := float64(len(raw)) / float64(maxPoints)
	for i := 0; i < maxPoints; i++ {
		start := int(float64(i) * bucketSize)
		end := int(float64(i+1) * bucketSize)
		if end <= start {
			end = start + 1
		}
		if end > len(raw) {
			end = len(raw)
		}
		slice := raw[start:end]
		var sumCPU, sumMem, maxTemp float64
		var sumMemMB, sumRx, sumTx uint64
		for _, p := range slice {
			sumCPU += p.CPUPercent
			sumMem += p.MemPercent
			sumMemMB += p.MemUsedMB
			sumRx += p.NetRxBps
			sumTx += p.NetTxBps
			if p.CPUTempC > maxTemp {
				maxTemp = p.CPUTempC
			}
		}
		n := float64(len(slice))
		un := uint64(len(slice))
		out = append(out, MetricsHistoryPoint{
			CPUPercent: sumCPU / n,
			MemPercent: sumMem / n,
			MemUsedMB:  sumMemMB / un,
			NetRxBps:   sumRx / un,
			NetTxBps:   sumTx / un,
			CPUTempC:   maxTemp,
			Timestamp:  slice[len(slice)-1].Timestamp,
		})
	}
	return out, nil
}

// SavePVEConfig stores or updates the default Proxmox VE connection config with AES-256-GCM encrypted API token.
func (s *Store) SavePVEConfig(name, apiURL, apiToken string, insecureTLS bool) error {
	existing, _ := s.GetPVEConfig()
	tokenToStore := apiToken
	if (tokenToStore == "" || strings.Contains(tokenToStore, "...")) && existing != nil {
		tokenToStore = existing.APIToken
	}
	encToken, err := EncryptCredentials(tokenToStore)
	if err != nil {
		return err
	}
	insecInt := 0
	if insecureTLS {
		insecInt = 1
	}
	now := time.Now().Unix()

	if existing != nil {
		_, err = s.db.Exec(
			`UPDATE pve_configs SET name = ?, api_url = ?, encrypted_token = ?, insecure_tls = ?, updated_at = ? WHERE id = ?`,
			name, apiURL, encToken, insecInt, now, existing.ID,
		)
		return err
	}

	id, err := uuid.NewV7()
	if err != nil {
		return err
	}
	_, err = s.db.Exec(
		`INSERT INTO pve_configs (id, name, api_url, encrypted_token, insecure_tls, updated_at) VALUES (?, ?, ?, ?, ?, ?)`,
		id.String(), name, apiURL, encToken, insecInt, now,
	)
	return err
}

func (s *Store) GetPVEConfig() (*PVEConfigRecord, error) {
	row := s.db.QueryRow(`SELECT id, name, api_url, encrypted_token, insecure_tls, updated_at FROM pve_configs ORDER BY updated_at DESC LIMIT 1`)
	var r PVEConfigRecord
	var enc string
	var insecInt int
	if err := row.Scan(&r.ID, &r.Name, &r.APIURL, &enc, &insecInt, &r.UpdatedAt); err != nil {
		return nil, err
	}
	dec, err := DecryptCredentials(enc)
	if err != nil {
		return nil, fmt.Errorf("decrypt PVE token: %w", err)
	}
	r.APIToken = dec
	r.InsecureTLS = insecInt != 0
	return &r, nil
}

// CreateHotBackup writes a consistent, compacted SQLite snapshot to destPath using VACUUM INTO (borrowed from 1Panel backup flow).
func (s *Store) CreateHotBackup(destPath string) error {
	_, err := s.db.Exec(`VACUUM INTO ?`, destPath)
	return err
}

// SaveNotionConfig stores or updates the Notion Database ID and AES-256-GCM encrypted API Key.
func (s *Store) SaveNotionConfig(databaseID, apiKey string) error {
	existing, _ := s.GetNotionConfig()
	dbIDToStore := strings.TrimSpace(databaseID)
	if dbIDToStore == "" && existing != nil {
		dbIDToStore = existing.DatabaseID
	}
	keyToStore := strings.TrimSpace(apiKey)
	if (keyToStore == "" || strings.Contains(keyToStore, "...")) && existing != nil {
		keyToStore = existing.APIKey
	}
	encKey, err := EncryptCredentials(keyToStore)
	if err != nil {
		return err
	}
	now := time.Now().Unix()

	if existing != nil {
		_, err = s.db.Exec(
			`UPDATE notion_configs SET database_id = ?, encrypted_api_key = ?, updated_at = ? WHERE id = ?`,
			dbIDToStore, encKey, now, existing.ID,
		)
		return err
	}

	id, err := uuid.NewV7()
	if err != nil {
		return err
	}
	_, err = s.db.Exec(
		`INSERT INTO notion_configs (id, database_id, encrypted_api_key, updated_at) VALUES (?, ?, ?, ?)`,
		id.String(), dbIDToStore, encKey, now,
	)
	return err
}

func (s *Store) GetNotionConfig() (*NotionConfigRecord, error) {
	row := s.db.QueryRow(`SELECT id, database_id, encrypted_api_key, updated_at FROM notion_configs ORDER BY updated_at DESC LIMIT 1`)
	var r NotionConfigRecord
	var enc string
	if err := row.Scan(&r.ID, &r.DatabaseID, &enc, &r.UpdatedAt); err != nil {
		return nil, err
	}
	dec, err := DecryptCredentials(enc)
	if err != nil {
		return nil, fmt.Errorf("decrypt Notion API key: %w", err)
	}
	r.APIKey = dec
	return &r, nil
}

// UpsertFreeResourceByName updates an existing free resource matching name (case-insensitive) or inserts a new UUIDv7 record.
func (s *Store) UpsertFreeResourceByName(name, category, status string, expiresAt *time.Time, quota, note, link string) (string, string, error) {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" {
		return "", "", errors.New("empty resource name")
	}
	var existingID string
	err := s.db.QueryRow(`SELECT id FROM free_resources WHERE LOWER(name) = LOWER(?) LIMIT 1`, trimmed).Scan(&existingID)
	if err == nil && existingID != "" {
		if uErr := s.UpdateFreeResource(existingID, trimmed, category, status, expiresAt, quota, note, link); uErr != nil {
			return "", "", uErr
		}
		return existingID, "updated", nil
	}
	newID, cErr := s.CreateFreeResource(trimmed, category, status, expiresAt, quota, note, link)
	if cErr != nil {
		return "", "", cErr
	}
	return newID, "created", nil
}
