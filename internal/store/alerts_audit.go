package store

import (
	"database/sql"
	"errors"
	"log"
	"strings"
	"time"

	"github.com/google/uuid"
)

type AlertChannelRecord struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Type       string `json:"type"` // webhook, telegram, discord
	ConfigJSON string `json:"config_json,omitempty"`
	Enabled    bool   `json:"enabled"`
	CreatedAt  int64  `json:"created_at"`
	UpdatedAt  int64  `json:"updated_at"`
}

type AlertRuleRecord struct {
	ID          string  `json:"id"`
	Name        string  `json:"name"`
	Metric      string  `json:"metric"` // node_offline, cpu_percent, mem_percent, disk_percent, cert_expiry_days, resource_expiry_days
	Threshold   float64 `json:"threshold"`
	DurationSec int     `json:"duration_sec"`
	CooldownSec int     `json:"cooldown_sec"`
	NodeID      string  `json:"node_id"` // empty = all nodes
	Enabled     bool    `json:"enabled"`
	CreatedAt   int64   `json:"created_at"`
	UpdatedAt   int64   `json:"updated_at"`
}

type AlertEventRecord struct {
	ID          string  `json:"id"`
	RuleID      string  `json:"rule_id"`
	TargetID    string  `json:"target_id"`
	TargetName  string  `json:"target_name"`
	Metric      string  `json:"metric"`
	Severity    string  `json:"severity"` // warning, critical, resolved
	Message     string  `json:"message"`
	Value       float64 `json:"value"`
	Notified    bool    `json:"notified"`
	NotifyError string  `json:"notify_error,omitempty"`
	CreatedAt   int64   `json:"created_at"`
}

type AuditLogRecord struct {
	ID         string `json:"id"`
	Action     string `json:"action"`
	ActorIP    string `json:"actor_ip"`
	TargetID   string `json:"target_id,omitempty"`
	TargetName string `json:"target_name,omitempty"`
	Detail     string `json:"detail,omitempty"`
	Status     string `json:"status"` // ok, error, rejected
	CreatedAt  int64  `json:"created_at"`
}

func (s *Store) CreateAlertChannel(name, channelType, configJSON string, enabled bool) (string, error) {
	id, err := uuid.NewV7()
	if err != nil {
		return "", err
	}
	encrypted, err := EncryptCredentials(configJSON)
	if err != nil {
		return "", err
	}
	now := time.Now().Unix()
	en := 0
	if enabled {
		en = 1
	}
	_, err = s.db.Exec(
		`INSERT INTO alert_channels (id, name, type, config_json, enabled, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		id.String(), strings.TrimSpace(name), strings.TrimSpace(channelType), encrypted, en, now, now,
	)
	if err != nil {
		return "", err
	}
	return id.String(), nil
}

func (s *Store) ListAlertChannels() ([]AlertChannelRecord, error) {
	rows, err := s.db.Query(`SELECT id, name, type, config_json, enabled, created_at, updated_at FROM alert_channels ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []AlertChannelRecord
	for rows.Next() {
		var r AlertChannelRecord
		var encCfg string
		var en int
		if err := rows.Scan(&r.ID, &r.Name, &r.Type, &encCfg, &en, &r.CreatedAt, &r.UpdatedAt); err != nil {
			return nil, err
		}
		r.Enabled = en != 0
		dec, err := DecryptCredentials(encCfg)
		if err != nil {
			log.Printf("[WARN] Skipping unreadable alert channel %s (%s): %v", r.ID, r.Name, err)
			continue
		}
		r.ConfigJSON = dec
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) GetAlertChannel(id string) (*AlertChannelRecord, error) {
	row := s.db.QueryRow(`SELECT id, name, type, config_json, enabled, created_at, updated_at FROM alert_channels WHERE id = ?`, id)
	var r AlertChannelRecord
	var encCfg string
	var en int
	if err := row.Scan(&r.ID, &r.Name, &r.Type, &encCfg, &en, &r.CreatedAt, &r.UpdatedAt); err != nil {
		return nil, err
	}
	r.Enabled = en != 0
	dec, err := DecryptCredentials(encCfg)
	if err != nil {
		return nil, err
	}
	r.ConfigJSON = dec
	return &r, nil
}

func (s *Store) DeleteAlertChannel(id string) error {
	res, err := s.db.Exec(`DELETE FROM alert_channels WHERE id = ?`, id)
	if err != nil {
		return err
	}
	aff, _ := res.RowsAffected()
	if aff == 0 {
		return sql.ErrNoRows
	}
	return nil
}

func (s *Store) CreateAlertRule(name, metric string, threshold float64, durationSec, cooldownSec int, nodeID string, enabled bool) (string, error) {
	id, err := uuid.NewV7()
	if err != nil {
		return "", err
	}
	if durationSec < 0 {
		durationSec = 0
	}
	if cooldownSec <= 0 {
		cooldownSec = 1800
	}
	now := time.Now().Unix()
	en := 0
	if enabled {
		en = 1
	}
	_, err = s.db.Exec(
		`INSERT INTO alert_rules (id, name, metric, threshold, duration_sec, cooldown_sec, node_id, enabled, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		id.String(), strings.TrimSpace(name), strings.TrimSpace(metric), threshold, durationSec, cooldownSec, strings.TrimSpace(nodeID), en, now, now,
	)
	if err != nil {
		return "", err
	}
	return id.String(), nil
}

func (s *Store) ListAlertRules() ([]AlertRuleRecord, error) {
	rows, err := s.db.Query(`SELECT id, name, metric, threshold, duration_sec, cooldown_sec, COALESCE(node_id, ''), enabled, created_at, updated_at FROM alert_rules ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []AlertRuleRecord
	for rows.Next() {
		var r AlertRuleRecord
		var en int
		if err := rows.Scan(&r.ID, &r.Name, &r.Metric, &r.Threshold, &r.DurationSec, &r.CooldownSec, &r.NodeID, &en, &r.CreatedAt, &r.UpdatedAt); err != nil {
			return nil, err
		}
		r.Enabled = en != 0
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) DeleteAlertRule(id string) error {
	res, err := s.db.Exec(`DELETE FROM alert_rules WHERE id = ?`, id)
	if err != nil {
		return err
	}
	aff, _ := res.RowsAffected()
	if aff == 0 {
		return sql.ErrNoRows
	}
	return nil
}

func (s *Store) RecordAlertEvent(ev AlertEventRecord) (string, error) {
	if ev.ID == "" {
		id, err := uuid.NewV7()
		if err != nil {
			return "", err
		}
		ev.ID = id.String()
	}
	if ev.CreatedAt == 0 {
		ev.CreatedAt = time.Now().Unix()
	}
	notified := 0
	if ev.Notified {
		notified = 1
	}
	_, err := s.db.Exec(
		`INSERT INTO alert_events (id, rule_id, target_id, target_name, metric, severity, message, value, notified, notify_error, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		ev.ID, ev.RuleID, ev.TargetID, ev.TargetName, ev.Metric, ev.Severity, ev.Message, ev.Value, notified, ev.NotifyError, ev.CreatedAt,
	)
	if err != nil {
		return "", err
	}
	// Keep table bounded to latest 1000 events
	_, _ = s.db.Exec(`DELETE FROM alert_events WHERE id NOT IN (SELECT id FROM alert_events ORDER BY created_at DESC LIMIT 1000)`)
	return ev.ID, nil
}

func (s *Store) LastAlertEventTime(ruleID, targetID string) (int64, error) {
	var ts int64
	err := s.db.QueryRow(
		`SELECT created_at FROM alert_events WHERE rule_id = ? AND target_id = ? ORDER BY created_at DESC LIMIT 1`,
		ruleID, targetID,
	).Scan(&ts)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	return ts, err
}

func (s *Store) ListAlertEvents(limit int) ([]AlertEventRecord, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := s.db.Query(
		`SELECT id, rule_id, target_id, target_name, metric, severity, message, value, notified, COALESCE(notify_error, ''), created_at FROM alert_events ORDER BY created_at DESC LIMIT ?`,
		limit,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []AlertEventRecord
	for rows.Next() {
		var r AlertEventRecord
		var notified int
		if err := rows.Scan(&r.ID, &r.RuleID, &r.TargetID, &r.TargetName, &r.Metric, &r.Severity, &r.Message, &r.Value, &notified, &r.NotifyError, &r.CreatedAt); err != nil {
			return nil, err
		}
		r.Notified = notified != 0
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) RecordAuditLog(action, actorIP, targetID, targetName, detail, status string) error {
	id, err := uuid.NewV7()
	if err != nil {
		return err
	}
	if len(detail) > 512 {
		detail = detail[:512] + "..."
	}
	if status == "" {
		status = "ok"
	}
	_, err = s.db.Exec(
		`INSERT INTO audit_logs (id, action, actor_ip, target_id, target_name, detail, status, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		id.String(), action, actorIP, targetID, targetName, detail, status, time.Now().Unix(),
	)
	if err != nil {
		return err
	}
	// Keep table bounded to latest 2000 audit entries
	_, _ = s.db.Exec(`DELETE FROM audit_logs WHERE id NOT IN (SELECT id FROM audit_logs ORDER BY created_at DESC LIMIT 2000)`)
	return nil
}

func (s *Store) ListAuditLogs(limit int) ([]AuditLogRecord, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := s.db.Query(
		`SELECT id, action, actor_ip, COALESCE(target_id, ''), COALESCE(target_name, ''), COALESCE(detail, ''), status, created_at FROM audit_logs ORDER BY created_at DESC LIMIT ?`,
		limit,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []AuditLogRecord
	for rows.Next() {
		var r AuditLogRecord
		if err := rows.Scan(&r.ID, &r.Action, &r.ActorIP, &r.TargetID, &r.TargetName, &r.Detail, &r.Status, &r.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}
