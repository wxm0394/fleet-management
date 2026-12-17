package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"fleet-panel/internal/alerts"
	"fleet-panel/internal/store"
	"fleet-panel/pkg/protocol"
)

const (
	defaultMaxPTYPerNode = 4
	defaultMaxPTYGlobal  = 16
)

var validAlertMetrics = map[string]bool{
	"node_offline":         true,
	"cpu_percent":          true,
	"mem_percent":          true,
	"disk_percent":         true,
	"cert_expiry_days":     true,
	"resource_expiry_days": true,
}

func (cp *ControlPlane) ptyLimits() (int, int) {
	perNode := cp.maxPTYPerNode
	if perNode <= 0 {
		perNode = defaultMaxPTYPerNode
	}
	global := cp.maxPTYGlobal
	if global <= 0 {
		global = defaultMaxPTYGlobal
	}
	return perNode, global
}

func (cp *ControlPlane) acquirePTYSlot(nodeID string) (bool, string) {
	perNodeMax, globalMax := cp.ptyLimits()
	cp.ptySlotsMu.Lock()
	defer cp.ptySlotsMu.Unlock()

	if cp.ptySlots == nil {
		cp.ptySlots = make(map[string]int)
	}
	if cp.ptyActiveTotal >= globalMax {
		return false, fmt.Sprintf("global PTY session limit reached (%d/%d)", cp.ptyActiveTotal, globalMax)
	}
	if cp.ptySlots[nodeID] >= perNodeMax {
		return false, fmt.Sprintf("per-node PTY session limit reached (%d/%d)", cp.ptySlots[nodeID], perNodeMax)
	}
	cp.ptySlots[nodeID]++
	cp.ptyActiveTotal++
	return true, ""
}

func (cp *ControlPlane) releasePTYSlot(nodeID string) {
	cp.ptySlotsMu.Lock()
	defer cp.ptySlotsMu.Unlock()

	if cp.ptySlots != nil && cp.ptySlots[nodeID] > 0 {
		cp.ptySlots[nodeID]--
		if cp.ptySlots[nodeID] == 0 {
			delete(cp.ptySlots, nodeID)
		}
	}
	if cp.ptyActiveTotal > 0 {
		cp.ptyActiveTotal--
	}
}

func (cp *ControlPlane) alertDispatcherClient() *alerts.Dispatcher {
	if cp.alertDispatcher != nil {
		return cp.alertDispatcher
	}
	return alerts.NewDispatcher()
}

func (cp *ControlPlane) recordAudit(r *http.Request, action, targetID, targetName, detail, status string) {
	if cp.store == nil {
		return
	}
	actorIP := "system"
	if r != nil {
		actorIP = cp.extractClientIP(r, cp.trustProxy)
	}
	if err := cp.store.RecordAuditLog(action, actorIP, targetID, targetName, detail, status); err != nil {
		log.Printf("[WARN] Failed to record audit log (%s): %v", action, err)
	}
}

type alertChannelPublicView struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Type       string `json:"type"`
	Configured bool   `json:"configured"`
	Enabled    bool   `json:"enabled"`
	CreatedAt  int64  `json:"created_at"`
	UpdatedAt  int64  `json:"updated_at"`
}

func (cp *ControlPlane) handleAlertChannels(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		channels, err := cp.store.ListAlertChannels()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		views := make([]alertChannelPublicView, 0, len(channels))
		for _, ch := range channels {
			views = append(views, alertChannelPublicView{
				ID:         ch.ID,
				Name:       ch.Name,
				Type:       ch.Type,
				Configured: strings.TrimSpace(ch.ConfigJSON) != "",
				Enabled:    ch.Enabled,
				CreatedAt:  ch.CreatedAt,
				UpdatedAt:  ch.UpdatedAt,
			})
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(views)

	case http.MethodPost:
		var req struct {
			Name       string `json:"name"`
			Type       string `json:"type"`
			ConfigJSON string `json:"config_json"`
			Enabled    *bool  `json:"enabled"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		req.Name = strings.TrimSpace(req.Name)
		req.Type = strings.ToLower(strings.TrimSpace(req.Type))
		if req.Name == "" {
			http.Error(w, "channel name is required", http.StatusBadRequest)
			return
		}
		if _, err := alerts.ValidateChannelConfig(req.Type, req.ConfigJSON); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		enabled := true
		if req.Enabled != nil {
			enabled = *req.Enabled
		}
		id, err := cp.store.CreateAlertChannel(req.Name, req.Type, req.ConfigJSON, enabled)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		cp.recordAudit(r, "alert_channel_create", id, req.Name, "type="+req.Type, "ok")
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"id": id})

	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (cp *ControlPlane) handleDeleteAlertChannel(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		http.Error(w, "missing channel id", http.StatusBadRequest)
		return
	}
	if err := cp.store.DeleteAlertChannel(id); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			http.Error(w, "channel not found", http.StatusNotFound)
			return
		}
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	cp.recordAudit(r, "alert_channel_delete", id, "", "", "ok")
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]bool{"ok": true})
}

func (cp *ControlPlane) handleTestAlertChannel(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		http.Error(w, "missing channel id", http.StatusBadRequest)
		return
	}
	ch, err := cp.store.GetAlertChannel(id)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			http.Error(w, "channel not found", http.StatusNotFound)
			return
		}
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()

	testNotif := alerts.Notification{
		Title:      "Fleet Panel Test Alert",
		Message:    fmt.Sprintf("Test notification for channel %q succeeded.", ch.Name),
		Severity:   "info",
		Metric:     "test",
		TargetID:   ch.ID,
		TargetName: ch.Name,
		Timestamp:  time.Now().Unix(),
	}
	if err := cp.alertDispatcherClient().Send(ctx, ch.Type, ch.ConfigJSON, testNotif); err != nil {
		cp.recordAudit(r, "alert_channel_test", ch.ID, ch.Name, err.Error(), "error")
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	cp.recordAudit(r, "alert_channel_test", ch.ID, ch.Name, "type="+ch.Type, "ok")
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]bool{"ok": true})
}

func (cp *ControlPlane) handleAlertRules(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		rules, err := cp.store.ListAlertRules()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if rules == nil {
			rules = []store.AlertRuleRecord{}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(rules)

	case http.MethodPost:
		var req struct {
			Name        string  `json:"name"`
			Metric      string  `json:"metric"`
			Threshold   float64 `json:"threshold"`
			DurationSec int     `json:"duration_sec"`
			CooldownSec int     `json:"cooldown_sec"`
			NodeID      string  `json:"node_id"`
			Enabled     *bool   `json:"enabled"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		req.Name = strings.TrimSpace(req.Name)
		req.Metric = strings.ToLower(strings.TrimSpace(req.Metric))
		if req.Name == "" {
			http.Error(w, "rule name is required", http.StatusBadRequest)
			return
		}
		if !validAlertMetrics[req.Metric] {
			http.Error(w, "invalid metric (allowed: node_offline, cpu_percent, mem_percent, disk_percent, cert_expiry_days, resource_expiry_days)", http.StatusBadRequest)
			return
		}
		if req.Metric == "cpu_percent" || req.Metric == "mem_percent" || req.Metric == "disk_percent" {
			if req.Threshold <= 0 || req.Threshold > 100 {
				http.Error(w, "percentage threshold must be between 1 and 100", http.StatusBadRequest)
				return
			}
		} else if req.Metric == "cert_expiry_days" || req.Metric == "resource_expiry_days" {
			if req.Threshold <= 0 || req.Threshold > 365 {
				http.Error(w, "expiry days threshold must be between 1 and 365", http.StatusBadRequest)
				return
			}
		}
		enabled := true
		if req.Enabled != nil {
			enabled = *req.Enabled
		}
		id, err := cp.store.CreateAlertRule(req.Name, req.Metric, req.Threshold, req.DurationSec, req.CooldownSec, req.NodeID, enabled)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		cp.recordAudit(r, "alert_rule_create", id, req.Name, fmt.Sprintf("metric=%s threshold=%.1f", req.Metric, req.Threshold), "ok")
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"id": id})

	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (cp *ControlPlane) handleDeleteAlertRule(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		http.Error(w, "missing rule id", http.StatusBadRequest)
		return
	}
	if err := cp.store.DeleteAlertRule(id); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			http.Error(w, "rule not found", http.StatusNotFound)
			return
		}
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	cp.recordAudit(r, "alert_rule_delete", id, "", "", "ok")
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]bool{"ok": true})
}

func (cp *ControlPlane) handleListAlertEvents(w http.ResponseWriter, r *http.Request) {
	limit := 50
	if q := strings.TrimSpace(r.URL.Query().Get("limit")); q != "" {
		if n, err := strconv.Atoi(q); err == nil && n > 0 {
			limit = n
		}
	}
	events, err := cp.store.ListAlertEvents(limit)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if events == nil {
		events = []store.AlertEventRecord{}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(events)
}

func (cp *ControlPlane) handleListAuditLogs(w http.ResponseWriter, r *http.Request) {
	limit := 100
	if q := strings.TrimSpace(r.URL.Query().Get("limit")); q != "" {
		if n, err := strconv.Atoi(q); err == nil && n > 0 {
			limit = n
		}
	}
	logs, err := cp.store.ListAuditLogs(limit)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if logs == nil {
		logs = []store.AuditLogRecord{}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(logs)
}

func startAlertInspector(cp *ControlPlane) {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for range ticker.C {
		cp.evaluateAlerts(time.Now())
	}
}

func (cp *ControlPlane) checkBreachDuration(key string, breached bool, durationSec int, now time.Time) bool {
	if !breached {
		cp.alertBreachSince.Delete(key)
		return false
	}
	if durationSec <= 0 {
		return true
	}
	actual, _ := cp.alertBreachSince.LoadOrStore(key, now)
	since := actual.(time.Time)
	return now.Sub(since) >= time.Duration(durationSec)*time.Second
}

func (cp *ControlPlane) evaluateAlerts(now time.Time) {
	if cp.store == nil {
		return
	}
	rules, err := cp.store.ListAlertRules()
	if err != nil || len(rules) == 0 {
		return
	}
	channels, err := cp.store.ListAlertChannels()
	if err != nil {
		log.Printf("[WARN] Alert inspector failed to list channels: %v", err)
		return
	}
	var enabledChannels []store.AlertChannelRecord
	for _, ch := range channels {
		if ch.Enabled {
			enabledChannels = append(enabledChannels, ch)
		}
	}

	nodes, _ := cp.store.ListNodes()
	certs, _ := cp.store.ListCertificates()
	resources, _ := cp.store.ListFreeResources(nil, nil)

	for _, rule := range rules {
		if !rule.Enabled {
			continue
		}
		switch rule.Metric {
		case "node_offline":
			for _, n := range nodes {
				if rule.NodeID != "" && rule.NodeID != n.ID {
					continue
				}
				_, online := cp.sessions.Load(n.ID)
				key := rule.ID + ":" + n.ID
				breached := !online && n.LastSeen > 0
				if !cp.checkBreachDuration(key, breached, rule.DurationSec, now) {
					continue
				}
				offlineSec := now.Unix() - n.LastSeen
				if offlineSec < 0 {
					offlineSec = 0
				}
				msg := fmt.Sprintf("Node %s (%s) is offline (last seen %ds ago)", n.Hostname, n.ID, offlineSec)
				cp.fireAlertIfCooledDown(rule, n.ID, n.Hostname, "critical", msg, float64(offlineSec), enabledChannels, now)
			}

		case "cpu_percent", "mem_percent", "disk_percent":
			for _, n := range nodes {
				if rule.NodeID != "" && rule.NodeID != n.ID {
					continue
				}
				_, online := cp.sessions.Load(n.ID)
				key := rule.ID + ":" + n.ID
				if !online {
					cp.alertBreachSince.Delete(key)
					continue
				}
				rawM, ok := cp.metricsCache.Load(n.ID)
				if !ok {
					continue
				}
				m := rawM.(protocol.NodeMetrics)
				var val float64
				var label string
				switch rule.Metric {
				case "cpu_percent":
					val = m.CPUPercent
					label = "CPU"
				case "mem_percent":
					val = m.MemPercent
					label = "Memory"
				case "disk_percent":
					if m.DiskTotalGB == 0 {
						continue
					}
					val = float64(m.DiskUsedGB) / float64(m.DiskTotalGB) * 100.0
					label = "Disk"
				}
				breached := val >= rule.Threshold
				if !cp.checkBreachDuration(key, breached, rule.DurationSec, now) {
					continue
				}
				sev := "warning"
				if val >= 95 {
					sev = "critical"
				}
				msg := fmt.Sprintf("Node %s %s usage is %.1f%% (threshold %.1f%%)", n.Hostname, label, val, rule.Threshold)
				cp.fireAlertIfCooledDown(rule, n.ID, n.Hostname, sev, msg, math.Round(val*10)/10, enabledChannels, now)
			}

		case "cert_expiry_days":
			for _, c := range certs {
				if c.ExpiresAt <= 0 {
					continue
				}
				daysLeft := float64(c.ExpiresAt-now.Unix()) / 86400.0
				key := rule.ID + ":" + c.ID
				if !cp.checkBreachDuration(key, daysLeft <= rule.Threshold, rule.DurationSec, now) {
					continue
				}
				sev := "warning"
				if daysLeft <= 3 {
					sev = "critical"
				}
				msg := fmt.Sprintf("TLS certificate for %s expires in %.1f days (threshold %.0f days)", c.Domain, daysLeft, rule.Threshold)
				cp.fireAlertIfCooledDown(rule, c.ID, c.Domain, sev, msg, math.Round(daysLeft*10)/10, enabledChannels, now)
			}

		case "resource_expiry_days":
			for _, res := range resources {
				if res.Status != "active" || res.ExpiresAt <= 0 {
					continue
				}
				daysLeft := float64(res.ExpiresAt-now.Unix()) / 86400.0
				key := rule.ID + ":" + res.ID
				if !cp.checkBreachDuration(key, daysLeft <= rule.Threshold, rule.DurationSec, now) {
					continue
				}
				sev := "warning"
				if daysLeft <= 3 {
					sev = "critical"
				}
				msg := fmt.Sprintf("Free resource %s expires in %.1f days (threshold %.0f days)", res.Name, daysLeft, rule.Threshold)
				cp.fireAlertIfCooledDown(rule, res.ID, res.Name, sev, msg, math.Round(daysLeft*10)/10, enabledChannels, now)
			}
		}
	}
}

func (cp *ControlPlane) fireAlertIfCooledDown(
	rule store.AlertRuleRecord,
	targetID, targetName, severity, message string,
	value float64,
	channels []store.AlertChannelRecord,
	now time.Time,
) {
	lastTS, err := cp.store.LastAlertEventTime(rule.ID, targetID)
	if err != nil {
		log.Printf("[WARN] Alert cooldown check failed: %v", err)
		return
	}
	cooldown := rule.CooldownSec
	if cooldown <= 0 {
		cooldown = 1800
	}
	if lastTS > 0 && now.Unix()-lastTS < int64(cooldown) {
		return
	}

	notif := alerts.Notification{
		Title:      rule.Name,
		Message:    message,
		Severity:   severity,
		Metric:     rule.Metric,
		TargetID:   targetID,
		TargetName: targetName,
		Value:      value,
		Timestamp:  now.Unix(),
	}

	notified := false
	var notifyErrs []string
	if len(channels) > 0 {
		disp := cp.alertDispatcherClient()
		var wg sync.WaitGroup
		var mu sync.Mutex
		for _, ch := range channels {
			ch := ch
			wg.Add(1)
			go func() {
				defer wg.Done()
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				if sendErr := disp.Send(ctx, ch.Type, ch.ConfigJSON, notif); sendErr != nil {
					mu.Lock()
					notifyErrs = append(notifyErrs, fmt.Sprintf("%s: %v", ch.Name, sendErr))
					mu.Unlock()
				} else {
					mu.Lock()
					notified = true
					mu.Unlock()
				}
			}()
		}
		wg.Wait()
	}

	_, _ = cp.store.RecordAlertEvent(store.AlertEventRecord{
		RuleID:      rule.ID,
		TargetID:    targetID,
		TargetName:  targetName,
		Metric:      rule.Metric,
		Severity:    severity,
		Message:     message,
		Value:       value,
		Notified:    notified,
		NotifyError: strings.Join(notifyErrs, "; "),
		CreatedAt:   now.Unix(),
	})
}
