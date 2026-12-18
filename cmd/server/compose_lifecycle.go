package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"fleet-panel/internal/store"
	"fleet-panel/pkg/protocol"

	"github.com/hashicorp/yamux"
)

func (cp *ControlPlane) matchingOnlineNodes(targetTag string) ([]store.NodeRecord, error) {
	nodes, err := cp.store.ListNodes()
	if err != nil {
		return nil, err
	}
	var targets []store.NodeRecord
	for _, n := range nodes {
		if !nodeMatchesTargetTag(n, targetTag) {
			continue
		}
		if s, ok := cp.sessions.Load(n.ID); ok && !s.(*yamux.Session).IsClosed() {
			targets = append(targets, n)
		}
	}
	return targets, nil
}

func (cp *ControlPlane) handleCancelComposeJob(w http.ResponseWriter, r *http.Request) {
	jobID := strings.TrimSpace(r.PathValue("id"))
	if jobID == "" {
		http.Error(w, "missing job id", http.StatusBadRequest)
		return
	}
	job, err := cp.store.GetComposeDeployJob(jobID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			http.Error(w, "compose deploy job not found", http.StatusNotFound)
			return
		}
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if job.Status != "running" {
		http.Error(w, "job is not running (status="+job.Status+")", http.StatusConflict)
		return
	}

	if cancelVal, ok := cp.composeJobCancels.LoadAndDelete(jobID); ok {
		cancelVal.(context.CancelFunc)()
	}

	errs := append(job.Errors, "canceled by admin")
	canceled, err := cp.store.CancelComposeDeployJob(jobID, job.CompletedNodes, job.DeployedNodes, errs)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if !canceled {
		http.Error(w, "job is no longer running", http.StatusConflict)
		return
	}
	_ = cp.store.UpdateComposeStackStatus(job.StackID, "canceled")
	cp.recordAudit(r, "compose_cancel", jobID, job.Name, "canceled in-flight deployment", "ok")

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"ok":     true,
		"job_id": jobID,
		"status": "canceled",
	})
}

type nodeComposeStatusView struct {
	NodeID   string                          `json:"node_id"`
	Hostname string                          `json:"hostname"`
	Services []protocol.ComposeServiceStatus `json:"services"`
	Error    string                          `json:"error,omitempty"`
}

func (cp *ControlPlane) handleStackStatus(w http.ResponseWriter, r *http.Request) {
	stackID := strings.TrimSpace(r.PathValue("id"))
	stack, err := cp.store.GetComposeStackByID(stackID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			http.Error(w, "stack not found", http.StatusNotFound)
			return
		}
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	targets, err := cp.matchingOnlineNodes(stack.TargetTag)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	results := make([]nodeComposeStatusView, len(targets))
	var wg sync.WaitGroup
	sem := make(chan struct{}, 8)
	for i, n := range targets {
		wg.Add(1)
		go func(idx int, node store.NodeRecord) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			view := nodeComposeStatusView{
				NodeID:   node.ID,
				Hostname: node.Hostname,
				Services: []protocol.ComposeServiceStatus{},
			}
			c, err := cp.newAgentClientWithTimeout(node.ID, 12*time.Second)
			if err != nil {
				view.Error = "node offline"
				results[idx] = view
				return
			}
			req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, "http://agent/rpc/compose/status?name="+url.QueryEscape(stack.Name), nil)
			if err != nil {
				view.Error = err.Error()
				results[idx] = view
				return
			}
			resp, err := c.Do(req)
			if err != nil {
				view.Error = err.Error()
				results[idx] = view
				return
			}
			defer resp.Body.Close()
			var agentResp protocol.ComposeStatusResponse
			if decErr := json.NewDecoder(io.LimitReader(resp.Body, 2<<20)).Decode(&agentResp); decErr != nil {
				view.Error = decErr.Error()
			} else {
				view.Services = agentResp.Services
				view.Error = agentResp.Error
			}
			results[idx] = view
		}(i, n)
	}
	wg.Wait()

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"stack_id": stack.ID,
		"name":     stack.Name,
		"nodes":    results,
	})
}

func (cp *ControlPlane) handleStackLogs(w http.ResponseWriter, r *http.Request) {
	stackID := strings.TrimSpace(r.PathValue("id"))
	stack, err := cp.store.GetComposeStackByID(stackID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			http.Error(w, "stack not found", http.StatusNotFound)
			return
		}
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	nodeID := strings.TrimSpace(r.URL.Query().Get("node_id"))
	if nodeID == "" {
		targets, err := cp.matchingOnlineNodes(stack.TargetTag)
		if err != nil || len(targets) == 0 {
			http.Error(w, "no online target nodes for stack", http.StatusServiceUnavailable)
			return
		}
		nodeID = targets[0].ID
	}

	lines := 100
	if q := strings.TrimSpace(r.URL.Query().Get("lines")); q != "" {
		if n, err := strconv.Atoi(q); err == nil {
			if n < 10 {
				n = 10
			} else if n > 500 {
				n = 500
			}
			lines = n
		}
	}

	c, err := cp.newAgentClientWithTimeout(nodeID, 12*time.Second)
	if err != nil {
		http.Error(w, "node offline", http.StatusServiceUnavailable)
		return
	}
	u := "http://agent/rpc/compose/logs?name=" + url.QueryEscape(stack.Name) + "&lines=" + strconv.Itoa(lines)
	req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, u, nil)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	resp, err := c.Do(req)
	if err != nil {
		http.Error(w, "failed to fetch stack logs: "+err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, io.LimitReader(resp.Body, 4<<20))
}

func (cp *ControlPlane) handleStackDown(w http.ResponseWriter, r *http.Request) {
	stackID := strings.TrimSpace(r.PathValue("id"))
	stack, err := cp.store.GetComposeStackByID(stackID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			http.Error(w, "stack not found", http.StatusNotFound)
			return
		}
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	running, err := cp.store.HasRunningComposeJobByName(stack.Name)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if running {
		http.Error(w, "cannot tear down stack while a deployment is running; cancel it first", http.StatusConflict)
		return
	}

	var req struct {
		RemoveVolumes bool `json:"remove_volumes"`
		DeleteRecord  bool `json:"delete_record"`
	}
	if r.Body != nil {
		_ = json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req)
	}

	allNodes, err := cp.store.ListNodes()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	nodeByID := make(map[string]store.NodeRecord, len(allNodes))
	for _, n := range allNodes {
		nodeByID[n.ID] = n
	}

	targetIDs, err := cp.store.GetStackDeployedNodes(stack.ID)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	payload, _ := json.Marshal(protocol.ComposeDownRequest{
		Name:          stack.Name,
		RemoveVolumes: req.RemoveVolumes,
	})

	type onlineTarget struct {
		id    string
		label string
	}
	var onlineTargets []onlineTarget
	var stoppedNodes []string
	var remainingNodes []string
	var errs []string
	var notes []string

	// Partition revoked / offline / online targets sequentially before spawning goroutines
	// to avoid data races on errs and remainingNodes.
	for _, tid := range targetIDs {
		n, exists := nodeByID[tid]
		if !exists {
			notes = append(notes, fmt.Sprintf("%s 已吊销，无法清理", tid))
			continue
		}
		nodeLabel := tid
		if n.Hostname != "" {
			nodeLabel = n.Hostname
		}
		sess, online := cp.sessions.Load(tid)
		if !online || sess.(*yamux.Session).IsClosed() {
			errs = append(errs, fmt.Sprintf("未处理: %s 离线", nodeLabel))
			remainingNodes = append(remainingNodes, tid)
			continue
		}
		onlineTargets = append(onlineTargets, onlineTarget{id: tid, label: nodeLabel})
	}

	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 8)
	for _, target := range onlineTargets {
		wg.Add(1)
		go func(nodeID, label string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			c, err := cp.newAgentClientWithTimeout(nodeID, 2*time.Minute)
			if err != nil {
				mu.Lock()
				errs = append(errs, fmt.Sprintf("未处理: %s 离线", label))
				remainingNodes = append(remainingNodes, nodeID)
				mu.Unlock()
				return
			}
			httpReq, err := http.NewRequestWithContext(r.Context(), http.MethodPost, "http://agent/rpc/compose/down", bytes.NewReader(payload))
			if err != nil {
				mu.Lock()
				errs = append(errs, fmt.Sprintf("%s: %v", label, err))
				remainingNodes = append(remainingNodes, nodeID)
				mu.Unlock()
				return
			}
			httpReq.Header.Set("Content-Type", "application/json")
			resp, err := c.Do(httpReq)
			if err != nil {
				mu.Lock()
				errs = append(errs, fmt.Sprintf("%s: %v", label, err))
				remainingNodes = append(remainingNodes, nodeID)
				mu.Unlock()
				return
			}
			defer resp.Body.Close()
			var downRes protocol.ComposeDownResponse
			_ = json.NewDecoder(io.LimitReader(resp.Body, 2<<20)).Decode(&downRes)
			mu.Lock()
			if downRes.Success {
				stoppedNodes = append(stoppedNodes, nodeID)
			} else {
				msg := downRes.Error
				if msg == "" {
					msg = downRes.Output
				}
				errs = append(errs, fmt.Sprintf("%s: %s", label, msg))
				remainingNodes = append(remainingNodes, nodeID)
			}
			mu.Unlock()
		}(target.id, target.label)
	}
	wg.Wait()

	_ = cp.store.SetComposeStackDeployedNodes(stack.ID, remainingNodes)
	if req.DeleteRecord && len(errs) == 0 {
		_ = cp.store.DeleteComposeStackAndJobs(stack.ID)
	} else if len(errs) == 0 {
		_ = cp.store.UpdateComposeStackStatus(stack.ID, "stopped")
	}

	auditStatus := "ok"
	if len(errs) > 0 {
		auditStatus = "error"
	}
	cp.recordAudit(r, "compose_down", stack.ID, stack.Name, fmt.Sprintf("remove_volumes=%v delete_record=%v stopped=%d", req.RemoveVolumes, req.DeleteRecord, len(stoppedNodes)), auditStatus)

	respBody := map[string]any{
		"ok":            len(errs) == 0,
		"stopped_nodes": stoppedNodes,
		"errors":        errs,
	}
	if len(notes) > 0 {
		respBody["notes"] = notes
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(respBody)
}

func (cp *ControlPlane) handleDeleteStack(w http.ResponseWriter, r *http.Request) {
	stackID := strings.TrimSpace(r.PathValue("id"))
	stack, err := cp.store.GetComposeStackByID(stackID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			http.Error(w, "stack not found", http.StatusNotFound)
			return
		}
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	running, err := cp.store.HasRunningComposeJobByName(stack.Name)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if running {
		http.Error(w, "cannot delete stack while a deployment is running; cancel it first", http.StatusConflict)
		return
	}
	if err := cp.store.DeleteComposeStackAndJobs(stackID); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	cp.recordAudit(r, "compose_delete", stackID, stack.Name, "", "ok")
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]bool{"ok": true})
}
