package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"fleet-panel/pkg/protocol"
)

func writeComposeStackFiles(baseDir, name, yamlContent, envContent string, clearEnv bool) (string, error) {
	dir := baseDir + "/" + name
	if err := os.MkdirAll(dir, 0755); err != nil {
		return "", fmt.Errorf("failed to create stack directory: %w", err)
	}
	composePath := dir + "/docker-compose.yml"
	if err := os.WriteFile(composePath, []byte(yamlContent), 0644); err != nil {
		return "", fmt.Errorf("failed to save docker-compose.yml: %w", err)
	}
	envPath := dir + "/.env"
	if clearEnv {
		_ = os.Remove(envPath)
	} else if envContent != "" {
		if err := os.WriteFile(envPath, []byte(envContent), 0600); err != nil {
			return "", fmt.Errorf("failed to save .env: %w", err)
		}
		if err := os.Chmod(envPath, 0600); err != nil {
			return "", fmt.Errorf("failed to chmod .env: %w", err)
		}
	}
	return composePath, nil
}

func runComposeCmd(ctx context.Context, composePath string, args ...string) ([]byte, error) {
	v2Args := append([]string{"compose", "-f", composePath}, args...)
	out, err := exec.CommandContext(ctx, "docker", v2Args...).CombinedOutput()
	if err == nil {
		return out, nil
	}
	// Only fall back to legacy docker-compose v1 if the binary actually exists in PATH,
	// so we never mask the real docker compose v2 error with "executable file not found".
	if legacyPath, lookErr := exec.LookPath("docker-compose"); lookErr == nil {
		v1Args := append([]string{"-f", composePath}, args...)
		outLegacy, errLegacy := exec.CommandContext(ctx, legacyPath, v1Args...).CombinedOutput()
		if errLegacy == nil {
			return outLegacy, nil
		}
		return append(append(out, '\n'), outLegacy...), errLegacy
	}
	return out, err
}

func parseComposePSJSON(raw []byte) []protocol.ComposeServiceStatus {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return []protocol.ComposeServiceStatus{}
	}

	type rawPublisher struct {
		URL           string `json:"URL"`
		TargetPort    int    `json:"TargetPort"`
		PublishedPort int    `json:"PublishedPort"`
		Protocol      string `json:"Protocol"`
	}
	type rawEntry struct {
		Name       string         `json:"Name"`
		Service    string         `json:"Service"`
		State      string         `json:"State"`
		Status     string         `json:"Status"`
		Health     string         `json:"Health"`
		Publishers []rawPublisher `json:"Publishers"`
	}

	convert := func(e rawEntry) protocol.ComposeServiceStatus {
		var pubs []string
		for _, p := range e.Publishers {
			if p.PublishedPort > 0 {
				proto := p.Protocol
				if proto == "" {
					proto = "tcp"
				}
				pubs = append(pubs, fmt.Sprintf("%d->%d/%s", p.PublishedPort, p.TargetPort, proto))
			} else if p.TargetPort > 0 {
				pubs = append(pubs, fmt.Sprintf("%d/%s", p.TargetPort, p.Protocol))
			}
		}
		return protocol.ComposeServiceStatus{
			Name:       e.Name,
			Service:    e.Service,
			State:      e.State,
			Status:     e.Status,
			Health:     e.Health,
			Publishers: strings.Join(pubs, ", "),
		}
	}

	var entries []rawEntry
	if trimmed[0] == '[' {
		if err := json.Unmarshal(trimmed, &entries); err == nil {
			out := make([]protocol.ComposeServiceStatus, 0, len(entries))
			for _, e := range entries {
				out = append(out, convert(e))
			}
			return out
		}
	}

	out := make([]protocol.ComposeServiceStatus, 0)
	for _, line := range strings.Split(string(trimmed), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || line[0] != '{' {
			continue
		}
		var e rawEntry
		if json.Unmarshal([]byte(line), &e) == nil && (e.Name != "" || e.Service != "") {
			out = append(out, convert(e))
		}
	}
	return out
}

func handleComposeStatus(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimSpace(r.URL.Query().Get("name"))
	if !isValidStackName(name) {
		http.Error(w, "invalid stack name", http.StatusBadRequest)
		return
	}
	composePath := "stacks/" + name + "/docker-compose.yml"
	if _, err := os.Stat(composePath); err != nil {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(protocol.ComposeStatusResponse{
			Name:     name,
			Services: []protocol.ComposeServiceStatus{},
			Error:    "stack not deployed on this node",
		})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	out, err := runComposeCmd(ctx, composePath, "ps", "-a", "--format", "json")
	resp := protocol.ComposeStatusResponse{
		Name:     name,
		Services: parseComposePSJSON(out),
	}
	if err != nil && len(resp.Services) == 0 {
		resp.Error = err.Error()
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

func handleComposeLogs(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimSpace(r.URL.Query().Get("name"))
	if !isValidStackName(name) {
		http.Error(w, "invalid stack name", http.StatusBadRequest)
		return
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
	composePath := "stacks/" + name + "/docker-compose.yml"
	if _, err := os.Stat(composePath); err != nil {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(protocol.ComposeLogsResponse{
			Name:  name,
			Lines: lines,
			Error: "stack not deployed on this node",
		})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	out, err := runComposeCmd(ctx, composePath, "logs", "--no-color", "--tail", strconv.Itoa(lines))
	resp := protocol.ComposeLogsResponse{
		Name:  name,
		Lines: lines,
		Logs:  string(out),
	}
	if err != nil {
		resp.Error = err.Error()
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

func buildComposeDownArgs(removeVolumes bool) []string {
	args := []string{"down", "--remove-orphans"}
	if removeVolumes {
		args = append(args, "-v")
	}
	return args
}

func handleComposeDown(w http.ResponseWriter, r *http.Request) {
	var req protocol.ComposeDownRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if !isValidStackName(req.Name) {
		http.Error(w, "invalid stack name", http.StatusBadRequest)
		return
	}
	composePath := "stacks/" + req.Name + "/docker-compose.yml"
	if _, err := os.Stat(composePath); err != nil {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(protocol.ComposeDownResponse{
			Success: true,
			Output:  "stack directory not present on node (already clean)",
		})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
	defer cancel()
	out, err := runComposeCmd(ctx, composePath, buildComposeDownArgs(req.RemoveVolumes)...)
	if err != nil {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(protocol.ComposeDownResponse{
			Success: false,
			Output:  string(out),
			Error:   err.Error(),
		})
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(protocol.ComposeDownResponse{
		Success: true,
		Output:  string(out),
	})
}
