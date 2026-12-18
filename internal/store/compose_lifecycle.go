package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
)

// ExtractEnvKeys parses .env content and returns sorted unique variable names without values.
func ExtractEnvKeys(envContent string) []string {
	seen := make(map[string]struct{})
	for _, line := range strings.Split(envContent, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimPrefix(line, "export ")
		idx := strings.IndexByte(line, '=')
		if idx <= 0 {
			continue
		}
		key := strings.TrimSpace(line[:idx])
		if key != "" {
			seen[key] = struct{}{}
		}
	}
	if len(seen) == 0 {
		return nil
	}
	keys := make([]string, 0, len(seen))
	for k := range seen {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func deduplicateLegacyComposeStacks(db *sql.DB) error {
	rows, err := db.Query(`SELECT id, name FROM compose_stacks ORDER BY name ASC, updated_at DESC, id DESC`)
	if err != nil {
		return err
	}
	type pair struct{ id, name string }
	var all []pair
	for rows.Next() {
		var p pair
		if err := rows.Scan(&p.id, &p.name); err != nil {
			_ = rows.Close()
			return err
		}
		all = append(all, p)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	_ = rows.Close()

	keepByName := make(map[string]string)
	for _, p := range all {
		if keepID, exists := keepByName[p.name]; exists {
			if _, err := db.Exec(`UPDATE compose_deploy_jobs SET stack_id = ? WHERE stack_id = ?`, keepID, p.id); err != nil {
				return fmt.Errorf("reassign compose_deploy_jobs for duplicate stack %q: %w", p.name, err)
			}
			if _, err := db.Exec(`DELETE FROM compose_stacks WHERE id = ?`, p.id); err != nil {
				return fmt.Errorf("delete duplicate compose_stacks row %q (%s): %w", p.name, p.id, err)
			}
		} else {
			keepByName[p.name] = p.id
		}
	}
	return nil
}

// backfillLegacyComposeStackDeployedNodes runs once during startup migration for rows
// where deployed_nodes_json has never been initialized (empty string or NULL).
// After migration, an explicit '[]' on compose_stacks means no nodes are currently deployed.
func backfillLegacyComposeStackDeployedNodes(db *sql.DB) error {
	rows, err := db.Query(`SELECT id FROM compose_stacks WHERE COALESCE(deployed_nodes_json, '') = ''`)
	if err != nil {
		return err
	}
	var stackIDs []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			_ = rows.Close()
			return err
		}
		stackIDs = append(stackIDs, id)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	_ = rows.Close()

	for _, id := range stackIDs {
		deployedJSON := "[]"
		var jobRaw string
		err := db.QueryRow(
			`SELECT COALESCE(deployed_nodes_json, '[]') FROM compose_deploy_jobs WHERE stack_id = ? AND COALESCE(deployed_nodes_json, '[]') != '[]' ORDER BY created_at DESC, id DESC LIMIT 1`,
			id,
		).Scan(&jobRaw)
		if err == nil && jobRaw != "" {
			deployedJSON = jobRaw
		}
		if _, err := db.Exec(`UPDATE compose_stacks SET deployed_nodes_json = ? WHERE id = ?`, deployedJSON, id); err != nil {
			return fmt.Errorf("backfill deployed_nodes_json for stack %s: %w", id, err)
		}
	}
	return nil
}

// UpsertComposeStackAndCreateJob atomically upserts the stack record and inserts a new
// running compose_deploy_jobs row in a single transaction. If a running job for the same
// stack name already exists (unique index conflict), the transaction rolls back so the
// stored YAML and .env remain untouched.
func (s *Store) UpsertComposeStackAndCreateJob(name, targetTag, yamlContent, envContent string, clearEnv bool, totalNodes int) (stackID, jobID, resolvedEnv string, err error) {
	tx, err := s.db.Begin()
	if err != nil {
		return "", "", "", err
	}
	defer tx.Rollback()

	now := time.Now().Unix()

	var existingID, existingEncEnv string
	scanErr := tx.QueryRow(
		`SELECT id, COALESCE(env_content_encrypted, '') FROM compose_stacks WHERE name = ? LIMIT 1`,
		name,
	).Scan(&existingID, &existingEncEnv)

	if scanErr == nil && existingID != "" {
		var finalEncEnv, finalPlainEnv string
		switch {
		case clearEnv:
			finalEncEnv = ""
			finalPlainEnv = ""
		case envContent != "":
			enc, encErr := EncryptCredentials(envContent)
			if encErr != nil {
				return "", "", "", encErr
			}
			finalEncEnv = enc
			finalPlainEnv = envContent
		default:
			finalEncEnv = existingEncEnv
			if existingEncEnv != "" {
				dec, decErr := DecryptCredentials(existingEncEnv)
				if decErr != nil {
					return "", "", "", fmt.Errorf("failed to decrypt existing .env for stack %q (check FLEET_ENCRYPTION_KEY, or enable 'Clear saved .env' to overwrite): %w", name, decErr)
				}
				finalPlainEnv = dec
			}
		}

		if _, err := tx.Exec(
			`UPDATE compose_stacks SET target_tag = ?, yaml_content = ?, env_content_encrypted = ?, updated_at = ? WHERE id = ?`,
			targetTag, yamlContent, finalEncEnv, now, existingID,
		); err != nil {
			return "", "", "", err
		}
		stackID = existingID
		resolvedEnv = finalPlainEnv
	} else if errors.Is(scanErr, sql.ErrNoRows) {
		newID, idErr := uuid.NewV7()
		if idErr != nil {
			return "", "", "", idErr
		}
		var encEnv string
		if envContent != "" && !clearEnv {
			encEnv, err = EncryptCredentials(envContent)
			if err != nil {
				return "", "", "", err
			}
			resolvedEnv = envContent
		}
		if _, err := tx.Exec(
			`INSERT INTO compose_stacks (id, name, target_tag, yaml_content, env_content_encrypted, deployed_nodes_json, status, updated_at) VALUES (?, ?, ?, ?, ?, '[]', 'pending', ?)`,
			newID.String(), name, targetTag, yamlContent, encEnv, now,
		); err != nil {
			return "", "", "", err
		}
		stackID = newID.String()
	} else {
		return "", "", "", scanErr
	}

	jUUID, err := uuid.NewV7()
	if err != nil {
		return "", "", "", err
	}
	jobID = jUUID.String()
	if _, err := tx.Exec(
		`INSERT INTO compose_deploy_jobs (id, stack_id, name, target_tag, status, total_nodes, completed_nodes, deployed_nodes_json, errors_json, created_at, updated_at) VALUES (?, ?, ?, ?, 'running', ?, 0, '[]', '[]', ?, ?)`,
		jobID, stackID, name, targetTag, totalNodes, now, now,
	); err != nil {
		return "", "", "", err
	}

	if err := tx.Commit(); err != nil {
		return "", "", "", err
	}
	return stackID, jobID, resolvedEnv, nil
}

func (s *Store) GetComposeStackByID(id string) (*ComposeStackRecord, error) {
	row := s.db.QueryRow(
		`SELECT id, name, COALESCE(target_tag, ''), COALESCE(yaml_content, ''), COALESCE(env_content_encrypted, ''), COALESCE(deployed_nodes_json, '[]'), status, updated_at FROM compose_stacks WHERE id = ?`,
		id,
	)
	var r ComposeStackRecord
	var encEnv, deployedJSON string
	if err := row.Scan(&r.ID, &r.Name, &r.TargetTag, &r.YAMLContent, &encEnv, &deployedJSON, &r.Status, &r.UpdatedAt); err != nil {
		return nil, err
	}
	if encEnv != "" {
		r.HasEnv = true
		if dec, err := DecryptCredentials(encEnv); err == nil {
			r.EnvKeys = ExtractEnvKeys(dec)
		}
	}
	_ = json.Unmarshal([]byte(deployedJSON), &r.DeployedNodes)
	return &r, nil
}

func (s *Store) GetStackDeployedNodes(stackID string) ([]string, error) {
	var raw string
	err := s.db.QueryRow(`SELECT COALESCE(deployed_nodes_json, '[]') FROM compose_stacks WHERE id = ?`, stackID).Scan(&raw)
	if err != nil {
		return nil, err
	}
	var ids []string
	if raw != "" {
		_ = json.Unmarshal([]byte(raw), &ids)
	}
	return ids, nil
}

func (s *Store) MergeComposeStackDeployedNodes(stackID string, addedIDs []string) error {
	if len(addedIDs) == 0 {
		return nil
	}
	existing, err := s.GetStackDeployedNodes(stackID)
	if err != nil {
		return err
	}
	seen := make(map[string]struct{}, len(existing)+len(addedIDs))
	for _, id := range existing {
		if id != "" {
			seen[id] = struct{}{}
		}
	}
	for _, id := range addedIDs {
		if id != "" {
			seen[id] = struct{}{}
		}
	}
	merged := make([]string, 0, len(seen))
	for id := range seen {
		merged = append(merged, id)
	}
	sort.Strings(merged)
	b, _ := json.Marshal(merged)
	_, err = s.db.Exec(`UPDATE compose_stacks SET deployed_nodes_json = ?, updated_at = ? WHERE id = ?`, string(b), time.Now().Unix(), stackID)
	return err
}

func (s *Store) SetComposeStackDeployedNodes(stackID string, nodeIDs []string) error {
	if nodeIDs == nil {
		nodeIDs = []string{}
	}
	b, _ := json.Marshal(nodeIDs)
	_, err := s.db.Exec(`UPDATE compose_stacks SET deployed_nodes_json = ?, updated_at = ? WHERE id = ?`, string(b), time.Now().Unix(), stackID)
	return err
}

func (s *Store) PruneOldComposeDeployJobs(stackID string, keep int) {
	if keep <= 0 {
		keep = 20
	}
	_, _ = s.db.Exec(`
		DELETE FROM compose_deploy_jobs
		WHERE stack_id = ?
		  AND status != 'running'
		  AND id NOT IN (
			SELECT id FROM compose_deploy_jobs
			WHERE stack_id = ?
			ORDER BY created_at DESC, id DESC
			LIMIT ?
		  )
	`, stackID, stackID, keep)
}

func (s *Store) DeleteComposeStackAndJobs(id string) error {
	res, err := s.db.Exec(`DELETE FROM compose_stacks WHERE id = ?`, id)
	if err != nil {
		return err
	}
	aff, _ := res.RowsAffected()
	if aff == 0 {
		return sql.ErrNoRows
	}
	_, _ = s.db.Exec(`DELETE FROM compose_deploy_jobs WHERE stack_id = ?`, id)
	return nil
}
