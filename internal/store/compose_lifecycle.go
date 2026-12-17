package store

import (
	"database/sql"
	"errors"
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

// UpsertComposeStack updates an existing stack with the same name (reusing its ID) or creates a new one.
// When envContent is empty and clearEnv is false, any previously saved encrypted .env is preserved.
// Returns (stackID, created, resolvedPlaintextEnv, error).
func (s *Store) UpsertComposeStack(name, targetTag, yamlContent, envContent string, clearEnv bool) (string, bool, string, error) {
	now := time.Now().Unix()

	var existingID, existingEncEnv string
	err := s.db.QueryRow(
		`SELECT id, COALESCE(env_content_encrypted, '') FROM compose_stacks WHERE name = ? ORDER BY updated_at DESC LIMIT 1`,
		name,
	).Scan(&existingID, &existingEncEnv)

	if err == nil && existingID != "" {
		var finalEncEnv, finalPlainEnv string
		switch {
		case clearEnv:
			finalEncEnv = ""
			finalPlainEnv = ""
		case envContent != "":
			enc, encErr := EncryptCredentials(envContent)
			if encErr != nil {
				return "", false, "", encErr
			}
			finalEncEnv = enc
			finalPlainEnv = envContent
		default:
			finalEncEnv = existingEncEnv
			if existingEncEnv != "" {
				dec, decErr := DecryptCredentials(existingEncEnv)
				if decErr != nil {
					return "", false, "", decErr
				}
				finalPlainEnv = dec
			}
		}

		_, err = s.db.Exec(
			`UPDATE compose_stacks SET target_tag = ?, yaml_content = ?, env_content_encrypted = ?, updated_at = ? WHERE id = ?`,
			targetTag, yamlContent, finalEncEnv, now, existingID,
		)
		if err != nil {
			return "", false, "", err
		}
		return existingID, false, finalPlainEnv, nil
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return "", false, "", err
	}

	id, err := uuid.NewV7()
	if err != nil {
		return "", false, "", err
	}
	var encEnv string
	if envContent != "" && !clearEnv {
		encEnv, err = EncryptCredentials(envContent)
		if err != nil {
			return "", false, "", err
		}
	}
	_, err = s.db.Exec(
		`INSERT INTO compose_stacks (id, name, target_tag, yaml_content, env_content_encrypted, status, updated_at) VALUES (?, ?, ?, ?, ?, 'pending', ?)`,
		id.String(), name, targetTag, yamlContent, encEnv, now,
	)
	if err != nil {
		return "", false, "", err
	}
	plainOut := envContent
	if clearEnv {
		plainOut = ""
	}
	return id.String(), true, plainOut, nil
}

func (s *Store) GetComposeStackByID(id string) (*ComposeStackRecord, error) {
	row := s.db.QueryRow(
		`SELECT id, name, COALESCE(target_tag, ''), COALESCE(yaml_content, ''), COALESCE(env_content_encrypted, ''), status, updated_at FROM compose_stacks WHERE id = ?`,
		id,
	)
	var r ComposeStackRecord
	var encEnv string
	if err := row.Scan(&r.ID, &r.Name, &r.TargetTag, &r.YAMLContent, &encEnv, &r.Status, &r.UpdatedAt); err != nil {
		return nil, err
	}
	if encEnv != "" {
		r.HasEnv = true
		if dec, err := DecryptCredentials(encEnv); err == nil {
			r.EnvKeys = ExtractEnvKeys(dec)
		}
	}
	return &r, nil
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
			ORDER BY created_at DESC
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
