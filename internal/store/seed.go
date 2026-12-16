package store

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/google/uuid"
)

type seedResourceInput struct {
	Name      string `json:"name"`
	Category  string `json:"category"`
	Status    string `json:"status"`
	ExpiresAt string `json:"expires_at"` // Optional YYYY-MM-DD (UTC)
	Quota     string `json:"quota"`
	Note      string `json:"note"`
	Link      string `json:"link"`
}

// SeedFreeResources optionally imports initial free_resources rows from an
// external JSON file specified by FLEET_SEED_RESOURCES_FILE. When unset, no
// built-in personal data is inserted.
func (s *Store) SeedFreeResources() error {
	seedPath := strings.TrimSpace(os.Getenv("FLEET_SEED_RESOURCES_FILE"))
	if seedPath == "" {
		return nil
	}

	raw, err := os.ReadFile(seedPath)
	if err != nil {
		return fmt.Errorf("read FLEET_SEED_RESOURCES_FILE %q: %w", seedPath, err)
	}

	var inputs []seedResourceInput
	if err := json.Unmarshal(raw, &inputs); err != nil {
		return fmt.Errorf("parse FLEET_SEED_RESOURCES_FILE %q: %w", seedPath, err)
	}
	if len(inputs) == 0 {
		return nil
	}

	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	now := time.Now().Unix()
	for _, item := range inputs {
		name := strings.TrimSpace(item.Name)
		if name == "" {
			continue
		}
		var exists int
		err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM free_resources WHERE name = ?)`, name).Scan(&exists)
		if err != nil {
			return err
		}
		if exists != 0 {
			continue
		}

		id, err := uuid.NewV7()
		if err != nil {
			return err
		}
		expiresAt := expiryAtUTC(strings.TrimSpace(item.ExpiresAt))
		_, err = tx.Exec(
			`INSERT INTO free_resources (id, name, category, status, expires_at, quota, note, link, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			id.String(), name, item.Category, item.Status, expiresAt, item.Quota, item.Note, item.Link, now, now,
		)
		if err != nil {
			return err
		}
	}

	return tx.Commit()
}

func expiryAtUTC(date string) int64 {
	if date == "" {
		return 0
	}
	parsed, err := time.ParseInLocation("2006-01-02", date, time.UTC)
	if err != nil {
		return 0
	}
	return parsed.Unix()
}
