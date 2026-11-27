package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"

	"c2ray/internal/model"
)

// SettingsRepo persists and retrieves structured application settings in SQLite.
type SettingsRepo struct {
	db *sql.DB
}

// NewSettingsRepo returns a SettingsRepo backed by the given Store.
func NewSettingsRepo(s *Store) *SettingsRepo {
	return &SettingsRepo{db: s.DB()}
}

// SeedDefaults inserts any missing settings sections without overwriting existing user values.
func (r *SettingsRepo) SeedDefaults(ctx context.Context) error {
	defaults := model.DefaultSettings()
	sections := []struct {
		key string
		val any
	}{
		{"inbounds", defaults.Inbounds},
		{"geo", defaults.Geo},
		{"test", defaults.Test},
		{"routing", defaults.Routing},
		{"core", defaults.Core},
		{"fragment", defaults.Fragment},
		{"mux", defaults.Mux},
		{"dns", defaults.DNS},
		{"failover", defaults.Failover},
		{"tun", defaults.TUN},
	}

	for _, sec := range sections {
		raw, err := json.Marshal(sec.val)
		if err != nil {
			return fmt.Errorf("marshal default setting %q: %w", sec.key, err)
		}
		if _, err := r.db.ExecContext(
			ctx,
			`INSERT OR IGNORE INTO settings (key, value) VALUES (?, ?)`,
			sec.key,
			string(raw),
		); err != nil {
			return fmt.Errorf("seed default setting %q: %w", sec.key, err)
		}
	}
	return nil
}

// GetAll loads all settings sections merged over DefaultSettings so new fields have safe defaults.
func (r *SettingsRepo) GetAll(ctx context.Context) (model.AppSettings, error) {
	cfg := model.DefaultSettings()

	rows, err := r.db.QueryContext(ctx, `SELECT key, value FROM settings`)
	if err != nil {
		return cfg, fmt.Errorf("query settings: %w", err)
	}
	defer rows.Close()

	targets := map[string]any{
		"inbounds": &cfg.Inbounds,
		"geo":      &cfg.Geo,
		"test":     &cfg.Test,
		"routing":  &cfg.Routing,
		"core":     &cfg.Core,
		"fragment": &cfg.Fragment,
		"mux":      &cfg.Mux,
		"dns":      &cfg.DNS,
		"failover": &cfg.Failover,
		"tun":      &cfg.TUN,
	}

	for rows.Next() {
		var key, val string
		if err := rows.Scan(&key, &val); err != nil {
			return cfg, fmt.Errorf("scan setting row: %w", err)
		}
		target, ok := targets[key]
		if !ok {
			continue
		}
		if err := json.Unmarshal([]byte(val), target); err != nil {
			return cfg, fmt.Errorf("unmarshal setting %q: %w", key, err)
		}
	}

	if err := rows.Err(); err != nil {
		return cfg, fmt.Errorf("iterate settings rows: %w", err)
	}
	return cfg, nil
}

// GetRaw returns the raw JSON payload for a single settings key.
func (r *SettingsRepo) GetRaw(ctx context.Context, key string) (json.RawMessage, error) {
	var val string
	err := r.db.QueryRowContext(ctx, `SELECT value FROM settings WHERE key = ?`, key).Scan(&val)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("setting %q not found: %w", key, err)
	}
	if err != nil {
		return nil, fmt.Errorf("read setting %q: %w", key, err)
	}
	return json.RawMessage(val), nil
}

// SetRaw inserts or updates a settings section after validating it is valid JSON.
func (r *SettingsRepo) SetRaw(ctx context.Context, key string, val json.RawMessage) error {
	if !json.Valid(val) {
		return fmt.Errorf("invalid JSON value for setting %q", key)
	}
	_, err := r.db.ExecContext(
		ctx,
		`INSERT INTO settings (key, value, updated_at) VALUES (?, ?, CURRENT_TIMESTAMP)
		 ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = CURRENT_TIMESTAMP`,
		key,
		string(val),
	)
	if err != nil {
		return fmt.Errorf("save setting %q: %w", key, err)
	}
	return nil
}
