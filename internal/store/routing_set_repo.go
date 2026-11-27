package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"c2ray/internal/model"
)

// RoutingSetRepo manages named routing rule sets for 1-click profile switching.
type RoutingSetRepo struct {
	db *sql.DB
}

// NewRoutingSetRepo creates a RoutingSetRepo backed by Store.
func NewRoutingSetRepo(s *Store) *RoutingSetRepo {
	return &RoutingSetRepo{db: s.DB()}
}

// List returns all saved routing rule sets ordered by name.
func (r *RoutingSetRepo) List(ctx context.Context) ([]model.RoutingSet, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT id, name, mode, domain_strategy, rules_json, created_at
		FROM routing_sets
		ORDER BY id ASC
	`)
	if err != nil {
		return nil, fmt.Errorf("list routing sets: %w", err)
	}
	defer rows.Close()

	var out []model.RoutingSet
	for rows.Next() {
		var rs model.RoutingSet
		var rawRules string
		if err := rows.Scan(&rs.ID, &rs.Name, &rs.Mode, &rs.DomainStrategy, &rawRules, &rs.CreatedAt); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(rawRules), &rs.Rules)
		if rs.Rules == nil {
			rs.Rules = []model.RoutingRule{}
		}
		out = append(out, rs)
	}
	return out, rows.Err()
}

// Get returns a single routing set by ID.
func (r *RoutingSetRepo) Get(ctx context.Context, id int64) (model.RoutingSet, error) {
	var rs model.RoutingSet
	var rawRules string
	err := r.db.QueryRowContext(ctx, `
		SELECT id, name, mode, domain_strategy, rules_json, created_at
		FROM routing_sets
		WHERE id = ?
	`, id).Scan(&rs.ID, &rs.Name, &rs.Mode, &rs.DomainStrategy, &rawRules, &rs.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return rs, fmt.Errorf("routing set %d not found: %w", id, err)
	}
	if err != nil {
		return rs, err
	}
	_ = json.Unmarshal([]byte(rawRules), &rs.Rules)
	if rs.Rules == nil {
		rs.Rules = []model.RoutingRule{}
	}
	return rs, nil
}

// Save creates or replaces a named routing rule set.
func (r *RoutingSetRepo) Save(ctx context.Context, set model.RoutingSet) (model.RoutingSet, error) {
	set.Name = strings.TrimSpace(set.Name)
	if set.Name == "" {
		return set, fmt.Errorf("routing set name is required")
	}
	if set.Mode == "" {
		set.Mode = "rule"
	}
	if set.DomainStrategy == "" {
		set.DomainStrategy = "IPIfNonMatch"
	}
	if set.Rules == nil {
		set.Rules = []model.RoutingRule{}
	}
	rawRules, err := json.Marshal(set.Rules)
	if err != nil {
		return set, err
	}

	_, err = r.db.ExecContext(ctx, `
		INSERT INTO routing_sets (name, mode, domain_strategy, rules_json)
		VALUES (?, ?, ?, ?)
		ON CONFLICT(name) DO UPDATE SET
			mode = excluded.mode,
			domain_strategy = excluded.domain_strategy,
			rules_json = excluded.rules_json
	`, set.Name, set.Mode, set.DomainStrategy, string(rawRules))
	if err != nil {
		return set, fmt.Errorf("save routing set: %w", err)
	}
	var id int64
	if err := r.db.QueryRowContext(ctx, `SELECT id FROM routing_sets WHERE name = ?`, set.Name).Scan(&id); err != nil {
		return set, err
	}
	return r.Get(ctx, id)
}

// Delete removes a routing set by ID.
func (r *RoutingSetRepo) Delete(ctx context.Context, id int64) error {
	res, err := r.db.ExecContext(ctx, `DELETE FROM routing_sets WHERE id = ?`, id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return fmt.Errorf("routing set %d not found", id)
	}
	return nil
}

// ReplaceActiveRules atomically swaps all active routing_rules with the rules from a saved set.
func (r *RoutingSetRepo) ReplaceActiveRules(ctx context.Context, rules []model.RoutingRule) error {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx, `DELETE FROM routing_rules`); err != nil {
		return err
	}
	for idx, rule := range rules {
		d, ip, pr := marshalRuleLists(rule)
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO routing_rules (name, enabled, outbound_tag, domains_json, ips_json, ports, network, protocols_json, sort_order)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
		`, rule.Name, boolToInt(rule.Enabled), rule.OutboundTag, d, ip, rule.Ports, rule.Network, pr, idx); err != nil {
			return err
		}
	}
	return tx.Commit()
}
