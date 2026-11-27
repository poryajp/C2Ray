package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"

	"c2ray/internal/model"
)

// RoutingRepo manages custom routing rules in SQLite.
type RoutingRepo struct {
	db *sql.DB
}

// NewRoutingRepo creates a RoutingRepo backed by Store.
func NewRoutingRepo(s *Store) *RoutingRepo {
	return &RoutingRepo{db: s.DB()}
}

// List returns all routing rules ordered by sort_order, id.
func (r *RoutingRepo) List(ctx context.Context) ([]model.RoutingRule, error) {
	const q = `
		SELECT id, name, enabled, outbound_tag, domains_json, ips_json, ports, network, protocols_json, sort_order
		FROM routing_rules
		ORDER BY sort_order ASC, id ASC
	`
	rows, err := r.db.QueryContext(ctx, q)
	if err != nil {
		return nil, fmt.Errorf("list routing rules: %w", err)
	}
	defer rows.Close()

	var out []model.RoutingRule
	for rows.Next() {
		var rule model.RoutingRule
		var enabled int
		var domainsJSON, ipsJSON, protosJSON string
		if err := rows.Scan(
			&rule.ID, &rule.Name, &enabled, &rule.OutboundTag,
			&domainsJSON, &ipsJSON, &rule.Ports, &rule.Network, &protosJSON, &rule.SortOrder,
		); err != nil {
			return nil, err
		}
		rule.Enabled = enabled != 0
		_ = json.Unmarshal([]byte(domainsJSON), &rule.Domains)
		_ = json.Unmarshal([]byte(ipsJSON), &rule.IPs)
		_ = json.Unmarshal([]byte(protosJSON), &rule.Protocols)
		if rule.Domains == nil {
			rule.Domains = []string{}
		}
		if rule.IPs == nil {
			rule.IPs = []string{}
		}
		if rule.Protocols == nil {
			rule.Protocols = []string{}
		}
		out = append(out, rule)
	}
	return out, rows.Err()
}

// Create inserts a routing rule and returns the created record.
func (r *RoutingRepo) Create(ctx context.Context, rule model.RoutingRule) (model.RoutingRule, error) {
	domainsJSON, ipsJSON, protosJSON := marshalRuleLists(rule)
	res, err := r.db.ExecContext(ctx, `
		INSERT INTO routing_rules (name, enabled, outbound_tag, domains_json, ips_json, ports, network, protocols_json, sort_order)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, rule.Name, boolToInt(rule.Enabled), rule.OutboundTag, domainsJSON, ipsJSON, rule.Ports, rule.Network, protosJSON, rule.SortOrder)
	if err != nil {
		return rule, fmt.Errorf("create routing rule: %w", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return rule, err
	}
	rule.ID = id
	return rule, nil
}

// Update modifies an existing routing rule.
func (r *RoutingRepo) Update(ctx context.Context, rule model.RoutingRule) (model.RoutingRule, error) {
	domainsJSON, ipsJSON, protosJSON := marshalRuleLists(rule)
	res, err := r.db.ExecContext(ctx, `
		UPDATE routing_rules
		SET name = ?, enabled = ?, outbound_tag = ?, domains_json = ?, ips_json = ?,
		    ports = ?, network = ?, protocols_json = ?, sort_order = ?
		WHERE id = ?
	`, rule.Name, boolToInt(rule.Enabled), rule.OutboundTag, domainsJSON, ipsJSON, rule.Ports, rule.Network, protosJSON, rule.SortOrder, rule.ID)
	if err != nil {
		return rule, fmt.Errorf("update routing rule %d: %w", rule.ID, err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return rule, fmt.Errorf("routing rule %d not found", rule.ID)
	}
	return rule, nil
}

// Delete removes a routing rule by ID.
func (r *RoutingRepo) Delete(ctx context.Context, id int64) error {
	res, err := r.db.ExecContext(ctx, `DELETE FROM routing_rules WHERE id = ?`, id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return fmt.Errorf("routing rule %d not found", id)
	}
	return nil
}

// Reorder updates sort_order according to the slice order of IDs.
func (r *RoutingRepo) Reorder(ctx context.Context, ids []int64) error {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	for idx, id := range ids {
		if _, err := tx.ExecContext(ctx, `UPDATE routing_rules SET sort_order = ? WHERE id = ?`, idx, id); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ApplyPreset replaces routing rules with a named preset ("bypass-iran", "bypass-lan", "clear").
func (r *RoutingRepo) ApplyPreset(ctx context.Context, preset string) ([]model.RoutingRule, error) {
	var desired []model.RoutingRule
	switch preset {
	case "bypass-iran":
		desired = []model.RoutingRule{
			{Name: "Bypass Private LAN", Enabled: true, OutboundTag: "direct", IPs: []string{"geoip:private"}, SortOrder: 0},
			{Name: "Block Ads", Enabled: true, OutboundTag: "block", Domains: []string{"geosite:category-ads-all"}, SortOrder: 1},
			{Name: "Bypass Iran Domains", Enabled: true, OutboundTag: "direct", Domains: []string{"geosite:ir"}, SortOrder: 2},
			{Name: "Bypass Iran IPs", Enabled: true, OutboundTag: "direct", IPs: []string{"geoip:ir"}, SortOrder: 3},
		}
	case "bypass-lan":
		desired = []model.RoutingRule{
			{Name: "Bypass Private LAN", Enabled: true, OutboundTag: "direct", IPs: []string{"geoip:private"}, SortOrder: 0},
		}
	case "clear":
		desired = nil
	default:
		return nil, fmt.Errorf("unknown routing preset %q", preset)
	}

	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx, `DELETE FROM routing_rules`); err != nil {
		return nil, err
	}

	for _, rule := range desired {
		d, ip, pr := marshalRuleLists(rule)
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO routing_rules (name, enabled, outbound_tag, domains_json, ips_json, ports, network, protocols_json, sort_order)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
		`, rule.Name, boolToInt(rule.Enabled), rule.OutboundTag, d, ip, rule.Ports, rule.Network, pr, rule.SortOrder); err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return r.List(ctx)
}

func marshalRuleLists(rule model.RoutingRule) (string, string, string) {
	d, _ := json.Marshal(nonNilSlice(rule.Domains))
	ip, _ := json.Marshal(nonNilSlice(rule.IPs))
	pr, _ := json.Marshal(nonNilSlice(rule.Protocols))
	return string(d), string(ip), string(pr)
}

func nonNilSlice(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}
