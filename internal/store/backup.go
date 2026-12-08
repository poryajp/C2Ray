package store

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"c2ray/internal/model"
	"c2ray/internal/version"
)

// BackupBundle holds a portable JSON snapshot of c2ray configuration, feeds, servers, rules, and balancers.
type BackupBundle struct {
	Version       string               `json:"version"`
	ExportedAt    time.Time            `json:"exported_at"`
	Settings      model.AppSettings    `json:"settings"`
	Subscriptions []model.Subscription `json:"subscriptions"`
	Profiles      []model.Profile      `json:"profiles"`
	RoutingRules        []model.RoutingRule        `json:"routing_rules"`
	Balancers           []model.BalancerGroup      `json:"balancers"`
	DNSResolverProfiles []model.DNSResolverProfile `json:"dns_resolver_profiles,omitempty"`
}

// BackupRestoreSummary reports counts restored by RestoreBackup.
type BackupRestoreSummary struct {
	Subscriptions       int `json:"subscriptions"`
	Profiles            int `json:"profiles"`
	RoutingRules        int `json:"routing_rules"`
	Balancers           int `json:"balancers"`
	DNSResolverProfiles int `json:"dns_resolver_profiles"`
}

// ExportBackup exports all settings, subscriptions, profiles, routing rules, and balancers.
func ExportBackup(ctx context.Context, st *Store) (*BackupBundle, error) {
	settings, err := NewSettingsRepo(st).GetAll(ctx)
	if err != nil {
		return nil, err
	}
	subs, err := NewSubscriptionRepo(st).List(ctx)
	if err != nil {
		return nil, err
	}
	profiles, err := NewProfileRepo(st).List(ctx, ProfileFilter{})
	if err != nil {
		return nil, err
	}
	rules, err := NewRoutingRepo(st).List(ctx)
	if err != nil {
		return nil, err
	}
	bals, err := NewBalancerRepo(st).List(ctx)
	if err != nil {
		return nil, err
	}
	dnsPools, err := NewDNSResolverRepo(st).List(ctx)
	if err != nil {
		return nil, err
	}

	return &BackupBundle{
		Version:             version.Current().Version,
		ExportedAt:          time.Now().UTC(),
		Settings:            settings,
		Subscriptions:       subs,
		Profiles:            profiles,
		RoutingRules:        rules,
		Balancers:           bals,
		DNSResolverProfiles: dnsPools,
	}, nil
}

// RestoreBackup atomically replaces data tables with bundle contents while keeping auth_state and api_tokens intact.
func RestoreBackup(ctx context.Context, st *Store, bundle BackupBundle) (BackupRestoreSummary, error) {
	var summary BackupRestoreSummary
	db := st.DB()

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return summary, err
	}
	defer func() { _ = tx.Rollback() }()

	// Delete children before parents to obey foreign-key constraints cleanly.
	for _, stmt := range []string{
		`DELETE FROM balancer_members`,
		`DELETE FROM balancer_groups`,
		`DELETE FROM test_results`,
		`DELETE FROM profiles`,
		`DELETE FROM subscriptions`,
		`DELETE FROM routing_rules`,
		`DELETE FROM dns_resolver_profiles`,
	} {
		if _, err := tx.ExecContext(ctx, stmt); err != nil {
			return summary, fmt.Errorf("clear table (%s): %w", stmt, err)
		}
	}

	// Restore settings sections
	sections := []struct {
		key string
		val any
	}{
		{"inbounds", bundle.Settings.Inbounds},
		{"geo", bundle.Settings.Geo},
		{"test", bundle.Settings.Test},
		{"routing", bundle.Settings.Routing},
		{"core", bundle.Settings.Core},
		{"fragment", bundle.Settings.Fragment},
		{"mux", bundle.Settings.Mux},
		{"dns", bundle.Settings.DNS},
		{"failover", bundle.Settings.Failover},
		{"tun", bundle.Settings.TUN},
	}
	for _, sec := range sections {
		raw, err := json.Marshal(sec.val)
		if err != nil {
			return summary, err
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO settings (key, value, updated_at) VALUES (?, ?, CURRENT_TIMESTAMP)
			ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = CURRENT_TIMESTAMP
		`, sec.key, string(raw)); err != nil {
			return summary, err
		}
	}

	// Restore subscriptions and map old ID -> new ID
	subIDMap := make(map[int64]int64, len(bundle.Subscriptions))
	for _, sub := range bundle.Subscriptions {
		var expVal, lastUpVal any
		if sub.ExpireAt != nil {
			expVal = *sub.ExpireAt
		}
		if sub.LastUpdatedAt != nil {
			lastUpVal = *sub.LastUpdatedAt
		}
		res, err := tx.ExecContext(ctx, `
			INSERT INTO subscriptions (
				name, url, user_agent, update_interval_min, filter_regex, exclude_regex,
				use_proxy, upload_used, download_used, total_bytes, expire_at, last_updated_at, sort_order
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		`, sub.Name, sub.URL, sub.UserAgent, sub.UpdateIntervalMin, sub.FilterRegex, sub.ExcludeRegex,
			boolToInt(sub.UseProxy), sub.UploadUsed, sub.DownloadUsed, sub.TotalBytes, expVal, lastUpVal, sub.SortOrder)
		if err != nil {
			return summary, err
		}
		newID, _ := res.LastInsertId()
		subIDMap[sub.ID] = newID
		summary.Subscriptions++
	}

	// Restore profiles and map old ID -> new ID
	profIDMap := make(map[int64]int64, len(bundle.Profiles))
	for _, p := range bundle.Profiles {
		normalizeProfileDefaults(&p)
		sJSON, err := json.Marshal(p.Settings)
		if err != nil {
			return summary, err
		}
		var newSubID any
		if p.SubscriptionID != nil {
			if mapped, ok := subIDMap[*p.SubscriptionID]; ok {
				newSubID = mapped
			}
		}
		res, err := tx.ExecContext(ctx, `
			INSERT INTO profiles (
				subscription_id, remark, protocol, address, port, network, security,
				settings_json, share_link, is_custom, is_active, sort_order
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		`, newSubID, p.Remark, p.Protocol, p.Address, p.Port, p.Network, p.Security,
			string(sJSON), p.ShareLink, boolToInt(p.IsCustom), boolToInt(p.IsActive), p.SortOrder)
		if err != nil {
			return summary, err
		}
		newID, _ := res.LastInsertId()
		profIDMap[p.ID] = newID
		summary.Profiles++
	}

	// Restore routing rules
	for _, r := range bundle.RoutingRules {
		d, ip, pr := marshalRuleLists(r)
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO routing_rules (name, enabled, outbound_tag, domains_json, ips_json, ports, network, protocols_json, sort_order)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
		`, r.Name, boolToInt(r.Enabled), r.OutboundTag, d, ip, r.Ports, r.Network, pr, r.SortOrder); err != nil {
			return summary, err
		}
		summary.RoutingRules++
	}

	// Restore balancers
	for _, bg := range bundle.Balancers {
		var fb any
		if bg.FallbackProfileID != nil {
			if mapped, ok := profIDMap[*bg.FallbackProfileID]; ok {
				fb = mapped
			}
		}
		res, err := tx.ExecContext(ctx, `
			INSERT INTO balancer_groups (name, strategy, fallback_profile_id) VALUES (?, ?, ?)
		`, bg.Name, bg.Strategy, fb)
		if err != nil {
			return summary, err
		}
		newBalID, _ := res.LastInsertId()
		var mappedMembers []int64
		for _, oldPID := range bg.MemberIDs {
			if newPID, ok := profIDMap[oldPID]; ok {
				mappedMembers = append(mappedMembers, newPID)
			}
		}
		if err := replaceBalancerMembers(ctx, tx, newBalID, mappedMembers); err != nil {
			return summary, err
		}
		summary.Balancers++
	}

	// Restore DNS resolver profiles
	for _, dp := range bundle.DNSResolverProfiles {
		if dp.Resolvers == nil {
			dp.Resolvers = []string{}
		}
		raw, err := json.Marshal(dp.Resolvers)
		if err != nil {
			return summary, err
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO dns_resolver_profiles (name, description, source, resolvers_json, resolver_count)
			VALUES (?, ?, ?, ?, ?)
		`, dp.Name, dp.Description, dp.Source, string(raw), len(dp.Resolvers)); err != nil {
			return summary, err
		}
		summary.DNSResolverProfiles++
	}

	if err := tx.Commit(); err != nil {
		return summary, err
	}
	return summary, nil
}
