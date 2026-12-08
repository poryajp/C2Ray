package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"c2ray/internal/model"
)

// DNSResolverRepo manages shared DNS resolver profiles in SQLite.
type DNSResolverRepo struct {
	store *Store
}

// NewDNSResolverRepo creates a DNSResolverRepo.
func NewDNSResolverRepo(st *Store) *DNSResolverRepo {
	return &DNSResolverRepo{store: st}
}

func (r *DNSResolverRepo) List(ctx context.Context) ([]model.DNSResolverProfile, error) {
	rows, err := r.store.DB().QueryContext(ctx, `
		SELECT id, name, description, source, resolvers_json, resolver_count, created_at, updated_at
		FROM dns_resolver_profiles
		ORDER BY id ASC
	`)
	if err != nil {
		return nil, fmt.Errorf("list dns_resolver_profiles: %w", err)
	}
	defer rows.Close()

	var out []model.DNSResolverProfile
	for rows.Next() {
		item, err := scanDNSResolverProfile(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

func (r *DNSResolverRepo) Get(ctx context.Context, id int64) (model.DNSResolverProfile, error) {
	row := r.store.DB().QueryRowContext(ctx, `
		SELECT id, name, description, source, resolvers_json, resolver_count, created_at, updated_at
		FROM dns_resolver_profiles
		WHERE id = ?
	`, id)
	item, err := scanDNSResolverProfile(row)
	if errors.Is(err, sql.ErrNoRows) {
		return model.DNSResolverProfile{}, fmt.Errorf("resolver profile %d not found", id)
	}
	return item, err
}

func (r *DNSResolverRepo) GetByName(ctx context.Context, name string) (model.DNSResolverProfile, error) {
	row := r.store.DB().QueryRowContext(ctx, `
		SELECT id, name, description, source, resolvers_json, resolver_count, created_at, updated_at
		FROM dns_resolver_profiles
		WHERE name = ?
	`, strings.TrimSpace(name))
	item, err := scanDNSResolverProfile(row)
	if errors.Is(err, sql.ErrNoRows) {
		return model.DNSResolverProfile{}, fmt.Errorf("resolver profile %q not found", name)
	}
	return item, err
}

func (r *DNSResolverRepo) Create(ctx context.Context, p model.DNSResolverProfile) (model.DNSResolverProfile, error) {
	p.Name = strings.TrimSpace(p.Name)
	if p.Name == "" {
		return model.DNSResolverProfile{}, fmt.Errorf("resolver profile name is required")
	}
	if p.Source == "" {
		p.Source = "manual"
	}
	if p.Resolvers == nil {
		p.Resolvers = []string{}
	}
	raw, err := json.Marshal(p.Resolvers)
	if err != nil {
		return model.DNSResolverProfile{}, err
	}
	res, err := r.store.DB().ExecContext(ctx, `
		INSERT INTO dns_resolver_profiles (name, description, source, resolvers_json, resolver_count)
		VALUES (?, ?, ?, ?, ?)
	`, p.Name, p.Description, p.Source, string(raw), len(p.Resolvers))
	if err != nil {
		return model.DNSResolverProfile{}, fmt.Errorf("create dns_resolver_profile: %w", err)
	}
	id, _ := res.LastInsertId()
	return r.Get(ctx, id)
}

func (r *DNSResolverRepo) Update(ctx context.Context, p model.DNSResolverProfile) (model.DNSResolverProfile, error) {
	p.Name = strings.TrimSpace(p.Name)
	if p.Name == "" {
		return model.DNSResolverProfile{}, fmt.Errorf("resolver profile name is required")
	}
	if p.Source == "" {
		p.Source = "manual"
	}
	if p.Resolvers == nil {
		p.Resolvers = []string{}
	}
	raw, err := json.Marshal(p.Resolvers)
	if err != nil {
		return model.DNSResolverProfile{}, err
	}
	res, err := r.store.DB().ExecContext(ctx, `
		UPDATE dns_resolver_profiles
		SET name = ?, description = ?, source = ?, resolvers_json = ?, resolver_count = ?, updated_at = CURRENT_TIMESTAMP
		WHERE id = ?
	`, p.Name, p.Description, p.Source, string(raw), len(p.Resolvers), p.ID)
	if err != nil {
		return model.DNSResolverProfile{}, fmt.Errorf("update dns_resolver_profile: %w", err)
	}
	affected, _ := res.RowsAffected()
	if affected == 0 {
		return model.DNSResolverProfile{}, fmt.Errorf("resolver profile %d not found", p.ID)
	}
	return r.Get(ctx, p.ID)
}

func (r *DNSResolverRepo) UpsertByName(ctx context.Context, p model.DNSResolverProfile) (model.DNSResolverProfile, error) {
	p.Name = strings.TrimSpace(p.Name)
	if p.Name == "" {
		return model.DNSResolverProfile{}, fmt.Errorf("resolver profile name is required")
	}
	if p.Source == "" {
		p.Source = "manual"
	}
	if p.Resolvers == nil {
		p.Resolvers = []string{}
	}
	raw, err := json.Marshal(p.Resolvers)
	if err != nil {
		return model.DNSResolverProfile{}, err
	}
	_, err = r.store.DB().ExecContext(ctx, `
		INSERT INTO dns_resolver_profiles (name, description, source, resolvers_json, resolver_count)
		VALUES (?, ?, ?, ?, ?)
		ON CONFLICT(name) DO UPDATE SET
			description = excluded.description,
			source = excluded.source,
			resolvers_json = excluded.resolvers_json,
			resolver_count = excluded.resolver_count,
			updated_at = CURRENT_TIMESTAMP
	`, p.Name, p.Description, p.Source, string(raw), len(p.Resolvers))
	if err != nil {
		return model.DNSResolverProfile{}, fmt.Errorf("upsert dns_resolver_profile: %w", err)
	}
	return r.GetByName(ctx, p.Name)
}

func (r *DNSResolverRepo) Delete(ctx context.Context, id int64) error {
	res, err := r.store.DB().ExecContext(ctx, `DELETE FROM dns_resolver_profiles WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("delete dns_resolver_profile: %w", err)
	}
	affected, _ := res.RowsAffected()
	if affected == 0 {
		return fmt.Errorf("resolver profile %d not found", id)
	}
	return nil
}

func scanDNSResolverProfile(row rowScanner) (model.DNSResolverProfile, error) {
	var item model.DNSResolverProfile
	var rawJSON string
	var createdStr, updatedStr any
	if err := row.Scan(
		&item.ID,
		&item.Name,
		&item.Description,
		&item.Source,
		&rawJSON,
		&item.ResolverCount,
		&createdStr,
		&updatedStr,
	); err != nil {
		return model.DNSResolverProfile{}, err
	}
	_ = json.Unmarshal([]byte(rawJSON), &item.Resolvers)
	if item.Resolvers == nil {
		item.Resolvers = []string{}
	}
	item.CreatedAt = parseSQLiteTime(createdStr)
	item.UpdatedAt = parseSQLiteTime(updatedStr)
	return item, nil
}

func parseSQLiteTime(v any) time.Time {
	switch t := v.(type) {
	case time.Time:
		return t
	case string:
		for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02 15:04:05"} {
			if parsed, err := time.Parse(layout, t); err == nil {
				return parsed
			}
		}
	}
	return time.Time{}
}
