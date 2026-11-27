package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"c2ray/internal/model"
	"c2ray/internal/share"
)

// ProfileFilter narrows ProfileRepo.List queries.
type ProfileFilter struct {
	SubscriptionID *int64
	DefaultOnly    bool
	Search         string
}

// ProfileRepo manages proxy profiles and active selection in SQLite.
type ProfileRepo struct {
	db *sql.DB
}

// NewProfileRepo creates a ProfileRepo backed by Store.
func NewProfileRepo(s *Store) *ProfileRepo {
	return &ProfileRepo{db: s.DB()}
}

// List returns profiles joined with any latest test_results.
func (r *ProfileRepo) List(ctx context.Context, filter ProfileFilter) ([]model.Profile, error) {
	var where []string
	var args []any

	if filter.DefaultOnly {
		where = append(where, "p.subscription_id IS NULL")
	} else if filter.SubscriptionID != nil {
		where = append(where, "p.subscription_id = ?")
		args = append(args, *filter.SubscriptionID)
	}
	if q := strings.TrimSpace(filter.Search); q != "" {
		where = append(where, "(LOWER(p.remark) LIKE ? OR LOWER(p.address) LIKE ? OR LOWER(p.protocol) LIKE ?)")
		pat := "%" + strings.ToLower(q) + "%"
		args = append(args, pat, pat, pat)
	}

	whereSQL := ""
	if len(where) > 0 {
		whereSQL = "WHERE " + strings.Join(where, " AND ")
	}

	query := fmt.Sprintf(`
		SELECT p.id, p.subscription_id, p.remark, p.protocol, p.address, p.port,
		       p.network, p.security, p.settings_json, p.share_link,
		       p.is_custom, p.is_active, p.sort_order, p.created_at, p.updated_at,
		       tr.tcping_ms, tr.delay_ms, tr.speed_mbps, tr.exit_ip, tr.exit_country,
		       tr.error, tr.tcping_error, tr.delay_error, tr.speed_error, tr.tested_at
		FROM profiles p
		LEFT JOIN test_results tr ON tr.profile_id = p.id
		%s
		ORDER BY p.sort_order ASC, p.id ASC
	`, whereSQL)

	rows, err := r.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("list profiles: %w", err)
	}
	defer rows.Close()

	var out []model.Profile
	for rows.Next() {
		p, err := scanProfile(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// Get returns a single profile by ID.
func (r *ProfileRepo) Get(ctx context.Context, id int64) (model.Profile, error) {
	const q = `
		SELECT p.id, p.subscription_id, p.remark, p.protocol, p.address, p.port,
		       p.network, p.security, p.settings_json, p.share_link,
		       p.is_custom, p.is_active, p.sort_order, p.created_at, p.updated_at,
		       tr.tcping_ms, tr.delay_ms, tr.speed_mbps, tr.exit_ip, tr.exit_country,
		       tr.error, tr.tcping_error, tr.delay_error, tr.speed_error, tr.tested_at
		FROM profiles p
		LEFT JOIN test_results tr ON tr.profile_id = p.id
		WHERE p.id = ?
	`
	p, err := scanProfile(r.db.QueryRowContext(ctx, q, id))
	if errors.Is(err, sql.ErrNoRows) {
		return p, fmt.Errorf("profile %d not found: %w", id, err)
	}
	return p, err
}

// GetActive returns the currently active profile, if one is marked active.
func (r *ProfileRepo) GetActive(ctx context.Context) (*model.Profile, error) {
	const q = `
		SELECT p.id, p.subscription_id, p.remark, p.protocol, p.address, p.port,
		       p.network, p.security, p.settings_json, p.share_link,
		       p.is_custom, p.is_active, p.sort_order, p.created_at, p.updated_at,
		       tr.tcping_ms, tr.delay_ms, tr.speed_mbps, tr.exit_ip, tr.exit_country,
		       tr.error, tr.tcping_error, tr.delay_error, tr.speed_error, tr.tested_at
		FROM profiles p
		LEFT JOIN test_results tr ON tr.profile_id = p.id
		WHERE p.is_active = 1
		LIMIT 1
	`
	p, err := scanProfile(r.db.QueryRowContext(ctx, q))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &p, nil
}

// Create inserts a single profile and returns the stored row.
func (r *ProfileRepo) Create(ctx context.Context, p model.Profile) (model.Profile, error) {
	list, err := r.CreateBatch(ctx, []model.Profile{p})
	if err != nil {
		return p, err
	}
	return list[0], nil
}

// CreateBatch inserts multiple profiles inside a single transaction.
func (r *ProfileRepo) CreateBatch(ctx context.Context, profiles []model.Profile) ([]model.Profile, error) {
	if len(profiles) == 0 {
		return nil, nil
	}

	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	const ins = `
		INSERT INTO profiles (
			subscription_id, remark, protocol, address, port, network, security,
			settings_json, share_link, is_custom, is_active, sort_order
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`
	stmt, err := tx.PrepareContext(ctx, ins)
	if err != nil {
		return nil, err
	}
	defer stmt.Close()

	ids := make([]int64, 0, len(profiles))
	for i := range profiles {
		p := profiles[i]
		normalizeProfileDefaults(&p)
		settingsJSON, err := json.Marshal(p.Settings)
		if err != nil {
			return nil, fmt.Errorf("marshal profile settings: %w", err)
		}
		var subID any
		if p.SubscriptionID != nil {
			subID = *p.SubscriptionID
		}
		res, err := stmt.ExecContext(ctx,
			subID, p.Remark, p.Protocol, p.Address, p.Port, p.Network, p.Security,
			string(settingsJSON), p.ShareLink, boolToInt(p.IsCustom), boolToInt(p.IsActive), p.SortOrder,
		)
		if err != nil {
			return nil, fmt.Errorf("insert profile %q: %w", p.Remark, err)
		}
		id, err := res.LastInsertId()
		if err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}

	if err := tx.Commit(); err != nil {
		return nil, err
	}

	out := make([]model.Profile, 0, len(ids))
	for _, id := range ids {
		p, err := r.Get(ctx, id)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, nil
}

// Update modifies a profile's fields and serialized share link.
func (r *ProfileRepo) Update(ctx context.Context, p model.Profile) (model.Profile, error) {
	normalizeProfileDefaults(&p)
	settingsJSON, err := json.Marshal(p.Settings)
	if err != nil {
		return p, err
	}
	if !p.IsCustom {
		if link, err := share.Serialize(p); err == nil {
			p.ShareLink = link
		}
	}

	var subID any
	if p.SubscriptionID != nil {
		subID = *p.SubscriptionID
	}

	const q = `
		UPDATE profiles
		SET subscription_id = ?, remark = ?, protocol = ?, address = ?, port = ?,
		    network = ?, security = ?, settings_json = ?, share_link = ?,
		    is_custom = ?, sort_order = ?, updated_at = CURRENT_TIMESTAMP
		WHERE id = ?
	`
	res, err := r.db.ExecContext(ctx, q,
		subID, p.Remark, p.Protocol, p.Address, p.Port,
		p.Network, p.Security, string(settingsJSON), p.ShareLink,
		boolToInt(p.IsCustom), p.SortOrder, p.ID,
	)
	if err != nil {
		return p, fmt.Errorf("update profile %d: %w", p.ID, err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return p, fmt.Errorf("profile %d not found", p.ID)
	}
	return r.Get(ctx, p.ID)
}

// Delete deletes a single profile by ID.
func (r *ProfileRepo) Delete(ctx context.Context, id int64) error {
	res, err := r.db.ExecContext(ctx, `DELETE FROM profiles WHERE id = ?`, id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return fmt.Errorf("profile %d not found", id)
	}
	return nil
}

// BulkDelete deletes multiple profiles by ID.
func (r *ProfileRepo) BulkDelete(ctx context.Context, ids []int64) (int64, error) {
	if len(ids) == 0 {
		return 0, nil
	}
	placeholders := make([]string, len(ids))
	args := make([]any, len(ids))
	for i, id := range ids {
		placeholders[i] = "?"
		args[i] = id
	}
	q := fmt.Sprintf("DELETE FROM profiles WHERE id IN (%s)", strings.Join(placeholders, ","))
	res, err := r.db.ExecContext(ctx, q, args...)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// Reorder updates sort_order for profiles according to the given ID slice.
func (r *ProfileRepo) Reorder(ctx context.Context, ids []int64) error {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	for idx, id := range ids {
		if _, err := tx.ExecContext(ctx, `UPDATE profiles SET sort_order = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?`, idx, id); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// MoveGroup reassigns profiles to a target subscription group (or NULL for Default).
func (r *ProfileRepo) MoveGroup(ctx context.Context, ids []int64, subID *int64) (int64, error) {
	if len(ids) == 0 {
		return 0, nil
	}
	placeholders := make([]string, len(ids))
	args := make([]any, 0, len(ids)+1)
	if subID != nil {
		args = append(args, *subID)
	} else {
		args = append(args, nil)
	}
	for i, id := range ids {
		placeholders[i] = "?"
		args = append(args, id)
	}
	q := fmt.Sprintf("UPDATE profiles SET subscription_id = ?, updated_at = CURRENT_TIMESTAMP WHERE id IN (%s)", strings.Join(placeholders, ","))
	res, err := r.db.ExecContext(ctx, q, args...)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// Clone duplicates an existing profile with a " (Copy)" remark and inactive status.
func (r *ProfileRepo) Clone(ctx context.Context, id int64) (model.Profile, error) {
	src, err := r.Get(ctx, id)
	if err != nil {
		return model.Profile{}, err
	}
	src.ID = 0
	src.IsActive = false
	src.Remark = src.Remark + " (Copy)"
	src.SortOrder++
	return r.Create(ctx, src)
}

// Deduplicate removes duplicate profiles (matching share.Fingerprint) within the requested filter scope,
// always preserving active profiles and preferring the lowest tested latency.
func (r *ProfileRepo) Deduplicate(ctx context.Context, filter ProfileFilter) (int64, error) {
	list, err := r.List(ctx, filter)
	if err != nil {
		return 0, err
	}
	bestByFP := make(map[string]model.Profile, len(list))
	var deleteIDs []int64

	better := func(a, b model.Profile) bool {
		if a.IsActive != b.IsActive {
			return a.IsActive
		}
		aDelay := 999999
		if a.TestResult != nil && a.TestResult.DelayMS != nil && *a.TestResult.DelayMS > 0 {
			aDelay = *a.TestResult.DelayMS
		}
		bDelay := 999999
		if b.TestResult != nil && b.TestResult.DelayMS != nil && *b.TestResult.DelayMS > 0 {
			bDelay = *b.TestResult.DelayMS
		}
		if aDelay != bDelay {
			return aDelay < bDelay
		}
		aPing := 999999
		if a.TestResult != nil && a.TestResult.TCPingMS != nil && *a.TestResult.TCPingMS > 0 {
			aPing = *a.TestResult.TCPingMS
		}
		bPing := 999999
		if b.TestResult != nil && b.TestResult.TCPingMS != nil && *b.TestResult.TCPingMS > 0 {
			bPing = *b.TestResult.TCPingMS
		}
		if aPing != bPing {
			return aPing < bPing
		}
		return a.SortOrder < b.SortOrder || a.ID < b.ID
	}

	for _, p := range list {
		fp := share.Fingerprint(p)
		existing, ok := bestByFP[fp]
		if !ok {
			bestByFP[fp] = p
			continue
		}
		if better(p, existing) {
			deleteIDs = append(deleteIDs, existing.ID)
			bestByFP[fp] = p
		} else {
			deleteIDs = append(deleteIDs, p.ID)
		}
	}
	if len(deleteIDs) == 0 {
		return 0, nil
	}
	return r.BulkDelete(ctx, deleteIDs)
}

// FindFastest selects the profile with the lowest positive Real Delay (falling back to lowest positive TCPing)
// inside the requested filter scope.
func (r *ProfileRepo) FindFastest(ctx context.Context, filter ProfileFilter) (*model.Profile, error) {
	list, err := r.List(ctx, filter)
	if err != nil {
		return nil, err
	}
	var bestDelay *model.Profile
	bestDelayMS := 999999
	var bestPing *model.Profile
	bestPingMS := 999999

	for i := range list {
		p := &list[i]
		if p.TestResult == nil {
			continue
		}
		if p.TestResult.DelayMS != nil && *p.TestResult.DelayMS > 0 && *p.TestResult.DelayMS < bestDelayMS {
			bestDelayMS = *p.TestResult.DelayMS
			bestDelay = p
		}
		if p.TestResult.TCPingMS != nil && *p.TestResult.TCPingMS > 0 && *p.TestResult.TCPingMS < bestPingMS {
			bestPingMS = *p.TestResult.TCPingMS
			bestPing = p
		}
	}
	if bestDelay != nil {
		return bestDelay, nil
	}
	return bestPing, nil
}

// SetActive marks exactly one profile as active inside a transaction.
func (r *ProfileRepo) SetActive(ctx context.Context, id int64) (model.Profile, error) {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return model.Profile{}, err
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx, `UPDATE profiles SET is_active = 0 WHERE is_active = 1`); err != nil {
		return model.Profile{}, err
	}
	res, err := tx.ExecContext(ctx, `UPDATE profiles SET is_active = 1, updated_at = CURRENT_TIMESTAMP WHERE id = ?`, id)
	if err != nil {
		return model.Profile{}, err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return model.Profile{}, fmt.Errorf("profile %d not found", id)
	}
	if err := tx.Commit(); err != nil {
		return model.Profile{}, err
	}
	return r.Get(ctx, id)
}

// SyncSubscriptionProfiles reconciles a subscription's profiles while preserving test_results and active state.
func (r *ProfileRepo) SyncSubscriptionProfiles(ctx context.Context, subID int64, incoming []model.Profile) (added, updated, removed int, err error) {
	existing, err := r.List(ctx, ProfileFilter{SubscriptionID: &subID})
	if err != nil {
		return 0, 0, 0, err
	}

	existingByFP := make(map[string]model.Profile, len(existing))
	for _, ep := range existing {
		existingByFP[share.Fingerprint(ep)] = ep
	}

	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, 0, 0, err
	}
	defer func() { _ = tx.Rollback() }()

	keptIDs := make(map[int64]bool, len(incoming))
	for idx := range incoming {
		np := incoming[idx]
		np.SubscriptionID = &subID
		np.SortOrder = idx
		normalizeProfileDefaults(&np)

		settingsJSON, mErr := json.Marshal(np.Settings)
		if mErr != nil {
			return 0, 0, 0, mErr
		}

		fp := share.Fingerprint(np)
		if ep, ok := existingByFP[fp]; ok && !keptIDs[ep.ID] {
			keptIDs[ep.ID] = true
			if _, err := tx.ExecContext(ctx, `
				UPDATE profiles
				SET remark = ?, protocol = ?, address = ?, port = ?, network = ?, security = ?,
				    settings_json = ?, share_link = ?, is_custom = ?, sort_order = ?, updated_at = CURRENT_TIMESTAMP
				WHERE id = ?
			`, np.Remark, np.Protocol, np.Address, np.Port, np.Network, np.Security,
				string(settingsJSON), np.ShareLink, boolToInt(np.IsCustom), np.SortOrder, ep.ID); err != nil {
				return 0, 0, 0, err
			}
			updated++
		} else {
			if _, err := tx.ExecContext(ctx, `
				INSERT INTO profiles (
					subscription_id, remark, protocol, address, port, network, security,
					settings_json, share_link, is_custom, is_active, sort_order
				) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?)
			`, subID, np.Remark, np.Protocol, np.Address, np.Port, np.Network, np.Security,
				string(settingsJSON), np.ShareLink, boolToInt(np.IsCustom), np.SortOrder); err != nil {
				return 0, 0, 0, err
			}
			added++
		}
	}

	for _, ep := range existing {
		if !keptIDs[ep.ID] {
			if _, err := tx.ExecContext(ctx, `DELETE FROM profiles WHERE id = ?`, ep.ID); err != nil {
				return 0, 0, 0, err
			}
			removed++
		}
	}

	if err := tx.Commit(); err != nil {
		return 0, 0, 0, err
	}
	return added, updated, removed, nil
}

func normalizeProfileDefaults(p *model.Profile) {
	p.Protocol = strings.ToLower(strings.TrimSpace(p.Protocol))
	if p.Protocol == "aether" {
		if p.Settings.Aether == nil {
			p.Settings.Aether = &model.AetherProfileConfig{Protocol: "masque", Transport: "h3"}
		}
		if p.Settings.Aether.Protocol == "" {
			p.Settings.Aether.Protocol = "masque"
		}
		if p.Network == "" {
			p.Network = p.Settings.Aether.Protocol
		}
		if p.Security == "" {
			if p.Settings.Aether.Transport != "" {
				p.Security = p.Settings.Aether.Transport
			} else {
				p.Security = "h3"
			}
		}
		return
	}
	if p.Network == "" {
		p.Network = p.Settings.Network
	}
	if p.Network == "" {
		p.Network = "tcp"
	}
	if p.Security == "" {
		p.Security = p.Settings.TLS
	}
	if p.Security == "" {
		p.Security = "none"
	}
	if p.Settings.Network == "" {
		p.Settings.Network = p.Network
	}
	if p.Settings.TLS == "" {
		p.Settings.TLS = p.Security
	}
}

func scanProfile(s rowScanner) (model.Profile, error) {
	var p model.Profile
	var subID sql.NullInt64
	var settingsJSON string
	var isCustom, isActive int

	var tcping, delay sql.NullInt64
	var speed sql.NullFloat64
	var exitIP, exitCountry, testErr, tcpingErr, delayErr, speedErr sql.NullString
	var testedAt sql.NullTime

	err := s.Scan(
		&p.ID, &subID, &p.Remark, &p.Protocol, &p.Address, &p.Port,
		&p.Network, &p.Security, &settingsJSON, &p.ShareLink,
		&isCustom, &isActive, &p.SortOrder, &p.CreatedAt, &p.UpdatedAt,
		&tcping, &delay, &speed, &exitIP, &exitCountry,
		&testErr, &tcpingErr, &delayErr, &speedErr, &testedAt,
	)
	if err != nil {
		return p, err
	}

	if subID.Valid {
		id := subID.Int64
		p.SubscriptionID = &id
	}
	p.IsCustom = isCustom != 0
	p.IsActive = isActive != 0
	if settingsJSON != "" {
		_ = json.Unmarshal([]byte(settingsJSON), &p.Settings)
	}

	if testedAt.Valid {
		tr := &model.TestResult{
			ProfileID:   p.ID,
			ExitIP:      exitIP.String,
			ExitCountry: exitCountry.String,
			Error:       testErr.String,
			TCPingError: tcpingErr.String,
			DelayError:  delayErr.String,
			SpeedError:  speedErr.String,
			TestedAt:    testedAt.Time,
		}
		if tcping.Valid {
			v := int(tcping.Int64)
			tr.TCPingMS = &v
		}
		if delay.Valid {
			v := int(delay.Int64)
			tr.DelayMS = &v
		}
		if speed.Valid {
			v := speed.Float64
			tr.SpeedMbps = &v
		}
		p.TestResult = tr
	}

	return p, nil
}
