package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"c2ray/internal/model"
)

// SubscriptionRepo manages subscription groups in SQLite.
type SubscriptionRepo struct {
	db *sql.DB
}

// NewSubscriptionRepo creates a SubscriptionRepo backed by Store.
func NewSubscriptionRepo(s *Store) *SubscriptionRepo {
	return &SubscriptionRepo{db: s.DB()}
}

// List returns all subscriptions ordered by sort_order, id, including their profile counts.
func (r *SubscriptionRepo) List(ctx context.Context) ([]model.Subscription, error) {
	const q = `
		SELECT s.id, s.name, s.url, s.user_agent, s.update_interval_min,
		       s.filter_regex, s.exclude_regex, s.use_proxy,
		       s.upload_used, s.download_used, s.total_bytes,
		       s.expire_at, s.last_updated_at, s.sort_order, s.created_at,
		       COUNT(p.id) AS profile_count
		FROM subscriptions s
		LEFT JOIN profiles p ON p.subscription_id = s.id
		GROUP BY s.id
		ORDER BY s.sort_order ASC, s.id ASC
	`
	rows, err := r.db.QueryContext(ctx, q)
	if err != nil {
		return nil, fmt.Errorf("list subscriptions: %w", err)
	}
	defer rows.Close()

	var out []model.Subscription
	for rows.Next() {
		sub, err := scanSubscription(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, sub)
	}
	return out, rows.Err()
}

// Get fetches a single subscription by ID.
func (r *SubscriptionRepo) Get(ctx context.Context, id int64) (model.Subscription, error) {
	const q = `
		SELECT s.id, s.name, s.url, s.user_agent, s.update_interval_min,
		       s.filter_regex, s.exclude_regex, s.use_proxy,
		       s.upload_used, s.download_used, s.total_bytes,
		       s.expire_at, s.last_updated_at, s.sort_order, s.created_at,
		       (SELECT COUNT(1) FROM profiles p WHERE p.subscription_id = s.id) AS profile_count
		FROM subscriptions s
		WHERE s.id = ?
	`
	row := r.db.QueryRowContext(ctx, q, id)
	sub, err := scanSubscription(row)
	if errors.Is(err, sql.ErrNoRows) {
		return sub, fmt.Errorf("subscription %d not found: %w", id, err)
	}
	return sub, err
}

// Create inserts a new subscription and returns the created record.
func (r *SubscriptionRepo) Create(ctx context.Context, sub model.Subscription) (model.Subscription, error) {
	const q = `
		INSERT INTO subscriptions (name, url, user_agent, update_interval_min, filter_regex, exclude_regex, use_proxy, sort_order)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)
	`
	res, err := r.db.ExecContext(ctx, q,
		sub.Name, sub.URL, sub.UserAgent, sub.UpdateIntervalMin,
		sub.FilterRegex, sub.ExcludeRegex, boolToInt(sub.UseProxy), sub.SortOrder,
	)
	if err != nil {
		return sub, fmt.Errorf("create subscription: %w", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return sub, err
	}
	return r.Get(ctx, id)
}

// Update modifies editable subscription settings.
func (r *SubscriptionRepo) Update(ctx context.Context, sub model.Subscription) (model.Subscription, error) {
	const q = `
		UPDATE subscriptions
		SET name = ?, url = ?, user_agent = ?, update_interval_min = ?,
		    filter_regex = ?, exclude_regex = ?, use_proxy = ?, sort_order = ?
		WHERE id = ?
	`
	res, err := r.db.ExecContext(ctx, q,
		sub.Name, sub.URL, sub.UserAgent, sub.UpdateIntervalMin,
		sub.FilterRegex, sub.ExcludeRegex, boolToInt(sub.UseProxy), sub.SortOrder, sub.ID,
	)
	if err != nil {
		return sub, fmt.Errorf("update subscription %d: %w", sub.ID, err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return sub, fmt.Errorf("subscription %d not found", sub.ID)
	}
	return r.Get(ctx, sub.ID)
}

// Delete removes a subscription (and cascades to its profiles).
func (r *SubscriptionRepo) Delete(ctx context.Context, id int64) error {
	res, err := r.db.ExecContext(ctx, `DELETE FROM subscriptions WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("delete subscription %d: %w", id, err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return fmt.Errorf("subscription %d not found", id)
	}
	return nil
}

// UpdateSyncMeta updates traffic usage, expiry, and last_updated_at after a successful fetch.
func (r *SubscriptionRepo) UpdateSyncMeta(ctx context.Context, id int64, up, down, total int64, expireAt *time.Time) error {
	const q = `
		UPDATE subscriptions
		SET upload_used = ?, download_used = ?, total_bytes = ?, expire_at = ?, last_updated_at = CURRENT_TIMESTAMP
		WHERE id = ?
	`
	var expVal any
	if expireAt != nil {
		expVal = *expireAt
	}
	_, err := r.db.ExecContext(ctx, q, up, down, total, expVal, id)
	return err
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanSubscription(s rowScanner) (model.Subscription, error) {
	var sub model.Subscription
	var useProxy int
	var exp, lastUp sql.NullTime
	err := s.Scan(
		&sub.ID, &sub.Name, &sub.URL, &sub.UserAgent, &sub.UpdateIntervalMin,
		&sub.FilterRegex, &sub.ExcludeRegex, &useProxy,
		&sub.UploadUsed, &sub.DownloadUsed, &sub.TotalBytes,
		&exp, &lastUp, &sub.SortOrder, &sub.CreatedAt, &sub.ProfileCount,
	)
	if err != nil {
		return sub, err
	}
	sub.UseProxy = useProxy != 0
	if exp.Valid {
		t := exp.Time
		sub.ExpireAt = &t
	}
	if lastUp.Valid {
		t := lastUp.Time
		sub.LastUpdatedAt = &t
	}
	return sub, nil
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
