package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"c2ray/internal/model"
)

// BalancerRepo manages Xray load-balancer groups and their profile members.
type BalancerRepo struct {
	db *sql.DB
}

// NewBalancerRepo creates a BalancerRepo backed by Store.
func NewBalancerRepo(s *Store) *BalancerRepo {
	return &BalancerRepo{db: s.DB()}
}

// List returns all balancer groups with their member profile IDs.
func (r *BalancerRepo) List(ctx context.Context) ([]model.BalancerGroup, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT id, name, strategy, fallback_profile_id, created_at
		FROM balancer_groups
		ORDER BY id ASC
	`)
	if err != nil {
		return nil, fmt.Errorf("list balancers: %w", err)
	}
	defer rows.Close()

	var out []model.BalancerGroup
	for rows.Next() {
		var bg model.BalancerGroup
		var fb sql.NullInt64
		if err := rows.Scan(&bg.ID, &bg.Name, &bg.Strategy, &fb, &bg.CreatedAt); err != nil {
			return nil, err
		}
		if fb.Valid {
			v := fb.Int64
			bg.FallbackProfileID = &v
		}
		out = append(out, bg)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	for i := range out {
		members, err := r.listMembers(ctx, out[i].ID)
		if err != nil {
			return nil, err
		}
		out[i].MemberIDs = members
	}
	return out, nil
}

// Get fetches a single balancer group by ID.
func (r *BalancerRepo) Get(ctx context.Context, id int64) (model.BalancerGroup, error) {
	var bg model.BalancerGroup
	var fb sql.NullInt64
	err := r.db.QueryRowContext(ctx, `
		SELECT id, name, strategy, fallback_profile_id, created_at
		FROM balancer_groups
		WHERE id = ?
	`, id).Scan(&bg.ID, &bg.Name, &bg.Strategy, &fb, &bg.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return bg, fmt.Errorf("balancer %d not found: %w", id, err)
	}
	if err != nil {
		return bg, err
	}
	if fb.Valid {
		v := fb.Int64
		bg.FallbackProfileID = &v
	}
	members, err := r.listMembers(ctx, bg.ID)
	if err != nil {
		return bg, err
	}
	bg.MemberIDs = members
	return bg, nil
}

// Create inserts a new balancer group and its member links.
func (r *BalancerRepo) Create(ctx context.Context, bg model.BalancerGroup) (model.BalancerGroup, error) {
	if bg.Strategy == "" {
		bg.Strategy = "leastPing"
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return bg, err
	}
	defer func() { _ = tx.Rollback() }()

	var fb any
	if bg.FallbackProfileID != nil {
		fb = *bg.FallbackProfileID
	}
	res, err := tx.ExecContext(ctx, `
		INSERT INTO balancer_groups (name, strategy, fallback_profile_id)
		VALUES (?, ?, ?)
	`, bg.Name, bg.Strategy, fb)
	if err != nil {
		return bg, fmt.Errorf("create balancer: %w", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return bg, err
	}
	if err := replaceBalancerMembers(ctx, tx, id, bg.MemberIDs); err != nil {
		return bg, err
	}
	if err := tx.Commit(); err != nil {
		return bg, err
	}
	return r.Get(ctx, id)
}

// Update modifies a balancer group and replaces its member list.
func (r *BalancerRepo) Update(ctx context.Context, bg model.BalancerGroup) (model.BalancerGroup, error) {
	if bg.Strategy == "" {
		bg.Strategy = "leastPing"
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return bg, err
	}
	defer func() { _ = tx.Rollback() }()

	var fb any
	if bg.FallbackProfileID != nil {
		fb = *bg.FallbackProfileID
	}
	res, err := tx.ExecContext(ctx, `
		UPDATE balancer_groups SET name = ?, strategy = ?, fallback_profile_id = ?
		WHERE id = ?
	`, bg.Name, bg.Strategy, fb, bg.ID)
	if err != nil {
		return bg, err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return bg, fmt.Errorf("balancer %d not found", bg.ID)
	}
	if err := replaceBalancerMembers(ctx, tx, bg.ID, bg.MemberIDs); err != nil {
		return bg, err
	}
	if err := tx.Commit(); err != nil {
		return bg, err
	}
	return r.Get(ctx, bg.ID)
}

// Delete removes a balancer group.
func (r *BalancerRepo) Delete(ctx context.Context, id int64) error {
	res, err := r.db.ExecContext(ctx, `DELETE FROM balancer_groups WHERE id = ?`, id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return fmt.Errorf("balancer %d not found", id)
	}
	return nil
}

func (r *BalancerRepo) listMembers(ctx context.Context, balancerID int64) ([]int64, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT profile_id FROM balancer_members WHERE balancer_id = ? ORDER BY profile_id ASC
	`, balancerID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	members := []int64{}
	for rows.Next() {
		var pid int64
		if err := rows.Scan(&pid); err != nil {
			return nil, err
		}
		members = append(members, pid)
	}
	return members, rows.Err()
}

func replaceBalancerMembers(ctx context.Context, tx *sql.Tx, balancerID int64, memberIDs []int64) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM balancer_members WHERE balancer_id = ?`, balancerID); err != nil {
		return err
	}
	seen := make(map[int64]bool, len(memberIDs))
	for _, pid := range memberIDs {
		if seen[pid] {
			continue
		}
		seen[pid] = true
		if _, err := tx.ExecContext(ctx, `INSERT INTO balancer_members (balancer_id, profile_id) VALUES (?, ?)`, balancerID, pid); err != nil {
			return err
		}
	}
	return nil
}
