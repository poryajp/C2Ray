package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

// AuthRepo persists the single admin password hash in SQLite.
type AuthRepo struct {
	db *sql.DB
}

// NewAuthRepo creates an AuthRepo backed by Store.
func NewAuthRepo(s *Store) *AuthRepo {
	return &AuthRepo{db: s.DB()}
}

// GetPasswordHash returns the stored Argon2id PHC hash, or "" if not configured yet.
func (r *AuthRepo) GetPasswordHash(ctx context.Context) (string, error) {
	var hash string
	err := r.db.QueryRowContext(ctx, `SELECT password_hash FROM auth_state WHERE id = 1`).Scan(&hash)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("read password hash: %w", err)
	}
	return hash, nil
}

// SetPasswordHash stores or replaces the admin password hash.
func (r *AuthRepo) SetPasswordHash(ctx context.Context, hash string) error {
	_, err := r.db.ExecContext(ctx, `
		INSERT INTO auth_state (id, password_hash, updated_at)
		VALUES (1, ?, CURRENT_TIMESTAMP)
		ON CONFLICT(id) DO UPDATE SET password_hash = excluded.password_hash, updated_at = CURRENT_TIMESTAMP
	`, hash)
	if err != nil {
		return fmt.Errorf("save password hash: %w", err)
	}
	return nil
}
