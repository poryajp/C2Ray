package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
)

// APIToken describes a stored automation API token (without exposing the raw secret).
type APIToken struct {
	ID         int64      `json:"id"`
	Name       string     `json:"name"`
	Prefix     string     `json:"prefix"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
	CreatedAt  time.Time  `json:"created_at"`
}

// TokenRepo manages Bearer API tokens for external automation.
type TokenRepo struct {
	db *sql.DB
}

// NewTokenRepo creates a TokenRepo backed by Store.
func NewTokenRepo(s *Store) *TokenRepo {
	return &TokenRepo{db: s.DB()}
}

// Create generates a new random c2r_ token, stores its SHA-256 hash, and returns the raw secret once.
func (r *TokenRepo) Create(ctx context.Context, name string) (rawToken string, meta APIToken, err error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return "", meta, errors.New("token name is required")
	}

	var buf [32]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", meta, err
	}
	rawToken = "c2r_" + hex.EncodeToString(buf[:])
	prefix := rawToken[:12]
	hash := hashToken(rawToken)

	res, err := r.db.ExecContext(ctx, `
		INSERT INTO api_tokens (name, token_hash, prefix) VALUES (?, ?, ?)
	`, name, hash, prefix)
	if err != nil {
		return "", meta, fmt.Errorf("create api token: %w", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return "", meta, err
	}

	err = r.db.QueryRowContext(ctx, `
		SELECT id, name, prefix, last_used_at, created_at FROM api_tokens WHERE id = ?
	`, id).Scan(&meta.ID, &meta.Name, &meta.Prefix, &sql.NullTime{}, &meta.CreatedAt)
	if err != nil {
		return "", meta, err
	}
	return rawToken, meta, nil
}

// List returns all API token metadata ordered newest first.
func (r *TokenRepo) List(ctx context.Context) ([]APIToken, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT id, name, prefix, last_used_at, created_at
		FROM api_tokens
		ORDER BY id DESC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []APIToken
	for rows.Next() {
		var t APIToken
		var lastUsed sql.NullTime
		if err := rows.Scan(&t.ID, &t.Name, &t.Prefix, &lastUsed, &t.CreatedAt); err != nil {
			return nil, err
		}
		if lastUsed.Valid {
			tm := lastUsed.Time
			t.LastUsedAt = &tm
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// Delete revokes an API token by ID.
func (r *TokenRepo) Delete(ctx context.Context, id int64) error {
	res, err := r.db.ExecContext(ctx, `DELETE FROM api_tokens WHERE id = ?`, id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return fmt.Errorf("token %d not found", id)
	}
	return nil
}

// Validate checks a raw Bearer token against stored hashes and updates last_used_at.
func (r *TokenRepo) Validate(ctx context.Context, rawToken string) (bool, error) {
	if !strings.HasPrefix(rawToken, "c2r_") {
		return false, nil
	}
	hash := hashToken(rawToken)
	var id int64
	err := r.db.QueryRowContext(ctx, `SELECT id FROM api_tokens WHERE token_hash = ?`, hash).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	_, _ = r.db.ExecContext(ctx, `UPDATE api_tokens SET last_used_at = CURRENT_TIMESTAMP WHERE id = ?`, id)
	return true, nil
}

func hashToken(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}
