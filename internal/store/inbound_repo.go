package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"c2ray/internal/model"
)

// InboundRepo manages user-defined extra Xray inbounds (SOCKS5, HTTP, Dokodemo-door TProxy/Redirect).
type InboundRepo struct {
	db *sql.DB
}

// NewInboundRepo creates an InboundRepo backed by Store.
func NewInboundRepo(s *Store) *InboundRepo {
	return &InboundRepo{db: s.DB()}
}

// List returns all configured extra inbounds ordered by id.
func (r *InboundRepo) List(ctx context.Context) ([]model.ExtraInbound, error) {
	const q = `
		SELECT id, tag, remark, enabled, protocol, listen, port, udp, sniffing,
		       tproxy, username, password, target_profile_id, created_at
		FROM extra_inbounds
		ORDER BY id ASC
	`
	rows, err := r.db.QueryContext(ctx, q)
	if err != nil {
		return nil, fmt.Errorf("list extra inbounds: %w", err)
	}
	defer rows.Close()

	var out []model.ExtraInbound
	for rows.Next() {
		item, err := scanExtraInbound(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

// Get returns a single extra inbound by ID.
func (r *InboundRepo) Get(ctx context.Context, id int64) (model.ExtraInbound, error) {
	const q = `
		SELECT id, tag, remark, enabled, protocol, listen, port, udp, sniffing,
		       tproxy, username, password, target_profile_id, created_at
		FROM extra_inbounds
		WHERE id = ?
	`
	item, err := scanExtraInbound(r.db.QueryRowContext(ctx, q, id))
	if errors.Is(err, sql.ErrNoRows) {
		return item, fmt.Errorf("inbound %d not found: %w", id, err)
	}
	return item, err
}

// Create inserts a new extra inbound and assigns a deterministic tag if empty.
func (r *InboundRepo) Create(ctx context.Context, in model.ExtraInbound) (model.ExtraInbound, error) {
	normalizeExtraInbound(&in)
	var target any
	if in.TargetProfileID != nil && *in.TargetProfileID > 0 {
		target = *in.TargetProfileID
	}
	res, err := r.db.ExecContext(ctx, `
		INSERT INTO extra_inbounds (
			tag, remark, enabled, protocol, listen, port, udp, sniffing,
			tproxy, username, password, target_profile_id
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, in.Tag, in.Remark, boolToInt(in.Enabled), in.Protocol, in.Listen, in.Port,
		boolToInt(in.UDP), boolToInt(in.Sniffing), in.TProxy, in.Username, in.Password, target)
	if err != nil {
		return in, fmt.Errorf("create extra inbound: %w", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return in, err
	}
	if in.Tag == "" {
		tag := fmt.Sprintf("extra-in-%d", id)
		_, _ = r.db.ExecContext(ctx, `UPDATE extra_inbounds SET tag = ? WHERE id = ?`, tag, id)
	}
	return r.Get(ctx, id)
}

// Update modifies an existing extra inbound.
func (r *InboundRepo) Update(ctx context.Context, in model.ExtraInbound) (model.ExtraInbound, error) {
	normalizeExtraInbound(&in)
	if in.Tag == "" {
		in.Tag = fmt.Sprintf("extra-in-%d", in.ID)
	}
	var target any
	if in.TargetProfileID != nil && *in.TargetProfileID > 0 {
		target = *in.TargetProfileID
	}
	res, err := r.db.ExecContext(ctx, `
		UPDATE extra_inbounds
		SET tag = ?, remark = ?, enabled = ?, protocol = ?, listen = ?, port = ?,
		    udp = ?, sniffing = ?, tproxy = ?, username = ?, password = ?, target_profile_id = ?
		WHERE id = ?
	`, in.Tag, in.Remark, boolToInt(in.Enabled), in.Protocol, in.Listen, in.Port,
		boolToInt(in.UDP), boolToInt(in.Sniffing), in.TProxy, in.Username, in.Password, target, in.ID)
	if err != nil {
		return in, fmt.Errorf("update extra inbound %d: %w", in.ID, err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return in, fmt.Errorf("inbound %d not found", in.ID)
	}
	return r.Get(ctx, in.ID)
}

// Delete removes an extra inbound by ID.
func (r *InboundRepo) Delete(ctx context.Context, id int64) error {
	res, err := r.db.ExecContext(ctx, `DELETE FROM extra_inbounds WHERE id = ?`, id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return fmt.Errorf("inbound %d not found", id)
	}
	return nil
}

func normalizeExtraInbound(in *model.ExtraInbound) {
	in.Protocol = strings.ToLower(strings.TrimSpace(in.Protocol))
	switch in.Protocol {
	case "socks", "http", "dokodemo-door":
	default:
		in.Protocol = "socks"
	}
	in.Listen = strings.TrimSpace(in.Listen)
	if in.Listen == "" {
		in.Listen = "0.0.0.0"
	}
	in.TProxy = strings.ToLower(strings.TrimSpace(in.TProxy))
	if in.Protocol != "dokodemo-door" {
		in.TProxy = ""
	}
	if in.Remark == "" {
		in.Remark = fmt.Sprintf("%s:%d", strings.ToUpper(in.Protocol), in.Port)
	}
}

func scanExtraInbound(s rowScanner) (model.ExtraInbound, error) {
	var in model.ExtraInbound
	var enabled, udp, sniffing int
	var target sql.NullInt64
	err := s.Scan(
		&in.ID, &in.Tag, &in.Remark, &enabled, &in.Protocol, &in.Listen, &in.Port,
		&udp, &sniffing, &in.TProxy, &in.Username, &in.Password, &target, &in.CreatedAt,
	)
	if err != nil {
		return in, err
	}
	in.Enabled = enabled != 0
	in.UDP = udp != 0
	in.Sniffing = sniffing != 0
	if target.Valid {
		v := target.Int64
		in.TargetProfileID = &v
	}
	return in, nil
}
