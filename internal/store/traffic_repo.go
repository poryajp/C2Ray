package store

import (
	"context"
	"database/sql"
	"time"
)

// DailyTraffic represents aggregated uplink/downlink bytes for a calendar day.
type DailyTraffic struct {
	Day           string `json:"day"`
	ProfileID     int64  `json:"profile_id"`
	UplinkBytes   int64  `json:"uplink_bytes"`
	DownlinkBytes int64  `json:"downlink_bytes"`
}

// TrafficRepo records and queries daily traffic counters.
type TrafficRepo struct {
	db *sql.DB
}

// NewTrafficRepo creates a TrafficRepo backed by Store.
func NewTrafficRepo(s *Store) *TrafficRepo {
	return &TrafficRepo{db: s.DB()}
}

// AddDaily increments uplink and downlink byte counters for a day and profile.
func (r *TrafficRepo) AddDaily(ctx context.Context, day string, profileID int64, uplink, downlink int64) error {
	if day == "" {
		day = time.Now().UTC().Format("2006-01-02")
	}
	_, err := r.db.ExecContext(ctx, `
		INSERT INTO traffic_daily (day, profile_id, uplink_bytes, downlink_bytes)
		VALUES (?, ?, ?, ?)
		ON CONFLICT(day, profile_id) DO UPDATE SET
			uplink_bytes = traffic_daily.uplink_bytes + excluded.uplink_bytes,
			downlink_bytes = traffic_daily.downlink_bytes + excluded.downlink_bytes
	`, day, profileID, uplink, downlink)
	return err
}

// ListRecent returns daily totals across all profiles for the most recent N days.
func (r *TrafficRepo) ListRecent(ctx context.Context, days int) ([]DailyTraffic, error) {
	if days <= 0 {
		days = 14
	}
	rows, err := r.db.QueryContext(ctx, `
		SELECT day, SUM(uplink_bytes), SUM(downlink_bytes)
		FROM traffic_daily
		GROUP BY day
		ORDER BY day DESC
		LIMIT ?
	`, days)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []DailyTraffic
	for rows.Next() {
		var d DailyTraffic
		if err := rows.Scan(&d.Day, &d.UplinkBytes, &d.DownlinkBytes); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// PruneOlderThan removes daily traffic rows older than keepDays to prevent unbounded SQLite growth.
func (r *TrafficRepo) PruneOlderThan(ctx context.Context, keepDays int) (int64, error) {
	if keepDays <= 0 {
		keepDays = 90
	}
	cutoff := time.Now().UTC().AddDate(0, 0, -keepDays).Format("2006-01-02")
	res, err := r.db.ExecContext(ctx, `DELETE FROM traffic_daily WHERE day < ?`, cutoff)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}
