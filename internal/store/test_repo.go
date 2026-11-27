package store

import (
	"context"
	"database/sql"
	"fmt"
	"strings"

	"c2ray/internal/model"
)

// TestResultRepo stores TCPing, Real Delay, Speed, and Exit IP test outputs.
type TestResultRepo struct {
	db *sql.DB
}

// NewTestResultRepo creates a TestResultRepo backed by Store.
func NewTestResultRepo(s *Store) *TestResultRepo {
	return &TestResultRepo{db: s.DB()}
}

// Upsert inserts or updates test_results, preserving non-nil prior metrics not overwritten in this test pass.
func (r *TestResultRepo) Upsert(ctx context.Context, tr model.TestResult) error {
	var tcping, delay any
	var speed any
	if tr.TCPingMS != nil {
		tcping = *tr.TCPingMS
	}
	if tr.DelayMS != nil {
		delay = *tr.DelayMS
	}
	if tr.SpeedMbps != nil {
		speed = *tr.SpeedMbps
	}

	const q = `
		INSERT INTO test_results (
			profile_id, tcping_ms, delay_ms, speed_mbps, exit_ip, exit_country,
			error, tcping_error, delay_error, speed_error, tested_at
		)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
		ON CONFLICT(profile_id) DO UPDATE SET
			tcping_ms = COALESCE(excluded.tcping_ms, test_results.tcping_ms),
			delay_ms = COALESCE(excluded.delay_ms, test_results.delay_ms),
			speed_mbps = COALESCE(excluded.speed_mbps, test_results.speed_mbps),
			exit_ip = CASE WHEN excluded.exit_ip != '' THEN excluded.exit_ip ELSE test_results.exit_ip END,
			exit_country = CASE WHEN excluded.exit_country != '' THEN excluded.exit_country ELSE test_results.exit_country END,
			error = excluded.error,
			tcping_error = CASE WHEN excluded.tcping_ms IS NOT NULL THEN excluded.tcping_error ELSE test_results.tcping_error END,
			delay_error = CASE WHEN excluded.delay_ms IS NOT NULL THEN excluded.delay_error ELSE test_results.delay_error END,
			speed_error = CASE WHEN excluded.speed_mbps IS NOT NULL THEN excluded.speed_error ELSE test_results.speed_error END,
			tested_at = CURRENT_TIMESTAMP
	`
	_, err := r.db.ExecContext(ctx, q,
		tr.ProfileID, tcping, delay, speed, tr.ExitIP, tr.ExitCountry,
		tr.Error, tr.TCPingError, tr.DelayError, tr.SpeedError,
	)
	if err != nil {
		return fmt.Errorf("upsert test result for profile %d: %w", tr.ProfileID, err)
	}
	return nil
}

// ClearMode wipes only the previously stored metric and error for the given test mode
// ("tcping", "delay", or "speed") across profileIDs, preserving all other test columns.
func (r *TestResultRepo) ClearMode(ctx context.Context, mode string, profileIDs []int64) error {
	if len(profileIDs) == 0 {
		return nil
	}

	var setClause string
	switch mode {
	case "tcping":
		setClause = "tcping_ms = NULL, tcping_error = '', error = ''"
	case "delay":
		setClause = "delay_ms = NULL, delay_error = '', error = ''"
	case "speed":
		setClause = "speed_mbps = NULL, speed_error = ''"
	default:
		return fmt.Errorf("unsupported test mode for clear: %q", mode)
	}

	const chunkSize = 500
	for start := 0; start < len(profileIDs); start += chunkSize {
		end := start + chunkSize
		if end > len(profileIDs) {
			end = len(profileIDs)
		}
		chunk := profileIDs[start:end]
		placeholders := make([]string, len(chunk))
		args := make([]any, len(chunk))
		for i, id := range chunk {
			placeholders[i] = "?"
			args[i] = id
		}
		q := fmt.Sprintf(
			`UPDATE test_results SET %s WHERE profile_id IN (%s)`,
			setClause,
			strings.Join(placeholders, ","),
		)
		if _, err := r.db.ExecContext(ctx, q, args...); err != nil {
			return fmt.Errorf("clear %s test results: %w", mode, err)
		}
	}
	return nil
}

// DeleteTimeoutProfiles removes profiles in the target scope whose latest latency test ended in error/timeout.
func (r *TestResultRepo) DeleteTimeoutProfiles(ctx context.Context, subID *int64, defaultOnly bool) (int64, error) {
	scopeCond := "1=1"
	var args []any
	if defaultOnly {
		scopeCond = "subscription_id IS NULL"
	} else if subID != nil {
		scopeCond = "subscription_id = ?"
		args = append(args, *subID)
	}

	q := fmt.Sprintf(`
		DELETE FROM profiles
		WHERE %s
		  AND is_active = 0
		  AND id IN (
			SELECT profile_id FROM test_results
			WHERE (delay_ms IS NOT NULL AND delay_ms <= 0)
			   OR (tcping_ms IS NOT NULL AND tcping_ms <= 0 AND (delay_ms IS NULL OR delay_ms <= 0))
			   OR (error != '' AND (delay_ms IS NULL OR delay_ms <= 0) AND (tcping_ms IS NULL OR tcping_ms <= 0))
		  )
	`, scopeCond)

	res, err := r.db.ExecContext(ctx, q, args...)
	if err != nil {
		return 0, fmt.Errorf("delete timeout profiles: %w", err)
	}
	return res.RowsAffected()
}
