package scheduler

import (
	"context"
	"fmt"
	"time"

	"c2ray/internal/model"
	"c2ray/internal/xray/updater"
)

// Dependencies wires storage and refresh actions into the periodic Scheduler.
type Dependencies struct {
	GetSettings         func(ctx context.Context) (model.AppSettings, error)
	ListSubscriptions   func(ctx context.Context) ([]model.Subscription, error)
	RefreshSubscription func(ctx context.Context, id int64) error
	GetGeoStatus        func() updater.GeoStatus
	UpdateGeo           func(ctx context.Context) error
	OnMaintenance       func(ctx context.Context)
	OnLog               func(level, msg string)
}

// Scheduler triggers periodic subscription refreshes, geo-asset updates, and disk hygiene.
type Scheduler struct {
	deps        Dependencies
	lastMaintAt time.Time
}

// New builds a Scheduler with the given dependencies.
func New(deps Dependencies) *Scheduler {
	return &Scheduler{deps: deps}
}

// Run ticks every 60 seconds until ctx is cancelled.
func (s *Scheduler) Run(ctx context.Context) {
	ticker := time.NewTicker(60 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.Tick(ctx, time.Now().UTC())
		}
	}
}

// Tick evaluates due subscription and geo update schedules once.
func (s *Scheduler) Tick(ctx context.Context, now time.Time) {
	if s.deps.ListSubscriptions != nil && s.deps.RefreshSubscription != nil {
		subs, err := s.deps.ListSubscriptions(ctx)
		if err == nil {
			for _, sub := range subs {
				if sub.UpdateIntervalMin <= 0 || sub.URL == "" {
					continue
				}
				due := sub.LastUpdatedAt == nil || now.Sub(*sub.LastUpdatedAt) >= time.Duration(sub.UpdateIntervalMin)*time.Minute
				if !due {
					continue
				}
				if err := s.deps.RefreshSubscription(ctx, sub.ID); err != nil {
					if s.deps.OnLog != nil {
						s.deps.OnLog("warn", fmt.Sprintf("scheduled refresh for %q failed: %v", sub.Name, err))
					}
				} else if s.deps.OnLog != nil {
					s.deps.OnLog("info", fmt.Sprintf("scheduled refresh completed for %q", sub.Name))
				}
			}
		}
	}

	if s.deps.GetSettings != nil && s.deps.GetGeoStatus != nil && s.deps.UpdateGeo != nil {
		settings, err := s.deps.GetSettings(ctx)
		if err == nil && settings.Geo.AutoUpdateHours > 0 {
			geo := s.deps.GetGeoStatus()
			if geo.GeoIP.Exists && geo.GeoIP.UpdatedAt != nil {
				age := now.Sub(*geo.GeoIP.UpdatedAt)
				if age >= time.Duration(settings.Geo.AutoUpdateHours)*time.Hour {
					if err := s.deps.UpdateGeo(ctx); err != nil && s.deps.OnLog != nil {
						s.deps.OnLog("warn", fmt.Sprintf("scheduled geo update failed: %v", err))
					} else if err == nil && s.deps.OnLog != nil {
						s.deps.OnLog("info", "scheduled geoip/geosite update completed")
					}
				}
			}
		}
	}

	if s.deps.OnMaintenance != nil && (s.lastMaintAt.IsZero() || now.Sub(s.lastMaintAt) >= 6*time.Hour) {
		s.lastMaintAt = now
		s.deps.OnMaintenance(ctx)
	}
}
