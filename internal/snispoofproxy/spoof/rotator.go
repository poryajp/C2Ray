package spoof

import (
	"fmt"
	"sync"
	"time"

	"c2ray/internal/snispoofproxy/decoy"
	"c2ray/internal/snispoofproxy/packet"
)

const (
	rotatorInitialWeight  = 100
	rotatorMinWeight      = 10
	rotatorMaxWeight      = 100
	rotatorFailCooldownN  = 3
	rotatorCooldownWindow = 30 * time.Second
)

// RotatorEntryStats exposes a point-in-time snapshot of a strategy's health metrics.
type RotatorEntryStats struct {
	Name             string
	Weight           int
	Successes        int64
	Failures         int64
	ConsecutiveFails int
	OnCooldown       bool
}

type rotatorEntry struct {
	spec             packet.DropSpec
	weight           int
	successes        int64
	failures         int64
	consecutiveFails int
	cooldownUntil    time.Time
}

// Rotator implements Method F (Adaptive Strategy Rotation with Timing Jitter):
// for each outbound connection it picks a DropSpec using crypto/rand weighted sampling
// across verified drop mechanisms, assigns a randomized settle delay in [settleMinMs, settleMaxMs],
// and dynamically adjusts weights based on observed Stage-1/Stage-2 transfer outcomes.
type Rotator struct {
	mu          sync.Mutex
	entries     []*rotatorEntry
	byName      map[string]*rotatorEntry
	settleMinMs int
	settleMaxMs int
	nowFn       func() time.Time
}

// NewRotator constructs an Adaptive Rotator from drop mode strings and settle jitter bounds.
func NewRotator(modes []string, defaultTTL int, settleMinMs, settleMaxMs int) (*Rotator, error) {
	if len(modes) == 0 {
		return nil, fmt.Errorf("rotator requires at least one drop mode")
	}
	if settleMinMs < 0 || settleMaxMs < settleMinMs || settleMaxMs > 2000 {
		return nil, fmt.Errorf("invalid settle jitter range [%d, %d]", settleMinMs, settleMaxMs)
	}

	r := &Rotator{
		entries:     make([]*rotatorEntry, 0, len(modes)),
		byName:      make(map[string]*rotatorEntry, len(modes)),
		settleMinMs: settleMinMs,
		settleMaxMs: settleMaxMs,
		nowFn:       time.Now,
	}

	for _, m := range modes {
		sp, err := packet.ParseDropMode(m, defaultTTL)
		if err != nil {
			return nil, fmt.Errorf("parse rotate_pool mode %q: %w", m, err)
		}
		if _, dup := r.byName[sp.Name]; dup {
			continue
		}
		e := &rotatorEntry{
			spec:   sp,
			weight: rotatorInitialWeight,
		}
		r.entries = append(r.entries, e)
		r.byName[sp.Name] = e
	}
	if len(r.entries) == 0 {
		return nil, fmt.Errorf("rotator pool is empty after deduplication")
	}
	return r, nil
}

// Pick selects a DropSpec by weighted random sampling and chooses a settle delay in ms.
// Entries currently on cooldown are skipped unless every entry is on cooldown.
func (r *Rotator) Pick() (packet.DropSpec, int) {
	r.mu.Lock()
	now := r.nowFn()
	eligible := make([]*rotatorEntry, 0, len(r.entries))
	totalWeight := 0
	for _, e := range r.entries {
		if now.Before(e.cooldownUntil) {
			continue
		}
		eligible = append(eligible, e)
		totalWeight += e.weight
	}
	if len(eligible) == 0 {
		// All entries are on cooldown: fall back to the full pool so traffic never deadlocks.
		for _, e := range r.entries {
			eligible = append(eligible, e)
			totalWeight += e.weight
		}
	}

	chosen := eligible[0]
	if totalWeight > 0 && len(eligible) > 1 {
		if draw, err := decoy.CryptoRandInt(totalWeight); err == nil {
			acc := 0
			for _, e := range eligible {
				acc += e.weight
				if draw < acc {
					chosen = e
					break
				}
			}
		}
	}
	spec := chosen.spec
	minMs, maxMs := r.settleMinMs, r.settleMaxMs
	r.mu.Unlock()

	settleMs := minMs
	if spec.HasDelayOverride {
		settleMs = spec.DelayOverrideMs
	} else if maxMs > minMs {
		if d, err := decoy.CryptoRandInt(maxMs - minMs + 1); err == nil {
			settleMs = minMs + d
		}
	}
	return spec, settleMs
}

// RecordOutcome updates the adaptive weight and cooldown state for strategy name.
func (r *Rotator) RecordOutcome(name string, ok bool) {
	r.mu.Lock()
	defer r.mu.Unlock()

	e, exists := r.byName[name]
	if !exists {
		return
	}
	if ok {
		e.successes++
		e.consecutiveFails = 0
		e.cooldownUntil = time.Time{}
		e.weight += 15
		if e.weight > rotatorMaxWeight {
			e.weight = rotatorMaxWeight
		}
		return
	}

	e.failures++
	e.consecutiveFails++
	e.weight /= 2
	if e.weight < rotatorMinWeight {
		e.weight = rotatorMinWeight
	}
	if e.consecutiveFails >= rotatorFailCooldownN {
		e.cooldownUntil = r.nowFn().Add(rotatorCooldownWindow)
	}
}

// Snapshot returns a copy of current weights and outcome counters for logging/observability.
func (r *Rotator) Snapshot() []RotatorEntryStats {
	r.mu.Lock()
	defer r.mu.Unlock()

	now := r.nowFn()
	out := make([]RotatorEntryStats, len(r.entries))
	for i, e := range r.entries {
		out[i] = RotatorEntryStats{
			Name:             e.spec.Name,
			Weight:           e.weight,
			Successes:        e.successes,
			Failures:         e.failures,
			ConsecutiveFails: e.consecutiveFails,
			OnCooldown:       now.Before(e.cooldownUntil),
		}
	}
	return out
}

// Reset restores all strategy weights to initial values and clears counters and cooldowns.
func (r *Rotator) Reset() {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, e := range r.entries {
		e.weight = rotatorInitialWeight
		e.successes = 0
		e.failures = 0
		e.consecutiveFails = 0
		e.cooldownUntil = time.Time{}
	}
}
