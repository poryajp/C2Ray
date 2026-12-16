package spoof

import (
	"testing"
	"time"
)

func TestRotator_DistributionAndAdaptiveCooldown(t *testing.T) {
	modes := []string{"md5sig+d222", "ipopt-ra+d222", "ipopt-rr+d222"}
	r, err := NewRotator(modes, 9, 10, 50)
	if err != nil {
		t.Fatalf("NewRotator failed: %v", err)
	}

	now := time.Now()
	r.nowFn = func() time.Time { return now }

	seen := make(map[string]int)
	settleSeen := make(map[int]int)
	for i := 0; i < 120; i++ {
		sp, settle := r.Pick()
		seen[sp.Name]++
		settleSeen[settle]++
		if settle < 10 || settle > 50 {
			t.Fatalf("settle %d out of [10, 50]", settle)
		}
	}
	for _, m := range modes {
		if seen[m] == 0 {
			t.Fatalf("expected mode %q to be picked over 120 draws, got 0", m)
		}
	}
	if len(settleSeen) < 5 {
		t.Fatalf("expected randomized settle jitter, only saw %d distinct values", len(settleSeen))
	}

	// Trigger 3 consecutive failures on ipopt-rr+d222 -> must enter cooldown and never be picked
	r.RecordOutcome("ipopt-rr+d222", false)
	r.RecordOutcome("ipopt-rr+d222", false)
	r.RecordOutcome("ipopt-rr+d222", false)

	for i := 0; i < 50; i++ {
		sp, _ := r.Pick()
		if sp.Name == "ipopt-rr+d222" {
			t.Fatal("cooldown entry ipopt-rr+d222 was picked while other healthy entries exist")
		}
	}

	// Advance clock past 30s cooldown -> must become eligible again
	now = now.Add(31 * time.Second)
	r.RecordOutcome("ipopt-rr+d222", true)
	snap := r.Snapshot()
	foundHealthy := false
	for _, st := range snap {
		if st.Name == "ipopt-rr+d222" && !st.OnCooldown && st.Successes == 1 && st.Failures == 3 && st.ConsecutiveFails == 0 {
			foundHealthy = true
		}
	}
	if !foundHealthy {
		t.Fatalf("unexpected snapshot after recovery: %+v", snap)
	}
}
