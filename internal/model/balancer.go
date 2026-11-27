package model

import "time"

// BalancerGroup represents a multi-outbound Xray load balancer group.
type BalancerGroup struct {
	ID                int64     `json:"id"`
	Name              string    `json:"name"`
	Strategy          string    `json:"strategy"`
	FallbackProfileID *int64    `json:"fallback_profile_id,omitempty"`
	MemberIDs         []int64   `json:"member_ids"`
	CreatedAt         time.Time `json:"created_at"`
}
