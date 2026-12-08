package model

import "time"

// ExtraInbound defines an additional user-configured Xray inbound listener (SOCKS5, HTTP, or Dokodemo-door TProxy/Redirect)
// optionally pinned to a specific outbound profile.
type ExtraInbound struct {
	ID              int64     `json:"id"`
	Tag             string    `json:"tag"`
	Remark          string    `json:"remark"`
	Enabled         bool      `json:"enabled"`
	Protocol        string    `json:"protocol"` // "socks", "http", "dokodemo-door"
	Listen          string    `json:"listen"`
	Port            int       `json:"port"`
	UDP             bool      `json:"udp"`
	Sniffing        bool      `json:"sniffing"`
	TProxy          string    `json:"tproxy,omitempty"` // "", "tproxy", "redirect" (for dokodemo-door)
	Username        string    `json:"username,omitempty"`
	Password        string    `json:"password,omitempty"`
	TargetProfileID *int64    `json:"target_profile_id,omitempty"`
	CreatedAt       time.Time `json:"created_at"`
}

// RoutingSet stores a named snapshot of routing mode, domain strategy, and ordered rules for 1-click switching.
type RoutingSet struct {
	ID             int64         `json:"id"`
	Name           string        `json:"name"`
	Mode           string        `json:"mode"`
	DomainStrategy string        `json:"domain_strategy"`
	Rules          []RoutingRule `json:"rules"`
	CreatedAt      time.Time     `json:"created_at"`
}

// DNSResolverProfile stores a reusable, shared list of recursive DNS resolvers for DNS tunnel profiles.
type DNSResolverProfile struct {
	ID            int64     `json:"id"`
	Name          string    `json:"name"`
	Description   string    `json:"description"`
	Source        string    `json:"source"` // manual, kevinnet, scan, subscription
	Resolvers     []string  `json:"resolvers"`
	ResolverCount int       `json:"resolver_count"`
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
}
