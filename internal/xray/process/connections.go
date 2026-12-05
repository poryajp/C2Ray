package process

import (
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ConnectionEntry represents a single live proxied/direct/blocked connection parsed from Xray stdout (RAM-only).
type ConnectionEntry struct {
	ID          int64  `json:"id"`
	Timestamp   string `json:"timestamp"`
	Source      string `json:"source"`
	Network     string `json:"network"`
	Destination string `json:"destination"`
	Inbound     string `json:"inbound"`
	Outbound    string `json:"outbound"`
}

// ConnectionRing keeps a bounded in-memory history of live connections with zero disk footprint.
type ConnectionRing struct {
	mu       sync.RWMutex
	entries  []ConnectionEntry
	capacity int
	seq      atomic.Int64
}

// NewConnectionRing allocates a bounded connection ring buffer.
func NewConnectionRing(capacity int) *ConnectionRing {
	if capacity <= 0 {
		capacity = 200
	}
	return &ConnectionRing{
		entries:  make([]ConnectionEntry, 0, capacity),
		capacity: capacity,
	}
}

// Append stores a parsed connection entry, dropping the oldest when full.
func (cr *ConnectionRing) Append(entry ConnectionEntry) ConnectionEntry {
	entry.ID = cr.seq.Add(1)
	if entry.Timestamp == "" {
		entry.Timestamp = time.Now().UTC().Format(time.RFC3339)
	}
	cr.mu.Lock()
	if len(cr.entries) >= cr.capacity {
		copy(cr.entries, cr.entries[1:])
		cr.entries[len(cr.entries)-1] = entry
	} else {
		cr.entries = append(cr.entries, entry)
	}
	cr.mu.Unlock()
	return entry
}

// List returns buffered connections in reverse chronological order (newest first).
func (cr *ConnectionRing) List() []ConnectionEntry {
	cr.mu.RLock()
	defer cr.mu.RUnlock()
	out := make([]ConnectionEntry, len(cr.entries))
	for i := range cr.entries {
		out[len(cr.entries)-1-i] = cr.entries[i]
	}
	return out
}

// Clear resets the in-memory connection history.
func (cr *ConnectionRing) Clear() {
	cr.mu.Lock()
	cr.entries = cr.entries[:0]
	cr.mu.Unlock()
}

// Matches Xray access log lines such as:
// 2026/11/25 17:15:01.123 from 127.0.0.1:51234 accepted tcp:www.google.com:443 [socks-in -> proxy]
// 2026/11/25 17:15:01.123 from tcp:127.0.0.1:51234 accepted udp:8.8.8.8:53 [tun-in >> direct]
var xrayAccessRe = regexp.MustCompile(`from\s+(\S+)\s+accepted\s+(tcp|udp):(\S+)\s+\[([^\s\]]+)\s*(?:->|>>)\s*([^\s\]]+)\]`)

// IsInternalAPIAccessLine reports whether line is an Xray accepted-connection log for internal plumbing (api-in / api / tun-bypass-in).
func IsInternalAPIAccessLine(line string) bool {
	m := xrayAccessRe.FindStringSubmatch(line)
	if len(m) != 6 {
		return false
	}
	return strings.EqualFold(m[4], "api-in") || strings.EqualFold(m[4], "tun-bypass-in") || strings.EqualFold(m[5], "api")
}

// ParseAccessLogLine extracts a ConnectionEntry if line is an Xray accepted-connection access log.
// Internal stats polling and TUN bypass bridge connections are ignored.
func ParseAccessLogLine(line string) (ConnectionEntry, bool) {
	m := xrayAccessRe.FindStringSubmatch(line)
	if len(m) != 6 {
		return ConnectionEntry{}, false
	}
	inbound, outbound := m[4], m[5]
	if strings.EqualFold(inbound, "api-in") || strings.EqualFold(inbound, "tun-bypass-in") || strings.EqualFold(outbound, "api") {
		return ConnectionEntry{}, false
	}
	src := strings.TrimPrefix(strings.TrimPrefix(m[1], "tcp:"), "udp:")
	return ConnectionEntry{
		Timestamp:   time.Now().UTC().Format(time.RFC3339),
		Source:      src,
		Network:     strings.ToLower(m[2]),
		Destination: m[3],
		Inbound:     inbound,
		Outbound:    outbound,
	}, true
}
