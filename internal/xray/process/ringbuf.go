package process

import (
	"sync"
	"time"
)

// LogEntry represents a single captured log line from Xray or c2ray.
type LogEntry struct {
	Timestamp string `json:"timestamp"`
	Source    string `json:"source"`
	Level     string `json:"level"`
	Message   string `json:"message"`
}

// RingBuffer stores the latest N log entries in memory safely across goroutines.
type RingBuffer struct {
	mu       sync.RWMutex
	entries  []LogEntry
	capacity int
}

// NewRingBuffer allocates a bounded log ring buffer.
func NewRingBuffer(capacity int) *RingBuffer {
	if capacity <= 0 {
		capacity = 500
	}
	return &RingBuffer{
		entries:  make([]LogEntry, 0, capacity),
		capacity: capacity,
	}
}

// Append adds an entry, dropping the oldest when full, and returns the recorded entry.
func (rb *RingBuffer) Append(source, level, message string) LogEntry {
	entry := LogEntry{
		Timestamp: time.Now().UTC().Format(time.RFC3339),
		Source:    source,
		Level:     level,
		Message:   message,
	}
	rb.mu.Lock()
	if len(rb.entries) >= rb.capacity {
		copy(rb.entries, rb.entries[1:])
		rb.entries[len(rb.entries)-1] = entry
	} else {
		rb.entries = append(rb.entries, entry)
	}
	rb.mu.Unlock()
	return entry
}

// List returns a copy of all buffered entries in chronological order.
func (rb *RingBuffer) List() []LogEntry {
	rb.mu.RLock()
	defer rb.mu.RUnlock()
	out := make([]LogEntry, len(rb.entries))
	copy(out, rb.entries)
	return out
}

// Clear empties the ring buffer.
func (rb *RingBuffer) Clear() {
	rb.mu.Lock()
	rb.entries = rb.entries[:0]
	rb.mu.Unlock()
}
