package controller

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"sync"
	"time"
)

// LogEntry represents a single structured log record stored in the ring buffer and broadcast over SSE.
type LogEntry struct {
	Seq     uint64         `json:"seq"`
	Time    string         `json:"time"`
	Level   string         `json:"level"`
	Message string         `json:"msg"`
	Attrs   map[string]any `json:"attrs,omitempty"`
}

// Event is a typed real-time message published to SSE subscribers.
type Event struct {
	Type string `json:"type"`
	Data any    `json:"data"`
}

// EventHub manages an in-memory log ring buffer and broadcasts live events (log, status, probe, scan)
// to connected UI clients without ever blocking the producer.
type EventHub struct {
	mu       sync.RWMutex
	ring     []LogEntry
	capacity int
	seq      uint64
	subs     map[chan Event]struct{}
	levelVar *slog.LevelVar
	tee      slog.Handler
}

// NewEventHub creates an EventHub with the specified log capacity and optional stderr tee writer.
func NewEventHub(capacity int, initialLevel slog.Level, teeWriter io.Writer) *EventHub {
	if capacity <= 0 {
		capacity = 500
	}
	lv := &slog.LevelVar{}
	lv.Set(initialLevel)
	var tee slog.Handler
	if teeWriter != nil {
		tee = slog.NewTextHandler(teeWriter, &slog.HandlerOptions{Level: lv})
	}
	return &EventHub{
		ring:     make([]LogEntry, 0, capacity),
		capacity: capacity,
		subs:     make(map[chan Event]struct{}),
		levelVar: lv,
		tee:      tee,
	}
}

// SetLevel updates the live minimum logging level.
func (h *EventHub) SetLevel(levelStr string) {
	switch levelStr {
	case "debug":
		h.levelVar.Set(slog.LevelDebug)
	case "warn":
		h.levelVar.Set(slog.LevelWarn)
	case "error":
		h.levelVar.Set(slog.LevelError)
	default:
		h.levelVar.Set(slog.LevelInfo)
	}
}

// Logger returns an *slog.Logger wired to this EventHub.
func (h *EventHub) Logger() *slog.Logger {
	return slog.New(&hubHandler{hub: h})
}

// RecentLogs returns a snapshot copy of all buffered log entries in chronological order.
func (h *EventHub) RecentLogs() []LogEntry {
	h.mu.RLock()
	defer h.mu.RUnlock()
	out := make([]LogEntry, len(h.ring))
	copy(out, h.ring)
	return out
}

// ClearLogs empties the in-memory ring buffer.
func (h *EventHub) ClearLogs() {
	h.mu.Lock()
	h.ring = h.ring[:0]
	h.mu.Unlock()
}

// Subscribe registers a new non-blocking event channel. Call Unsubscribe when done.
func (h *EventHub) Subscribe() chan Event {
	ch := make(chan Event, 128)
	h.mu.Lock()
	h.subs[ch] = struct{}{}
	h.mu.Unlock()
	return ch
}

// Unsubscribe removes and closes a subscriber channel.
func (h *EventHub) Unsubscribe(ch chan Event) {
	h.mu.Lock()
	if _, ok := h.subs[ch]; ok {
		delete(h.subs, ch)
		close(ch)
	}
	h.mu.Unlock()
}

// Publish sends an event to all subscribers, dropping messages for slow consumers.
func (h *EventHub) Publish(evType string, data any) {
	ev := Event{Type: evType, Data: data}
	h.mu.RLock()
	for ch := range h.subs {
		select {
		case ch <- ev:
		default:
		}
	}
	h.mu.RUnlock()
}

func (h *EventHub) appendLog(entry LogEntry) {
	h.mu.Lock()
	h.seq++
	entry.Seq = h.seq
	if len(h.ring) >= h.capacity {
		copy(h.ring, h.ring[1:])
		h.ring[len(h.ring)-1] = entry
	} else {
		h.ring = append(h.ring, entry)
	}
	h.mu.Unlock()
	h.Publish("log", entry)
}

type hubHandler struct {
	hub   *EventHub
	attrs []slog.Attr
	group string
}

func (hh *hubHandler) Enabled(ctx context.Context, lvl slog.Level) bool {
	return lvl >= hh.hub.levelVar.Level()
}

func (hh *hubHandler) Handle(ctx context.Context, r slog.Record) error {
	if hh.hub.tee != nil && hh.hub.tee.Enabled(ctx, r.Level) {
		_ = hh.hub.tee.Handle(ctx, r)
	}
	attrs := make(map[string]any)
	addAttr := func(a slog.Attr) {
		k := a.Key
		if hh.group != "" {
			k = hh.group + "." + k
		}
		v := a.Value.Resolve()
		switch v.Kind() {
		case slog.KindAny:
			if errVal, ok := v.Any().(error); ok {
				attrs[k] = errVal.Error()
			} else if _, merr := json.Marshal(v.Any()); merr == nil {
				attrs[k] = v.Any()
			} else {
				attrs[k] = fmt.Sprint(v.Any())
			}
		case slog.KindDuration:
			attrs[k] = v.Duration().String()
		case slog.KindTime:
			attrs[k] = v.Time().Format(time.RFC3339)
		default:
			attrs[k] = v.Any()
		}
	}
	for _, a := range hh.attrs {
		addAttr(a)
	}
	r.Attrs(func(a slog.Attr) bool {
		addAttr(a)
		return true
	})

	t := r.Time
	if t.IsZero() {
		t = time.Now()
	}
	hh.hub.appendLog(LogEntry{
		Time:    t.Format("15:04:05.000"),
		Level:   r.Level.String(),
		Message: r.Message,
		Attrs:   attrs,
	})
	return nil
}

func (hh *hubHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	cp := make([]slog.Attr, 0, len(hh.attrs)+len(attrs))
	cp = append(cp, hh.attrs...)
	cp = append(cp, attrs...)
	return &hubHandler{hub: hh.hub, attrs: cp, group: hh.group}
}

func (hh *hubHandler) WithGroup(name string) slog.Handler {
	g := name
	if hh.group != "" {
		g = hh.group + "." + name
	}
	return &hubHandler{hub: hh.hub, attrs: hh.attrs, group: g}
}
