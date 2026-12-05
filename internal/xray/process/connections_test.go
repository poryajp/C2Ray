package process

import "testing"

func TestParseAccessLogLineAndRingBounds(t *testing.T) {
	line1 := "2026/11/25 17:15:01.123 from 127.0.0.1:51234 accepted tcp:www.google.com:443 [socks-in -> proxy]"
	entry, ok := ParseAccessLogLine(line1)
	if !ok {
		t.Fatalf("expected line1 to parse")
	}
	if entry.Source != "127.0.0.1:51234" || entry.Network != "tcp" || entry.Destination != "www.google.com:443" || entry.Inbound != "socks-in" || entry.Outbound != "proxy" {
		t.Fatalf("unexpected parsed entry: %+v", entry)
	}

	line2 := "2026/11/25 17:15:02.456 from udp:192.168.1.5:5353 accepted udp:8.8.8.8:53 [extra-in-1 >> pinned-2]"
	entry2, ok := ParseAccessLogLine(line2)
	if !ok {
		t.Fatalf("expected line2 to parse")
	}
	if entry2.Source != "192.168.1.5:5353" || entry2.Network != "udp" || entry2.Outbound != "pinned-2" {
		t.Fatalf("unexpected parsed entry2: %+v", entry2)
	}

	if _, ok := ParseAccessLogLine("normal info log without connection"); ok {
		t.Fatalf("expected non-access line to be ignored")
	}
	if IsInternalAPIAccessLine(line1) || IsInternalAPIAccessLine(line2) {
		t.Fatalf("expected regular socks-in/extra-in lines not to be treated as internal API polling")
	}

	apiLine1 := "2026/11/25 18:15:01.123 from 127.0.0.1:54321 accepted tcp:127.0.0.1:10085 [api-in -> api]"
	if !IsInternalAPIAccessLine(apiLine1) {
		t.Fatalf("expected apiLine1 to be flagged as internal API access line")
	}
	if _, ok := ParseAccessLogLine(apiLine1); ok {
		t.Fatalf("expected apiLine1 not to be parsed as a live user connection")
	}

	apiLine2 := "2026/11/25 18:15:01.123 from tcp:127.0.0.1:54321 accepted tcp:127.0.0.1:10085 [api-in >> api]"
	if !IsInternalAPIAccessLine(apiLine2) {
		t.Fatalf("expected apiLine2 to be flagged as internal API access line")
	}
	if _, ok := ParseAccessLogLine(apiLine2); ok {
		t.Fatalf("expected apiLine2 not to be parsed as a live user connection")
	}

	bypassLine := "2026/11/25 18:15:02.123 from 127.0.0.1:54322 accepted tcp:1.2.3.4:443 [tun-bypass-in -> direct]"
	if !IsInternalAPIAccessLine(bypassLine) {
		t.Fatalf("expected bypassLine to be flagged as internal access line")
	}
	if _, ok := ParseAccessLogLine(bypassLine); ok {
		t.Fatalf("expected bypassLine not to be parsed as a live user connection")
	}

	ring := NewConnectionRing(3)
	for i := 0; i < 5; i++ {
		ring.Append(ConnectionEntry{Destination: "example.com:443", Outbound: "proxy"})
	}
	list := ring.List()
	if len(list) != 3 {
		t.Fatalf("expected ring capacity 3, got %d", len(list))
	}
	if list[0].ID != 5 || list[2].ID != 3 {
		t.Fatalf("expected reverse-chronological IDs 5..3, got %d..%d", list[0].ID, list[2].ID)
	}
	ring.Clear()
	if len(ring.List()) != 0 {
		t.Fatalf("expected empty ring after Clear")
	}
}
