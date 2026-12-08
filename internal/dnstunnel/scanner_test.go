package dnstunnel

import (
	"encoding/binary"
	"net"
	"testing"
	"time"
)

func TestParseResolversAndCIDRs(t *testing.T) {
	raw := `
# comment line
1.1.1.1
1.1.1.1:53
[2606:4700:4700::1111]:53
192.0.2.0/29
bad-entry
`
	list, truncated, invalid := ParseResolversAndCIDRs(raw, 100)
	if truncated {
		t.Fatalf("did not expect truncation")
	}
	if invalid != 1 {
		t.Fatalf("expected 1 invalid entry, got %d", invalid)
	}
	// 1.1.1.1:53 + [2606:4700:4700::1111]:53 + 6 usable hosts in 192.0.2.0/29 = 8
	if len(list) != 8 {
		t.Fatalf("expected 8 normalized resolvers, got %d: %+v", len(list), list)
	}

	// Verify truncation cap
	capped, trunc2, _ := ParseResolversAndCIDRs("10.0.0.0/24", 10)
	if !trunc2 || len(capped) != 10 {
		t.Fatalf("expected truncation at 10, got len=%d trunc=%v", len(capped), trunc2)
	}
}

func TestParseWDScanLine(t *testing.T) {
	ev, fields := ParseWDScanLine("2026/12/08 WD_SCAN event=valid resolver=1.1.1.1:53 transport=udp")
	if ev != "valid" || fields["resolver"] != "1.1.1.1:53" || fields["transport"] != "udp" {
		t.Fatalf("unexpected WD_SCAN parse: ev=%q fields=%+v", ev, fields)
	}
	ev2, fields2 := ParseWDScanLine("WD_SCAN event=complete total=100 valid=12 rejected=88")
	if ev2 != "complete" || fields2["valid"] != "12" || fields2["rejected"] != "88" {
		t.Fatalf("unexpected WD_SCAN complete parse: ev=%q fields=%+v", ev2, fields2)
	}
}

func TestQuickDNSScanAgainstMockUDPServer(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()

	go func() {
		buf := make([]byte, 512)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil || n < 12 {
				return
			}
			resp := make([]byte, n)
			copy(resp, buf[:n])
			resp[2] |= 0x80 // QR=1 (response)
			_, _ = pc.WriteTo(resp, addr)
		}
	}()

	scanner := NewScanner(nil, t.TempDir(), t.TempDir(), nil)
	ev, err := scanner.Scan(t.Context(), ScanRequest{
		Mode:        ScanModeQuick,
		Resolvers:   []string{pc.LocalAddr().String()},
		Transport:   "udp",
		Concurrency: 2,
		TimeoutMs:   1500,
		MaxResults:  10,
	})
	if err != nil {
		t.Fatalf("Scan failed: %v", err)
	}
	if ev.Valid != 1 || len(ev.Results) != 1 || ev.Results[0].Resolver != pc.LocalAddr().String() {
		t.Fatalf("unexpected scan results: %+v", ev)
	}
	if ev.AutoTune == nil || ev.AutoTune.SuccessRatePct != 100 {
		t.Fatalf("unexpected auto_tune: %+v", ev.AutoTune)
	}

	// Verify DNS packet builder sanity
	txID, pkt := buildDNSQueryPacket("example.com")
	if binary.BigEndian.Uint16(pkt[0:2]) != txID || len(pkt) < 17 {
		t.Fatalf("invalid DNS query packet")
	}
}

func TestComputeAutoTuneScenarios(t *testing.T) {
	tcpOnly := ComputeAutoTune(EngineCottenDNS, 10, []ScanResultItem{
		{Resolver: "1.1.1.1:53", Transport: "tcp", RTTMs: 120},
	})
	if tcpOnly.SuggestedPreset != "tcp-survival" || tcpOnly.SuggestedTransport != "tcp" {
		t.Fatalf("expected tcp-survival recommendation, got %+v", tcpOnly)
	}

	highRTT := ComputeAutoTune(EngineSoar, 10, []ScanResultItem{
		{Resolver: "1.1.1.1:53", Transport: "udp", RTTMs: 450},
	})
	if highRTT.SuggestedPreset != "conservative" || highRTT.SuggestedMaxQName != 101 {
		t.Fatalf("expected conservative Soar recommendation, got %+v", highRTT)
	}

	fast := ComputeAutoTune(EngineCottenDNS, 10, []ScanResultItem{
		{Resolver: "1.1.1.1:53", Transport: "udp", RTTMs: 45},
		{Resolver: "8.8.8.8:53", Transport: "udp", RTTMs: 65},
	})
	if fast.SuggestedPreset != "speed" {
		t.Fatalf("expected speed recommendation, got %+v", fast)
	}
	_ = time.Second
}
