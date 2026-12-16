package packet

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"
)

func buildSampleIPv4TCPPacket(payload []byte) []byte {
	// 20B IPv4 + 32B TCP (with 12B options: NOP, NOP, Kind-8 Timestamp) + payload
	ipLen := 20
	tcpLen := 32
	total := ipLen + tcpLen + len(payload)
	pkt := make([]byte, total)

	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(total))
	binary.BigEndian.PutUint16(pkt[4:6], 0x1234)
	pkt[8] = 128 // Windows default TTL
	pkt[9] = 6   // TCP
	copy(pkt[12:16], []byte{192, 168, 66, 101})
	copy(pkt[16:20], []byte{104, 17, 147, 22})

	tcp := pkt[20:]
	binary.BigEndian.PutUint16(tcp[0:2], 54321)
	binary.BigEndian.PutUint16(tcp[2:4], 443)
	binary.BigEndian.PutUint32(tcp[4:8], 100001)
	binary.BigEndian.PutUint32(tcp[8:12], 200001)
	tcp[12] = byte((tcpLen / 4) << 4)
	tcp[13] = TCPFlagPSH | TCPFlagACK
	binary.BigEndian.PutUint16(tcp[14:16], 64240)
	// TCP options: NOP, NOP, TS (10B)
	tcp[20] = 1
	tcp[21] = 1
	tcp[22] = 8
	tcp[23] = 10
	binary.BigEndian.PutUint32(tcp[24:28], 99887766)
	binary.BigEndian.PutUint32(tcp[28:32], 55443322)
	copy(tcp[32:], payload)

	_ = RecalcChecksums(pkt)
	return pkt
}

func TestBuildDecoyPacket_AllDropModes(t *testing.T) {
	origPayload := []byte("REAL-CLIENTHELLO")
	orig := buildSampleIPv4TCPPacket(origPayload)
	decoyPayload := []byte("FAKE-DECOY-CH-CHESS")

	modes := []struct {
		mode       string
		ttl        int
		wantIHL    int
		wantTCPHdr int
		wantTTL    uint8
		wantTCPOk  bool
	}{
		{"ipopt-nop", 0, 24, 32, 128, true},
		{"ipopt-nop40", 0, 60, 32, 128, true},
		{"ipopt-ra", 0, 24, 32, 128, true},
		{"ipopt-rr", 0, 28, 32, 128, true},
		{"ipopt-rr39", 0, 60, 32, 128, true},
		{"ipopt-ts", 0, 28, 32, 128, true},
		{"ipopt-ts36", 0, 56, 32, 128, true},
		{"ipopt-lsrr", 0, 28, 32, 128, true},
		{"ipopt-ssrr", 0, 28, 32, 128, true},
		{"ipopt-exp", 0, 24, 32, 128, true},
		{"ipopt-sec", 0, 32, 32, 128, true},
		{"ttl", 8, 20, 32, 8, true},
		{"badsum", 0, 20, 32, 128, false},
		{"md5sig", 0, 20, 52, 128, true},
		{"ttl:8+rto", 0, 20, 32, 8, true},
	}

	origID := binary.BigEndian.Uint16(orig[4:6])

	for _, tc := range modes {
		t.Run(tc.mode, func(t *testing.T) {
			spec, err := ParseDropMode(tc.mode, tc.ttl)
			if err != nil {
				t.Fatalf("ParseDropMode(%q) failed: %v", tc.mode, err)
			}
			out, err := BuildDecoyPacket(orig, decoyPayload, spec, 7)
			if err != nil {
				t.Fatalf("BuildDecoyPacket(%q) failed: %v", tc.mode, err)
			}

			gotID := binary.BigEndian.Uint16(out[4:6])
			if gotID != origID-7 {
				t.Fatalf("%s: decoy IP ID = 0x%04x, want 0x%04x (ascending before origID)", tc.mode, gotID, origID-7)
			}

			ipOK, tcpOK := VerifyChecksums(out)
			if !ipOK {
				t.Fatalf("%s: invalid IPv4 header checksum", tc.mode)
			}
			if tcpOK != tc.wantTCPOk {
				t.Fatalf("%s: tcpOK=%v, want %v", tc.mode, tcpOK, tc.wantTCPOk)
			}

			parsed, err := ParsePacket(out)
			if err != nil {
				t.Fatalf("%s: ParsePacket failed: %v", tc.mode, err)
			}
			if parsed.IPHeaderLen != tc.wantIHL {
				t.Fatalf("%s: IHL=%d, want %d", tc.mode, parsed.IPHeaderLen, tc.wantIHL)
			}
			if parsed.TCPHeaderLen != tc.wantTCPHdr {
				t.Fatalf("%s: TCPHeaderLen=%d, want %d", tc.mode, parsed.TCPHeaderLen, tc.wantTCPHdr)
			}
			if parsed.IPTTL != tc.wantTTL {
				t.Fatalf("%s: TTL=%d, want %d", tc.mode, parsed.IPTTL, tc.wantTTL)
			}
			if parsed.Seq != 100001 || parsed.Ack != 200001 {
				t.Fatalf("%s: Seq/Ack altered (%d/%d)", tc.mode, parsed.Seq, parsed.Ack)
			}
			if !parsed.Options.HasTimestamp || parsed.Options.TSval != 99887766 || parsed.Options.TSecr != 55443322 {
				t.Fatalf("%s: TCP Timestamps not preserved: %+v", tc.mode, parsed.Options)
			}
			if parsed.DstIP != netip.MustParseAddr("104.17.147.22") || parsed.DstPort != 443 {
				t.Fatalf("%s: unexpected dst %v:%d", tc.mode, parsed.DstIP, parsed.DstPort)
			}
			if !bytes.Equal(parsed.Payload, decoyPayload) {
				t.Fatalf("%s: payload mismatch", tc.mode)
			}
		})
	}
}

func TestParseDropMode_SuffixesAndICMPInnerSrcPort(t *testing.T) {
	sp, err := ParseDropMode("ipopt-rr+frag", 0)
	if err != nil || sp.Kind != DropIPOptRR || !sp.FragReal || sp.Name != "ipopt-rr+frag" {
		t.Fatalf("unexpected ipopt-rr+frag spec: %+v err=%v", sp, err)
	}
	sp2, err := ParseDropMode("ttl:8+frag", 0)
	if err != nil || sp2.Kind != DropTTL || sp2.TTL != 8 || !sp2.FragReal || sp2.Name != "ttl:8+frag" {
		t.Fatalf("unexpected ttl:8+frag spec: %+v err=%v", sp2, err)
	}
	sp3, err := ParseDropMode("ttl:8+rto+hex", 0)
	if err != nil || sp3.Kind != DropTTL || sp3.TTL != 8 || !sp3.RTORetransmit || !sp3.HexDecoy || sp3.Name != "ttl:8+rto+hex" {
		t.Fatalf("unexpected ttl:8+rto+hex spec: %+v err=%v", sp3, err)
	}
	sp4, err := ParseDropMode("ipopt-rr39@50ms", 0)
	if err != nil || sp4.Kind != DropIPOptRR39 || sp4.DelayOverrideMs != 50 || sp4.Name != "ipopt-rr39@50ms" {
		t.Fatalf("unexpected ipopt-rr39@50ms spec: %+v err=%v", sp4, err)
	}
	sp5, err := ParseDropMode("ttl:7+wseq@50ms", 0)
	if err != nil || sp5.Kind != DropTTL || sp5.TTL != 7 || !sp5.WrongSeq || sp5.DelayOverrideMs != 50 || sp5.Name != "ttl:7+wseq@50ms" {
		t.Fatalf("unexpected ttl:7+wseq@50ms spec: %+v err=%v", sp5, err)
	}
	for _, d222Mode := range []string{"ttl:10+d222+rto", "ttl:9+d222@140ms", "ipopt-nop+d222+rto", "ttl:9+d222+rto+hex", "ipopt-rr+d222@0ms"} {
		spD, derr := ParseDropMode(d222Mode, 0)
		if derr != nil || !spD.Decoy222 || spD.Name != d222Mode {
			t.Fatalf("ParseDropMode(%q) = (%+v, %v), want Decoy222=true", d222Mode, spD, derr)
		}
	}
	spZero, err := ParseDropMode("ttl:10+d222@0ms", 0)
	if err != nil || !spZero.HasDelayOverride || spZero.DelayOverrideMs != 0 || spZero.Name != "ttl:10+d222@0ms" {
		t.Fatalf("ParseDropMode(@0ms) = (%+v, %v)", spZero, err)
	}
	orig := buildSampleIPv4TCPPacket([]byte("REAL-CH"))
	decoyPayload := []byte("DECOY-12345")
	wseqPkt, err := BuildDecoyPacket(orig, decoyPayload, sp5, 1)
	if err != nil {
		t.Fatalf("BuildDecoyPacket(+wseq) failed: %v", err)
	}
	ipOK, tcpOK := VerifyChecksums(wseqPkt)
	if !ipOK || !tcpOK {
		t.Fatalf("+wseq checksum invalid: ip=%v tcp=%v", ipOK, tcpOK)
	}
	parsedWSeq, err := ParsePacket(wseqPkt)
	if err != nil {
		t.Fatalf("ParsePacket(+wseq) failed: %v", err)
	}
	if parsedWSeq.Seq != 100001-uint32(len(decoyPayload)) {
		t.Fatalf("+wseq Seq = %d, want %d", parsedWSeq.Seq, 100001-uint32(len(decoyPayload)))
	}
	if _, err := ParseDropMode("ttl:8@9999ms", 0); err == nil {
		t.Fatal("expected out-of-range delay error")
	}

	// Build ICMP Type 11 Time Exceeded wrapping a 20B inner IPv4 + 8B TCP prefix (srcPort=54321).
	pkt := make([]byte, 20+8+20+8)
	pkt[0] = 0x45
	pkt[9] = 1 // ICMP
	copy(pkt[12:16], []byte{10, 202, 9, 80})
	pkt[20] = 11 // Time Exceeded
	inner := pkt[28:]
	inner[0] = 0x45
	inner[9] = 6 // TCP
	binary.BigEndian.PutUint16(inner[20:22], 54321)

	icmpType, srcIP, port, ok := ParseICMPInnerSrcPort(pkt)
	if !ok || icmpType != 11 || srcIP != "10.202.9.80" || port != 54321 {
		t.Fatalf("ParseICMPInnerSrcPort = (%d, %q, %d, %v)", icmpType, srcIP, port, ok)
	}
}
