package packet

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

// TCP flag bitmasks (RFC 9293).
const (
	TCPFlagFIN uint8 = 0x01
	TCPFlagSYN uint8 = 0x02
	TCPFlagRST uint8 = 0x04
	TCPFlagPSH uint8 = 0x08
	TCPFlagACK uint8 = 0x10
	TCPFlagURG uint8 = 0x20
	TCPFlagECE uint8 = 0x40
	TCPFlagCWR uint8 = 0x80
)

// WinDivert Address.Flags bitmasks (from windivert.h).
const (
	AddrFlagSniffed     uint8 = 0x01
	AddrFlagOutbound    uint8 = 0x02
	AddrFlagLoopback    uint8 = 0x04
	AddrFlagImpostor    uint8 = 0x08
	AddrFlagIPv6        uint8 = 0x10
	AddrFlagIPChecksum  uint8 = 0x20
	AddrFlagTCPChecksum uint8 = 0x40
)

// DropKind identifies how the decoy packet is discarded by Cloudflare/routers after passing DPI.
type DropKind int

const (
	DropNone DropKind = iota
	DropIPOptNOP
	DropIPOptNOP40
	DropIPOptRA
	DropIPOptRR
	DropIPOptRR39
	DropIPOptTS
	DropIPOptTS36
	DropIPOptLSRR
	DropIPOptSSRR
	DropIPOptExp
	DropIPOptSec
	DropTTL
	DropBadSum
	DropMD5Sig
	DropFragOnly
	DropControlReinject
	DropControlDecoyOnly
)

// DropSpec pairs a DropKind with optional parameters (TTL, Hybrid +frag, +rto, +hex, +wseq, +d222, @delayMs).
type DropSpec struct {
	Kind               DropKind
	TTL                uint8
	FragReal           bool
	RTORetransmit      bool
	HexDecoy           bool
	WrongSeq           bool
	Decoy222           bool
	DelayOverrideMs    int
	HasDelayOverride   bool
	OverrideTargetSNI  string
	OverrideDecoySNI   string
	OverrideHexPayload string
	FragCutOverride    int
	Name               string
}

// ParseDropMode converts a config/CLI drop mode string and TTL into a DropSpec.
// Supports optional suffixes in any order: "+frag", "+rto", "+hex", "+wseq", "+d222", "@<N>ms"
// (e.g. "ttl:10+d222+rto", "ipopt-nop+d222@140ms").
func ParseDropMode(mode string, ttl int) (DropSpec, error) {
	m := strings.ToLower(strings.TrimSpace(mode))
	if m == "" {
		return DropSpec{}, errors.New("empty drop mode")
	}

	var (
		fragReal      bool
		rtoRetransmit bool
		hexDecoy      bool
		wrongSeq      bool
		decoy222      bool
		delayMs       int
		hasDelay      bool
	)

	// Strip optional @<N>ms, +frag, +rto, +hex, +wseq suffixes.
	for {
		if idx := strings.LastIndex(m, "@"); idx != -1 {
			suf := m[idx+1:]
			if !strings.HasSuffix(suf, "ms") {
				return DropSpec{}, fmt.Errorf("invalid delay suffix in %q (expected @<N>ms)", mode)
			}
			msStr := strings.TrimSuffix(suf, "ms")
			v, err := strconv.Atoi(msStr)
			if err != nil || v < 0 || v > 2000 {
				return DropSpec{}, fmt.Errorf("delay override %q out of [0, 2000]ms", suf)
			}
			if hasDelay {
				return DropSpec{}, fmt.Errorf("duplicate delay suffix in %q", mode)
			}
			delayMs = v
			hasDelay = true
			m = m[:idx]
			continue
		}
		if strings.HasSuffix(m, "+frag") {
			if fragReal {
				return DropSpec{}, fmt.Errorf("duplicate +frag in %q", mode)
			}
			fragReal = true
			m = strings.TrimSuffix(m, "+frag")
			continue
		}
		if strings.HasSuffix(m, "+rto") {
			if rtoRetransmit {
				return DropSpec{}, fmt.Errorf("duplicate +rto in %q", mode)
			}
			rtoRetransmit = true
			m = strings.TrimSuffix(m, "+rto")
			continue
		}
		if strings.HasSuffix(m, "+hex") {
			if hexDecoy {
				return DropSpec{}, fmt.Errorf("duplicate +hex in %q", mode)
			}
			hexDecoy = true
			m = strings.TrimSuffix(m, "+hex")
			continue
		}
		if strings.HasSuffix(m, "+wseq") {
			if wrongSeq {
				return DropSpec{}, fmt.Errorf("duplicate +wseq in %q", mode)
			}
			wrongSeq = true
			m = strings.TrimSuffix(m, "+wseq")
			continue
		}
		if strings.HasSuffix(m, "+d222") {
			if decoy222 {
				return DropSpec{}, fmt.Errorf("duplicate +d222 in %q", mode)
			}
			decoy222 = true
			m = strings.TrimSuffix(m, "+d222")
			continue
		}
		break
	}

	var spec DropSpec
	switch m {
	case "ipopt-nop":
		spec = DropSpec{Kind: DropIPOptNOP, Name: "ipopt-nop"}
	case "ipopt-nop40":
		spec = DropSpec{Kind: DropIPOptNOP40, Name: "ipopt-nop40"}
	case "ipopt-ra":
		spec = DropSpec{Kind: DropIPOptRA, Name: "ipopt-ra"}
	case "ipopt-rr":
		spec = DropSpec{Kind: DropIPOptRR, Name: "ipopt-rr"}
	case "ipopt-rr39":
		spec = DropSpec{Kind: DropIPOptRR39, Name: "ipopt-rr39"}
	case "ipopt-ts":
		spec = DropSpec{Kind: DropIPOptTS, Name: "ipopt-ts"}
	case "ipopt-ts36":
		spec = DropSpec{Kind: DropIPOptTS36, Name: "ipopt-ts36"}
	case "ipopt-lsrr":
		spec = DropSpec{Kind: DropIPOptLSRR, Name: "ipopt-lsrr"}
	case "ipopt-ssrr":
		spec = DropSpec{Kind: DropIPOptSSRR, Name: "ipopt-ssrr"}
	case "ipopt-exp":
		spec = DropSpec{Kind: DropIPOptExp, Name: "ipopt-exp"}
	case "ipopt-sec":
		spec = DropSpec{Kind: DropIPOptSec, Name: "ipopt-sec"}
	case "ttl":
		if ttl < 1 || ttl > 64 {
			return DropSpec{}, fmt.Errorf("ttl %d out of [1, 64]", ttl)
		}
		spec = DropSpec{Kind: DropTTL, TTL: uint8(ttl), Name: fmt.Sprintf("ttl:%d", ttl)}
	case "badsum":
		spec = DropSpec{Kind: DropBadSum, Name: "badsum"}
	case "md5sig":
		spec = DropSpec{Kind: DropMD5Sig, Name: "md5sig"}
	default:
		if strings.HasPrefix(m, "ttl:") {
			v, err := strconv.Atoi(strings.TrimPrefix(m, "ttl:"))
			if err != nil || v < 1 || v > 64 {
				return DropSpec{}, fmt.Errorf("invalid ttl spec %q", mode)
			}
			spec = DropSpec{Kind: DropTTL, TTL: uint8(v), Name: fmt.Sprintf("ttl:%d", v)}
		} else {
			return DropSpec{}, fmt.Errorf("unsupported drop mode %q", mode)
		}
	}

	spec.FragReal = fragReal
	spec.RTORetransmit = rtoRetransmit
	spec.HexDecoy = hexDecoy
	spec.WrongSeq = wrongSeq
	spec.Decoy222 = decoy222
	spec.DelayOverrideMs = delayMs
	spec.HasDelayOverride = hasDelay
	if decoy222 {
		spec.Name += "+d222"
	}
	if wrongSeq {
		spec.Name += "+wseq"
	}
	if rtoRetransmit {
		spec.Name += "+rto"
	}
	if fragReal {
		spec.Name += "+frag"
	}
	if hexDecoy {
		spec.Name += "+hex"
	}
	if hasDelay {
		spec.Name += fmt.Sprintf("@%dms", delayMs)
	}
	return spec, nil
}

// BuildIPv4Options returns the 4-byte-aligned IPv4 Options bytes for the given DropKind.
func BuildIPv4Options(kind DropKind, dstIP [4]byte) []byte {
	switch kind {
	case DropIPOptNOP:
		// 4 x NOP (type=1) -> 4 bytes (IHL=6)
		return []byte{0x01, 0x01, 0x01, 0x01}
	case DropIPOptNOP40:
		// 40 x NOP (max IPv4 options) -> 40 bytes (IHL=15)
		opts := make([]byte, 40)
		for i := range opts {
			opts[i] = 0x01
		}
		return opts
	case DropIPOptRA:
		// Router Alert (RFC 2113): type=0x94, len=4, value=0x0000 -> 4 bytes (IHL=6)
		return []byte{0x94, 0x04, 0x00, 0x00}
	case DropIPOptRR:
		// Record Route (RFC 791): type=7, len=7, ptr=4, 1 IPv4 slot (4B), EOOL=0 -> 8 bytes (IHL=7)
		return []byte{0x07, 0x07, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00}
	case DropIPOptRR39:
		// Full Record Route (RFC 791): type=7, len=39 (9 slots), ptr=4, EOOL=0 -> 40 bytes (IHL=15)
		opts := make([]byte, 40)
		opts[0] = 0x07
		opts[1] = 39
		opts[2] = 0x04
		return opts
	case DropIPOptTS:
		// Timestamp (RFC 791): type=68 (0x44), len=8, ptr=5, oflw/flg=0, 1 4B slot, EOOL=0 -> 8 bytes (IHL=7)
		return []byte{0x44, 0x08, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00}
	case DropIPOptTS36:
		// Full Timestamp (RFC 791): type=68 (0x44), len=36 (8 slots), ptr=5, oflw/flg=0 -> 36 bytes (IHL=14)
		opts := make([]byte, 36)
		opts[0] = 0x44
		opts[1] = 36
		opts[2] = 0x05
		return opts
	case DropIPOptLSRR:
		// Loose Source & Record Route (RFC 791): type=131 (0x83), len=7, ptr=8 (exhausted), dstIP, EOOL -> 8 bytes (IHL=7)
		return []byte{0x83, 0x07, 0x08, dstIP[0], dstIP[1], dstIP[2], dstIP[3], 0x00}
	case DropIPOptSSRR:
		// Strict Source & Record Route (RFC 791): type=137 (0x89), len=7, ptr=8 (exhausted), dstIP, EOOL -> 8 bytes (IHL=7)
		return []byte{0x89, 0x07, 0x08, dstIP[0], dstIP[1], dstIP[2], dstIP[3], 0x00}
	case DropIPOptExp:
		// Experimental option (RFC 4727): type=0x9e (copied=1, class=0, num=30), len=4 -> 4 bytes (IHL=6)
		return []byte{0x9e, 0x04, 0x00, 0x00}
	case DropIPOptSec:
		// Basic Security option (RFC 1108): type=0x82, len=11, 9 zero bytes, EOOL -> 12 bytes (IHL=8)
		return []byte{0x82, 0x0b, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}
	default:
		return nil
	}
}

// TCPOptions holds parsed TCP header options.
type TCPOptions struct {
	HasTimestamp bool
	TSval        uint32
	TSecr        uint32
}

// ParsedPacket contains decoded IPv4/IPv6 + TCP fields and a slice pointing to the TCP payload.
type ParsedPacket struct {
	IPVersion    uint8
	IPTTL        uint8
	IPHeaderLen  int
	TCPHeaderLen int
	SrcIP        netip.Addr
	DstIP        netip.Addr
	SrcPort      uint16
	DstPort      uint16
	Seq          uint32
	Ack          uint32
	Flags        uint8
	Window       uint16
	Checksum     uint16
	Options      TCPOptions
	Payload      []byte
}

// ParsePacket decodes a raw IPv4 (including variable IHL 20..60B) or IPv6 TCP packet.
func ParsePacket(raw []byte) (*ParsedPacket, error) {
	if len(raw) < 1 {
		return nil, errors.New("empty packet")
	}

	version := raw[0] >> 4
	p := &ParsedPacket{IPVersion: version}

	switch version {
	case 4:
		if len(raw) < 20 {
			return nil, fmt.Errorf("truncated IPv4 header: %d bytes", len(raw))
		}
		ihl := int(raw[0]&0x0f) * 4
		if ihl < 20 || len(raw) < ihl {
			return nil, fmt.Errorf("invalid IPv4 IHL: %d", ihl)
		}
		if raw[9] != 6 {
			return nil, fmt.Errorf("not a TCP packet (protocol=%d)", raw[9])
		}
		totalLen := int(binary.BigEndian.Uint16(raw[2:4]))
		if totalLen > len(raw) || totalLen < ihl {
			totalLen = len(raw)
		}
		p.IPHeaderLen = ihl
		p.IPTTL = raw[8]
		p.SrcIP = netip.AddrFrom4([4]byte(raw[12:16]))
		p.DstIP = netip.AddrFrom4([4]byte(raw[16:20]))
		raw = raw[:totalLen]

	case 6:
		if len(raw) < 40 {
			return nil, fmt.Errorf("truncated IPv6 header: %d bytes", len(raw))
		}
		if raw[6] != 6 {
			return nil, fmt.Errorf("IPv6 NextHeader is not TCP (%d)", raw[6])
		}
		payloadLen := int(binary.BigEndian.Uint16(raw[4:6]))
		totalLen := 40 + payloadLen
		if totalLen > len(raw) || totalLen < 40 {
			totalLen = len(raw)
		}
		p.IPHeaderLen = 40
		p.IPTTL = raw[7]
		p.SrcIP = netip.AddrFrom16([16]byte(raw[8:24]))
		p.DstIP = netip.AddrFrom16([16]byte(raw[24:40]))
		raw = raw[:totalLen]

	default:
		return nil, fmt.Errorf("unsupported IP version %d", version)
	}

	tcp := raw[p.IPHeaderLen:]
	if len(tcp) < 20 {
		return nil, fmt.Errorf("truncated TCP header: %d bytes", len(tcp))
	}

	dataOffset := int(tcp[12]>>4) * 4
	if dataOffset < 20 || len(tcp) < dataOffset {
		return nil, fmt.Errorf("invalid TCP data offset: %d", dataOffset)
	}

	p.TCPHeaderLen = dataOffset
	p.SrcPort = binary.BigEndian.Uint16(tcp[0:2])
	p.DstPort = binary.BigEndian.Uint16(tcp[2:4])
	p.Seq = binary.BigEndian.Uint32(tcp[4:8])
	p.Ack = binary.BigEndian.Uint32(tcp[8:12])
	p.Flags = tcp[13]
	p.Window = binary.BigEndian.Uint16(tcp[14:16])
	p.Checksum = binary.BigEndian.Uint16(tcp[16:18])
	p.Options = parseTCPOptions(tcp[20:dataOffset])
	p.Payload = tcp[dataOffset:]

	return p, nil
}

func parseTCPOptions(optBytes []byte) TCPOptions {
	var opts TCPOptions
	i := 0
	for i < len(optBytes) {
		kind := optBytes[i]
		if kind == 0 {
			break
		}
		if kind == 1 {
			i++
			continue
		}
		if i+1 >= len(optBytes) {
			break
		}
		optLen := int(optBytes[i+1])
		if optLen < 2 || i+optLen > len(optBytes) {
			break
		}
		if kind == 8 && optLen == 10 {
			opts.HasTimestamp = true
			opts.TSval = binary.BigEndian.Uint32(optBytes[i+2 : i+6])
			opts.TSecr = binary.BigEndian.Uint32(optBytes[i+6 : i+10])
		}
		i += optLen
	}
	return opts
}

// BuildDecoyPacket crafts an IPv4 TCP decoy packet derived from orig, preserving
// authentic TCP Seq, Ack, Window, and TCP Options (TSval/TSecr) while applying
// the specified DropSpec (IPv4 Options, low TTL, or bad TCP checksum).
func BuildDecoyPacket(orig []byte, decoyPayload []byte, spec DropSpec, ipIDDelta uint16) ([]byte, error) {
	parsed, err := ParsePacket(orig)
	if err != nil {
		return nil, err
	}
	if parsed.IPVersion != 4 {
		return nil, errors.New("BuildDecoyPacket only supports IPv4 packets")
	}

	dst4 := parsed.DstIP.As4()
	ipOpts := BuildIPv4Options(spec.Kind, dst4)
	if len(ipOpts)%4 != 0 || 20+len(ipOpts) > 60 {
		return nil, fmt.Errorf("invalid IPv4 options length %d", len(ipOpts))
	}

	newIHL := 20 + len(ipOpts)
	var extraTCPOpts []byte
	if spec.Kind == DropMD5Sig {
		// NOP, NOP, TCP MD5 Signature Option (RFC 2385): Kind=19 (0x13), Len=18 (0x12), 16B digest -> 20B
		extraTCPOpts = []byte{
			0x01, 0x01, 0x13, 0x12,
			0x4b, 0x73, 0x91, 0xa2, 0xc3, 0xd4, 0xe5, 0xf6,
			0x18, 0x29, 0x3a, 0x4b, 0x5c, 0x6d, 0x7e, 0x8f,
		}
	}
	newTCPHdrLen := parsed.TCPHeaderLen + len(extraTCPOpts)
	if newTCPHdrLen > 60 {
		return nil, fmt.Errorf("TCP header length %d exceeds 60 byte limit", newTCPHdrLen)
	}

	totalLen := newIHL + newTCPHdrLen + len(decoyPayload)
	if totalLen > 1480 {
		return nil, fmt.Errorf("decoy packet length %d exceeds 1480 MTU limit", totalLen)
	}

	out := make([]byte, totalLen)
	// Base 20-byte IPv4 header
	copy(out[:20], orig[:20])
	out[0] = 0x40 | byte(newIHL/4)
	binary.BigEndian.PutUint16(out[2:4], uint16(totalLen))
	origID := binary.BigEndian.Uint16(orig[4:6])
	// Keep IPv4 ID ascending relative to the held/retransmitted real packet: decoy.ID <= origID.
	// Avoid 0 so Linux raw_send_hdrinc preserves the explicit ID instead of auto-generating one.
	newID := origID - ipIDDelta
	if newID == 0 {
		newID = 1
	}
	binary.BigEndian.PutUint16(out[4:6], newID)
	if (spec.Kind == DropTTL || spec.Kind == DropControlDecoyOnly) && spec.TTL > 0 {
		out[8] = spec.TTL
	}
	if len(ipOpts) > 0 {
		copy(out[20:newIHL], ipOpts)
	}

	// Copy authentic TCP header (preserving Seq, Ack, DataOffset, Window, Timestamps)
	copy(out[newIHL:newIHL+parsed.TCPHeaderLen], orig[parsed.IPHeaderLen:parsed.IPHeaderLen+parsed.TCPHeaderLen])
	if spec.WrongSeq {
		binary.BigEndian.PutUint32(out[newIHL+4:newIHL+8], parsed.Seq-uint32(len(decoyPayload)))
	}
	if len(extraTCPOpts) > 0 {
		copy(out[newIHL+parsed.TCPHeaderLen:newIHL+newTCPHdrLen], extraTCPOpts)
		out[newIHL+12] = byte((newTCPHdrLen/4)<<4) | (out[newIHL+12] & 0x0f)
	}
	// Ensure PSH|ACK flags on decoy segment
	out[newIHL+13] = TCPFlagPSH | TCPFlagACK
	copy(out[newIHL+newTCPHdrLen:], decoyPayload)

	if err := RecalcChecksums(out); err != nil {
		return nil, err
	}
	if spec.Kind == DropBadSum {
		tcpSum := binary.BigEndian.Uint16(out[newIHL+16 : newIHL+18])
		binary.BigEndian.PutUint16(out[newIHL+16:newIHL+18], ^tcpSum)
	}
	return out, nil
}

// RecalcChecksums recomputes the IPv4 header checksum and TCP checksum in pure Go.
func RecalcChecksums(pkt []byte) error {
	if len(pkt) < 20 {
		return errors.New("packet too short for checksum calculation")
	}
	version := pkt[0] >> 4
	switch version {
	case 4:
		ihl := int(pkt[0]&0x0f) * 4
		if ihl < 20 || len(pkt) < ihl+20 {
			return errors.New("invalid IPv4/TCP lengths for checksum")
		}
		pkt[10] = 0
		pkt[11] = 0
		ipSum := internetChecksum(pkt[:ihl], 0)
		binary.BigEndian.PutUint16(pkt[10:12], ipSum)

		tcpSeg := pkt[ihl:]
		tcpSeg[16] = 0
		tcpSeg[17] = 0
		var pseudo [12]byte
		copy(pseudo[0:4], pkt[12:16])
		copy(pseudo[4:8], pkt[16:20])
		pseudo[8] = 0
		pseudo[9] = 6
		binary.BigEndian.PutUint16(pseudo[10:12], uint16(len(tcpSeg)))
		acc := checksumAddBytes(0, pseudo[:])
		tcpSum := internetChecksum(tcpSeg, acc)
		binary.BigEndian.PutUint16(tcpSeg[16:18], tcpSum)
		return nil

	case 6:
		if len(pkt) < 60 {
			return errors.New("invalid IPv6/TCP lengths for checksum")
		}
		tcpSeg := pkt[40:]
		tcpSeg[16] = 0
		tcpSeg[17] = 0
		var pseudo [40]byte
		copy(pseudo[0:16], pkt[8:24])
		copy(pseudo[16:32], pkt[24:40])
		binary.BigEndian.PutUint32(pseudo[32:36], uint32(len(tcpSeg)))
		pseudo[39] = 6
		acc := checksumAddBytes(0, pseudo[:])
		tcpSum := internetChecksum(tcpSeg, acc)
		binary.BigEndian.PutUint16(tcpSeg[16:18], tcpSum)
		return nil

	default:
		return fmt.Errorf("unsupported IP version %d", version)
	}
}

// VerifyChecksums checks whether IPv4 header checksum and TCP checksum are valid.
func VerifyChecksums(pkt []byte) (ipOK, tcpOK bool) {
	if len(pkt) < 40 || (pkt[0]>>4) != 4 {
		return false, false
	}
	ihl := int(pkt[0]&0x0f) * 4
	if ihl < 20 || len(pkt) < ihl+20 {
		return false, false
	}
	ipOK = internetChecksum(pkt[:ihl], 0) == 0

	tcpSeg := pkt[ihl:]
	var pseudo [12]byte
	copy(pseudo[0:4], pkt[12:16])
	copy(pseudo[4:8], pkt[16:20])
	pseudo[9] = 6
	binary.BigEndian.PutUint16(pseudo[10:12], uint16(len(tcpSeg)))
	acc := checksumAddBytes(0, pseudo[:])
	tcpOK = internetChecksum(tcpSeg, acc) == 0
	return ipOK, tcpOK
}

func checksumAddBytes(sum uint32, b []byte) uint32 {
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i : i+2]))
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	return sum
}

func internetChecksum(b []byte, initial uint32) uint16 {
	sum := checksumAddBytes(initial, b)
	for (sum >> 16) != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

// ParseICMPInnerSrcPort parses an IPv4 ICMP error packet (such as Type 11 Time Exceeded
// or Type 12 Parameter Problem), returning the router's source IP and the inner TCP source port.
func ParseICMPInnerSrcPort(icmpRaw []byte) (icmpType uint8, srcIP string, innerSrcPort uint16, ok bool) {
	if len(icmpRaw) < 20 || (icmpRaw[0]>>4) != 4 || icmpRaw[9] != 1 {
		return 0, "", 0, false
	}
	outerIHL := int(icmpRaw[0]&0x0f) * 4
	if outerIHL < 20 || len(icmpRaw) < outerIHL+8+20 {
		return 0, "", 0, false
	}
	srcIP = netip.AddrFrom4([4]byte(icmpRaw[12:16])).String()
	icmpType = icmpRaw[outerIHL]

	inner := icmpRaw[outerIHL+8:]
	if (inner[0]>>4) != 4 || inner[9] != 6 {
		return 0, "", 0, false
	}
	innerIHL := int(inner[0]&0x0f) * 4
	if innerIHL < 20 || len(inner) < innerIHL+4 {
		return 0, "", 0, false
	}
	innerSrcPort = binary.BigEndian.Uint16(inner[innerIHL : innerIHL+2])
	return icmpType, srcIP, innerSrcPort, true
}
