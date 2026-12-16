package decoy

import (
	"crypto/rand"
	stdtls "crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"strings"
	"time"
)

// MaxClientHelloBytes bounds ClientHello reassembly to fit within a single 16-bit TLS record length.
const MaxClientHelloBytes = 65535

// SNIInfo describes the exact byte offsets of the SNI extension and hostname
// inside a serialized TLS Handshake ClientHello record.
type SNIInfo struct {
	RecordHeaderLen    int
	HandshakeHeaderLen int
	SNIExtensionOffset int
	HostnameOffset     int
	HostnameLen        int
	Hostname           string
	TotalLen           int
}

// ParseClientHelloSNI parses a serialized TLS Handshake record containing a ClientHello
// and returns exact byte offsets for the SNI (0x0000) host_name entry.
func ParseClientHelloSNI(record []byte) (SNIInfo, error) {
	const (
		recHdrLen = 5
		hsHdrLen  = 4
	)

	if len(record) < recHdrLen+hsHdrLen {
		return SNIInfo{}, fmt.Errorf("record too short (%d bytes)", len(record))
	}
	if record[0] != 0x16 {
		return SNIInfo{}, fmt.Errorf("not a TLS Handshake record (type=0x%02x)", record[0])
	}
	recLen := int(binary.BigEndian.Uint16(record[3:5]))
	totalLen := recHdrLen + recLen
	if totalLen > len(record) || recLen < hsHdrLen {
		return SNIInfo{}, fmt.Errorf("TLS record length %d exceeds buffer length %d", recLen, len(record)-recHdrLen)
	}

	if record[recHdrLen] != 0x01 {
		return SNIInfo{}, fmt.Errorf("handshake message is not ClientHello (type=0x%02x)", record[recHdrLen])
	}
	hsLen := int(record[6])<<16 | int(record[7])<<8 | int(record[8])
	hsEnd := recHdrLen + hsHdrLen + hsLen
	if hsEnd > totalLen {
		return SNIInfo{}, fmt.Errorf("ClientHello length %d exceeds record payload %d", hsLen, recLen-hsHdrLen)
	}

	pos := recHdrLen + hsHdrLen + 2 + 32
	if pos >= hsEnd {
		return SNIInfo{}, errors.New("truncated ClientHello before session_id")
	}
	sessIDLen := int(record[pos])
	pos += 1 + sessIDLen
	if pos+2 > hsEnd {
		return SNIInfo{}, errors.New("truncated ClientHello before cipher_suites")
	}
	csLen := int(binary.BigEndian.Uint16(record[pos : pos+2]))
	pos += 2 + csLen
	if pos >= hsEnd {
		return SNIInfo{}, errors.New("truncated ClientHello before compression_methods")
	}
	compLen := int(record[pos])
	pos += 1 + compLen
	if pos+2 > hsEnd {
		return SNIInfo{}, errors.New("truncated ClientHello before extensions")
	}

	extTotalLen := int(binary.BigEndian.Uint16(record[pos : pos+2]))
	pos += 2
	extEnd := pos + extTotalLen
	if extEnd > hsEnd {
		return SNIInfo{}, fmt.Errorf("extensions length %d exceeds ClientHello bounds", extTotalLen)
	}

	var info SNIInfo
	foundSNI := false

	for pos < extEnd {
		if pos+4 > extEnd {
			return SNIInfo{}, errors.New("truncated TLS extension header")
		}
		extType := binary.BigEndian.Uint16(record[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(record[pos+2 : pos+4]))
		payloadStart := pos + 4
		payloadEnd := payloadStart + extLen
		if payloadEnd > extEnd {
			return SNIInfo{}, fmt.Errorf("extension 0x%04x length %d exceeds extensions block", extType, extLen)
		}

		if extType == 0x0000 {
			if foundSNI {
				return SNIInfo{}, errors.New("duplicate SNI extension (0x0000) in ClientHello")
			}
			if extLen < 2 {
				return SNIInfo{}, errors.New("empty or truncated SNI extension")
			}
			listLen := int(binary.BigEndian.Uint16(record[payloadStart : payloadStart+2]))
			listStart := payloadStart + 2
			listEnd := listStart + listLen
			if listEnd > payloadEnd {
				return SNIInfo{}, fmt.Errorf("SNI server_name_list length %d exceeds extension payload %d", listLen, extLen)
			}
			if listLen < 3 {
				return SNIInfo{}, errors.New("empty SNI server_name_list")
			}

			p := listStart
			foundHost := false
			for p < listEnd {
				if p+3 > listEnd {
					return SNIInfo{}, errors.New("truncated SNI entry header")
				}
				nameType := record[p]
				nameLen := int(binary.BigEndian.Uint16(record[p+1 : p+3]))
				nameStart := p + 3
				nameEnd := nameStart + nameLen
				if nameEnd > listEnd {
					return SNIInfo{}, fmt.Errorf("SNI host_name length %d exceeds server_name_list", nameLen)
				}
				if nameType != 0x00 {
					return SNIInfo{}, fmt.Errorf("unsupported SNI name_type 0x%02x (expected 0x00 host_name)", nameType)
				}
				if nameLen == 0 {
					return SNIInfo{}, errors.New("empty SNI host_name")
				}
				if !foundHost {
					info = SNIInfo{
						RecordHeaderLen:    recHdrLen,
						HandshakeHeaderLen: hsHdrLen,
						SNIExtensionOffset: payloadStart,
						HostnameOffset:     nameStart,
						HostnameLen:        nameLen,
						Hostname:           string(record[nameStart:nameEnd]),
						TotalLen:           totalLen,
					}
					foundHost = true
				}
				p = nameEnd
			}
			if !foundHost {
				return SNIInfo{}, errors.New("SNI extension contains no host_name")
			}
			foundSNI = true
		}

		pos = payloadEnd
	}

	if !foundSNI {
		return SNIInfo{}, errors.New("no SNI extension (0x0000) found in ClientHello")
	}
	return info, nil
}

// ExtractClientHelloSessionID returns a copy of the legacy_session_id bytes from a
// TLS Handshake ClientHello record.
func ExtractClientHelloSessionID(record []byte) ([]byte, bool) {
	return extractHandshakeSessionID(record, 0x01)
}

// ExtractServerHelloSessionID returns a copy of the legacy_session_id_echo bytes from a
// TLS Handshake ServerHello record.
func ExtractServerHelloSessionID(record []byte) ([]byte, bool) {
	return extractHandshakeSessionID(record, 0x02)
}

func extractHandshakeSessionID(record []byte, wantType byte) ([]byte, bool) {
	// 5B TLS record header + 4B handshake header + 2B legacy_version + 32B random + 1B session_id len = 44
	if len(record) < 44 || record[0] != 0x16 || record[5] != wantType {
		return nil, false
	}
	sessLen := int(record[43])
	if 44+sessLen > len(record) {
		return nil, false
	}
	out := make([]byte, sessLen)
	copy(out, record[44:44+sessLen])
	return out, true
}

// ClientHelloReadResult holds the initial TLS ClientHello read from a TCP client.
type ClientHelloReadResult struct {
	Canonical     []byte // Single canonical 0x16 record containing the full ClientHello.
	RawRead       []byte // Exact wire bytes consumed for the ClientHello record(s).
	Leftover      []byte // Extra bytes already read past the ClientHello record(s).
	IsClientHello bool
}

// ReadClientHello reads at least one complete TLS ClientHello from r (reassembling
// multi-record ClientHellos into Canonical) while preserving any trailing bytes in Leftover.
func ReadClientHello(r io.Reader) (ClientHelloReadResult, error) {
	var buf []byte
	tmp := make([]byte, 4096)
	var readErr error

	readMore := func() error {
		if readErr != nil {
			return readErr
		}
		n, err := r.Read(tmp)
		if n > 0 {
			buf = append(buf, tmp[:n]...)
		}
		if err != nil {
			readErr = err
			return err
		}
		return nil
	}

	ensure := func(need int) error {
		for len(buf) < need {
			if err := readMore(); err != nil {
				if len(buf) >= need {
					return nil
				}
				if err == io.EOF {
					return io.ErrUnexpectedEOF
				}
				return err
			}
		}
		return nil
	}

	if err := readMore(); err != nil && len(buf) == 0 {
		return ClientHelloReadResult{}, err
	}
	if buf[0] != 0x16 {
		return ClientHelloReadResult{
			RawRead:       append([]byte(nil), buf...),
			IsClientHello: false,
		}, nil
	}

	if err := ensure(5); err != nil {
		return ClientHelloReadResult{RawRead: append([]byte(nil), buf...)}, err
	}
	recLen := int(binary.BigEndian.Uint16(buf[3:5]))
	if recLen == 0 || recLen > MaxClientHelloBytes {
		return ClientHelloReadResult{
			RawRead:       append([]byte(nil), buf...),
			IsClientHello: false,
		}, nil
	}

	consumed := 5 + recLen
	if err := ensure(consumed); err != nil {
		return ClientHelloReadResult{RawRead: append([]byte(nil), buf...)}, err
	}

	body := buf[5:consumed]
	if len(body) < 4 || body[0] != 0x01 {
		return ClientHelloReadResult{
			RawRead:       append([]byte(nil), buf[:consumed]...),
			Leftover:      cloneTail(buf[consumed:]),
			IsClientHello: false,
		}, nil
	}

	hsBodyLen := int(body[1])<<16 | int(body[2])<<8 | int(body[3])
	hsTotal := 4 + hsBodyLen
	if hsTotal > MaxClientHelloBytes || hsTotal < 4 {
		return ClientHelloReadResult{
			RawRead:       append([]byte(nil), buf[:consumed]...),
			Leftover:      cloneTail(buf[consumed:]),
			IsClientHello: false,
		}, nil
	}

	hsBuf := append([]byte(nil), body...)
	for len(hsBuf) < hsTotal {
		if err := ensure(consumed + 5); err != nil {
			return ClientHelloReadResult{RawRead: append([]byte(nil), buf...)}, err
		}
		nextHdr := buf[consumed : consumed+5]
		if nextHdr[0] != 0x16 {
			return ClientHelloReadResult{RawRead: append([]byte(nil), buf...)},
				fmt.Errorf("unexpected TLS record type 0x%02x during ClientHello reassembly", nextHdr[0])
		}
		nLen := int(binary.BigEndian.Uint16(nextHdr[3:5]))
		if nLen == 0 || len(hsBuf)+nLen > MaxClientHelloBytes {
			return ClientHelloReadResult{RawRead: append([]byte(nil), buf...)},
				fmt.Errorf("invalid continuation TLS record length %d", nLen)
		}
		consumed += 5
		if err := ensure(consumed + nLen); err != nil {
			return ClientHelloReadResult{RawRead: append([]byte(nil), buf...)}, err
		}
		hsBuf = append(hsBuf, buf[consumed:consumed+nLen]...)
		consumed += nLen
	}

	canonical := make([]byte, 5+hsTotal)
	canonical[0] = 0x16
	canonical[1] = buf[1]
	canonical[2] = buf[2]
	binary.BigEndian.PutUint16(canonical[3:5], uint16(hsTotal))
	copy(canonical[5:], hsBuf[:hsTotal])

	return ClientHelloReadResult{
		Canonical:     canonical,
		RawRead:       append([]byte(nil), buf[:consumed]...),
		Leftover:      cloneTail(buf[consumed:]),
		IsClientHello: true,
	}, nil
}

func cloneTail(b []byte) []byte {
	if len(b) == 0 {
		return nil
	}
	out := make([]byte, len(b))
	copy(out, b)
	return out
}

type captureConn struct {
	written []byte
}

var errCaptured = errors.New("captured")

func (c *captureConn) Read([]byte) (int, error)         { return 0, io.EOF }
func (c *captureConn) Write(b []byte) (int, error)      { c.written = append(c.written, b...); return len(b), errCaptured }
func (c *captureConn) Close() error                     { return nil }
func (c *captureConn) LocalAddr() net.Addr              { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1} }
func (c *captureConn) RemoteAddr() net.Addr             { return &net.TCPAddr{IP: net.IPv4(1, 1, 1, 1), Port: 443} }
func (c *captureConn) SetDeadline(time.Time) error      { return nil }
func (c *captureConn) SetReadDeadline(time.Time) error  { return nil }
func (c *captureConn) SetWriteDeadline(time.Time) error { return nil }

// BuildClientHelloDecoy generates a realistic TLS 1.3 ClientHello with the given SNI
// and optional TLS Padding extension (0x0015), bounded to fit in a single Ethernet MTU.
func BuildClientHelloDecoy(sni string, padLen int) ([]byte, error) {
	return buildClientHello(sni, padLen, true)
}

// BuildClientHelloDecoyNoALPN generates a realistic TLS 1.3 ClientHello without ALPN
// (saving 14 bytes vs standard ALPN ["h2", "http/1.1"] so slightly shorter target
// ClientHellos can be matched without downgrading to the compact hex template).
func BuildClientHelloDecoyNoALPN(sni string, padLen int) ([]byte, error) {
	return buildClientHello(sni, padLen, false)
}

func buildClientHello(sni string, padLen int, includeALPN bool) ([]byte, error) {
	if strings.TrimSpace(sni) == "" {
		return nil, errors.New("decoy SNI cannot be empty")
	}
	var nextProtos []string
	if includeALPN {
		nextProtos = []string{"h2", "http/1.1"}
	}
	cc := &captureConn{}
	_ = stdtls.Client(cc, &stdtls.Config{
		ServerName:         sni,
		MinVersion:         stdtls.VersionTLS12,
		MaxVersion:         stdtls.VersionTLS13,
		CurvePreferences:   []stdtls.CurveID{stdtls.X25519, stdtls.CurveP256, stdtls.CurveP384},
		NextProtos:         nextProtos,
		InsecureSkipVerify: true,
	}).Handshake()

	if len(cc.written) < 6 || cc.written[0] != 0x16 || cc.written[5] != 0x01 {
		return nil, fmt.Errorf("failed to build ClientHello for %q", sni)
	}
	if padLen <= 0 {
		return cc.written, nil
	}

	// Cap padLen so total record stays <= 1350 bytes (safe single-packet MTU with IP+TCP options).
	maxAllowedPad := 1350 - len(cc.written) - 4
	if maxAllowedPad <= 0 {
		return cc.written, nil
	}
	if padLen > maxAllowedPad {
		padLen = maxAllowedPad
	}
	return appendPaddingExtension(cc.written, padLen)
}

// PadClientHelloTo appends a TLS Padding extension (0x0015) so rawCH reaches exact targetLen
// when targetLen >= len(rawCH)+4. If targetLen <= len(rawCH) or the delta is < 4 bytes,
// rawCH is returned unchanged.
func PadClientHelloTo(rawCH []byte, targetLen int) ([]byte, error) {
	if targetLen <= 0 || len(rawCH) == targetLen {
		return rawCH, nil
	}
	padBytes := targetLen - len(rawCH) - 4
	if padBytes < 0 {
		return rawCH, nil
	}
	return appendPaddingExtension(rawCH, padBytes)
}

func appendPaddingExtension(rawCH []byte, padLen int) ([]byte, error) {
	if len(rawCH) < 45 || rawCH[0] != 0x16 || rawCH[5] != 0x01 {
		return nil, errors.New("not a valid ClientHello record")
	}
	recLen := int(binary.BigEndian.Uint16(rawCH[3:5]))
	if 5+recLen != len(rawCH) {
		return nil, errors.New("ClientHello record length mismatch")
	}
	hsLen := int(rawCH[6])<<16 | int(rawCH[7])<<8 | int(rawCH[8])
	if 4+hsLen != recLen {
		return nil, errors.New("ClientHello handshake length mismatch")
	}

	pos := 5 + 4 + 2 + 32
	if pos >= len(rawCH) {
		return nil, errors.New("truncated ClientHello")
	}
	sessLen := int(rawCH[pos])
	pos += 1 + sessLen
	if pos+2 > len(rawCH) {
		return nil, errors.New("truncated ClientHello cipher suites")
	}
	csLen := int(binary.BigEndian.Uint16(rawCH[pos : pos+2]))
	pos += 2 + csLen
	if pos >= len(rawCH) {
		return nil, errors.New("truncated ClientHello compression")
	}
	compLen := int(rawCH[pos])
	pos += 1 + compLen
	if pos+2 > len(rawCH) {
		return nil, errors.New("truncated ClientHello extensions")
	}

	extOffset := pos
	extTotalLen := int(binary.BigEndian.Uint16(rawCH[extOffset : extOffset+2]))
	if extOffset+2+extTotalLen != len(rawCH) {
		return nil, errors.New("extensions length does not match end of record")
	}

	addBytes := 4 + padLen
	out := make([]byte, len(rawCH)+addBytes)
	copy(out, rawCH)

	binary.BigEndian.PutUint16(out[3:5], uint16(recLen+addBytes))
	newHSLen := hsLen + addBytes
	out[6] = byte(newHSLen >> 16)
	out[7] = byte(newHSLen >> 8)
	out[8] = byte(newHSLen)
	binary.BigEndian.PutUint16(out[extOffset:extOffset+2], uint16(extTotalLen+addBytes))

	padStart := len(rawCH)
	binary.BigEndian.PutUint16(out[padStart:padStart+2], 0x0015) // padding extension
	binary.BigEndian.PutUint16(out[padStart+2:padStart+4], uint16(padLen))
	return out, nil
}

// BuildHexDecoy decodes a custom hex string if provided, or constructs a compact
// minimal TLS ClientHello wire payload containing the requested whitelisted SNI.
func BuildHexDecoy(sni string, customHex string) ([]byte, error) {
	if strings.TrimSpace(customHex) != "" {
		clean := strings.TrimPrefix(strings.TrimSpace(customHex), "0x")
		clean = strings.ReplaceAll(clean, " ", "")
		b, err := hex.DecodeString(clean)
		if err != nil {
			return nil, fmt.Errorf("decode hex payload: %w", err)
		}
		if len(b) == 0 || len(b) > 1350 {
			return nil, fmt.Errorf("hex payload length %d out of [1, 1350]", len(b))
		}
		return b, nil
	}

	if strings.TrimSpace(sni) == "" {
		return nil, errors.New("decoy SNI cannot be empty")
	}

	// Build compact SNI extension (0x0000)
	hostBytes := []byte(sni)
	entryLen := 3 + len(hostBytes)
	sniExt := make([]byte, 4+2+entryLen)
	binary.BigEndian.PutUint16(sniExt[0:2], 0x0000)
	binary.BigEndian.PutUint16(sniExt[2:4], uint16(2+entryLen))
	binary.BigEndian.PutUint16(sniExt[4:6], uint16(entryLen))
	sniExt[6] = 0x00
	binary.BigEndian.PutUint16(sniExt[7:9], uint16(len(hostBytes)))
	copy(sniExt[9:], hostBytes)

	// Minimal standard extensions: ec_point_formats, supported_groups, signature_algorithms, supported_versions
	staticExts := []byte{
		0x00, 0x0b, 0x00, 0x02, 0x01, 0x00, // ec_point_formats: uncompressed
		0x00, 0x0a, 0x00, 0x04, 0x00, 0x02, 0x00, 0x1d, // supported_groups: x25519
		0x00, 0x0d, 0x00, 0x06, 0x00, 0x04, 0x04, 0x03, 0x08, 0x04, // signature_algorithms
		0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04, // supported_versions: TLS 1.3
	}

	extBlock := make([]byte, 0, len(sniExt)+len(staticExts))
	extBlock = append(extBlock, sniExt...)
	extBlock = append(extBlock, staticExts...)

	var randomBytes [32]byte
	_, _ = rand.Read(randomBytes[:])

	var hsBody []byte
	hsBody = append(hsBody, 0x03, 0x03) // legacy_version TLS 1.2
	hsBody = append(hsBody, randomBytes[:]...)
	hsBody = append(hsBody, 0x00)                         // session_id len = 0
	hsBody = append(hsBody, 0x00, 0x04, 0x13, 0x01, 0x13, 0x02) // cipher suites
	hsBody = append(hsBody, 0x01, 0x00)                   // compression_methods = [0]

	var extLenBuf [2]byte
	binary.BigEndian.PutUint16(extLenBuf[:], uint16(len(extBlock)))
	hsBody = append(hsBody, extLenBuf[:]...)
	hsBody = append(hsBody, extBlock...)

	hsLen := len(hsBody)
	rec := make([]byte, 5+4+hsLen)
	rec[0] = 0x16
	rec[1] = 0x03
	rec[2] = 0x01
	binary.BigEndian.PutUint16(rec[3:5], uint16(4+hsLen))
	rec[5] = 0x01
	rec[6] = byte(hsLen >> 16)
	rec[7] = byte(hsLen >> 8)
	rec[8] = byte(hsLen)
	copy(rec[9:], hsBody)
	return rec, nil
}

// CryptoRandInt returns a uniform random integer in [0, n) using crypto/rand.
func CryptoRandInt(n int) (int, error) {
	if n <= 0 {
		return 0, fmt.Errorf("invalid random bound %d", n)
	}
	v, err := rand.Int(rand.Reader, big.NewInt(int64(n)))
	if err != nil {
		return 0, err
	}
	return int(v.Int64()), nil
}

// Generator produces randomized decoy payloads according to PayloadMode and SNIPool.
type Generator struct {
	PayloadMode      string
	HexPayload       string
	SNIPool          []string
	RandomizePadding bool
	MaxExtraPad      int
}

// Build returns a decoy payload and the selected decoy SNI name.
func (g *Generator) Build(overrideSNI string) ([]byte, string, error) {
	return g.BuildCapped(overrideSNI, 0)
}

// BuildCapped builds a decoy payload whose length does not exceed maxPayloadLen (when > 0),
// matching maxPayloadLen exactly with TLS Padding (0x0015) whenever possible.
func (g *Generator) BuildCapped(overrideSNI string, maxPayloadLen int) ([]byte, string, error) {
	return g.BuildMatched(overrideSNI, maxPayloadLen, false)
}

// BuildMatched builds a decoy payload whose length is bounded by and matched to targetLen
// (when > 0). When forceHex is true (or PayloadMode == "hex"), it uses BuildHexDecoy and
// pads up to targetLen. In "clienthello" mode, it tries NoALPN before falling back to
// BuildHexDecoy so full TLS 1.3 ClientHellos (with key_share) are preserved.
func (g *Generator) BuildMatched(overrideSNI string, targetLen int, forceHex bool) ([]byte, string, error) {
	sni := strings.TrimSpace(overrideSNI)
	if sni == "" {
		if len(g.SNIPool) == 0 {
			sni = "www.speedtest.net"
		} else {
			idx, err := CryptoRandInt(len(g.SNIPool))
			if err != nil {
				idx = 0
			}
			sni = g.SNIPool[idx]
		}
	}

	if forceHex || g.PayloadMode == "hex" {
		b, err := BuildHexDecoy(sni, g.HexPayload)
		if err != nil {
			if g.HexPayload != "" {
				return nil, "custom-hex", err
			}
			return nil, sni, err
		}
		if g.HexPayload != "" {
			return b, "custom-hex", nil
		}
		if targetLen > 0 && len(b)+4 <= targetLen {
			if padded, perr := PadClientHelloTo(b, targetLen); perr == nil {
				return padded, sni, nil
			}
		}
		return b, sni, nil
	}

	base, err := BuildClientHelloDecoy(sni, 0)
	if err != nil {
		return nil, sni, err
	}
	if targetLen > 0 && len(base) > targetLen {
		if noALPN, nerr := BuildClientHelloDecoyNoALPN(sni, 0); nerr == nil && len(noALPN) <= targetLen {
			base = noALPN
		} else {
			compact, cerr := BuildHexDecoy(sni, "")
			if cerr == nil && len(compact) <= targetLen {
				base = compact
			} else if cerr == nil && len(compact) < len(base) {
				base = compact
			}
		}
	}

	if g.RandomizePadding && g.MaxExtraPad > 0 {
		avail := g.MaxExtraPad
		if targetLen > 0 {
			capPad := targetLen - len(base) - 4
			if capPad < avail {
				avail = capPad
			}
		}
		if avail > 0 {
			if p, perr := CryptoRandInt(avail + 1); perr == nil && p > 0 {
				if padded, aerr := appendPaddingExtension(base, p); aerr == nil {
					return padded, sni, nil
				}
			}
		}
	} else if targetLen > 0 && len(base)+4 <= targetLen {
		if padded, perr := PadClientHelloTo(base, targetLen); perr == nil {
			return padded, sni, nil
		}
	}

	return base, sni, nil
}

// FragmentClientHello2 splits a single canonical TLS ClientHello record into two valid
// TLS Handshake (0x16) records at a random byte offset strictly inside the SNI hostname.
func FragmentClientHello2(canonical []byte) (rec1, rec2 []byte, err error) {
	info, err := ParseClientHelloSNI(canonical)
	if err != nil {
		return nil, nil, err
	}
	if info.HostnameLen < 2 {
		return nil, nil, fmt.Errorf("hostname %q too short to split (%d bytes)", info.Hostname, info.HostnameLen)
	}
	// Choose split offset strictly in (HostnameOffset, HostnameOffset + HostnameLen)
	span := info.HostnameLen - 1
	rIdx, err := CryptoRandInt(span)
	if err != nil {
		return nil, nil, err
	}
	absSplit := info.HostnameOffset + 1 + rIdx
	hsSplit := absSplit - info.RecordHeaderLen

	hs := canonical[5:info.TotalLen]
	if hsSplit <= 0 || hsSplit >= len(hs) {
		return nil, nil, fmt.Errorf("computed split %d out of bounds [1, %d)", hsSplit, len(hs))
	}
	part1 := hs[:hsSplit]
	part2 := hs[hsSplit:]

	rec1 = make([]byte, 5+len(part1))
	rec1[0] = 0x16
	rec1[1] = canonical[1]
	rec1[2] = canonical[2]
	binary.BigEndian.PutUint16(rec1[3:5], uint16(len(part1)))
	copy(rec1[5:], part1)

	rec2 = make([]byte, 5+len(part2))
	rec2[0] = 0x16
	rec2[1] = canonical[1]
	rec2[2] = canonical[2]
	binary.BigEndian.PutUint16(rec2[3:5], uint16(len(part2)))
	copy(rec2[5:], part2)

	return rec1, rec2, nil
}

// BuildSmallHello generates a compact TLS 1.3 ClientHello (X25519-only, ALPN http/1.1)
// matching Decoy222's smallHello so len(decoy) < len(realClientHello).
func BuildSmallHello(sni string) ([]byte, error) {
	if strings.TrimSpace(sni) == "" {
		return nil, errors.New("decoy SNI cannot be empty")
	}
	cc := &captureConn{}
	_ = stdtls.Client(cc, &stdtls.Config{
		ServerName:         sni,
		MinVersion:         stdtls.VersionTLS12,
		MaxVersion:         stdtls.VersionTLS13,
		CurvePreferences:   []stdtls.CurveID{stdtls.X25519},
		NextProtos:         []string{"http/1.1"},
		InsecureSkipVerify: true,
	}).Handshake()

	if len(cc.written) < 6 || cc.written[0] != 0x16 || cc.written[5] != 0x01 {
		return nil, fmt.Errorf("failed to build smallHello for %q", sni)
	}
	return cc.written, nil
}

// BuildNoSNIHello generates a valid compact TLS 1.3 ClientHello without any
// server_name (SNI) extension, optionally padded to targetLen via extension 0x0015.
func BuildNoSNIHello(targetLen int) ([]byte, error) {
	staticExts := []byte{
		0x00, 0x0b, 0x00, 0x02, 0x01, 0x00, // ec_point_formats: uncompressed
		0x00, 0x0a, 0x00, 0x04, 0x00, 0x02, 0x00, 0x1d, // supported_groups: x25519
		0x00, 0x0d, 0x00, 0x06, 0x00, 0x04, 0x04, 0x03, 0x08, 0x04, // signature_algorithms
		0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04, // supported_versions: TLS 1.3
	}

	var randomBytes [32]byte
	_, _ = rand.Read(randomBytes[:])

	var hsBody []byte
	hsBody = append(hsBody, 0x03, 0x03) // legacy_version TLS 1.2
	hsBody = append(hsBody, randomBytes[:]...)
	hsBody = append(hsBody, 0x00)                               // session_id len = 0
	hsBody = append(hsBody, 0x00, 0x04, 0x13, 0x01, 0x13, 0x02) // cipher suites
	hsBody = append(hsBody, 0x01, 0x00)                         // compression_methods = [0]

	var extLenBuf [2]byte
	binary.BigEndian.PutUint16(extLenBuf[:], uint16(len(staticExts)))
	hsBody = append(hsBody, extLenBuf[:]...)
	hsBody = append(hsBody, staticExts...)

	hsLen := len(hsBody)
	rec := make([]byte, 5+4+hsLen)
	rec[0] = 0x16
	rec[1] = 0x03
	rec[2] = 0x01
	binary.BigEndian.PutUint16(rec[3:5], uint16(4+hsLen))
	rec[5] = 0x01
	rec[6] = byte(hsLen >> 16)
	rec[7] = byte(hsLen >> 8)
	rec[8] = byte(hsLen)
	copy(rec[9:], hsBody)

	if targetLen > 0 {
		return PadClientHelloTo(rec, targetLen)
	}
	return rec, nil
}

// TLSRecordSplitAt splits a TLS Handshake record at exact wire byte offset cut
// (matching Decoy222's tlsRecordSplit) so rec1 has exact length cut and rec2
// carries the remaining handshake bytes plus any trailing records.
func TLSRecordSplitAt(data []byte, cut int) (rec1, rec2 []byte, err error) {
	if len(data) <= 5 || data[0] != 0x16 {
		return nil, nil, errors.New("not a TLS Handshake record")
	}
	end := 5 + int(binary.BigEndian.Uint16(data[3:5]))
	if end > len(data) {
		return nil, nil, fmt.Errorf("TLS record length %d exceeds buffer %d", end-5, len(data)-5)
	}
	if cut <= 5 || cut >= end {
		return nil, nil, fmt.Errorf("split offset %d out of bounds (5, %d)", cut, end)
	}

	body := data[5:end]
	bodyCut := cut - 5
	part1 := body[:bodyCut]
	part2 := body[bodyCut:]

	rec1 = make([]byte, 5+len(part1))
	rec1[0] = data[0]
	rec1[1] = data[1]
	rec1[2] = data[2]
	binary.BigEndian.PutUint16(rec1[3:5], uint16(len(part1)))
	copy(rec1[5:], part1)

	trailing := data[end:]
	rec2 = make([]byte, 5+len(part2)+len(trailing))
	rec2[0] = data[0]
	rec2[1] = data[1]
	rec2[2] = data[2]
	binary.BigEndian.PutUint16(rec2[3:5], uint16(len(part2)))
	copy(rec2[5:], part2)
	copy(rec2[5+len(part2):], trailing)

	return rec1, rec2, nil
}

// BuildHTTPDecoy builds a plaintext HTTP/1.1 GET request carrying Host: <sni>,
// optionally padded via an X-Pad header to exact targetLen (default 180B, capped at 1350B).
func BuildHTTPDecoy(sni string, targetLen int) ([]byte, error) {
	sni = strings.TrimSpace(sni)
	if sni == "" {
		return nil, errors.New("decoy SNI cannot be empty")
	}
	if targetLen <= 0 {
		targetLen = 180
	}
	if targetLen > 1350 {
		targetLen = 1350
	}
	prefix := fmt.Sprintf("GET / HTTP/1.1\r\nHost: %s\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*", sni)
	const suffix = "\r\n\r\n"
	if len(prefix)+len(suffix) >= targetLen {
		minReq := fmt.Sprintf("GET / HTTP/1.1\r\nHost: %s\r\n\r\n", sni)
		if len(minReq) > targetLen {
			return nil, fmt.Errorf("HTTP decoy for %q requires at least %d bytes (target=%d)", sni, len(minReq), targetLen)
		}
		prefix = fmt.Sprintf("GET / HTTP/1.1\r\nHost: %s", sni)
	}
	need := targetLen - len(prefix) - len(suffix)
	var out string
	if need >= 9 {
		out = prefix + "\r\nX-Pad: " + strings.Repeat("a", need-9) + suffix
	} else if need > 0 {
		out = prefix + strings.Repeat(" ", need) + suffix
	} else {
		out = prefix + suffix
	}
	return []byte(out), nil
}

// BuildDecoy222Plan builds a Decoy222 split plan: a compact decoy ClientHello strictly
// shorter than realCH, plus rec1 (exact same length as decoyPayload) and rec2 (tail).
func BuildDecoy222Plan(realCH []byte, decoySNI string, customHex string, forceHex bool) (rec1, decoyPayload, rec2 []byte, chosenSNI string, err error) {
	mode := "clienthello"
	if forceHex || strings.TrimSpace(customHex) != "" {
		mode = "hex"
	}
	rec1, decoyPayload, rec2, chosenSNI, _, err = BuildDecoy222PlanOpts(realCH, decoySNI, customHex, mode, "decoy")
	return rec1, decoyPayload, rec2, chosenSNI, err
}

// BuildDecoy222PlanOpts builds a Decoy222 split plan supporting payloadMode ("clienthello", "hex", "http")
// and splitMode ("decoy" or "sni" for Hybrid SNI-boundary record splitting).
// When splitMode == "sni" and the target SNI falls within [minDecoyLen, 1350], rec1 is cut
// strictly inside the target SNI hostname and decoyPayload is padded to exact len(rec1).
func BuildDecoy222PlanOpts(realCH []byte, decoySNI string, customHex string, payloadMode string, splitMode string) (rec1, decoyPayload, rec2 []byte, chosenSNI string, sniSplit bool, err error) {
	sni := strings.TrimSpace(decoySNI)
	if sni == "" {
		sni = "www.speedtest.net"
	}
	pm := strings.ToLower(strings.TrimSpace(payloadMode))
	if pm == "" {
		pm = "clienthello"
	}
	sm := strings.ToLower(strings.TrimSpace(splitMode))
	if sm == "" {
		sm = "decoy"
	}

	// Attempt Hybrid SNI-Boundary Split when requested and feasible within a single MTU decoy.
	if sm == "sni" && strings.TrimSpace(customHex) == "" {
		if info, perr := ParseClientHelloSNI(realCH); perr == nil && info.HostnameLen >= 2 {
			// Pick a random absolute split offset strictly inside (HostnameOffset, HostnameOffset+HostnameLen)
			span := info.HostnameLen - 1
			rIdx := span / 2
			if ri, rerr := CryptoRandInt(span); rerr == nil {
				rIdx = ri
			}
			absCut := info.HostnameOffset + 1 + rIdx
			if absCut >= 64 && absCut <= 1350 && absCut < info.TotalLen {
				if dp, ok := buildDecoyOfExactLen(sni, pm, absCut); ok {
					r1, r2, serr := TLSRecordSplitAt(realCH, absCut)
					if serr == nil && len(r1) == len(dp) {
						return r1, dp, r2, sni, true, nil
					}
				}
			}
		}
	}

	// Standard Decoy222 split at len(decoyPayload)
	switch {
	case strings.TrimSpace(customHex) != "":
		decoyPayload, err = BuildHexDecoy(sni, customHex)
		if err != nil {
			return nil, nil, nil, "", false, err
		}
		chosenSNI = "custom-hex"
	case pm == "http":
		targetLen := 180
		if len(realCH) >= 5 {
			recEnd := 5 + int(binary.BigEndian.Uint16(realCH[3:5]))
			if targetLen >= recEnd {
				targetLen = recEnd - 16
			}
		}
		decoyPayload, err = BuildHTTPDecoy(sni, targetLen)
		if err != nil {
			return nil, nil, nil, "", false, err
		}
		chosenSNI = sni
	case pm == "hex":
		decoyPayload, err = BuildHexDecoy(sni, "")
		if err != nil {
			return nil, nil, nil, "", false, err
		}
		chosenSNI = sni
	default:
		decoyPayload, err = BuildSmallHello(sni)
		if err != nil {
			return nil, nil, nil, "", false, err
		}
		if len(realCH) >= 5 {
			recEnd := 5 + int(binary.BigEndian.Uint16(realCH[3:5]))
			if len(decoyPayload) >= recEnd {
				decoyPayload, err = BuildHexDecoy(sni, "")
				if err != nil {
					return nil, nil, nil, "", false, err
				}
			}
		}
		chosenSNI = sni
	}

	rec1, rec2, err = TLSRecordSplitAt(realCH, len(decoyPayload))
	if err != nil {
		return nil, nil, nil, "", false, err
	}
	return rec1, decoyPayload, rec2, chosenSNI, false, nil
}

func buildDecoyOfExactLen(sni, payloadMode string, exactLen int) ([]byte, bool) {
	if payloadMode == "http" {
		b, err := BuildHTTPDecoy(sni, exactLen)
		if err == nil && len(b) == exactLen {
			return b, true
		}
		return nil, false
	}
	if payloadMode == "clienthello" {
		if base, err := BuildSmallHello(sni); err == nil {
			if len(base) == exactLen {
				return base, true
			}
			if len(base)+4 <= exactLen {
				if padded, perr := PadClientHelloTo(base, exactLen); perr == nil && len(padded) == exactLen {
					return padded, true
				}
			}
		}
	}
	// Fallback to compact TLS 1.3 ClientHello template padded via 0x0015 to exactLen
	if compact, err := BuildHexDecoy(sni, ""); err == nil {
		if len(compact) == exactLen {
			return compact, true
		}
		if len(compact)+4 <= exactLen {
			if padded, perr := PadClientHelloTo(compact, exactLen); perr == nil && len(padded) == exactLen {
				return padded, true
			}
		}
	}
	return nil, false
}
