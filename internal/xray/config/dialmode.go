package config

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"strconv"
	"strings"

	"c2ray/internal/model"
)

const (
	dialModeSeparator       = ";"
	dialModePassthrough     = "_"
	oobDialModeName         = "oob"
	ttlDialModeName         = "ttl"
	decoy222DialModeName    = "Decoy222"
	decoyTLSRecordHeaderLen = 5
)

var decoyMethodNames = map[string]bool{
	"clienthello": true,
	"hellostart":  true,
	"fullhello":   true,
	"hostname":    true,
	"hex":         true,
}

var decoyDropNames = map[string]bool{
	"auto":       true,
	"auto-ipopt": true,
	"ipopt":      true,
	"md5":        true,
}

// IsDecoy222DialMode reports whether dialMode contains a Decoy222 SNI-spoofing directive.
func IsDecoy222DialMode(dialMode string) bool {
	for _, entry := range strings.Split(strings.TrimSpace(dialMode), dialModeSeparator) {
		if strings.HasPrefix(strings.ToLower(entry), "decoy222.") {
			return true
		}
	}
	return false
}

// ValidateDialMode validates a patterniha/Xray-core sockopt.dialMode string.
// Supported forms:
//   - oob[4|6].<v1>,<v2>,... (0..255 or "_")
//   - ttl[4|6].<v1>,<v2>,... (1..255 or "_")
//   - Decoy222.[strict.][clienthello|fullhello|hellostart|hostname|hex.]<auto|auto-ipopt|1..255|ipopt|md5>.<domain or hex>
func ValidateDialMode(dialMode string) error {
	trimmed := strings.TrimSpace(dialMode)
	if trimmed == "" {
		return nil
	}

	entries := strings.Split(trimmed, dialModeSeparator)
	seen := map[string]bool{}
	hasDecoy := false

	for _, entry := range entries {
		if value, ok := strings.CutPrefix(entry, decoy222DialModeName+"."); ok {
			if hasDecoy || len(entries) > 1 {
				return fmt.Errorf(`dialMode "Decoy222" must appear once and cannot be combined with "oob" or "ttl": %q`, dialMode)
			}
			if err := validateDecoy222Spec(value); err != nil {
				return fmt.Errorf("invalid dialMode %q: %w", dialMode, err)
			}
			hasDecoy = true
			seen[decoy222DialModeName] = true
			continue
		}

		name, family, list, ok := splitDialModeOption(entry)
		if !ok {
			return fmt.Errorf("unsupported dialMode: %q", dialMode)
		}
		if hasDecoy {
			return fmt.Errorf(`dialMode "Decoy222" cannot be combined with "oob" or "ttl": %q`, dialMode)
		}
		key := name + family
		if seen[key] {
			return fmt.Errorf("duplicate %s option in dialMode: %q", key, dialMode)
		}
		seen[key] = true

		minVal := 0
		if name == ttlDialModeName {
			minVal = 1
		}
		if err := validateDialModeList(list, minVal); err != nil {
			return fmt.Errorf("invalid dialMode %q: %w", dialMode, err)
		}
	}

	for _, name := range []string{oobDialModeName, ttlDialModeName} {
		if seen[name] && (seen[name+"4"] || seen[name+"6"]) {
			return fmt.Errorf(`dialMode %q cannot be combined with "%s4"/"%s6": %q`, name, name, name, dialMode)
		}
	}
	return nil
}

func validateDecoy222Spec(spec string) error {
	word, rest, _ := strings.Cut(spec, ".")
	if word == "strict" {
		word, rest, _ = strings.Cut(rest, ".")
	}
	isHex := false
	if decoyMethodNames[word] {
		isHex = word == "hex"
		word, rest, _ = strings.Cut(rest, ".")
	}
	if !decoyDropNames[word] {
		ttl, err := strconv.Atoi(word)
		if err != nil || ttl < 1 || ttl > 255 || strconv.Itoa(ttl) != word {
			return fmt.Errorf(`want "Decoy222.[strict.][clienthello|fullhello|hellostart|hostname|hex.]<auto|auto-ipopt|1..255|ipopt|md5>.<domain or hex>"`)
		}
	}
	if isHex {
		raw, err := hex.DecodeString(rest)
		if err != nil || len(raw) <= decoyTLSRecordHeaderLen {
			return fmt.Errorf("hex decoy must be valid hex longer than %d bytes", decoyTLSRecordHeaderLen)
		}
		return nil
	}
	if !validDecoyDomain(rest) {
		return fmt.Errorf("invalid decoy SNI domain %q", rest)
	}
	return nil
}

func validDecoyDomain(name string) bool {
	if name == "" || len(name) > 253 || net.ParseIP(name) != nil {
		return false
	}
	for _, label := range strings.Split(name, ".") {
		if label == "" || len(label) > 63 {
			return false
		}
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '-') {
			return false
		}
	}
	return true
}

func splitDialModeOption(entry string) (name, family, list string, ok bool) {
	head, list, found := strings.Cut(entry, ".")
	if !found {
		return "", "", "", false
	}
	for _, candidate := range []string{oobDialModeName, ttlDialModeName} {
		switch head {
		case candidate:
			return candidate, "", list, true
		case candidate + "4":
			return candidate, "4", list, true
		case candidate + "6":
			return candidate, "6", list, true
		}
	}
	return "", "", "", false
}

func validateDialModeList(list string, minValue int) error {
	if list == "" {
		return fmt.Errorf("empty step list")
	}
	for _, part := range strings.Split(list, ",") {
		if part == dialModePassthrough {
			continue
		}
		n, err := strconv.Atoi(part)
		if err != nil || n < minValue || n > 255 {
			return fmt.Errorf("step %q out of range [%d..255]", part, minValue)
		}
	}
	return nil
}

// DialModeWarnings returns non-fatal configuration warnings for profiles using dialMode / Decoy222.
func DialModeWarnings(p model.Profile, settings model.AppSettings, targetOS string) []string {
	if p.IsCustom {
		return nil
	}
	dm := strings.TrimSpace(p.Settings.DialMode)
	if dm == "" || !IsDecoy222DialMode(dm) {
		return nil
	}

	var warnings []string
	osName := strings.ToLower(strings.TrimSpace(targetOS))
	if osName != "" && osName != "linux" && osName != "android" {
		warnings = append(warnings, fmt.Sprintf(`Profile %q uses Decoy222 SNI-Spoofing, which only works on Linux and Android (Xray will reject it on %s).`, p.Remark, targetOS))
	}
	if settings.Fragment.Enabled {
		warnings = append(warnings, fmt.Sprintf(`Profile %q uses Decoy222 SNI-Spoofing: global Fragment dialerProxy was automatically bypassed for this outbound.`, p.Remark))
	}
	if p.Settings.DialerProxyID != nil && *p.Settings.DialerProxyID > 0 {
		warnings = append(warnings, fmt.Sprintf(`Profile %q has Decoy222 SNI-Spoofing with an upstream relay (dialerProxy): Decoy222 does nothing on an inner chained hop; set it on the outer relay profile instead.`, p.Remark))
	}

	netName := strings.ToLower(strings.TrimSpace(p.Settings.Network))
	if netName == "" {
		netName = strings.ToLower(strings.TrimSpace(p.Network))
	}
	if netName == "kcp" {
		warnings = append(warnings, fmt.Sprintf(`Profile %q uses Decoy222 SNI-Spoofing over mKCP: Decoy222 acts on TCP only and is ignored for UDP.`, p.Remark))
	}

	if strings.TrimSpace(p.Settings.SockoptJSON) != "" {
		var sock map[string]any
		if json.Unmarshal([]byte(p.Settings.SockoptJSON), &sock) == nil {
			tfoActive := false
			switch v := sock["tcpFastOpen"].(type) {
			case bool:
				tfoActive = v
			case float64:
				tfoActive = v > 0
			}
			mptcpActive, _ := sock["tcpMptcp"].(bool)
			if tfoActive || mptcpActive {
				warnings = append(warnings, fmt.Sprintf(`Profile %q combines Decoy222 SNI-Spoofing with tcpFastOpen or tcpMptcp, which Xray-core rejects.`, p.Remark))
			}
		}
	}

	if strings.Contains(strings.ToLower(p.Settings.FinalMaskJSON), `"fragment"`) {
		warnings = append(warnings, fmt.Sprintf(`Profile %q combines Decoy222 SNI-Spoofing with a TCP fragment FinalMask; Decoy222 should not be used under a fragment mask.`, p.Remark))
	}

	return warnings
}
