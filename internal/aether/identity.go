package aether

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

const (
	BaseConfigFile      = "aether.toml"
	WireGuardKeyFile    = "aether.toml"
	WireGuardInnerFile  = "aether-secondary.toml"
	MasqueKeyFile       = "aether-masque.toml"
	MasqueInnerFile     = "aether-masque-secondary.toml"
	MasqueGoolInnerFile = "aether-masque-gool.toml"
)

type keyMeta struct {
	file     string
	label    string
	protocol string
}

var allKeyMeta = []keyMeta{
	{file: MasqueKeyFile, label: "MASQUE Primary", protocol: "masque"},
	{file: MasqueInnerFile, label: "MASQUE-in-MASQUE Inner", protocol: "mim"},
	{file: MasqueGoolInnerFile, label: "WG-over-MASQUE Inner", protocol: "wg-over-masque"},
	{file: WireGuardKeyFile, label: "WireGuard Primary", protocol: "wg"},
	{file: WireGuardInnerFile, label: "WARP-in-WARP Inner", protocol: "gool"},
}

// KeyStatus reports the registration state of a single persistent Aether WARP identity TOML file.
type KeyStatus struct {
	File      string     `json:"file"`
	Label     string     `json:"label"`
	Protocol  string     `json:"protocol"`
	Exists    bool       `json:"exists"`
	DeviceID  string     `json:"device_id,omitempty"`
	IPv4      string     `json:"ipv4,omitempty"`
	IPv6      string     `json:"ipv6,omitempty"`
	UpdatedAt *time.Time `json:"updated_at,omitempty"`
}

// RegisterRequest configures an atomic WARP identity registration/renewal run (`aether --register <kind>`).
type RegisterRequest struct {
	Kind          string `json:"kind"` // all, masque, wg, gool, gool-classic, mim
	APIAddress    string `json:"api_address,omitempty"`
	APISNI        string `json:"api_sni,omitempty"`
	APIHost       string `json:"api_host,omitempty"`
	Fragment      bool   `json:"fragment,omitempty"`
	FragmentSize  string `json:"fragment_size,omitempty"`
	FragmentDelay string `json:"fragment_delay,omitempty"`
	ECH           bool   `json:"ech,omitempty"`
	ECHDNS        string `json:"ech_dns,omitempty"`
	ECHDomain     string `json:"ech_domain,omitempty"`
	Fingerprint   string `json:"fingerprint,omitempty"`
	Insecure      bool   `json:"insecure,omitempty"`
	UseProxy      bool   `json:"use_proxy,omitempty"`
	UpstreamURL   string `json:"-"`
}

var (
	identityFieldRe    = regexp.MustCompile(`^(device_id|ipv4|ipv6)\s*=\s*"([^"]*)"$`)
	identitiesReadyRe  = regexp.MustCompile(`identities ready:\s*\S`)
	registerMutex      sync.Mutex
)

// ListKeys inspects all 5 persistent Aether WARP identity files inside aetherDir.
func ListKeys(aetherDir string) []KeyStatus {
	out := make([]KeyStatus, 0, len(allKeyMeta))
	for _, meta := range allKeyMeta {
		ks := KeyStatus{
			File:     meta.file,
			Label:    meta.label,
			Protocol: meta.protocol,
		}
		p := filepath.Join(aetherDir, meta.file)
		if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
			if raw, err := os.ReadFile(p); err == nil {
				if devID, ipv4, ipv6, ok := parseIdentityTOML(string(raw)); ok {
					ks.Exists = true
					ks.DeviceID = devID
					ks.IPv4 = ipv4
					ks.IPv6 = ipv6
					mt := fi.ModTime().UTC()
					ks.UpdatedAt = &mt
				}
			}
		}
		out = append(out, ks)
	}
	return out
}

// DeleteKey removes one allowlisted Aether identity TOML file.
func DeleteKey(aetherDir, filename string) error {
	allowed := false
	for _, m := range allKeyMeta {
		if m.file == filename {
			allowed = true
			break
		}
	}
	if !allowed {
		return fmt.Errorf("unknown aether identity file %q", filename)
	}
	p := filepath.Join(aetherDir, filename)
	if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// RegisterKeys runs `aether --register <kind>` into an isolated staging directory and atomically
// replaces the requested identity files only once every requested key is valid and saved.
func RegisterKeys(
	ctx context.Context,
	binPath, aetherDir, tmpDir string,
	req RegisterRequest,
	onLog func(string),
) ([]KeyStatus, error) {
	if abs, err := filepath.Abs(binPath); err == nil {
		binPath = abs
	}
	if abs, err := filepath.Abs(aetherDir); err == nil {
		aetherDir = abs
	}
	if abs, err := filepath.Abs(tmpDir); err == nil {
		tmpDir = abs
	}
	if _, err := os.Stat(binPath); err != nil {
		return nil, errors.New("aether binary is not installed; download it in Core tab first")
	}
	_, expectedFiles, err := normalizeRegisterKind(req.Kind)
	if err != nil {
		return nil, err
	}

	registerMutex.Lock()
	defer registerMutex.Unlock()

	if err := os.MkdirAll(aetherDir, 0o755); err != nil {
		return nil, err
	}
	stageDir := filepath.Join(tmpDir, fmt.Sprintf("aether-register-%d", time.Now().UnixNano()))
	if err := os.MkdirAll(stageDir, 0o755); err != nil {
		return nil, err
	}
	defer os.RemoveAll(stageDir)

	args := buildRegisterArgs(stageDir, req)

	runCtx, cancel := context.WithTimeout(ctx, 4*time.Minute)
	defer cancel()

	cmd := exec.CommandContext(runCtx, binPath, args...)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	cmd.Stderr = cmd.Stdout

	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("launch aether --register: %w", err)
	}

	var lastErrLine string
	readySeen := false
	sc := bufio.NewScanner(stdout)
	sc.Buffer(make([]byte, 32*1024), 256*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		if onLog != nil {
			onLog(line)
		}
		if identitiesReadyRe.MatchString(line) {
			readySeen = true
		}
		low := strings.ToLower(line)
		if strings.Contains(low, "error") || strings.Contains(low, "failed") {
			lastErrLine = line
		}
	}

	waitErr := cmd.Wait()
	if waitErr != nil && !readySeen {
		if lastErrLine != "" {
			return nil, fmt.Errorf("aether registration failed: %s", lastErrLine)
		}
		return nil, fmt.Errorf("aether registration failed: %w", waitErr)
	}

	// Verify all expected key files exist and parse cleanly before swapping any live key.
	for _, fn := range expectedFiles {
		raw, err := os.ReadFile(filepath.Join(stageDir, fn))
		if err != nil {
			return nil, fmt.Errorf("registration did not produce expected identity %s", fn)
		}
		if _, _, _, ok := parseIdentityTOML(string(raw)); !ok {
			return nil, fmt.Errorf("registered identity %s is incomplete", fn)
		}
	}

	for _, fn := range expectedFiles {
		src := filepath.Join(stageDir, fn)
		dst := filepath.Join(aetherDir, fn)
		if err := atomicSwapFile(src, dst); err != nil {
			return nil, fmt.Errorf("install identity %s: %w", fn, err)
		}
	}

	return ListKeys(aetherDir), nil
}

func buildRegisterArgs(stageDir string, req RegisterRequest) []string {
	registerKind, _, err := normalizeRegisterKind(req.Kind)
	if err != nil {
		registerKind = "all"
	}
	args := []string{
		"--register", registerKind,
		"--config", filepath.Join(stageDir, BaseConfigFile),
		"--log-level", "info",
	}
	if v := safeVal(req.APIAddress); v != "" {
		args = append(args, "--api-address", v)
	}
	if v := safeVal(req.APISNI); v != "" {
		args = append(args, "--api-sni", v)
	}
	if v := safeVal(req.APIHost); v != "" {
		args = append(args, "--api-host", v)
	}
	if req.Fragment {
		args = append(args, "--fragment")
		if v := safeVal(req.FragmentSize); v != "" {
			args = append(args, "--fragment-size", v)
		}
		if v := safeVal(req.FragmentDelay); v != "" {
			args = append(args, "--fragment-delay", v)
		}
	}
	if req.ECH {
		echDNS := safeVal(req.ECHDNS)
		if echDNS == "" {
			echDNS = DefaultECHDNS
		}
		echDomain := safeVal(req.ECHDomain)
		if echDomain == "" {
			echDomain = DefaultECHDomain
		}
		args = append(args, "--ech", "auto", "--ech-dns", echDNS, "--ech-domain", echDomain)
	}
	if strings.TrimSpace(req.Fingerprint) != "" {
		args = append(args, FingerprintArgs(req.Fingerprint)...)
	}
	if req.Insecure {
		args = append(args, "--insecure")
	}
	if req.UpstreamURL != "" {
		args = append(args, "--upstream", req.UpstreamURL)
	}
	return args
}

func normalizeRegisterKind(kind string) (string, []string, error) {
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "", "all":
		return "all", []string{WireGuardKeyFile, WireGuardInnerFile, MasqueKeyFile, MasqueInnerFile, MasqueGoolInnerFile}, nil
	case "masque":
		return "masque", []string{MasqueKeyFile}, nil
	case "wg", "wireguard", "warp":
		return "wg", []string{WireGuardKeyFile}, nil
	case "gool", "wg-over-masque":
		return "gool", []string{MasqueKeyFile, MasqueGoolInnerFile}, nil
	case "gool-classic", "wiw", "warp-in-warp":
		return "gool-classic", []string{WireGuardKeyFile, WireGuardInnerFile}, nil
	case "mim", "masque-in-masque":
		return "mim", []string{MasqueKeyFile, MasqueInnerFile}, nil
	default:
		return "", nil, fmt.Errorf("unsupported key registration kind %q", kind)
	}
}

func parseIdentityTOML(text string) (deviceID, ipv4, ipv6 string, ok bool) {
	fields := map[string]string{}
	insideMultiline := false
	sc := bufio.NewScanner(strings.NewReader(text))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if !insideMultiline {
			if m := identityFieldRe.FindStringSubmatch(line); len(m) == 3 {
				if _, exists := fields[m[1]]; !exists {
					fields[m[1]] = m[2]
				}
			}
		}
		if (strings.Count(line, `"""`) + strings.Count(line, `'''`))%2 == 1 {
			insideMultiline = !insideMultiline
		}
	}
	if strings.TrimSpace(fields["device_id"]) == "" {
		return "", "", "", false
	}
	return fields["device_id"], fields["ipv4"], fields["ipv6"], true
}
