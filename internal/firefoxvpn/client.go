package firefoxvpn

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Client communicates with a running arman-vpn-core instance over loopback HTTP using X-Local-Token.
type Client struct {
	baseURL    string
	dataDir    string
	httpClient *http.Client
}

// NewClient creates a local API client targeting http://127.0.0.1:<apiPort>.
func NewClient(apiPort int, dataDir string) *Client {
	return &Client{
		baseURL: fmt.Sprintf("http://127.0.0.1:%d", apiPort),
		dataDir: dataDir,
		httpClient: &http.Client{
			Timeout: 35 * time.Second,
		},
	}
}

func (c *Client) localToken() string {
	b, err := os.ReadFile(filepath.Join(c.dataDir, "local-api.token"))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func (c *Client) doJSON(ctx context.Context, method, path string, reqBody, respOut any) error {
	var bodyReader io.Reader
	if reqBody != nil {
		raw, err := json.Marshal(reqBody)
		if err != nil {
			return err
		}
		bodyReader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, bodyReader)
	if err != nil {
		return err
	}
	if reqBody != nil || (method != http.MethodGet && method != http.MethodHead) {
		req.Header.Set("Content-Type", "application/json")
	}
	if tok := c.localToken(); tok != "" {
		req.Header.Set("X-Local-Token", tok)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	rawResp, err := io.ReadAll(io.LimitReader(resp.Body, 8*1024*1024))
	if err != nil {
		return err
	}
	if resp.StatusCode >= 400 {
		var errEnv struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(rawResp, &errEnv) == nil && errEnv.Error != "" {
			return fmt.Errorf("%s", errEnv.Error)
		}
		return fmt.Errorf("firefoxvpn core returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(rawResp)))
	}
	if respOut != nil && len(rawResp) > 0 {
		if err := json.Unmarshal(rawResp, respOut); err != nil {
			return fmt.Errorf("decode %s response: %w", path, err)
		}
	}
	return nil
}

// --- Core Status & Control ---

type DaemonState struct {
	Phase   string    `json:"phase"`
	Code    string    `json:"code,omitempty"`
	Address string    `json:"address,omitempty"`
	Message string    `json:"message"`
	Since   time.Time `json:"since,omitempty"`
	RetryAt time.Time `json:"retry_at,omitempty"`
}

type DaemonProxyView struct {
	Listen          string    `json:"listen"`
	Upstream        string    `json:"upstream"`
	CountryCode     string    `json:"country_code"`
	CountryName     string    `json:"country_name"`
	CityName        string    `json:"city_name"`
	SelectionSource string    `json:"selection_source"`
	Transport       string    `json:"transport"`
	StartedAt       time.Time `json:"started_at"`
	LoginRequired   bool      `json:"login_required"`
	SleepingSince   time.Time `json:"sleeping_since,omitempty"`
	WakeError       string    `json:"wake_error,omitempty"`
	WakeErrorCode   string    `json:"wake_error_code,omitempty"`
	WakeFailedAt    time.Time `json:"wake_failed_at,omitempty"`
}

type DaemonExitView struct {
	IPv4        string `json:"ipv4,omitempty"`
	IPv6        string `json:"ipv6,omitempty"`
	CountryCode string `json:"country_code"`
	CountryName string `json:"country_name,omitempty"`
	City        string `json:"city,omitempty"`
	Network     string `json:"network,omitempty"`
	ProbeHost   string `json:"probe_host,omitempty"`
	LatencyMS   int64  `json:"latency_ms,omitempty"`
}

type DaemonExitMismatch struct {
	ChosenCountryCode string `json:"chosen_country_code"`
	ChosenCountryName string `json:"chosen_country_name,omitempty"`
	ExitCountryCode   string `json:"exit_country_code"`
	ExitCountryName   string `json:"exit_country_name,omitempty"`
}

type DaemonWarpStatus struct {
	Available bool `json:"available"`
	Only      bool `json:"only"`
	On        bool `json:"on"`
	Active    bool `json:"active"`
	Ready     bool `json:"ready"`
	Starting  bool `json:"starting,omitempty"`
}

type DaemonNotice struct {
	Kind   string    `json:"kind"`
	Detail string    `json:"detail"`
	Hosts  []string  `json:"hosts,omitempty"`
	Count  int       `json:"count"`
	Last   time.Time `json:"last"`
}

type AccountUsage struct {
	Unlimited      bool      `json:"unlimited"`
	LimitBytes     int64     `json:"limit_bytes"`
	RemainingBytes int64     `json:"remaining_bytes"`
	ResetAt        time.Time `json:"reset_at,omitempty"`
	CheckedAt      time.Time `json:"checked_at,omitempty"`
}

type AccountView struct {
	ID               string        `json:"id"`
	Name             string        `json:"name"`
	Email            string        `json:"email"`
	Position         int           `json:"position"`
	Enabled          bool          `json:"enabled"`
	Active           bool          `json:"active"`
	Status           string        `json:"status"`
	Reason           string        `json:"reason,omitempty"`
	ReasonCode       string        `json:"reason_code,omitempty"`
	ReasonDetail     string        `json:"reason_detail,omitempty"`
	RetryAt          time.Time     `json:"retry_at,omitempty"`
	AddedAt          time.Time     `json:"added_at"`
	Usage            *AccountUsage `json:"usage,omitempty"`
	UsedPercent      float64       `json:"used_percent"`
	HasPassword      bool          `json:"has_password"`
	DeviceRegistered bool          `json:"device_registered"`
}

type ConnectionTestResult struct {
	At          time.Time `json:"at"`
	OK          bool      `json:"ok"`
	Error       string    `json:"error,omitempty"`
	ErrorCode   string    `json:"error_code,omitempty"`
	Target      string    `json:"target"`
	HTTPStatus  int       `json:"http_status,omitempty"`
	TunnelMS    int64     `json:"tunnel_ms"`
	TLSMS       int64     `json:"tls_ms"`
	ResponseMS  int64     `json:"response_ms"`
	FirstByteMS int64     `json:"first_byte_ms"`
	TotalMS     int64     `json:"total_ms"`
	ExitIPv4    string    `json:"exit_ipv4,omitempty"`
	ExitIPv6    string    `json:"exit_ipv6,omitempty"`
	ExitCountry string    `json:"exit_country,omitempty"`
	ExitCity    string    `json:"exit_city,omitempty"`
	ExitNetwork string    `json:"exit_network,omitempty"`
	ExitError   string    `json:"exit_error,omitempty"`
}

type DaemonStatusView struct {
	State         DaemonState           `json:"state"`
	Proxy         *DaemonProxyView      `json:"proxy,omitempty"`
	Selection     string                `json:"selection"`
	SelectionName string                `json:"selection_name,omitempty"`
	UpstreamProxy string                `json:"upstream_proxy,omitempty"`
	Warp          DaemonWarpStatus      `json:"warp"`
	ActiveAccount *AccountView          `json:"active_account,omitempty"`
	Exit          *DaemonExitView       `json:"exit,omitempty"`
	ExitMismatch  *DaemonExitMismatch   `json:"exit_mismatch,omitempty"`
	LastTest      *ConnectionTestResult `json:"last_test,omitempty"`
	Accounts      map[string]int        `json:"accounts"`
	Threshold     float64               `json:"switch_threshold_percent"`
	DataDir       string                `json:"data_dir"`
	DNS           string                `json:"dns"`
	Version       string                `json:"version"`
	Notices       []DaemonNotice        `json:"notices,omitempty"`
}

func (c *Client) Status(ctx context.Context) (*DaemonStatusView, error) {
	var out DaemonStatusView
	if err := c.doJSON(ctx, http.MethodGet, "/api/status", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) SetPower(ctx context.Context, on bool) error {
	return c.doJSON(ctx, http.MethodPost, "/api/power", map[string]bool{"on": on}, nil)
}

func (c *Client) RestartProxy(ctx context.Context) error {
	return c.doJSON(ctx, http.MethodPost, "/api/proxy/restart", map[string]any{}, nil)
}

func (c *Client) RetryNow(ctx context.Context) error {
	return c.doJSON(ctx, http.MethodPost, "/api/retry", map[string]any{}, nil)
}

// ExitApp asks an already-running arman-vpn-core process (if hosted as -app) to shut down cleanly.
func (c *Client) ExitApp(ctx context.Context) error {
	return c.doJSON(ctx, http.MethodPost, "/api/app/exit", map[string]any{}, nil)
}

func (c *Client) ConnectionTest(ctx context.Context) (*ConnectionTestResult, error) {
	var out ConnectionTestResult
	if err := c.doJSON(ctx, http.MethodPost, "/api/test", map[string]any{}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// --- Accounts ---

type AccountsResponse struct {
	Accounts               []AccountView `json:"accounts"`
	SwitchThresholdPercent float64       `json:"switch_threshold_percent"`
}

func (c *Client) ListAccounts(ctx context.Context) (*AccountsResponse, error) {
	var out AccountsResponse
	if err := c.doJSON(ctx, http.MethodGet, "/api/accounts", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) SetAccountOrder(ctx context.Context, ids []string) error {
	return c.doJSON(ctx, http.MethodPost, "/api/accounts/order", map[string]any{"ids": ids}, nil)
}

func (c *Client) ActivateAccount(ctx context.Context, id string) error {
	return c.doJSON(ctx, http.MethodPost, "/api/accounts/"+url.PathEscape(id)+"/activate", map[string]any{}, nil)
}

func (c *Client) SetAccountEnabled(ctx context.Context, id string, enabled bool) error {
	return c.doJSON(ctx, http.MethodPost, "/api/accounts/"+url.PathEscape(id)+"/enabled", map[string]bool{"enabled": enabled}, nil)
}

func (c *Client) RefreshAccount(ctx context.Context, id string) error {
	return c.doJSON(ctx, http.MethodPost, "/api/accounts/"+url.PathEscape(id)+"/refresh", map[string]any{}, nil)
}

func (c *Client) RemoveAccount(ctx context.Context, id string) error {
	return c.doJSON(ctx, http.MethodDelete, "/api/accounts/"+url.PathEscape(id), map[string]any{}, nil)
}

// --- Multi-step FxA Sign-in ---

type SignInView struct {
	ID               string    `json:"id"`
	Email            string    `json:"email"`
	Step             string    `json:"step"`
	Message          string    `json:"message"`
	Error            string    `json:"error,omitempty"`
	ErrorCode        string    `json:"error_code,omitempty"`
	PasswordAccepted bool      `json:"password_accepted,omitempty"`
	Captcha          string    `json:"captcha,omitempty"`
	AccountID        string    `json:"account_id,omitempty"`
	Updated          time.Time `json:"updated"`
}

func (c *Client) StartSignIn(ctx context.Context, email, password, accountID string) (*SignInView, error) {
	body := map[string]string{}
	if accountID != "" {
		body["account_id"] = accountID
	} else {
		body["email"] = email
		body["password"] = password
	}
	var out SignInView
	if err := c.doJSON(ctx, http.MethodPost, "/api/signin", body, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) StartBrowserSignIn(ctx context.Context, email, sessionToken string) (*SignInView, error) {
	var out SignInView
	if err := c.doJSON(ctx, http.MethodPost, "/api/signin/browser", map[string]string{
		"email":         email,
		"session_token": sessionToken,
	}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) GetSignIn(ctx context.Context, id string) (*SignInView, error) {
	var out SignInView
	if err := c.doJSON(ctx, http.MethodGet, "/api/signin/"+url.PathEscape(id), nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) AnswerSignIn(ctx context.Context, id, value string) (*SignInView, error) {
	var out SignInView
	if err := c.doJSON(ctx, http.MethodPost, "/api/signin/"+url.PathEscape(id), map[string]string{"value": value}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) CancelSignIn(ctx context.Context, id string) error {
	return c.doJSON(ctx, http.MethodDelete, "/api/signin/"+url.PathEscape(id), map[string]any{}, nil)
}

// --- Backup ---

type BackupAccountPreview struct {
	Email       string `json:"email"`
	HasPassword bool   `json:"has_password"`
	Exists      bool   `json:"exists"`
}

type BackupInspectResult struct {
	Info     map[string]any         `json:"info"`
	Accounts []BackupAccountPreview `json:"accounts"`
}

type BackupImportResult struct {
	Added   int `json:"added"`
	Updated int `json:"updated"`
}

func (c *Client) ExportBackup(ctx context.Context) ([]byte, string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/api/backup", nil)
	if err != nil {
		return nil, "", err
	}
	if tok := c.localToken(); tok != "" {
		req.Header.Set("X-Local-Token", tok)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, "", err
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 32*1024*1024))
	if err != nil {
		return nil, "", err
	}
	if resp.StatusCode >= 400 {
		return nil, "", fmt.Errorf("backup export returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	filename := "firefox-vpn-backup.zip"
	if cd := resp.Header.Get("Content-Disposition"); cd != "" {
		if idx := strings.Index(cd, "filename="); idx >= 0 {
			name := strings.Trim(strings.TrimSpace(cd[idx+len("filename="):]), `"`)
			if name != "" {
				filename = name
			}
		}
	}
	return raw, filename, nil
}

func (c *Client) InspectBackup(ctx context.Context, base64Zip string) (*BackupInspectResult, error) {
	var out BackupInspectResult
	if err := c.doJSON(ctx, http.MethodPost, "/api/backup/inspect", map[string]string{"data": base64Zip}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) ImportBackup(ctx context.Context, base64Zip string) (*BackupImportResult, error) {
	var out BackupImportResult
	if err := c.doJSON(ctx, http.MethodPost, "/api/backup/import", map[string]string{"data": base64Zip}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// --- Locations & Streaming Ping ---

type LocationView struct {
	Code        string `json:"code"`
	Name        string `json:"name"`
	City        string `json:"city,omitempty"`
	Server      string `json:"server,omitempty"`
	Recommended bool   `json:"recommended"`
	PingMS      int64  `json:"ping_ms,omitempty"`
	PingError   string `json:"ping_error,omitempty"`
	Cached      bool   `json:"cached,omitempty"`
}

type LocationsResponse struct {
	Locations      []LocationView `json:"locations"`
	PingedAt       time.Time      `json:"pinged_at,omitempty"`
	FirefoxVersion string         `json:"firefox_version,omitempty"`
}

type LocationPingResult struct {
	Locations []LocationView `json:"locations"`
	PingedAt  time.Time      `json:"pinged_at,omitempty"`
	Target    string         `json:"target,omitempty"`
}

type PingStreamEvent struct {
	Type     string              `json:"type"`
	Codes    []string            `json:"codes,omitempty"`
	Location *LocationView       `json:"location,omitempty"`
	Result   *LocationPingResult `json:"result,omitempty"`
	Error    string              `json:"error,omitempty"`
}

func (c *Client) ListLocations(ctx context.Context) (*LocationsResponse, error) {
	var out LocationsResponse
	if err := c.doJSON(ctx, http.MethodGet, "/api/locations", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) SetLocation(ctx context.Context, country string) error {
	return c.doJSON(ctx, http.MethodPost, "/api/location", map[string]string{"country": country}, nil)
}

func (c *Client) PingLocationsStream(ctx context.Context, codes []string, fresh bool, onEvent func(PingStreamEvent)) (*LocationPingResult, error) {
	body := map[string]any{
		"fresh":  fresh,
		"stream": true,
	}
	if len(codes) > 0 {
		body["codes"] = codes
	}
	raw, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/api/locations/ping", bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if tok := c.localToken(); tok != "" {
		req.Header.Set("X-Local-Token", tok)
	}

	streamClient := &http.Client{Timeout: 3 * time.Minute}
	resp, err := streamClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 400 {
		rawErr, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		var errEnv struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(rawErr, &errEnv) == nil && errEnv.Error != "" {
			return nil, errors.New(errEnv.Error)
		}
		return nil, fmt.Errorf("location ping returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(rawErr)))
	}

	// If server returned non-NDJSON (edge case), decode directly.
	if !strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "ndjson") {
		var res LocationPingResult
		if err := json.NewDecoder(resp.Body).Decode(&res); err != nil {
			return nil, err
		}
		return &res, nil
	}

	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 0, 32*1024), 2*1024*1024)
	var finalResult *LocationPingResult
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var ev PingStreamEvent
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			continue
		}
		if onEvent != nil {
			onEvent(ev)
		}
		switch ev.Type {
		case "error":
			if ev.Error != "" {
				return nil, errors.New(ev.Error)
			}
		case "result":
			if ev.Result != nil {
				finalResult = ev.Result
			}
		}
	}
	if err := sc.Err(); err != nil {
		return finalResult, err
	}
	if finalResult == nil {
		return &LocationPingResult{}, nil
	}
	return finalResult, nil
}

// --- Settings ---

type DaemonSettingsView struct {
	Config        DaemonConfig `json:"config"`
	LoginRequired bool         `json:"dashboard_login_required"`
	DataDir       string       `json:"data_dir"`
}

func (c *Client) GetSettings(ctx context.Context) (*DaemonSettingsView, error) {
	var out DaemonSettingsView
	if err := c.doJSON(ctx, http.MethodGet, "/api/settings", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

type UpdateSettingsResult struct {
	Saved          bool `json:"saved"`
	ProxyRestarted bool `json:"proxy_restarted"`
	DashboardMoved bool `json:"dashboard_moved"`
}

func (c *Client) UpdateSettings(ctx context.Context, cfg DaemonConfig) error {
	return c.doJSON(ctx, http.MethodPut, "/api/settings", map[string]any{"config": cfg}, nil)
}

func (c *Client) UpdateSettingsDetail(ctx context.Context, cfg DaemonConfig) (*UpdateSettingsResult, error) {
	var out UpdateSettingsResult
	if err := c.doJSON(ctx, http.MethodPut, "/api/settings", map[string]any{"config": cfg}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// --- Diagnostics: Relay, DNS, WARP, Edges ---

type RelayTestStep struct {
	Stage     string `json:"stage"`
	Status    string `json:"status"`
	Code      string `json:"code,omitempty"`
	Detail    string `json:"detail"`
	ElapsedMS int64  `json:"elapsed_ms"`
}

type RelayTestResult struct {
	OK      bool            `json:"ok"`
	Host    string          `json:"host"`
	TotalMS int64           `json:"total_ms"`
	Steps   []RelayTestStep `json:"steps"`
}

type RelayStreamEvent struct {
	Type   string           `json:"type"`
	Step   *RelayTestStep   `json:"step,omitempty"`
	Result *RelayTestResult `json:"result,omitempty"`
}

func (c *Client) TestRelayStream(ctx context.Context, relayURL string, onEvent func(RelayStreamEvent)) (*RelayTestResult, error) {
	body := map[string]any{
		"stream": true,
	}
	if strings.TrimSpace(relayURL) != "" {
		body["url"] = strings.TrimSpace(relayURL)
	}
	raw, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/api/relay/test", bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if tok := c.localToken(); tok != "" {
		req.Header.Set("X-Local-Token", tok)
	}

	streamClient := &http.Client{Timeout: 45 * time.Second}
	resp, err := streamClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 400 {
		rawErr, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		var errEnv struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(rawErr, &errEnv) == nil && errEnv.Error != "" {
			return nil, errors.New(errEnv.Error)
		}
		return nil, fmt.Errorf("relay test returned HTTP %d", resp.StatusCode)
	}

	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 0, 16*1024), 1024*1024)
	var finalResult *RelayTestResult
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var ev RelayStreamEvent
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			continue
		}
		if onEvent != nil {
			onEvent(ev)
		}
		if ev.Type == "result" && ev.Result != nil {
			finalResult = ev.Result
		}
	}
	if err := sc.Err(); err != nil {
		return finalResult, err
	}
	if finalResult == nil {
		return &RelayTestResult{}, nil
	}
	return finalResult, nil
}

type DNSTestHost struct {
	Host        string   `json:"host"`
	Role        string   `json:"role"`
	Addrs       []string `json:"addrs,omitempty"`
	Source      string   `json:"source,omitempty"`
	MS          int64    `json:"ms"`
	Error       string   `json:"error,omitempty"`
	SystemAddrs []string `json:"system_addrs,omitempty"`
	SystemMS    int64    `json:"system_ms"`
	SystemError string   `json:"system_error,omitempty"`
	Differs     bool     `json:"differs"`
	Filtered    bool     `json:"filtered"`
}

type DNSTestResponse struct {
	Servers []string      `json:"servers"`
	Results []DNSTestHost `json:"results"`
}

func (c *Client) TestDNS(ctx context.Context, servers []string) (*DNSTestResponse, error) {
	body := map[string]any{}
	if servers != nil {
		body["servers"] = servers
	}
	var out DNSTestResponse
	if err := c.doJSON(ctx, http.MethodPost, "/api/dns/test", body, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

type WarpDetails struct {
	Available      bool     `json:"available"`
	Only           bool     `json:"only"`
	On             bool     `json:"on"`
	Active         bool     `json:"active"`
	Ready          bool     `json:"ready"`
	Starting       bool     `json:"starting,omitempty"`
	Gateway        string   `json:"gateway,omitempty"`
	Exit           string   `json:"exit,omitempty"`
	Colo           string   `json:"colo,omitempty"`
	ColoCity       string   `json:"colo_city,omitempty"`
	Latency        string   `json:"latency,omitempty"`
	Network        string   `json:"network,omitempty"`
	NetworkCountry string   `json:"network_country,omitempty"`
	Lines          []string `json:"lines,omitempty"`
}

type WarpTestResult struct {
	OK       bool   `json:"ok"`
	MS       int64  `json:"ms,omitempty"`
	IP       string `json:"ip,omitempty"`
	Colo     string `json:"colo,omitempty"`
	ColoCity string `json:"colo_city,omitempty"`
	Country  string `json:"country,omitempty"`
	Error    string `json:"error,omitempty"`
}

func (c *Client) GetWarp(ctx context.Context) (*WarpDetails, error) {
	var out WarpDetails
	if err := c.doJSON(ctx, http.MethodGet, "/api/warp", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) TestWarp(ctx context.Context) (*WarpTestResult, error) {
	reqCtx, cancel := context.WithTimeout(ctx, 140*time.Second)
	defer cancel()
	var out WarpTestResult
	tmpClient := &Client{
		baseURL:    c.baseURL,
		dataDir:    c.dataDir,
		httpClient: &http.Client{Timeout: 145 * time.Second},
	}
	if err := tmpClient.doJSON(reqCtx, http.MethodPost, "/api/warp/test", map[string]any{}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) ClearWarp(ctx context.Context) error {
	return c.doJSON(ctx, http.MethodPost, "/api/warp/clear", map[string]any{}, nil)
}

type EdgeResult struct {
	IP string `json:"ip"`
	MS int64  `json:"ms"`
}

type EdgesResponse struct {
	ScannedAt time.Time    `json:"scanned_at,omitempty"`
	Edges     []EdgeResult `json:"edges"`
}

func (c *Client) GetEdges(ctx context.Context) (*EdgesResponse, error) {
	var out EdgesResponse
	if err := c.doJSON(ctx, http.MethodGet, "/api/edges", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}
