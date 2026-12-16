package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/gorilla/websocket"

	"c2ray/internal/auth"
	"c2ray/internal/config"
	"c2ray/internal/model"
	"c2ray/internal/store"
	"c2ray/internal/tun"
	xraycfg "c2ray/internal/xray/config"
	"c2ray/internal/xray/process"
)

func setupTestServer(t *testing.T) http.Handler {
	t.Helper()
	ctx := context.Background()
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "c2ray.db")

	st, err := store.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("Open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	if err := store.NewSettingsRepo(st).SeedDefaults(ctx); err != nil {
		t.Fatalf("SeedDefaults: %v", err)
	}

	staticFS := fstest.MapFS{
		"index.html": {Data: []byte("<!doctype html><html><head><title>c2ray</title></head><body>SPA</body></html>")},
		"assets/app.js": {
			Data: []byte("console.log('ok');"),
		},
	}

	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	cfg := config.Config{DataDir: tmp, ListenAddr: ":2017"}
	authSvc := auth.NewService(store.NewAuthRepo(st))
	procMgr := process.NewManager(cfg.BinDir(), cfg.AssetsDir(), cfg.TmpDir(), 10085, log)
	hub := NewWSHub()
	srv := NewServer(st, authSvc, procMgr, hub, cfg, log, staticFS)
	return srv.Handler()
}

func TestAPIWave1AndWave2Routes(t *testing.T) {
	handler := setupTestServer(t)

	// 1. Health endpoint is public
	req := httptest.NewRequest(http.MethodGet, "/api/v1/health", nil)
	res := httptest.NewRecorder()
	handler.ServeHTTP(res, req)
	if res.Code != http.StatusOK {
		t.Fatalf("health status = %d, want 200", res.Code)
	}

	// 2. Unauthenticated bootstrap must return 401
	req = httptest.NewRequest(http.MethodGet, "/api/v1/bootstrap", nil)
	res = httptest.NewRecorder()
	handler.ServeHTTP(res, req)
	if res.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated bootstrap = %d, want 401", res.Code)
	}

	// 3. Setup master password -> receives session cookie
	req = httptest.NewRequest(http.MethodPost, "/api/v1/auth/setup", bytes.NewBufferString(`{"password":"secret123"}`))
	req.RemoteAddr = "127.0.0.1:1234"
	res = httptest.NewRecorder()
	handler.ServeHTTP(res, req)
	if res.Code != http.StatusOK {
		t.Fatalf("auth setup = %d (%s), want 200", res.Code, res.Body.String())
	}
	sessionCookie := res.Result().Cookies()[0]

	// 4. Import profile
	importBody := `{"text":"vless://11111111-1111-1111-1111-111111111111@example.com:443?type=tcp&security=reality&pbk=ABC#MyNode"}`
	req = httptest.NewRequest(http.MethodPost, "/api/v1/profiles/import", bytes.NewBufferString(importBody))
	req.AddCookie(sessionCookie)
	res = httptest.NewRecorder()
	handler.ServeHTTP(res, req)
	if res.Code != http.StatusOK {
		t.Fatalf("import status = %d (%s)", res.Code, res.Body.String())
	}
	var impResp struct {
		Profiles []model.Profile `json:"profiles"`
	}
	_ = json.Unmarshal(res.Body.Bytes(), &impResp)

	// 5. Update settings & fetch config preview
	req = httptest.NewRequest(http.MethodGet, "/api/v1/settings", nil)
	req.AddCookie(sessionCookie)
	res = httptest.NewRecorder()
	handler.ServeHTTP(res, req)
	var sResp struct {
		Settings model.AppSettings `json:"settings"`
	}
	_ = json.Unmarshal(res.Body.Bytes(), &sResp)
	sResp.Settings.Fragment.Enabled = true
	sBytes, _ := json.Marshal(sResp.Settings)

	req = httptest.NewRequest(http.MethodPut, "/api/v1/settings", bytes.NewBuffer(sBytes))
	req.AddCookie(sessionCookie)
	res = httptest.NewRecorder()
	handler.ServeHTTP(res, req)
	if res.Code != http.StatusOK {
		t.Fatalf("PUT settings = %d (%s)", res.Code, res.Body.String())
	}

	req = httptest.NewRequest(http.MethodGet, "/api/v1/config/preview", nil)
	req.AddCookie(sessionCookie)
	res = httptest.NewRecorder()
	handler.ServeHTTP(res, req)
	if res.Code != http.StatusOK || !strings.Contains(res.Body.String(), "fragment") {
		t.Fatalf("config preview unexpected: code=%d body=%s", res.Code, res.Body.String())
	}

	// 6. Routing preset
	req = httptest.NewRequest(http.MethodPost, "/api/v1/routing/presets/bypass-iran", nil)
	req.AddCookie(sessionCookie)
	res = httptest.NewRecorder()
	handler.ServeHTTP(res, req)
	if res.Code != http.StatusOK || !strings.Contains(res.Body.String(), "geosite:ir") {
		t.Fatalf("routing preset unexpected: code=%d body=%s", res.Code, res.Body.String())
	}

	// 7. Balancer CRUD
	balPayload, _ := json.Marshal(map[string]any{
		"name":       "MyBalancer",
		"strategy":   "leastPing",
		"member_ids": []int64{impResp.Profiles[0].ID},
	})
	req = httptest.NewRequest(http.MethodPost, "/api/v1/balancers", bytes.NewBuffer(balPayload))
	req.AddCookie(sessionCookie)
	res = httptest.NewRecorder()
	handler.ServeHTTP(res, req)
	if res.Code != http.StatusCreated {
		t.Fatalf("create balancer = %d (%s)", res.Code, res.Body.String())
	}

	// 8. Daily traffic endpoint
	req = httptest.NewRequest(http.MethodGet, "/api/v1/traffic/daily?days=7", nil)
	req.AddCookie(sessionCookie)
	res = httptest.NewRecorder()
	handler.ServeHTTP(res, req)
	if res.Code != http.StatusOK {
		t.Fatalf("traffic daily = %d", res.Code)
	}

	// 9. Wave 3: API Token Bearer auth, Clone, Backup export/import, TUN status
	req = httptest.NewRequest(http.MethodPost, "/api/v1/tokens", bytes.NewBufferString(`{"name":"CLI"}`))
	req.AddCookie(sessionCookie)
	res = httptest.NewRecorder()
	handler.ServeHTTP(res, req)
	if res.Code != http.StatusCreated {
		t.Fatalf("create token = %d (%s)", res.Code, res.Body.String())
	}
	var tokResp struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(res.Body.Bytes(), &tokResp)

	// Access profiles using ONLY Bearer token (no cookie!)
	req = httptest.NewRequest(http.MethodGet, "/api/v1/profiles", nil)
	req.Header.Set("Authorization", "Bearer "+tokResp.Token)
	res = httptest.NewRecorder()
	handler.ServeHTTP(res, req)
	if res.Code != http.StatusOK {
		t.Fatalf("bearer token auth failed = %d", res.Code)
	}

	req = httptest.NewRequest(http.MethodGet, "/api/v1/backup/export", nil)
	req.AddCookie(sessionCookie)
	res = httptest.NewRecorder()
	handler.ServeHTTP(res, req)
	if res.Code != http.StatusOK {
		t.Fatalf("backup export = %d", res.Code)
	}
	exportedBytes := res.Body.Bytes()

	req = httptest.NewRequest(http.MethodPost, "/api/v1/backup/import", bytes.NewReader(exportedBytes))
	req.AddCookie(sessionCookie)
	res = httptest.NewRecorder()
	handler.ServeHTTP(res, req)
	if res.Code != http.StatusOK {
		t.Fatalf("backup import = %d (%s)", res.Code, res.Body.String())
	}

	req = httptest.NewRequest(http.MethodGet, "/api/v1/tun/status", nil)
	req.AddCookie(sessionCookie)
	res = httptest.NewRecorder()
	handler.ServeHTTP(res, req)
	if res.Code != http.StatusOK {
		t.Fatalf("tun status = %d", res.Code)
	}

	// 10. Unknown API route -> 404 JSON + SPA fallback
	req = httptest.NewRequest(http.MethodGet, "/api/v1/does-not-exist", nil)
	req.AddCookie(sessionCookie)
	res = httptest.NewRecorder()
	handler.ServeHTTP(res, req)
	if res.Code != http.StatusNotFound {
		t.Fatalf("expected 404, got %d", res.Code)
	}
	req = httptest.NewRequest(http.MethodGet, "/routing", nil)
	res = httptest.NewRecorder()
	handler.ServeHTTP(res, req)
	if res.Code != http.StatusOK || !strings.Contains(res.Body.String(), "SPA") {
		t.Fatalf("spa fallback failed: code=%d", res.Code)
	}
}

func TestWebSocketUpgradeAndLiveEvents(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(tmp, "ws.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if err := store.NewSettingsRepo(st).SeedDefaults(ctx); err != nil {
		t.Fatal(err)
	}

	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	cfg := config.Config{DataDir: tmp, ListenAddr: ":0"}
	authSvc := auth.NewService(store.NewAuthRepo(st))
	procMgr := process.NewManager(cfg.BinDir(), cfg.AssetsDir(), cfg.TmpDir(), 10085, log)
	hub := NewWSHub()
	procMgr.SetCallbacks(
		func(entry process.LogEntry) { hub.Broadcast("log", entry) },
		func(status process.StatusSnapshot) { hub.Broadcast("core_status", status) },
		func(sample process.TrafficSample) { hub.Broadcast("traffic", sample) },
		nil,
	)
	procMgr.AppendLog("c2ray", "info", "startup log entry")

	srv := NewServer(st, authSvc, procMgr, hub, cfg, log, nil)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// Setup password and obtain session cookie
	resp, err := http.Post(ts.URL+"/api/v1/auth/setup", "application/json", strings.NewReader(`{"password":"secret123"}`))
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("setup failed: err=%v resp=%v", err, resp)
	}
	cookies := resp.Cookies()
	_ = resp.Body.Close()

	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/ws"
	hdr := http.Header{}
	hdr.Add("Cookie", cookies[0].String())
	conn, _, err := websocket.DefaultDialer.Dial(wsURL, hdr)
	if err != nil {
		t.Fatalf("WebSocket upgrade through middleware stack failed: %v", err)
	}
	defer conn.Close()

	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	gotTypes := map[string]bool{}
	// Read initial core_status + aether_status + psiphon_status + hysteria_status + dnstunnel_status + firefoxvpn_status + snispoof_proxy_status + startup log replay
	for i := 0; i < 8; i++ {
		_, msg, err := conn.ReadMessage()
		if err != nil {
			t.Fatalf("read initial ws msg %d: %v", i, err)
		}
		var env struct {
			Type string `json:"type"`
		}
		if err := json.Unmarshal(msg, &env); err == nil {
			gotTypes[env.Type] = true
		}
	}
	if !gotTypes["core_status"] || !gotTypes["aether_status"] || !gotTypes["psiphon_status"] || !gotTypes["hysteria_status"] || !gotTypes["dnstunnel_status"] || !gotTypes["firefoxvpn_status"] || !gotTypes["snispoof_proxy_status"] || !gotTypes["log"] {
		t.Fatalf("expected initial core_status, aether_status, psiphon_status, hysteria_status, dnstunnel_status, firefoxvpn_status, snispoof_proxy_status and log over WS, got %+v", gotTypes)
	}

	// Broadcast live traffic & download_progress and verify delivery
	hub.Broadcast("traffic", process.TrafficSample{UplinkBps: 1234, DownlinkBps: 5678})
	hub.Broadcast("download_progress", map[string]any{"task": "geo", "percent": 50.0})

	for i := 0; i < 2; i++ {
		_, msg, err := conn.ReadMessage()
		if err != nil {
			t.Fatalf("read broadcast ws msg %d: %v", i, err)
		}
		var env struct {
			Type string `json:"type"`
		}
		if err := json.Unmarshal(msg, &env); err == nil {
			gotTypes[env.Type] = true
		}
	}
	if !gotTypes["traffic"] || !gotTypes["download_progress"] {
		t.Fatalf("expected live traffic and download_progress over WS, got %+v", gotTypes)
	}
}

func TestFeatures1To5APIRoutes(t *testing.T) {
	handler := setupTestServer(t)

	// Setup password
	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/setup", bytes.NewBufferString(`{"password":"secret123"}`))
	req.RemoteAddr = "127.0.0.1:1234"
	res := httptest.NewRecorder()
	handler.ServeHTTP(res, req)
	if res.Code != http.StatusOK {
		t.Fatalf("setup = %d", res.Code)
	}
	cookie := res.Result().Cookies()[0]

	// Import 3 links where 2 are duplicates (same host/port/uuid/network/security)
	imp := `{"text":"vless://11111111-1111-1111-1111-111111111111@node1.example.com:443?type=tcp&security=reality&pbk=AAA#🇪🇪 Node1\nvless://11111111-1111-1111-1111-111111111111@node1.example.com:443?type=tcp&security=reality&pbk=AAA#🇪🇪 Node1-Dup\nvless://22222222-2222-2222-2222-222222222222@relay.example.com:443?type=tcp&security=tls#🇩🇪 Relay"}`
	req = httptest.NewRequest(http.MethodPost, "/api/v1/profiles/import", bytes.NewBufferString(imp))
	req.AddCookie(cookie)
	res = httptest.NewRecorder()
	handler.ServeHTTP(res, req)
	if res.Code != http.StatusOK {
		t.Fatalf("import = %d (%s)", res.Code, res.Body.String())
	}

	// Feature 2: Deduplicate should remove exactly 1 duplicate
	req = httptest.NewRequest(http.MethodPost, "/api/v1/profiles/deduplicate", bytes.NewBufferString(`{"group":"all"}`))
	req.AddCookie(cookie)
	res = httptest.NewRecorder()
	handler.ServeHTTP(res, req)
	if res.Code != http.StatusOK || !strings.Contains(res.Body.String(), `"removed":1`) {
		t.Fatalf("deduplicate unexpected: code=%d body=%s", res.Code, res.Body.String())
	}

	// List remaining 2 profiles
	req = httptest.NewRequest(http.MethodGet, "/api/v1/profiles", nil)
	req.AddCookie(cookie)
	res = httptest.NewRecorder()
	handler.ServeHTTP(res, req)
	var listResp struct {
		Profiles []model.Profile `json:"profiles"`
	}
	_ = json.Unmarshal(res.Body.Bytes(), &listResp)
	if len(listResp.Profiles) != 2 {
		t.Fatalf("expected 2 profiles after dedupe, got %d", len(listResp.Profiles))
	}
	p1, p2 := listResp.Profiles[0], listResp.Profiles[1]

	// Feature 1: Chain p1 via p2 (dialer_proxy_id) and verify outbound preview contains dialerProxy
	p1.Settings.DialerProxyID = &p2.ID
	updBytes, _ := json.Marshal(p1)
	req = httptest.NewRequest(http.MethodPut, "/api/v1/profiles/"+strings.TrimSpace(strconvFormat(p1.ID)), bytes.NewReader(updBytes))
	req.AddCookie(cookie)
	res = httptest.NewRecorder()
	handler.ServeHTTP(res, req)
	if res.Code != http.StatusOK {
		t.Fatalf("update chain profile = %d (%s)", res.Code, res.Body.String())
	}
	req = httptest.NewRequest(http.MethodPost, "/api/v1/profiles/preview-outbound", bytes.NewReader(updBytes))
	req.AddCookie(cookie)
	res = httptest.NewRecorder()
	handler.ServeHTTP(res, req)
	if res.Code != http.StatusOK || !strings.Contains(res.Body.String(), "dialerProxy") {
		t.Fatalf("chain outbound preview missing dialerProxy: code=%d body=%s", res.Code, res.Body.String())
	}

	// Feature 3: Extra Inbound pinned to p2 + Dokodemo-door TProxy
	inbPayload, _ := json.Marshal(map[string]any{
		"remark":            "Dedicated DE",
		"enabled":           true,
		"protocol":          "socks",
		"listen":            "0.0.0.0",
		"port":              1090,
		"udp":               true,
		"sniffing":          true,
		"target_profile_id": p2.ID,
	})
	req = httptest.NewRequest(http.MethodPost, "/api/v1/inbounds", bytes.NewBuffer(inbPayload))
	req.AddCookie(cookie)
	res = httptest.NewRecorder()
	handler.ServeHTTP(res, req)
	if res.Code != http.StatusCreated {
		t.Fatalf("create extra inbound = %d (%s)", res.Code, res.Body.String())
	}
	var inbResp struct {
		Inbound model.ExtraInbound `json:"inbound"`
	}
	_ = json.Unmarshal(res.Body.Bytes(), &inbResp)

	// Config preview should now include the extra inbound port and pinned outbound tag
	req = httptest.NewRequest(http.MethodGet, "/api/v1/config/preview", nil)
	req.AddCookie(cookie)
	res = httptest.NewRecorder()
	handler.ServeHTTP(res, req)
	if res.Code != http.StatusOK || !strings.Contains(res.Body.String(), "pinned-") {
		t.Fatalf("config preview missing pinned outbound: code=%d body=%s", res.Code, res.Body.String())
	}

	// Feature 4: Connections list + toggle capture + clear
	req = httptest.NewRequest(http.MethodPost, "/api/v1/connections/toggle", bytes.NewBufferString(`{"enabled":true}`))
	req.AddCookie(cookie)
	res = httptest.NewRecorder()
	handler.ServeHTTP(res, req)
	if res.Code != http.StatusOK || !strings.Contains(res.Body.String(), `"capturing":true`) {
		t.Fatalf("toggle connections = %d (%s)", res.Code, res.Body.String())
	}
	req = httptest.NewRequest(http.MethodGet, "/api/v1/connections", nil)
	req.AddCookie(cookie)
	res = httptest.NewRecorder()
	handler.ServeHTTP(res, req)
	if res.Code != http.StatusOK || !strings.Contains(res.Body.String(), `"capturing":true`) {
		t.Fatalf("list connections = %d (%s)", res.Code, res.Body.String())
	}
	req = httptest.NewRequest(http.MethodDelete, "/api/v1/connections", nil)
	req.AddCookie(cookie)
	res = httptest.NewRecorder()
	handler.ServeHTTP(res, req)
	if res.Code != http.StatusOK {
		t.Fatalf("clear connections = %d", res.Code)
	}

	// Feature 5: Route Tester + Saved Routing Rule Sets
	req = httptest.NewRequest(http.MethodPost, "/api/v1/routing/rules", bytes.NewBufferString(`{"name":"Local Direct","enabled":true,"outbound_tag":"direct","domains":["domain:corp.internal"]}`))
	req.AddCookie(cookie)
	res = httptest.NewRecorder()
	handler.ServeHTTP(res, req)
	if res.Code != http.StatusCreated {
		t.Fatalf("create rule = %d (%s)", res.Code, res.Body.String())
	}

	req = httptest.NewRequest(http.MethodPost, "/api/v1/routing/test", bytes.NewBufferString(`{"target":"api.corp.internal","port":"443","network":"tcp"}`))
	req.AddCookie(cookie)
	res = httptest.NewRecorder()
	handler.ServeHTTP(res, req)
	if res.Code != http.StatusOK || !strings.Contains(res.Body.String(), `"outbound_tag":"direct"`) {
		t.Fatalf("route test unexpected: code=%d body=%s", res.Code, res.Body.String())
	}

	req = httptest.NewRequest(http.MethodPost, "/api/v1/routing/sets", bytes.NewBufferString(`{"name":"Work Profile"}`))
	req.AddCookie(cookie)
	res = httptest.NewRecorder()
	handler.ServeHTTP(res, req)
	if res.Code != http.StatusCreated {
		t.Fatalf("save routing set = %d (%s)", res.Code, res.Body.String())
	}
	var setResp struct {
		Set model.RoutingSet `json:"set"`
	}
	_ = json.Unmarshal(res.Body.Bytes(), &setResp)

	req = httptest.NewRequest(http.MethodPost, "/api/v1/routing/sets/"+strconvFormat(setResp.Set.ID)+"/activate", nil)
	req.AddCookie(cookie)
	res = httptest.NewRecorder()
	handler.ServeHTTP(res, req)
	if res.Code != http.StatusOK || !strings.Contains(res.Body.String(), "Local Direct") {
		t.Fatalf("activate routing set = %d (%s)", res.Code, res.Body.String())
	}

	// Delete extra inbound and routing set cleanly
	req = httptest.NewRequest(http.MethodDelete, "/api/v1/inbounds/"+strconvFormat(inbResp.Inbound.ID), nil)
	req.AddCookie(cookie)
	res = httptest.NewRecorder()
	handler.ServeHTTP(res, req)
	if res.Code != http.StatusOK {
		t.Fatalf("delete inbound = %d", res.Code)
	}
	req = httptest.NewRequest(http.MethodDelete, "/api/v1/routing/sets/"+strconvFormat(setResp.Set.ID), nil)
	req.AddCookie(cookie)
	res = httptest.NewRecorder()
	handler.ServeHTTP(res, req)
	if res.Code != http.StatusOK {
		t.Fatalf("delete routing set = %d", res.Code)
	}
}

func TestAetherAPIRoutes(t *testing.T) {
	handler := setupTestServer(t)

	// Setup password
	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/setup", bytes.NewBufferString(`{"password":"secret123"}`))
	req.RemoteAddr = "127.0.0.1:1234"
	res := httptest.NewRecorder()
	handler.ServeHTTP(res, req)
	if res.Code != http.StatusOK {
		t.Fatalf("setup = %d", res.Code)
	}
	cookie := res.Result().Cookies()[0]

	// 1. Aether status + keys list
	req = httptest.NewRequest(http.MethodGet, "/api/v1/aether/status", nil)
	req.AddCookie(cookie)
	res = httptest.NewRecorder()
	handler.ServeHTTP(res, req)
	if res.Code != http.StatusOK || !strings.Contains(res.Body.String(), `"aether"`) || !strings.Contains(res.Body.String(), `"keys"`) {
		t.Fatalf("aether status unexpected: code=%d body=%s", res.Code, res.Body.String())
	}

	req = httptest.NewRequest(http.MethodGet, "/api/v1/aether/keys", nil)
	req.AddCookie(cookie)
	res = httptest.NewRecorder()
	handler.ServeHTTP(res, req)
	if res.Code != http.StatusOK || !strings.Contains(res.Body.String(), "aether-masque.toml") {
		t.Fatalf("aether keys unexpected: code=%d body=%s", res.Code, res.Body.String())
	}

	// 2. Reject unknown key deletion
	req = httptest.NewRequest(http.MethodDelete, "/api/v1/aether/keys/evil.toml", nil)
	req.AddCookie(cookie)
	res = httptest.NewRecorder()
	handler.ServeHTTP(res, req)
	if res.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid key file, got %d", res.Code)
	}

	// 3. Import aether:// link & verify round-trip share + preview command
	imp := `{"text":"aether://?protocol=masque&transport=h2&scan=turbo&fragment=1&ech=1&fp=firefox&exit_loc=!IR#Aether+Test"}`
	req = httptest.NewRequest(http.MethodPost, "/api/v1/profiles/import", bytes.NewBufferString(imp))
	req.AddCookie(cookie)
	res = httptest.NewRecorder()
	handler.ServeHTTP(res, req)
	if res.Code != http.StatusOK || !strings.Contains(res.Body.String(), `"protocol":"aether"`) {
		t.Fatalf("import aether unexpected: code=%d body=%s", res.Code, res.Body.String())
	}

	// 4. Preview command succeeds and rejects --tor / --psiphon
	previewOK := `{"protocol":"aether","settings":{"aether":{"protocol":"masque","transport":"h2","fragment":true,"ech":true,"fingerprint":"firefox"}}}`
	req = httptest.NewRequest(http.MethodPost, "/api/v1/aether/preview-command", bytes.NewBufferString(previewOK))
	req.AddCookie(cookie)
	res = httptest.NewRecorder()
	handler.ServeHTTP(res, req)
	if res.Code != http.StatusOK || !strings.Contains(res.Body.String(), "--h2") || !strings.Contains(res.Body.String(), "--fragment") {
		t.Fatalf("preview command unexpected: code=%d body=%s", res.Code, res.Body.String())
	}

	previewBlocked := `{"protocol":"aether","settings":{"aether":{"protocol":"masque","custom_args":"--tor --psiphon"}}}`
	req = httptest.NewRequest(http.MethodPost, "/api/v1/aether/preview-command", bytes.NewBufferString(previewBlocked))
	req.AddCookie(cookie)
	res = httptest.NewRecorder()
	handler.ServeHTTP(res, req)
	if res.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for blocked tor/psiphon flags, got %d (%s)", res.Code, res.Body.String())
	}
}

func strconvFormat(v int64) string {
	return string(json.Number(strings.TrimSpace(fmtInt64(v))))
}

func fmtInt64(v int64) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func TestPublicSecurityHardening(t *testing.T) {
	tmp := t.TempDir()
	st, err := store.Open(context.Background(), filepath.Join(tmp, "test.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	if err := st.Migrate(context.Background()); err != nil {
		t.Fatalf("migrate store: %v", err)
	}
	defer st.Close()

	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	cfg := config.Config{
		DataDir:        tmp,
		ListenAddr:     ":2017",
		TrustedProxies: "10.0.0.0/8",
	}
	authSvc := auth.NewService(store.NewAuthRepo(st))
	procMgr := process.NewManager(cfg.BinDir(), cfg.AssetsDir(), cfg.TmpDir(), 10085, log)
	hub := NewWSHub()
	srv := NewServer(st, authSvc, procMgr, hub, cfg, log, nil)
	handler := srv.Handler()

	// 1. Auth status from public IP requires setup token before password is set.
	req := httptest.NewRequest(http.MethodGet, "/api/v1/auth/status", nil)
	req.RemoteAddr = "203.0.113.10:40000"
	res := httptest.NewRecorder()
	handler.ServeHTTP(res, req)
	if res.Code != http.StatusOK || !strings.Contains(res.Body.String(), `"setup_token_required":true`) {
		t.Fatalf("public auth status = %d (%s), want setup_token_required:true", res.Code, res.Body.String())
	}

	// 2. Spoofed X-Forwarded-For from untrusted public peer must NOT bypass setup token.
	req = httptest.NewRequest(http.MethodPost, "/api/v1/auth/setup", bytes.NewBufferString(`{"password":"secret123"}`))
	req.RemoteAddr = "203.0.113.10:40001"
	req.Header.Set("X-Forwarded-For", "127.0.0.1")
	res = httptest.NewRecorder()
	handler.ServeHTTP(res, req)
	if res.Code != http.StatusForbidden {
		t.Fatalf("public setup without token = %d (%s), want 403", res.Code, res.Body.String())
	}

	// 3. Valid setup token from public IP succeeds and clears token.
	tok := authSvc.SetupToken()
	req = httptest.NewRequest(http.MethodPost, "/api/v1/auth/setup", bytes.NewBufferString(`{"password":"secret123","setup_token":"`+tok+`"}`))
	req.RemoteAddr = "203.0.113.10:40002"
	res = httptest.NewRecorder()
	handler.ServeHTTP(res, req)
	if res.Code != http.StatusOK {
		t.Fatalf("public setup with valid token = %d (%s), want 200", res.Code, res.Body.String())
	}
	cookie := res.Result().Cookies()[0]

	// 4. Unauthenticated health check only exposes minimal status; authenticated exposes details.
	req = httptest.NewRequest(http.MethodGet, "/api/v1/health", nil)
	res = httptest.NewRecorder()
	handler.ServeHTTP(res, req)
	if res.Code != http.StatusOK || strings.Contains(res.Body.String(), `"version"`) || strings.Contains(res.Body.String(), `"uptime_sec"`) {
		t.Fatalf("unauthenticated health leaked details: code=%d body=%s", res.Code, res.Body.String())
	}

	req = httptest.NewRequest(http.MethodGet, "/api/v1/health", nil)
	req.AddCookie(cookie)
	res = httptest.NewRecorder()
	handler.ServeHTTP(res, req)
	if res.Code != http.StatusOK || !strings.Contains(res.Body.String(), `"version"`) {
		t.Fatalf("authenticated health missing details: code=%d body=%s", res.Code, res.Body.String())
	}

	// 5. Trusted proxy right-to-left X-Forwarded-For detects public client IP in bootstrap.
	req = httptest.NewRequest(http.MethodGet, "/api/v1/bootstrap", nil)
	req.RemoteAddr = "10.0.0.5:50000"
	req.Header.Set("X-Forwarded-For", "198.51.100.77, 10.0.0.2")
	req.AddCookie(cookie)
	res = httptest.NewRecorder()
	handler.ServeHTTP(res, req)
	if res.Code != http.StatusOK || !strings.Contains(res.Body.String(), `"client_is_public":true`) {
		t.Fatalf("bootstrap public flag = %d (%s), want client_is_public:true", res.Code, res.Body.String())
	}

	// 6. Bearer token brute-force throttling triggers 429 + Retry-After.
	for i := 0; i < 3; i++ {
		req = httptest.NewRequest(http.MethodGet, "/api/v1/bootstrap", nil)
		req.RemoteAddr = "198.51.100.99:1234"
		req.Header.Set("Authorization", "Bearer invalid-token")
		res = httptest.NewRecorder()
		handler.ServeHTTP(res, req)
		if i < 2 && res.Code != http.StatusUnauthorized {
			t.Fatalf("bearer attempt %d = %d, want 401", i+1, res.Code)
		}
		if i == 2 && res.Code != http.StatusTooManyRequests {
			t.Fatalf("bearer attempt 3 = %d, want 429", res.Code)
		}
	}

	// 7. WebSocket cross-origin check rejects evil Origin in non-dev mode.
	ts := httptest.NewServer(handler)
	defer ts.Close()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/ws"
	hdr := http.Header{}
	hdr.Add("Cookie", cookie.String())
	hdr.Set("Origin", "https://evil.example.com")
	_, resp, err := websocket.DefaultDialer.Dial(wsURL, hdr)
	if err == nil || (resp != nil && resp.StatusCode != http.StatusForbidden) {
		t.Fatalf("expected 403 for cross-origin WS, err=%v resp=%v", err, resp)
	}
}

func TestTUNAutoSetupOnBootAndRestart(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(tmp, "tun.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("migrate store: %v", err)
	}
	defer st.Close()

	settingsRepo := store.NewSettingsRepo(st)
	if err := settingsRepo.SeedDefaults(ctx); err != nil {
		t.Fatalf("seed defaults: %v", err)
	}

	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	cfg := config.Config{DataDir: tmp, ListenAddr: ":2017"}
	authSvc := auth.NewService(store.NewAuthRepo(st))
	procMgr := process.NewManager(cfg.BinDir(), cfg.AssetsDir(), cfg.TmpDir(), 10085, log)
	hub := NewWSHub()
	srv := NewServer(st, authSvc, procMgr, hub, cfg, log, nil)
	handler := srv.Handler()

	// Setup password from LAN.
	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/setup", bytes.NewBufferString(`{"password":"secret123"}`))
	req.RemoteAddr = "127.0.0.1:1234"
	res := httptest.NewRecorder()
	handler.ServeHTTP(res, req)
	if res.Code != http.StatusOK {
		t.Fatalf("setup = %d", res.Code)
	}
	cookie := res.Result().Cookies()[0]

	// Create chained active server + unrelated inactive server.
	relay, err := srv.profiles.Create(ctx, model.Profile{
		Remark:   "Relay Hop",
		Protocol: "vless",
		Address:  "203.0.113.20",
		Port:     443,
	})
	if err != nil {
		t.Fatalf("create relay: %v", err)
	}
	active, err := srv.profiles.Create(ctx, model.Profile{
		Remark:   "Active Exit",
		Protocol: "vless",
		Address:  "198.51.100.10",
		Port:     443,
		Settings: model.ProfileSettings{DialerProxyID: &relay.ID},
	})
	if err != nil {
		t.Fatalf("create active: %v", err)
	}
	if _, err := srv.profiles.SetActive(ctx, active.ID); err != nil {
		t.Fatalf("set active: %v", err)
	}
	if _, err := srv.profiles.Create(ctx, model.Profile{
		Remark:   "Unrelated Node",
		Protocol: "vless",
		Address:  "192.0.2.99",
		Port:     443,
	}); err != nil {
		t.Fatalf("create unrelated: %v", err)
	}

	// Persist TUN enabled in DB (simulating container reboot with TUN previously enabled).
	tunCfg := model.DefaultSettings().TUN
	tunCfg.Enabled = true
	tunCfg.InterfaceName = "c2ray9"
	tunCfg.RouteTable = 120
	rawTUN, _ := json.Marshal(tunCfg)
	if err := settingsRepo.SetRaw(ctx, "tun", rawTUN); err != nil {
		t.Fatalf("persist tun settings: %v", err)
	}

	var setupCalls, cleanupCalls int
	var gotCfg model.TUNSettings
	var gotIPs []string
	capsSupported := true
	srv.TUNManager().SetTestHooks(
		func() tun.Capabilities {
			return tun.Capabilities{
				Supported: capsSupported,
				OS:        "linux",
				TunDevice: true,
				NetAdmin:  capsSupported,
				IPCommand: true,
			}
		},
		func(_ context.Context, c model.TUNSettings, ips []string) error {
			setupCalls++
			gotCfg = c
			gotIPs = append([]string(nil), ips...)
			return nil
		},
		func() error {
			cleanupCalls++
			return nil
		},
	)

	// 1. resolveTUNBypassIPs extracts active profile, relay hop, and Aether endpoint only.
	activeProf, err := srv.profiles.Get(ctx, active.ID)
	if err != nil {
		t.Fatalf("get active profile: %v", err)
	}
	aetherProf := &model.Profile{
		Protocol: "aether",
		Settings: model.ProfileSettings{
			Aether: &model.AetherProfileConfig{OuterEndpoint: "162.159.192.1:443"},
		},
	}
	bypassIPs := srv.resolveTUNBypassIPs(ctx, activeProf, xraycfg.GenerateOptions{AllProfiles: srv.loadProfileMap(ctx)}, aetherProf)
	joinedIPs := strings.Join(bypassIPs, ",")
	if !strings.Contains(joinedIPs, "198.51.100.10") || !strings.Contains(joinedIPs, "203.0.113.20") || !strings.Contains(joinedIPs, "162.159.192.1") {
		t.Fatalf("expected active/chain/aether IPs, got %v", bypassIPs)
	}
	if strings.Contains(joinedIPs, "192.0.2.99") {
		t.Fatalf("did not expect unrelated inactive IP in bypass list, got %v", bypassIPs)
	}

	// 2. Post-auto-restart / boot TUN reapply installs routes automatically from DB state.
	srv.reapplyTUNAfterAutoRestart()
	if setupCalls != 1 || !srv.TUNManager().Active() {
		t.Fatalf("expected reapplyTUNAfterAutoRestart to call Setup and mark Active; calls=%d active=%v", setupCalls, srv.TUNManager().Active())
	}
	if gotCfg.InterfaceName != "c2ray9" || gotCfg.RouteTable != 120 {
		t.Fatalf("unexpected TUN config passed to Setup: %+v", gotCfg)
	}
	gotJoined := strings.Join(gotIPs, ",")
	if !strings.Contains(gotJoined, "198.51.100.10") || !strings.Contains(gotJoined, "203.0.113.20") {
		t.Fatalf("expected active+relay IPs passed to Setup, got %v", gotIPs)
	}

	// 3. When !caps.Supported, startActiveConfiguration must NOT mutate TUN.Enabled in SQLite.
	capsSupported = false
	_ = srv.startActiveConfiguration(ctx) // returns missing xray binary error on test host
	afterSettings, err := settingsRepo.GetAll(ctx)
	if err != nil || !afterSettings.TUN.Enabled {
		t.Fatalf("expected persisted TUN.Enabled=true preserved when caps unsupported, got err=%v enabled=%v", err, afterSettings.TUN.Enabled)
	}
	capsSupported = true

	// 4. Toggling TUN off via API calls Cleanup and persists disabled state.
	req = httptest.NewRequest(http.MethodPost, "/api/v1/tun/toggle", bytes.NewBufferString(`{"enabled":false}`))
	req.AddCookie(cookie)
	res = httptest.NewRecorder()
	handler.ServeHTTP(res, req)
	if res.Code != http.StatusOK || cleanupCalls == 0 || srv.TUNManager().Active() {
		t.Fatalf("toggle off failed: code=%d cleanupCalls=%d active=%v body=%s", res.Code, cleanupCalls, srv.TUNManager().Active(), res.Body.String())
	}
	finalSettings, _ := settingsRepo.GetAll(ctx)
	if finalSettings.TUN.Enabled {
		t.Fatal("expected TUN.Enabled=false after toggle off")
	}
}

func TestDNSTunnelStatusAndPreviewAPI(t *testing.T) {
	handler := setupTestServer(t)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/setup", bytes.NewBufferString(`{"password":"secret123"}`))
	req.RemoteAddr = "127.0.0.1:1234"
	res := httptest.NewRecorder()
	handler.ServeHTTP(res, req)
	if res.Code != http.StatusOK {
		t.Fatalf("setup = %d", res.Code)
	}
	cookie := res.Result().Cookies()[0]

	// 1. GET /api/v1/dnstunnel/status reports native Soar installed
	req = httptest.NewRequest(http.MethodGet, "/api/v1/dnstunnel/status", nil)
	req.AddCookie(cookie)
	res = httptest.NewRecorder()
	handler.ServeHTTP(res, req)
	if res.Code != http.StatusOK {
		t.Fatalf("status returned %d: %s", res.Code, res.Body.String())
	}
	var statusBody struct {
		DNSTunnel struct {
			Engines map[string]struct {
				Installed bool `json:"installed"`
				Native    bool `json:"native"`
			} `json:"engines"`
		} `json:"dnstunnel"`
	}
	if err := json.Unmarshal(res.Body.Bytes(), &statusBody); err != nil {
		t.Fatal(err)
	}
	soarInfo, ok := statusBody.DNSTunnel.Engines["soar"]
	if !ok || !soarInfo.Installed || !soarInfo.Native {
		t.Fatalf("expected native soar installed in status, got %+v", statusBody.DNSTunnel.Engines)
	}

	// 2. POST /api/v1/dnstunnel/preview-config renders TOML
	previewPayload := `{"protocol":"dnstunnel","address":"t.example.com","settings":{"dnstunnel":{"engine":"cottendns","domains":["t.example.com"],"encryption_key":"k1","encryption_method":1,"cotten":{"tunnel_mode":"cottenmax"}}}}`
	req = httptest.NewRequest(http.MethodPost, "/api/v1/dnstunnel/preview-config", bytes.NewBufferString(previewPayload))
	req.AddCookie(cookie)
	res = httptest.NewRecorder()
	handler.ServeHTTP(res, req)
	if res.Code != http.StatusOK || !strings.Contains(res.Body.String(), "TUNNEL_MODE") {
		t.Fatalf("preview-config failed: code=%d body=%s", res.Code, res.Body.String())
	}
}

func TestDNSResolverPoolAndScanAPI(t *testing.T) {
	handler := setupTestServer(t)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/setup", bytes.NewBufferString(`{"password":"secret123"}`))
	req.RemoteAddr = "127.0.0.1:1234"
	res := httptest.NewRecorder()
	handler.ServeHTTP(res, req)
	if res.Code != http.StatusOK {
		t.Fatalf("setup = %d", res.Code)
	}
	cookie := res.Result().Cookies()[0]

	// 1. Create resolver pool with CIDR expansion
	req = httptest.NewRequest(http.MethodPost, "/api/v1/dnstunnel/resolvers", bytes.NewBufferString(`{"name":"CIDR Pool","raw_text":"192.0.2.0/29\n1.1.1.1"}`))
	req.AddCookie(cookie)
	res = httptest.NewRecorder()
	handler.ServeHTTP(res, req)
	if res.Code != http.StatusCreated || !strings.Contains(res.Body.String(), `"resolver_count":7`) {
		t.Fatalf("create resolver pool failed: code=%d body=%s", res.Code, res.Body.String())
	}

	// 2. List resolver pools + kevinnet status
	req = httptest.NewRequest(http.MethodGet, "/api/v1/dnstunnel/resolvers", nil)
	req.AddCookie(cookie)
	res = httptest.NewRecorder()
	handler.ServeHTTP(res, req)
	if res.Code != http.StatusOK || !strings.Contains(res.Body.String(), `"CIDR Pool"`) || !strings.Contains(res.Body.String(), `"kevinnet"`) {
		t.Fatalf("list resolver pools unexpected: code=%d body=%s", res.Code, res.Body.String())
	}

	// 3. Scan status endpoint
	req = httptest.NewRequest(http.MethodGet, "/api/v1/dnstunnel/scan/status", nil)
	req.AddCookie(cookie)
	res = httptest.NewRecorder()
	handler.ServeHTTP(res, req)
	if res.Code != http.StatusOK || !strings.Contains(res.Body.String(), `"running":false`) {
		t.Fatalf("scan status unexpected: code=%d body=%s", res.Code, res.Body.String())
	}
}

func TestLoopbackAuthBypassAndProxySafety(t *testing.T) {
	handler := setupTestServer(t)

	checkAllowed := func(name, remoteAddr, host string, expectConfigured bool) {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "/api/v1/auth/status", nil)
		req.RemoteAddr = remoteAddr
		req.Host = host
		res := httptest.NewRecorder()
		handler.ServeHTTP(res, req)
		if res.Code != http.StatusOK {
			t.Fatalf("%s auth/status code=%d body=%s", name, res.Code, res.Body.String())
		}
		var status struct {
			Configured     bool `json:"configured"`
			Authenticated  bool `json:"authenticated"`
			LoopbackBypass bool `json:"loopback_bypass"`
		}
		if err := json.Unmarshal(res.Body.Bytes(), &status); err != nil {
			t.Fatalf("%s decode auth/status: %v", name, err)
		}
		if status.Configured != expectConfigured || !status.Authenticated || !status.LoopbackBypass {
			t.Fatalf("%s unexpected auth/status: %+v (want configured=%v auth=true bypass=true)", name, status, expectConfigured)
		}

		req = httptest.NewRequest(http.MethodGet, "/api/v1/bootstrap", nil)
		req.RemoteAddr = remoteAddr
		req.Host = host
		res = httptest.NewRecorder()
		handler.ServeHTTP(res, req)
		if res.Code != http.StatusOK {
			t.Fatalf("%s bootstrap code=%d body=%s", name, res.Code, res.Body.String())
		}

		req = httptest.NewRequest(http.MethodGet, "/api/v1/health", nil)
		req.RemoteAddr = remoteAddr
		req.Host = host
		res = httptest.NewRecorder()
		handler.ServeHTTP(res, req)
		if res.Code != http.StatusOK || !strings.Contains(res.Body.String(), `"version"`) {
			t.Fatalf("%s health code=%d body=%s (want full health)", name, res.Code, res.Body.String())
		}
	}

	// 1. Before password setup: direct loopback access is authenticated.
	checkAllowed("ipv4-unconfigured", "127.0.0.1:54321", "127.0.0.1:2017", false)
	checkAllowed("localhost-unconfigured", "127.0.0.1:54322", "localhost:2017", false)
	checkAllowed("ipv6-unconfigured", "[::1]:54323", "[::1]:2017", false)

	// 2. Configure password (as LAN/loopback admin) and verify loopback still bypasses auth.
	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/setup", bytes.NewBufferString(`{"password":"secret123"}`))
	req.RemoteAddr = "127.0.0.1:1234"
	req.Host = "127.0.0.1:2017"
	res := httptest.NewRecorder()
	handler.ServeHTTP(res, req)
	if res.Code != http.StatusOK {
		t.Fatalf("setup = %d (%s)", res.Code, res.Body.String())
	}

	checkAllowed("ipv4-configured", "127.0.0.1:54321", "127.0.0.1:2017", true)
	checkAllowed("localhost-configured", "127.0.0.1:54322", "localhost:2017", true)
	checkAllowed("ipv6-configured", "[::1]:54323", "[::1]:2017", true)

	// 3. Proxy forwarding headers or non-loopback Host from 127.0.0.1 must NOT bypass auth.
	blockedCases := []struct {
		name       string
		remoteAddr string
		host       string
		headers    map[string]string
	}{
		{
			name:       "xff-header",
			remoteAddr: "127.0.0.1:5555",
			host:       "127.0.0.1:2017",
			headers:    map[string]string{"X-Forwarded-For": "203.0.113.5"},
		},
		{
			name:       "x-real-ip-header",
			remoteAddr: "127.0.0.1:5555",
			host:       "127.0.0.1:2017",
			headers:    map[string]string{"X-Real-IP": "203.0.113.5"},
		},
		{
			name:       "cf-connecting-ip-header",
			remoteAddr: "127.0.0.1:5555",
			host:       "127.0.0.1:2017",
			headers:    map[string]string{"CF-Connecting-IP": "203.0.113.5"},
		},
		{
			name:       "non-loopback-host",
			remoteAddr: "127.0.0.1:5555",
			host:       "vpn.example.com",
		},
		{
			name:       "lan-client",
			remoteAddr: "192.168.1.50:5555",
			host:       "192.168.1.10:2017",
		},
		{
			name:       "public-client-spoofed-host",
			remoteAddr: "203.0.113.10:5555",
			host:       "127.0.0.1:2017",
		},
	}

	for _, tc := range blockedCases {
		req = httptest.NewRequest(http.MethodGet, "/api/v1/auth/status", nil)
		req.RemoteAddr = tc.remoteAddr
		req.Host = tc.host
		for k, v := range tc.headers {
			req.Header.Set(k, v)
		}
		res = httptest.NewRecorder()
		handler.ServeHTTP(res, req)
		if res.Code != http.StatusOK {
			t.Fatalf("%s auth/status code=%d", tc.name, res.Code)
		}
		var status struct {
			Authenticated  bool `json:"authenticated"`
			LoopbackBypass bool `json:"loopback_bypass"`
		}
		if err := json.Unmarshal(res.Body.Bytes(), &status); err != nil {
			t.Fatalf("%s decode auth/status: %v", tc.name, err)
		}
		if status.Authenticated || status.LoopbackBypass {
			t.Fatalf("%s unexpectedly authenticated/bypassed: %+v", tc.name, status)
		}

		req = httptest.NewRequest(http.MethodGet, "/api/v1/bootstrap", nil)
		req.RemoteAddr = tc.remoteAddr
		req.Host = tc.host
		for k, v := range tc.headers {
			req.Header.Set(k, v)
		}
		res = httptest.NewRecorder()
		handler.ServeHTTP(res, req)
		if res.Code != http.StatusUnauthorized {
			t.Fatalf("%s bootstrap = %d, want 401", tc.name, res.Code)
		}
	}

	// 4. Invalid Bearer token even from direct loopback is still rejected with 401.
	req = httptest.NewRequest(http.MethodGet, "/api/v1/bootstrap", nil)
	req.RemoteAddr = "127.0.0.1:54321"
	req.Host = "127.0.0.1:2017"
	req.Header.Set("Authorization", "Bearer bad-token")
	res = httptest.NewRecorder()
	handler.ServeHTTP(res, req)
	if res.Code != http.StatusUnauthorized {
		t.Fatalf("invalid bearer from loopback = %d, want 401", res.Code)
	}
}

func TestConfigPreviewWithMultiCoreExtraInbounds(t *testing.T) {
	handler := setupTestServer(t)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/setup", bytes.NewBufferString(`{"password":"secret123"}`))
	req.RemoteAddr = "127.0.0.1:1234"
	res := httptest.NewRecorder()
	handler.ServeHTTP(res, req)
	if res.Code != http.StatusOK {
		t.Fatalf("setup = %d", res.Code)
	}
	cookie := res.Result().Cookies()[0]

	createProfile := func(body string) int64 {
		t.Helper()
		r := httptest.NewRequest(http.MethodPost, "/api/v1/profiles", bytes.NewBufferString(body))
		r.AddCookie(cookie)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != http.StatusCreated {
			t.Fatalf("create profile = %d: %s", w.Code, w.Body.String())
		}
		var resp struct {
			Profile struct {
				ID int64 `json:"id"`
			} `json:"profile"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
			t.Fatal(err)
		}
		return resp.Profile.ID
	}

	vlessID := createProfile(`{"remark":"VLESS Active","protocol":"vless","address":"v.example.com","port":443,"settings":{"uuid":"11111111-1111-1111-1111-111111111111"}}`)
	aetherID := createProfile(`{"remark":"Aether Pinned","protocol":"aether","settings":{"aether":{"protocol":"masque","transport":"h2"}}}`)
	ffID := createProfile(`{"remark":"FF Pinned","protocol":"firefoxvpn","settings":{"firefoxvpn":{"selection_mode":"fastest"}}}`)

	req = httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/v1/profiles/%d/activate", vlessID), nil)
	req.AddCookie(cookie)
	res = httptest.NewRecorder()
	handler.ServeHTTP(res, req)
	if res.Code != http.StatusOK {
		t.Fatalf("activate = %d: %s", res.Code, res.Body.String())
	}

	createInbound := func(port int, targetID int64) {
		t.Helper()
		payload := fmt.Sprintf(`{"remark":"port-%d","enabled":true,"protocol":"socks","listen":"0.0.0.0","port":%d,"udp":true,"sniffing":true,"target_profile_id":%d}`, port, port, targetID)
		r := httptest.NewRequest(http.MethodPost, "/api/v1/inbounds", bytes.NewBufferString(payload))
		r.AddCookie(cookie)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != http.StatusCreated {
			t.Fatalf("create inbound = %d: %s", w.Code, w.Body.String())
		}
	}
	createInbound(2201, aetherID)
	createInbound(2202, ffID)

	req = httptest.NewRequest(http.MethodGet, "/api/v1/config/preview", nil)
	req.AddCookie(cookie)
	res = httptest.NewRecorder()
	handler.ServeHTTP(res, req)
	if res.Code != http.StatusOK {
		t.Fatalf("config/preview = %d: %s", res.Code, res.Body.String())
	}
	var previewResp struct {
		JSON     string   `json:"json"`
		Warnings []string `json:"warnings"`
	}
	if err := json.Unmarshal(res.Body.Bytes(), &previewResp); err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal([]byte(previewResp.JSON), &doc); err != nil {
		t.Fatal(err)
	}
	wantAetherTag := fmt.Sprintf("pinned-%d", aetherID)
	wantFFTag := fmt.Sprintf("pinned-%d", ffID)
	gotPorts := map[string]int{}
	for _, obRaw := range doc["outbounds"].([]any) {
		ob := obRaw.(map[string]any)
		tag, _ := ob["tag"].(string)
		if tag == wantAetherTag || tag == wantFFTag {
			cfg := ob["settings"].(map[string]any)
			gotPorts[tag] = int(cfg["port"].(float64))
		}
	}
	if gotPorts[wantAetherTag] != 1819 || gotPorts[wantFFTag] != 1849 {
		t.Fatalf("expected pinned Aether=1819 and FirefoxVPN=1849, got %v", gotPorts)
	}
}

func TestSettingsCoreLogLevelNormalization(t *testing.T) {
	handler := setupTestServer(t)

	// Setup auth and get session cookie
	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/setup", bytes.NewBufferString(`{"password":"secret123"}`))
	req.RemoteAddr = "127.0.0.1:1234"
	res := httptest.NewRecorder()
	handler.ServeHTTP(res, req)
	if res.Code != http.StatusOK || len(res.Result().Cookies()) == 0 {
		t.Fatalf("auth setup failed: %d (%s)", res.Code, res.Body.String())
	}
	cookie := res.Result().Cookies()[0]

	// Fetch current default settings
	req = httptest.NewRequest(http.MethodGet, "/api/v1/settings", nil)
	req.AddCookie(cookie)
	res = httptest.NewRecorder()
	handler.ServeHTTP(res, req)
	if res.Code != http.StatusOK {
		t.Fatalf("get settings = %d (%s)", res.Code, res.Body.String())
	}
	var getResp struct {
		Settings model.AppSettings `json:"settings"`
	}
	if err := json.Unmarshal(res.Body.Bytes(), &getResp); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		input string
		want  string
	}{
		{"debug", "debug"},
		{"INFO", "info"},
		{"warning", "warning"},
		{"warn", "warning"},
		{"error", "error"},
		{"none", "none"},
		{"bogus", "warning"},
		{"", "warning"},
	}

	for _, tc := range cases {
		payload := getResp.Settings
		payload.Core.LogLevel = tc.input
		raw, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		req = httptest.NewRequest(http.MethodPut, "/api/v1/settings", bytes.NewReader(raw))
		req.AddCookie(cookie)
		res = httptest.NewRecorder()
		handler.ServeHTTP(res, req)
		if res.Code != http.StatusOK {
			t.Fatalf("PUT /api/v1/settings (%q) = %d (%s)", tc.input, res.Code, res.Body.String())
		}
		var putResp struct {
			Settings model.AppSettings `json:"settings"`
		}
		if err := json.Unmarshal(res.Body.Bytes(), &putResp); err != nil {
			t.Fatal(err)
		}
		if putResp.Settings.Core.LogLevel != tc.want {
			t.Fatalf("input %q: got log_level %q, want %q", tc.input, putResp.Settings.Core.LogLevel, tc.want)
		}
	}
}

func TestSNISpoofProxyAPIRoutes(t *testing.T) {
	handler := setupTestServer(t)

	setupReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/setup", bytes.NewBufferString(`{"password":"secret123"}`))
	setupReq.RemoteAddr = "127.0.0.1:1234"
	setupRes := httptest.NewRecorder()
	handler.ServeHTTP(setupRes, setupReq)
	if setupRes.Code != http.StatusOK || len(setupRes.Result().Cookies()) == 0 {
		t.Fatalf("auth setup failed: %d (%s)", setupRes.Code, setupRes.Body.String())
	}
	cookie := setupRes.Result().Cookies()[0]

	doReq := func(method, path string, body any) *httptest.ResponseRecorder {
		var rdr *bytes.Reader
		if body != nil {
			raw, err := json.Marshal(body)
			if err != nil {
				t.Fatal(err)
			}
			rdr = bytes.NewReader(raw)
		} else {
			rdr = bytes.NewReader(nil)
		}
		req := httptest.NewRequest(method, path, rdr)
		req.RemoteAddr = "127.0.0.1:1234"
		req.AddCookie(cookie)
		res := httptest.NewRecorder()
		handler.ServeHTTP(res, req)
		return res
	}

	if res := doReq(http.MethodGet, "/api/v1/snispoof-proxy/status", nil); res.Code != http.StatusOK {
		t.Fatalf("GET status = %d (%s)", res.Code, res.Body.String())
	}
	if res := doReq(http.MethodGet, "/api/v1/snispoof-proxy/meta", nil); res.Code != http.StatusOK {
		t.Fatalf("GET meta = %d (%s)", res.Code, res.Body.String())
	}

	res := doReq(http.MethodGet, "/api/v1/snispoof-proxy/config", nil)
	if res.Code != http.StatusOK {
		t.Fatalf("GET config = %d (%s)", res.Code, res.Body.String())
	}
	var cfgMap map[string]any
	if err := json.Unmarshal(res.Body.Bytes(), &cfgMap); err != nil {
		t.Fatal(err)
	}
	cfgMap["listen"] = "127.0.0.1:41443"
	cfgMap["target"] = "104.17.148.22:443"
	if res := doReq(http.MethodPut, "/api/v1/snispoof-proxy/config?restart=false", cfgMap); res.Code != http.StatusOK {
		t.Fatalf("PUT config = %d (%s)", res.Code, res.Body.String())
	}

	// Save / List / Load / Delete profile
	if res := doReq(http.MethodPost, "/api/v1/snispoof-proxy/profiles/save", map[string]any{"name": "test-prof"}); res.Code != http.StatusOK {
		t.Fatalf("save profile = %d (%s)", res.Code, res.Body.String())
	}
	if res := doReq(http.MethodGet, "/api/v1/snispoof-proxy/profiles", nil); res.Code != http.StatusOK || !strings.Contains(res.Body.String(), "test-prof") {
		t.Fatalf("list profiles = %d (%s)", res.Code, res.Body.String())
	}
	if res := doReq(http.MethodPost, "/api/v1/snispoof-proxy/profiles/load", map[string]any{"name": "test-prof", "restart": false}); res.Code != http.StatusOK {
		t.Fatalf("load profile = %d (%s)", res.Code, res.Body.String())
	}
	if res := doReq(http.MethodPost, "/api/v1/snispoof-proxy/profiles/delete", map[string]any{"name": "test-prof"}); res.Code != http.StatusOK {
		t.Fatalf("delete profile = %d (%s)", res.Code, res.Body.String())
	}

	// Quick-connect: create a VLESS profile with DialMode and apply SNI-spoof to it.
	createRes := doReq(http.MethodPost, "/api/v1/profiles", map[string]any{
		"remark":   "cf-vless",
		"protocol": "vless",
		"address":  "104.16.10.10",
		"port":     443,
		"settings": map[string]any{
			"uuid":      "11111111-1111-1111-1111-111111111111",
			"network":   "ws",
			"security":  "tls",
			"sni":       "example.com",
			"dial_mode": "Decoy222.auto.www.speedtest.net",
		},
	})
	if createRes.Code != http.StatusCreated {
		t.Fatalf("create profile = %d (%s)", createRes.Code, createRes.Body.String())
	}
	var created struct {
		Profile model.Profile `json:"profile"`
	}
	if err := json.Unmarshal(createRes.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}

	applyRes := doReq(http.MethodPost, "/api/v1/snispoof-proxy/apply-profile", map[string]any{
		"profile_id":       created.Profile.ID,
		"start_service":    false,
		"activate_profile": false,
	})
	if applyRes.Code != http.StatusOK {
		t.Fatalf("apply-profile = %d (%s)", applyRes.Code, applyRes.Body.String())
	}
	var applied struct {
		Profile model.Profile `json:"profile"`
	}
	if err := json.Unmarshal(applyRes.Body.Bytes(), &applied); err != nil {
		t.Fatal(err)
	}
	if applied.Profile.Address != "127.0.0.1" || applied.Profile.Port != 41443 || applied.Profile.Settings.DialMode != "" {
		t.Fatalf("unexpected applied profile: addr=%s port=%d dial_mode=%q", applied.Profile.Address, applied.Profile.Port, applied.Profile.Settings.DialMode)
	}
}
