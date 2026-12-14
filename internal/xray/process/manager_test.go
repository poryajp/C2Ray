package process

import (
	"strings"
	"testing"
)

func TestFormatXrayTestErrorStripsBannerAndKeepsFailureReason(t *testing.T) {
	raw := `Xray 26.12.15 (Xray, Penetrates Everything.) be084ad (go1.27.5 linux/arm64)
A unified platform for anti-censorship.
2026/12/14 23:12:44.699148 [Info] infra/conf/serial: Reading config: &{Name:/data/tmp/test-123.json Format:json}
2026/12/14 23:12:44.716660 [Warning] common/errors: The feature WebSocket transport (with ALPN http/1.1, etc.) is deprecated, not recommended for using and might be removed. Please migrate to XHTTP H2 & H3 as soon as possible.
Failed to start: main: failed to load config files: [/data/tmp/test-123.json] > infra/conf: failed to build outbound handler for protocol vless > VLESS outbound "settings.vnext" has been removed`

	got := formatXrayTestError(raw)
	if strings.Contains(got, "Penetrates Everything") {
		t.Fatalf("expected banner to be stripped, got %q", got)
	}
	if strings.Contains(got, "WebSocket transport") {
		t.Fatalf("expected deprecation warning before Failed to start to be skipped, got %q", got)
	}
	if !strings.Contains(got, `VLESS outbound "settings.vnext" has been removed`) {
		t.Fatalf("expected real error reason to be preserved, got %q", got)
	}
}
