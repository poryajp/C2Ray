package subscription

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"c2ray/internal/model"
)

func TestFetchSubscriptionUserInfoFilterAndDedupe(t *testing.T) {
	links := strings.Join([]string{
		"vless://11111111-1111-1111-1111-111111111111@de.example.com:443?type=tcp&security=tls#DE-Fast",
		"vless://11111111-1111-1111-1111-111111111111@de.example.com:443?type=tcp&security=tls#DE-Fast", // duplicate
		"vless://22222222-2222-2222-2222-222222222222@us.example.com:443?type=tcp&security=tls#US-Slow-Test",
		"vless://33333333-3333-3333-3333-333333333333@fr.example.com:443?type=tcp&security=tls#FR-Premium",
	}, "\n")
	encoded := base64.StdEncoding.EncodeToString([]byte(links))

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("subscription-userinfo", "upload=1048576; download=2097152; total=10737418240; expire=1800000000")
		_, _ = w.Write([]byte(encoded))
	}))
	defer srv.Close()

	res, err := Fetch(t.Context(), model.Subscription{
		Name:         "My Sub",
		URL:          srv.URL,
		FilterRegex:  "^(DE|US)-",
		ExcludeRegex: "Slow",
	}, srv.Client())
	if err != nil {
		t.Fatalf("Fetch failed: %v", err)
	}

	if len(res.Profiles) != 1 || res.Profiles[0].Remark != "DE-Fast" {
		t.Fatalf("expected only DE-Fast after filter/exclude/dedupe, got %+v", res.Profiles)
	}
	if res.UploadUsed != 1048576 || res.DownloadUsed != 2097152 || res.TotalBytes != 10737418240 || res.ExpireAt == nil {
		t.Fatalf("unexpected userinfo parsed: %+v", res)
	}
}
