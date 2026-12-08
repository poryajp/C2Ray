package subscription

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"c2ray/internal/model"
	"c2ray/internal/share"
)

const defaultUserAgent = "v2rayN/7.0 c2ray/0.1"

// FetchResult holds parsed, filtered, and deduplicated profiles plus traffic metadata.
type FetchResult struct {
	Profiles     []model.Profile
	ParseErrors  []string
	UploadUsed   int64
	DownloadUsed int64
	TotalBytes   int64
	ExpireAt     *time.Time
}

// Fetch downloads a subscription URL, parses subscription-userinfo, applies regex filters, and deduplicates.
func Fetch(ctx context.Context, sub model.Subscription, client *http.Client) (*FetchResult, error) {
	if strings.TrimSpace(sub.URL) == "" {
		return nil, fmt.Errorf("subscription URL is empty")
	}
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	// Clone client with redirect policy that blocks HTTPS -> HTTP downgrades.
	cCopy := *client
	origCheck := cCopy.CheckRedirect
	cCopy.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) >= 10 {
			return fmt.Errorf("stopped after 10 redirects")
		}
		if len(via) > 0 && strings.EqualFold(via[len(via)-1].URL.Scheme, "https") && strings.EqualFold(req.URL.Scheme, "http") {
			return fmt.Errorf("refusing insecure HTTPS to HTTP redirect")
		}
		if origCheck != nil {
			return origCheck(req, via)
		}
		return nil
	}
	client = &cCopy

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, sub.URL, nil)
	if err != nil {
		return nil, fmt.Errorf("build subscription request: %w", err)
	}
	ua := strings.TrimSpace(sub.UserAgent)
	if ua == "" {
		ua = defaultUserAgent
	}
	req.Header.Set("User-Agent", ua)

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch subscription: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("subscription returned HTTP %d", resp.StatusCode)
	}

	bodyBytes, err := io.ReadAll(io.LimitReader(resp.Body, 16*1024*1024))
	if err != nil {
		return nil, fmt.Errorf("read subscription body: %w", err)
	}

	var incRe, excRe *regexp.Regexp
	if strings.TrimSpace(sub.FilterRegex) != "" {
		incRe, err = regexp.Compile(sub.FilterRegex)
		if err != nil {
			return nil, fmt.Errorf("invalid filter_regex: %w", err)
		}
	}
	if strings.TrimSpace(sub.ExcludeRegex) != "" {
		excRe, err = regexp.Compile(sub.ExcludeRegex)
		if err != nil {
			return nil, fmt.Errorf("invalid exclude_regex: %w", err)
		}
	}

	rawProfiles, parseErrors := share.Parse(string(bodyBytes))
	seen := make(map[string]struct{}, len(rawProfiles))
	filtered := make([]model.Profile, 0, len(rawProfiles))

	for i := range rawProfiles {
		p := rawProfiles[i]
		if incRe != nil && !incRe.MatchString(p.Remark) {
			continue
		}
		if excRe != nil && excRe.MatchString(p.Remark) {
			continue
		}
		fp := share.Fingerprint(p)
		if _, dup := seen[fp]; dup {
			continue
		}
		seen[fp] = struct{}{}
		p.SortOrder = len(filtered)
		filtered = append(filtered, p)
	}

	res := &FetchResult{
		Profiles:    filtered,
		ParseErrors: parseErrors,
	}
	parseUserInfo(resp.Header.Get("subscription-userinfo"), res)
	return res, nil
}

func parseUserInfo(header string, out *FetchResult) {
	if strings.TrimSpace(header) == "" {
		return
	}
	parts := strings.Split(header, ";")
	for _, part := range parts {
		kv := strings.SplitN(strings.TrimSpace(part), "=", 2)
		if len(kv) != 2 {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(kv[0]))
		valStr := strings.TrimSpace(kv[1])
		val, err := strconv.ParseInt(valStr, 10, 64)
		if err != nil {
			continue
		}
		switch key {
		case "upload":
			out.UploadUsed = val
		case "download":
			out.DownloadUsed = val
		case "total":
			out.TotalBytes = val
		case "expire":
			if val > 0 {
				t := time.Unix(val, 0).UTC()
				out.ExpireAt = &t
			}
		}
	}
}
