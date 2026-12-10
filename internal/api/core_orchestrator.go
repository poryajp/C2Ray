package api

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"c2ray/internal/model"
)

type companionCore string

const (
	coreHysteria   companionCore = "hysteria"
	coreDNSTunnel  companionCore = "dnstunnel"
	coreAether     companionCore = "aether"
	corePsiphon    companionCore = "psiphon"
	coreFirefoxVPN companionCore = "firefoxvpn"
)

var deterministicCoreOrder = []companionCore{
	coreHysteria,
	coreDNSTunnel,
	coreAether,
	corePsiphon,
	coreFirefoxVPN,
}

type coreStartupSpec struct {
	Hysteria   *model.Profile
	DNSTunnel  *model.Profile
	Aether     *model.Profile
	AetherUpstream *model.Profile
	Psiphon        *model.Profile
	PsiphonUpstream    *model.Profile
	FirefoxVPN         *model.Profile
	FirefoxVPNUpstream *model.Profile

	HysteriaPort           int
	DNSTunnelPort          int
	AetherEffectivePort    int
	AetherUpstreamPort     int
	PsiphonPort            int
	PsiphonUpstreamPort    int
	FirefoxVPNPort         int
	FirefoxVPNUpstreamPort int

	TUNEnabled    bool
	TUNBypassPort int
}

type coreStartupStep struct {
	Core              companionCore
	UpstreamURL       string
	UseTUNBypassProxy bool
	UseSOMark         bool
	WaitListenPort    int
	WaitListenTimeout time.Duration
}

type coreStartupPlan struct {
	PreXray            []coreStartupStep
	XrayWaitPorts      []int
	NeedTUNBypassProxy bool
	PostXray           []coreStartupStep
}

func planCoreStartup(spec coreStartupSpec) (coreStartupPlan, error) {
	var plan coreStartupPlan

	active := map[companionCore]bool{
		coreHysteria:   spec.Hysteria != nil,
		coreDNSTunnel:  spec.DNSTunnel != nil,
		coreAether:     spec.Aether != nil,
		corePsiphon:    spec.Psiphon != nil,
		coreFirefoxVPN: spec.FirefoxVPN != nil,
	}

	steps := make(map[companionCore]coreStartupStep, len(deterministicCoreOrder))
	coreDep := make(map[companionCore]companionCore)
	xrayWaitPort := make(map[companionCore]int)
	dependedOnByCore := make(map[companionCore]bool)

	if active[coreHysteria] {
		steps[coreHysteria] = coreStartupStep{
			Core:              coreHysteria,
			UseSOMark:         spec.TUNEnabled,
			WaitListenPort:    spec.HysteriaPort,
			WaitListenTimeout: 2500 * time.Millisecond,
		}
	}

	if active[coreDNSTunnel] {
		steps[coreDNSTunnel] = coreStartupStep{
			Core:              coreDNSTunnel,
			UseSOMark:         spec.TUNEnabled,
			WaitListenPort:    spec.DNSTunnelPort,
			WaitListenTimeout: 3500 * time.Millisecond,
		}
	}

	if active[coreAether] {
		st := coreStartupStep{Core: coreAether}
		if spec.AetherUpstream == nil {
			st.UseSOMark = spec.TUNEnabled
		} else if model.IsFirefoxVPNProtocol(spec.AetherUpstream.Protocol) {
			if active[coreFirefoxVPN] {
				coreDep[coreAether] = coreFirefoxVPN
				dependedOnByCore[coreFirefoxVPN] = true
			}
			st.UpstreamURL = fmt.Sprintf("socks5://127.0.0.1:%d", spec.FirefoxVPNPort)
		} else if model.IsPsiphonProtocol(spec.AetherUpstream.Protocol) {
			if active[corePsiphon] {
				coreDep[coreAether] = corePsiphon
				dependedOnByCore[corePsiphon] = true
			}
			st.UpstreamURL = fmt.Sprintf("socks5://127.0.0.1:%d", spec.PsiphonPort)
		} else {
			xrayWaitPort[coreAether] = spec.AetherUpstreamPort
			st.UpstreamURL = fmt.Sprintf("socks5://127.0.0.1:%d", spec.AetherUpstreamPort)
		}
		steps[coreAether] = st
	}

	if active[corePsiphon] {
		st := coreStartupStep{Core: corePsiphon}
		if spec.PsiphonUpstream == nil {
			if spec.TUNEnabled && spec.TUNBypassPort > 0 {
				xrayWaitPort[corePsiphon] = spec.TUNBypassPort
				st.UpstreamURL = fmt.Sprintf("socks5://127.0.0.1:%d", spec.TUNBypassPort)
			}
		} else if strings.EqualFold(spec.PsiphonUpstream.Protocol, "aether") {
			if active[coreAether] {
				coreDep[corePsiphon] = coreAether
				dependedOnByCore[coreAether] = true
			}
			st.UpstreamURL = fmt.Sprintf("socks5://127.0.0.1:%d", spec.AetherEffectivePort)
		} else if model.IsFirefoxVPNProtocol(spec.PsiphonUpstream.Protocol) {
			if active[coreFirefoxVPN] {
				coreDep[corePsiphon] = coreFirefoxVPN
				dependedOnByCore[coreFirefoxVPN] = true
			}
			st.UpstreamURL = fmt.Sprintf("socks5://127.0.0.1:%d", spec.FirefoxVPNPort)
		} else if model.IsNativeHysteriaProfile(*spec.PsiphonUpstream) {
			if active[coreHysteria] {
				coreDep[corePsiphon] = coreHysteria
				dependedOnByCore[coreHysteria] = true
			}
			st.UpstreamURL = fmt.Sprintf("socks5://127.0.0.1:%d", spec.HysteriaPort)
		} else if model.IsDNSTunnelProfile(*spec.PsiphonUpstream) {
			if active[coreDNSTunnel] {
				coreDep[corePsiphon] = coreDNSTunnel
				dependedOnByCore[coreDNSTunnel] = true
			}
			st.UpstreamURL = fmt.Sprintf("socks5://127.0.0.1:%d", spec.DNSTunnelPort)
		} else {
			xrayWaitPort[corePsiphon] = spec.PsiphonUpstreamPort
			st.UpstreamURL = fmt.Sprintf("socks5://127.0.0.1:%d", spec.PsiphonUpstreamPort)
		}
		steps[corePsiphon] = st
	}

	if active[coreFirefoxVPN] {
		st := coreStartupStep{Core: coreFirefoxVPN}
		if spec.FirefoxVPNUpstream == nil {
			if spec.TUNEnabled && spec.TUNBypassPort > 0 {
				xrayWaitPort[coreFirefoxVPN] = spec.TUNBypassPort
				st.UseTUNBypassProxy = true
			}
		} else if strings.EqualFold(spec.FirefoxVPNUpstream.Protocol, "aether") {
			if active[coreAether] {
				coreDep[coreFirefoxVPN] = coreAether
				dependedOnByCore[coreAether] = true
			}
			st.UpstreamURL = fmt.Sprintf("socks5://127.0.0.1:%d", spec.AetherEffectivePort)
		} else if model.IsPsiphonProtocol(spec.FirefoxVPNUpstream.Protocol) {
			if active[corePsiphon] {
				coreDep[coreFirefoxVPN] = corePsiphon
				dependedOnByCore[corePsiphon] = true
			}
			st.UpstreamURL = fmt.Sprintf("socks5://127.0.0.1:%d", spec.PsiphonPort)
		} else if model.IsNativeHysteriaProfile(*spec.FirefoxVPNUpstream) {
			if active[coreHysteria] {
				coreDep[coreFirefoxVPN] = coreHysteria
				dependedOnByCore[coreHysteria] = true
			}
			st.UpstreamURL = fmt.Sprintf("socks5://127.0.0.1:%d", spec.HysteriaPort)
		} else if model.IsDNSTunnelProfile(*spec.FirefoxVPNUpstream) {
			if active[coreDNSTunnel] {
				coreDep[coreFirefoxVPN] = coreDNSTunnel
				dependedOnByCore[coreDNSTunnel] = true
			}
			st.UpstreamURL = fmt.Sprintf("socks5://127.0.0.1:%d", spec.DNSTunnelPort)
		} else {
			xrayWaitPort[coreFirefoxVPN] = spec.FirefoxVPNUpstreamPort
			st.UpstreamURL = fmt.Sprintf("socks5://127.0.0.1:%d", spec.FirefoxVPNUpstreamPort)
		}
		steps[coreFirefoxVPN] = st
	}

	// Ensure any companion core that another companion core depends on waits for its SOCKS5 listener.
	for c := range dependedOnByCore {
		st, ok := steps[c]
		if !ok {
			continue
		}
		switch c {
		case coreAether:
			st.WaitListenPort = spec.AetherEffectivePort
			st.WaitListenTimeout = 5 * time.Second
		case corePsiphon:
			st.WaitListenPort = spec.PsiphonPort
			st.WaitListenTimeout = 5 * time.Second
		case coreFirefoxVPN:
			st.WaitListenPort = spec.FirefoxVPNPort
			st.WaitListenTimeout = 5 * time.Second
		}
		steps[c] = st
	}

	// Detect cycles and compute transitive Xray dependency for each scheduled core.
	dependsOnXray := make(map[companionCore]bool, len(steps))
	for c := range steps {
		visited := map[companionCore]bool{}
		cur := c
		for cur != "" {
			if visited[cur] {
				return coreStartupPlan{}, errors.New("companion core dependency cycle detected")
			}
			visited[cur] = true
			if xrayWaitPort[cur] > 0 {
				dependsOnXray[c] = true
				break
			}
			cur = coreDep[cur]
		}
	}

	// Topologically sort a subset of cores using deterministicCoreOrder for tie-breaking.
	sortBucket := func(wantXrayDep bool) []coreStartupStep {
		var bucket []companionCore
		inBucket := map[companionCore]bool{}
		for _, c := range deterministicCoreOrder {
			if _, ok := steps[c]; ok && dependsOnXray[c] == wantXrayDep {
				bucket = append(bucket, c)
				inBucket[c] = true
			}
		}
		placed := make(map[companionCore]bool, len(bucket))
		out := make([]coreStartupStep, 0, len(bucket))
		for len(out) < len(bucket) {
			progressed := false
			for _, c := range bucket {
				if placed[c] {
					continue
				}
				dep, hasDep := coreDep[c]
				if !hasDep || !inBucket[dep] || placed[dep] {
					out = append(out, steps[c])
					placed[c] = true
					progressed = true
				}
			}
			if !progressed {
				break
			}
		}
		return out
	}

	plan.PreXray = sortBucket(false)
	plan.PostXray = sortBucket(true)

	seenWaitPort := map[int]bool{}
	for _, st := range plan.PostXray {
		if p := xrayWaitPort[st.Core]; p > 0 && !seenWaitPort[p] {
			seenWaitPort[p] = true
			plan.XrayWaitPorts = append(plan.XrayWaitPorts, p)
		}
		if st.UseTUNBypassProxy {
			plan.NeedTUNBypassProxy = true
		}
	}

	return plan, nil
}
