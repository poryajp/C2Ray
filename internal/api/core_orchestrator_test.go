package api

import (
	"testing"

	"c2ray/internal/model"
)

func TestPlanCoreStartup_MultiCoreAndExtraInbounds(t *testing.T) {
	aetherProf := model.Profile{ID: 1, Remark: "Aether", Protocol: "aether"}
	psiProf := model.Profile{ID: 2, Remark: "Psiphon", Protocol: "psiphon"}
	ffProf := model.Profile{ID: 3, Remark: "Firefox VPN", Protocol: "firefoxvpn"}
	hyProf := model.Profile{ID: 4, Remark: "Hysteria 2", Protocol: "hysteria2", Settings: model.ProfileSettings{HyCore: "hysteria"}}
	dnsProf := model.Profile{ID: 5, Remark: "DNS Tunnel", Protocol: "dnstunnel"}
	vlessProf := model.Profile{ID: 6, Remark: "VLESS", Protocol: "vless"}

	baseSpec := func() coreStartupSpec {
		return coreStartupSpec{
			HysteriaPort:           1829,
			DNSTunnelPort:          1839,
			AetherEffectivePort:    1819,
			AetherUpstreamPort:     1822,
			PsiphonPort:            1821,
			PsiphonUpstreamPort:    1824,
			FirefoxVPNPort:         1849,
			FirefoxVPNUpstreamPort: 1852,
			TUNBypassPort:          1855,
		}
	}

	stepOrder := func(steps []coreStartupStep) []companionCore {
		out := make([]companionCore, len(steps))
		for i, s := range steps {
			out[i] = s.Core
		}
		return out
	}

	t.Run("active FirefoxVPN + extra Aether without TUN", func(t *testing.T) {
		spec := baseSpec()
		spec.FirefoxVPN = &ffProf
		spec.Aether = &aetherProf

		plan, err := planCoreStartup(spec)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(plan.PostXray) != 0 || plan.NeedTUNBypassProxy {
			t.Fatalf("expected no PostXray steps and NeedTUNBypassProxy=false, got %+v", plan)
		}
		got := stepOrder(plan.PreXray)
		if len(got) != 2 || got[0] != coreAether || got[1] != coreFirefoxVPN {
			t.Fatalf("expected PreXray=[aether firefoxvpn], got %v", got)
		}
	})

	t.Run("active FirefoxVPN + extra Aether with TUN", func(t *testing.T) {
		spec := baseSpec()
		spec.FirefoxVPN = &ffProf
		spec.Aether = &aetherProf
		spec.TUNEnabled = true

		plan, err := planCoreStartup(spec)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(plan.PreXray) != 1 || plan.PreXray[0].Core != coreAether || !plan.PreXray[0].UseSOMark {
			t.Fatalf("expected PreXray=[aether(UseSOMark)], got %+v", plan.PreXray)
		}
		if len(plan.PostXray) != 1 || plan.PostXray[0].Core != coreFirefoxVPN || !plan.PostXray[0].UseTUNBypassProxy {
			t.Fatalf("expected PostXray=[firefoxvpn(UseTUNBypassProxy)], got %+v", plan.PostXray)
		}
		if !plan.NeedTUNBypassProxy || len(plan.XrayWaitPorts) != 1 || plan.XrayWaitPorts[0] != 1855 {
			t.Fatalf("expected NeedTUNBypassProxy=true and XrayWaitPorts=[1855], got %+v", plan)
		}
	})

	t.Run("active Aether + extra FirefoxVPN", func(t *testing.T) {
		spec := baseSpec()
		spec.Aether = &aetherProf
		spec.FirefoxVPN = &ffProf

		plan, err := planCoreStartup(spec)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		got := stepOrder(plan.PreXray)
		if len(got) != 2 || got[0] != coreAether || got[1] != coreFirefoxVPN {
			t.Fatalf("expected both aether and firefoxvpn in PreXray, got %v", got)
		}
	})

	t.Run("active Psiphon with TUN + extra Aether", func(t *testing.T) {
		spec := baseSpec()
		spec.Psiphon = &psiProf
		spec.Aether = &aetherProf
		spec.TUNEnabled = true

		plan, err := planCoreStartup(spec)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(plan.PreXray) != 1 || plan.PreXray[0].Core != coreAether || !plan.PreXray[0].UseSOMark {
			t.Fatalf("expected PreXray=[aether(UseSOMark)], got %+v", plan.PreXray)
		}
		if len(plan.PostXray) != 1 || plan.PostXray[0].Core != corePsiphon || plan.PostXray[0].UpstreamURL != "socks5://127.0.0.1:1855" {
			t.Fatalf("expected PostXray=[psiphon(tunBypass)], got %+v", plan.PostXray)
		}
	})

	t.Run("active Psiphon over Xray + direct extra Aether", func(t *testing.T) {
		spec := baseSpec()
		spec.Psiphon = &psiProf
		spec.PsiphonUpstream = &vlessProf
		spec.Aether = &aetherProf

		plan, err := planCoreStartup(spec)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(plan.PreXray) != 1 || plan.PreXray[0].Core != coreAether {
			t.Fatalf("expected PreXray=[aether], got %+v", plan.PreXray)
		}
		if len(plan.PostXray) != 1 || plan.PostXray[0].Core != corePsiphon || plan.PostXray[0].UpstreamURL != "socks5://127.0.0.1:1824" {
			t.Fatalf("expected PostXray=[psiphon(1824)], got %+v", plan.PostXray)
		}
		if len(plan.XrayWaitPorts) != 1 || plan.XrayWaitPorts[0] != 1824 {
			t.Fatalf("expected XrayWaitPorts=[1824], got %v", plan.XrayWaitPorts)
		}
	})

	t.Run("active VLESS + all 5 extra inbound companion cores", func(t *testing.T) {
		spec := baseSpec()
		spec.Hysteria = &hyProf
		spec.DNSTunnel = &dnsProf
		spec.Aether = &aetherProf
		spec.Psiphon = &psiProf
		spec.FirefoxVPN = &ffProf

		plan, err := planCoreStartup(spec)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(plan.PostXray) != 0 {
			t.Fatalf("expected no PostXray steps, got %+v", plan.PostXray)
		}
		got := stepOrder(plan.PreXray)
		want := []companionCore{coreHysteria, coreDNSTunnel, coreAether, corePsiphon, coreFirefoxVPN}
		if len(got) != len(want) {
			t.Fatalf("expected %v, got %v", want, got)
		}
		for i := range want {
			if got[i] != want[i] {
				t.Fatalf("at index %d: expected %s, got %s (full=%v)", i, want[i], got[i], got)
			}
		}
	})

	t.Run("3-hop chain FirefoxVPN -> Aether -> Xray VLESS", func(t *testing.T) {
		spec := baseSpec()
		spec.FirefoxVPN = &ffProf
		spec.FirefoxVPNUpstream = &aetherProf
		spec.Aether = &aetherProf
		spec.AetherUpstream = &vlessProf

		plan, err := planCoreStartup(spec)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(plan.PreXray) != 0 {
			t.Fatalf("expected no PreXray steps, got %+v", plan.PreXray)
		}
		if len(plan.PostXray) != 2 || plan.PostXray[0].Core != coreAether || plan.PostXray[1].Core != coreFirefoxVPN {
			t.Fatalf("expected PostXray=[aether firefoxvpn], got %+v", plan.PostXray)
		}
		if plan.PostXray[0].WaitListenPort != 1819 {
			t.Fatalf("expected Aether WaitListenPort=1819, got %d", plan.PostXray[0].WaitListenPort)
		}
		if plan.PostXray[1].UpstreamURL != "socks5://127.0.0.1:1819" {
			t.Fatalf("expected FirefoxVPN UpstreamURL=socks5://127.0.0.1:1819, got %s", plan.PostXray[1].UpstreamURL)
		}
		if len(plan.XrayWaitPorts) != 1 || plan.XrayWaitPorts[0] != 1822 {
			t.Fatalf("expected XrayWaitPorts=[1822], got %v", plan.XrayWaitPorts)
		}
	})

	t.Run("Aether chained over FirefoxVPN with TUN enabled", func(t *testing.T) {
		spec := baseSpec()
		spec.Aether = &aetherProf
		spec.AetherUpstream = &ffProf
		spec.FirefoxVPN = &ffProf
		spec.TUNEnabled = true

		plan, err := planCoreStartup(spec)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(plan.PreXray) != 0 {
			t.Fatalf("expected no PreXray steps, got %+v", plan.PreXray)
		}
		if len(plan.PostXray) != 2 || plan.PostXray[0].Core != coreFirefoxVPN || plan.PostXray[1].Core != coreAether {
			t.Fatalf("expected PostXray=[firefoxvpn aether], got %+v", plan.PostXray)
		}
		if plan.PostXray[0].WaitListenPort != 1849 || !plan.PostXray[0].UseTUNBypassProxy {
			t.Fatalf("expected FirefoxVPN WaitListenPort=1849 and UseTUNBypassProxy=true, got %+v", plan.PostXray[0])
		}
		if plan.PostXray[1].UpstreamURL != "socks5://127.0.0.1:1849" {
			t.Fatalf("expected Aether UpstreamURL=socks5://127.0.0.1:1849, got %s", plan.PostXray[1].UpstreamURL)
		}
		if !plan.NeedTUNBypassProxy {
			t.Fatal("expected NeedTUNBypassProxy=true")
		}
	})

	t.Run("companion core dependency cycle returns error", func(t *testing.T) {
		spec := baseSpec()
		spec.Aether = &aetherProf
		spec.AetherUpstream = &psiProf
		spec.Psiphon = &psiProf
		spec.PsiphonUpstream = &aetherProf

		if _, err := planCoreStartup(spec); err == nil {
			t.Fatal("expected cycle error, got nil")
		}
	})
}
