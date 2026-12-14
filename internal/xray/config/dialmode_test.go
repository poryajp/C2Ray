package config

import (
	"strings"
	"testing"

	"c2ray/internal/model"
)

func TestValidateDialMode(t *testing.T) {
	valid := []string{
		"",
		"   ",
		"Decoy222.auto.chatgpt.com",
		"Decoy222.strict.fullhello.17.chatgpt.com",
		"Decoy222.hellostart.auto-ipopt.www.google.com",
		"Decoy222.hostname.ipopt.example.com",
		"Decoy222.md5.chatgpt.com",
		"Decoy222.hex.auto.160301000501",
		"Decoy222.1.a.b.example.com",
		"Decoy222.255.chatgpt.com",
		"oob.0",
		"oob.0,0",
		"oob.0,_,12",
		"ttl.10",
		"oob.9,8;ttl.1,10",
		"oob4.0,0;oob6.5,_,8;ttl4.10;ttl6.1,15",
	}
	for _, dm := range valid {
		if err := ValidateDialMode(dm); err != nil {
			t.Errorf("ValidateDialMode(%q) unexpected error: %v", dm, err)
		}
	}

	invalid := []string{
		"Decoy222",
		"Decoy222.auto",
		"Decoy222.auto.",
		"Decoy222.0.a.com",
		"Decoy222.256.a.com",
		"Decoy222.01.a.com",
		"Decoy222.fast.a.com",
		"Decoy222.auto.1.2.3.4",
		"Decoy222.auto.a.com.",
		"Decoy222.auto.a b.com",
		"Decoy222.hex.auto.1234",
		"Decoy222.hex.auto.zzzzzzzzzzzz",
		"Decoy222.auto.a.com;oob.0",
		"ttl.1;Decoy222.auto.a.com",
		"Decoy222.auto.a.com;Decoy222.5.b.com",
		"oob.256",
		"ttl.0",
		"oob.0;oob.1",
		"oob.0;oob4.0",
		"ttl.10;ttl6.10",
		"unknown.1",
	}
	for _, dm := range invalid {
		if err := ValidateDialMode(dm); err == nil {
			t.Errorf("ValidateDialMode(%q) expected error, got nil", dm)
		}
	}
}

func TestIsDecoy222DialMode(t *testing.T) {
	if !IsDecoy222DialMode("Decoy222.auto.chatgpt.com") {
		t.Fatal("expected true for Decoy222.auto.chatgpt.com")
	}
	if !IsDecoy222DialMode("decoy222.auto.chatgpt.com") {
		t.Fatal("expected true for lowercase decoy222")
	}
	if IsDecoy222DialMode("oob.0,0;ttl.10") {
		t.Fatal("expected false for oob/ttl")
	}
	if IsDecoy222DialMode("") {
		t.Fatal("expected false for empty")
	}
}

func TestDialModeWarnings(t *testing.T) {
	settings := model.DefaultSettings()
	settings.Fragment.Enabled = true
	relayID := int64(99)

	p := model.Profile{
		Remark:   "Test VLESS",
		Protocol: "vless",
		Network:  "kcp",
		Settings: model.ProfileSettings{
			DialMode:      "Decoy222.auto.chatgpt.com",
			DialerProxyID: &relayID,
			SockoptJSON:   `{"tcpFastOpen": true}`,
			FinalMaskJSON: `{"tcp":[{"type":"fragment"}]}`,
		},
	}

	warnings := DialModeWarnings(p, settings, "windows")
	joined := strings.Join(warnings, "\n")
	for _, want := range []string{
		"only works on Linux and Android",
		"global Fragment dialerProxy was automatically bypassed",
		"upstream relay",
		"mKCP",
		"tcpFastOpen",
		"fragment FinalMask",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("expected warning containing %q, got:\n%s", want, joined)
		}
	}
}
