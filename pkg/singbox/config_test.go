package singbox

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"vibe-go/pkg/models"
)

func TestGenerateConfigVLESS(t *testing.T) {
	b := NewConfigBuilder()
	node := &models.Node{
		ID:          "vless-test",
		Name:        "Test VLESS Reality",
		Protocol:    "vless",
		Server:      "1.1.1.1",
		Port:        443,
		UUID:        "00000000-0000-0000-0000-000000000000",
		Security:    "reality",
		SNI:         "cloudflare.com",
		Fingerprint: "chrome",
		PublicKey:   "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA",
		ShortID:     "0123456789abcdef",
	}

	settings := models.Settings{
		SplitMode:   "whitelist",
		BypassLAN:   true,
		BypassRU:    true,
		AdBlock:     true,
		StrictRoute: false,
		MTU:         1400,
	}

	rules := []models.AppRule{
		{
			Name:     "firefox.exe",
			Path:     `C:\Program Files\Mozilla Firefox\firefox.exe`,
			Enabled:  true,
			IsCustom: true,
		},
	}

	cfgBytes, err := b.GenerateConfig("whitelist", rules, node, settings)
	if err != nil {
		t.Fatalf("GenerateConfig error: %v", err)
	}

	tmpFile := filepath.Join(os.TempDir(), "test_vless_check.json")
	if err := os.WriteFile(tmpFile, cfgBytes, 0644); err != nil {
		t.Fatalf("Failed to write tmp file: %v", err)
	}
	defer os.Remove(tmpFile)

	appData := os.Getenv("APPDATA")
	sbPath := filepath.Join(appData, "VPN", "core", "sing-box.exe")
	if _, err := os.Stat(sbPath); err != nil {
		t.Skip("sing-box.exe not found at APPDATA/VPN/core")
	}

	out, err := exec.Command(sbPath, "check", "-c", tmpFile).CombinedOutput()
	if err != nil {
		t.Fatalf("sing-box check failed: %v\nOutput: %s\nConfig:\n%s", err, string(out), string(cfgBytes))
	}
}

func TestGenerateConfigAWG(t *testing.T) {
	b := NewConfigBuilder()
	node := &models.Node{
		ID:            "awg-test",
		Name:          "Test AWG WARP",
		Protocol:      "wireguard",
		Server:        "162.159.192.1",
		Port:          500,
		PrivateKey:    "aGVsbG93b3JsZGhlbGxvd29ybGRoZWxsb3dvcmxkMQ==",
		PeerPublicKey: "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=",
		LocalAddress:  "172.16.0.2/32",
		Reserved:      []int{1, 2, 3},
		AWG: map[string]interface{}{
			"jc":   120,
			"jmin": 23,
			"jmax": 911,
			"s1":   0,
			"s2":   0,
			"h1":   1,
			"h2":   2,
			"h3":   3,
			"h4":   4,
		},
	}

	settings := models.Settings{
		SplitMode: "global",
		BypassLAN: true,
		MTU:       1280,
	}

	cfgBytes, err := b.GenerateConfig("global", nil, node, settings)
	if err != nil {
		t.Fatalf("GenerateConfig error: %v", err)
	}

	tmpFile := filepath.Join(os.TempDir(), "test_awg_check.json")
	if err := os.WriteFile(tmpFile, cfgBytes, 0644); err != nil {
		t.Fatalf("Failed to write tmp file: %v", err)
	}
	defer os.Remove(tmpFile)

	appData := os.Getenv("APPDATA")
	sbPath := filepath.Join(appData, "VPN", "core", "sing-box.exe")
	if _, err := os.Stat(sbPath); err != nil {
		t.Skip("sing-box.exe not found at APPDATA/VPN/core")
	}

	out, err := exec.Command(sbPath, "check", "-c", tmpFile).CombinedOutput()
	if err != nil {
		t.Fatalf("sing-box check failed: %v\nOutput: %s\nConfig:\n%s", err, string(out), string(cfgBytes))
	}
}

func TestGenerateConfigWarpDetour(t *testing.T) {
	b := NewConfigBuilder()
	node := &models.Node{
		ID:          "vless-test",
		Name:        "Test VLESS Reality with WARP Detour",
		Protocol:    "vless",
		Server:      "1.1.1.1",
		Port:        443,
		UUID:        "00000000-0000-0000-0000-000000000000",
		Security:    "reality",
		SNI:         "cloudflare.com",
		Fingerprint: "chrome",
		PublicKey:   "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA",
		ShortID:     "0123456789abcdef",
	}

	settings := models.Settings{
		SplitMode:   "global",
		BypassLAN:   true,
		BypassRU:    true,
		AdBlock:     true,
		StrictRoute: false,
		KillSwitch:  true,
		WarpDetour:  true,
		MTU:         1400,
	}

	cfgBytes, err := b.GenerateConfig("global", nil, node, settings)
	if err != nil {
		t.Fatalf("GenerateConfig error: %v", err)
	}

	tmpFile := filepath.Join(os.TempDir(), "test_warp_detour_check.json")
	if err := os.WriteFile(tmpFile, cfgBytes, 0644); err != nil {
		t.Fatalf("Failed to write tmp file: %v", err)
	}
	defer os.Remove(tmpFile)

	appData := os.Getenv("APPDATA")
	sbPath := filepath.Join(appData, "VPN", "core", "sing-box.exe")
	if _, err := os.Stat(sbPath); err != nil {
		t.Skip("sing-box.exe not found at APPDATA/VPN/core")
	}

	out, err := exec.Command(sbPath, "check", "-c", tmpFile).CombinedOutput()
	if err != nil {
		t.Fatalf("sing-box check failed: %v\nOutput: %s\nConfig:\n%s", err, string(out), string(cfgBytes))
	}
}

func TestGenerateConfigDirectDNSLocal(t *testing.T) {
	b := NewConfigBuilder()
	node := &models.Node{
		ID:          "vless-test",
		Name:        "Test VLESS Reality with Direct DNS Local",
		Protocol:    "vless",
		Server:      "1.1.1.1",
		Port:        443,
		UUID:        "00000000-0000-0000-0000-000000000000",
		Security:    "reality",
		SNI:         "cloudflare.com",
		Fingerprint: "chrome",
		PublicKey:   "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA",
		ShortID:     "0123456789abcdef",
	}

	settings := models.Settings{
		SplitMode:   "whitelist",
		DirectDNS:   "local",
		BypassRU:    false,
		StrictRoute: false,
		MTU:         1400,
	}

	cfgBytes, err := b.GenerateConfig("whitelist", nil, node, settings)
	if err != nil {
		t.Fatalf("GenerateConfig error: %v", err)
	}

	tmpFile := filepath.Join(os.TempDir(), "test_direct_dns_local_check.json")
	if err := os.WriteFile(tmpFile, cfgBytes, 0644); err != nil {
		t.Fatalf("Failed to write tmp file: %v", err)
	}
	defer os.Remove(tmpFile)

	appData := os.Getenv("APPDATA")
	sbPath := filepath.Join(appData, "VPN", "core", "sing-box.exe")
	if _, err := os.Stat(sbPath); err != nil {
		t.Skip("sing-box.exe not found at APPDATA/VPN/core")
	}

	out, err := exec.Command(sbPath, "check", "-c", tmpFile).CombinedOutput()
	if err != nil {
		t.Fatalf("sing-box check failed with DirectDNS=local: %v\nOutput: %s\nConfig:\n%s", err, string(out), string(cfgBytes))
	}
}

func TestGenerateConfigExtraProtocols(t *testing.T) {
	b := NewConfigBuilder()
	settings := models.Settings{
		SplitMode: "global",
		BypassLAN: true,
		MTU:       1400,
	}

	nodes := []models.Node{
		{
			ID:         "ss-test",
			Name:       "Test SS",
			Protocol:   "ss",
			Server:     "1.1.1.1",
			Port:       8388,
			Encryption: "aes-256-gcm",
			Password:   "secret",
		},
		{
			ID:          "trojan-ws-test",
			Name:        "Test Trojan WS",
			Protocol:    "trojan",
			Server:      "1.1.1.1",
			Port:        443,
			Password:    "secret",
			SNI:         "example.com",
			Network:     "ws",
			Path:        "/ws",
			Host:        "cdn.example.com",
			Fingerprint: "chrome",
		},
		{
			ID:          "vmess-grpc-test",
			Name:        "Test VMess gRPC",
			Protocol:    "vmess",
			Server:      "1.1.1.1",
			Port:        443,
			UUID:        "00000000-0000-0000-0000-000000000000",
			Encryption:  "auto",
			Security:    "tls",
			SNI:         "example.com",
			Network:     "grpc",
			ServiceName: "grpc-svc",
		},
	}

	appData := os.Getenv("APPDATA")
	sbPath := filepath.Join(appData, "VPN", "core", "sing-box.exe")
	_, sbErr := os.Stat(sbPath)

	for _, n := range nodes {
		nodeCopy := n
		cfgBytes, err := b.GenerateConfig("global", nil, &nodeCopy, settings)
		if err != nil {
			t.Fatalf("GenerateConfig error for %s: %v", n.ID, err)
		}
		if sbErr == nil {
			tmpFile := filepath.Join(os.TempDir(), "test_"+n.ID+".json")
			if err := os.WriteFile(tmpFile, cfgBytes, 0644); err != nil {
				t.Fatalf("Failed to write tmp file: %v", err)
			}
			out, err := exec.Command(sbPath, "check", "-c", tmpFile).CombinedOutput()
			os.Remove(tmpFile)
			if err != nil {
				t.Fatalf("sing-box check failed for %s: %v\nOutput: %s\nConfig:\n%s", n.ID, err, string(out), string(cfgBytes))
			}
		}
	}
}

func TestWhitelistDiscordRouting(t *testing.T) {
	b := NewConfigBuilder()
	node := &models.Node{Protocol: "vless", Server: "1.1.1.1", Port: 443, UUID: "00000000-0000-0000-0000-000000000000"}
	rules := []models.AppRule{{Name: "Discord.exe", Enabled: true}}
	cfgBytes, err := b.GenerateConfig("whitelist", rules, node, models.Settings{SplitMode: "whitelist"})
	if err != nil {
		t.Fatalf("GenerateConfig error: %v", err)
	}
	var cfg struct {
		Route struct {
			Rules []struct {
				Outbound     string   `json:"outbound"`
				ProcessName  []string `json:"process_name"`
				DomainSuffix []string `json:"domain_suffix"`
			} `json:"rules"`
		} `json:"route"`
	}
	if err := json.Unmarshal(cfgBytes, &cfg); err != nil {
		t.Fatal(err)
	}
	var gotProc, gotUpdate, gotDomain bool
	for _, r := range cfg.Route.Rules {
		if r.Outbound != "proxy-out" {
			continue
		}
		for _, p := range r.ProcessName {
			gotProc = gotProc || p == "Discord.exe"
			gotUpdate = gotUpdate || p == "Update.exe"
		}
		for _, d := range r.DomainSuffix {
			gotDomain = gotDomain || d == "discord.com"
		}
	}
	if !gotProc || !gotUpdate || !gotDomain {
		t.Fatalf("discord routing incomplete: proc=%v update=%v domain=%v", gotProc, gotUpdate, gotDomain)
	}
}

func TestCustomListManualRulesMerged(t *testing.T) {
	b := NewConfigBuilder()
	node := &models.Node{ID: "n", Protocol: "vless", Server: "1.1.1.1", Port: 443, UUID: "00000000-0000-0000-0000-000000000000"}
	settings := models.Settings{
		SplitMode: "whitelist",
		MTU:       1400,
		CustomLists: []models.CustomList{{
			ID: "l", Name: "l", URL: "https://example.com/list.txt", Action: "direct", Enabled: true,
			Domains: []string{"downloaded.com"}, IPs: []string{"1.1.1.0/24"},
			ManualDomains: []string{"manual.com"}, ManualIPs: []string{"2.2.2.2/32"},
		}},
	}
	cfgBytes, err := b.GenerateConfig("whitelist", nil, node, settings)
	if err != nil {
		t.Fatalf("GenerateConfig error: %v", err)
	}
	var cfg struct {
		Route struct {
			Rules []map[string]interface{} `json:"rules"`
		} `json:"route"`
		DNS struct {
			Rules []map[string]interface{} `json:"rules"`
		} `json:"dns"`
	}
	if err := json.Unmarshal(cfgBytes, &cfg); err != nil {
		t.Fatal(err)
	}
	has := func(rules []map[string]interface{}, key string, want ...string) bool {
		for _, r := range rules {
			vals, _ := r[key].([]interface{})
			got := map[string]bool{}
			for _, v := range vals {
				got[v.(string)] = true
			}
			ok := true
			for _, w := range want {
				ok = ok && got[w]
			}
			if ok {
				return true
			}
		}
		return false
	}
	if !has(cfg.Route.Rules, "domain_suffix", "downloaded.com", "manual.com") {
		t.Error("route rules missing merged domains")
	}
	if !has(cfg.Route.Rules, "ip_cidr", "1.1.1.0/24", "2.2.2.2/32") {
		t.Error("route rules missing merged IPs")
	}
	if !has(cfg.DNS.Rules, "domain_suffix", "downloaded.com", "manual.com") {
		t.Error("dns rules missing merged domains")
	}
}

func TestCustomListDomainMatchersSingboxCheck(t *testing.T) {
	b := NewConfigBuilder()
	node := &models.Node{ID: "n", Protocol: "vless", Server: "1.1.1.1", Port: 443, UUID: "00000000-0000-0000-0000-000000000000"}
	settings := models.Settings{
		SplitMode: "whitelist",
		MTU:       1400,
		CustomLists: []models.CustomList{{
			ID: "m", Name: "Matchers", Action: "direct", Enabled: true,
			Domains:       []string{"suffix.example.com", "full:exact.example.com", "keyword:openaikey", `regexp:^api\.[a-z]+\.com$`},
			ManualDomains: []string{`^legacy\.regex\.org$`},
		}},
	}
	cfgBytes, err := b.GenerateConfig("whitelist", nil, node, settings)
	if err != nil {
		t.Fatalf("GenerateConfig error: %v", err)
	}

	var cfg struct {
		Route struct {
			Rules []map[string]interface{} `json:"rules"`
		} `json:"route"`
	}
	if err := json.Unmarshal(cfgBytes, &cfg); err != nil {
		t.Fatal(err)
	}

	foundRegex := false
	foundExact := false
	foundKeyword := false
	for _, r := range cfg.Route.Rules {
		if _, ok := r["domain_regex"]; ok {
			foundRegex = true
		}
		if _, ok := r["domain"]; ok {
			foundExact = true
		}
		if _, ok := r["domain_keyword"]; ok {
			foundKeyword = true
		}
	}
	if !foundRegex || !foundExact || !foundKeyword {
		t.Fatalf("expected domain_regex=%v domain=%v domain_keyword=%v", foundRegex, foundExact, foundKeyword)
	}

	sbPath := filepath.Join(os.Getenv("APPDATA"), "VPN", "core", "sing-box.exe")
	if _, err := os.Stat(sbPath); err == nil {
		tmpFile := filepath.Join(os.TempDir(), "test_matchers_check.json")
		if err := os.WriteFile(tmpFile, cfgBytes, 0644); err != nil {
			t.Fatal(err)
		}
		defer os.Remove(tmpFile)
		if out, err := exec.Command(sbPath, "check", "-c", tmpFile).CombinedOutput(); err != nil {
			t.Fatalf("sing-box check failed: %v\nOutput: %s\nConfig:\n%s", err, string(out), string(cfgBytes))
		}
	}
}

func TestQUICBlockedOnlyForProxiedTraffic(t *testing.T) {
	b := NewConfigBuilder()
	node := &models.Node{Protocol: "vless", Server: "1.1.1.1", Port: 443, UUID: "00000000-0000-0000-0000-000000000000"}
	rules := []models.AppRule{{Name: "Discord.exe", Enabled: true}}
	cfgBytes, err := b.GenerateConfig("whitelist", rules, node, models.Settings{SplitMode: "whitelist"})
	if err != nil {
		t.Fatalf("GenerateConfig error: %v", err)
	}
	var cfg struct {
		Route struct {
			Rules []map[string]interface{} `json:"rules"`
		} `json:"route"`
	}
	if err := json.Unmarshal(cfgBytes, &cfg); err != nil {
		t.Fatal(err)
	}
	var blocks int
	for i, r := range cfg.Route.Rules {
		if r["action"] != "reject" || r["network"] == nil {
			continue
		}
		blocks++
		if r["process_name"] == nil && r["domain_suffix"] == nil {
			t.Fatalf("QUIC block without matcher would hit direct traffic: %v", r)
		}
		if next := cfg.Route.Rules[i+1]; next["outbound"] != "proxy-out" {
			t.Fatalf("QUIC block not followed by proxy rule: %v", next)
		}
	}
	if blocks == 0 {
		t.Fatal("no QUIC block for proxied traffic")
	}
}

func TestGenerateConfigBlockIPv6AndInternalProbe(t *testing.T) {
	b := NewConfigBuilder()
	node := &models.Node{Protocol: "vless", Server: "1.1.1.1", Port: 443, UUID: "00000000-0000-0000-0000-000000000000"}
	cfgBytes, err := b.GenerateConfig("whitelist", nil, node, models.Settings{
		SplitMode: "whitelist",
		BlockIPv6: true,
		MTU:       1400,
	})
	if err != nil {
		t.Fatalf("GenerateConfig error: %v", err)
	}

	var cfg struct {
		DNS struct {
			Strategy string `json:"strategy"`
		} `json:"dns"`
		Inbounds []map[string]interface{} `json:"inbounds"`
		Route    struct {
			Rules []map[string]interface{} `json:"rules"`
		} `json:"route"`
	}
	if err := json.Unmarshal(cfgBytes, &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.DNS.Strategy != "ipv4_only" {
		t.Fatalf("expected dns strategy ipv4_only, got %q", cfg.DNS.Strategy)
	}

	hasProbeInbound := false
	for _, in := range cfg.Inbounds {
		if in["tag"] == "internal-probe" {
			hasProbeInbound = true
			break
		}
	}
	if !hasProbeInbound {
		t.Fatal("missing internal-probe inbound")
	}

	hasIPv6Reject := false
	hasProbeRoute := false
	for _, r := range cfg.Route.Rules {
		if r["action"] == "reject" && r["ip_version"] == float64(6) {
			hasIPv6Reject = true
		}
		if ins, ok := r["inbound"].([]interface{}); ok && len(ins) > 0 && ins[0] == "internal-probe" && r["outbound"] == "proxy-out" {
			hasProbeRoute = true
		}
	}
	if !hasIPv6Reject || !hasProbeRoute {
		t.Fatalf("expected ipv6Reject=%v probeRoute=%v", hasIPv6Reject, hasProbeRoute)
	}

	sbPath := filepath.Join(os.Getenv("APPDATA"), "VPN", "core", "sing-box.exe")
	if _, err := os.Stat(sbPath); err == nil {
		tmpFile := filepath.Join(os.TempDir(), "test_block_ipv6_probe.json")
		if err := os.WriteFile(tmpFile, cfgBytes, 0644); err != nil {
			t.Fatal(err)
		}
		defer os.Remove(tmpFile)
		if out, err := exec.Command(sbPath, "check", "-c", tmpFile).CombinedOutput(); err != nil {
			t.Fatalf("sing-box check failed: %v\nOutput: %s\nConfig:\n%s", err, string(out), string(cfgBytes))
		}
	}
}
