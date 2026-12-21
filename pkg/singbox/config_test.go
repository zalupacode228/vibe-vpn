package singbox

import (
	"compress/gzip"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
	"vibe-go/pkg/models"
	"vibe-go/pkg/subs"
	"vibe-go/pkg/warp"
)

var (
	testSingBoxOnce sync.Once
	testSingBoxPath string
	testSingBoxErr  error
)

func findSingBoxBinary(t *testing.T) string {
	t.Helper()
	testSingBoxOnce.Do(func() {
		rawAsset := filepath.Join("..", "..", "assets", "core", "sing-box.exe")
		if st, err := os.Stat(rawAsset); err == nil && !st.IsDir() && st.Size() > 0 {
			testSingBoxPath = rawAsset
			return
		}

		gzAsset := filepath.Join("..", "..", "assets", "core", "sing-box.exe.gz")
		appDataCore := filepath.Join(os.Getenv("APPDATA"), "VPN", "core", "sing-box.exe")
		if f, err := os.Open(gzAsset); err == nil {
			defer f.Close()
			if st, sErr := f.Stat(); sErr == nil && st.Size() >= 4 {
				var trailer [4]byte
				if _, rErr := f.ReadAt(trailer[:], st.Size()-4); rErr == nil {
					expectedSize := int64(binary.LittleEndian.Uint32(trailer[:]))
					if appSt, aErr := os.Stat(appDataCore); aErr == nil && appSt.Size() == expectedSize {
						testSingBoxPath = appDataCore
						return
					}
					cached := filepath.Join(os.TempDir(), fmt.Sprintf("vibevpn_test_singbox_%d.exe", expectedSize))
					if cSt, cErr := os.Stat(cached); cErr == nil && cSt.Size() == expectedSize {
						testSingBoxPath = cached
						return
					}
					if _, seekErr := f.Seek(0, io.SeekStart); seekErr == nil {
						if gzr, gzErr := gzip.NewReader(f); gzErr == nil {
							tmpPath := cached + ".tmp"
							if out, oErr := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0755); oErr == nil {
								_, copyErr := io.Copy(out, gzr)
								out.Close()
								gzr.Close()
								if copyErr == nil && os.Rename(tmpPath, cached) == nil {
									testSingBoxPath = cached
									return
								}
								_ = os.Remove(tmpPath)
							} else {
								gzr.Close()
							}
						}
					}
				}
			}
		}

		if st, err := os.Stat(appDataCore); err == nil && !st.IsDir() && st.Size() > 0 {
			testSingBoxPath = appDataCore
			return
		}
		testSingBoxErr = fmt.Errorf("sing-box.exe not found in assets/core (.exe/.exe.gz) or APPDATA")
	})
	if testSingBoxErr != nil {
		t.Fatal(testSingBoxErr)
	}
	return testSingBoxPath
}

func runSingBoxCheck(t *testing.T, name string, cfgBytes []byte) {
	t.Helper()
	sbPath := findSingBoxBinary(t)
	tmpFile := filepath.Join(t.TempDir(), name+".json")
	if err := os.WriteFile(tmpFile, cfgBytes, 0644); err != nil {
		t.Fatalf("Failed to write tmp config: %v", err)
	}
	if out, err := exec.Command(sbPath, "check", "-c", tmpFile).CombinedOutput(); err != nil {
		t.Fatalf("sing-box check failed (%s): %v\nOutput: %s\nConfig:\n%s", name, err, string(out), string(cfgBytes))
	}
}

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

	runSingBoxCheck(t, "test_vless_check", cfgBytes)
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

	runSingBoxCheck(t, "test_awg_check", cfgBytes)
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

	runSingBoxCheck(t, "test_warp_detour_check", cfgBytes)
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

	runSingBoxCheck(t, "test_direct_dns_local_check", cfgBytes)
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

	for _, n := range nodes {
		nodeCopy := n
		cfgBytes, err := b.GenerateConfig("global", nil, &nodeCopy, settings)
		if err != nil {
			t.Fatalf("GenerateConfig error for %s: %v", n.ID, err)
		}
		runSingBoxCheck(t, "test_"+n.ID, cfgBytes)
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

	runSingBoxCheck(t, "test_matchers_check", cfgBytes)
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

	runSingBoxCheck(t, "test_block_ipv6_probe", cfgBytes)
}

func TestGenerateConfigTUIC(t *testing.T) {
	b := NewConfigBuilder()
	settings := models.Settings{SplitMode: "global", BypassLAN: true, MTU: 1400}

	links := []struct {
		name   string
		raw    string
		wantCC string
	}{
		{
			name:   "tuic_full",
			raw:    "tuic://00000000-0000-0000-0000-000000000000:secretpass@1.1.1.1:8443?sni=example.com&alpn=h3&congestion_control=cubic&allow_insecure=1#NL%20TUIC",
			wantCC: "cubic",
		},
		{
			name:   "tuic_minimal_and_bad_cc",
			raw:    "tuic://00000000-0000-0000-0000-000000000000@1.1.1.1:443?sni=example.com&congestion_control=bogus#Minimal",
			wantCC: "bbr",
		},
	}

	for _, tc := range links {
		node := subs.ParseNodeLink(tc.raw)
		if node == nil {
			t.Fatalf("%s: ParseNodeLink returned nil", tc.name)
		}
		if node.Protocol != "tuic" || node.ProtocolLabel != "TUIC" {
			t.Fatalf("%s: unexpected protocol=%q label=%q", tc.name, node.Protocol, node.ProtocolLabel)
		}
		cfgBytes, err := b.GenerateConfig("global", nil, node, settings)
		if err != nil {
			t.Fatalf("%s: GenerateConfig error: %v", tc.name, err)
		}
		var cfg struct {
			Outbounds []map[string]interface{} `json:"outbounds"`
		}
		if err := json.Unmarshal(cfgBytes, &cfg); err != nil {
			t.Fatal(err)
		}
		if len(cfg.Outbounds) == 0 || cfg.Outbounds[0]["type"] != "tuic" || cfg.Outbounds[0]["congestion_control"] != tc.wantCC {
			t.Fatalf("%s: unexpected outbound: %+v", tc.name, cfg.Outbounds[0])
		}
		runSingBoxCheck(t, tc.name, cfgBytes)
	}
}

func TestGenerateConfigWireGuardPSK(t *testing.T) {
	b := NewConfigBuilder()
	validPSK := "YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXoxMjM0NTY="
	conf := `[Interface]
PrivateKey = YWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWE=
Address = 10.7.0.2/32

[Peer]
PublicKey = bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=
PresharedKey = ` + validPSK + `
Endpoint = 1.1.1.1:51820
AllowedIPs = 0.0.0.0/0, ::/0
`
	node, err := warp.ParseWireguardConf(conf, "mywg.conf")
	if err != nil {
		t.Fatalf("ParseWireguardConf error: %v", err)
	}
	if node.PresharedKey != validPSK {
		t.Fatalf("expected PresharedKey=%q, got %q", validPSK, node.PresharedKey)
	}

	cfgBytes, err := b.GenerateConfig("global", nil, node, models.Settings{SplitMode: "global", MTU: 1280})
	if err != nil {
		t.Fatalf("GenerateConfig error: %v", err)
	}
	var cfg struct {
		Endpoints []struct {
			Peers []map[string]interface{} `json:"peers"`
		} `json:"endpoints"`
	}
	if err := json.Unmarshal(cfgBytes, &cfg); err != nil {
		t.Fatal(err)
	}
	if len(cfg.Endpoints) != 1 || len(cfg.Endpoints[0].Peers) != 1 || cfg.Endpoints[0].Peers[0]["pre_shared_key"] != validPSK {
		t.Fatalf("pre_shared_key missing in endpoint config: %s", string(cfgBytes))
	}
	runSingBoxCheck(t, "test_wg_psk_valid", cfgBytes)

	// Invalid PSK must be safely ignored rather than breaking sing-box startup
	node.PresharedKey = "not-a-valid-32-byte-key"
	cfgInvalid, err := b.GenerateConfig("global", nil, node, models.Settings{SplitMode: "global", MTU: 1280})
	if err != nil {
		t.Fatalf("GenerateConfig (invalid PSK) error: %v", err)
	}
	runSingBoxCheck(t, "test_wg_psk_invalid_omitted", cfgInvalid)
}

func TestWhitelistSplitProcessAndDNS(t *testing.T) {
	b := NewConfigBuilder()
	node := &models.Node{Protocol: "vless", Server: "1.1.1.1", Port: 443, UUID: "00000000-0000-0000-0000-000000000000"}
	rules := []models.AppRule{
		{Name: "chrome.exe", Enabled: true},
		{Name: "custom.exe", Path: `C:\Apps\custom.exe`, Enabled: true, IsCustom: true},
	}
	cfgBytes, err := b.GenerateConfig("whitelist", rules, node, models.Settings{SplitMode: "whitelist", BypassRU: true, MTU: 1400})
	if err != nil {
		t.Fatalf("GenerateConfig error: %v", err)
	}
	var cfg struct {
		DNS struct {
			Final string `json:"final"`
		} `json:"dns"`
		Route struct {
			Rules []map[string]interface{} `json:"rules"`
		} `json:"route"`
	}
	if err := json.Unmarshal(cfgBytes, &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.DNS.Final != "remote-dns" {
		t.Fatalf("whitelist dns.final must remain remote-dns (Windows svchost DNS Client), got %q", cfg.DNS.Final)
	}
	for _, r := range cfg.Route.Rules {
		if r["process_name"] != nil && r["process_path"] != nil {
			t.Fatalf("process_name and process_path must NOT be ANDed in one rule: %+v", r)
		}
	}
	runSingBoxCheck(t, "test_whitelist_split_dns", cfgBytes)
}

func TestCustomListBlockAndPriority(t *testing.T) {
	b := NewConfigBuilder()
	node := &models.Node{Protocol: "vless", Server: "1.1.1.1", Port: 443, UUID: "00000000-0000-0000-0000-000000000000"}
	settings := models.Settings{
		SplitMode: "whitelist",
		BypassRU:  true,
		MTU:       1400,
		CustomLists: []models.CustomList{
			{ID: "blk", Name: "Blocked", Action: "block", Enabled: true, Domains: []string{"blocked.example.com"}, IPs: []string{"203.0.113.5"}},
			{ID: "prx", Name: "ForceRUProxy", Action: "proxy", Enabled: true, Domains: []string{"rutracker.ru"}},
		},
	}
	cfgBytes, err := b.GenerateConfig("whitelist", nil, node, settings)
	if err != nil {
		t.Fatalf("GenerateConfig error: %v", err)
	}
	var cfg struct {
		DNS struct {
			Rules []map[string]interface{} `json:"rules"`
		} `json:"dns"`
		Route struct {
			Rules []map[string]interface{} `json:"rules"`
		} `json:"route"`
	}
	if err := json.Unmarshal(cfgBytes, &cfg); err != nil {
		t.Fatal(err)
	}

	idxCustomProxy, idxBypassRU := -1, -1
	hasRouteRejectDomain, hasRouteRejectIP, hasDNSRejectDomain := false, false, false
	for i, r := range cfg.Route.Rules {
		if ds, ok := r["domain_suffix"].([]interface{}); ok {
			for _, d := range ds {
				switch d {
				case "blocked.example.com":
					if r["action"] == "reject" {
						hasRouteRejectDomain = true
					}
				case "rutracker.ru":
					if r["outbound"] == "proxy-out" && idxCustomProxy == -1 {
						idxCustomProxy = i
					}
				case ".ru":
					if r["outbound"] == "direct" && idxBypassRU == -1 {
						idxBypassRU = i
					}
				}
			}
		}
		if ips, ok := r["ip_cidr"].([]interface{}); ok && r["action"] == "reject" {
			for _, ip := range ips {
				if ip == "203.0.113.5/32" {
					hasRouteRejectIP = true
				}
			}
		}
	}
	for _, r := range cfg.DNS.Rules {
		if ds, ok := r["domain_suffix"].([]interface{}); ok && r["action"] == "reject" {
			for _, d := range ds {
				if d == "blocked.example.com" {
					hasDNSRejectDomain = true
				}
			}
		}
	}
	if !hasRouteRejectDomain || !hasRouteRejectIP || !hasDNSRejectDomain {
		t.Fatalf("expected reject rules: routeDomain=%v routeIP=%v dnsDomain=%v", hasRouteRejectDomain, hasRouteRejectIP, hasDNSRejectDomain)
	}
	if idxCustomProxy == -1 || idxBypassRU == -1 || idxCustomProxy >= idxBypassRU {
		t.Fatalf("expected CustomList proxy (%d) before BypassRU (%d)", idxCustomProxy, idxBypassRU)
	}
	runSingBoxCheck(t, "test_custom_list_block_priority", cfgBytes)
}

func TestAutoIPv6OnTUN(t *testing.T) {
	origDetector := hostIPv6Detector
	defer func() { hostIPv6Detector = origDetector }()

	b := NewConfigBuilder()
	node := &models.Node{Protocol: "vless", Server: "1.1.1.1", Port: 443, UUID: "00000000-0000-0000-0000-000000000000"}

	extractTunAddrs := func(blockIPv6 bool, hostHasIPv6 bool) []string {
		hostIPv6Detector = func() bool { return hostHasIPv6 }
		cfgBytes, err := b.GenerateConfig("whitelist", nil, node, models.Settings{
			SplitMode: "whitelist",
			BlockIPv6: blockIPv6,
			MTU:       1400,
		})
		if err != nil {
			t.Fatalf("GenerateConfig error: %v", err)
		}
		var cfg struct {
			Inbounds []struct {
				Tag     string   `json:"tag"`
				Address []string `json:"address"`
			} `json:"inbounds"`
		}
		if err := json.Unmarshal(cfgBytes, &cfg); err != nil {
			t.Fatal(err)
		}
		for _, inb := range cfg.Inbounds {
			if inb.Tag == "tun-in" {
				return inb.Address
			}
		}
		t.Fatalf("tun-in not found")
		return nil
	}

	if addrs := extractTunAddrs(false, false); len(addrs) != 1 || addrs[0] != "172.19.0.1/30" {
		t.Fatalf("expected IPv4-only TUN when host has no IPv6, got %v", addrs)
	}
	if addrs := extractTunAddrs(false, true); len(addrs) != 2 || addrs[1] != "fdfe:dcba:9876::1/126" {
		t.Fatalf("expected dual-stack TUN when host has IPv6 and BlockIPv6=false, got %v", addrs)
	}
	if addrs := extractTunAddrs(true, true); len(addrs) != 1 || addrs[0] != "172.19.0.1/30" {
		t.Fatalf("expected IPv4-only TUN when BlockIPv6=true even if host has IPv6, got %v", addrs)
	}
}
