package singbox

import (
	"bytes"
	"errors"
	"net"
	"strings"
	"testing"
	"vibe-go/pkg/models"
	"vibe-go/pkg/subs"
	"vibe-go/pkg/warp"
)

func trojanNode() *models.Node { return subs.ParseNodeLink("trojan://pw@1.2.3.4:443?sni=x.com#n") }

func TestLinksProduceConfigsTheCoreAccepts(t *testing.T) {
	const key = "aGVsbG9oZWxsb2hlbGxvaGVsbG9oZWxsb2hlbGxvISE="
	const reality = "vless://b831381d-6324-4d53-ad4f-8cda48b30811@1.2.3.4:443?security=reality&sni=x.com&pbk=jNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI-T4E7RoLJS0&sid=ab"
	nodes := map[string]*models.Node{
		"reality_nofp":   subs.ParseNodeLink(reality),
		"reality_unknow": subs.ParseNodeLink(reality + "&fp=hellochrome_120"),
		"reality_case":   subs.ParseNodeLink(reality + "&fp=Firefox"),
		"wireguard":      subs.ParseNodeLink("wireguard://" + key + "@1.2.3.4:51820?publickey=" + key + "&address=10.0.0.2/32"),
		"hy2_ports":      subs.ParseNodeLink("hysteria2://pw@1.2.3.4:443,5000-6000?sni=x.com"),
		"ss_plugin":      subs.ParseNodeLink("ss://YWVzLTI1Ni1nY206cHc@1.2.3.4:8388?plugin=obfs-local%3Bobfs%3Dhttp"),
		"ss_alias":       subs.ParseNodeLink("ss://Y2hhY2hhMjAtcG9seTEzMDU6cHc@1.2.3.4:8388"),
	}
	awg, err := warp.ParseWireguardConf("[Interface]\nPrivateKey="+key+"\nAddress=10.0.0.2\nMTU=1420\nJc=4\nJmin=40\nJmax=70\nS1=10\nS2=20\nH1=100-200\nH2=5\nH3=6\nH4=7\nI1=<b 0x01>\nI2=<b 0x02>\n[Peer]\nPublicKey="+key+"\nEndpoint=1.2.3.4:51820\n", "x")
	if err != nil {
		t.Fatal(err)
	}
	nodes["awg2"] = awg
	for name, node := range nodes {
		if node == nil {
			t.Errorf("%s: link rejected", name)
			continue
		}
		cfg, err := NewConfigBuilder().GenerateConfig("global", nil, node, models.Settings{})
		if err != nil {
			t.Fatal(err)
		}
		runSingBoxCheck(t, name, cfg)
	}
}

func TestParseDNSServer(t *testing.T) {
	type want struct {
		kind, host, path string
		port             int
	}
	for in, w := range map[string]want{
		"1.1.1.1":                       {kind: "udp", host: "1.1.1.1"},
		"1.1.1.1:5353":                  {kind: "udp", host: "1.1.1.1", port: 5353},
		"1.1.1.1, 8.8.8.8":              {kind: "udp", host: "1.1.1.1"},
		"2606:4700::1111":               {kind: "udp", host: "2606:4700::1111"},
		"[2606:4700::1111]:53":          {kind: "udp", host: "2606:4700::1111", port: 53},
		"dns.google":                    {kind: "udp", host: "dns.google"},
		"tcp://1.1.1.1":                 {kind: "tcp", host: "1.1.1.1"},
		"tls://dns.google:853":          {kind: "tls", host: "dns.google", port: 853},
		"quic://dns.adguard-dns.com":    {kind: "quic", host: "dns.adguard-dns.com"},
		"https://1.1.1.1":               {kind: "https", host: "1.1.1.1", path: "/dns-query"},
		"HTTPS://dns.google:444/custom": {kind: "https", host: "dns.google", path: "/custom", port: 444},
		"h3://dns.google/dns-query":     {kind: "h3", host: "dns.google", path: "/dns-query"},
	} {
		got, err := ParseDNSServer(in)
		if err != nil {
			t.Errorf("%q: %v", in, err)
			continue
		}
		port, _ := got["server_port"].(int)
		path, _ := got["path"].(string)
		if got["type"] != w.kind || got["server"] != w.host || path != w.path || port != w.port {
			t.Errorf("%q: %v", in, got)
		}
	}
	for _, in := range []string{"мусор", "ftp://1.1.1.1", "localhost", "1.1.1.1:99999", "https://", "a b.com", "http://1.1.1.1"} {
		if got, err := ParseDNSServer(in); err == nil {
			t.Errorf("%q accepted: %v", in, got)
		}
	}
	for _, in := range []string{"", " ", "local", "LOCAL"} {
		if got, err := ParseDNSServer(in); err != nil || got != nil {
			t.Errorf("%q: %v %v", in, got, err)
		}
	}
}

func TestDNSSettingsAcceptedByCore(t *testing.T) {
	for name, s := range map[string]models.Settings{
		"quic_https": {RemoteDNS: "quic://dns.adguard-dns.com", DirectDNS: "https://77.88.8.8/dns-query"},
		"h3_tls":     {RemoteDNS: "h3://dns.google", DirectDNS: "tls://common.dot.dns.yandex.net"},
		"tcp_host":   {RemoteDNS: "tcp://1.1.1.1", DirectDNS: "dns.yandex.ru"},
		"garbage":    {RemoteDNS: "мусор", DirectDNS: "мусор", MTU: 1},
	} {
		cfg, err := NewConfigBuilder().GenerateConfig("global", nil, trojanNode(), s)
		if err != nil {
			t.Fatal(err)
		}
		runSingBoxCheck(t, "dns_"+name, cfg)
	}
}

func TestBusyPortsAreAvoided(t *testing.T) {
	for _, addr := range []string{"127.0.0.1:9090", "127.0.0.1:10809"} {
		if l, err := net.Listen("tcp", addr); err == nil { // an error means it is already busy, which is fine too
			defer l.Close()
		}
	}
	cfg, err := NewConfigBuilder().GenerateConfig("global", nil, trojanNode(), models.Settings{})
	if err != nil {
		t.Fatal(err)
	}
	api, probe := configPorts(cfg)
	if api == 0 || probe == 0 || api == defaultAPIPort || probe == defaultProbePort {
		t.Errorf("api %d, probe %d: busy ports must be skipped", api, probe)
	}
}

func TestServerAddressSurvivesDNSOutage(t *testing.T) {
	old := lookupIP
	defer func() { lookupIP = old }()
	b := NewConfigBuilder()
	lookupIP = func(string) ([]net.IP, error) { return []net.IP{net.ParseIP("5.6.7.8")}, nil }
	b.resolveServer("vpn.example")
	lookupIP = func(string) ([]net.IP, error) { return nil, errors.New("blocked") }
	cfg, err := b.GenerateConfig("global", nil, &models.Node{Protocol: "trojan", Server: "vpn.example", Port: 443, Password: "x"}, models.Settings{})
	if err != nil || !bytes.Contains(cfg, []byte("5.6.7.8/32")) {
		t.Errorf("the last known address must stay excluded from the tunnel (err=%v)", err)
	}
}

func TestCheckRejectsBadConfig(t *testing.T) {
	c := NewController()
	c.SetCorePath(findSingBoxBinary(t))
	if err := c.Check([]byte(`{"outbounds":[{"type":"direct","tag":"direct"}]}`)); err != nil {
		t.Errorf("valid config rejected: %v", err)
	}
	err := c.Check([]byte(`{"outbounds":[{"type":"shadowsocks","tag":"p","server":"1.2.3.4","server_port":1,"method":"nope","password":"x"}]}`))
	if err == nil || !strings.Contains(err.Error(), "unknown method: nope") || strings.Contains(err.Error(), "\x1b") {
		t.Errorf("unexpected result for a bad config: %v", err)
	}
}

func TestWarpActive(t *testing.T) {
	const key = "aGVsbG9oZWxsb2hlbGxvaGVsbG9oZWxsb2hlbGxvISE="
	b := NewConfigBuilder()
	s := models.Settings{WarpDetour: true}
	if _, err := b.GenerateConfig("global", nil, trojanNode(), s); err != nil || b.WarpActive() {
		t.Error("WARP cannot be active without a WARP node")
	}
	b.SetWarpNode(&models.Node{Protocol: "wireguard", PrivateKey: key})
	if _, err := b.GenerateConfig("global", nil, trojanNode(), s); err != nil || !b.WarpActive() {
		t.Error("WARP must be active")
	}
}
