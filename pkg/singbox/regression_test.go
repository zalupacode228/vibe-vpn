package singbox

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"vibe-go/pkg/models"
	"vibe-go/pkg/subs"
)

func realityLink(network, extra string) string {
	return "vless://00000000-0000-0000-0000-000000000000@203.0.113.7:443?security=reality&sni=www.google.com" +
		"&pbk=AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA&sid=01&fp=chrome&type=" + network + extra + "#x"
}

func generateFromLink(t *testing.T, link string) (cfg map[string]any, raw []byte) {
	t.Helper()
	node := subs.ParseNodeLink(link)
	if node == nil {
		t.Fatalf("link not parsed: %s", link)
	}
	raw, err := NewConfigBuilder().GenerateConfig("global", nil, node, models.Settings{MTU: 1400})
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	return cfg, raw
}

func TestSNIIsNotRoutedDirect(t *testing.T) {
	cfg, _ := generateFromLink(t, realityLink("tcp", ""))
	for _, section := range []string{"route", "dns"} {
		rules, _ := json.Marshal(cfg[section].(map[string]any)["rules"])
		if strings.Contains(string(rules), "www.google.com") {
			t.Errorf("SNI leaked into %s rules: %s", section, rules)
		}
	}
	rules, _ := json.Marshal(cfg["route"].(map[string]any)["rules"])
	if !strings.Contains(string(rules), "203.0.113.7/32") {
		t.Error("the VPN server itself must stay direct")
	}
}

func TestVLESSEncryptionReachesConfig(t *testing.T) {
	enc := "mlkem768x25519plus.native.0rtt." + base64.RawURLEncoding.EncodeToString(append(make([]byte, 31), 9))
	cfg, raw := generateFromLink(t, realityLink("tcp", "&encryption="+enc))
	if got := cfg["outbounds"].([]any)[0].(map[string]any)["encryption"]; got != enc {
		t.Errorf("encryption = %v", got)
	}
	runSingBoxCheck(t, "vless_encryption", raw)

	cfg, _ = generateFromLink(t, realityLink("tcp", "&encryption=none"))
	if _, ok := cfg["outbounds"].([]any)[0].(map[string]any)["encryption"]; ok {
		t.Error("encryption=none must be omitted")
	}
}

func TestXrayTransportNames(t *testing.T) {
	for network, want := range map[string]any{"raw": nil, "h2": "http", "splithttp": "xhttp", "xhttp": "xhttp"} {
		cfg, raw := generateFromLink(t, realityLink(network, "&path=%2Fp&host=a.example.com"))
		var got any
		if tr, ok := cfg["outbounds"].([]any)[0].(map[string]any)["transport"].(map[string]any); ok {
			got = tr["type"]
		}
		if got != want {
			t.Errorf("%s: transport = %v, want %v", network, got, want)
		}
		runSingBoxCheck(t, "transport_"+network, raw)
	}
}

func TestMasqueConfigAcceptedByCore(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalECPrivateKey(key)
	pub, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	node := &models.Node{Protocol: "masque", Server: "162.159.198.2", Port: 443, LocalAddress: "172.16.0.5/32",
		PrivateKey: base64.StdEncoding.EncodeToString(der), PublicKey: base64.StdEncoding.EncodeToString(pub)}
	raw, err := NewConfigBuilder().GenerateConfig("global", nil, node, models.Settings{MTU: 1400})
	if err != nil {
		t.Fatal(err)
	}
	runSingBoxCheck(t, "masque", raw)
}

// TestControllerRunsCoreFromStdin starts the real core without a TUN, talks to its API and checks crash detection.
func TestControllerRunsCoreFromStdin(t *testing.T) {
	src, err := os.Open(findSingBoxBinary(t))
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	corePath := filepath.Join(t.TempDir(), "sing-box.exe")
	dst, err := os.OpenFile(corePath, os.O_CREATE|os.O_WRONLY, 0755)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(dst, src); err != nil {
		t.Fatal(err)
	}
	dst.Close()

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()

	c := NewController()
	c.logPath = filepath.Join(t.TempDir(), "core.log")
	c.SetCorePath(corePath)
	exited := make(chan struct{}, 1)
	c.SetOnStateChange(func() { exited <- struct{}{} })
	cfg := fmt.Sprintf(`{"outbounds":[{"type":"direct","tag":"direct"}],"experimental":{"clash_api":{"external_controller":%q,"secret":%q}}}`, addr, ClashSecret)
	if err := c.Start([]byte(cfg)); err != nil {
		t.Fatalf("start: %v", err)
	}
	defer c.Stop()

	status := func(secret string) int {
		req, _ := http.NewRequest("GET", "http://"+addr+"/version", nil)
		req.Header.Set("Authorization", "Bearer "+secret)
		var last error
		for i := 0; i < 20; i++ {
			resp, err := http.DefaultClient.Do(req)
			if err == nil {
				resp.Body.Close()
				return resp.StatusCode
			}
			last = err
			time.Sleep(200 * time.Millisecond)
		}
		t.Fatalf("core API did not answer: %v", last)
		return 0
	}
	if got := status(ClashSecret); got != http.StatusOK {
		t.Errorf("API with our secret: HTTP %d", got)
	}
	if got := status("vibe_internal_clash_secret_9090"); got != http.StatusUnauthorized {
		t.Errorf("API with the old public secret: HTTP %d, want 401", got)
	}

	c.killOrphans() // simulates a crash
	select {
	case <-exited:
	case <-time.After(5 * time.Second):
		t.Fatal("core exit was not reported")
	}
	if c.IsRunning() {
		t.Error("controller still reports a running core")
	}
}
