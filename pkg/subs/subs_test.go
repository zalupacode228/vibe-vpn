package subs

import (
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestParseHysteria2WithObfs(t *testing.T) {
	raw := "hysteria2://dummy-user-password-test@hy2.example.com:51821?alpn=h3%2Ch2%2Chttp%2F1.1&fp=firefox&obfs=salamander&obfs-password=test-obfs-password&security=tls&sni=hy2.example.com#hysteria"
	node := ParseNodeLink(raw)
	if node == nil {
		t.Fatalf("Failed to parse hysteria2 node")
	}

	if node.Protocol != "hysteria2" {
		t.Errorf("Expected protocol hysteria2, got %s", node.Protocol)
	}
	if node.Password != "dummy-user-password-test" {
		t.Errorf("Unexpected password: %s", node.Password)
	}
	if node.Obfs != "salamander" {
		t.Errorf("Expected obfs salamander, got %s", node.Obfs)
	}
	if node.ObfsPassword != "test-obfs-password" {
		t.Errorf("Expected obfs-password test-obfs-password, got %s", node.ObfsPassword)
	}
	if node.SNI != "hy2.example.com" {
		t.Errorf("Expected sni hy2.example.com, got %s", node.SNI)
	}
	if len(node.ALPN) != 3 || node.ALPN[0] != "h3" {
		t.Errorf("Unexpected ALPN: %v", node.ALPN)
	}
}

func TestParseTrojanVMessSS(t *testing.T) {
	// Trojan
	tr := ParseNodeLink("trojan://secretpass@tr.example.com:443?sni=tr.example.com&fp=chrome&type=ws&path=%2Fws&host=cdn.example.com#TrojanNode")
	if tr == nil || tr.Protocol != "trojan" || tr.Password != "secretpass" || tr.Network != "ws" || tr.Path != "/ws" || tr.Host != "cdn.example.com" {
		t.Fatalf("Failed to parse trojan link: %+v", tr)
	}

	// Shadowsocks SIP002
	// base64("aes-256-gcm:mysecret") = "YWVzLTI1Ni1nY206bXlzZWNyZXQ="
	ss := ParseNodeLink("ss://YWVzLTI1Ni1nY206bXlzZWNyZXQ=@ss.example.com:8388#SSNode")
	if ss == nil || ss.Protocol != "ss" || ss.Encryption != "aes-256-gcm" || ss.Password != "mysecret" || ss.Port != 8388 {
		t.Fatalf("Failed to parse ss SIP002 link: %+v", ss)
	}

	// VMess
	// {"ps":"VMessNode","add":"vm.example.com","port":"443","id":"11111111-1111-1111-1111-111111111111","scy":"auto","net":"ws","host":"vm.example.com","path":"/vm","tls":"tls","sni":"vm.example.com"}
	vm := ParseNodeLink("vmess://eyJwcyI6IlZNZXNzTm9kZSIsImFkZCI6InZtLmV4YW1wbGUuY29tIiwicG9ydCI6IjQ0MyIsImlkIjoiMTExMTExMTEtMTExMS0xMTExLTExMTEtMTExMTExMTExMTExIiwic2N5IjoiYXV0byIsIm5ldCI6IndzIiwiaG9zdCI6InZtLmV4YW1wbGUuY29tIiwicGF0aCI6Ii92bSIsInRscyI6InRscyIsInNuaSI6InZtLmV4YW1wbGUuY29tIn0=")
	if vm == nil || vm.Protocol != "vmess" || vm.Server != "vm.example.com" || vm.Port != 443 || vm.Network != "ws" || vm.Security != "tls" {
		t.Fatalf("Failed to parse vmess link: %+v", vm)
	}

	// Stable ID across fragment rename
	n1 := ParseNodeLink("vless://00000000-0000-0000-0000-000000000000@1.1.1.1:443?security=reality#Name1")
	n2 := ParseNodeLink("vless://00000000-0000-0000-0000-000000000000@1.1.1.1:443?security=reality#Name2")
	if n1 == nil || n2 == nil || n1.ID != n2.ID {
		t.Fatalf("Expected stable ID across rename, got %v vs %v", n1, n2)
	}

	// Uppercase / mixed-case schemes
	vmUpper := ParseNodeLink("VMESS://eyJwcyI6IlVwcGVyIiwiYWRkIjoidm0uZXhhbXBsZS5jb20iLCJwb3J0IjoiNDQzIiwiaWQiOiIxMTExMTExMS0xMTExLTExMTEtMTExMS0xMTExMTExMTExMTEifQ==")
	if vmUpper == nil || vmUpper.Server != "vm.example.com" {
		t.Fatalf("Expected uppercase VMESS:// to parse, got %+v", vmUpper)
	}
	// Legacy ss:// mixed-case with trailing query
	legacyPayload := base64.StdEncoding.EncodeToString([]byte("aes-256-gcm:pass123@ss2.example.com:8388"))
	ssMixed := ParseNodeLink("Ss://" + legacyPayload + "?plugin=obfs#MixedSS")
	if ssMixed == nil || ssMixed.Server != "ss2.example.com" || ssMixed.Port != 8388 || ssMixed.Password != "pass123" {
		t.Fatalf("Expected mixed-case legacy Ss:// to parse, got %+v", ssMixed)
	}
}

func TestFetchAndParseBOMAndDedup(t *testing.T) {
	line1 := "vless://00000000-0000-0000-0000-000000000000@1.1.1.1:443?security=reality#NodeA"
	line2 := "vless://00000000-0000-0000-0000-000000000000@1.1.1.1:443?security=reality#NodeADup"
	line3 := "trojan://secret@tr.example.com:443#NodeB"

	// Base64 subscription prefixed with UTF-8 BOM
	b64Body := "\uFEFF" + base64.StdEncoding.EncodeToString([]byte(line1+"\n"+line2+"\n"+line3))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(b64Body))
	}))
	defer srv.Close()

	res, err := FetchAndParse(srv.URL, "sub1", "TestSub", "", "")
	if err != nil {
		t.Fatalf("FetchAndParse BOM base64 failed: %v", err)
	}
	if len(res.Nodes) != 2 {
		t.Fatalf("Expected 2 deduplicated nodes, got %d: %+v", len(res.Nodes), res.Nodes)
	}

	// Plaintext subscription prefixed with UTF-8 BOM
	srvPlain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("\uFEFF" + line1 + "\n" + line3))
	}))
	defer srvPlain.Close()

	resPlain, err := FetchAndParse(srvPlain.URL, "sub2", "PlainSub", "", "")
	if err != nil {
		t.Fatalf("FetchAndParse BOM plaintext failed: %v", err)
	}
	if len(resPlain.Nodes) != 2 {
		t.Fatalf("Expected 2 nodes from BOM plaintext, got %d: %+v", len(resPlain.Nodes), resPlain.Nodes)
	}
}

func TestFetchWithoutNodesIsAnError(t *testing.T) {
	for _, body := range []string{"", "<html>maintenance</html>", "proxies:\n  - {name: a, type: vless}\n"} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(body))
		}))
		_, err := FetchAndParse(srv.URL, "s", "n", "", "")
		srv.Close()
		if !errors.Is(err, ErrNoNodes) {
			t.Errorf("body %q: err = %v, want ErrNoNodes", body, err)
		}
	}
}

func TestHWIDStaysOnSubscriptionHost(t *testing.T) {
	got := map[string]string{}
	handler := func(w http.ResponseWriter, r *http.Request) {
		got[r.URL.Path] = r.Header.Get("X-HWID") + r.Header.Get("HWID") + r.Header.Get("Device-Id") + r.Header.Get("X-Device-Id")
		if target := r.URL.Query().Get("to"); target != "" {
			http.Redirect(w, r, target, http.StatusFound)
			return
		}
		_, _ = w.Write([]byte("trojan://pw@a.example.com:443#A"))
	}
	srv := httptest.NewServer(http.HandlerFunc(handler))
	defer srv.Close()

	if _, err := FetchAndParse(srv.URL+"/a?to=/same", "s", "n", "", "id"); err != nil {
		t.Fatal(err)
	}
	other := strings.Replace(srv.URL, "127.0.0.1", "localhost", 1) + "/other"
	if _, err := FetchAndParse(srv.URL+"/b?to="+other, "s", "n", "", "id"); err != nil {
		t.Fatal(err)
	}
	if got["/same"] != "idididid" {
		t.Errorf("same host lost the device ID: %q", got["/same"])
	}
	if v, visited := got["/other"]; !visited || v != "" {
		t.Errorf("another host: visited=%v, device ID=%q", visited, v)
	}
}
