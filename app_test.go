package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"vibe-go/pkg/models"
	"vibe-go/pkg/singbox"
	"vibe-go/pkg/storage"
)

func TestParseListLines(t *testing.T) {
	text := "\uFEFF# comment\n// other comment\n\n  example.com  \ndomain:foo.com @cn @ads\nfull:bar.com # inline\n" +
		"regexp:^baz\\.com$\nkeyword:openai\ndomain:\ninclude:facebook\n404: Not Found\n<html>Error</html>\n" +
		"1.2.3.4\n10.0.0.0/8\n2001:db8::1\n2001:db8::/32\nexample.com\n1.2.3.4\r\nfoo.com\r\n"
	domains, ips := parseListLines(text)

	wantDomains := []string{"example.com", "foo.com", "full:bar.com", "regexp:^baz\\.com$", "keyword:openai"}
	wantIPs := []string{"1.2.3.4/32", "10.0.0.0/8", "2001:db8::1/128", "2001:db8::/32"}
	if !reflect.DeepEqual(domains, wantDomains) {
		t.Errorf("domains = %v, want %v", domains, wantDomains)
	}
	if !reflect.DeepEqual(ips, wantIPs) {
		t.Errorf("ips = %v, want %v", ips, wantIPs)
	}

	if d, i := parseListLines(" \n# only comments\n404: Not Found\ninclude:google\n"); d != nil || i != nil {
		t.Errorf("expected empty result, got %v %v", d, i)
	}
}

func TestFetchListSourceTextRejectsHTTP404(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/ok" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("openai.com\nchatgpt.com @cn\n"))
			return
		}
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte("404: Not Found"))
	}))
	defer srv.Close()

	client := srv.Client()
	if _, _, err := fetchListSourceText(client, srv.URL+"/missing"); err == nil {
		t.Fatal("expected error for HTTP 404 response, got nil")
	}

	txt, _, err := fetchListSourceText(client, srv.URL+"/ok")
	if err != nil {
		t.Fatalf("unexpected error for HTTP 200: %v", err)
	}
	domains, _ := parseListLines(txt)
	want := []string{"openai.com", "chatgpt.com"}
	if !reflect.DeepEqual(domains, want) {
		t.Fatalf("domains = %v, want %v", domains, want)
	}
}

func TestValidateListInput(t *testing.T) {
	if _, err := validateListInput("  ", "proxy"); err == nil {
		t.Error("empty name accepted")
	}
	if _, err := validateListInput("x", "block"); err == nil {
		t.Error("bad action accepted")
	}
	if name, err := validateListInput(" My list ", "direct"); err != nil || name != "My list" {
		t.Errorf("got %q, %v", name, err)
	}
}

func TestFindNodeByIDReconcilesHashChange(t *testing.T) {
	nodes := []models.Node{
		{ID: "vless_panel05.example.com_46787_627a937c", Name: "Node 1", Ping: 109},
		{ID: "hysteria2_panel05.example.com_51821_d72a4572", Name: "Node 2", Ping: 98},
	}
	matched := findNodeByID(nodes, "vless_panel05.example.com_46787_8ed43c09")
	if matched == nil || matched.ID != "vless_panel05.example.com_46787_627a937c" {
		t.Fatalf("expected hash-changed node to match by proto+host+port prefix, got %+v", matched)
	}
}

func TestUnpackEmbeddedCoreGzipAndFastPath(t *testing.T) {
	tmpDir := t.TempDir()
	a := &App{
		storage:    storage.NewStorageWithDir(tmpDir),
		controller: singbox.NewController(),
		coreReady:  make(chan struct{}),
	}
	a.unpackEmbeddedCore()

	coreExe := filepath.Join(tmpDir, "core", "sing-box.exe")
	wintunDll := filepath.Join(tmpDir, "core", "wintun.dll")
	verFile := filepath.Join(tmpDir, "core", ".core_version")

	st1, err := os.Stat(coreExe)
	if err != nil || st1.Size() < 10*1024*1024 {
		t.Fatalf("sing-box.exe unpack failed: err=%v info=%v", err, st1)
	}
	if stDll, err := os.Stat(wintunDll); err != nil || stDll.Size() == 0 {
		t.Fatalf("wintun.dll unpack failed: err=%v", err)
	}
	verBytes, err := os.ReadFile(verFile)
	if err != nil || strings.TrimSpace(string(verBytes)) != AppVersion {
		t.Fatalf("unexpected .core_version=%q err=%v", string(verBytes), err)
	}

	out, err := exec.Command(coreExe, "version").CombinedOutput()
	if err != nil || !strings.Contains(string(out), "sing-box version") {
		t.Fatalf("unpacked sing-box.exe failed version check: err=%v out=%s", err, string(out))
	}

	// Second call must hit O(1) ISIZE fast path and keep file untouched
	modBefore := st1.ModTime()
	a.coreReady = make(chan struct{})
	a.unpackEmbeddedCore()
	st2, err := os.Stat(coreExe)
	if err != nil || !st2.ModTime().Equal(modBefore) {
		t.Fatalf("expected fast-path no rewrite, modBefore=%v modAfter=%v err=%v", modBefore, st2.ModTime(), err)
	}
}

func TestGetBootstrapData(t *testing.T) {
	tmpDir := t.TempDir()
	st := storage.NewStorageWithDir(tmpDir)
	_ = st.SaveNodes([]models.Node{{ID: "n1", Name: "DE Node", Protocol: "vless", Server: "1.1.1.1", Port: 443, Ping: 42}})
	a := &App{
		storage:      st,
		controller:   singbox.NewController(),
		activeNodeID: "n1",
	}
	boot := a.GetBootstrapData()
	if boot.AppVersion != AppVersion || boot.ActiveNodeID != "n1" || len(boot.Nodes) != 1 || boot.TrafficStats.Ping != 42 {
		t.Fatalf("unexpected BootstrapData: %+v", boot)
	}
}

func TestCancelConfigReloadInvalidatesGeneration(t *testing.T) {
	a := &App{
		storage:    storage.NewStorageWithDir(t.TempDir()),
		controller: singbox.NewController(),
	}
	a.scheduleConfigReload()
	a.reloadMu.Lock()
	gen1 := a.reloadGen
	a.reloadMu.Unlock()

	a.cancelConfigReload()
	a.reloadMu.Lock()
	gen2 := a.reloadGen
	timerNil := a.reloadTimer == nil
	a.reloadMu.Unlock()

	if gen2 <= gen1 || !timerNil {
		t.Fatalf("expected cancelConfigReload to bump gen (%d -> %d) and nil timer (%v)", gen1, gen2, timerNil)
	}
}

func TestAddCustomAppReenablesExistingDisabledRule(t *testing.T) {
	tmpDir := t.TempDir()
	st := storage.NewStorageWithDir(tmpDir)
	_ = st.SaveRules([]models.AppRule{
		{Path: `C:\Apps\Demo.exe`, Name: "Demo.exe", Enabled: false, IsEnabled: false, IsCustom: true},
	})
	a := &App{
		storage:    st,
		controller: singbox.NewController(),
	}
	rule, err := a.AddCustomApp(`C:\Apps\Demo.exe`)
	if err != nil {
		t.Fatalf("AddCustomApp failed: %v", err)
	}
	if !rule.Enabled || !rule.IsEnabled {
		t.Fatalf("expected AddCustomApp to re-enable existing disabled rule: %+v", rule)
	}
	saved := st.LoadRules()
	if len(saved) != 1 || !saved[0].Enabled {
		t.Fatalf("expected saved rule enabled, got %+v", saved)
	}
}

func TestNodesConfigEqual(t *testing.T) {
	base := models.Node{ID: "n1", Name: "DE 1", Protocol: "vless", Server: "1.2.3.4", Port: 443, UUID: "abc", SNI: "example.com", Ping: 30}
	renamed := base
	renamed.Name = "DE 1 Fast"
	renamed.Ping = 120
	if !nodesConfigEqual(base, renamed) {
		t.Fatalf("expected rename/ping change not to trigger config diff")
	}

	changedPort := base
	changedPort.Port = 8443
	if nodesConfigEqual(base, changedPort) {
		t.Fatalf("expected port change to be detected as config diff")
	}
}
