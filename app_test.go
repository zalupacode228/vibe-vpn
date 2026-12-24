package main

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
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

func TestUnpackCoreVerifiesAndRepairs(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "core")
	if err := unpackCore(dir); err != nil {
		t.Fatal(err)
	}
	coreExe := filepath.Join(dir, "sing-box.exe")
	out, err := exec.Command(coreExe, "version").CombinedOutput()
	if err != nil || !strings.Contains(string(out), "sing-box version") {
		t.Fatalf("unpacked sing-box.exe failed version check: err=%v out=%s", err, out)
	}

	// Intact files are not rewritten
	before, err := os.Stat(coreExe)
	if err != nil {
		t.Fatal(err)
	}
	if err := unpackCore(dir); err != nil {
		t.Fatal(err)
	}
	after, err := os.Stat(coreExe)
	if err != nil || !after.ModTime().Equal(before.ModTime()) {
		t.Fatalf("intact core was rewritten (err=%v)", err)
	}

	// A replacement of the same size must be detected and overwritten
	dll := filepath.Join(dir, "wintun.dll")
	want, err := os.ReadFile(dll)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dll, make([]byte, len(want)), 0644); err != nil {
		t.Fatal(err)
	}
	if err := unpackCore(dir); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(dll); err != nil || !bytes.Equal(got, want) {
		t.Fatalf("tampered file was not restored (err=%v)", err)
	}
}

func TestRefreshKeepsNodesWhenServerReturnsNoNodes(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("<html>maintenance</html>"))
	}))
	defer srv.Close()

	st := storage.NewStorageWithDir(t.TempDir())
	_ = st.SaveSubscriptions([]models.Subscription{{ID: "s1", Name: "Sub", URL: srv.URL}})
	_ = st.SaveNodes([]models.Node{{ID: "n1", SubscriptionID: "s1", Server: "1.1.1.1", Port: 443}})
	a := &App{storage: st, controller: singbox.NewController(), activeNodeID: "n1"}

	if _, err := a.RefreshSubscription("s1"); err == nil {
		t.Fatal("expected an error for a response without nodes")
	}
	if nodes := st.LoadNodes(); len(nodes) != 1 || nodes[0].ID != "n1" {
		t.Fatalf("existing nodes were lost: %+v", nodes)
	}
}

func TestRefreshReplacesOnlyOwnNodesAndKeepsPing(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("trojan://pw@new.example.com:443#New\ntrojan://pw2@old.example.com:443#Old\n"))
	}))
	defer srv.Close()

	st := storage.NewStorageWithDir(t.TempDir())
	_ = st.SaveSubscriptions([]models.Subscription{{ID: "s1", Name: "Sub", URL: srv.URL}})
	_ = st.SaveNodes([]models.Node{
		{ID: "manual", Server: "9.9.9.9", Port: 443},
		{ID: "trojan_old.example.com_443_deadbeef", Protocol: "trojan", SubscriptionID: "s1", Server: "old.example.com", Port: 443, Ping: 55},
	})
	a := &App{storage: st, controller: singbox.NewController(), activeNodeID: "manual"}
	if _, err := a.RefreshSubscription("s1"); err != nil {
		t.Fatal(err)
	}
	nodes := st.LoadNodes()
	if len(nodes) != 3 || nodes[0].ID != "manual" {
		t.Fatalf("unexpected nodes: %+v", nodes)
	}
	for _, n := range nodes {
		if n.Server == "old.example.com" && n.Ping != 55 {
			t.Errorf("ping was lost: %+v", n)
		}
	}
	if subs := st.LoadSubscriptions(); subs[0].Count != 2 {
		t.Errorf("subscription count = %d, want 2", subs[0].Count)
	}
}

func TestDeleteNodeSwitchesActive(t *testing.T) {
	st := storage.NewStorageWithDir(t.TempDir())
	_ = st.SaveNodes([]models.Node{{ID: "a"}, {ID: "b"}})
	a := &App{storage: st, controller: singbox.NewController(), activeNodeID: "a"}
	if err := a.DeleteNode("a"); err != nil {
		t.Fatal(err)
	}
	if a.activeNodeID != "b" || st.LoadSettings().ActiveNodeID != "b" || len(st.LoadNodes()) != 1 {
		t.Fatalf("active=%q saved=%q nodes=%+v", a.activeNodeID, st.LoadSettings().ActiveNodeID, st.LoadNodes())
	}
}

func TestApplySmartRule(t *testing.T) {
	var s models.Settings
	if !applySmartRule(&s, "kill_switch", true) || !s.KillSwitch {
		t.Error("kill_switch must be saved and reload the config")
	}
	if applySmartRule(&s, "privacy_blur", true) || !s.PrivacyBlur {
		t.Error("privacy_blur must be saved without a reload")
	}
}

func TestUpdateAssetAndDigest(t *testing.T) {
	asset := pickExeAsset([]releaseAsset{{Name: "notes.txt"}, {Name: "VPN.exe"}, {Name: "VibeVPN-v2-Windows-x64.exe"}})
	if asset == nil || asset.Name != "VibeVPN-v2-Windows-x64.exe" {
		t.Fatalf("picked %+v", asset)
	}
	sum := strings.Repeat("ab", 32)
	if got, err := parseDigest("sha256:" + sum); err != nil || got != sum {
		t.Errorf("got %q, %v", got, err)
	}
	for _, bad := range []string{"", sum, "sha256:", "sha256:zz", "md5:" + sum} {
		if _, err := parseDigest(bad); err == nil {
			t.Errorf("digest %q accepted", bad)
		}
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

func newTestApp(t *testing.T) *App {
	return &App{
		storage:    storage.NewStorageWithDir(t.TempDir()),
		controller: singbox.NewController(),
		builder:    singbox.NewConfigBuilder(),
	}
}

// The UI sends the whole settings object, and its copy of the active node may be outdated.
func TestSaveSettingsKeepsActiveNode(t *testing.T) {
	a := newTestApp(t)
	_ = a.storage.SaveNodes([]models.Node{{ID: "a"}, {ID: "b"}})
	a.activeNodeID = "b"
	s := a.storage.LoadSettings()
	s.ActiveNodeID = "a"
	s.SplitMode = "global"
	if err := a.SaveSettings(s); err != nil {
		t.Fatal(err)
	}
	if saved := a.storage.LoadSettings(); a.activeNodeID != "b" || saved.ActiveNodeID != "b" || saved.SplitMode != "global" {
		t.Errorf("active %q, saved %q, mode %q", a.activeNodeID, saved.ActiveNodeID, saved.SplitMode)
	}
}

func TestSaveSettingsValidatesOnlyChangedFields(t *testing.T) {
	a := newTestApp(t)
	s := a.storage.LoadSettings()
	s.RemoteDNS = "мусор" // saved by an older version
	_ = a.storage.SaveSettings(s)

	s.BlockIPv6 = !s.BlockIPv6
	if err := a.SaveSettings(s); err != nil {
		t.Errorf("an old bad value must not block other settings: %v", err)
	}
	for name, change := range map[string]func(*models.Settings){
		"remote DNS": func(s *models.Settings) { s.RemoteDNS = "ftp://1.1.1.1" },
		"direct DNS": func(s *models.Settings) { s.DirectDNS = "1.1.1.1:99999" },
		"MTU":        func(s *models.Settings) { s.MTU = 100 },
	} {
		bad := s
		change(&bad)
		if a.SaveSettings(bad) == nil {
			t.Errorf("bad %s accepted", name)
		}
	}
	good := s
	good.RemoteDNS, good.DirectDNS, good.MTU = "quic://dns.adguard-dns.com", "local", 1280
	if err := a.SaveSettings(good); err != nil {
		t.Error(err)
	}
}

func TestRefreshListsKeepsChangesMadeMeanwhile(t *testing.T) {
	a := newTestApp(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// The user adds one list and deletes another while the download is running
		if _, err := a.CreateManualList("mine", "proxy", "example.org"); err != nil {
			t.Error(err)
		}
		_ = a.DeleteCustomList("deleted")
		_, _ = w.Write([]byte("example.com\n"))
	}))
	defer srv.Close()
	_ = a.storage.SaveCustomLists([]models.CustomList{{ID: "remote", Name: "R", URL: srv.URL, Enabled: true}, {ID: "deleted", Name: "D"}})

	if n, err := a.RefreshAllCustomLists(); err != nil || n != 1 {
		t.Fatalf("updated %d, err %v", n, err)
	}
	lists := a.storage.LoadCustomLists()
	if len(lists) != 2 || lists[0].ID != "remote" || len(lists[0].Domains) != 1 || lists[1].Name != "mine" {
		t.Errorf("unexpected lists: %+v", lists)
	}
}

func TestInstallCopy(t *testing.T) {
	src, dir := filepath.Join(t.TempDir(), "setup.exe"), t.TempDir()
	write := func(content string) {
		if err := os.WriteFile(src, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	install := func(version string) string {
		dst, err := installCopy(src, dir, version)
		if err != nil {
			t.Fatal(err)
		}
		data, _ := os.ReadFile(dst)
		return string(data)
	}
	write("one")
	if got := install("v1.2.6"); got != "one" {
		t.Errorf("first install: %q", got)
	}
	write("two")
	if got := install("v1.2.7"); got != "two" {
		t.Errorf("update: %q", got)
	}
	write("one")
	if got := install("v1.2.6"); got != "two" {
		t.Errorf("an older program replaced a newer copy: %q", got)
	}
}

func TestReconnectStopsWhenUserDisconnected(t *testing.T) {
	a := newTestApp(t)
	old := reconnectDelays
	reconnectDelays = []time.Duration{time.Millisecond}
	defer func() { reconnectDelays = old }()
	done := make(chan struct{})
	go func() { a.reconnect(0); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("reconnect must stop when the user does not want the VPN")
	}
	if a.lastStart != (time.Time{}) {
		t.Error("the VPN was started")
	}
}

func TestReconnectGivesUpWithoutKillSwitch(t *testing.T) {
	a := newTestApp(t) // no nodes: every attempt fails
	a.wantVPN = true
	old := reconnectDelays
	reconnectDelays = []time.Duration{time.Millisecond, time.Millisecond}
	defer func() { reconnectDelays = old }()
	done := make(chan struct{})
	go func() { a.reconnect(0); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("reconnect never gave up")
	}
	if a.wantVPN {
		t.Error("the state must show that the VPN is off")
	}
}
