package main

import (
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
	"vibe-go/pkg/models"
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
