package main

import (
	"reflect"
	"testing"
)

func TestParseListLines(t *testing.T) {
	text := "# comment\n// other comment\n\n  example.com  \ndomain:foo.com\nfull:bar.com\nregexp:^baz$\ndomain:\n" +
		"1.2.3.4\n10.0.0.0/8\n2001:db8::1\n2001:db8::/32\nexample.com\n1.2.3.4\r\nfoo.com\r\n"
	domains, ips := parseListLines(text)

	wantDomains := []string{"example.com", "foo.com", "bar.com", "^baz$"}
	wantIPs := []string{"1.2.3.4/32", "10.0.0.0/8", "2001:db8::1/128", "2001:db8::/32"}
	if !reflect.DeepEqual(domains, wantDomains) {
		t.Errorf("domains = %v, want %v", domains, wantDomains)
	}
	if !reflect.DeepEqual(ips, wantIPs) {
		t.Errorf("ips = %v, want %v", ips, wantIPs)
	}

	if d, i := parseListLines(" \n# only comments\n"); d != nil || i != nil {
		t.Errorf("expected empty result, got %v %v", d, i)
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
