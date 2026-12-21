//go:build windows

package killswitch

import (
	"net/netip"
	"os"
	"testing"

	"github.com/tailscale/wf"
)

var testOpts = Options{
	TunAddrs: []netip.Addr{netip.MustParseAddr("172.19.0.1"), netip.MustParseAddr("fdfe:dcba:9876::1")},
	AllowLAN: true,
}

func TestBuildRulesBlocksByDefaultOnBothFamilies(t *testing.T) {
	rules, err := buildRules(wf.SublayerID{}, []string{"app-a", "app-b"}, testOpts)
	if err != nil {
		t.Fatal(err)
	}
	for _, layer := range []wf.LayerID{wf.LayerALEAuthConnectV4, wf.LayerALEAuthConnectV6} {
		var blocks, apps, tun int
		for _, r := range rules {
			if r.Layer != layer {
				continue
			}
			if r.Action == wf.ActionBlock && len(r.Conditions) == 0 {
				blocks++
				if r.Weight != weightBlock {
					t.Errorf("catch-all block must have the lowest weight, got %d", r.Weight)
				}
			}
			if r.Action == wf.ActionPermit && len(r.Conditions) == 0 {
				t.Errorf("rule %q permits everything", r.Name)
			}
			for _, c := range r.Conditions {
				switch c.Field {
				case wf.FieldALEAppID:
					apps++
				case wf.FieldIPLocalAddress:
					tun++
				}
			}
		}
		if blocks != 1 || apps != 2 || tun != 1 {
			t.Errorf("layer %v: blocks=%d apps=%d tun=%d", layer, blocks, apps, tun)
		}
	}
}

func TestLANRulesOnlyWhenAllowed(t *testing.T) {
	opts := testOpts
	opts.AllowLAN = false
	rules, err := buildRules(wf.SublayerID{}, nil, opts)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rules {
		if r.Weight == weightLAN || r.Weight == weightLANDNS {
			t.Errorf("unexpected LAN rule %q", r.Name)
		}
	}
}

// TestRulesAcceptedByWindows submits the real rules to WFP and rolls them back, so no traffic is ever blocked.
func TestRulesAcceptedByWindows(t *testing.T) {
	session, err := wf.New(&wf.Options{Name: "VibeVPN test", Dynamic: true})
	if err != nil {
		if os.Getenv("CI") != "" {
			t.Fatalf("WFP must be available in CI: %v", err)
		}
		t.Skipf("WFP unavailable (needs Windows and administrator rights): %v", err)
	}
	defer session.Close()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	opts := testOpts
	opts.Apps = []string{exe}
	tx, err := install(session, opts)
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.Abort(); err != nil {
		t.Fatal(err)
	}
}
