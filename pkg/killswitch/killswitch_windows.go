//go:build windows

// Package killswitch blocks traffic that would bypass the VPN tunnel, using the Windows Filtering Platform.
//
// The filters belong to a dynamic WFP session owned by this process, so they do not depend on sing-box:
// if the core crashes or restarts, the block stays. If the application itself exits for any reason,
// Windows removes the filters, so a crash can never leave the user without internet permanently.
package killswitch

import (
	"fmt"
	"net/netip"

	"github.com/tailscale/wf"
	"golang.org/x/sys/windows"
)

// Options describes the traffic that stays allowed while the block is active.
type Options struct {
	// Apps are full paths of executables that may use the physical network (sing-box and VibeVPN itself).
	Apps []string
	// TunAddrs are the TUN adapter's own addresses: connections sourced from them go through the tunnel.
	TunAddrs []netip.Addr
	// AllowLAN permits private, link-local and multicast destinations (except DNS).
	AllowLAN bool
}

// Guard is an active block. Close removes it.
type Guard struct {
	session *wf.Session
}

const (
	weightBlock  = 0
	weightLAN    = 10
	weightLANDNS = 11
	weightPermit = 15
)

var (
	lanV4 = mustPrefixes("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "224.0.0.0/4", "255.255.255.255/32")
	lanV6 = mustPrefixes("fc00::/7", "fe80::/10", "ff00::/8")
	ndpV6 = mustPrefixes("fe80::/10", "ff02::/16")
)

func mustPrefixes(in ...string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(in))
	for _, s := range in {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

// Enable installs the block atomically: either all rules are active or none.
func Enable(opts Options) (*Guard, error) {
	session, err := wf.New(&wf.Options{Name: "VibeVPN Kill Switch", Dynamic: true})
	if err != nil {
		return nil, fmt.Errorf("не удалось открыть Windows Filtering Platform: %w", err)
	}
	tx, err := install(session, opts)
	if err != nil {
		session.Close()
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		session.Close()
		return nil, fmt.Errorf("не удалось применить правила Kill Switch: %w", err)
	}
	return &Guard{session: session}, nil
}

// Close removes the block. It is safe to call on a nil Guard.
func (g *Guard) Close() error {
	if g == nil || g.session == nil {
		return nil
	}
	err := g.session.Close()
	g.session = nil
	return err
}

// install adds all rules inside an open transaction and leaves commit/abort to the caller.
func install(session *wf.Session, opts Options) (*wf.Transaction, error) {
	appIDs := make([]string, 0, len(opts.Apps))
	for _, app := range opts.Apps {
		id, err := wf.AppID(app)
		if err != nil {
			return nil, fmt.Errorf("не удалось определить приложение %s: %w", app, err)
		}
		appIDs = append(appIDs, id)
	}

	guid, err := windows.GenerateGUID()
	if err != nil {
		return nil, err
	}
	sublayer := wf.SublayerID(guid)
	rules, err := buildRules(sublayer, appIDs, opts)
	if err != nil {
		return nil, err
	}

	tx, err := session.BeginTransaction()
	if err != nil {
		return nil, err
	}
	if err := session.AddSublayer(&wf.Sublayer{ID: sublayer, Name: "VibeVPN Kill Switch", Weight: 0xffff}); err != nil {
		_ = tx.Abort()
		return nil, fmt.Errorf("не удалось создать слой Kill Switch: %w", err)
	}
	for _, r := range rules {
		if err := session.AddRule(r); err != nil {
			_ = tx.Abort()
			return nil, fmt.Errorf("не удалось добавить правило %q: %w", r.Name, err)
		}
	}
	return tx, nil
}

// buildRules returns the rule set. Within one rule, matches on the same field are ORed and different fields are ANDed.
func buildRules(sublayer wf.SublayerID, appIDs []string, opts Options) ([]*wf.Rule, error) {
	var rules []*wf.Rule
	var guidErr error
	add := func(layer wf.LayerID, name string, weight uint64, action wf.Action, conds ...*wf.Match) {
		id, err := windows.GenerateGUID()
		if err != nil {
			guidErr = err
			return
		}
		rules = append(rules, &wf.Rule{
			ID: wf.RuleID(id), Name: "VibeVPN: " + name, Layer: layer, Sublayer: sublayer,
			Weight: weight, Conditions: conds, Action: action,
		})
	}
	eq := func(field wf.FieldID, value any) *wf.Match {
		return &wf.Match{Field: field, Op: wf.MatchTypeEqual, Value: value}
	}
	remote := func(prefixes []netip.Prefix) []*wf.Match {
		out := make([]*wf.Match, 0, len(prefixes))
		for _, p := range prefixes {
			out = append(out, eq(wf.FieldIPRemoteAddress, p))
		}
		return out
	}

	for _, v6 := range []bool{false, true} {
		layer, lan := wf.LayerALEAuthConnectV4, lanV4
		dhcpLocal, dhcpRemote := uint16(68), uint16(67)
		if v6 {
			layer, lan = wf.LayerALEAuthConnectV6, lanV6
			dhcpLocal, dhcpRemote = 546, 547
		}

		add(layer, "block everything else", weightBlock, wf.ActionBlock)
		add(layer, "allow loopback", weightPermit, wf.ActionPermit,
			&wf.Match{Field: wf.FieldFlags, Op: wf.MatchTypeFlagsAllSet, Value: wf.ConditionFlagIsLoopback})
		for _, id := range appIDs {
			add(layer, "allow VPN application", weightPermit, wf.ActionPermit, eq(wf.FieldALEAppID, id))
		}
		for _, addr := range opts.TunAddrs {
			if addr.Is6() == v6 {
				add(layer, "allow tunnel", weightPermit, wf.ActionPermit, eq(wf.FieldIPLocalAddress, addr))
			}
		}
		add(layer, "allow DHCP", weightPermit, wf.ActionPermit,
			eq(wf.FieldIPProtocol, wf.IPProtoUDP), eq(wf.FieldIPLocalPort, dhcpLocal), eq(wf.FieldIPRemotePort, dhcpRemote))
		if v6 {
			add(layer, "allow neighbor discovery", weightPermit, wf.ActionPermit,
				append(remote(ndpV6), eq(wf.FieldIPProtocol, wf.IPProtoICMPV6))...)
		}
		if opts.AllowLAN {
			add(layer, "allow LAN", weightLAN, wf.ActionPermit, remote(lan)...)
			// DNS sent straight to the router would reveal visited domains to the provider.
			add(layer, "block LAN DNS", weightLANDNS, wf.ActionBlock, eq(wf.FieldIPRemotePort, uint16(53)))
		}
	}
	return rules, guidErr
}
