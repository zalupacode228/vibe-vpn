package singbox

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"vibe-go/pkg/models"
)

// Addresses of the TUN adapter. The kill switch uses them to recognise tunnelled traffic.
const (
	TunAddr4 = "172.19.0.1"
	TunAddr6 = "fdfe:dcba:9876::1"
)

var bypassRUDomains = []string{
	".ru", ".su", ".xn--p1ai", ".рф",
	"yandex.ru", "ya.ru", "dzen.ru", "mail.ru", "rambler.ru", "rutube.ru", "vk.com", "vk.ru", "ok.ru",
	"gosuslugi.ru", "mos.ru", "nalog.gov.ru", "cbr.ru", "kremlin.ru", "pravo.gov.ru", "customs.gov.ru",
	"sberbank.ru", "sber.ru", "tbank.ru", "tinkoff.ru", "vtb.ru", "alfa-bank.ru", "alfabank.ru",
	"gazprombank.ru", "raiffeisen.ru", "open.ru", "sovcombank.ru", "psbank.ru", "rshb.ru", "mkb.ru",
	"ozon.ru", "wildberries.ru", "wb.ru", "avito.ru", "market.yandex.ru", "megamarket.ru",
	"magnit.ru", "x5.ru", "perekrestok.ru", "sbermarket.ru", "kuper.ru", "samokat.ru", "cdek.ru", "pochta.ru",
	"kinopoisk.ru", "ivi.ru", "okko.tv", "kion.ru", "start.ru", "premier.one",
	"2gis.ru", "hh.ru", "cian.ru", "domclick.ru", "rbc.ru", "kommersant.ru", "vedomosti.ru", "tass.ru",
	"mts.ru", "megafon.ru", "beeline.ru", "t2.ru", "tele2.ru", "rostelecom.ru",
}

var adblockDomains = []string{
	"doubleclick.net", "adservice.google.com", "googleads.g.doubleclick.net",
	"pagead2.googlesyndication.com", "an.yandex.ru", "mc.yandex.ru", "ads.vk.com",
	"top-fwz1.mail.ru", "telemetry.microsoft.com",
	"vortex.data.microsoft.com", "app-measurement.com", "analytics.google.com",
}

var appHelpers = map[string][]string{
	"firefox.exe":  {"crashhelper.exe", "pingsender.exe", "default-browser-agent.exe"},
	"chrome.exe":   {"elevation_service.exe", "notification_helper.exe"},
	"msedge.exe":   {"msedgewebview2.exe", "identity_helper.exe"},
	"telegram.exe": {"updater.exe"},
	"discord.exe":  {"Update.exe"}, // sing-box matches process_name case-sensitively
	"steam.exe":    {"steamservice.exe", "steamwebhelper.exe"},
	"spotify.exe":  {"spotifywebhelper.exe"},
}

// Domains sent to the proxy in whitelist mode when the app is selected, so the app still
// works when its traffic is not matched by process (sockets opened before the restart, helpers).
var appDomains = map[string][]string{
	"discord.exe": {"discord.com", "discordapp.com", "discord.gg", "discord.media", "discordapp.net", "discord.co", "discordcdn.com"},
}

type ConfigBuilder struct {
	warpNode   *models.Node
	warpActive bool
	resolved   map[string][]net.IP // last known addresses of VPN servers
}

func NewConfigBuilder() *ConfigBuilder {
	return &ConfigBuilder{}
}

func (b *ConfigBuilder) SetWarpNode(wn *models.Node) {
	b.warpNode = wn
}

// WarpActive reports whether the last generated config sends traffic through WARP Detour.
func (b *ConfigBuilder) WarpActive() bool {
	return b.warpActive
}

// SupportsWarpDetour reports whether WARP Detour can work on top of this node.
// WireGuard and MASQUE nodes already are tunnels of the same kind.
func SupportsWarpDetour(node *models.Node) bool {
	if node == nil || node.PrivateKey != "" {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(node.Protocol)) {
	case "wireguard", "warp", "masque":
		return false
	}
	return true
}

var lookupIP = func(host string) ([]net.IP, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	return net.DefaultResolver.LookupIP(ctx, "ip", host)
}

// resolveServer looks up a VPN server. If DNS does not answer (for example, while the kill switch
// blocks it during a reconnect), the last known addresses are used.
func (b *ConfigBuilder) resolveServer(host string) []net.IP {
	ips, err := lookupIP(host)
	if err != nil || len(ips) == 0 {
		return b.resolved[host]
	}
	if b.resolved == nil {
		b.resolved = map[string][]net.IP{}
	}
	b.resolved[host] = ips
	return ips
}

func (b *ConfigBuilder) GenerateConfig(
	mode string,
	rules []models.AppRule,
	node *models.Node,
	settings models.Settings,
) ([]byte, error) {
	serverHost := ""
	serverSNI := ""
	if node != nil {
		serverHost = strings.TrimSpace(node.Server)
		serverSNI = strings.TrimSpace(node.SNI)
	}

	proto := ""
	if node != nil {
		proto = strings.ToLower(strings.TrimSpace(node.Protocol))
	}
	isMasque := proto == "masque"
	isWireguard := !isMasque && (proto == "wireguard" || proto == "warp" || (node != nil && node.PrivateKey != ""))

	var wgEndpoints []map[string]interface{}
	var proxyOut map[string]interface{}

	targetOutbound := "proxy-out"
	isValidWGKey := func(k string) bool {
		if k == "" {
			return false
		}
		b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(k))
		return err == nil && len(b) == 32
	}
	warpDetourActive := settings.WarpDetour && node != nil && !isWireguard && !isMasque &&
		b.warpNode != nil && strings.ToLower(strings.TrimSpace(b.warpNode.Protocol)) != "masque" &&
		isValidWGKey(b.warpNode.PrivateKey)
	b.warpActive = warpDetourActive
	if warpDetourActive {
		targetOutbound = "warp-detour"
		warpPrivKey := strings.TrimSpace(b.warpNode.PrivateKey)
		warpReserved := b.warpNode.Reserved

		warpServer := strings.TrimSpace(b.warpNode.Server)
		if warpServer == "" {
			warpServer = "162.159.192.1"
		}
		warpPort := b.warpNode.Port
		if warpPort <= 0 {
			warpPort = 500
		}
		warpPub := strings.TrimSpace(b.warpNode.PeerPublicKey)
		if warpPub == "" {
			warpPub = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="
		}

		peerObj := map[string]interface{}{
			"address":     warpServer,
			"port":        warpPort,
			"public_key":  warpPub,
			"allowed_ips": []string{"0.0.0.0/0", "::/0"},
		}
		if len(warpReserved) >= 3 {
			peerObj["reserved"] = warpReserved
		}

		warpEndpoint := map[string]interface{}{
			"type":        "wireguard",
			"tag":         "warp-detour",
			"detour":      "proxy-out",
			"address":     []string{"172.16.0.2/32"},
			"private_key": warpPrivKey,
			"peers":       []interface{}{peerObj},
			"mtu":         1280,
		}
		wgEndpoints = append(wgEndpoints, warpEndpoint)
	}

	if isWireguard && node != nil {
		serverPort := node.Port
		if serverPort <= 0 {
			serverPort = 500
		}
		if serverHost == "" {
			serverHost = "162.159.192.1"
		}
		peerPub := node.PeerPublicKey
		if peerPub == "" {
			peerPub = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="
		}
		localAddrs := []string{"172.16.0.2/32"}
		if node.LocalAddress != "" {
			parts := strings.Split(node.LocalAddress, ",")
			localAddrs = []string{}
			for _, p := range parts {
				p = strings.TrimSpace(p)
				if p != "" {
					localAddrs = append(localAddrs, p)
				}
			}
		}

		peerObj := map[string]interface{}{
			"address":                       serverHost,
			"port":                          serverPort,
			"public_key":                    peerPub,
			"allowed_ips":                   []string{"0.0.0.0/0", "::/0"},
			"persistent_keepalive_interval": 25,
		}
		if len(node.Reserved) >= 3 {
			peerObj["reserved"] = node.Reserved
		}
		if psk := strings.TrimSpace(node.PresharedKey); isValidWGKey(psk) {
			peerObj["pre_shared_key"] = psk
		}

		endpointObj := map[string]interface{}{
			"type":        "wireguard",
			"tag":         "proxy-out",
			"address":     localAddrs,
			"private_key": node.PrivateKey,
			"peers":       []interface{}{peerObj},
			"mtu":         tunnelMTU(node.MTU),
		}

		// AmneziaWG obfuscation parameters supported by sing-box-lx
		awgMap := node.AWG
		awgFields := []string{"jc", "jmin", "jmax", "s1", "s2", "s3", "s4", "h1", "h2", "h3", "h4", "i1", "i2", "i3", "i4", "i5"}
		for _, f := range awgFields {
			var val interface{}
			if awgMap != nil {
				val = awgMap[f]
			}
			if val == nil {
				switch f {
				case "jc":
					if node.JC != 0 {
						val = node.JC
					}
				case "jmin":
					if node.Jmin != 0 {
						val = node.Jmin
					}
				case "jmax":
					if node.Jmax != 0 {
						val = node.Jmax
					}
				case "s1":
					if node.S1 != 0 {
						val = node.S1
					}
				case "s2":
					if node.S2 != 0 {
						val = node.S2
					}
				case "s3":
					if node.S3 != 0 {
						val = node.S3
					}
				case "s4":
					if node.S4 != 0 {
						val = node.S4
					}
				case "h1":
					if node.H1 != 0 {
						val = node.H1
					}
				case "h2":
					if node.H2 != 0 {
						val = node.H2
					}
				case "h3":
					if node.H3 != 0 {
						val = node.H3
					}
				case "h4":
					if node.H4 != 0 {
						val = node.H4
					}
				case "i1":
					if node.I1 != "" {
						val = node.I1
					}
				}
			}
			if val != nil {
				endpointObj[f] = val
			}
		}

		wgEndpoints = []map[string]interface{}{endpointObj}

	} else if isMasque && node != nil {
		serverPort := node.Port
		if serverPort <= 0 {
			serverPort = 443
		}
		if serverHost == "" {
			serverHost = "162.159.198.2"
		}
		if serverSNI == "" {
			serverSNI = "www.microsoft.com"
		}
		pubKey := node.PublicKey
		if pubKey == "" {
			pubKey = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEIaU7MToJm9NKp8YfGxR6r+/h4mcG7SxI8tsW8OR1A5tv/zCzVbCRRh2t87/kxnP6lAy0lkr7qYwu+ox+k3dr6w=="
		}
		v4Addr := node.LocalAddress
		if v4Addr == "" {
			v4Addr = "172.16.0.2/32"
		} else if !strings.Contains(v4Addr, "/") {
			v4Addr += "/32"
		}

		proxyOut = map[string]interface{}{
			"type":        "masque",
			"tag":         "proxy-out",
			"server":      serverHost,
			"server_port": serverPort,
			"profile":     "cloudflare",
			"vhttp":       "auto",
			"tls": map[string]interface{}{
				"server_name": serverSNI,
			},
			"private_key": node.PrivateKey,
			"public_key":  pubKey,
			"ip":          v4Addr,
			"mtu":         1280,
		}

	} else if node != nil && node.RawOutbound != nil && len(node.RawOutbound) > 0 {
		proxyOut = make(map[string]interface{})
		for k, v := range node.RawOutbound {
			proxyOut[k] = v
		}
		proxyOut["tag"] = "proxy-out"
		delete(proxyOut, "name") // sing-box forbids unexpected 'name' in outbound schema

		if s, ok := proxyOut["server"].(string); ok && s != "" {
			serverHost = s
		}
		if tlsMap, ok := proxyOut["tls"].(map[string]interface{}); ok {
			if sName, ok := tlsMap["server_name"].(string); ok && sName != "" {
				serverSNI = sName
			}
		}
		if t, ok := proxyOut["type"].(string); ok && t == "vless" {
			proxyOut["packet_encoding"] = "xudp"
		}

	} else if node != nil {
		nodeType := proto
		if nodeType == "" {
			nodeType = "vless"
		}
		serverPort := node.Port
		if serverPort <= 0 {
			serverPort = 443
		}

		proxyOut = map[string]interface{}{
			"tag":         "proxy-out",
			"type":        nodeType,
			"server":      serverHost,
			"server_port": serverPort,
		}

		if nodeType == "vless" {
			proxyOut["packet_encoding"] = "xudp"
			if node.UUID != "" {
				proxyOut["uuid"] = node.UUID
			}
			if node.Flow != "" {
				proxyOut["flow"] = node.Flow
			}
			if enc := strings.TrimSpace(node.Encryption); enc != "" && !strings.EqualFold(enc, "none") {
				proxyOut["encryption"] = enc
			}
			sec := strings.ToLower(strings.TrimSpace(node.Security))
			useTLS := sec == "tls" || sec == "reality" || (sec == "" && (node.Port == 443 || serverSNI != "" || node.PublicKey != ""))
			if useTLS {
				proxyOut["tls"] = buildTLSMap(node, serverSNI, true)
			}
			if trans := buildTransportMap(node); trans != nil {
				proxyOut["transport"] = trans
			}
		} else if nodeType == "trojan" {
			if node.Password != "" {
				proxyOut["password"] = node.Password
			}
			sec := strings.ToLower(strings.TrimSpace(node.Security))
			if sec != "none" {
				proxyOut["tls"] = buildTLSMap(node, serverSNI, true)
			}
			if trans := buildTransportMap(node); trans != nil {
				proxyOut["transport"] = trans
			}
		} else if nodeType == "vmess" {
			if node.UUID != "" {
				proxyOut["uuid"] = node.UUID
			}
			sec := node.Encryption
			if sec == "" {
				sec = "auto"
			}
			proxyOut["security"] = sec
			proxyOut["alter_id"] = 0
			if node.Security == "tls" {
				proxyOut["tls"] = buildTLSMap(node, serverSNI, true)
			}
			if trans := buildTransportMap(node); trans != nil {
				proxyOut["transport"] = trans
			}
		} else if nodeType == "ss" || nodeType == "shadowsocks" {
			proxyOut["type"] = "shadowsocks"
			proxyOut["method"] = shadowsocksMethod(node.Encryption)
			if node.Plugin != "" {
				proxyOut["plugin"] = node.Plugin
				proxyOut["plugin_opts"] = node.PluginOpts
			}
			if node.Password != "" {
				proxyOut["password"] = node.Password
			}
		} else if nodeType == "hysteria2" || nodeType == "hy2" {
			proxyOut["type"] = "hysteria2"
			if len(node.ServerPorts) > 0 {
				proxyOut["server_ports"] = node.ServerPorts
			}
			if node.Password != "" {
				proxyOut["password"] = node.Password
			}
			if node.Obfs != "" {
				proxyOut["obfs"] = map[string]interface{}{
					"type":     node.Obfs,
					"password": node.ObfsPassword,
				}
			}
			proxyOut["tls"] = buildTLSMap(node, serverSNI, true)
		} else if nodeType == "tuic" {
			proxyOut["type"] = "tuic"
			if node.UUID != "" {
				proxyOut["uuid"] = node.UUID
			}
			if node.Password != "" {
				proxyOut["password"] = node.Password
			}
			cc := strings.ToLower(strings.TrimSpace(node.Mode))
			switch cc {
			case "bbr", "cubic", "new_reno":
			default:
				cc = "bbr"
			}
			proxyOut["congestion_control"] = cc
			proxyOut["tls"] = buildTLSMap(node, serverSNI, true)
		}
	}

	// Collect the server host to prevent a routing loop & ensure local resolution.
	// The SNI must not be here: with Reality it is a real third-party site (e.g. www.google.com),
	// and routing it "direct" would leak the user's own visits to that site outside the VPN.
	var bypassDomains []string
	var bypassIPs []string

	if cand := strings.TrimSpace(serverHost); cand != "" {
		if ip := net.ParseIP(cand); ip != nil {
			if !contains(bypassIPs, cand) {
				bypassIPs = append(bypassIPs, cand)
			}
		} else {
			if !contains(bypassDomains, cand) {
				bypassDomains = append(bypassDomains, cand)
			}
			// Attempt to resolve IP to exclude from tunnel
			for _, ip := range b.resolveServer(cand) {
				if settings.BlockIPv6 && ip.To4() == nil {
					continue
				}
				ipStr := ip.String()
				if ip4 := ip.To4(); ip4 != nil {
					ipStr = ip4.String()
				}
				if !contains(bypassIPs, ipStr) {
					bypassIPs = append(bypassIPs, ipStr)
				}
			}
		}
	}

	// 1. Base route rules: Sniffing, DNS Hijacking (QUIC block is added per proxied rule below)
	routeRules := []map[string]interface{}{
		{"action": "sniff"},
		{"action": "hijack-dns", "protocol": []string{"dns"}},
		{"action": "hijack-dns", "port": []int{53}},
	}
	if settings.BlockIPv6 {
		routeRules = append(routeRules, map[string]interface{}{
			"action":     "reject",
			"ip_version": 6,
		})
	}
	probeOutbound := targetOutbound
	if mode == "direct" {
		probeOutbound = "direct"
	}
	routeRules = append(routeRules, map[string]interface{}{
		"action":   "route",
		"inbound":  []string{"internal-probe"},
		"outbound": probeOutbound,
	})

	// 2. Exclude VPN server IP and domain from tunnel to prevent routing loop
	if len(bypassDomains) > 0 {
		routeRules = append(routeRules, map[string]interface{}{
			"action":   "route",
			"domain":   bypassDomains,
			"outbound": "direct",
		})
	}
	if len(bypassIPs) > 0 {
		var cidrs []string
		for _, rawIP := range bypassIPs {
			if parsed := net.ParseIP(rawIP); parsed != nil {
				if parsed.To4() != nil {
					cidrs = append(cidrs, parsed.To4().String()+"/32")
				} else {
					cidrs = append(cidrs, parsed.String()+"/128")
				}
			}
		}
		if len(cidrs) > 0 {
			routeRules = append(routeRules, map[string]interface{}{
				"action":   "route",
				"ip_cidr":  cidrs,
				"outbound": "direct",
			})
		}
	}

	// 3. Bypass LAN
	if settings.BypassLAN {
		routeRules = append(routeRules, map[string]interface{}{
			"action":        "route",
			"ip_is_private": true,
			"outbound":      "direct",
		})
	}

	// 4. Smart Routing: AdBlock
	if settings.AdBlock {
		routeRules = append(routeRules, map[string]interface{}{
			"action":        "reject",
			"domain_suffix": adblockDomains,
		})
	}

	// 5. Custom Lists (evaluated before BypassRU so explicit user proxy/block rules win)
	for _, cl := range settings.CustomLists {
		if !cl.Enabled {
			continue
		}
		act := strings.ToLower(strings.TrimSpace(cl.Action))
		isReject := act == "block" || act == "reject"
		targetOut := targetOutbound
		if act == "direct" {
			targetOut = "direct"
		}
		if domains := cl.AllDomains(); len(domains) > 0 {
			if isReject {
				if rule := buildDomainRouteRule(domains, ""); rule != nil {
					delete(rule, "outbound")
					rule["action"] = "reject"
					routeRules = append(routeRules, rule)
				}
			} else if rule := buildDomainRouteRule(domains, targetOut); rule != nil {
				routeRules = append(routeRules, rule)
			}
		}
		if validCIDRs := sanitizeCIDRs(cl.AllIPs()); len(validCIDRs) > 0 {
			if isReject {
				routeRules = append(routeRules, map[string]interface{}{
					"action":  "reject",
					"ip_cidr": validCIDRs,
				})
			} else {
				routeRules = append(routeRules, map[string]interface{}{
					"action":   "route",
					"ip_cidr":  validCIDRs,
					"outbound": targetOut,
				})
			}
		}
	}

	// 6. Smart Routing: Bypass RU
	if settings.BypassRU {
		routeRules = append(routeRules, map[string]interface{}{
			"action":        "route",
			"domain_suffix": bypassRUDomains,
			"outbound":      "direct",
		})
	}

	// 7. Process-based split routing
	var rawNames []string
	var processPaths []string
	for _, r := range rules {
		if r.Enabled || r.IsEnabled {
			if r.Name != "" {
				rawNames = append(rawNames, r.Name)
			}
			if r.Path != "" && r.IsCustom {
				processPaths = append(processPaths, r.Path)
			}
		}
	}

	// Expand helper processes
	allProcessNames := make(map[string]struct{})
	for _, pn := range rawNames {
		allProcessNames[pn] = struct{}{}
		if helpers, ok := appHelpers[strings.ToLower(pn)]; ok {
			for _, h := range helpers {
				allProcessNames[h] = struct{}{}
			}
		}
	}
	var processNames []string
	for name := range allProcessNames {
		processNames = append(processNames, name)
	}

	if proxyOut == nil && len(wgEndpoints) == 0 && mode != "direct" {
		mode = "direct"
	}

	switch mode {
	case "whitelist":
		// Emit process_name and process_path as separate rules (fields inside one sing-box rule are ANDed)
		if len(processNames) > 0 {
			routeRules = append(routeRules, map[string]interface{}{
				"action":       "route",
				"process_name": processNames,
				"outbound":     targetOutbound,
			})
		}
		if len(processPaths) > 0 {
			routeRules = append(routeRules, map[string]interface{}{
				"action":       "route",
				"process_path": processPaths,
				"outbound":     targetOutbound,
			})
		}
		var domains []string
		for _, pn := range rawNames {
			domains = append(domains, appDomains[strings.ToLower(pn)]...)
		}
		if len(domains) > 0 {
			routeRules = append(routeRules, map[string]interface{}{
				"action":        "route",
				"domain_suffix": domains,
				"outbound":      targetOutbound,
			})
		}
		routeRules = append(routeRules, map[string]interface{}{
			"action":   "route",
			"outbound": "direct",
		})

	case "blacklist":
		if len(processNames) > 0 {
			routeRules = append(routeRules, map[string]interface{}{
				"action":       "route",
				"process_name": processNames,
				"outbound":     "direct",
			})
		}
		if len(processPaths) > 0 {
			routeRules = append(routeRules, map[string]interface{}{
				"action":       "route",
				"process_path": processPaths,
				"outbound":     "direct",
			})
		}
		routeRules = append(routeRules, map[string]interface{}{
			"action":   "route",
			"outbound": targetOutbound,
		})

	case "global":
		routeRules = append(routeRules, map[string]interface{}{
			"action":   "route",
			"outbound": targetOutbound,
		})

	default: // "direct"
		routeRules = append(routeRules, map[string]interface{}{
			"action":   "route",
			"outbound": "direct",
		})
	}

	// Block QUIC only for proxied traffic so browsers fall back to TCP through the tunnel;
	// direct traffic keeps QUIC (a global block broke Chromium/Electron apps with ERR_QUIC_PROTOCOL_ERROR).
	var withQUICBlock []map[string]interface{}
	for _, r := range routeRules {
		if r["action"] == "route" && r["outbound"] == targetOutbound && r["inbound"] == nil {
			block := map[string]interface{}{}
			for k, v := range r {
				block[k] = v
			}
			delete(block, "outbound")
			block["action"] = "reject"
			block["network"] = []string{"udp"}
			block["port"] = []int{443}
			withQUICBlock = append(withQUICBlock, block)
		}
		withQUICBlock = append(withQUICBlock, r)
	}
	routeRules = withQUICBlock

	// DNS Rules
	var dnsRules []map[string]interface{}
	if len(bypassDomains) > 0 {
		dnsRules = append(dnsRules, map[string]interface{}{
			"domain": bypassDomains,
			"server": "direct-dns",
		})
	}
	for _, cl := range settings.CustomLists {
		if !cl.Enabled {
			continue
		}
		if domains := cl.AllDomains(); len(domains) > 0 {
			act := strings.ToLower(strings.TrimSpace(cl.Action))
			if act == "block" || act == "reject" {
				if rule := buildDomainDNSRule(domains, ""); rule != nil {
					delete(rule, "server")
					rule["action"] = "reject"
					dnsRules = append(dnsRules, rule)
				}
				continue
			}
			srv := "remote-dns"
			if act == "direct" {
				srv = "direct-dns"
			}
			if rule := buildDomainDNSRule(domains, srv); rule != nil {
				dnsRules = append(dnsRules, rule)
			}
		}
	}
	if settings.BypassRU {
		dnsRules = append(dnsRules, map[string]interface{}{
			"domain_suffix": bypassRUDomains,
			"server":        "direct-dns",
		})
	}
	dnsRules = append(dnsRules, map[string]interface{}{
		"domain_suffix": []string{".local", ".lan", ".home", ".internal", ".arpa"},
		"server":        "local-dns",
	})

	finalDNS := "remote-dns"
	if mode == "direct" {
		finalDNS = "direct-dns"
	}

	remoteDNSServer, err := ParseDNSServer(settings.RemoteDNS)
	if err != nil || remoteDNSServer == nil {
		remoteDNSServer = map[string]interface{}{
			"type":   "https",
			"server": "8.8.8.8",
			"path":   "/dns-query",
		}
	}
	remoteDNSServer["tag"] = "remote-dns"
	if host, _ := remoteDNSServer["server"].(string); net.ParseIP(host) == nil {
		remoteDNSServer["domain_resolver"] = "direct-dns"
	}
	if isWireguard || isMasque {
		if settings.RemoteDNS == "" {
			remoteDNSServer = map[string]interface{}{
				"tag":    "remote-dns",
				"type":   "udp",
				"server": "1.1.1.1",
			}
		}
		remoteDNSServer["detour"] = "proxy-out"
	} else if proxyOut != nil {
		remoteDNSServer["detour"] = targetOutbound
	}

	directDNSServer, err := ParseDNSServer(settings.DirectDNS)
	if err != nil || directDNSServer == nil { // empty, "local" or unusable
		if settings.BypassRU {
			directDNSServer = map[string]interface{}{
				"type":   "udp",
				"server": "77.88.8.8",
			}
		} else {
			directDNSServer = map[string]interface{}{"type": "local"}
		}
	}
	directDNSServer["tag"] = "direct-dns"
	if host, ok := directDNSServer["server"].(string); ok && net.ParseIP(host) == nil {
		directDNSServer["domain_resolver"] = "local-dns"
	}

	dnsServers := []map[string]interface{}{
		remoteDNSServer,
		directDNSServer,
		{
			"tag":  "local-dns",
			"type": "local",
		},
	}

	tunMTU := settings.MTU
	if tunMTU <= 0 {
		tunMTU = settings.TunMTU
	}
	if tunMTU < minTunMTU || tunMTU > 1500 {
		tunMTU = 1400
	}

	outbounds := []map[string]interface{}{
		{"tag": "direct", "type": "direct"},
	}
	if proxyOut != nil {
		outbounds = append([]map[string]interface{}{proxyOut}, outbounds...)
	}

	finalRoute := "direct"

	dnsStrategy := "prefer_ipv4"
	if settings.BlockIPv6 {
		dnsStrategy = "ipv4_only"
	}

	tunAddresses := []string{TunAddr4 + "/30"}
	if !settings.BlockIPv6 && hostIPv6Detector() {
		tunAddresses = append(tunAddresses, TunAddr6+"/126")
	}

	apiPort := pickLocalPort(defaultAPIPort)
	probePort := pickLocalPort(defaultProbePort)

	config := map[string]interface{}{
		"log": map[string]interface{}{
			"level":     "info",
			"timestamp": true,
		},
		"dns": map[string]interface{}{
			"servers":  dnsServers,
			"rules":    dnsRules,
			"final":    finalDNS,
			"strategy": dnsStrategy,
		},
		"inbounds": []map[string]interface{}{
			{
				"type":                     "tun",
				"tag":                      "tun-in",
				"interface_name":           "vpn-tun",
				"address":                  tunAddresses,
				"mtu":                      tunMTU,
				"auto_route":               true,
				"strict_route":             settings.StrictRoute || settings.KillSwitch,
				"endpoint_independent_nat": true,
				"stack":                    "mixed",
			},
			{
				"type":        "mixed",
				"tag":         "internal-probe",
				"listen":      "127.0.0.1",
				"listen_port": probePort,
				"users":       []map[string]string{{"username": ProbeUser, "password": ProbePass}},
			},
		},
		"outbounds": outbounds,
		"route": map[string]interface{}{
			"default_domain_resolver": "direct-dns",
			"rules":                   routeRules,
			"auto_detect_interface":   true,
			"find_process":            true, // without process rules sing-box skips the lookup and the traffic page shows only the TUN IP
			"final":                   finalRoute,
		},
		"experimental": map[string]interface{}{
			"clash_api": map[string]interface{}{
				"external_controller": net.JoinHostPort("127.0.0.1", strconv.Itoa(apiPort)),
				"external_ui":         "",
				"secret":              ClashSecret,
				"default_mode":        "rule",
			},
		},
	}

	if len(wgEndpoints) > 0 {
		config["endpoints"] = wgEndpoints
	}

	return json.MarshalIndent(config, "", "  ")
}

// Smaller values break ordinary traffic.
const minTunMTU = 576

func tunnelMTU(mtu int) int {
	if mtu < minTunMTU || mtu > 1500 {
		return 1280
	}
	return mtu
}

// utlsFingerprint maps a link's "fp" value to one the core knows. Reality does not work without uTLS.
func utlsFingerprint(fp string, reality bool) string {
	fp = strings.ToLower(strings.TrimSpace(fp))
	switch fp {
	case "chrome", "firefox", "edge", "safari", "360", "qq", "ios", "android", "random", "randomized":
		return fp
	case "", "unsafe", "none":
		if !reality {
			return ""
		}
	}
	for _, browser := range []string{"firefox", "edge", "safari", "360", "qq", "ios", "android"} {
		if strings.Contains(fp, browser) { // Xray names such as "hellofirefox_120"
			return browser
		}
	}
	return "chrome"
}

// shadowsocksMethod converts cipher names used by Xray and older clients to the names the core knows.
func shadowsocksMethod(method string) string {
	method = strings.ToLower(strings.TrimSpace(method))
	switch method {
	case "":
		return "aes-256-gcm"
	case "chacha20-poly1305":
		return "chacha20-ietf-poly1305"
	case "xchacha20-poly1305":
		return "xchacha20-ietf-poly1305"
	case "plain":
		return "none"
	}
	return method
}

func buildTLSMap(node *models.Node, serverSNI string, enabled bool) map[string]interface{} {
	tlsMap := map[string]interface{}{
		"enabled": enabled,
	}
	if serverSNI != "" {
		tlsMap["server_name"] = serverSNI
	}
	if node.Insecure {
		tlsMap["insecure"] = true
	}
	if len(node.ALPN) > 0 {
		tlsMap["alpn"] = node.ALPN
	}
	isReality := strings.EqualFold(strings.TrimSpace(node.Security), "reality")
	if fp := utlsFingerprint(node.Fingerprint, isReality); fp != "" {
		tlsMap["utls"] = map[string]interface{}{
			"enabled":     true,
			"fingerprint": fp,
		}
	}
	if isReality {
		tlsMap["reality"] = map[string]interface{}{
			"enabled":    true,
			"public_key": node.PublicKey,
			"short_id":   node.ShortID,
		}
	}
	return tlsMap
}

func buildTransportMap(node *models.Node) map[string]interface{} {
	netType := strings.ToLower(strings.TrimSpace(node.Network))
	// Xray and sing-box name some transports differently.
	switch netType {
	case "", "tcp", "raw":
		return nil
	case "h2":
		netType = "http"
	case "splithttp":
		netType = "xhttp"
	}
	transMap := map[string]interface{}{
		"type": netType,
	}
	switch netType {
	case "ws":
		if node.Path != "" {
			cleanPath := node.Path
			if qIdx := strings.Index(cleanPath, "?"); qIdx != -1 {
				if vals, err := url.ParseQuery(cleanPath[qIdx+1:]); err == nil {
					if edStr := vals.Get("ed"); edStr != "" {
						if ed, err := strconv.Atoi(edStr); err == nil && ed > 0 {
							transMap["max_early_data"] = ed
							transMap["early_data_header_name"] = "Sec-WebSocket-Protocol"
						}
						vals.Del("ed")
					}
					if rem := vals.Encode(); rem != "" {
						cleanPath = cleanPath[:qIdx+1] + rem
					} else {
						cleanPath = cleanPath[:qIdx]
					}
				}
			}
			transMap["path"] = cleanPath
		}
		if node.Host != "" {
			transMap["headers"] = map[string]string{
				"Host": node.Host,
			}
		}
	case "grpc":
		sn := node.ServiceName
		if sn == "" {
			sn = node.Path
		}
		if sn != "" {
			transMap["service_name"] = sn
		}
	case "http":
		if node.Path != "" {
			transMap["path"] = node.Path
		}
		var hosts []string
		for _, h := range strings.Split(node.Host, ",") {
			if h = strings.TrimSpace(h); h != "" {
				hosts = append(hosts, h)
			}
		}
		if len(hosts) > 0 {
			transMap["host"] = hosts
		}
	case "httpupgrade":
		if node.Path != "" {
			transMap["path"] = node.Path
		}
		if node.Host != "" {
			transMap["host"] = node.Host
		}
	default:
		if node.Path != "" {
			transMap["path"] = node.Path
		}
		if node.Host != "" {
			transMap["host"] = node.Host
		}
		if node.Mode != "" {
			transMap["mode"] = node.Mode
		}
	}
	return transMap
}

func splitDomainMatchers(entries []string) (suffixes, exact, keywords, regexes []string) {
	for _, raw := range entries {
		d := strings.TrimSpace(raw)
		if d == "" {
			continue
		}
		switch {
		case strings.HasPrefix(d, "full:"):
			if v := strings.TrimSpace(strings.TrimPrefix(d, "full:")); v != "" {
				exact = append(exact, v)
			}
		case strings.HasPrefix(d, "regexp:"):
			if v := strings.TrimSpace(strings.TrimPrefix(d, "regexp:")); v != "" {
				regexes = append(regexes, v)
			}
		case strings.HasPrefix(d, "keyword:"):
			if v := strings.TrimSpace(strings.TrimPrefix(d, "keyword:")); v != "" {
				keywords = append(keywords, v)
			}
		case strings.HasPrefix(d, "^") || strings.HasSuffix(d, "$"):
			// Backward-compat for regexes saved without prefix in v1.1.5
			regexes = append(regexes, d)
		default:
			d = strings.TrimSpace(strings.TrimPrefix(d, "domain:"))
			if d != "" && !strings.ContainsAny(d, " \t<>\"'") {
				suffixes = append(suffixes, d)
			}
		}
	}
	return
}

func buildDomainRouteRule(entries []string, outbound string) map[string]interface{} {
	suffixes, exact, keywords, regexes := splitDomainMatchers(entries)
	if len(suffixes) == 0 && len(exact) == 0 && len(keywords) == 0 && len(regexes) == 0 {
		return nil
	}
	rule := map[string]interface{}{
		"action":   "route",
		"outbound": outbound,
	}
	if len(suffixes) > 0 {
		rule["domain_suffix"] = suffixes
	}
	if len(exact) > 0 {
		rule["domain"] = exact
	}
	if len(keywords) > 0 {
		rule["domain_keyword"] = keywords
	}
	if len(regexes) > 0 {
		rule["domain_regex"] = regexes
	}
	return rule
}

func buildDomainDNSRule(entries []string, server string) map[string]interface{} {
	suffixes, exact, keywords, regexes := splitDomainMatchers(entries)
	if len(suffixes) == 0 && len(exact) == 0 && len(keywords) == 0 && len(regexes) == 0 {
		return nil
	}
	rule := map[string]interface{}{
		"server": server,
	}
	if len(suffixes) > 0 {
		rule["domain_suffix"] = suffixes
	}
	if len(exact) > 0 {
		rule["domain"] = exact
	}
	if len(keywords) > 0 {
		rule["domain_keyword"] = keywords
	}
	if len(regexes) > 0 {
		rule["domain_regex"] = regexes
	}
	return rule
}

func contains(arr []string, val string) bool {
	for _, item := range arr {
		if strings.EqualFold(item, val) {
			return true
		}
	}
	return false
}

var dnsHostname = regexp.MustCompile(`^(?i)[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?)+$`)

// ParseDNSServer converts a user-entered DNS address to a sing-box server without a tag.
// Supported: an IP or host with an optional port, and udp://, tcp://, tls://, quic://, https://, h3:// addresses.
// It returns nil without an error for an empty value and for "local" (the system resolver).
func ParseDNSServer(raw string) (map[string]interface{}, error) {
	raw, _, _ = strings.Cut(raw, ",") // of several addresses the first is used
	raw = strings.TrimSpace(raw)
	if raw == "" || strings.EqualFold(raw, "local") {
		return nil, nil
	}
	bad := fmt.Errorf("неверный адрес DNS: %q", raw)

	kind, rest := "udp", raw
	if scheme, after, ok := strings.Cut(raw, "://"); ok {
		kind, rest = strings.ToLower(scheme), after
	}
	path := ""
	switch kind {
	case "https", "h3":
		if i := strings.IndexByte(rest, '/'); i >= 0 {
			rest, path = rest[:i], rest[i:]
		}
		if path == "" || path == "/" {
			path = "/dns-query"
		}
	case "udp", "tcp", "tls", "quic":
		rest = strings.TrimSuffix(rest, "/")
	default:
		return nil, bad
	}

	host, port := strings.Trim(rest, "[]"), 0
	if net.ParseIP(host) == nil {
		if h, p, err := net.SplitHostPort(rest); err == nil {
			n, err := strconv.Atoi(p)
			if err != nil || n < 1 || n > 65535 {
				return nil, bad
			}
			host, port = h, n
		}
	}
	if net.ParseIP(host) == nil && !dnsHostname.MatchString(host) {
		return nil, bad
	}

	server := map[string]interface{}{"type": kind, "server": host}
	if port > 0 {
		server["server_port"] = port
	}
	if path != "" {
		server["path"] = path
	}
	return server, nil
}

var hostIPv6Detector = detectHostGlobalIPv6

// HostHasIPv6 reports whether a physical adapter currently has a public IPv6 address.
func HostHasIPv6() bool {
	return hostIPv6Detector()
}

func detectHostGlobalIPv6() bool {
	ifaces, err := net.Interfaces()
	if err != nil {
		return false
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		if strings.EqualFold(iface.Name, "vpn-tun") {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			var ip net.IP
			switch v := a.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			if ip == nil || ip.To4() != nil {
				continue
			}
			if ip.IsGlobalUnicast() && !ip.IsPrivate() {
				return true
			}
		}
	}
	return false
}

func sanitizeCIDRs(entries []string) []string {
	var out []string
	for _, raw := range entries {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if _, ipNet, err := net.ParseCIDR(s); err == nil {
			out = append(out, ipNet.String())
			continue
		}
		if ip := net.ParseIP(s); ip != nil {
			if ip.To4() != nil {
				out = append(out, ip.To4().String()+"/32")
			} else {
				out = append(out, ip.String()+"/128")
			}
		}
	}
	return out
}
