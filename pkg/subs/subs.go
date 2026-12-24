package subs

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"vibe-go/pkg/models"
	"vibe-go/pkg/warp"
)

type FetchResult struct {
	Nodes       []models.Node
	Upload      int64
	Download    int64
	Total       int64
	Expire      int64
	HasUserInfo bool
}

func ParseUserInfo(headerVal string) (upload, download, total, expire int64) {
	if headerVal == "" {
		return
	}
	parts := strings.Split(headerVal, ";")
	for _, part := range parts {
		kv := strings.SplitN(strings.TrimSpace(part), "=", 2)
		if len(kv) == 2 {
			k := strings.ToLower(strings.TrimSpace(kv[0]))
			v, _ := strconv.ParseInt(strings.TrimSpace(kv[1]), 10, 64)
			switch k {
			case "upload":
				upload = v
			case "download":
				download = v
			case "total":
				total = v
			case "expire":
				expire = v
			}
		}
	}
	return
}

var hwidHeaders = []string{"HWID", "X-HWID", "X-Device-Id", "Device-Id"}

func setHWID(req *http.Request, hwid string) {
	if hwid == "" {
		return
	}
	for _, name := range hwidHeaders {
		req.Header.Set(name, hwid)
	}
}

// ErrNoNodes means the server answered but the body has no supported links (an error page, an expired
// subscription, an unsupported format). Callers must keep the nodes they already have.
var ErrNoNodes = errors.New("в ответе подписки нет поддерживаемых узлов")

func FetchAndParse(subURL string, subID string, subName string, userAgent string, hwid string) (*FetchResult, error) {
	ua := strings.TrimSpace(userAgent)
	if ua == "" {
		ua = "v2rayNG/1.8.5"
	}
	h := strings.TrimSpace(hwid)

	client := &http.Client{
		Timeout: 20 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return fmt.Errorf("stopped after 10 redirects")
			}
			req.Header.Set("User-Agent", ua)
			// The device ID is meant for the subscription server only: never pass it to another host or over a downgraded connection.
			origin := via[0].URL
			sameHost := strings.EqualFold(req.URL.Hostname(), origin.Hostname())
			downgraded := origin.Scheme == "https" && req.URL.Scheme != "https"
			if !sameHost || downgraded {
				for _, name := range hwidHeaders {
					req.Header.Del(name)
				}
			} else {
				setHWID(req, h)
			}
			return nil
		},
	}

	req, err := http.NewRequest("GET", subURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", ua)
	setHWID(req, h)

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("сервер подписки вернул HTTP %d", resp.StatusCode)
	}

	userinfoHdr := resp.Header.Get("Subscription-Userinfo")
	if userinfoHdr == "" {
		userinfoHdr = resp.Header.Get("subscription-userinfo")
	}
	hasUserInfo := strings.TrimSpace(userinfoHdr) != ""
	u, d, tot, exp := ParseUserInfo(userinfoHdr)

	bodyBytes, err := io.ReadAll(io.LimitReader(resp.Body, 16*1024*1024))
	if err != nil {
		return nil, err
	}

	content := strings.TrimPrefix(string(bodyBytes), "\uFEFF")
	// Try base64 decode
	trimmed := strings.TrimSpace(content)
	if decoded, err := decodeBase64Any(trimmed); err == nil {
		content = strings.TrimPrefix(string(decoded), "\uFEFF")
	}

	lines := strings.Split(content, "\n")
	var nodes []models.Node
	seen := make(map[string]struct{})

	for _, line := range lines {
		line = strings.TrimSpace(strings.TrimPrefix(line, "\uFEFF"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		node := ParseNodeLink(line)
		if node != nil {
			if _, dup := seen[node.ID]; dup {
				continue
			}
			seen[node.ID] = struct{}{}
			node.SubscriptionID = subID
			node.SubscriptionName = subName
			nodes = append(nodes, *node)
		}
	}

	if len(nodes) == 0 {
		if strings.Contains(content, "proxies:") {
			return nil, fmt.Errorf("%w: сервер прислал формат Clash, попробуйте другой User-Agent в настройках", ErrNoNodes)
		}
		return nil, ErrNoNodes
	}

	return &FetchResult{
		Nodes:       nodes,
		Upload:      u,
		Download:    d,
		Total:       tot,
		Expire:      exp,
		HasUserInfo: hasUserInfo,
	}, nil
}

func decodeBase64Any(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if b, err := base64.StdEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	if b, err := base64.RawStdEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	if b, err := base64.URLEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	return base64.RawURLEncoding.DecodeString(s)
}

func parseVMessLink(raw string) *models.Node {
	encoded := raw
	if len(encoded) >= len("vmess://") && strings.EqualFold(encoded[:len("vmess://")], "vmess://") {
		encoded = encoded[len("vmess://"):]
	}
	if idx := strings.Index(encoded, "#"); idx != -1 {
		encoded = encoded[:idx]
	}
	decoded, err := decodeBase64Any(encoded)
	if err != nil {
		return nil
	}

	var v struct {
		PS   string      `json:"ps"`
		Add  string      `json:"add"`
		Port interface{} `json:"port"`
		ID   string      `json:"id"`
		Scy  string      `json:"scy"`
		Net  string      `json:"net"`
		Type string      `json:"type"`
		Host string      `json:"host"`
		Path string      `json:"path"`
		TLS  string      `json:"tls"`
		SNI  string      `json:"sni"`
		ALPN string      `json:"alpn"`
		FP   string      `json:"fp"`
	}
	if err := json.Unmarshal(decoded, &v); err != nil || v.Add == "" || v.ID == "" {
		return nil
	}

	port := 443
	switch p := v.Port.(type) {
	case float64:
		port = int(p)
	case string:
		if parsed, err := strconv.Atoi(strings.TrimSpace(p)); err == nil && parsed > 0 {
			port = parsed
		}
	}
	if port <= 0 {
		port = 443
	}

	name := strings.TrimSpace(v.PS)
	if name == "" {
		name = fmt.Sprintf("%s:%d", v.Add, port)
	}

	hashInput := strings.Join([]string{"vmess", v.Add, strconv.Itoa(port), v.ID, v.Net, v.Path, v.Host, v.TLS, v.SNI}, "|")
	h := sha256.Sum256([]byte(hashInput))
	id := fmt.Sprintf("vmess_%s_%d_%s", v.Add, port, hex.EncodeToString(h[:4]))

	sec := strings.TrimSpace(v.Scy)
	if sec == "" {
		sec = "auto"
	}

	node := &models.Node{
		ID:            id,
		Name:          name,
		Protocol:      "vmess",
		ProtocolLabel: "VMess",
		Server:        strings.TrimSpace(v.Add),
		Port:          port,
		UUID:          strings.TrimSpace(v.ID),
		Encryption:    sec,
		Network:       strings.TrimSpace(v.Net),
		Host:          strings.TrimSpace(v.Host),
		Path:          strings.TrimSpace(v.Path),
		Security:      strings.TrimSpace(v.TLS),
		SNI:           strings.TrimSpace(v.SNI),
		Fingerprint:   strings.TrimSpace(v.FP),
	}
	if v.ALPN != "" {
		for _, a := range strings.Split(v.ALPN, ",") {
			if a = strings.TrimSpace(a); a != "" {
				node.ALPN = append(node.ALPN, a)
			}
		}
	}
	return node
}

// decodeLinkName decodes the part of a link after "#". A name with a stray "%" is kept as written.
func decodeLinkName(fragment string) string {
	name, err := url.PathUnescape(fragment)
	if err != nil {
		name = fragment
	}
	// Some panels write spaces as "+". Links that use %20 or plain spaces mean a literal plus.
	if err == nil && strings.Contains(fragment, "+") && !strings.Contains(fragment, "%20") && !strings.Contains(fragment, " ") {
		if s, qErr := url.QueryUnescape(fragment); qErr == nil {
			name = s
		}
	}
	return strings.TrimSpace(name)
}

var (
	linkHostPorts = regexp.MustCompile(`^([a-zA-Z0-9]+://(?:[^/?#]*@)?(?:\[[^\]]*\]|[^/?#:@]+)):([0-9][0-9,\-]*)((?:[/?].*)?)$`)
	portOrRange   = regexp.MustCompile(`^(\d{1,5})(?:[-:](\d{1,5}))?$`)
)

// parsePortList converts a Hysteria2 port list ("443,5000-6000") to sing-box ranges ("443:443", "5000:6000")
// and returns the first port as well.
func parsePortList(list string) (first int, ranges []string) {
	for _, item := range strings.Split(list, ",") {
		m := portOrRange.FindStringSubmatch(strings.TrimSpace(item))
		if m == nil {
			continue
		}
		from, _ := strconv.Atoi(m[1])
		to := from
		if m[2] != "" {
			to, _ = strconv.Atoi(m[2])
		}
		if from < 1 || to > 65535 || from > to {
			continue
		}
		if first == 0 {
			first = from
		}
		ranges = append(ranges, fmt.Sprintf("%d:%d", from, to))
	}
	return first, ranges
}

// supportedTransport reports whether the core has this VLESS/VMess/Trojan transport.
func supportedTransport(network string) bool {
	switch strings.ToLower(strings.TrimSpace(network)) {
	case "", "tcp", "raw", "ws", "grpc", "http", "h2", "quic", "httpupgrade", "xhttp", "splithttp":
		return true
	}
	return false // kcp and others exist only in Xray
}

func ParseNodeLink(raw string) *models.Node {
	node := parseNodeLink(strings.TrimSpace(raw))
	if node == nil || !supportedTransport(node.Network) {
		return nil
	}
	return node
}

func parseNodeLink(raw string) *models.Node {
	if strings.HasPrefix(strings.ToLower(raw), "vmess://") {
		return parseVMessLink(raw)
	}

	// The name is cut off first: url.Parse rejects the whole link when the name has a stray "%".
	rawWithoutFrag, fragment, _ := strings.Cut(raw, "#")

	// Hysteria2 allows several ports in the address, url.Parse does not.
	toParse := rawWithoutFrag
	var portRanges []string
	if m := linkHostPorts.FindStringSubmatch(rawWithoutFrag); m != nil && strings.ContainsAny(m[2], ",-") {
		var first int
		if first, portRanges = parsePortList(m[2]); first == 0 {
			return nil
		}
		toParse = fmt.Sprintf("%s:%d%s", m[1], first, m[3])
	}
	// WireGuard keys are base64, and a raw "/" would end the address part.
	if scheme, rest, ok := strings.Cut(toParse, "://"); ok && (strings.EqualFold(scheme, "wireguard") || strings.EqualFold(scheme, "warp")) {
		if at := strings.LastIndex(rest, "@"); at > 0 {
			toParse = scheme + "://" + strings.ReplaceAll(rest[:at], "/", "%2F") + rest[at:]
		}
	}

	// Go drops query values with a raw ";", but plugin=obfs-local;obfs=http is often written this way.
	if base, query, ok := strings.Cut(toParse, "?"); ok {
		toParse = base + "?" + strings.ReplaceAll(query, ";", "%3B")
	}

	u, err := url.Parse(toParse)
	if err != nil {
		return nil
	}

	scheme := strings.ToLower(u.Scheme)
	name := decodeLinkName(fragment)
	if name == "" {
		name = u.Host
	}

	port, _ := strconv.Atoi(u.Port())
	if port == 0 {
		port = 443
	}

	h := sha256.Sum256([]byte(rawWithoutFrag))
	id := fmt.Sprintf("%s_%s_%d_%s", scheme, u.Hostname(), port, hex.EncodeToString(h[:4]))

	node := &models.Node{
		ID:       id,
		Name:     name,
		Protocol: scheme,
		Server:   u.Hostname(),
		Port:     port,
	}

	q := u.Query()

	switch scheme {
	case "vless":
		if u.User == nil {
			return nil
		}
		node.UUID = u.User.Username()
		node.Flow = q.Get("flow")
		node.Security = q.Get("security")
		node.SNI = q.Get("sni")
		node.Fingerprint = q.Get("fp")
		node.PublicKey = q.Get("pbk")
		node.ShortID = q.Get("sid")
		node.SpiderX = q.Get("spx")
		node.Network = q.Get("type")
		node.Path = q.Get("path")
		node.Host = q.Get("host")
		node.ServiceName = q.Get("serviceName")
		node.Mode = q.Get("mode")
		node.Encryption = q.Get("encryption")
		node.Insecure = q.Get("insecure") == "1" || strings.EqualFold(q.Get("insecure"), "true") ||
			q.Get("allowInsecure") == "1" || strings.EqualFold(q.Get("allowInsecure"), "true")
		if alpnStr := q.Get("alpn"); alpnStr != "" {
			for _, p := range strings.Split(alpnStr, ",") {
				if p = strings.TrimSpace(p); p != "" {
					node.ALPN = append(node.ALPN, p)
				}
			}
		}

		if strings.EqualFold(node.Security, "reality") {
			node.ProtocolLabel = "VLESS Reality"
		} else {
			node.ProtocolLabel = "VLESS"
		}

	case "trojan":
		if u.User == nil {
			return nil
		}
		node.Password = u.User.Username()
		node.Security = q.Get("security")
		if node.Security == "" {
			node.Security = "tls"
		}
		node.SNI = q.Get("sni")
		node.Fingerprint = q.Get("fp")
		node.Network = q.Get("type")
		node.Path = q.Get("path")
		node.Host = q.Get("host")
		node.ServiceName = q.Get("serviceName")
		node.Insecure = q.Get("insecure") == "1" || strings.EqualFold(q.Get("insecure"), "true") ||
			q.Get("allowInsecure") == "1" || strings.EqualFold(q.Get("allowInsecure"), "true")
		if alpnStr := q.Get("alpn"); alpnStr != "" {
			for _, p := range strings.Split(alpnStr, ",") {
				if p = strings.TrimSpace(p); p != "" {
					node.ALPN = append(node.ALPN, p)
				}
			}
		}
		node.ProtocolLabel = "Trojan"

	case "hysteria2", "hy2":
		if u.User != nil {
			if pass, hasPass := u.User.Password(); hasPass {
				node.Password = u.User.Username() + ":" + pass
			} else {
				node.Password = u.User.Username()
			}
		}
		node.SNI = q.Get("sni")
		if len(portRanges) == 0 {
			_, portRanges = parsePortList(q.Get("mport"))
		}
		node.ServerPorts = portRanges
		node.Obfs = q.Get("obfs")
		node.ObfsPassword = q.Get("obfs-password")
		if node.ObfsPassword == "" {
			node.ObfsPassword = q.Get("obfs_password")
		}
		node.Insecure = q.Get("insecure") == "1" || strings.EqualFold(q.Get("insecure"), "true") ||
			q.Get("allowInsecure") == "1" || strings.EqualFold(q.Get("allowInsecure"), "true")
		if alpnStr := q.Get("alpn"); alpnStr != "" {
			parts := strings.Split(alpnStr, ",")
			var alpnList []string
			for _, p := range parts {
				p = strings.TrimSpace(p)
				if p != "" {
					alpnList = append(alpnList, p)
				}
			}
			if len(alpnList) > 0 {
				node.ALPN = alpnList
			}
		}
		node.ProtocolLabel = "Hysteria 2"

	case "ss":
		node.ProtocolLabel = "Shadowsocks"
		if plugin, opts, _ := strings.Cut(q.Get("plugin"), ";"); plugin != "" {
			if plugin == "simple-obfs" || plugin == "obfs" {
				plugin = "obfs-local"
			}
			if plugin != "obfs-local" && plugin != "v2ray-plugin" {
				return nil // the core has no other plugins, and without the plugin the server does not answer
			}
			node.Plugin, node.PluginOpts = plugin, opts
		}
		if u.User != nil {
			if pass, hasPass := u.User.Password(); hasPass {
				node.Encryption = u.User.Username()
				node.Password = pass
			} else {
				// SIP002: userinfo is base64(method:password)
				if decoded, err := decodeBase64Any(u.User.Username()); err == nil {
					if parts := strings.SplitN(string(decoded), ":", 2); len(parts) == 2 {
						node.Encryption = parts[0]
						node.Password = parts[1]
					}
				}
			}
		} else {
			// Legacy format: ss://BASE64(method:password@host:port)#name (base64 may contain '/')
			b64Part := rawWithoutFrag
			if len(b64Part) >= 5 && strings.EqualFold(b64Part[:5], "ss://") {
				b64Part = b64Part[5:]
			}
			if qIdx := strings.Index(b64Part, "?"); qIdx != -1 {
				b64Part = b64Part[:qIdx]
			}
			decoded, err := decodeBase64Any(b64Part)
			if err != nil {
				return nil
			}
			lu, err := url.Parse("ss://" + string(decoded))
			if err != nil || lu.Hostname() == "" {
				return nil
			}
			node.Server = lu.Hostname()
			if p, err := strconv.Atoi(lu.Port()); err == nil && p > 0 {
				node.Port = p
			}
			if name == u.Host || name == "" {
				node.Name = fmt.Sprintf("%s:%d", node.Server, node.Port)
			}
			if lu.User != nil {
				node.Encryption = lu.User.Username()
				node.Password, _ = lu.User.Password()
			}
			lh := sha256.Sum256([]byte(rawWithoutFrag))
			node.ID = fmt.Sprintf("ss_%s_%d_%s", node.Server, node.Port, hex.EncodeToString(lh[:4]))
		}

	case "tuic":
		if u.User == nil {
			return nil
		}
		node.UUID = u.User.Username()
		node.Password, _ = u.User.Password()
		node.SNI = q.Get("sni")
		node.Mode = q.Get("congestion_control")
		node.Insecure = q.Get("insecure") == "1" || strings.EqualFold(q.Get("insecure"), "true") ||
			q.Get("allow_insecure") == "1" || strings.EqualFold(q.Get("allow_insecure"), "true") ||
			q.Get("allowInsecure") == "1" || strings.EqualFold(q.Get("allowInsecure"), "true")
		if alpnStr := q.Get("alpn"); alpnStr != "" {
			for _, p := range strings.Split(alpnStr, ",") {
				if p = strings.TrimSpace(p); p != "" {
					node.ALPN = append(node.ALPN, p)
				}
			}
		}
		node.ProtocolLabel = "TUIC"

	case "warp", "wireguard":
		return parseWireGuardLink(node, u, q)

	default:
		return nil
	}

	if strings.TrimSpace(node.Server) == "" {
		return nil
	}

	return node
}

// parseWireGuardLink fills a node from wireguard://<private key>@<host>:<port>?publickey=...&address=...&reserved=...
func parseWireGuardLink(node *models.Node, u *url.URL, q url.Values) *models.Node {
	get := func(names ...string) string {
		for key, vals := range q {
			for _, name := range names {
				if strings.EqualFold(strings.ReplaceAll(key, "_", ""), name) && len(vals) > 0 && vals[0] != "" {
					return strings.TrimSpace(vals[0])
				}
			}
		}
		return ""
	}
	key := func(v string) string {
		v = strings.ReplaceAll(strings.TrimSpace(v), " ", "+") // an unescaped "+" is decoded as a space
		if b, err := decodeBase64Any(v); err != nil || len(b) != 32 {
			return ""
		} else {
			return base64.StdEncoding.EncodeToString(b)
		}
	}

	private := get("privatekey", "secretkey")
	if u.User != nil {
		private = u.User.String()
		if s, err := url.PathUnescape(private); err == nil {
			private = s
		}
	}
	node.PrivateKey = key(private)
	if node.PrivateKey == "" || node.Server == "" {
		return nil // without a key the connection is impossible
	}
	if u.Port() == "" {
		node.Port = 51820
	}
	node.Protocol = "wireguard"
	node.PeerPublicKey = key(get("publickey", "peerpublickey"))
	node.PresharedKey = key(get("presharedkey"))
	node.LocalAddress = warp.NormalizeAddresses(get("address", "ip", "localaddress"))
	node.Reserved = warp.ParseReserved(get("reserved"))
	if mtu, err := strconv.Atoi(get("mtu")); err == nil && mtu > 0 {
		node.MTU = mtu
	}

	isCloudflare := strings.HasPrefix(node.Server, "162.159.") || strings.HasPrefix(node.Server, "188.114.") ||
		strings.Contains(strings.ToLower(node.Server), "cloudflare")
	node.ProtocolLabel = "WireGuard"
	if isCloudflare {
		node.ProtocolLabel = "Cloudflare WARP"
	} else if node.PeerPublicKey == "" {
		return nil // the default public key belongs to Cloudflare only
	}
	return node
}
