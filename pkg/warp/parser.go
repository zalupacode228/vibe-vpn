package warp

import (
	"bufio"
	"encoding/base64"
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
	"time"
	"vibe-go/pkg/models"
)

var awgRange = regexp.MustCompile(`^\d{1,10}\s*-\s*\d{1,10}$`)

// NormalizeAddresses cleans a comma-separated address list and adds the missing /32 or /128 masks.
func NormalizeAddresses(list string) string {
	var out []string
	for _, addr := range strings.Split(list, ",") {
		addr = strings.TrimSpace(addr)
		if ip := net.ParseIP(addr); ip != nil {
			if ip4 := ip.To4(); ip4 != nil {
				addr = ip4.String() + "/32"
			} else {
				addr = ip.String() + "/128"
			}
		}
		if addr != "" {
			out = append(out, addr)
		}
	}
	return strings.Join(out, ", ")
}

// ParseWireguardConf parses a standard WireGuard or AmneziaWG (AWG) configuration file (.conf).
func ParseWireguardConf(content string, fileName string) (*models.Node, error) {
	// Notepad and some panels put a BOM at the start, which hid the [Interface] line.
	content = strings.TrimPrefix(content, "\uFEFF")
	scanner := bufio.NewScanner(strings.NewReader(content))
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024) // I1-I5 packets can be long
	var section string

	var privateKey string
	var addresses []string
	var mtu int

	// AWG parameters
	awgMap := map[string]interface{}{}
	awgInt := func(key string) int { n, _ := awgMap[key].(int); return n }

	// Peer parameters
	var peerPublicKey string
	var presharedKey string
	var endpoint string
	var allowedIPs []string
	var reserved []int
	var hasReserved bool

	lineNum := 0
	for scanner.Scan() {
		lineNum++
		rawLine := scanner.Text()
		line := strings.TrimSpace(rawLine)

		// Check for comment-based Reserved/ClientID before stripping
		if strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			commentContent := strings.TrimSpace(strings.TrimLeft(line, "#; "))
			lowerComment := strings.ToLower(commentContent)
			if strings.HasPrefix(lowerComment, "reserved") || strings.HasPrefix(lowerComment, "clientid") || strings.HasPrefix(lowerComment, "client_id") {
				parts := strings.SplitN(commentContent, "=", 2)
				if len(parts) == 2 && !hasReserved {
					if res := ParseReserved(parts[1]); len(res) >= 3 {
						reserved = res
						hasReserved = true
					}
				}
			}
			continue
		}

		if line == "" {
			continue
		}

		// Section headers
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.ToLower(strings.Trim(line, "[] \t"))
			continue
		}

		// Key-Value parsing
		parts := strings.SplitN(line, "=", 2)
		if len(parts) != 2 {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(parts[0]))
		val := strings.TrimSpace(parts[1])

		// Strip trailing inline comments (# or ;) if present
		for _, sep := range []string{" #", "\t#", " ;", "\t;"} {
			if commentIdx := strings.Index(val, sep); commentIdx != -1 {
				val = strings.TrimSpace(val[:commentIdx])
			}
		}

		switch section {
		case "interface":
			switch key {
			case "privatekey", "private_key":
				privateKey = val
			case "address":
				if norm := NormalizeAddresses(val); norm != "" {
					addresses = append(addresses, norm)
				}
			case "mtu":
				if n, err := strconv.Atoi(val); err == nil {
					mtu = n
				}
			// AmneziaWG obfuscation parameters
			case "jc", "jmin", "jmax", "s1", "s2", "s3", "s4":
				if n, err := strconv.Atoi(val); err == nil && n != 0 {
					awgMap[key] = n
				}
			case "h1", "h2", "h3", "h4":
				// AmneziaWG 2.0 allows a range ("100-200") here
				if n, err := strconv.ParseUint(val, 10, 32); err == nil {
					if n != 0 {
						awgMap[key] = int(n)
					}
				} else if awgRange.MatchString(val) {
					awgMap[key] = strings.ReplaceAll(val, " ", "")
				} else {
					return nil, fmt.Errorf("некорректное значение %s: %q", strings.ToUpper(key), val)
				}
			case "i1", "i2", "i3", "i4", "i5":
				if val != "" {
					awgMap[key] = val
				}
			}

		case "peer":
			switch key {
			case "publickey", "public_key":
				if peerPublicKey == "" {
					peerPublicKey = val
				}
			case "presharedkey", "pre_shared_key":
				if presharedKey == "" {
					presharedKey = val
				}
			case "endpoint":
				if endpoint == "" {
					endpoint = val
				}
			case "allowedips", "allowed_ips":
				for _, ip := range strings.Split(val, ",") {
					ip = strings.TrimSpace(ip)
					if ip != "" {
						allowedIPs = append(allowedIPs, ip)
					}
				}
			case "reserved", "clientid", "client_id":
				if !hasReserved {
					if res := ParseReserved(val); len(res) >= 3 {
						reserved = res
						hasReserved = true
					}
				}
			}
		}
	}

	if privateKey == "" {
		return nil, fmt.Errorf("в конфигурации не найден PrivateKey в секции [Interface]")
	}
	if peerPublicKey == "" {
		return nil, fmt.Errorf("в конфигурации не найден PublicKey в секции [Peer]")
	}

	hasAWG := len(awgMap) > 0
	i1, _ := awgMap["i1"].(string)

	// Parse Endpoint into host and port
	serverHost := "162.159.192.1"
	serverPort := 2408
	if hasAWG {
		serverPort = 500
	}

	if endpoint != "" {
		host, portStr, err := net.SplitHostPort(endpoint)
		if err == nil {
			serverHost = host
			if p, err := strconv.Atoi(portStr); err == nil && p > 0 {
				serverPort = p
			}
		} else {
			// Might be missing port
			serverHost = strings.Trim(endpoint, "[]")
		}
	}

	localAddrStr := "172.16.0.2/32"
	if len(addresses) > 0 {
		localAddrStr = strings.Join(addresses, ", ")
	}

	isCloudflare := strings.Contains(strings.ToLower(serverHost), "cloudflare") ||
		strings.HasPrefix(serverHost, "162.159.") ||
		strings.HasPrefix(serverHost, "188.114.") ||
		peerPublicKey == "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=" ||
		hasReserved

	protoLabel := "WireGuard"
	if isCloudflare {
		if hasAWG {
			protoLabel = "Cloudflare WARP (AWG)"
		} else {
			protoLabel = "Cloudflare WARP"
		}
	} else if hasAWG {
		protoLabel = "AmneziaWG"
	}

	// Determine node name
	nodeName := strings.TrimSpace(fileName)
	if nodeName != "" {
		nodeName = strings.TrimSuffix(nodeName, ".conf")
		nodeName = strings.TrimSuffix(nodeName, ".wireguard")
		nodeName = strings.TrimSuffix(nodeName, ".txt")
	}
	if nodeName == "" {
		nodeName = protoLabel
	}

	if !hasAWG {
		awgMap = nil
	}

	node := &models.Node{
		ID:               fmt.Sprintf("node_wg_%d", time.Now().UnixMilli()),
		Name:             nodeName,
		Protocol:         "wireguard",
		ProtocolLabel:    protoLabel,
		Server:           serverHost,
		Port:             serverPort,
		PrivateKey:       privateKey,
		PeerPublicKey:    peerPublicKey,
		PresharedKey:     presharedKey,
		LocalAddress:     localAddrStr,
		SubscriptionName: "Custom WARP / WireGuard",
		Ping:             0,
		AWG:              awgMap,
		JC:               awgInt("jc"),
		Jmin:             awgInt("jmin"),
		Jmax:             awgInt("jmax"),
		S1:               awgInt("s1"),
		S2:               awgInt("s2"),
		S3:               awgInt("s3"),
		S4:               awgInt("s4"),
		H1:               awgInt("h1"),
		H2:               awgInt("h2"),
		H3:               awgInt("h3"),
		H4:               awgInt("h4"),
		I1:               i1,
	}

	if hasReserved {
		node.Reserved = reserved
	}
	node.MTU = mtu

	return node, nil
}

// ParseReserved parses various Reserved/ClientID formats:
// 1) "1, 2, 3" or "1,2,3"
// 2) "[1, 2, 3]"
// 3) Base64 encoded string e.g. "AQID"
func ParseReserved(val string) []int {
	val = strings.TrimSpace(val)
	val = strings.Trim(val, "[]\"'")

	// Check if comma-separated integers
	if strings.Contains(val, ",") {
		parts := strings.Split(val, ",")
		var res []int
		for _, p := range parts {
			p = strings.TrimSpace(p)
			if n, err := strconv.Atoi(p); err == nil {
				res = append(res, n)
			}
		}
		if len(res) >= 3 {
			return res[:3]
		}
	}

	// Try base64 decoding (standard, raw, or URL-safe)
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	} {
		if dec, err := enc.DecodeString(val); err == nil && len(dec) >= 3 {
			return []int{int(dec[0]), int(dec[1]), int(dec[2])}
		}
	}

	// Try 3 space-separated numbers
	fields := strings.Fields(val)
	if len(fields) >= 3 {
		var res []int
		for _, f := range fields {
			if n, err := strconv.Atoi(f); err == nil {
				res = append(res, n)
			}
		}
		if len(res) >= 3 {
			return res[:3]
		}
	}

	return nil
}
