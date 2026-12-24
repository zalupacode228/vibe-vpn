package pinger

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
	"vibe-go/pkg/models"
)

func isLocalHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	return ip.IsLoopback() || ip.IsPrivate()
}

func resolveIPv4OrHost(host string) string {
	if net.ParseIP(host) != nil {
		return host
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	ips, err := net.DefaultResolver.LookupIP(ctx, "ip", host)
	cancel()
	if err != nil || len(ips) == 0 {
		return host
	}
	for _, ip := range ips {
		if v4 := ip.To4(); v4 != nil {
			return v4.String()
		}
	}
	return ips[0].String()
}

// PingAddress performs a TCP handshake on a pre-resolved IP (excluding DNS time)
func PingAddress(host string, port int, timeout time.Duration) int {
	if host == "" || port <= 0 {
		return 0
	}
	target := resolveIPv4OrHost(host)
	addr := net.JoinHostPort(target, strconv.Itoa(port))
	start := time.Now()
	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return 0
	}
	defer conn.Close()
	return int(time.Since(start).Milliseconds())
}

// PingTLS performs a TLS handshake on a pre-resolved IP (cannot be faked locally by gVisor/TUN userspace TCP stacks)
func PingTLS(host string, port int, sni string, timeout time.Duration) int {
	if host == "" || port <= 0 {
		return 0
	}
	if sni == "" {
		sni = host
	}
	target := resolveIPv4OrHost(host)
	addr := net.JoinHostPort(target, strconv.Itoa(port))
	dialer := &net.Dialer{Timeout: timeout}
	start := time.Now()
	conn, err := tls.DialWithDialer(dialer, "tcp", addr, &tls.Config{
		ServerName:         sni,
		InsecureSkipVerify: true,
	})
	if err != nil {
		return 0
	}
	defer conn.Close()
	ms := int(time.Since(start).Milliseconds())
	if ms <= 0 {
		return 1
	}
	return ms
}

// PingNode determines the real network latency to a node.
func PingNode(node models.Node, timeout time.Duration) int {
	return PingNodeWithMode(node, timeout, false)
}

// PingNodeWithMode measures true network RTT:
// 1. ICMP Echo first (immune to gVisor/TUN local TCP SYN-ACK spoofing and DNS lookup jitter).
// 2. Real TLS handshake fallback if the server blocks ICMP.
// 3. Raw TCP fallback on pre-resolved IP (rejecting fake <=2ms local TUN SYN-ACKs on public hosts).
func PingNodeWithMode(node models.Node, timeout time.Duration, tunActive bool) int {
	if node.Server == "" {
		return 0
	}

	// 1. ICMP Echo: true IP-level RTT, unaffected by sing-box/gVisor or third-party TUN adapters
	if icmpPing := PingICMP(node.Server, timeout); icmpPing > 0 {
		return icmpPing
	}

	return pingNodeFallback(node, timeout, tunActive)
}

func pingNodeFallback(node models.Node, timeout time.Duration, tunActive bool) int {
	proto := strings.ToLower(node.Protocol)
	isUDP := proto == "hysteria2" || proto == "hy2" || proto == "hysteria" || proto == "wireguard" || proto == "warp" || proto == "masque" || proto == "tuic"

	// 2. If server drops ICMP, try real TLS handshake for TCP/TLS protocols
	if !isUDP && node.Port > 0 {
		if tlsPing := PingTLS(node.Server, node.Port, node.SNI, timeout); tlsPing > 0 {
			return tlsPing
		}
	}

	// 3. Last-resort TCP connect when TUN is inactive (ignoring fake <=2ms local SYN-ACKs on public hosts)
	if !tunActive && node.Port > 0 {
		if tcpPing := PingAddress(node.Server, node.Port, timeout); tcpPing > 2 || (tcpPing > 0 && isLocalHost(node.Server)) {
			return tcpPing
		}
	}

	return 0
}

// PingNodeDeep is an alias to PingNode for backward compatibility
func PingNodeDeep(node models.Node, timeout time.Duration) int {
	return PingNode(node, timeout)
}

// PingAll pings all nodes concurrently with protocol-aware verification
func PingAll(nodes []models.Node) map[string]int {
	return PingAllWithMode(nodes, false)
}

// PingAllWithMode pings all nodes concurrently, avoiding fake 1ms gVisor TCP SYN-ACKs
// and deduplicating ICMP probes per unique server host to prevent kernel ICMP rate-limiting.
func PingAllWithMode(nodes []models.Node, tunActive bool) map[string]int {
	results := make(map[string]int, len(nodes))
	if len(nodes) == 0 {
		return results
	}

	// 1. Probe each unique server host once via ICMP concurrently
	uniqueHosts := make(map[string]struct{})
	for _, n := range nodes {
		if h := strings.ToLower(strings.TrimSpace(n.Server)); h != "" {
			uniqueHosts[h] = struct{}{}
		}
	}

	icmpResults := make(map[string]int, len(uniqueHosts))
	var icmpMu sync.Mutex
	var icmpWG sync.WaitGroup
	sem := make(chan struct{}, 20)

	for host := range uniqueHosts {
		icmpWG.Add(1)
		go func(h string) {
			defer icmpWG.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			ms := PingICMP(h, 2000*time.Millisecond)
			icmpMu.Lock()
			icmpResults[h] = ms
			icmpMu.Unlock()
		}(host)
	}
	icmpWG.Wait()

	// 2. Assign ICMP results; only fall back to TLS/TCP for hosts that blocked ICMP
	var mu sync.Mutex
	var wg sync.WaitGroup

	for _, n := range nodes {
		hostKey := strings.ToLower(strings.TrimSpace(n.Server))
		if ms := icmpResults[hostKey]; ms > 0 {
			mu.Lock() // fallback goroutines started above write to the same map
			results[n.ID] = ms
			mu.Unlock()
			continue
		}
		wg.Add(1)
		go func(node models.Node) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			p := pingNodeFallback(node, 2000*time.Millisecond, tunActive)
			mu.Lock()
			results[node.ID] = p
			mu.Unlock()
		}(n)
	}

	wg.Wait()
	return results
}

// PingWeb measures true end-to-end HTTPS latency to verify active internet connectivity
func PingWeb(targetURL string, timeout time.Duration) (int, int, error) {
	if targetURL == "" {
		targetURL = "https://cp.cloudflare.com/generate_204"
	}

	client := &http.Client{
		Timeout: timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	start := time.Now()
	resp, err := client.Get(targetURL)
	if err != nil {
		// Fallback to Google 204 endpoint if Cloudflare fails
		if !strings.Contains(targetURL, "gstatic.com") {
			return PingWeb("https://www.gstatic.com/generate_204", timeout)
		}
		return 0, 0, err
	}
	defer resp.Body.Close()

	latency := int(time.Since(start).Milliseconds())
	return latency, resp.StatusCode, nil
}
