package singbox

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
	"vibe-go/pkg/models"
)

type Controller struct {
	mu            sync.Mutex
	corePath      string
	configPath    string
	cmd           *exec.Cmd
	exitCh        chan error
	logFile       *os.File
	httpClient    *http.Client
	onStateChange func()
	isRunning     bool
	status        string
	downSpeed     int64
	upSpeed       int64
	totalDown     int64
	totalUp       int64
	stopTraffic   chan struct{}
}

func NewController() *Controller {
	return &Controller{
		corePath:   resolveCorePath(),
		configPath: filepath.Join(os.Getenv("APPDATA"), "VPN", "config.json"),
		httpClient: &http.Client{Timeout: 3 * time.Second},
		status:     "Отключено",
	}
}

func (c *Controller) SetOnStateChange(fn func()) {
	c.mu.Lock()
	c.onStateChange = fn
	c.mu.Unlock()
}

// resolveCorePath is re-run in Start: NewController runs before startup() unpacks the embedded core.
func resolveCorePath() string {
	if exe, err := os.Executable(); err == nil {
		candidate := filepath.Join(filepath.Dir(exe), "assets", "core", "sing-box.exe")
		if _, err := os.Stat(candidate); err == nil {
			return candidate
		}
	}
	return filepath.Join(os.Getenv("APPDATA"), "VPN", "core", "sing-box.exe")
}

func (c *Controller) Start(configBytes []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.isRunning {
		_ = c.stopInternal()
	}

	// Terminate any previous or orphaned sing-box instances
	killCmd := exec.Command("taskkill", "/F", "/IM", "sing-box.exe")
	killCmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: 0x08000000}
	_ = killCmd.Run()
	time.Sleep(100 * time.Millisecond)

	// Ensure config directory exists and write config
	cfgDir := filepath.Dir(c.configPath)
	_ = os.MkdirAll(cfgDir, 0755)
	if err := os.WriteFile(c.configPath, configBytes, 0644); err != nil {
		return fmt.Errorf("failed to write config: %w", err)
	}

	// Verify sing-box binary exists
	c.corePath = resolveCorePath()
	if _, err := os.Stat(c.corePath); err != nil {
		return fmt.Errorf("sing-box binary not found at %s", c.corePath)
	}

	coreDir := filepath.Dir(c.corePath)
	logPath := filepath.Join(cfgDir, "core.log")
	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC|os.O_APPEND, 0666)
	if err != nil {
		logFile = nil
	}

	cmd := exec.Command(c.corePath, "run", "-c", c.configPath)
	cmd.Dir = coreDir
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CreationFlags: 0x08000000, // CREATE_NO_WINDOW
		HideWindow:    true,
	}
	if logFile != nil {
		cmd.Stdout = logFile
		cmd.Stderr = logFile
	}

	if err := cmd.Start(); err != nil {
		if logFile != nil {
			logFile.Close()
		}
		return fmt.Errorf("failed to start sing-box: %w", err)
	}

	// Monitor process exit via single Wait() channel
	exitChan := make(chan error, 1)
	go func() {
		exitChan <- cmd.Wait()
		close(exitChan)
	}()

	// Verification: wait 500ms to ensure process didn't exit immediately on error
	select {
	case waitErr := <-exitChan:
		if logFile != nil {
			logFile.Close()
		}
		errText := readLastLines(logPath, 15)
		return fmt.Errorf("sing-box crashed on startup (exit %v): %s", waitErr, errText)
	case <-time.After(500 * time.Millisecond):
		// Process is still running successfully
	}

	c.cmd = cmd
	c.exitCh = exitChan
	c.logFile = logFile
	c.isRunning = true
	c.status = "Подключено"
	c.downSpeed = 0
	c.upSpeed = 0
	c.totalDown = 0
	c.totalUp = 0

	// Watch for unexpected process termination during runtime
	go func() {
		<-exitChan
		c.mu.Lock()
		var notify func()
		if c.isRunning && c.cmd == cmd {
			if c.stopTraffic != nil {
				close(c.stopTraffic)
				c.stopTraffic = nil
			}
			if c.logFile != nil {
				c.logFile.Close()
				c.logFile = nil
			}
			c.cmd = nil
			c.exitCh = nil
			c.isRunning = false
			c.status = "Отключено"
			c.downSpeed = 0
			c.upSpeed = 0
			notify = c.onStateChange
		}
		c.mu.Unlock()
		if notify != nil {
			notify()
		}
	}()

	c.stopTraffic = make(chan struct{})
	go c.pollTraffic(c.stopTraffic)

	return nil
}

func (c *Controller) Stop() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.stopInternal()
}

func (c *Controller) stopInternal() error {
	if c.stopTraffic != nil {
		close(c.stopTraffic)
		c.stopTraffic = nil
	}
	if c.cmd != nil && c.cmd.Process != nil {
		// On Windows Signal(os.Interrupt) returns EWINDOWS; only wait if signal actually succeeded.
		if err := c.cmd.Process.Signal(os.Interrupt); err == nil && c.exitCh != nil {
			select {
			case <-c.exitCh:
			case <-time.After(1500 * time.Millisecond):
				_ = c.cmd.Process.Kill()
				<-c.exitCh
			}
		} else {
			_ = c.cmd.Process.Kill()
			if c.exitCh != nil {
				select {
				case <-c.exitCh:
				case <-time.After(500 * time.Millisecond):
				}
			}
		}
		c.cmd = nil
		c.exitCh = nil
	}
	if c.logFile != nil {
		c.logFile.Close()
		c.logFile = nil
	}

	killCmd := exec.Command("taskkill", "/F", "/IM", "sing-box.exe")
	killCmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: 0x08000000}
	_ = killCmd.Run()

	c.isRunning = false
	c.status = "Отключено"
	c.downSpeed = 0
	c.upSpeed = 0
	return nil
}

func (c *Controller) IsRunning() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.isRunning
}

func (c *Controller) GetStatus() (bool, string, int64, int64, int64, int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.isRunning, c.status, c.downSpeed, c.upSpeed, c.totalDown, c.totalUp
}

// MeasureProxyDelay queries sing-box Clash API to measure real HTTP 204 RTT through a specific outbound,
// ensuring accurate tunnel latency even when SplitMode is "whitelist".
func (c *Controller) MeasureProxyDelay(outboundTag string, timeout time.Duration) (int, error) {
	if outboundTag == "" {
		outboundTag = "proxy-out"
	}
	timeoutMs := int(timeout.Milliseconds())
	if timeoutMs <= 0 {
		timeoutMs = 4000
	}
	overallTimeout := time.Duration(timeoutMs)*time.Millisecond + 2500*time.Millisecond
	deadline := time.Now().Add(overallTimeout)
	ctx, cancel := context.WithDeadline(context.Background(), deadline)
	defer cancel()

	httpClient := &http.Client{}

	probeTargets := []string{
		"https://cp.cloudflare.com/generate_204",
		"https://www.gstatic.com/generate_204",
	}
	tags := []string{outboundTag}
	if outboundTag != "proxy-out" {
		tags = append(tags, "proxy-out")
	}

	var lastErr error
outer:
	for _, tag := range tags {
		for _, testURL := range probeTargets {
			rem := time.Until(deadline)
			if rem < 500*time.Millisecond {
				if lastErr == nil {
					lastErr = context.DeadlineExceeded
				}
				break outer
			}
			attemptMs := timeoutMs
			if attemptMs > 3000 {
				attemptMs = 3000
			}
			if remMs := int(rem.Milliseconds()); remMs < attemptMs {
				attemptMs = remMs
			}

			apiURL := fmt.Sprintf(
				"http://127.0.0.1:9090/proxies/%s/delay?url=%s&timeout=%d",
				url.PathEscape(tag),
				url.QueryEscape(testURL),
				attemptMs,
			)
			reqCtx, reqCancel := context.WithTimeout(ctx, time.Duration(attemptMs)*time.Millisecond+700*time.Millisecond)
			req, err := http.NewRequestWithContext(reqCtx, "GET", apiURL, nil)
			if err != nil {
				reqCancel()
				lastErr = err
				continue
			}
			req.Header.Set("Authorization", "Bearer "+ClashSecret)

			resp, err := httpClient.Do(req)
			if err != nil {
				reqCancel()
				lastErr = err
				continue
			}
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			reqCancel()

			if resp.StatusCode == http.StatusOK {
				var res struct {
					Delay int `json:"delay"`
				}
				if err := json.Unmarshal(body, &res); err == nil && res.Delay > 0 {
					return res.Delay, nil
				}
			}
			var errResp struct {
				Message string `json:"message"`
			}
			_ = json.Unmarshal(body, &errResp)
			if errResp.Message != "" {
				lastErr = fmt.Errorf("%s", errResp.Message)
			} else {
				lastErr = fmt.Errorf("HTTP %d", resp.StatusCode)
			}
			if resp.StatusCode == http.StatusNotFound {
				break
			}
		}
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("delay check failed")
	}
	return 0, lastErr
}

func (c *Controller) pollTraffic(stop chan struct{}) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		<-stop
		cancel()
	}()

	// Dedicated streaming client without short per-request timeout; cancelled via ctx on Stop.
	streamClient := &http.Client{}

	for {
		if ctx.Err() != nil {
			return
		}
		req, err := http.NewRequestWithContext(ctx, "GET", "http://127.0.0.1:9090/traffic", nil)
		if err != nil {
			return
		}
		req.Header.Set("Authorization", "Bearer "+ClashSecret)
		resp, err := streamClient.Do(req)
		if err != nil {
			select {
			case <-stop:
				return
			case <-time.After(1 * time.Second):
				continue
			}
		}

		dec := json.NewDecoder(resp.Body)
		for {
			var t struct {
				Up   int64 `json:"up"`
				Down int64 `json:"down"`
			}
			if err := dec.Decode(&t); err != nil {
				break
			}
			select {
			case <-stop:
				resp.Body.Close()
				return
			default:
			}
			c.mu.Lock()
			if c.isRunning {
				c.downSpeed = t.Down
				c.upSpeed = t.Up
				c.totalDown += t.Down
				c.totalUp += t.Up
			}
			c.mu.Unlock()
		}
		resp.Body.Close()

		select {
		case <-stop:
			return
		case <-time.After(500 * time.Millisecond):
		}
	}
}

func formatBytesPretty(b int64) string {
	if b < 1024 {
		return fmt.Sprintf("%d B", b)
	}
	kb := float64(b) / 1024.0
	if kb < 1024.0 {
		return fmt.Sprintf("%.1f KB", kb)
	}
	mb := kb / 1024.0
	if mb < 1024.0 {
		return fmt.Sprintf("%.1f MB", mb)
	}
	gb := mb / 1024.0
	return fmt.Sprintf("%.2f GB", gb)
}

func (c *Controller) GetConnections() ([]models.ConnectionGroup, error) {
	if !c.IsRunning() {
		return []models.ConnectionGroup{}, nil
	}
	client := c.httpClient
	if client == nil {
		client = &http.Client{Timeout: 2 * time.Second}
	}
	req, err := http.NewRequest("GET", "http://127.0.0.1:9090/connections", nil)
	if err != nil {
		return []models.ConnectionGroup{}, err
	}
	req.Header.Set("Authorization", "Bearer "+ClashSecret)
	resp, err := client.Do(req)
	if err != nil {
		return []models.ConnectionGroup{}, err
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(resp.Body)
	var data struct {
		Connections []struct {
			ID       string `json:"id"`
			Metadata struct {
				Process         string `json:"process"`
				ProcessPath     string `json:"processPath"`
				Host            string `json:"host"`
				DestinationIP   string `json:"destinationIP"`
				DestinationPort string `json:"destinationPort"`
				SourceIP        string `json:"sourceIP"`
				Network         string `json:"network"`
				Type            string `json:"type"`
			} `json:"metadata"`
			Rule     string   `json:"rule"`
			Chains   []string `json:"chains"`
			Upload   int64    `json:"upload"`
			Download int64    `json:"download"`
		} `json:"connections"`
	}
	if err := json.Unmarshal(body, &data); err != nil {
		return []models.ConnectionGroup{}, err
	}

	type groupAgg struct {
		process  string
		count    int
		down     int64
		up       int64
		children []models.ConnectionItem
	}

	groupsMap := make(map[string]*groupAgg)
	for _, conn := range data.Connections {
		proc := conn.Metadata.Process
		if proc == "" && conn.Metadata.ProcessPath != "" {
			cleanPath := strings.ReplaceAll(conn.Metadata.ProcessPath, "/", "\\")
			proc = filepath.Base(cleanPath)
		}
		if proc == "" && conn.Metadata.SourceIP != "" {
			proc = conn.Metadata.SourceIP
		}
		if proc == "" {
			proc = "Системный трафик"
		}

		group, exists := groupsMap[proc]
		if !exists {
			group = &groupAgg{
				process:  proc,
				count:    0,
				children: []models.ConnectionItem{},
			}
			groupsMap[proc] = group
		}
		group.count++
		group.down += conn.Download
		group.up += conn.Upload

		dest := conn.Metadata.Host
		if dest == "" {
			dest = conn.Metadata.DestinationIP
		}
		if dest == "" {
			dest = "direct"
		}
		if conn.Metadata.DestinationPort != "" {
			dest = fmt.Sprintf("%s:%s", dest, conn.Metadata.DestinationPort)
		}

		rule := conn.Rule
		if rule == "" && len(conn.Chains) > 0 {
			rule = conn.Chains[len(conn.Chains)-1]
		}
		if rule == "" {
			rule = "proxy"
		}

		group.children = append(group.children, models.ConnectionItem{
			ID:          conn.ID,
			Destination: dest,
			Rule:        rule,
			DownSpeed:   formatBytesPretty(conn.Download),
			UpSpeed:     formatBytesPretty(conn.Upload),
		})
	}

	var sortedGroups []*groupAgg
	for _, g := range groupsMap {
		sortedGroups = append(sortedGroups, g)
	}
	sort.Slice(sortedGroups, func(i, j int) bool {
		ti := sortedGroups[i].down + sortedGroups[i].up
		tj := sortedGroups[j].down + sortedGroups[j].up
		if ti != tj {
			return ti > tj
		}
		return strings.ToLower(sortedGroups[i].process) < strings.ToLower(sortedGroups[j].process)
	})

	var result []models.ConnectionGroup
	for _, g := range sortedGroups {
		result = append(result, models.ConnectionGroup{
			Process:   g.process,
			Count:     g.count,
			DownSpeed: formatBytesPretty(g.down),
			UpSpeed:   formatBytesPretty(g.up),
			Children:  g.children,
		})
	}
	return result, nil
}

func (c *Controller) GetLogs(maxLines int) string {
	if maxLines <= 0 {
		maxLines = 250
	}
	cfgDir := filepath.Dir(c.configPath)
	logPath := filepath.Join(cfgDir, "core.log")
	return readLastLines(logPath, maxLines)
}

func (c *Controller) ClearLogs() error {
	cfgDir := filepath.Dir(c.configPath)
	logPath := filepath.Join(cfgDir, "core.log")
	f, err := os.OpenFile(logPath, os.O_WRONLY|os.O_TRUNC, 0644)
	if err != nil {
		return nil
	}
	f.Close()
	return nil
}

var ansiRegex = regexp.MustCompile(`\x1b(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])|\x1b0?\[[0-9;]*[a-zA-Z]?`)

func isNoiseLogLine(line string) bool {
	// Windows local DNS probe & malformed packet noise
	if strings.Contains(line, "router: process DNS packet: unpack request") ||
		strings.Contains(line, "dns: bad question") ||
		strings.Contains(line, "dns: overflow unpacking") ||
		strings.Contains(line, "dns: bad rdata") {
		return true
	}

	// Security path permission notice when running elevated from AppData
	if strings.Contains(line, "lxd: running elevated from") ||
		strings.Contains(line, "must not be writable by a non-administrative principal") ||
		strings.Contains(line, "starting anyway; the service would refuse this binary") ||
		strings.Contains(line, "sing-box lxd --service=install") {
		return true
	}

	// High-frequency per-packet routing traces (games, background Windows telemetry, torrents)
	if strings.Contains(line, "router: found process path:") ||
		strings.Contains(line, "inbound packet connection") ||
		strings.Contains(line, "inbound DNS packet") ||
		strings.Contains(line, "outbound packet connection") ||
		strings.Contains(line, "inbound/tun[tun-in]: inbound connection") ||
		strings.Contains(line, "outbound/direct[direct]: outbound connection") {
		return true
	}

	return false
}

func readLastLines(filePath string, n int) string {
	f, err := os.Open(filePath)
	if err != nil {
		return ""
	}
	defer f.Close()

	stat, err := f.Stat()
	if err != nil {
		return ""
	}

	var scanner *bufio.Scanner
	const maxReadBytes = 256 * 1024
	if stat.Size() > maxReadBytes {
		if _, err := f.Seek(stat.Size()-maxReadBytes, io.SeekStart); err == nil {
			r := bufio.NewReader(f)
			_, _ = r.ReadString('\n')
			scanner = bufio.NewScanner(r)
		} else {
			scanner = bufio.NewScanner(f)
		}
	} else {
		scanner = bufio.NewScanner(f)
	}

	var lines []string
	buf := make([]byte, 64*1024)
	scanner.Buffer(buf, 1024*1024)
	for scanner.Scan() {
		raw := scanner.Text()
		clean := ansiRegex.ReplaceAllString(raw, "")
		clean = strings.TrimSpace(clean)
		if clean == "" || isNoiseLogLine(clean) {
			continue
		}
		lines = append(lines, clean)
		if len(lines) > n {
			lines = lines[1:]
		}
	}
	var sb strings.Builder
	for _, l := range lines {
		sb.WriteString(l)
		sb.WriteByte('\n')
	}
	return sb.String()
}
