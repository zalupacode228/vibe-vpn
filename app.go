package main

import (
	"context"
	"embed"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"github.com/google/uuid"
	"github.com/wailsapp/wails/v2/pkg/runtime"

	"vibe-go/pkg/autostart"
	"vibe-go/pkg/models"
	"vibe-go/pkg/pinger"
	"vibe-go/pkg/procmon"
	"vibe-go/pkg/singbox"
	"vibe-go/pkg/storage"
	"vibe-go/pkg/subs"
	"vibe-go/pkg/tray"
	"vibe-go/pkg/warp"
)

const AppVersion = "v1.1.6"

//go:embed assets/core/sing-box.exe assets/core/wintun.dll
var embeddedCore embed.FS

type App struct {
	ctx          context.Context
	storage      *storage.Storage
	controller   *singbox.Controller
	builder      *singbox.ConfigBuilder
	tray         *tray.Tray
	activeNodeID string
	mu           sync.RWMutex
	vpnMu        sync.Mutex
}

func findNodeByID(nodes []models.Node, id string) *models.Node {
	if len(nodes) == 0 {
		return nil
	}
	for i := range nodes {
		if nodes[i].ID == id {
			return &nodes[i]
		}
	}
	if id != "" {
		for i := range nodes {
			if strings.HasPrefix(nodes[i].ID, id) || strings.HasPrefix(id, nodes[i].ID) {
				return &nodes[i]
			}
		}
	}
	return nil
}

func NewApp() *App {
	s := storage.NewStorage()
	settings := s.LoadSettings()
	activeID := settings.ActiveNodeID

	nodes := s.LoadNodes()
	if n := findNodeByID(nodes, activeID); n != nil {
		activeID = n.ID
	} else if len(nodes) > 0 {
		activeID = nodes[0].ID
	}

	app := &App{
		storage:      s,
		controller:   singbox.NewController(),
		builder:      singbox.NewConfigBuilder(),
		activeNodeID: activeID,
	}
	app.unpackEmbeddedCore()
	return app
}

func (a *App) startup(ctx context.Context) {
	a.ctx = ctx
	a.unpackEmbeddedCore()
	settings := a.storage.LoadSettings()
	if settings.AutoStart {
		_ = autostart.Enable()
	}
	t, err := tray.InitTray("VPN — отключено", func() {
		if a.ctx != nil {
			runtime.WindowShow(a.ctx)
			runtime.WindowUnminimise(a.ctx)
			runtime.WindowSetAlwaysOnTop(a.ctx, true)
			runtime.WindowSetAlwaysOnTop(a.ctx, false)
		}
	}, func() {
		_, _, _ = a.ToggleVPN(!a.controller.IsRunning())
	}, a.controller.IsRunning, func() {
		if a.ctx != nil {
			runtime.Quit(a.ctx)
		}
	})
	if err == nil {
		a.tray = t
	}
	go a.startSubscriptionAutoUpdater()
}

func (a *App) unpackEmbeddedCore() {
	appData := a.storage.GetAppDir()
	coreDir := filepath.Join(appData, "core")
	_ = os.MkdirAll(coreDir, 0755)

	versionFile := filepath.Join(coreDir, ".core_version")
	verBytes, _ := os.ReadFile(versionFile)
	versionMismatch := strings.TrimSpace(string(verBytes)) != AppVersion

	unpackIfChanged := func(srcPath, dstPath string, perm os.FileMode) {
		f, err := embeddedCore.Open(srcPath)
		if err != nil {
			return
		}
		srcInfo, err := f.Stat()
		f.Close()
		if err != nil {
			return
		}

		if !versionMismatch {
			if dstInfo, err := os.Stat(dstPath); err == nil && dstInfo.Size() == srcInfo.Size() && dstInfo.Size() > 0 {
				return
			}
		}

		if data, err := embeddedCore.ReadFile(srcPath); err == nil {
			_ = os.WriteFile(dstPath, data, perm)
		}
	}

	unpackIfChanged("assets/core/sing-box.exe", filepath.Join(coreDir, "sing-box.exe"), 0755)
	unpackIfChanged("assets/core/wintun.dll", filepath.Join(coreDir, "wintun.dll"), 0644)
	if versionMismatch {
		_ = os.WriteFile(versionFile, []byte(AppVersion), 0644)
	}
}

func (a *App) domReady(ctx context.Context) {
	// Trim startup peaks after WebView2 finishes initial script compilation and asset loading
	go func() {
		time.Sleep(3 * time.Second)
		procmon.TrimMemory()
	}()
}

func (a *App) shutdown(ctx context.Context) {
	if a.tray != nil {
		a.tray.Close()
	}
	if a.controller != nil {
		_ = a.controller.Stop()
	}
}

// Window Controls
func (a *App) WindowMin() {
	if a.ctx != nil {
		runtime.WindowMinimise(a.ctx)
		go func() {
			time.Sleep(350 * time.Millisecond)
			procmon.TrimMemory()
		}()
	}
}

func (a *App) WindowToggleMax() {
	if a.ctx != nil {
		runtime.WindowToggleMaximise(a.ctx)
	}
}

func (a *App) WindowClose() {
	if a.ctx == nil {
		return
	}
	settings := a.storage.LoadSettings()
	if settings.MinimizeToTray {
		runtime.WindowHide(a.ctx)
		go func() {
			time.Sleep(300 * time.Millisecond)
			procmon.TrimMemory()
		}()
	} else {
		runtime.Quit(a.ctx)
	}
}

func (a *App) SelectExeFile() (string, error) {
	if a.ctx == nil {
		return "", fmt.Errorf("context not initialized")
	}
	return runtime.OpenFileDialog(a.ctx, runtime.OpenDialogOptions{
		Title: "Выберите исполняемый файл приложения",
		Filters: []runtime.FileFilter{
			{
				DisplayName: "Исполняемые файлы (*.exe)",
				Pattern:     "*.exe",
			},
		},
	})
}

// Settings
func (a *App) GetSettings() models.Settings {
	s := a.storage.LoadSettings()
	a.mu.RLock()
	s.ActiveNodeID = a.activeNodeID
	a.mu.RUnlock()
	if autostart.IsEnabled() {
		s.AutoStart = true
	}
	return s
}

func (a *App) SaveSettings(settings models.Settings) error {
	a.mu.Lock()
	if settings.ActiveNodeID != "" {
		a.activeNodeID = settings.ActiveNodeID
	} else {
		settings.ActiveNodeID = a.activeNodeID
	}
	a.mu.Unlock()

	oldSettings := a.storage.LoadSettings()
	if oldSettings.AutoStart != settings.AutoStart {
		_ = autostart.Sync(settings.AutoStart)
	}

	return a.storage.SaveSettings(settings)
}

func (a *App) GetSystemLanguage() string {
	kernel32 := syscall.NewLazyDLL("kernel32.dll")
	proc := kernel32.NewProc("GetUserDefaultLocaleName")
	buf := make([]uint16, 85)
	r, _, _ := proc.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	if r > 0 {
		locale := syscall.UTF16ToString(buf)
		lower := strings.ToLower(locale)
		if strings.HasPrefix(lower, "ru") || strings.HasPrefix(lower, "be") || strings.HasPrefix(lower, "uk") || strings.HasPrefix(lower, "kk") {
			return "ru"
		}
	}
	return "en"
}

// Nodes
func (a *App) GetNodes() []models.Node {
	return a.storage.LoadNodes()
}

func (a *App) SaveNodes(nodes []models.Node) error {
	return a.storage.SaveNodes(nodes)
}

func (a *App) GetActiveNodeID() string {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.activeNodeID
}

func (a *App) SetActiveNodeID(id string) error {
	a.mu.Lock()
	a.activeNodeID = id
	a.mu.Unlock()

	s := a.storage.LoadSettings()
	s.ActiveNodeID = id
	if err := a.storage.SaveSettings(s); err != nil {
		return err
	}

	// If VPN is currently connected, hot-switch node on the fly!
	if a.controller.IsRunning() {
		_, _, err := a.ToggleVPN(true)
		return err
	}

	return nil
}

func (a *App) AddManualNode(link string) (*models.Node, error) {
	link = strings.TrimSpace(link)
	if link == "" {
		return nil, fmt.Errorf("пустая ссылка")
	}
	node := subs.ParseNodeLink(link)
	if node == nil {
		return nil, fmt.Errorf("не удалось разобрать ссылку узла")
	}

	nodes := a.storage.LoadNodes()
	// Check if already exists
	for _, n := range nodes {
		if n.ID == node.ID || (n.Server == node.Server && n.Port == node.Port) {
			return &n, nil
		}
	}
	nodes = append(nodes, *node)
	if err := a.storage.SaveNodes(nodes); err != nil {
		return nil, err
	}
	return node, nil
}

type FileResult struct {
	Content  string `json:"content"`
	FileName string `json:"file_name"`
}

func (a *App) GenerateWarp(mode string) (*models.Node, error) {
	node, err := warp.GenerateWarp(mode)
	if err != nil {
		return nil, err
	}

	nodes := a.storage.LoadNodes()
	// Place generated node at the top
	nodes = append([]models.Node{*node}, nodes...)
	if err := a.storage.SaveNodes(nodes); err != nil {
		return nil, err
	}

	_ = a.SetActiveNodeID(node.ID)
	return node, nil
}

func (a *App) SelectWarpConfigFile() (*FileResult, error) {
	if a.ctx == nil {
		return nil, fmt.Errorf("context not initialized")
	}
	path, err := runtime.OpenFileDialog(a.ctx, runtime.OpenDialogOptions{
		Title: "Выберите файл конфигурации WARP / WireGuard (.conf)",
		Filters: []runtime.FileFilter{
			{
				DisplayName: "WireGuard & AmneziaWG Config (*.conf, *.wireguard, *.txt)",
				Pattern:     "*.conf;*.wireguard;*.txt",
			},
			{
				DisplayName: "Все файлы (*.*)",
				Pattern:     "*.*",
			},
		},
	})
	if err != nil || path == "" {
		return nil, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("не удалось прочитать файл: %w", err)
	}
	return &FileResult{
		Content:  string(data),
		FileName: filepath.Base(path),
	}, nil
}

func (a *App) ImportWarpConfig(content string, customName string) (*models.Node, error) {
	node, err := warp.ParseWireguardConf(content, customName)
	if err != nil {
		return nil, err
	}

	nodes := a.storage.LoadNodes()
	// Place imported node at the top
	nodes = append([]models.Node{*node}, nodes...)
	if err := a.storage.SaveNodes(nodes); err != nil {
		return nil, err
	}

	_ = a.SetActiveNodeID(node.ID)
	return node, nil
}

func (a *App) GetCoreLogs(maxLines int) string {
	return a.controller.GetLogs(maxLines)
}

func (a *App) ClearCoreLogs() error {
	return a.controller.ClearLogs()
}

func (a *App) DeleteNode(id string) error {
	nodes := a.storage.LoadNodes()
	updated := make([]models.Node, 0)
	for _, n := range nodes {
		if n.ID != id {
			updated = append(updated, n)
		}
	}

	a.mu.Lock()
	if a.activeNodeID == id {
		if len(updated) > 0 {
			a.activeNodeID = updated[0].ID
		} else {
			a.activeNodeID = ""
		}
		s := a.storage.LoadSettings()
		s.ActiveNodeID = a.activeNodeID
		_ = a.storage.SaveSettings(s)
	}
	a.mu.Unlock()

	if len(updated) == 0 && a.controller.IsRunning() {
		_ = a.controller.Stop()
	}

	return a.storage.SaveNodes(updated)
}

func (a *App) PingAllNodes() map[string]int {
	nodes := a.storage.LoadNodes()
	res := pinger.PingAll(nodes)

	// Update cached ping
	for i := range nodes {
		if p, ok := res[nodes[i].ID]; ok {
			nodes[i].Ping = p
		}
	}
	_ = a.storage.SaveNodes(nodes)
	return res
}

func (a *App) PingNode(id string) int {
	nodes := a.storage.LoadNodes()
	for i, n := range nodes {
		if n.ID == id {
			p := pinger.PingAddress(n.Server, n.Port, 3*time.Second)
			nodes[i].Ping = p
			_ = a.storage.SaveNodes(nodes)
			return p
		}
	}
	return 0
}

// Subscriptions
func (a *App) GetSubscriptions() []models.Subscription {
	return a.storage.LoadSubscriptions()
}

func (a *App) AddSubscription(name string, url string) ([]models.Node, error) {
	name = strings.TrimSpace(name)
	url = strings.TrimSpace(url)
	if name == "" || url == "" {
		return nil, fmt.Errorf("имя и ссылка не могут быть пустыми")
	}

	subID := fmt.Sprintf("sub_%d", time.Now().Unix())
	settings := a.storage.LoadSettings()
	fetchRes, err := subs.FetchAndParse(url, subID, name, settings.UserAgent, settings.HWID)
	if err != nil {
		return nil, fmt.Errorf("ошибка загрузки подписки: %w", err)
	}

	subsList := a.storage.LoadSubscriptions()
	newSub := models.Subscription{
		ID:          subID,
		Name:        name,
		URL:         url,
		UpdatedAt:   time.Now().Format("02.01 15:04"),
		Count:       len(fetchRes.Nodes),
		Upload:      fetchRes.Upload,
		Download:    fetchRes.Download,
		Total:       fetchRes.Total,
		Expire:      fetchRes.Expire,
		HasUserInfo: fetchRes.HasUserInfo,
	}
	subsList = append(subsList, newSub)
	_ = a.storage.SaveSubscriptions(subsList)

	// Merge into all nodes
	allNodes := a.storage.LoadNodes()
	allNodes = append(allNodes, fetchRes.Nodes...)
	_ = a.storage.SaveNodes(allNodes)

	return fetchRes.Nodes, nil
}

func (a *App) RefreshSubscription(id string) ([]models.Node, error) {
	subsList := a.storage.LoadSubscriptions()
	var targetSub *models.Subscription
	targetIdx := -1
	for i := range subsList {
		if subsList[i].ID == id {
			targetSub = &subsList[i]
			targetIdx = i
			break
		}
	}
	if targetSub == nil {
		return nil, fmt.Errorf("подписка не найдена")
	}

	settings := a.storage.LoadSettings()
	fetchRes, err := subs.FetchAndParse(targetSub.URL, targetSub.ID, targetSub.Name, settings.UserAgent, settings.HWID)
	if err != nil {
		return nil, err
	}

	subsList[targetIdx].UpdatedAt = time.Now().Format("02.01 15:04")
	subsList[targetIdx].Count = len(fetchRes.Nodes)
	subsList[targetIdx].Upload = fetchRes.Upload
	subsList[targetIdx].Download = fetchRes.Download
	subsList[targetIdx].Total = fetchRes.Total
	subsList[targetIdx].Expire = fetchRes.Expire
	subsList[targetIdx].HasUserInfo = fetchRes.HasUserInfo
	_ = a.storage.SaveSubscriptions(subsList)

	// Replace nodes for this sub
	allNodes := a.storage.LoadNodes()
	var preserved []models.Node
	for _, n := range allNodes {
		if n.SubscriptionID != id {
			preserved = append(preserved, n)
		}
	}
	preserved = append(preserved, fetchRes.Nodes...)
	_ = a.storage.SaveNodes(preserved)

	return fetchRes.Nodes, nil
}

func (a *App) RefreshAllSubscriptions() ([]models.Node, error) {
	subsList := a.storage.LoadSubscriptions()
	if len(subsList) == 0 {
		return a.storage.LoadNodes(), nil
	}
	for _, s := range subsList {
		_, _ = a.RefreshSubscription(s.ID)
	}
	return a.storage.LoadNodes(), nil
}

func (a *App) DeleteSubscription(id string) error {
	subsList := a.storage.LoadSubscriptions()
	updatedSubs := make([]models.Subscription, 0)
	for _, s := range subsList {
		if s.ID != id {
			updatedSubs = append(updatedSubs, s)
		}
	}
	_ = a.storage.SaveSubscriptions(updatedSubs)

	allNodes := a.storage.LoadNodes()
	preserved := make([]models.Node, 0)
	for _, n := range allNodes {
		if n.SubscriptionID != id {
			preserved = append(preserved, n)
		}
	}

	a.mu.Lock()
	foundActive := false
	for _, n := range preserved {
		if n.ID == a.activeNodeID {
			foundActive = true
			break
		}
	}
	if !foundActive {
		if len(preserved) > 0 {
			a.activeNodeID = preserved[0].ID
		} else {
			a.activeNodeID = ""
		}
		s := a.storage.LoadSettings()
		s.ActiveNodeID = a.activeNodeID
		_ = a.storage.SaveSettings(s)
	}
	a.mu.Unlock()

	if len(preserved) == 0 && a.controller.IsRunning() {
		_ = a.controller.Stop()
	}

	return a.storage.SaveNodes(preserved)
}

func (a *App) GenerateRandomHWID() string {
	return uuid.New().String()
}

func (a *App) GetDefaultHWID() string {
	return storage.GetMachineHWID()
}

// App Rules & Processes
func (a *App) GetAppRules() []models.AppRule {
	return a.storage.LoadRules()
}

func (a *App) SaveAppRules(rules []models.AppRule) error {
	return a.storage.SaveRules(rules)
}

func (a *App) GetRunningApps() []models.ProcessInfo {
	rules := a.storage.LoadRules()
	return procmon.GetRunningApps(rules)
}

func (a *App) ToggleAppRule(path string, name string, enabled bool) error {
	rules := a.storage.LoadRules()
	found := false
	for i := range rules {
		if strings.EqualFold(rules[i].Path, path) || strings.EqualFold(rules[i].Name, name) {
			rules[i].Enabled = enabled
			rules[i].IsEnabled = enabled
			found = true
			break
		}
	}
	if !found {
		rules = append(rules, models.AppRule{
			Path:      path,
			Name:      name,
			Display:   strings.TrimSuffix(name, filepath.Ext(name)),
			Enabled:   enabled,
			IsEnabled: enabled,
		})
	}
	return a.storage.SaveRules(rules)
}

func (a *App) AddCustomApp(path string) (*models.AppRule, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil, fmt.Errorf("пустой путь к файлу")
	}
	name := filepath.Base(path)
	rule := models.AppRule{
		Path:      path,
		Name:      name,
		Display:   strings.TrimSuffix(name, filepath.Ext(name)),
		Category:  "Приложение",
		Enabled:   true,
		IsEnabled: true,
		IsCustom:  true,
	}

	rules := a.storage.LoadRules()
	for _, r := range rules {
		if strings.EqualFold(r.Path, path) {
			return &r, nil
		}
	}
	rules = append(rules, rule)
	if err := a.storage.SaveRules(rules); err != nil {
		return nil, err
	}
	return &rule, nil
}

// Admin rights
func (a *App) IsAdmin() bool {
	return isAdmin()
}

func (a *App) RestartAsAdmin() error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}

	verb, _ := syscall.UTF16PtrFromString("runas")
	file, _ := syscall.UTF16PtrFromString(exe)
	cwd, _ := syscall.UTF16PtrFromString(filepath.Dir(exe))

	releaseSingleInstanceMutex()

	ret, _, _ := procShellExecuteW.Call(
		0,
		uintptr(unsafe.Pointer(verb)),
		uintptr(unsafe.Pointer(file)),
		0,
		uintptr(unsafe.Pointer(cwd)),
		1, // SW_SHOWNORMAL
	)
	if ret <= 32 {
		checkSingleInstanceMutex()
		return fmt.Errorf("повышение прав отменено или ошибка (код %d)", ret)
	}

	if a.tray != nil {
		a.tray.Close()
	}
	if a.controller != nil {
		_ = a.controller.Stop()
	}

	os.Exit(0)
	return nil
}

// VPN conflict detection
func (a *App) CheckVPNConflicts() []string {
	return procmon.CheckVPNConflicts()
}

func (a *App) KillConflictingVPNs() error {
	return procmon.KillConflictingVPNs()
}

// Custom lists
func (a *App) GetCustomLists() []models.CustomList {
	return a.storage.LoadCustomLists()
}

func (a *App) ToggleSmartRule(key string, val bool) error {
	s := a.storage.LoadSettings()
	switch key {
	case "bypass_ru":
		s.BypassRU = val
	case "adblock":
		s.AdBlock = val
	case "privacy_blur":
		s.PrivacyBlur = val
	case "auto_start":
		s.AutoStart = val
		_ = autostart.Sync(val)
	case "minimize_to_tray":
		s.MinimizeToTray = val
	case "strict_route":
		s.StrictRoute = val
	case "bypass_lan":
		s.BypassLAN = val
	case "kill_switch":
		s.KillSwitch = val
	case "warp_detour":
		s.WarpDetour = val
	case "auto_update_subs":
		s.AutoUpdateSubs = val
	default:
		// Fallback for any other boolean key
	}
	return a.storage.SaveSettings(s)
}

func (a *App) AddPresetList(presetKey string) (*models.CustomList, error) {
	lists := a.storage.LoadCustomLists()

	type presetDef struct {
		Name    string
		URL     string
		Action  string
		Domains []string
	}
	presets := map[string]presetDef{
		"youtube_discord": {
			Name:    "YouTube & Discord Fix",
			URL:     "https://raw.githubusercontent.com/runetfreedom/russia-v2ray-rules-dat/release/youtube.txt",
			Action:  "proxy",
			Domains: []string{"youtube.com", "googlevideo.com", "ytimg.com", "youtu.be", "ggpht.com", "discord.com", "discordapp.com", "discord.gg", "discord.media", "discordapp.net"},
		},
		"social_media": {
			Name:    "Соцсети (Instagram, X, Facebook)",
			URL:     "https://raw.githubusercontent.com/runetfreedom/russia-v2ray-rules-dat/release/meta.txt",
			Action:  "proxy",
			Domains: []string{"instagram.com", "cdninstagram.com", "facebook.com", "fbcdn.net", "twitter.com", "x.com", "t.co", "twimg.com", "threads.net"},
		},
		"ai_services": {
			Name:    "OpenAI & Claude",
			URL:     "https://raw.githubusercontent.com/v2fly/domain-list-community/release/openai.txt",
			Action:  "proxy",
			Domains: []string{"openai.com", "chatgpt.com", "oaistatic.com", "oaiusercontent.com", "claude.ai", "anthropic.com", "notion.so"},
		},
	}

	p, ok := presets[presetKey]
	if !ok {
		return nil, fmt.Errorf("пресет не найден")
	}

	for _, cl := range lists {
		if cl.Name == p.Name {
			return &cl, nil
		}
	}

	listID := fmt.Sprintf("preset-%s", presetKey)
	newItem := models.CustomList{
		ID:          listID,
		Name:        p.Name,
		URL:         p.URL,
		Action:      p.Action,
		Enabled:     true,
		Domains:     p.Domains,
		Count:       len(p.Domains),
		LastUpdated: "Встроенный набор",
	}

	lists = append(lists, newItem)
	if err := a.storage.SaveCustomLists(lists); err != nil {
		return nil, err
	}
	return &newItem, nil
}

func (a *App) SelectGeoRuleFile() (string, error) {
	if a.ctx == nil {
		return "", fmt.Errorf("context not initialized")
	}
	return runtime.OpenFileDialog(a.ctx, runtime.OpenDialogOptions{
		Title: "Выберите файл со списком доменов или IP",
		Filters: []runtime.FileFilter{
			{
				DisplayName: "Списки правил (*.txt, *.list, *.conf)",
				Pattern:     "*.txt;*.list;*.conf",
			},
			{
				DisplayName: "Все файлы (*.*)",
				Pattern:     "*.*",
			},
		},
	})
}

func (a *App) AddCustomList(name string, urlStr string, action string) (*models.CustomList, error) {
	name = strings.TrimSpace(name)
	urlStr = strings.Trim(strings.TrimSpace(urlStr), "\"'")
	if name == "" || urlStr == "" {
		return nil, fmt.Errorf("имя и URL / путь к файлу не могут быть пустыми")
	}
	if action == "" {
		action = "proxy"
	}

	var bodyBytes []byte
	if strings.HasPrefix(urlStr, "http://") || strings.HasPrefix(urlStr, "https://") {
		client := &http.Client{Timeout: 15 * time.Second}
		resp, err := client.Get(urlStr)
		if err != nil {
			return nil, fmt.Errorf("ошибка скачивания списка: %w", err)
		}
		defer resp.Body.Close()

		bodyBytes, err = io.ReadAll(resp.Body)
		if err != nil {
			return nil, fmt.Errorf("ошибка чтения ответа: %w", err)
		}
	} else {
		cleanPath := filepath.Clean(urlStr)
		fi, err := os.Stat(cleanPath)
		if err != nil || fi.IsDir() {
			return nil, fmt.Errorf("укажите корректный URL (https://...) или локальный путь к текстовому файлу")
		}
		data, err := os.ReadFile(cleanPath)
		if err != nil {
			return nil, fmt.Errorf("ошибка чтения файла: %w", err)
		}
		bodyBytes = data
		urlStr = cleanPath
	}

	domains, ips := parseListLines(string(bodyBytes))

	listID := fmt.Sprintf("list-%d", time.Now().UnixMilli())
	newItem := models.CustomList{
		ID:          listID,
		Name:        name,
		URL:         urlStr,
		Action:      action,
		Enabled:     true,
		Domains:     domains,
		IPs:         ips,
		Count:       len(domains) + len(ips),
		LastUpdated: time.Now().Format("02.01 15:04"),
	}

	lists := a.storage.LoadCustomLists()
	lists = append(lists, newItem)
	if err := a.storage.SaveCustomLists(lists); err != nil {
		return nil, err
	}
	return &newItem, nil
}

func (a *App) RefreshAllCustomLists() (int, error) {
	lists := a.storage.LoadCustomLists()
	client := &http.Client{Timeout: 15 * time.Second}
	updatedCount := 0

	for i := range lists {
		if lists[i].URL == "" {
			continue // manual list: nothing to download
		}
		var bodyBytes []byte
		if strings.HasPrefix(lists[i].URL, "http://") || strings.HasPrefix(lists[i].URL, "https://") {
			resp, err := client.Get(lists[i].URL)
			if err != nil {
				continue
			}
			data, err := io.ReadAll(resp.Body)
			resp.Body.Close()
			if err != nil {
				continue
			}
			bodyBytes = data
		} else {
			cleanPath := filepath.Clean(lists[i].URL)
			fi, err := os.Stat(cleanPath)
			if err != nil || fi.IsDir() {
				continue
			}
			data, err := os.ReadFile(cleanPath)
			if err != nil {
				continue
			}
			bodyBytes = data
		}

		domains, ips := parseListLines(string(bodyBytes))

		if len(domains) > 0 || len(ips) > 0 {
			lists[i].Domains = domains
			lists[i].IPs = ips
			lists[i].Count = len(lists[i].AllDomains()) + len(lists[i].AllIPs())
			lists[i].LastUpdated = time.Now().Format("02.01 15:04")
			updatedCount++
		}
	}
	_ = a.storage.SaveCustomLists(lists)
	return updatedCount, nil
}

// parseListLines parses one rule per line: domains (domain:/full:/regexp: prefixes stripped),
// CIDRs, single IPs (-> /32 or /128). Skips blanks, # and // comments, and duplicates.
func parseListLines(text string) (domains, ips []string) {
	seen := map[string]bool{}
	for _, l := range strings.Split(text, "\n") {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") || strings.HasPrefix(l, "//") {
			continue
		}
		l = strings.TrimPrefix(l, "domain:")
		l = strings.TrimPrefix(l, "full:")
		l = strings.TrimPrefix(l, "regexp:")
		if l == "" {
			continue
		}

		isIP := true
		if _, _, err := net.ParseCIDR(l); err == nil {
			// keep CIDR as is
		} else if parsedIP := net.ParseIP(l); parsedIP != nil {
			if parsedIP.To4() != nil {
				l += "/32"
			} else {
				l += "/128"
			}
		} else {
			isIP = false
		}
		if seen[l] {
			continue
		}
		seen[l] = true
		if isIP {
			ips = append(ips, l)
		} else {
			domains = append(domains, l)
		}
	}
	return domains, ips
}

func validateListInput(name, action string) (string, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return "", fmt.Errorf("название списка не может быть пустым")
	}
	if action != "proxy" && action != "direct" {
		return "", fmt.Errorf("недопустимое действие: %q", action)
	}
	return name, nil
}

// restartVPNIfRunning re-applies the config the same way other routing toggles do.
func (a *App) restartVPNIfRunning() {
	if a.controller.IsRunning() {
		_, _, _ = a.ToggleVPN(false)
		time.Sleep(200 * time.Millisecond)
		_, _, _ = a.ToggleVPN(true)
	}
}

// UpdateCustomList replaces a list's name, action and rules. For lists with a URL,
// content is the user's manual part only; the downloaded part is left untouched.
func (a *App) UpdateCustomList(id, name, action, content string) (*models.CustomList, error) {
	name, err := validateListInput(name, action)
	if err != nil {
		return nil, err
	}
	lists := a.storage.LoadCustomLists()
	for i := range lists {
		if lists[i].ID != id {
			continue
		}
		cl := &lists[i]
		domains, ips := parseListLines(content)
		cl.Name, cl.Action = name, action
		if cl.URL == "" {
			cl.Domains, cl.IPs = domains, ips
		} else {
			cl.ManualDomains, cl.ManualIPs = domains, ips
		}
		cl.Count = len(cl.AllDomains()) + len(cl.AllIPs())
		cl.LastUpdated = time.Now().Format("02.01 15:04")
		if err := a.storage.SaveCustomLists(lists); err != nil {
			return nil, err
		}
		updated := *cl
		if updated.Enabled {
			go a.restartVPNIfRunning() // async: restart takes seconds, don't block the Save button
		}
		return &updated, nil
	}
	return nil, fmt.Errorf("список не найден")
}

// CreateManualList creates a list typed by the user, with no URL source.
func (a *App) CreateManualList(name, action, content string) (*models.CustomList, error) {
	name, err := validateListInput(name, action)
	if err != nil {
		return nil, err
	}
	domains, ips := parseListLines(content)
	newItem := models.CustomList{
		ID:          fmt.Sprintf("list-%d", time.Now().UnixMilli()),
		Name:        name,
		Action:      action,
		Enabled:     true,
		Domains:     domains,
		IPs:         ips,
		Count:       len(domains) + len(ips),
		LastUpdated: time.Now().Format("02.01 15:04"),
	}
	lists := append(a.storage.LoadCustomLists(), newItem)
	if err := a.storage.SaveCustomLists(lists); err != nil {
		return nil, err
	}
	go a.restartVPNIfRunning() // async: restart takes seconds, don't block the Save button
	return &newItem, nil
}

func (a *App) ToggleCustomList(id string, enabled bool) error {
	lists := a.storage.LoadCustomLists()
	for i := range lists {
		if lists[i].ID == id {
			lists[i].Enabled = enabled
			break
		}
	}
	return a.storage.SaveCustomLists(lists)
}

func (a *App) DeleteCustomList(id string) error {
	lists := a.storage.LoadCustomLists()
	var updated []models.CustomList
	for _, l := range lists {
		if l.ID != id {
			updated = append(updated, l)
		}
	}
	return a.storage.SaveCustomLists(updated)
}

// VPN Connection Control
func (a *App) ToggleVPN(enabled bool) (bool, string, error) {
	a.vpnMu.Lock()
	defer a.vpnMu.Unlock()
	defer a.updateTrayStatus()

	if !enabled {
		if err := a.controller.Stop(); err != nil {
			return false, err.Error(), err
		}
		return false, "Отключено", nil
	}

	// Starting VPN
	settings := a.storage.LoadSettings()
	nodes := a.storage.LoadNodes()
	if len(nodes) == 0 {
		return false, "Нет добавленных узлов", fmt.Errorf("no nodes available")
	}

	a.mu.RLock()
	currentID := a.activeNodeID
	a.mu.RUnlock()

	var activeNode *models.Node
	for i := range nodes {
		if nodes[i].ID == currentID {
			activeNode = &nodes[i]
			break
		}
	}
	if activeNode == nil {
		activeNode = &nodes[0]
		a.mu.Lock()
		a.activeNodeID = activeNode.ID
		a.mu.Unlock()
	}

	rules := a.storage.LoadRules()
	settings.CustomLists = a.storage.LoadCustomLists()

	if settings.WarpDetour {
		var warpNode *models.Node
		for _, n := range nodes {
			proto := strings.ToLower(n.Protocol)
			if (proto == "wireguard" || proto == "warp") && n.PrivateKey != "" {
				warpNode = &n
				break
			}
		}
		if warpNode == nil {
			genNode, genErr := warp.GenerateWarp("AmneziaWG")
			if genErr == nil && genNode != nil {
				warpNode = genNode
			}
		}
		a.builder.SetWarpNode(warpNode)
	} else {
		a.builder.SetWarpNode(nil)
	}

	configBytes, err := a.builder.GenerateConfig(settings.SplitMode, rules, activeNode, settings)
	if err != nil {
		return false, fmt.Sprintf("Ошибка конфигурации: %v", err), err
	}

	if err := a.controller.Start(configBytes); err != nil {
		return false, fmt.Sprintf("Ошибка запуска sing-box: %v", err), err
	}

	return true, "Подключено", nil
}

func (a *App) updateTrayStatus() {
	if a.controller.IsRunning() {
		a.tray.SetTooltip("VPN — подключено")
	} else {
		a.tray.SetTooltip("VPN — отключено")
	}
}

func (a *App) GetTrafficStats() models.TrafficStats {
	running, _, down, up, totalDown, totalUp := a.controller.GetStatus()
	settings := a.storage.LoadSettings()

	var nodeName string
	var serverIP string
	var ping int

	a.mu.RLock()
	curID := a.activeNodeID
	a.mu.RUnlock()

	nodes := a.storage.LoadNodes()
	if n := findNodeByID(nodes, curID); n != nil {
		nodeName = n.Name
		serverIP = n.Server
		ping = n.Ping
	}

	modeStr := "Белый список"
	switch settings.SplitMode {
	case "blacklist":
		modeStr = "Черный список"
	case "global":
		modeStr = "Весь трафик (Global)"
	case "direct":
		modeStr = "Прямой (Bypass)"
	}

	return models.TrafficStats{
		Connected: running,
		DownSpeed: down,
		UpSpeed:   up,
		TotalDown: totalDown,
		TotalUp:   totalUp,
		Ping:      ping,
		IP:        serverIP,
		NodeName:  nodeName,
		Mode:      modeStr,
	}
}

func (a *App) GetConnections() []models.ConnectionGroup {
	conns, err := a.controller.GetConnections()
	if err != nil {
		return []models.ConnectionGroup{}
	}
	return conns
}

func (a *App) GetAppVersion() string {
	return AppVersion
}

func parseSemver(v string) (int, int, int) {
	v = strings.TrimPrefix(strings.TrimSpace(v), "v")
	parts := strings.Split(v, ".")
	var major, minor, patch int
	if len(parts) > 0 {
		fmt.Sscanf(parts[0], "%d", &major)
	}
	if len(parts) > 1 {
		fmt.Sscanf(parts[1], "%d", &minor)
	}
	if len(parts) > 2 {
		fmt.Sscanf(parts[2], "%d", &patch)
	}
	return major, minor, patch
}

func isNewerVersion(latest, current string) bool {
	lMaj, lMin, lPat := parseSemver(latest)
	cMaj, cMin, cPat := parseSemver(current)
	if lMaj != cMaj {
		return lMaj > cMaj
	}
	if lMin != cMin {
		return lMin > cMin
	}
	return lPat > cPat
}

func (a *App) CheckUpdate() (*models.UpdateInfo, error) {
	client := &http.Client{Timeout: 10 * time.Second}
	req, err := http.NewRequest("GET", "https://api.github.com/repos/zalupacode228/vibe-vpn/releases/latest", nil)
	if err != nil {
		return nil, fmt.Errorf("ошибка создания запроса: %w", err)
	}
	req.Header.Set("User-Agent", "VibeVPN-Client")
	req.Header.Set("Accept", "application/vnd.github.v3+json")

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("ошибка проверки обновлений: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GitHub API ответил со статусом %d", resp.StatusCode)
	}

	var rel struct {
		TagName     string `json:"tag_name"`
		Name        string `json:"name"`
		Body        string `json:"body"`
		PublishedAt string `json:"published_at"`
		Assets      []struct {
			Name               string `json:"name"`
			Size               int64  `json:"size"`
			BrowserDownloadURL string `json:"browser_download_url"`
		} `json:"assets"`
	}

	if err := json.NewDecoder(resp.Body).Decode(&rel); err != nil {
		return nil, fmt.Errorf("ошибка парсинга ответа GitHub: %w", err)
	}

	current := AppVersion
	latest := rel.TagName
	available := isNewerVersion(latest, current)

	var downloadURL string
	var assetSize int64
	for _, asset := range rel.Assets {
		if strings.HasSuffix(strings.ToLower(asset.Name), ".exe") {
			downloadURL = asset.BrowserDownloadURL
			assetSize = asset.Size
			break
		}
	}

	return &models.UpdateInfo{
		Available:      available,
		CurrentVersion: current,
		LatestVersion:  latest,
		ReleaseNotes:   rel.Body,
		DownloadURL:    downloadURL,
		AssetSize:      assetSize,
		PublishedAt:    rel.PublishedAt,
	}, nil
}

func (a *App) DownloadAndApplyUpdate(downloadURL string) error {
	if downloadURL == "" {
		return fmt.Errorf("ссылка для скачивания пуста")
	}

	// Validate update source URL
	parsedURL, err := url.Parse(downloadURL)
	if err != nil {
		return fmt.Errorf("некорректная ссылка: %w", err)
	}
	host := strings.ToLower(parsedURL.Hostname())
	if host != "github.com" && !strings.HasSuffix(host, ".github.com") && !strings.HasSuffix(host, "githubusercontent.com") {
		return fmt.Errorf("неразрешенный источник обновления: %s", host)
	}

	curExe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("не удалось определить путь к приложению: %w", err)
	}
	curExe, err = filepath.EvalSymlinks(curExe)
	if err != nil {
		return fmt.Errorf("не удалось разрешить путь к приложению: %w", err)
	}

	tempExe := filepath.Join(os.TempDir(), fmt.Sprintf("VibeVPN_update_%d.exe", time.Now().UnixNano()))
	out, err := os.Create(tempExe)
	if err != nil {
		return fmt.Errorf("не удалось создать временный файл: %w", err)
	}

	client := &http.Client{Timeout: 600 * time.Second}
	req, err := http.NewRequest("GET", downloadURL, nil)
	if err != nil {
		out.Close()
		os.Remove(tempExe)
		return err
	}
	req.Header.Set("User-Agent", "VibeVPN-Client")

	resp, err := client.Do(req)
	if err != nil {
		out.Close()
		os.Remove(tempExe)
		return fmt.Errorf("ошибка скачивания обновления: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		out.Close()
		os.Remove(tempExe)
		return fmt.Errorf("сервер вернул статус %d при скачивании", resp.StatusCode)
	}

	totalSize := resp.ContentLength
	var downloaded int64
	buf := make([]byte, 64*1024)
	lastReport := time.Now()

	for {
		n, rErr := resp.Body.Read(buf)
		if n > 0 {
			_, wErr := out.Write(buf[:n])
			if wErr != nil {
				out.Close()
				os.Remove(tempExe)
				return fmt.Errorf("ошибка записи во временный файл: %w", wErr)
			}
			downloaded += int64(n)

			if totalSize > 0 && time.Since(lastReport) > 100*time.Millisecond {
				percent := int(float64(downloaded) / float64(totalSize) * 100)
				if a.ctx != nil {
					runtime.EventsEmit(a.ctx, "update:progress", map[string]interface{}{
						"percent":    percent,
						"downloaded": downloaded,
						"total":      totalSize,
					})
				}
				lastReport = time.Now()
			}
		}
		if rErr != nil {
			if rErr == io.EOF {
				break
			}
			out.Close()
			os.Remove(tempExe)
			return fmt.Errorf("ошибка при чтении потока: %w", rErr)
		}
	}
	out.Close()

	if downloaded < 5*1024*1024 {
		os.Remove(tempExe)
		return fmt.Errorf("скачанный файл поврежден или слишком мал (%d байт)", downloaded)
	}

	header := make([]byte, 2)
	checkF, err := os.Open(tempExe)
	if err != nil {
		os.Remove(tempExe)
		return fmt.Errorf("ошибка проверки файла: %w", err)
	}
	_, _ = io.ReadFull(checkF, header)
	checkF.Close()
	if string(header) != "MZ" {
		os.Remove(tempExe)
		return fmt.Errorf("скачанный файл не является валидным исполняемым файлом Windows")
	}

	if a.ctx != nil {
		runtime.EventsEmit(a.ctx, "update:progress", map[string]interface{}{
			"percent":    100,
			"downloaded": downloaded,
			"total":      downloaded,
		})
	}

	// Gracefully stop VPN if running
	if a.controller != nil {
		a.controller.Stop()
	}

	// PowerShell script to wait for this process to exit, move new exe over old exe, and start it
	psScript := fmt.Sprintf(`
Start-Sleep -Milliseconds 600
$attempts = 0
while ($attempts -lt 40) {
    try {
        Move-Item -LiteralPath '%s' -Destination '%s' -Force -ErrorAction Stop
        break
    } catch {
        Start-Sleep -Milliseconds 300
        $attempts++
    }
}
Start-Process -FilePath '%s'
`, strings.ReplaceAll(tempExe, "'", "''"), strings.ReplaceAll(curExe, "'", "''"), strings.ReplaceAll(curExe, "'", "''"))

	cmd := exec.Command("powershell.exe", "-WindowStyle", "Hidden", "-NoProfile", "-Command", psScript)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CreationFlags: 0x08000000, // CREATE_NO_WINDOW
	}

	if err := cmd.Start(); err != nil {
		return fmt.Errorf("не удалось запустить процесс обновления: %w", err)
	}

	go func() {
		time.Sleep(300 * time.Millisecond)
		os.Exit(0)
	}()

	return nil
}

// TestWebLatency performs true end-to-end HTTP 204 connectivity test
func (a *App) TestWebLatency() map[string]interface{} {
	start := time.Now()
	targetURL := "http://cp.cloudflare.com/generate_204"
	latency, code, err := pinger.PingWeb(targetURL, 3500*time.Millisecond)
	if err != nil {
		return map[string]interface{}{
			"ok":      false,
			"error":   err.Error(),
			"latency": 0,
			"code":    0,
			"target":  "Cloudflare",
		}
	}
	if (code == 204 || code == 200) && latency > 0 {
		a.mu.RLock()
		curID := a.activeNodeID
		a.mu.RUnlock()
		if curID != "" {
			nodes := a.storage.LoadNodes()
			if n := findNodeByID(nodes, curID); n != nil {
				for i := range nodes {
					if nodes[i].ID == n.ID {
						nodes[i].Ping = latency
						_ = a.storage.SaveNodes(nodes)
						break
					}
				}
			}
		}
	}

	return map[string]interface{}{
		"ok":      code == 204 || code == 200,
		"latency": latency,
		"code":    code,
		"target":  "Cloudflare",
		"time_ms": int(time.Since(start).Milliseconds()),
	}
}

// SelectFastestNode finds and activates the node with the lowest ping
func (a *App) SelectFastestNode() (*models.Node, error) {
	nodes := a.storage.LoadNodes()
	if len(nodes) == 0 {
		return nil, fmt.Errorf("no nodes available")
	}

	hasPing := false
	for _, n := range nodes {
		if n.Ping > 0 {
			hasPing = true
			break
		}
	}

	if !hasPing {
		res := a.PingAllNodes()
		for i := range nodes {
			if p, ok := res[nodes[i].ID]; ok {
				nodes[i].Ping = p
			}
		}
	}

	var bestNode *models.Node
	minPing := 999999
	for i := range nodes {
		if nodes[i].Ping > 0 && nodes[i].Ping < minPing {
			minPing = nodes[i].Ping
			bestNode = &nodes[i]
		}
	}

	if bestNode == nil {
		bestNode = &nodes[0]
	}

	a.mu.Lock()
	a.activeNodeID = bestNode.ID
	a.mu.Unlock()

	settings := a.storage.LoadSettings()
	settings.ActiveNodeID = bestNode.ID
	_ = a.storage.SaveSettings(settings)

	// If VPN is currently connected, restart it with the new active node
	if a.controller.IsRunning() {
		_, _, _ = a.ToggleVPN(false) // Stop
		time.Sleep(200 * time.Millisecond)
		_, _, _ = a.ToggleVPN(true) // Start with new node
	}

	return bestNode, nil
}

var warpToggleMu sync.Mutex

// ToggleWarpDetour toggles Cloudflare WARP egress routing for proxy nodes
func (a *App) ToggleWarpDetour() (bool, error) {
	warpToggleMu.Lock()
	defer warpToggleMu.Unlock()

	settings := a.storage.LoadSettings()
	settings.WarpDetour = !settings.WarpDetour
	if err := a.storage.SaveSettings(settings); err != nil {
		return false, err
	}

	if a.controller.IsRunning() {
		_, _, _ = a.ToggleVPN(false) // Stop
		time.Sleep(250 * time.Millisecond)
		_, _, _ = a.ToggleVPN(true) // Restart with updated detour
	}
	return settings.WarpDetour, nil
}

// ToggleKillSwitch toggles leak prevention and strict routing
func (a *App) ToggleKillSwitch() (bool, error) {
	settings := a.storage.LoadSettings()
	settings.KillSwitch = !settings.KillSwitch
	if err := a.storage.SaveSettings(settings); err != nil {
		return false, err
	}

	if a.controller.IsRunning() {
		_, _, _ = a.ToggleVPN(false) // Stop
		time.Sleep(200 * time.Millisecond)
		_, _, _ = a.ToggleVPN(true) // Restart
	}
	return settings.KillSwitch, nil
}

// ExportProfile exports all application settings, nodes, rules, and lists to a JSON backup
func (a *App) ExportProfile() (string, error) {
	if a.ctx == nil {
		return "", fmt.Errorf("context not initialized")
	}

	defaultName := fmt.Sprintf("VibeVPN_Backup_%s.json", time.Now().Format("2006-01-02"))
	savePath, err := runtime.SaveFileDialog(a.ctx, runtime.SaveDialogOptions{
		Title:           "Экспорт профиля VibeVPN",
		DefaultFilename: defaultName,
		Filters: []runtime.FileFilter{
			{DisplayName: "VibeVPN Backup (*.json)", Pattern: "*.json"},
		},
	})
	if err != nil || savePath == "" {
		return "", err
	}

	profile := models.BackupProfile{
		Version:       AppVersion,
		ExportedAt:    time.Now().Format(time.RFC3339),
		Settings:      a.storage.LoadSettings(),
		Subscriptions: a.storage.LoadSubscriptions(),
		Nodes:         a.storage.LoadNodes(),
		AppRules:      a.storage.LoadRules(),
		CustomLists:   a.storage.LoadCustomLists(),
	}

	data, err := json.MarshalIndent(profile, "", "  ")
	if err != nil {
		return "", fmt.Errorf("ошибка сериализации: %w", err)
	}

	if err := os.WriteFile(savePath, data, 0644); err != nil {
		return "", fmt.Errorf("ошибка сохранения файла: %w", err)
	}

	return savePath, nil
}

// ImportProfile restores application settings, nodes, rules, and lists from a JSON backup
func (a *App) ImportProfile() (string, error) {
	if a.ctx == nil {
		return "", fmt.Errorf("context not initialized")
	}

	filePath, err := runtime.OpenFileDialog(a.ctx, runtime.OpenDialogOptions{
		Title: "Импорт профиля VibeVPN",
		Filters: []runtime.FileFilter{
			{DisplayName: "VibeVPN Backup (*.json)", Pattern: "*.json"},
		},
	})
	if err != nil || filePath == "" {
		return "", err
	}

	data, err := os.ReadFile(filePath)
	if err != nil {
		return "", fmt.Errorf("ошибка чтения файла: %w", err)
	}

	var profile models.BackupProfile
	if err := json.Unmarshal(data, &profile); err != nil {
		return "", fmt.Errorf("неверный формат файла: %w", err)
	}

	if profile.Settings.SplitMode != "" {
		_ = a.storage.SaveSettings(profile.Settings)
		if profile.Settings.ActiveNodeID != "" {
			a.mu.Lock()
			a.activeNodeID = profile.Settings.ActiveNodeID
			a.mu.Unlock()
		}
	}
	if profile.Subscriptions != nil {
		_ = a.storage.SaveSubscriptions(profile.Subscriptions)
	}
	if profile.Nodes != nil {
		_ = a.storage.SaveNodes(profile.Nodes)
	}
	if profile.AppRules != nil {
		_ = a.storage.SaveRules(profile.AppRules)
	}
	if profile.CustomLists != nil {
		_ = a.storage.SaveCustomLists(profile.CustomLists)
	}

	return fmt.Sprintf("Успешно импортировано: узлов — %d, подписок — %d, списков — %d",
		len(profile.Nodes), len(profile.Subscriptions), len(profile.CustomLists)), nil
}

func (a *App) startSubscriptionAutoUpdater() {
	if a.ctx != nil {
		select {
		case <-time.After(15 * time.Second):
		case <-a.ctx.Done():
			return
		}
	} else {
		time.Sleep(15 * time.Second)
	}

	settings := a.storage.LoadSettings()
	if settings.AutoUpdateSubs {
		_, _ = a.RefreshAllSubscriptions()
		if a.ctx != nil {
			runtime.EventsEmit(a.ctx, "subscriptions-updated")
		}
	}

	interval := 24 * time.Hour
	if settings.AutoUpdateIntervalHours > 0 {
		interval = time.Duration(settings.AutoUpdateIntervalHours) * time.Hour
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		if a.ctx != nil {
			select {
			case <-a.ctx.Done():
				return
			case <-ticker.C:
			}
		} else {
			<-ticker.C
		}

		curSettings := a.storage.LoadSettings()
		if curSettings.AutoUpdateSubs {
			_, _ = a.RefreshAllSubscriptions()
			if a.ctx != nil {
				runtime.EventsEmit(a.ctx, "subscriptions-updated")
			}
		}
	}
}
