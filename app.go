package main

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	goruntime "runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"github.com/google/uuid"
	"github.com/wailsapp/wails/v2/pkg/runtime"

	"vibe-go/pkg/autostart"
	"vibe-go/pkg/killswitch"
	"vibe-go/pkg/models"
	"vibe-go/pkg/pinger"
	"vibe-go/pkg/procmon"
	"vibe-go/pkg/singbox"
	"vibe-go/pkg/storage"
	"vibe-go/pkg/subs"
	"vibe-go/pkg/tray"
	"vibe-go/pkg/warp"
)

const AppVersion = "v1.2.7"

//go:embed assets/core/sing-box.exe.gz assets/core/wintun.dll assets/core/checksums.txt
var embeddedCore embed.FS

type App struct {
	ctx          context.Context
	storage      *storage.Storage
	controller   *singbox.Controller
	builder      *singbox.ConfigBuilder
	tray         *tray.Tray
	trayMu       sync.Mutex
	trayClosed   bool
	coreReady    chan struct{}
	coreErr      error // set before coreReady is closed
	activeNodeID string
	mu           sync.RWMutex
	lastFullPing time.Time
	vpnMu        sync.Mutex
	guard        *killswitch.Guard // active kill switch, protected by vpnMu
	tunIPv6      bool              // IPv6 availability the running config was built for, protected by vpnMu
	wantVPN      bool              // the user wants to stay connected, protected by vpnMu
	lastStart    time.Time         // when the core last started, protected by vpnMu
	quickCrashes int               // consecutive core crashes soon after a start, protected by vpnMu
	warpFailed   atomic.Bool       // the running connection works without the requested WARP Detour
	quitting     atomic.Bool       // the program is closing, not hiding to the tray
	reloadMu     sync.Mutex
	reloadTimer  *time.Timer
	reloadGen    uint64
}

func (a *App) getTray() *tray.Tray {
	a.trayMu.Lock()
	defer a.trayMu.Unlock()
	return a.tray
}

func (a *App) closeTray() {
	a.trayMu.Lock()
	a.trayClosed = true
	tr := a.tray
	a.tray = nil
	a.trayMu.Unlock()
	if tr != nil {
		tr.Close()
	}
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
		// Match <proto>_<host>_<port>_ prefix if trailing 8-hex hash changed on subscription refresh
		if idx := strings.LastIndex(id, "_"); idx > 0 {
			basePrefix := id[:idx+1]
			for i := range nodes {
				if strings.HasPrefix(nodes[i].ID, basePrefix) {
					return &nodes[i]
				}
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
		coreReady:    make(chan struct{}),
		activeNodeID: activeID,
	}
	app.controller.SetOnStateChange(app.onCoreExit)
	if !isBindingsBuild {
		go app.prepareCore()
	} else {
		close(app.coreReady)
	}
	return app
}

func (a *App) effectiveLanguage() string {
	s := a.storage.LoadSettings()
	if s.Language == "en" || s.Language == "ru" {
		return s.Language
	}
	return a.GetSystemLanguage()
}

func (a *App) trayStrings() tray.Strings {
	if a.effectiveLanguage() == "en" {
		return tray.Strings{
			StatusConnected:    "Status: Connected",
			StatusDisconnected: "Status: Disconnected",
			ActionConnect:      "Connect",
			ActionDisconnect:   "Disconnect",
			ActionShow:         "Open VibeVPN",
			ActionExit:         "Quit",
		}
	}
	return tray.Strings{
		StatusConnected:    "Статус: подключено",
		StatusDisconnected: "Статус: отключено",
		ActionConnect:      "Подключиться",
		ActionDisconnect:   "Отключиться",
		ActionShow:         "Открыть VibeVPN",
		ActionExit:         "Выход",
	}
}

func (a *App) startup(ctx context.Context) {
	a.ctx = ctx
	settings := a.storage.LoadSettings()
	if settings.AutoStart {
		go func() {
			_ = syncAutostart(true) // also updates the task and the copy left by an older version
		}()
	}
	go a.initTrayAsync(settings)
	go a.startSubscriptionAutoUpdater()
	go a.watchHostIPv6()
}

func (a *App) initTrayAsync(settings models.Settings) {
	initTip := "VibeVPN — Отключено"
	if a.effectiveLanguage() == "en" {
		initTip = "VibeVPN — Disconnected"
	}
	t, err := tray.InitTrayWithTheme(initTip, settings.Theme, func() {
		if a.ctx != nil {
			runtime.WindowShow(a.ctx)
			runtime.WindowUnminimise(a.ctx)
			runtime.WindowSetAlwaysOnTop(a.ctx, true)
			runtime.WindowSetAlwaysOnTop(a.ctx, false)
		}
	}, func() {
		willConnect := !a.controller.IsRunning()
		_, msg, err := a.ToggleVPN(willConnect)
		if err != nil && a.ctx != nil {
			runtime.WindowShow(a.ctx)
			runtime.WindowUnminimise(a.ctx)
			runtime.EventsEmit(a.ctx, "tray:error", msg)
		}
	}, a.controller.IsRunning, a.trayStrings, func() {
		a.quit()
	})
	if err != nil {
		return
	}
	a.trayMu.Lock()
	if a.trayClosed {
		a.trayMu.Unlock()
		t.Close()
		return
	}
	a.tray = t
	a.trayMu.Unlock()

	a.updateTrayStatus()
	go a.startTrayTooltipUpdater()
}

func (a *App) domReady(ctx context.Context) {
	if tr := a.getTray(); tr != nil {
		go tr.SyncWindowIcon()
	}
	// Trim startup peaks after WebView2 finishes initial script compilation and asset loading
	go func() {
		time.Sleep(3 * time.Second)
		procmon.TrimMemory()
	}()
}

func (a *App) shutdown(ctx context.Context) {
	a.cancelConfigReload()

	a.vpnMu.Lock()
	defer a.vpnMu.Unlock()
	a.cancelConfigReload()
	a.wantVPN = false

	a.closeTray()
	if a.controller != nil {
		_ = a.controller.Stop()
	}
	a.releaseGuardLocked()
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

// WindowClose handles the close button of the window.
func (a *App) WindowClose() {
	if a.ctx != nil {
		runtime.Quit(a.ctx) // asks beforeClose first
	}
}

// beforeClose runs for every way of closing the window, including Alt+F4 and the taskbar menu.
// It returns true to keep the program running in the tray.
func (a *App) beforeClose(ctx context.Context) bool {
	if a.quitting.Load() || !a.storage.LoadSettings().MinimizeToTray {
		return false
	}
	runtime.WindowHide(ctx)
	go func() {
		time.Sleep(300 * time.Millisecond)
		procmon.TrimMemory()
	}()
	return true
}

// quit closes the program even when closing the window only hides it.
func (a *App) quit() {
	a.quitting.Store(true)
	if a.ctx != nil {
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

// GetBootstrapData returns everything needed for the first UI frame in a single IPC call.
func (a *App) GetBootstrapData() models.BootstrapData {
	settings := a.storage.LoadSettings()
	nodes := a.storage.LoadNodes()
	subsList := a.storage.LoadSubscriptions()

	a.mu.RLock()
	curID := a.activeNodeID
	a.mu.RUnlock()

	active := findNodeByID(nodes, curID)
	if active == nil && len(nodes) > 0 {
		active = &nodes[0]
	}
	if active != nil && active.ID != curID {
		a.mu.Lock()
		a.activeNodeID = active.ID
		a.mu.Unlock()
		curID = active.ID
	}
	settings.ActiveNodeID = curID

	running, _, down, up, totalDown, totalUp := a.controller.GetStatus()
	var nodeName, serverIP string
	var ping int
	if active != nil {
		nodeName = active.Name
		serverIP = active.Server
		ping = active.Ping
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

	return models.BootstrapData{
		Settings:       settings,
		Nodes:          nodes,
		Subscriptions:  subsList,
		ActiveNodeID:   curID,
		AppVersion:     AppVersion,
		SystemLanguage: a.GetSystemLanguage(),
		IsAdmin:        isAdmin(),
		TrafficStats: models.TrafficStats{
			Connected: running,
			DownSpeed: down,
			UpSpeed:   up,
			TotalDown: totalDown,
			TotalUp:   totalUp,
			Ping:      ping,
			IP:        serverIP,
			NodeName:  nodeName,
			Mode:      modeStr,
		},
	}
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
	// The active node changes only through SetActiveNodeID. The UI sends the whole settings object,
	// and its copy of the ID may be older than the user's last choice.
	a.mu.RLock()
	settings.ActiveNodeID = a.activeNodeID
	a.mu.RUnlock()

	oldSettings := a.storage.LoadSettings()
	if err := a.validateSettings(oldSettings, settings); err != nil {
		return err
	}
	if oldSettings.AutoStart != settings.AutoStart {
		if err := syncAutostart(settings.AutoStart); err != nil {
			return err
		}
	}

	err := a.storage.SaveSettings(settings)
	if err == nil {
		if oldSettings.Theme != settings.Theme {
			if tr := a.getTray(); tr != nil {
				tr.SetTheme(settings.Theme)
			}
		}
		a.updateTrayStatus()
		if oldSettings.RemoteDNS != settings.RemoteDNS ||
			oldSettings.DirectDNS != settings.DirectDNS ||
			oldSettings.MTU != settings.MTU ||
			oldSettings.SplitMode != settings.SplitMode ||
			oldSettings.BypassLAN != settings.BypassLAN ||
			oldSettings.BypassRU != settings.BypassRU ||
			oldSettings.AdBlock != settings.AdBlock ||
			oldSettings.StrictRoute != settings.StrictRoute ||
			oldSettings.KillSwitch != settings.KillSwitch ||
			oldSettings.BlockIPv6 != settings.BlockIPv6 ||
			oldSettings.WarpDetour != settings.WarpDetour {
			a.scheduleConfigReload()
		}
		if !settings.KillSwitch {
			a.releaseGuardIfIdle()
		}
	}
	return err
}

// validateSettings rejects values the VPN cannot work with. Only changed fields are checked,
// so an old bad value does not block saving other settings.
func (a *App) validateSettings(old, cur models.Settings) error {
	if cur.RemoteDNS != old.RemoteDNS {
		if _, err := singbox.ParseDNSServer(cur.RemoteDNS); err != nil {
			return fmt.Errorf(a.tr("неверный удалённый DNS «%s». Примеры: 1.1.1.1, tls://1.1.1.1, https://1.1.1.1/dns-query",
				"invalid remote DNS \"%s\". Examples: 1.1.1.1, tls://1.1.1.1, https://1.1.1.1/dns-query"), cur.RemoteDNS)
		}
	}
	if cur.DirectDNS != old.DirectDNS {
		if _, err := singbox.ParseDNSServer(cur.DirectDNS); err != nil {
			return fmt.Errorf(a.tr("неверный прямой DNS «%s». Примеры: local, 77.88.8.8, https://77.88.8.8/dns-query",
				"invalid direct DNS \"%s\". Examples: local, 77.88.8.8, https://77.88.8.8/dns-query"), cur.DirectDNS)
		}
	}
	if cur.MTU != old.MTU && (cur.MTU < 576 || cur.MTU > 1500) {
		return errors.New(a.tr("MTU должен быть от 576 до 1500", "MTU must be between 576 and 1500"))
	}
	return nil
}

func (a *App) SetTheme(theme string) error {
	if err := a.storage.UpdateSettings(func(s *models.Settings) { s.Theme = theme }); err != nil {
		return err
	}
	if tr := a.getTray(); tr != nil {
		tr.SetTheme(theme)
	}
	return nil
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

func (a *App) saveActiveNodeID(id string) error {
	return a.storage.UpdateSettings(func(s *models.Settings) { s.ActiveNodeID = id })
}

func (a *App) SetActiveNodeID(id string) error {
	a.mu.Lock()
	prev := a.activeNodeID
	a.activeNodeID = id
	a.mu.Unlock()

	if err := a.saveActiveNodeID(id); err != nil {
		return err
	}

	// If VPN is currently connected, hot-switch node on the fly!
	if a.controller.IsRunning() {
		_, _, err := a.ToggleVPN(true)
		if err != nil && prev != "" && prev != id && a.controller.IsRunning() {
			// The new node was refused and the old connection is still up: show the node really in use.
			a.mu.Lock()
			a.activeNodeID = prev
			a.mu.Unlock()
			_ = a.saveActiveNodeID(prev)
			a.updateTrayStatus()
		}
		return err
	}

	a.updateTrayStatus()

	return nil
}

func (a *App) AddManualNode(link string) (*models.Node, error) {
	link = strings.TrimSpace(link)
	if link == "" {
		return nil, fmt.Errorf("пустая ссылка")
	}
	node := subs.ParseNodeLink(link)
	if node == nil {
		return nil, errors.New(a.tr("ссылка не распознана или её протокол не поддерживается", "the link is not recognised or its protocol is not supported"))
	}

	// Check if exact same node already exists (by content-hashed ID, allowing multiple SNI/UUIDs on same Server:Port)
	result := node
	err := a.storage.UpdateNodes(func(nodes []models.Node) []models.Node {
		for i := range nodes {
			if nodes[i].ID == node.ID {
				existing := nodes[i]
				result = &existing
				return nodes
			}
		}
		return append(nodes, *node)
	})
	if err != nil {
		return nil, err
	}
	return result, nil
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

	// Place generated node at the top
	if err := a.storage.UpdateNodes(func(nodes []models.Node) []models.Node {
		return append([]models.Node{*node}, nodes...)
	}); err != nil {
		return nil, err
	}

	if err := a.SetActiveNodeID(node.ID); err != nil {
		a.notifyUser(err.Error()) // the node is saved, only switching to it failed
	}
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

	// Place imported node at the top
	if err := a.storage.UpdateNodes(func(nodes []models.Node) []models.Node {
		return append([]models.Node{*node}, nodes...)
	}); err != nil {
		return nil, err
	}

	if err := a.SetActiveNodeID(node.ID); err != nil {
		a.notifyUser(err.Error()) // the node is saved, only switching to it failed
	}
	return node, nil
}

func (a *App) GetCoreLogs(maxLines int) string {
	return a.controller.GetLogs(maxLines)
}

func (a *App) ClearCoreLogs() error {
	return a.controller.ClearLogs()
}

func (a *App) DeleteNode(id string) error {
	updated := make([]models.Node, 0)
	err := a.storage.UpdateNodes(func(nodes []models.Node) []models.Node {
		for _, n := range nodes {
			if n.ID != id {
				updated = append(updated, n)
			}
		}
		return updated
	})

	a.mu.Lock()
	wasActive := a.activeNodeID == id
	if wasActive {
		a.activeNodeID = ""
		if len(updated) > 0 {
			a.activeNodeID = updated[0].ID
		}
		_ = a.saveActiveNodeID(a.activeNodeID)
	}
	a.mu.Unlock()

	if len(updated) == 0 && a.controller.IsRunning() {
		_, _, _ = a.ToggleVPN(false)
	} else if wasActive && len(updated) > 0 && a.controller.IsRunning() {
		a.scheduleConfigReload()
	} else if wasActive {
		a.updateTrayStatus()
	}
	return err
}

func (a *App) PingAllNodes() map[string]int {
	nodes := a.storage.LoadNodes()
	res := pinger.PingAllWithMode(nodes, a.controller.IsRunning())

	a.savePings(res)
	a.mu.Lock()
	a.lastFullPing = time.Now()
	a.mu.Unlock()
	return res
}

// savePings stores measured pings in the current node list, so nodes added or refreshed during the measurement survive.
func (a *App) savePings(pings map[string]int) {
	_ = a.storage.UpdateNodes(func(nodes []models.Node) []models.Node {
		for i := range nodes {
			if p, ok := pings[nodes[i].ID]; ok {
				nodes[i].Ping = p
			}
		}
		return nodes
	})
}

func (a *App) PingNode(id string) int {
	nodes := a.storage.LoadNodes()
	tunActive := a.controller.IsRunning()
	var target *models.Node
	for i := range nodes {
		if nodes[i].ID == id {
			nCopy := nodes[i]
			target = &nCopy
			break
		}
	}
	if target == nil {
		return 0
	}
	p := pinger.PingNodeWithMode(*target, 2500*time.Millisecond, tunActive)
	a.savePings(map[string]int{id: p})
	return p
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

	subID := fmt.Sprintf("sub_%d", time.Now().UnixMilli())
	settings := a.storage.LoadSettings()
	fetchRes, err := subs.FetchAndParse(url, subID, name, settings.UserAgent, settings.HWID)
	if err != nil {
		return nil, fmt.Errorf("ошибка загрузки подписки: %w", err)
	}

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
	if err := a.storage.UpdateSubscriptions(func(list []models.Subscription) []models.Subscription {
		return append(list, newSub)
	}); err != nil {
		return nil, err
	}
	if err := a.storage.UpdateNodes(func(nodes []models.Node) []models.Node {
		return append(nodes, fetchRes.Nodes...)
	}); err != nil {
		return nil, err
	}

	return fetchRes.Nodes, nil
}

func nodesConfigEqual(a, b models.Node) bool {
	a.Ping = 0
	b.Ping = 0
	a.Name = ""
	b.Name = ""
	a.Country = ""
	b.Country = ""
	a.SubscriptionName = ""
	b.SubscriptionName = ""
	return reflect.DeepEqual(a, b)
}

func (a *App) RefreshSubscription(id string) ([]models.Node, error) {
	subsList := a.storage.LoadSubscriptions()
	var targetURL, targetID, targetName string
	foundSub := false
	for i := range subsList {
		if subsList[i].ID == id {
			targetURL = subsList[i].URL
			targetID = subsList[i].ID
			targetName = subsList[i].Name
			foundSub = true
			break
		}
	}
	if !foundSub {
		return nil, fmt.Errorf("подписка не найдена")
	}

	settings := a.storage.LoadSettings()
	fetchRes, err := subs.FetchAndParse(targetURL, targetID, targetName, settings.UserAgent, settings.HWID)
	if err != nil {
		return nil, err
	}

	// Apply to the current lists: they may have changed while the subscription was downloading
	stillExists := false
	_ = a.storage.UpdateSubscriptions(func(list []models.Subscription) []models.Subscription {
		for i := range list {
			if list[i].ID != id {
				continue
			}
			stillExists = true
			list[i].UpdatedAt = time.Now().Format("02.01 15:04")
			list[i].Count = len(fetchRes.Nodes)
			list[i].Upload = fetchRes.Upload
			list[i].Download = fetchRes.Download
			list[i].Total = fetchRes.Total
			list[i].Expire = fetchRes.Expire
			list[i].HasUserInfo = fetchRes.HasUserInfo
		}
		return list
	})
	if !stillExists {
		return nil, fmt.Errorf("подписка была удалена")
	}

	a.mu.RLock()
	curID := a.activeNodeID
	a.mu.RUnlock()

	var prevActiveCopy *models.Node
	var preserved []models.Node
	if err := a.storage.UpdateNodes(func(allNodes []models.Node) []models.Node {
		// Replace nodes for this sub while preserving measured pings
		oldPings := make(map[string]int, len(allNodes)*2)
		for _, n := range allNodes {
			if n.Ping > 0 {
				oldPings[n.ID] = n.Ping
				oldPings[fmt.Sprintf("%s:%s:%d", n.Protocol, n.Server, n.Port)] = n.Ping
			}
		}
		for i := range fetchRes.Nodes {
			fn := &fetchRes.Nodes[i]
			if p, ok := oldPings[fn.ID]; ok {
				fn.Ping = p
			} else if p, ok := oldPings[fmt.Sprintf("%s:%s:%d", fn.Protocol, fn.Server, fn.Port)]; ok {
				fn.Ping = p
			}
		}

		// Remember previous active node metadata before replacing subscription nodes
		if prev := findNodeByID(allNodes, curID); prev != nil {
			c := *prev
			prevActiveCopy = &c
		}
		for _, n := range allNodes {
			if n.SubscriptionID != id {
				preserved = append(preserved, n)
			}
		}
		preserved = append(preserved, fetchRes.Nodes...)
		return preserved
	}); err != nil {
		return nil, err
	}

	// Reconcile activeNodeID: exact/prefix match -> same-name in refreshed sub -> first node in refreshed sub -> preserved[0]
	a.mu.Lock()
	curID = a.activeNodeID
	var newActiveID string
	if matched := findNodeByID(preserved, curID); matched != nil {
		newActiveID = matched.ID
	} else if prevActiveCopy != nil && prevActiveCopy.SubscriptionID == id {
		for i := range fetchRes.Nodes {
			if strings.EqualFold(strings.TrimSpace(fetchRes.Nodes[i].Name), strings.TrimSpace(prevActiveCopy.Name)) {
				newActiveID = fetchRes.Nodes[i].ID
				break
			}
		}
		if newActiveID == "" && len(fetchRes.Nodes) > 0 {
			newActiveID = fetchRes.Nodes[0].ID
		}
	}
	if newActiveID == "" && len(preserved) > 0 {
		newActiveID = preserved[0].ID
	}
	idChanged := newActiveID != "" && newActiveID != curID
	if idChanged {
		a.activeNodeID = newActiveID
	}
	a.mu.Unlock()
	if idChanged {
		_ = a.saveActiveNodeID(newActiveID)
	}

	effectiveID := curID
	if idChanged {
		effectiveID = newActiveID
	}
	if prevActiveCopy != nil && prevActiveCopy.SubscriptionID == id {
		newActive := findNodeByID(preserved, effectiveID)
		activeConfigChanged := idChanged || newActive == nil || !nodesConfigEqual(*prevActiveCopy, *newActive)
		if activeConfigChanged && a.controller != nil && a.controller.IsRunning() {
			a.scheduleConfigReload()
		} else if idChanged {
			a.updateTrayStatus()
		}
	} else if idChanged {
		a.updateTrayStatus()
	}

	return fetchRes.Nodes, nil
}

func (a *App) RefreshAllSubscriptions() ([]models.Node, error) {
	_, err := a.refreshSubscriptions(a.storage.LoadSubscriptions())
	return a.storage.LoadNodes(), err
}

// refreshSubscriptions updates the given subscriptions and returns those that failed.
func (a *App) refreshSubscriptions(list []models.Subscription) (failed []models.Subscription, err error) {
	var errs []error
	for _, s := range list {
		if _, err := a.RefreshSubscription(s.ID); err != nil {
			failed = append(failed, s)
			errs = append(errs, fmt.Errorf("%s: %w", s.Name, err))
		}
	}
	return failed, errors.Join(errs...)
}

func (a *App) DeleteSubscription(id string) error {
	_ = a.storage.UpdateSubscriptions(func(list []models.Subscription) []models.Subscription {
		return slices.DeleteFunc(list, func(s models.Subscription) bool { return s.ID == id })
	})
	preserved := make([]models.Node, 0)
	err := a.storage.UpdateNodes(func(nodes []models.Node) []models.Node {
		for _, n := range nodes {
			if n.SubscriptionID != id {
				preserved = append(preserved, n)
			}
		}
		return preserved
	})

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
		_ = a.saveActiveNodeID(a.activeNodeID)
	}
	a.mu.Unlock()

	if len(preserved) == 0 && a.controller.IsRunning() {
		_, _, _ = a.ToggleVPN(false)
	} else if !foundActive && len(preserved) > 0 && a.controller.IsRunning() {
		a.scheduleConfigReload()
	} else if !foundActive {
		a.updateTrayStatus()
	}
	return err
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
	err := a.storage.SaveRules(rules)
	if err == nil && a.controller != nil && a.controller.IsRunning() {
		a.scheduleConfigReload()
	}
	return err
}

func (a *App) GetRunningApps() []models.ProcessInfo {
	rules := a.storage.LoadRules()
	return procmon.GetRunningApps(rules)
}

func (a *App) ToggleAppRule(path string, name string, enabled bool) error {
	err := a.storage.UpdateRules(func(rules []models.AppRule) []models.AppRule {
		for i := range rules {
			if strings.EqualFold(rules[i].Path, path) || strings.EqualFold(rules[i].Name, name) {
				rules[i].Enabled = enabled
				rules[i].IsEnabled = enabled
				return rules
			}
		}
		return append(rules, models.AppRule{
			Path:      path,
			Name:      name,
			Display:   strings.TrimSuffix(name, filepath.Ext(name)),
			Enabled:   enabled,
			IsEnabled: enabled,
		})
	})
	if err == nil && a.controller != nil && a.controller.IsRunning() {
		a.scheduleConfigReload()
	}
	return err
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

	changed := true
	if err := a.storage.UpdateRules(func(rules []models.AppRule) []models.AppRule {
		for i := range rules {
			if strings.EqualFold(rules[i].Path, path) {
				changed = !rules[i].Enabled || !rules[i].IsEnabled
				rules[i].Enabled = true
				rules[i].IsEnabled = true
				rule = rules[i]
				return rules
			}
		}
		return append(rules, rule)
	}); err != nil {
		return nil, err
	}
	if changed && a.controller != nil && a.controller.IsRunning() {
		a.scheduleConfigReload()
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
	params, _ := syscall.UTF16PtrFromString("--restart-wait")
	cwd, _ := syscall.UTF16PtrFromString(filepath.Dir(exe))

	releaseSingleInstanceMutex()

	ret, _, _ := procShellExecuteW.Call(
		0,
		uintptr(unsafe.Pointer(verb)),
		uintptr(unsafe.Pointer(file)),
		uintptr(unsafe.Pointer(params)),
		uintptr(unsafe.Pointer(cwd)),
		1, // SW_SHOWNORMAL
	)
	goruntime.KeepAlive(verb)
	goruntime.KeepAlive(file)
	goruntime.KeepAlive(params)
	goruntime.KeepAlive(cwd)
	if ret <= 32 {
		checkSingleInstanceMutex()
		return fmt.Errorf("повышение прав отменено или ошибка (код %d)", ret)
	}

	a.cancelConfigReload()

	a.closeTray()
	a.vpnMu.Lock()
	a.cancelConfigReload()
	a.wantVPN = false
	if a.controller != nil {
		_ = a.controller.Stop()
	}
	a.vpnMu.Unlock()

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
	if key == "auto_start" {
		if err := syncAutostart(val); err != nil {
			return err
		}
	}
	needsReload := false
	err := a.storage.UpdateSettings(func(s *models.Settings) { needsReload = applySmartRule(s, key, val) })
	if err != nil {
		return err
	}
	if key == "privacy_blur" || key == "warp_detour" {
		a.updateTrayStatus()
	}
	if needsReload {
		a.scheduleConfigReload()
	}
	if key == "kill_switch" && !val {
		a.releaseGuardIfIdle()
	}
	return nil
}

// applySmartRule sets one boolean setting and reports whether the running config depends on it.
func applySmartRule(s *models.Settings, key string, val bool) (needsReload bool) {
	switch key {
	case "bypass_ru":
		s.BypassRU = val
		needsReload = true
	case "adblock":
		s.AdBlock = val
		needsReload = true
	case "privacy_blur":
		s.PrivacyBlur = val
	case "auto_start":
		s.AutoStart = val
	case "minimize_to_tray":
		s.MinimizeToTray = val
	case "strict_route":
		s.StrictRoute = val
		needsReload = true
	case "bypass_lan":
		s.BypassLAN = val
		needsReload = true
	case "kill_switch":
		s.KillSwitch = val
		needsReload = true
	case "block_ipv6":
		s.BlockIPv6 = val
		needsReload = true
	case "warp_detour":
		s.WarpDetour = val
		needsReload = true
	case "auto_update_subs":
		s.AutoUpdateSubs = val
	}
	return needsReload
}

type presetDef struct {
	Name    string
	URL     string
	Action  string
	Domains []string
}

var builtinPresets = map[string]presetDef{
	"youtube_discord": {
		Name:    "YouTube & Discord Fix",
		URL:     "https://raw.githubusercontent.com/itdoginfo/allow-domains/main/Services/youtube.lst, https://raw.githubusercontent.com/itdoginfo/allow-domains/main/Services/discord.lst",
		Action:  "proxy",
		Domains: []string{"youtube.com", "googlevideo.com", "ytimg.com", "youtu.be", "ggpht.com", "discord.com", "discordapp.com", "discord.gg", "discord.media", "discordapp.net"},
	},
	"social_media": {
		Name:    "Соцсети (Instagram, X, Facebook)",
		URL:     "https://raw.githubusercontent.com/itdoginfo/allow-domains/main/Services/meta.lst, https://raw.githubusercontent.com/itdoginfo/allow-domains/main/Services/twitter.lst",
		Action:  "proxy",
		Domains: []string{"instagram.com", "cdninstagram.com", "facebook.com", "fbcdn.net", "twitter.com", "x.com", "t.co", "twimg.com", "threads.net"},
	},
	"ai_services": {
		Name:    "OpenAI & Claude",
		URL:     "https://raw.githubusercontent.com/v2fly/domain-list-community/master/data/openai, https://raw.githubusercontent.com/v2fly/domain-list-community/master/data/anthropic",
		Action:  "proxy",
		Domains: []string{"openai.com", "chatgpt.com", "oaistatic.com", "oaiusercontent.com", "claude.ai", "anthropic.com", "notion.so"},
	},
}

var legacyPresetURLMap = map[string]string{
	"https://raw.githubusercontent.com/runetfreedom/russia-v2ray-rules-dat/release/youtube.txt": builtinPresets["youtube_discord"].URL,
	"https://raw.githubusercontent.com/runetfreedom/russia-v2ray-rules-dat/release/meta.txt":    builtinPresets["social_media"].URL,
	"https://raw.githubusercontent.com/v2fly/domain-list-community/release/openai.txt":          builtinPresets["ai_services"].URL,
}

func (a *App) AddPresetList(presetKey string) (*models.CustomList, error) {
	p, ok := builtinPresets[presetKey]
	if !ok {
		return nil, fmt.Errorf("пресет не найден")
	}
	item := models.CustomList{
		ID:          fmt.Sprintf("preset-%s", presetKey),
		Name:        p.Name,
		URL:         p.URL,
		Action:      p.Action,
		Enabled:     true,
		Domains:     p.Domains,
		Count:       len(p.Domains),
		LastUpdated: "Встроенный набор",
	}
	added := true
	if err := a.storage.UpdateCustomLists(func(lists []models.CustomList) []models.CustomList {
		for _, cl := range lists {
			if cl.Name == p.Name || cl.ID == item.ID {
				item, added = cl, false
				return lists
			}
		}
		return append(lists, item)
	}); err != nil {
		return nil, err
	}
	if added {
		a.scheduleConfigReload()
	}
	return &item, nil
}

// addList appends a new list and applies it to the running connection.
func (a *App) addList(item models.CustomList) (*models.CustomList, error) {
	if err := a.storage.UpdateCustomLists(func(lists []models.CustomList) []models.CustomList {
		return append(lists, item)
	}); err != nil {
		return nil, err
	}
	a.scheduleConfigReload()
	return &item, nil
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

const maxCustomListBytes = 16 * 1024 * 1024

func fetchListSourceText(client *http.Client, urlOrPath string) (string, string, error) {
	parts := strings.Split(urlOrPath, ",")
	var chunks []string
	var normalizedParts []string

	for _, rawPart := range parts {
		part := strings.Trim(strings.TrimSpace(rawPart), "\"'")
		if part == "" {
			continue
		}
		if strings.HasPrefix(part, "http://") || strings.HasPrefix(part, "https://") {
			req, err := http.NewRequest("GET", part, nil)
			if err != nil {
				return "", "", fmt.Errorf("некорректный URL %s: %w", part, err)
			}
			req.Header.Set("User-Agent", "VibeVPN-Client")
			resp, err := client.Do(req)
			if err != nil {
				return "", "", fmt.Errorf("ошибка скачивания списка: %w", err)
			}
			bodyBytes, rErr := io.ReadAll(io.LimitReader(resp.Body, maxCustomListBytes))
			resp.Body.Close()
			if rErr != nil {
				return "", "", fmt.Errorf("ошибка чтения ответа: %w", rErr)
			}
			if resp.StatusCode != http.StatusOK {
				return "", "", fmt.Errorf("сервер вернул HTTP %d для %s", resp.StatusCode, part)
			}
			chunks = append(chunks, string(bodyBytes))
			normalizedParts = append(normalizedParts, part)
		} else {
			cleanPath := filepath.Clean(part)
			fi, err := os.Stat(cleanPath)
			if err != nil || fi.IsDir() {
				return "", "", fmt.Errorf("укажите корректный URL (https://...) или локальный путь к текстовому файлу")
			}
			data, err := os.ReadFile(cleanPath)
			if err != nil {
				return "", "", fmt.Errorf("ошибка чтения файла: %w", err)
			}
			chunks = append(chunks, string(data))
			normalizedParts = append(normalizedParts, cleanPath)
		}
	}

	if len(chunks) == 0 {
		return "", "", fmt.Errorf("пустой источник списка")
	}
	return strings.Join(chunks, "\n"), strings.Join(normalizedParts, ", "), nil
}

func (a *App) AddCustomList(name string, urlStr string, action string) (*models.CustomList, error) {
	name = strings.TrimSpace(name)
	urlStr = strings.TrimSpace(urlStr)
	if name == "" || urlStr == "" {
		return nil, fmt.Errorf("имя и URL / путь к файлу не могут быть пустыми")
	}
	if action == "" {
		action = "proxy"
	}

	client := &http.Client{Timeout: 15 * time.Second}
	combinedText, cleanSource, err := fetchListSourceText(client, urlStr)
	if err != nil {
		return nil, err
	}

	domains, ips := parseListLines(combinedText)
	if len(domains) == 0 && len(ips) == 0 {
		return nil, fmt.Errorf("в указанном источнике не найдено корректных доменов или IP-адресов")
	}

	listID := fmt.Sprintf("list-%d", time.Now().UnixMilli())
	newItem := models.CustomList{
		ID:          listID,
		Name:        name,
		URL:         cleanSource,
		Action:      action,
		Enabled:     true,
		Domains:     domains,
		IPs:         ips,
		Count:       len(domains) + len(ips),
		LastUpdated: time.Now().Format("02.01 15:04"),
	}

	return a.addList(newItem)
}

func (a *App) RefreshAllCustomLists() (int, error) {
	type download struct {
		url          string // source the rules were taken from
		domains, ips []string
	}
	downloads := map[string]download{}
	client := &http.Client{Timeout: 15 * time.Second}

	for _, cl := range a.storage.LoadCustomLists() {
		if cl.URL == "" {
			continue // manual list: nothing to download
		}
		source := cl.URL
		if migrated, ok := legacyPresetURLMap[strings.TrimSpace(source)]; ok {
			source = migrated
		}
		text, _, err := fetchListSourceText(client, source)
		if err != nil {
			continue
		}

		// Preserve seed domains for built-in presets so multi-service domains (e.g. notion.so) stay intact
		if presetKey, ok := strings.CutPrefix(cl.ID, "preset-"); ok {
			if p, ok := builtinPresets[presetKey]; ok && len(p.Domains) > 0 {
				text = strings.Join(p.Domains, "\n") + "\n" + text
			}
		}
		if domains, ips := parseListLines(text); len(domains) > 0 || len(ips) > 0 {
			downloads[cl.ID] = download{source, domains, ips}
		}
	}
	if len(downloads) == 0 {
		return 0, nil
	}

	// Apply to the current lists: the user may have added, edited or deleted some during the download
	updatedCount := 0
	err := a.storage.UpdateCustomLists(func(lists []models.CustomList) []models.CustomList {
		for i := range lists {
			d, ok := downloads[lists[i].ID]
			if !ok {
				continue
			}
			lists[i].URL = d.url
			lists[i].Domains, lists[i].IPs = d.domains, d.ips
			lists[i].Count = len(lists[i].AllDomains()) + len(lists[i].AllIPs())
			lists[i].LastUpdated = time.Now().Format("02.01 15:04")
			updatedCount++
		}
		return lists
	})
	if err != nil {
		return 0, err
	}
	if updatedCount > 0 {
		a.scheduleConfigReload()
	}
	return updatedCount, nil
}

func isValidDomainToken(s string) bool {
	if s == "" || len(s) > 253 {
		return false
	}
	if strings.ContainsAny(s, " \t\r\n<>\"'{}|\\^[]`:/?=") {
		return false
	}
	hasAlpha := false
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || r > 127 {
			hasAlpha = true
			break
		}
	}
	return hasAlpha
}

// parseListLines parses one rule per line: domains (domain: stripped; full:, keyword:, regexp: preserved),
// CIDRs, single IPs (-> /32 or /128). Skips blanks, comments (#, //), include: directives, v2fly @attrs, and invalid lines.
func parseListLines(text string) (domains, ips []string) {
	seen := map[string]bool{}
	for _, rawLine := range strings.Split(text, "\n") {
		l := strings.TrimSpace(strings.TrimPrefix(rawLine, "\uFEFF"))
		if l == "" || strings.HasPrefix(l, "#") || strings.HasPrefix(l, "//") {
			continue
		}

		isRegex := strings.HasPrefix(l, "regexp:")
		if !isRegex {
			if idx := strings.Index(l, " #"); idx != -1 {
				l = strings.TrimSpace(l[:idx])
			}
		}

		if strings.HasPrefix(l, "include:") {
			continue
		}

		// Handle v2fly trailing attributes like "ads-twitter.com @ads @cn", while rejecting prose like "404: Not Found"
		if !isRegex && strings.ContainsAny(l, " \t") {
			fields := strings.Fields(l)
			validAttrs := true
			for _, attr := range fields[1:] {
				if !strings.HasPrefix(attr, "@") {
					validAttrs = false
					break
				}
			}
			if !validAttrs {
				continue
			}
			l = fields[0]
		}

		if isRegex {
			expr := strings.TrimSpace(strings.TrimPrefix(l, "regexp:"))
			if expr == "" {
				continue
			}
			if _, err := regexp.Compile(expr); err != nil {
				continue
			}
			key := "regexp:" + expr
			if !seen[key] {
				seen[key] = true
				domains = append(domains, key)
			}
			continue
		}

		if strings.HasPrefix(l, "full:") {
			dom := strings.TrimSpace(strings.TrimPrefix(l, "full:"))
			if !isValidDomainToken(dom) {
				continue
			}
			key := "full:" + dom
			if !seen[key] {
				seen[key] = true
				domains = append(domains, key)
			}
			continue
		}

		if strings.HasPrefix(l, "keyword:") {
			kw := strings.TrimSpace(strings.TrimPrefix(l, "keyword:"))
			if kw == "" || strings.ContainsAny(kw, " \t<>\"'") {
				continue
			}
			key := "keyword:" + kw
			if !seen[key] {
				seen[key] = true
				domains = append(domains, key)
			}
			continue
		}

		l = strings.TrimSpace(strings.TrimPrefix(l, "domain:"))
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

		if !isIP && !isValidDomainToken(l) {
			continue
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

func (a *App) cancelConfigReload() {
	a.reloadMu.Lock()
	a.reloadGen++
	if a.reloadTimer != nil {
		a.reloadTimer.Stop()
		a.reloadTimer = nil
	}
	a.reloadMu.Unlock()
}

// scheduleConfigReload coalesces rapid setting/rule changes and hot-swaps sing-box under vpnMu if running.
func (a *App) scheduleConfigReload() {
	a.reloadMu.Lock()
	a.reloadGen++
	gen := a.reloadGen
	if a.reloadTimer != nil {
		a.reloadTimer.Stop()
	}
	a.reloadTimer = time.AfterFunc(350*time.Millisecond, func() {
		a.reloadIfRunning(gen)
	})
	a.reloadMu.Unlock()
}

func (a *App) reloadIfRunning(gen uint64) {
	a.vpnMu.Lock()
	defer a.vpnMu.Unlock()

	a.reloadMu.Lock()
	stale := a.reloadGen != gen
	a.reloadMu.Unlock()
	if stale || a.controller == nil || !a.controller.IsRunning() {
		return
	}
	if _, msg, err := a.toggleVPNLocked(true); err != nil {
		a.notifyUser(msg)
	}
}

// UpdateCustomList replaces a list's name, action and rules. For lists with a URL,
// content is the user's manual part only; the downloaded part is left untouched.
func (a *App) UpdateCustomList(id, name, action, content string) (*models.CustomList, error) {
	name, err := validateListInput(name, action)
	if err != nil {
		return nil, err
	}
	domains, ips := parseListLines(content)
	var updated *models.CustomList
	if err := a.storage.UpdateCustomLists(func(lists []models.CustomList) []models.CustomList {
		for i := range lists {
			if lists[i].ID != id {
				continue
			}
			cl := &lists[i]
			cl.Name, cl.Action = name, action
			if cl.URL == "" {
				cl.Domains, cl.IPs = domains, ips
			} else {
				cl.ManualDomains, cl.ManualIPs = domains, ips
			}
			cl.Count = len(cl.AllDomains()) + len(cl.AllIPs())
			cl.LastUpdated = time.Now().Format("02.01 15:04")
			result := *cl
			updated = &result
			break
		}
		return lists
	}); err != nil {
		return nil, err
	}
	if updated == nil {
		return nil, fmt.Errorf("список не найден")
	}
	if updated.Enabled {
		a.scheduleConfigReload()
	}
	return updated, nil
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
	return a.addList(newItem)
}

func (a *App) ToggleCustomList(id string, enabled bool) error {
	changed := false
	err := a.storage.UpdateCustomLists(func(lists []models.CustomList) []models.CustomList {
		for i := range lists {
			if lists[i].ID == id {
				lists[i].Enabled = enabled
				changed = true
				break
			}
		}
		return lists
	})
	if err == nil && changed {
		a.scheduleConfigReload()
	}
	return err
}

func (a *App) DeleteCustomList(id string) error {
	wasEnabled := false
	err := a.storage.UpdateCustomLists(func(lists []models.CustomList) []models.CustomList {
		return slices.DeleteFunc(lists, func(l models.CustomList) bool {
			if l.ID != id {
				return false
			}
			wasEnabled = wasEnabled || l.Enabled
			return true
		})
	})
	if err == nil && wasEnabled {
		a.scheduleConfigReload()
	}
	return err
}

// VPN Connection Control
func (a *App) ToggleVPN(enabled bool) (bool, string, error) {
	a.cancelConfigReload()
	a.vpnMu.Lock()
	defer a.vpnMu.Unlock()
	a.cancelConfigReload()
	return a.toggleVPNLocked(enabled)
}

func (a *App) toggleVPNLocked(enabled bool) (bool, string, error) {
	defer a.updateTrayStatus()

	if !enabled {
		a.wantVPN = false
		a.quickCrashes = 0
		if err := a.controller.Stop(); err != nil {
			return false, err.Error(), err
		}
		a.releaseGuardLocked()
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

	activeNode := findNodeByID(nodes, currentID)
	if activeNode == nil {
		activeNode = &nodes[0]
	}
	if activeNode.ID != currentID {
		a.mu.Lock()
		a.activeNodeID = activeNode.ID
		a.mu.Unlock()
		settings.ActiveNodeID = activeNode.ID
		_ = a.saveActiveNodeID(activeNode.ID)
	}

	rules := a.storage.LoadRules()
	settings.CustomLists = a.storage.LoadCustomLists()

	wantWarp := settings.WarpDetour && settings.SplitMode != "direct" && singbox.SupportsWarpDetour(activeNode)
	var warpErr error
	if wantWarp {
		var warpNode *models.Node
		for _, n := range nodes {
			proto := strings.ToLower(strings.TrimSpace(n.Protocol))
			isCloudflareWG := proto == "warp" || (proto == "wireguard" && (strings.Contains(strings.ToLower(n.Name), "warp") ||
				strings.HasPrefix(n.Server, "162.159.") || strings.HasPrefix(n.Server, "188.114.")))
			if isCloudflareWG && n.PrivateKey != "" {
				nCopy := n
				warpNode = &nCopy
				break
			}
		}
		if warpNode == nil {
			genNode, genErr := warp.GenerateWarp("AmneziaWG")
			if genErr == nil && genNode != nil {
				warpNode = genNode
				_ = a.storage.UpdateNodes(func(list []models.Node) []models.Node { return append(list, *genNode) })
			} else {
				warpErr = genErr
			}
		}
		a.builder.SetWarpNode(warpNode)
	} else {
		a.builder.SetWarpNode(nil)
	}

	hasIPv6 := singbox.HostHasIPv6()
	configBytes, err := a.builder.GenerateConfig(settings.SplitMode, rules, activeNode, settings)
	if err != nil {
		return false, fmt.Sprintf("Ошибка конфигурации: %v", err), err
	}

	if a.coreReady != nil {
		<-a.coreReady
	}
	if a.coreErr != nil {
		return false, a.coreErr.Error(), a.coreErr
	}

	// A config the core refuses must not replace a working connection.
	if err := a.controller.Check(configBytes); err != nil {
		return false, err.Error(), err
	}

	// The block goes up before the core (re)starts, so there is no unprotected moment.
	wasRunning := a.controller.IsRunning()
	wasGuarded := a.guard != nil
	if settings.KillSwitch && settings.SplitMode != "direct" {
		if err := a.engageGuardLocked(settings); err != nil {
			return false, err.Error(), err
		}
	}
	if err := a.controller.Start(configBytes); err != nil {
		if !wasGuarded {
			a.releaseGuardLocked()
		} else if a.guard != nil {
			err = fmt.Errorf("%w. Kill Switch блокирует интернет: подключитесь снова или выключите его в настройках", err)
		}
		if wasRunning && a.wantVPN {
			go a.reconnect(0) // the old connection is already closed
		}
		return false, fmt.Sprintf("Ошибка запуска sing-box: %v", err), err
	}
	a.wantVPN = true
	a.lastStart = time.Now()
	a.tunIPv6 = hasIPv6
	a.warpFailed.Store(wantWarp && !a.builder.WarpActive())
	if a.warpFailed.Load() {
		msg := a.tr("WARP не подключился, VPN работает без него", "WARP is not available, the VPN works without it")
		if warpErr != nil {
			msg += ": " + warpErr.Error()
		}
		a.notifyUser(msg)
	}
	if !settings.KillSwitch || settings.SplitMode == "direct" {
		a.releaseGuardLocked()
	}

	// Automatically measure live tunnel latency in background if ping is unknown
	if activeNode.Ping <= 0 {
		go func() {
			time.Sleep(500 * time.Millisecond)
			if a.controller.IsRunning() {
				_ = a.TestWebLatency()
			}
		}()
	}

	return true, "Подключено", nil
}

func trayProtocolLabel(n *models.Node) string {
	if n == nil {
		return "—"
	}
	if strings.Contains(strings.ToLower(n.Name), "warp") || n.Protocol == "awg" || n.Protocol == "amneziawg" {
		return "WARP"
	}
	if lbl := strings.TrimSpace(n.ProtocolLabel); lbl != "" {
		upper := strings.ToUpper(lbl)
		switch {
		case strings.Contains(upper, "VLESS"):
			return "VLESS"
		case strings.Contains(upper, "HYSTERIA"):
			return "Hysteria2"
		case strings.Contains(upper, "SHADOWSOCKS"):
			return "Shadowsocks"
		default:
			return lbl
		}
	}
	switch strings.ToLower(n.Protocol) {
	case "vless":
		return "VLESS"
	case "vmess":
		return "VMess"
	case "trojan":
		return "Trojan"
	case "shadowsocks", "ss":
		return "Shadowsocks"
	case "hysteria2", "hy2":
		return "Hysteria2"
	case "tuic":
		return "TUIC"
	case "wireguard", "wg":
		return "WireGuard"
	default:
		if n.Protocol != "" {
			return strings.ToUpper(n.Protocol)
		}
		return "VPN"
	}
}

func traySplitModeLabel(mode string, isEn bool) string {
	switch mode {
	case "whitelist":
		if isEn {
			return "Whitelist"
		}
		return "Только выбранные"
	case "blacklist":
		if isEn {
			return "Blacklist"
		}
		return "Кроме выбранных"
	case "global":
		if isEn {
			return "Global"
		}
		return "Весь трафик"
	case "direct":
		if isEn {
			return "Direct"
		}
		return "Напрямую"
	default:
		if isEn {
			return "Whitelist"
		}
		return "Только выбранные"
	}
}

func formatTraySpeed(bytesPerSec float64) string {
	if bytesPerSec < 1024 {
		return "0 KB/s"
	}
	if bytesPerSec < 1024*1024 {
		kb := bytesPerSec / 1024
		if kb < 10 {
			return fmt.Sprintf("%.1f KB/s", kb)
		}
		return fmt.Sprintf("%.0f KB/s", kb)
	}
	return fmt.Sprintf("%.1f MB/s", bytesPerSec/(1024*1024))
}

func (a *App) startTrayTooltipUpdater() {
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	wasRunning := false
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
		running := a.controller.IsRunning()
		if running || wasRunning {
			a.updateTrayStatus()
		}
		wasRunning = running
	}
}

func (a *App) updateTrayStatus() {
	tr := a.getTray()
	if tr == nil {
		return
	}
	running, _, down, up, _, _ := a.controller.GetStatus()
	isEn := a.effectiveLanguage() == "en"
	settings := a.storage.LoadSettings()

	a.mu.RLock()
	curID := a.activeNodeID
	a.mu.RUnlock()
	nodes := a.storage.LoadNodes()
	n := findNodeByID(nodes, curID)
	if n == nil && len(nodes) > 0 {
		n = &nodes[0]
	}

	proto := trayProtocolLabel(n)
	nodeLine := proto
	if running && n != nil && n.Ping > 0 {
		nodeLine = fmt.Sprintf("%s (%d ms)", proto, n.Ping)
	}

	modeLine := traySplitModeLabel(settings.SplitMode, isEn)
	if settings.WarpDetour && !(running && a.warpFailed.Load()) {
		modeLine += " · WARP Detour"
	}

	var tip string
	if running {
		if isEn {
			tip = fmt.Sprintf("Connected\nNode: %s\nMode: %s\n↓ %s  ↑ %s",
				nodeLine, modeLine, formatTraySpeed(float64(down)), formatTraySpeed(float64(up)))
		} else {
			tip = fmt.Sprintf("Подключено\nУзел: %s\nРежим: %s\n↓ %s  ↑ %s",
				nodeLine, modeLine, formatTraySpeed(float64(down)), formatTraySpeed(float64(up)))
		}
	} else {
		if isEn {
			tip = fmt.Sprintf("Disconnected\nNode: %s\nMode: %s", nodeLine, modeLine)
		} else {
			tip = fmt.Sprintf("Отключено\nУзел: %s\nРежим: %s", nodeLine, modeLine)
		}
	}
	tr.UpdateState(running, tip)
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
	n := findNodeByID(nodes, curID)
	if n == nil && len(nodes) > 0 {
		n = &nodes[0]
	}
	if n != nil {
		nodeName = n.Name
		serverIP = n.Server
		ping = n.Ping
		if n.ID != curID {
			a.mu.Lock()
			a.activeNodeID = n.ID
			a.mu.Unlock()
		}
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

		WarpFailed: running && a.warpFailed.Load(),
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

// TestWebLatency performs true end-to-end HTTPS 204 connectivity test (via active tunnel outbound when connected)
func (a *App) TestWebLatency() map[string]interface{} {
	start := time.Now()
	var latency int
	code := 204
	var err error

	a.mu.RLock()
	testedNodeID := a.activeNodeID
	a.mu.RUnlock()

	viaVPN := a.controller.IsRunning()
	if viaVPN {
		outboundTag := "proxy-out"
		if a.storage.LoadSettings().WarpDetour && !a.warpFailed.Load() &&
			singbox.SupportsWarpDetour(findNodeByID(a.storage.LoadNodes(), testedNodeID)) {
			outboundTag = "warp-detour"
		}
		latency, err = a.controller.MeasureProxyDelay(outboundTag, 4000*time.Millisecond)
		if err == nil {
			code = 204
		}
	} else {
		latency, code, err = pinger.PingWeb("https://cp.cloudflare.com/generate_204", 3500*time.Millisecond)
	}

	if err != nil {
		return map[string]interface{}{
			"ok":      false,
			"error":   err.Error(),
			"latency": 0,
			"code":    0,
			"target":  "Cloudflare",
			"via_vpn": viaVPN,
		}
	}

	ok := (code == 204 || code == 200) && latency > 0
	if ok && viaVPN { // without the VPN this is the latency of the ordinary connection, not of the node
		nodes := a.storage.LoadNodes()
		target := findNodeByID(nodes, testedNodeID)
		if target == nil && testedNodeID == "" && len(nodes) > 0 {
			target = &nodes[0]
		}
		if target != nil {
			targetID := target.ID
			a.savePings(map[string]int{targetID: latency})
			a.mu.RLock()
			stillSame := a.activeNodeID == testedNodeID
			a.mu.RUnlock()
			if stillSame && targetID != testedNodeID {
				a.mu.Lock()
				a.activeNodeID = targetID
				a.mu.Unlock()
				_ = a.saveActiveNodeID(targetID)
			}
		}
	}

	return map[string]interface{}{
		"ok":      ok,
		"latency": latency,
		"code":    code,
		"target":  "Cloudflare",
		"via_vpn": viaVPN,
		"time_ms": int(time.Since(start).Milliseconds()),
	}
}

// CheckPublicIP detects the current exit IP and country (routed through internal-probe SOCKS5 when VPN is active).
func (a *App) CheckPublicIP() map[string]interface{} {
	settings := a.storage.LoadSettings()
	viaVPN := a.controller.IsRunning() && settings.SplitMode != "direct"
	client := &http.Client{Timeout: 3500 * time.Millisecond}
	if a.controller.IsRunning() {
		proxyURL := &url.URL{
			Scheme: "socks5",
			User:   url.UserPassword(singbox.ProbeUser, singbox.ProbePass),
			Host:   fmt.Sprintf("127.0.0.1:%d", a.controller.ProbePort()),
		}
		tr := &http.Transport{
			Proxy: http.ProxyURL(proxyURL),
		}
		defer tr.CloseIdleConnections()
		client.Transport = tr
	}

	req, err := http.NewRequest("GET", "https://ipwho.is/", nil)
	if err == nil {
		req.Header.Set("User-Agent", "VibeVPN-Client")
		if resp, err := client.Do(req); err == nil {
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 32*1024))
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				var data struct {
					Success     bool   `json:"success"`
					IP          string `json:"ip"`
					Country     string `json:"country"`
					CountryCode string `json:"country_code"`
					Connection  struct {
						ISP string `json:"isp"`
					} `json:"connection"`
				}
				if json.Unmarshal(body, &data) == nil && data.Success && data.IP != "" {
					return map[string]interface{}{
						"ok":           true,
						"ip":           data.IP,
						"country":      data.Country,
						"country_code": data.CountryCode,
						"isp":          data.Connection.ISP,
						"via_vpn":      viaVPN,
					}
				}
			}
		}
	}

	// Fallback #1: ipinfo.io (returns IP + country code + org)
	if reqInfo, err := http.NewRequest("GET", "https://ipinfo.io/json", nil); err == nil {
		reqInfo.Header.Set("User-Agent", "VibeVPN-Client")
		reqInfo.Header.Set("Accept", "application/json")
		if respInfo, err := client.Do(reqInfo); err == nil {
			bodyInfo, _ := io.ReadAll(io.LimitReader(respInfo.Body, 16*1024))
			respInfo.Body.Close()
			if respInfo.StatusCode == http.StatusOK {
				var info struct {
					IP      string `json:"ip"`
					Country string `json:"country"`
					Org     string `json:"org"`
				}
				if json.Unmarshal(bodyInfo, &info) == nil && info.IP != "" {
					return map[string]interface{}{
						"ok":           true,
						"ip":           info.IP,
						"country":      "",
						"country_code": info.Country,
						"isp":          info.Org,
						"via_vpn":      viaVPN,
					}
				}
			}
		}
	}

	// Fallback #2: ipify (IP only)
	req2, err := http.NewRequest("GET", "https://api.ipify.org?format=json", nil)
	if err != nil {
		return map[string]interface{}{"ok": false, "error": err.Error(), "via_vpn": viaVPN}
	}
	req2.Header.Set("User-Agent", "VibeVPN-Client")
	resp2, err := client.Do(req2)
	if err != nil {
		return map[string]interface{}{"ok": false, "error": err.Error(), "via_vpn": viaVPN}
	}
	body2, _ := io.ReadAll(io.LimitReader(resp2.Body, 4096))
	resp2.Body.Close()

	if resp2.StatusCode != http.StatusOK {
		return map[string]interface{}{"ok": false, "error": fmt.Sprintf("HTTP %d", resp2.StatusCode), "via_vpn": viaVPN}
	}

	var ipify struct {
		IP string `json:"ip"`
	}
	if err := json.Unmarshal(body2, &ipify); err != nil || ipify.IP == "" {
		return map[string]interface{}{"ok": false, "error": "не удалось определить IP", "via_vpn": viaVPN}
	}
	return map[string]interface{}{
		"ok":           true,
		"ip":           ipify.IP,
		"country":      "",
		"country_code": "",
		"isp":          "",
		"via_vpn":      viaVPN,
	}
}

// SelectFastestNode finds and activates the node with the lowest ping
func (a *App) SelectFastestNode() (*models.Node, error) {
	nodes := a.storage.LoadNodes()
	if len(nodes) == 0 {
		return nil, fmt.Errorf("no nodes available")
	}

	hasPing := false
	hasUnpinged := false
	for _, n := range nodes {
		if n.Ping > 0 {
			hasPing = true
		} else {
			hasUnpinged = true
		}
	}

	a.mu.RLock()
	lastPing := a.lastFullPing
	a.mu.RUnlock()

	if !hasPing || (hasUnpinged && time.Since(lastPing) > 2*time.Minute) {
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

	if err := a.SetActiveNodeID(bestNode.ID); err != nil {
		return bestNode, err
	}

	return bestNode, nil
}

var warpToggleMu sync.Mutex

// ToggleWarpDetour toggles Cloudflare WARP egress routing for proxy nodes
func (a *App) ToggleWarpDetour() (bool, error) {
	warpToggleMu.Lock()
	defer warpToggleMu.Unlock()

	var settings models.Settings
	if err := a.storage.UpdateSettings(func(s *models.Settings) {
		s.WarpDetour = !s.WarpDetour
		settings = *s
	}); err != nil {
		return false, err
	}

	if a.controller.IsRunning() {
		if _, msg, err := a.ToggleVPN(true); err != nil {
			settings.WarpDetour = !settings.WarpDetour
			_ = a.storage.UpdateSettings(func(s *models.Settings) { s.WarpDetour = settings.WarpDetour })
			a.updateTrayStatus()
			return settings.WarpDetour, fmt.Errorf("%s", msg)
		}
	} else {
		a.updateTrayStatus()
	}
	return settings.WarpDetour, nil
}

// ToggleKillSwitch toggles leak prevention and strict routing
func (a *App) ToggleKillSwitch() (bool, error) {
	var settings models.Settings
	if err := a.storage.UpdateSettings(func(s *models.Settings) {
		s.KillSwitch = !s.KillSwitch
		settings = *s
	}); err != nil {
		return false, err
	}

	if a.controller.IsRunning() {
		if _, msg, err := a.ToggleVPN(true); err != nil {
			settings.KillSwitch = !settings.KillSwitch
			_ = a.storage.UpdateSettings(func(s *models.Settings) { s.KillSwitch = settings.KillSwitch })
			a.updateTrayStatus()
			return settings.KillSwitch, fmt.Errorf("%s", msg)
		}
	} else {
		a.updateTrayStatus()
	}
	if !settings.KillSwitch {
		a.releaseGuardIfIdle()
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

	if err := os.WriteFile(savePath, data, 0600); err != nil {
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
	if profile.Version == "" && profile.Settings.SplitMode == "" &&
		len(profile.Nodes) == 0 && len(profile.Subscriptions) == 0 &&
		len(profile.AppRules) == 0 && len(profile.CustomLists) == 0 {
		return "", fmt.Errorf("файл не содержит данных резервной копии VibeVPN")
	}

	oldSettings := a.storage.LoadSettings()
	if profile.Settings.SplitMode != "" {
		if err := a.storage.SaveSettings(profile.Settings); err != nil {
			return "", fmt.Errorf("ошибка сохранения настроек: %w", err)
		}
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

	nodes := a.storage.LoadNodes()
	a.mu.RLock()
	curID := a.activeNodeID
	a.mu.RUnlock()
	if len(nodes) > 0 && findNodeByID(nodes, curID) == nil {
		newID := nodes[0].ID
		a.mu.Lock()
		a.activeNodeID = newID
		a.mu.Unlock()
		_ = a.saveActiveNodeID(newID)
	} else if len(nodes) == 0 {
		a.mu.Lock()
		a.activeNodeID = ""
		a.mu.Unlock()
	}

	newSettings := a.storage.LoadSettings()
	if !newSettings.KillSwitch {
		a.releaseGuardIfIdle()
	}
	if oldSettings.AutoStart != newSettings.AutoStart {
		_ = syncAutostart(newSettings.AutoStart)
	}
	if oldSettings.Theme != newSettings.Theme {
		if tr := a.getTray(); tr != nil {
			tr.SetTheme(newSettings.Theme)
		}
	}
	a.updateTrayStatus()
	if a.controller != nil && a.controller.IsRunning() {
		a.scheduleConfigReload()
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

	// Settings are read on every check, so changes apply without a restart.
	const checkEvery, retryAfter = 10 * time.Minute, time.Hour
	ticker := time.NewTicker(checkEvery)
	defer ticker.Stop()

	var lastRun, lastTry time.Time
	var failed []models.Subscription
	for {
		settings := a.storage.LoadSettings()
		interval := 24 * time.Hour
		if settings.AutoUpdateIntervalHours > 0 {
			interval = time.Duration(settings.AutoUpdateIntervalHours) * time.Hour
		}
		var due []models.Subscription
		if settings.AutoUpdateSubs {
			if time.Since(lastRun) >= interval {
				due = a.storage.LoadSubscriptions()
				lastRun = time.Now()
			} else if time.Since(lastTry) >= retryAfter {
				due = failed
			}
		}
		if len(due) > 0 {
			lastTry = time.Now()
			failed, _ = a.refreshSubscriptions(due)
			if a.ctx != nil {
				runtime.EventsEmit(a.ctx, "subscriptions-updated")
			}
		}

		if a.ctx != nil {
			select {
			case <-a.ctx.Done():
				return
			case <-ticker.C:
			}
		} else {
			<-ticker.C
		}
	}
}
