package main

import (
	"compress/gzip"
	"context"
	"embed"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	goruntime "runtime"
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

const AppVersion = "v1.2.4"

//go:embed assets/core/sing-box.exe.gz assets/core/wintun.dll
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
	activeNodeID string
	mu           sync.RWMutex
	lastFullPing time.Time
	vpnMu        sync.Mutex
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
	app.controller.SetOnStateChange(app.updateTrayStatus)
	if !isBindingsBuild {
		go app.unpackEmbeddedCore()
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
			_ = autostart.Enable()
		}()
	}
	go a.initTrayAsync(settings)
	go a.startSubscriptionAutoUpdater()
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
		if a.ctx != nil {
			runtime.Quit(a.ctx)
		}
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

func (a *App) unpackEmbeddedCore() {
	defer close(a.coreReady)

	appData := a.storage.GetAppDir()
	coreDir := filepath.Join(appData, "core")
	_ = os.MkdirAll(coreDir, 0755)

	versionFile := filepath.Join(coreDir, ".core_version")
	verBytes, _ := os.ReadFile(versionFile)
	versionMismatch := strings.TrimSpace(string(verBytes)) != AppVersion

	unpackRawIfChanged := func(srcPath, dstPath string, perm os.FileMode) bool {
		f, err := embeddedCore.Open(srcPath)
		if err != nil {
			return false
		}
		srcInfo, err := f.Stat()
		if err != nil {
			f.Close()
			return false
		}
		if !versionMismatch {
			if dstInfo, err := os.Stat(dstPath); err == nil && dstInfo.Size() == srcInfo.Size() && dstInfo.Size() > 0 {
				f.Close()
				return true
			}
		}
		tmpPath := dstPath + ".tmp"
		out, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, perm)
		if err != nil {
			f.Close()
			return false
		}
		_, copyErr := io.Copy(out, f)
		f.Close()
		closeErr := out.Close()
		if copyErr != nil || closeErr != nil {
			_ = os.Remove(tmpPath)
			return false
		}
		if err := os.Rename(tmpPath, dstPath); err != nil {
			_ = os.Remove(tmpPath)
			return false
		}
		return true
	}

	unpackGzipIfChanged := func(srcPath, dstPath string, perm os.FileMode) bool {
		f, err := embeddedCore.Open(srcPath)
		if err != nil {
			return false
		}
		defer f.Close()

		srcInfo, err := f.Stat()
		if err != nil || srcInfo.Size() < 4 {
			return false
		}
		rs, ok := f.(io.ReadSeeker)
		if !ok {
			return false
		}

		if !versionMismatch {
			var trailer [4]byte
			if _, err := rs.Seek(-4, io.SeekEnd); err == nil {
				if _, err := io.ReadFull(rs, trailer[:]); err == nil {
					expectedSize := int64(binary.LittleEndian.Uint32(trailer[:]))
					if expectedSize > 0 {
						if dstInfo, err := os.Stat(dstPath); err == nil && dstInfo.Size() == expectedSize {
							return true
						}
					}
				}
			}
			if _, err := rs.Seek(0, io.SeekStart); err != nil {
				return false
			}
		}

		gzr, err := gzip.NewReader(rs)
		if err != nil {
			return false
		}
		defer gzr.Close()

		tmpPath := dstPath + ".tmp"
		out, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, perm)
		if err != nil {
			return false
		}
		_, copyErr := io.Copy(out, gzr)
		closeErr := out.Close()
		if copyErr != nil || closeErr != nil {
			_ = os.Remove(tmpPath)
			return false
		}
		if err := os.Rename(tmpPath, dstPath); err != nil {
			_ = os.Remove(tmpPath)
			return false
		}
		return true
	}

	okCore := unpackGzipIfChanged("assets/core/sing-box.exe.gz", filepath.Join(coreDir, "sing-box.exe"), 0755)
	okTun := unpackRawIfChanged("assets/core/wintun.dll", filepath.Join(coreDir, "wintun.dll"), 0644)
	if versionMismatch && okCore && okTun {
		_ = os.WriteFile(versionFile, []byte(AppVersion), 0644)
	}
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

	a.closeTray()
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
	a.mu.Lock()
	if settings.ActiveNodeID != "" {
		a.activeNodeID = settings.ActiveNodeID
	} else {
		settings.ActiveNodeID = a.activeNodeID
	}
	a.mu.Unlock()

	oldSettings := a.storage.LoadSettings()
	if oldSettings.AutoStart != settings.AutoStart {
		if err := autostart.Sync(settings.AutoStart); err != nil {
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
	}
	return err
}

func (a *App) SetTheme(theme string) error {
	s := a.storage.LoadSettings()
	s.Theme = theme
	if err := a.storage.SaveSettings(s); err != nil {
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
		return nil, fmt.Errorf("не удалось разобрать ссылку узла")
	}

	nodes := a.storage.LoadNodes()
	// Check if exact same node already exists (by content-hashed ID, allowing multiple SNI/UUIDs on same Server:Port)
	for _, n := range nodes {
		if n.ID == node.ID {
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
	wasActive := a.activeNodeID == id
	if wasActive {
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

	err := a.storage.SaveNodes(updated)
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

	// Re-load fresh nodes after network I/O so concurrent adds/refreshes are preserved
	fresh := a.storage.LoadNodes()
	for i := range fresh {
		if p, ok := res[fresh[i].ID]; ok {
			fresh[i].Ping = p
		}
	}
	_ = a.storage.SaveNodes(fresh)
	a.mu.Lock()
	a.lastFullPing = time.Now()
	a.mu.Unlock()
	return res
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
	fresh := a.storage.LoadNodes()
	for i := range fresh {
		if fresh[i].ID == id {
			fresh[i].Ping = p
			_ = a.storage.SaveNodes(fresh)
			break
		}
	}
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

	// Reload fresh subscriptions after network I/O so concurrent adds/deletes are preserved
	freshSubs := a.storage.LoadSubscriptions()
	targetIdx := -1
	for i := range freshSubs {
		if freshSubs[i].ID == id {
			targetIdx = i
			break
		}
	}
	if targetIdx == -1 {
		return nil, fmt.Errorf("подписка была удалена")
	}

	freshSubs[targetIdx].UpdatedAt = time.Now().Format("02.01 15:04")
	freshSubs[targetIdx].Count = len(fetchRes.Nodes)
	freshSubs[targetIdx].Upload = fetchRes.Upload
	freshSubs[targetIdx].Download = fetchRes.Download
	freshSubs[targetIdx].Total = fetchRes.Total
	freshSubs[targetIdx].Expire = fetchRes.Expire
	freshSubs[targetIdx].HasUserInfo = fetchRes.HasUserInfo
	_ = a.storage.SaveSubscriptions(freshSubs)

	// Replace nodes for this sub while preserving measured pings
	allNodes := a.storage.LoadNodes()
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
	a.mu.RLock()
	curID := a.activeNodeID
	a.mu.RUnlock()
	var prevActiveCopy *models.Node
	if prev := findNodeByID(allNodes, curID); prev != nil {
		c := *prev
		prevActiveCopy = &c
	}

	var preserved []models.Node
	for _, n := range allNodes {
		if n.SubscriptionID != id {
			preserved = append(preserved, n)
		}
	}
	preserved = append(preserved, fetchRes.Nodes...)
	_ = a.storage.SaveNodes(preserved)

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
		s := a.storage.LoadSettings()
		s.ActiveNodeID = newActiveID
		_ = a.storage.SaveSettings(s)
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

	err := a.storage.SaveNodes(preserved)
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
	err := a.storage.SaveRules(rules)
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

	rules := a.storage.LoadRules()
	for i := range rules {
		if strings.EqualFold(rules[i].Path, path) {
			if !rules[i].Enabled || !rules[i].IsEnabled {
				rules[i].Enabled = true
				rules[i].IsEnabled = true
				if err := a.storage.SaveRules(rules); err != nil {
					return nil, err
				}
				if a.controller != nil && a.controller.IsRunning() {
					a.scheduleConfigReload()
				}
			}
			existing := rules[i]
			return &existing, nil
		}
	}
	rules = append(rules, rule)
	if err := a.storage.SaveRules(rules); err != nil {
		return nil, err
	}
	if a.controller != nil && a.controller.IsRunning() {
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
	s := a.storage.LoadSettings()
	needsReload := false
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
		if err := autostart.Sync(val); err != nil {
			return err
		}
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
	default:
		// Fallback for any other boolean key
	}
	err := a.storage.SaveSettings(s)
	if err == nil {
		if key == "privacy_blur" || key == "warp_detour" {
			a.updateTrayStatus()
		}
		if needsReload {
			a.scheduleConfigReload()
		}
	}
	return err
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
	lists := a.storage.LoadCustomLists()

	p, ok := builtinPresets[presetKey]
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
	a.scheduleConfigReload()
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

	lists := a.storage.LoadCustomLists()
	lists = append(lists, newItem)
	if err := a.storage.SaveCustomLists(lists); err != nil {
		return nil, err
	}
	a.scheduleConfigReload()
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
		if migrated, ok := legacyPresetURLMap[strings.TrimSpace(lists[i].URL)]; ok {
			lists[i].URL = migrated
		}

		combinedText, _, err := fetchListSourceText(client, lists[i].URL)
		if err != nil {
			continue
		}

		// Preserve seed domains for built-in presets so multi-service domains (e.g. notion.so) stay intact
		if strings.HasPrefix(lists[i].ID, "preset-") {
			presetKey := strings.TrimPrefix(lists[i].ID, "preset-")
			if p, ok := builtinPresets[presetKey]; ok && len(p.Domains) > 0 {
				combinedText = strings.Join(p.Domains, "\n") + "\n" + combinedText
			}
		}

		domains, ips := parseListLines(combinedText)
		if len(domains) > 0 || len(ips) > 0 {
			lists[i].Domains = domains
			lists[i].IPs = ips
			lists[i].Count = len(lists[i].AllDomains()) + len(lists[i].AllIPs())
			lists[i].LastUpdated = time.Now().Format("02.01 15:04")
			updatedCount++
		}
	}
	_ = a.storage.SaveCustomLists(lists)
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
	_, _, _ = a.toggleVPNLocked(true)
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
			a.scheduleConfigReload()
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
	a.scheduleConfigReload()
	return &newItem, nil
}

func (a *App) ToggleCustomList(id string, enabled bool) error {
	lists := a.storage.LoadCustomLists()
	changed := false
	for i := range lists {
		if lists[i].ID == id {
			lists[i].Enabled = enabled
			changed = true
			break
		}
	}
	err := a.storage.SaveCustomLists(lists)
	if err == nil && changed {
		a.scheduleConfigReload()
	}
	return err
}

func (a *App) DeleteCustomList(id string) error {
	lists := a.storage.LoadCustomLists()
	var updated []models.CustomList
	wasEnabled := false
	for _, l := range lists {
		if l.ID == id {
			if l.Enabled {
				wasEnabled = true
			}
			continue
		}
		updated = append(updated, l)
	}
	err := a.storage.SaveCustomLists(updated)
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

	activeNode := findNodeByID(nodes, currentID)
	if activeNode == nil {
		activeNode = &nodes[0]
	}
	if activeNode.ID != currentID {
		a.mu.Lock()
		a.activeNodeID = activeNode.ID
		a.mu.Unlock()
		settings.ActiveNodeID = activeNode.ID
		_ = a.storage.SaveSettings(settings)
	}

	rules := a.storage.LoadRules()
	settings.CustomLists = a.storage.LoadCustomLists()

	if settings.WarpDetour {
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
				nodes = append(nodes, *genNode)
				_ = a.storage.SaveNodes(nodes)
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

	if a.coreReady != nil {
		<-a.coreReady
	}
	if err := a.controller.Start(configBytes); err != nil {
		return false, fmt.Sprintf("Ошибка запуска sing-box: %v", err), err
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
	if settings.WarpDetour {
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
		lowerName := strings.ToLower(asset.Name)
		if !strings.HasSuffix(lowerName, ".exe") {
			continue
		}
		if downloadURL == "" || strings.Contains(lowerName, "vibevpn") || strings.Contains(lowerName, "vpn") {
			downloadURL = asset.BrowserDownloadURL
			assetSize = asset.Size
			if strings.Contains(lowerName, "vibevpn") {
				break
			}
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

	// Validate update source URL (HTTPS + official GitHub release hosts/repo)
	parsedURL, err := url.Parse(downloadURL)
	if err != nil {
		return fmt.Errorf("некорректная ссылка: %w", err)
	}
	if !strings.EqualFold(parsedURL.Scheme, "https") {
		return fmt.Errorf("обновление разрешено только по HTTPS")
	}
	host := strings.ToLower(parsedURL.Hostname())
	allowedHost := host == "github.com" ||
		strings.HasSuffix(host, ".github.com") ||
		host == "githubusercontent.com" ||
		strings.HasSuffix(host, ".githubusercontent.com")
	if !allowedHost {
		return fmt.Errorf("неразрешенный источник обновления: %s", host)
	}
	if host == "github.com" && !strings.HasPrefix(strings.ToLower(parsedURL.Path), "/zalupacode228/vibe-vpn/") {
		return fmt.Errorf("неразрешенный репозиторий обновления")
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

	if (totalSize > 0 && downloaded != totalSize) || downloaded < 5*1024*1024 {
		os.Remove(tempExe)
		return fmt.Errorf("скачанный файл поврежден или неполный (%d байт)", downloaded)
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

	// Cancel pending reloads and cleanly close tray & sing-box before replacing binary
	a.cancelConfigReload()

	a.vpnMu.Lock()
	a.cancelConfigReload()
	if a.controller != nil {
		_ = a.controller.Stop()
	}
	a.vpnMu.Unlock()
	a.closeTray()
	releaseSingleInstanceMutex()

	// PowerShell script to wait for this process to exit, move new exe over old exe, and start it
	escapedTemp := strings.ReplaceAll(tempExe, "'", "''")
	escapedCur := strings.ReplaceAll(curExe, "'", "''")
	psScript := fmt.Sprintf(`
Start-Sleep -Milliseconds 600
$moved = $false
$attempts = 0
while ($attempts -lt 40) {
    try {
        Move-Item -LiteralPath '%s' -Destination '%s' -Force -ErrorAction Stop
        $moved = $true
        break
    } catch {
        Start-Sleep -Milliseconds 300
        $attempts++
    }
}
if (-not $moved) {
    Remove-Item -LiteralPath '%s' -Force -ErrorAction SilentlyContinue
}
Start-Process -FilePath '%s' -ArgumentList '--restart-wait'
`, escapedTemp, escapedCur, escapedTemp, escapedCur)

	cmd := exec.Command("powershell.exe", "-WindowStyle", "Hidden", "-NoProfile", "-Command", psScript)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CreationFlags: 0x08000000, // CREATE_NO_WINDOW
	}

	if err := cmd.Start(); err != nil {
		tryAcquireSingleInstanceMutex()
		return fmt.Errorf("не удалось запустить процесс обновления: %w", err)
	}

	go func() {
		time.Sleep(300 * time.Millisecond)
		os.Exit(0)
	}()

	return nil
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

	if a.controller.IsRunning() {
		settings := a.storage.LoadSettings()
		nodes := a.storage.LoadNodes()

		outboundTag := "proxy-out"
		if settings.WarpDetour {
			if n := findNodeByID(nodes, testedNodeID); n != nil {
				p := strings.ToLower(strings.TrimSpace(n.Protocol))
				if p != "wireguard" && p != "warp" && p != "masque" && n.PrivateKey == "" {
					outboundTag = "warp-detour"
				}
			}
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
		}
	}

	ok := (code == 204 || code == 200) && latency > 0
	if ok {
		nodes := a.storage.LoadNodes()
		target := findNodeByID(nodes, testedNodeID)
		if target == nil && testedNodeID == "" && len(nodes) > 0 {
			target = &nodes[0]
		}
		if target != nil {
			targetID := target.ID
			for i := range nodes {
				if nodes[i].ID == targetID {
					nodes[i].Ping = latency
					_ = a.storage.SaveNodes(nodes)
					break
				}
			}
			a.mu.RLock()
			stillSame := a.activeNodeID == testedNodeID
			a.mu.RUnlock()
			if stillSame && targetID != testedNodeID {
				a.mu.Lock()
				a.activeNodeID = targetID
				a.mu.Unlock()
				s := a.storage.LoadSettings()
				s.ActiveNodeID = targetID
				_ = a.storage.SaveSettings(s)
			}
		}
	}

	return map[string]interface{}{
		"ok":      ok,
		"latency": latency,
		"code":    code,
		"target":  "Cloudflare",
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
			Host:   fmt.Sprintf("127.0.0.1:%d", singbox.ProbePort),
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

	a.mu.Lock()
	a.activeNodeID = bestNode.ID
	a.mu.Unlock()

	settings := a.storage.LoadSettings()
	settings.ActiveNodeID = bestNode.ID
	_ = a.storage.SaveSettings(settings)

	// If VPN is currently connected, hot-switch with the new active node
	if a.controller.IsRunning() {
		if _, msg, err := a.ToggleVPN(true); err != nil {
			return bestNode, fmt.Errorf("%s", msg)
		}
	} else {
		a.updateTrayStatus()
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
		if _, msg, err := a.ToggleVPN(true); err != nil {
			settings.WarpDetour = !settings.WarpDetour
			_ = a.storage.SaveSettings(settings)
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
	settings := a.storage.LoadSettings()
	settings.KillSwitch = !settings.KillSwitch
	if err := a.storage.SaveSettings(settings); err != nil {
		return false, err
	}

	if a.controller.IsRunning() {
		if _, msg, err := a.ToggleVPN(true); err != nil {
			settings.KillSwitch = !settings.KillSwitch
			_ = a.storage.SaveSettings(settings)
			a.updateTrayStatus()
			return settings.KillSwitch, fmt.Errorf("%s", msg)
		}
	} else {
		a.updateTrayStatus()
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
		s := a.storage.LoadSettings()
		s.ActiveNodeID = newID
		_ = a.storage.SaveSettings(s)
	} else if len(nodes) == 0 {
		a.mu.Lock()
		a.activeNodeID = ""
		a.mu.Unlock()
	}

	newSettings := a.storage.LoadSettings()
	if oldSettings.AutoStart != newSettings.AutoStart {
		_ = autostart.Sync(newSettings.AutoStart)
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
