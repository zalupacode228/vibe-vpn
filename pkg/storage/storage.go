package storage

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"vibe-go/pkg/models"
)

type Storage struct {
	mu            sync.RWMutex
	appDir        string
	settingsPath  string
	nodesPath     string
	subsPath      string
	rulesPath     string
	listsPath     string
	settingsCache *models.Settings
	nodesCache    []models.Node
	nodesCached   bool
}

func NewStorage() *Storage {
	appData := os.Getenv("APPDATA")
	if appData == "" {
		appData = "."
	}
	return NewStorageWithDir(filepath.Join(appData, "VPN"))
}

func NewStorageWithDir(dir string) *Storage {
	_ = os.MkdirAll(dir, 0755)

	return &Storage{
		appDir:       dir,
		settingsPath: filepath.Join(dir, "settings.json"),
		nodesPath:    filepath.Join(dir, "nodes.json"),
		subsPath:     filepath.Join(dir, "subscriptions.json"),
		rulesPath:    filepath.Join(dir, "saved_rules.json"),
		listsPath:    filepath.Join(dir, "custom_lists.json"),
	}
}

func (s *Storage) GetAppDir() string {
	return s.appDir
}

func (s *Storage) LoadSettings() models.Settings {
	s.mu.RLock()
	if s.settingsCache != nil {
		cached := *s.settingsCache
		s.mu.RUnlock()
		return cached
	}
	s.mu.RUnlock()

	s.mu.Lock()
	defer s.mu.Unlock()
	return s.loadSettingsLocked()
}

func (s *Storage) loadSettingsLocked() models.Settings {
	if s.settingsCache != nil {
		return *s.settingsCache
	}

	defaultSettings := models.Settings{
		Language:                "auto",
		Theme:                   "classic",
		SplitMode:               "whitelist",
		PrivacyBlur:             false,
		AutoStart:               false,
		MinimizeToTray:          true,
		StrictRoute:             false,
		BypassLAN:               true,
		BypassRU:                false,
		MTU:                     1400,
		TunMTU:                  1400,
		RemoteDNS:               "https://1.1.1.1/dns-query",
		DirectDNS:               "local",
		UserAgent:               "v2rayNG/1.8.5",
		HWID:                    GetMachineHWID(),
		AutoUpdateSubs:          true,
		AutoUpdateIntervalHours: 24,
		KillSwitch:              false,
		WarpDetour:              false,
	}

	data, err := os.ReadFile(s.settingsPath)
	if err != nil {
		copyVal := defaultSettings
		s.settingsCache = &copyVal
		return defaultSettings
	}

	loaded := defaultSettings
	if err := json.Unmarshal(data, &loaded); err != nil {
		keepCorrupt(s.settingsPath, data)
		copyVal := defaultSettings
		s.settingsCache = &copyVal
		return defaultSettings
	}
	if loaded.Language == "" {
		loaded.Language = "auto"
	}
	if loaded.Theme == "" {
		loaded.Theme = "classic"
	}
	if loaded.SplitMode == "" {
		loaded.SplitMode = "whitelist"
	}
	if loaded.MTU == 0 {
		if loaded.TunMTU != 0 {
			loaded.MTU = loaded.TunMTU
		} else {
			loaded.MTU = 1400
		}
	}
	if loaded.UserAgent == "" {
		loaded.UserAgent = "v2rayNG/1.8.5"
	}
	if loaded.HWID == "" {
		loaded.HWID = GetMachineHWID()
	}
	copyVal := loaded
	s.settingsCache = &copyVal
	return loaded
}

func (s *Storage) SaveSettings(settings models.Settings) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.saveSettingsLocked(settings)
}

// UpdateSettings changes settings atomically: no other write can happen between the read and the save.
// fn must not call other Storage methods.
func (s *Storage) UpdateSettings(fn func(*models.Settings)) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	settings := s.loadSettingsLocked()
	fn(&settings)
	return s.saveSettingsLocked(settings)
}

func (s *Storage) saveSettingsLocked(settings models.Settings) error {
	s.settingsCache = nil

	// Read existing map to keep other properties untouched
	var existing map[string]interface{}
	if data, err := os.ReadFile(s.settingsPath); err == nil {
		_ = json.Unmarshal(data, &existing)
	}
	if existing == nil {
		existing = make(map[string]interface{})
	}

	existing["language"] = settings.Language
	existing["theme"] = settings.Theme
	existing["split_mode"] = settings.SplitMode
	existing["active_node_id"] = settings.ActiveNodeID
	existing["privacy_blur"] = settings.PrivacyBlur
	existing["auto_start"] = settings.AutoStart
	existing["minimize_to_tray"] = settings.MinimizeToTray
	existing["strict_route"] = settings.StrictRoute
	existing["bypass_lan"] = settings.BypassLAN
	existing["bypass_ru"] = settings.BypassRU
	existing["adblock"] = settings.AdBlock
	existing["mtu"] = settings.MTU
	existing["remote_dns"] = settings.RemoteDNS
	existing["direct_dns"] = settings.DirectDNS
	existing["user_agent"] = settings.UserAgent
	existing["hwid"] = settings.HWID
	existing["kill_switch"] = settings.KillSwitch
	existing["block_ipv6"] = settings.BlockIPv6
	existing["warp_detour"] = settings.WarpDetour
	existing["auto_update_subs"] = settings.AutoUpdateSubs
	existing["auto_update_interval_hours"] = settings.AutoUpdateIntervalHours

	data, err := json.MarshalIndent(existing, "", "  ")
	if err != nil {
		return err
	}
	return atomicWriteFile(s.settingsPath, data, 0644)
}

// keepCorrupt saves a damaged file for manual recovery: the next save would overwrite it.
func keepCorrupt(path string, data []byte) {
	if len(strings.TrimSpace(string(data))) > 0 {
		_ = os.WriteFile(path+".corrupt", data, 0600)
	}
}

func cloneNodesSlice(src []models.Node) []models.Node {
	if len(src) == 0 {
		return []models.Node{}
	}
	out := make([]models.Node, len(src))
	copy(out, src)
	return out
}

func (s *Storage) LoadNodes() []models.Node {
	s.mu.RLock()
	if s.nodesCached {
		out := cloneNodesSlice(s.nodesCache)
		s.mu.RUnlock()
		return out
	}
	s.mu.RUnlock()

	s.mu.Lock()
	defer s.mu.Unlock()
	return s.loadNodesLocked()
}

func (s *Storage) loadNodesLocked() []models.Node {
	if s.nodesCached {
		return cloneNodesSlice(s.nodesCache)
	}

	nodes := []models.Node{}
	for _, path := range []string{s.nodesPath, filepath.Join(s.appDir, "user_nodes.json")} {
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		var parsed []models.Node
		if err := json.Unmarshal(data, &parsed); err != nil {
			keepCorrupt(path, data)
			continue
		}
		if parsed != nil {
			nodes = parsed
		}
		break
	}
	s.nodesCache = nodes
	s.nodesCached = true
	return cloneNodesSlice(nodes)
}

func (s *Storage) SaveNodes(nodes []models.Node) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.saveNodesLocked(nodes)
}

// UpdateNodes changes the node list atomically: no other write can happen between the read and the save.
// fn must not call other Storage methods.
func (s *Storage) UpdateNodes(fn func([]models.Node) []models.Node) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.saveNodesLocked(fn(s.loadNodesLocked()))
}

func (s *Storage) saveNodesLocked(nodes []models.Node) error {
	s.nodesCache = nil
	s.nodesCached = false

	if nodes == nil {
		nodes = []models.Node{}
	}

	data, err := json.MarshalIndent(nodes, "", "  ")
	if err != nil {
		return err
	}
	_ = atomicWriteFile(filepath.Join(s.appDir, "user_nodes.json"), data, 0644)
	return atomicWriteFile(s.nodesPath, data, 0644)
}

func (s *Storage) LoadSubscriptions() []models.Subscription {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.loadSubscriptionsLocked()
}

func (s *Storage) loadSubscriptionsLocked() []models.Subscription {
	data, err := os.ReadFile(s.subsPath)
	if err != nil {
		return []models.Subscription{}
	}
	var subs []models.Subscription
	if err := json.Unmarshal(data, &subs); err != nil {
		keepCorrupt(s.subsPath, data)
	}
	if subs == nil {
		return []models.Subscription{}
	}
	return subs
}

func (s *Storage) SaveSubscriptions(subs []models.Subscription) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.saveSubscriptionsLocked(subs)
}

// UpdateSubscriptions changes subscriptions atomically. fn must not call other Storage methods.
func (s *Storage) UpdateSubscriptions(fn func([]models.Subscription) []models.Subscription) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.saveSubscriptionsLocked(fn(s.loadSubscriptionsLocked()))
}

func (s *Storage) saveSubscriptionsLocked(subs []models.Subscription) error {
	if subs == nil {
		subs = []models.Subscription{}
	}

	data, err := json.MarshalIndent(subs, "", "  ")
	if err != nil {
		return err
	}
	return atomicWriteFile(s.subsPath, data, 0644)
}

func (s *Storage) LoadRules() []models.AppRule {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.loadRulesLocked()
}

func (s *Storage) loadRulesLocked() []models.AppRule {
	data, err := os.ReadFile(s.rulesPath)
	if err != nil {
		return []models.AppRule{}
	}
	var rules []models.AppRule
	if err := json.Unmarshal(data, &rules); err != nil {
		keepCorrupt(s.rulesPath, data)
	}
	for i := range rules {
		if rules[i].IsEnabled {
			rules[i].Enabled = true
		}
	}
	return rules
}

func (s *Storage) SaveRules(rules []models.AppRule) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.saveRulesLocked(rules)
}

// UpdateRules changes application rules atomically. fn must not call other Storage methods.
func (s *Storage) UpdateRules(fn func([]models.AppRule) []models.AppRule) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.saveRulesLocked(fn(s.loadRulesLocked()))
}

func (s *Storage) saveRulesLocked(rules []models.AppRule) error {
	for i := range rules {
		rules[i].IsEnabled = rules[i].Enabled
	}
	data, err := json.MarshalIndent(rules, "", "  ")
	if err != nil {
		return err
	}
	return atomicWriteFile(s.rulesPath, data, 0644)
}

func (s *Storage) LoadCustomLists() []models.CustomList {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.loadCustomListsLocked()
}

func (s *Storage) loadCustomListsLocked() []models.CustomList {
	data, err := os.ReadFile(s.listsPath)
	if err != nil {
		return []models.CustomList{}
	}
	var lists []models.CustomList
	if err := json.Unmarshal(data, &lists); err != nil {
		keepCorrupt(s.listsPath, data)
	}

	// Populate domains and IPs from cached data files if empty
	dataDir := filepath.Join(s.appDir, "custom_lists_data")
	for i := range lists {
		if len(lists[i].Domains) == 0 && len(lists[i].IPs) == 0 {
			safeID := sanitizeListID(lists[i].ID)
			if safeID == "" {
				continue
			}
			cacheFile := filepath.Join(dataDir, safeID+".json")
			if cBytes, err := os.ReadFile(cacheFile); err == nil {
				var cached struct {
					Domains []string `json:"domains"`
					IPs     []string `json:"ips"`
				}
				if err := json.Unmarshal(cBytes, &cached); err == nil {
					lists[i].Domains = cached.Domains
					lists[i].IPs = cached.IPs
				}
			}
		}
	}

	return lists
}

func (s *Storage) SaveCustomLists(lists []models.CustomList) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.saveCustomListsLocked(lists)
}

// UpdateCustomLists changes rule lists atomically. fn must not call other Storage methods.
func (s *Storage) UpdateCustomLists(fn func([]models.CustomList) []models.CustomList) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.saveCustomListsLocked(fn(s.loadCustomListsLocked()))
}

func (s *Storage) saveCustomListsLocked(lists []models.CustomList) error {
	if lists == nil {
		lists = []models.CustomList{}
	}

	dataDir := filepath.Join(s.appDir, "custom_lists_data")
	_ = os.MkdirAll(dataDir, 0755)

	activeIDs := make(map[string]bool, len(lists))
	slim := make([]models.CustomList, len(lists))

	// Save downloaded/bulk domains & IPs into per-list cache files and keep custom_lists.json compact
	for i, l := range lists {
		safeID := sanitizeListID(l.ID)
		if safeID == "" {
			safeID = fmt.Sprintf("list_%d", i)
			l.ID = safeID
		}
		activeIDs[safeID] = true
		cachePath := filepath.Join(dataDir, safeID+".json")
		if len(l.Domains) > 0 || len(l.IPs) > 0 {
			cached := map[string]interface{}{
				"domains": l.Domains,
				"ips":     l.IPs,
			}
			if cBytes, err := json.Marshal(cached); err == nil {
				_ = atomicWriteFile(cachePath, cBytes, 0644)
			}
		} else {
			_ = os.Remove(cachePath)
		}

		slimItem := l
		slimItem.Domains = nil
		slimItem.IPs = nil
		slim[i] = slimItem
	}

	// Remove orphaned cache files from deleted lists
	if entries, err := os.ReadDir(dataDir); err == nil {
		for _, entry := range entries {
			if entry.IsDir() || filepath.Ext(entry.Name()) != ".json" {
				continue
			}
			id := entry.Name()[:len(entry.Name())-len(".json")]
			if !activeIDs[id] {
				_ = os.Remove(filepath.Join(dataDir, entry.Name()))
			}
		}
	}

	data, err := json.MarshalIndent(slim, "", "  ")
	if err != nil {
		return err
	}
	return atomicWriteFile(s.listsPath, data, 0644)
}

func atomicWriteFile(filename string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(filename)
	_ = os.MkdirAll(dir, 0755)

	tmpFile, err := os.CreateTemp(dir, "save_*.tmp")
	if err != nil {
		return os.WriteFile(filename, data, perm)
	}
	tmpName := tmpFile.Name()
	defer func() {
		_ = os.Remove(tmpName)
	}()

	if _, err := tmpFile.Write(data); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if err := tmpFile.Close(); err != nil {
		return err
	}

	return os.Rename(tmpName, filename)
}

// sanitizeListID ensures a custom list ID is safe as a single filename stem (no path traversal).
func sanitizeListID(id string) string {
	var b strings.Builder
	for _, r := range id {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		}
	}
	return b.String()
}
