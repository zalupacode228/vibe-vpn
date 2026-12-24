package storage

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"vibe-go/pkg/models"
)

func TestStorageLoad(t *testing.T) {
	s := NewStorageWithDir(t.TempDir())

	settings := s.LoadSettings()
	if settings.SplitMode == "" {
		t.Errorf("Expected non-empty SplitMode")
	}

	nodes := s.LoadNodes()
	t.Logf("Loaded %d nodes from storage", len(nodes))

	subs := s.LoadSubscriptions()
	t.Logf("Loaded %d subscriptions from storage", len(subs))

	rules := s.LoadRules()
	t.Logf("Loaded %d rules from storage", len(rules))
}

func TestStorageSaveLoadWarpDetour(t *testing.T) {
	s := NewStorageWithDir(t.TempDir())
	initial := s.LoadSettings()

	// Toggle to opposite
	target := !initial.WarpDetour
	initial.WarpDetour = target
	if err := s.SaveSettings(initial); err != nil {
		t.Fatalf("SaveSettings failed: %v", err)
	}

	reloaded := s.LoadSettings()
	if reloaded.WarpDetour != target {
		t.Fatalf("Expected WarpDetour to be %v, got %v", target, reloaded.WarpDetour)
	}

	// Toggle back
	initial.WarpDetour = !target
	if err := s.SaveSettings(initial); err != nil {
		t.Fatalf("SaveSettings revert failed: %v", err)
	}

	reloaded2 := s.LoadSettings()
	if reloaded2.WarpDetour != !target {
		t.Fatalf("Expected WarpDetour to revert to %v, got %v", !target, reloaded2.WarpDetour)
	}
}

func TestCustomListsCompactStorageAndCleanup(t *testing.T) {
	dir := t.TempDir()
	s := NewStorageWithDir(dir)

	lists := []models.CustomList{
		{
			ID:            "list-1",
			Name:          "Test",
			URL:           "https://example.com/a.txt",
			Action:        "proxy",
			Enabled:       true,
			Domains:       []string{"alpha.example.com", "beta.example.com"},
			IPs:           []string{"1.1.1.1/32"},
			ManualDomains: []string{"manual.example.com"},
			Count:         4,
		},
	}
	if err := s.SaveCustomLists(lists); err != nil {
		t.Fatalf("SaveCustomLists error: %v", err)
	}

	// Verify main custom_lists.json stays slim (does not inline downloaded Domains)
	rawIndex, err := os.ReadFile(filepath.Join(dir, "custom_lists.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rawIndex), "alpha.example.com") {
		t.Fatalf("expected custom_lists.json not to duplicate downloaded domains, got:\n%s", string(rawIndex))
	}
	if !strings.Contains(string(rawIndex), "manual.example.com") {
		t.Fatalf("expected custom_lists.json to preserve manual_domains")
	}

	// Verify round-trip LoadCustomLists restores both cached Domains and ManualDomains
	loaded := s.LoadCustomLists()
	if len(loaded) != 1 || len(loaded[0].Domains) != 2 || len(loaded[0].ManualDomains) != 1 {
		t.Fatalf("unexpected loaded custom lists: %+v", loaded)
	}

	// Verify deleting the list removes orphaned cache file
	if err := s.SaveCustomLists([]models.CustomList{}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "custom_lists_data", "list-1.json")); !os.IsNotExist(err) {
		t.Fatalf("expected orphaned cache file list-1.json to be removed")
	}
}

func TestStorageCacheIsolationAndInvalidation(t *testing.T) {
	s := NewStorageWithDir(t.TempDir())
	if err := s.SaveNodes([]models.Node{{ID: "n1", Name: "Node 1", Ping: 50}}); err != nil {
		t.Fatal(err)
	}

	first := s.LoadNodes()
	if len(first) != 1 || first[0].Ping != 50 {
		t.Fatalf("unexpected initial nodes: %+v", first)
	}
	// Mutating returned slice must not poison in-memory cache
	first[0].Ping = 999
	second := s.LoadNodes()
	if len(second) != 1 || second[0].Ping != 50 {
		t.Fatalf("cache was poisoned by caller mutation: %+v", second)
	}

	// Saving updated nodes invalidates cache
	if err := s.SaveNodes([]models.Node{{ID: "n1", Name: "Node 1", Ping: 25}}); err != nil {
		t.Fatal(err)
	}
	third := s.LoadNodes()
	if len(third) != 1 || third[0].Ping != 25 {
		t.Fatalf("expected updated cache after SaveNodes, got %+v", third)
	}
}

func TestConcurrentUpdatesAreNotLost(t *testing.T) {
	st := NewStorageWithDir(t.TempDir())
	const n = 20
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := st.UpdateNodes(func(nodes []models.Node) []models.Node {
				return append(nodes, models.Node{ID: fmt.Sprint(i)})
			}); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if got := len(st.LoadNodes()); got != n {
		t.Fatalf("got %d nodes, want %d", got, n)
	}
}

func TestDamagedNodesFileFallsBackToMirror(t *testing.T) {
	dir := t.TempDir()
	if err := NewStorageWithDir(dir).SaveNodes([]models.Node{{ID: "n1"}}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "nodes.json"), []byte("{broken"), 0644); err != nil {
		t.Fatal(err)
	}
	if nodes := NewStorageWithDir(dir).LoadNodes(); len(nodes) != 1 || nodes[0].ID != "n1" {
		t.Fatalf("nodes not recovered: %+v", nodes)
	}
	if _, err := os.Stat(filepath.Join(dir, "nodes.json.corrupt")); err != nil {
		t.Errorf("damaged file was not kept: %v", err)
	}
}

func TestDamagedFilesAreKept(t *testing.T) {
	dir := t.TempDir()
	names := []string{"settings.json", "subscriptions.json", "rules.json", "custom_lists.json"}
	s := NewStorageWithDir(dir)
	for _, p := range []string{s.settingsPath, s.subsPath, s.rulesPath, s.listsPath} {
		if err := os.WriteFile(p, []byte("{broken"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	s = NewStorageWithDir(dir)
	s.LoadSettings()
	s.LoadSubscriptions()
	s.LoadRules()
	s.LoadCustomLists()
	for i, p := range []string{s.settingsPath, s.subsPath, s.rulesPath, s.listsPath} {
		if data, err := os.ReadFile(p + ".corrupt"); err != nil || string(data) != "{broken" {
			t.Errorf("%s: no backup of the damaged file (%v)", names[i], err)
		}
	}
}

func TestUpdateCustomListsIsAtomic(t *testing.T) {
	s := NewStorageWithDir(t.TempDir())
	var wg sync.WaitGroup
	for i := 0; i < 30; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = s.UpdateCustomLists(func(l []models.CustomList) []models.CustomList {
				return append(l, models.CustomList{ID: strconv.Itoa(i)})
			})
		}()
	}
	wg.Wait()
	if got := len(s.LoadCustomLists()); got != 30 {
		t.Errorf("%d lists, want 30: some updates were lost", got)
	}
}
