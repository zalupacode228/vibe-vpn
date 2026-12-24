package main

import (
	"fmt"
	"os"
	"regexp"
	"strings"
	"testing"
)

// The native window color must match the page, and every theme in the picker must have a palette.
func TestThemesMatchStylesheet(t *testing.T) {
	css, err := os.ReadFile("frontend/src/style.css")
	if err != nil {
		t.Fatal(err)
	}
	palettes := map[string]string{}
	block := regexp.MustCompile(`(?m)^(?::root,\r?\n)?\[data-theme(?:="(\w+)")?\] \{\r?\n(?:[^}]*?\n)?\s*--bg-surface: (#[0-9A-Fa-f]{6});`)
	for _, m := range block.FindAllStringSubmatch(string(css), -1) {
		name := m[1]
		if name == "" {
			name = "classic"
		}
		palettes[name] = strings.ToUpper(m[2])
	}
	for name, c := range themeBackgrounds {
		if want := fmt.Sprintf("#%02X%02X%02X", c[0], c[1], c[2]); palettes[name] != want {
			t.Errorf("%s: window %s, page %q", name, want, palettes[name])
		}
	}
	if len(palettes) != len(themeBackgrounds) {
		t.Errorf("stylesheet has %d palettes, the window knows %d", len(palettes), len(themeBackgrounds))
	}

	js, err := os.ReadFile("frontend/src/main.js")
	if err != nil {
		t.Fatal(err)
	}
	listed := 0
	for _, group := range regexp.MustCompile(`themes: \[([^\]]+)\]`).FindAllStringSubmatch(string(js), -1) {
		for _, name := range strings.Split(group[1], ",") {
			listed++
			if name = strings.Trim(name, " '"); palettes[name] == "" {
				t.Errorf("theme %q from the picker has no palette", name)
			}
		}
	}
	if listed != len(palettes) {
		t.Errorf("the picker shows %d themes of %d", listed, len(palettes))
	}
}
