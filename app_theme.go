package main

import (
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/runtime"
)

// themeBackgrounds are the --bg-surface colors from frontend/src/style.css. The native window uses them,
// so a light theme does not flash dark at startup and while the window is being resized.
var themeBackgrounds = map[string][3]byte{
	"classic":  {0x14, 0x12, 0x18},
	"matte":    {0x0A, 0x0A, 0x0B},
	"gunmetal": {0x08, 0x09, 0x0A},
	"oled":     {0x00, 0x00, 0x00},
	"frost":    {0x09, 0x0B, 0x0E},
	"pine":     {0x13, 0x18, 0x15},
	"baltic":   {0x10, 0x17, 0x1B},
	"amber":    {0x18, 0x14, 0x10},
	"cherry":   {0x19, 0x12, 0x14},
	"snow":     {0xF2, 0xF5, 0xF7},
	"sage":     {0xEE, 0xF2, 0xEB},
	"powder":   {0xF6, 0xF0, 0xF0},
}

func themeBackground(theme string) *options.RGBA {
	c, ok := themeBackgrounds[theme]
	if !ok {
		c = themeBackgrounds["classic"]
	}
	return &options.RGBA{R: c[0], G: c[1], B: c[2], A: 255}
}

// applyNativeTheme recolors what is drawn outside the page: the window background and the icons.
func (a *App) applyNativeTheme(theme string) {
	if a.ctx != nil {
		c := themeBackground(theme)
		runtime.WindowSetBackgroundColour(a.ctx, c.R, c.G, c.B, c.A)
	}
	if tr := a.getTray(); tr != nil {
		tr.SetTheme(theme)
	}
}
