package tray

import (
	"math"
	"os"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"unicode/utf16"
	"unsafe"
)

var (
	moduser32   = syscall.NewLazyDLL("user32.dll")
	modshell32  = syscall.NewLazyDLL("shell32.dll")
	modkernel32 = syscall.NewLazyDLL("kernel32.dll")
	modgdi32    = syscall.NewLazyDLL("gdi32.dll")

	procRegisterClassExW   = moduser32.NewProc("RegisterClassExW")
	procCreateWindowExW    = moduser32.NewProc("CreateWindowExW")
	procDefWindowProcW     = moduser32.NewProc("DefWindowProcW")
	procDestroyWindow      = moduser32.NewProc("DestroyWindow")
	procGetMessageW        = moduser32.NewProc("GetMessageW")
	procTranslateMessage   = moduser32.NewProc("TranslateMessage")
	procDispatchMessageW   = moduser32.NewProc("DispatchMessageW")
	procPostQuitMessage    = moduser32.NewProc("PostQuitMessage")
	procSetForeground      = moduser32.NewProc("SetForegroundWindow")
	procGetCursorPos       = moduser32.NewProc("GetCursorPos")
	procCreatePopupMenu    = moduser32.NewProc("CreatePopupMenu")
	procAppendMenuW        = moduser32.NewProc("AppendMenuW")
	procTrackPopupMenu     = moduser32.NewProc("TrackPopupMenu")
	procDestroyMenu        = moduser32.NewProc("DestroyMenu")
	procLoadIconW          = moduser32.NewProc("LoadIconW")
	procPostMessageW                = moduser32.NewProc("PostMessageW")
	procRegisterWindowMessageW      = moduser32.NewProc("RegisterWindowMessageW")
	procChangeWindowMessageFilterEx = moduser32.NewProc("ChangeWindowMessageFilterEx")
	procGetWindowThreadProcessId    = moduser32.NewProc("GetWindowThreadProcessId")
	procGetCurrentProcessId      = modkernel32.NewProc("GetCurrentProcessId")
	procDestroyIcon        = moduser32.NewProc("DestroyIcon")
	procDrawIconEx         = moduser32.NewProc("DrawIconEx")
	procCreateIconIndirect = moduser32.NewProc("CreateIconIndirect")
	procGetDC              = moduser32.NewProc("GetDC")
	procReleaseDC          = moduser32.NewProc("ReleaseDC")

	procCreateCompatibleDC = modgdi32.NewProc("CreateCompatibleDC")
	procDeleteDC           = modgdi32.NewProc("DeleteDC")
	procCreateDIBSection   = modgdi32.NewProc("CreateDIBSection")
	procSelectObject       = modgdi32.NewProc("SelectObject")
	procCreateBitmap       = modgdi32.NewProc("CreateBitmap")
	procDeleteObject       = modgdi32.NewProc("DeleteObject")

	procFindWindowW       = moduser32.NewProc("FindWindowW")
	procSendMessageW      = moduser32.NewProc("SendMessageW")
	procShell_NotifyIconW = modshell32.NewProc("Shell_NotifyIconW")
	procExtractIconW      = modshell32.NewProc("ExtractIconW")
	procGetModuleHandleW  = modkernel32.NewProc("GetModuleHandleW")
)

const (
	WM_NULL      = 0x0000
	WM_USER      = 0x0400
	WM_TRAYICON  = WM_USER + 100
	WM_COMMAND   = 0x0111
	WM_LBUTTONUP = 0x0202
	WM_RBUTTONUP = 0x0205
	WM_CLOSE     = 0x0010
	WM_DESTROY   = 0x0002

	NIM_ADD    = 0x00000000
	NIM_MODIFY = 0x00000001
	NIM_DELETE = 0x00000002

	NIF_MESSAGE = 0x00000001
	NIF_ICON    = 0x00000002
	NIF_TIP     = 0x00000004
	NIF_INFO    = 0x00000010

	NIIF_WARNING = 0x00000002

	NIN_BALLOONUSERCLICK = 0x0405

	MF_STRING       = 0x00000000
	MF_GRAYED       = 0x00000001
	MF_SEPARATOR    = 0x00000800
	TPM_RIGHTBUTTON = 0x0002

	DI_NORMAL = 0x0003

	WM_SETICON = 0x0080
	ICON_SMALL = 0
	ICON_BIG   = 1

	ID_SHOW      = 1001
	ID_EXIT      = 1002
	ID_TOGGLE    = 1003
	MSGFLT_ALLOW = 1
)

type Strings struct {
	StatusConnected    string
	StatusDisconnected string
	ActionConnect      string
	ActionDisconnect   string
	ActionShow         string
	ActionExit         string
}

func defaultStrings() Strings {
	return Strings{
		StatusConnected:    "Статус: подключено",
		StatusDisconnected: "Статус: отключено",
		ActionConnect:      "Подключиться",
		ActionDisconnect:   "Отключиться",
		ActionShow:         "Открыть VPN",
		ActionExit:         "Выход",
	}
}

type NOTIFYICONDATAW struct {
	cbSize            uint32
	hWnd              uintptr
	uID               uint32
	uFlags            uint32
	uCallbackMessage  uint32
	hIcon             uintptr
	szTip             [128]uint16
	dwState           uint32
	dwStateMask       uint32
	szInfo            [256]uint16
	uTimeoutOrVersion uint32
	szInfoTitle       [64]uint16
	dwInfoFlags       uint32
	guidItem          syscall.GUID
	hBalloonIcon      uintptr
}

type WNDCLASSEXW struct {
	cbSize        uint32
	style         uint32
	lpfnWndProc   uintptr
	cbClsExtra    int32
	cbWndExtra    int32
	hInstance     uintptr
	hIcon         uintptr
	hCursor       uintptr
	hbrBackground uintptr
	lpszMenuName  *uint16
	lpszClassName *uint16
	hIconSm       uintptr
}

type POINT struct {
	X int32
	Y int32
}

type MSG struct {
	HWnd    uintptr
	Message uint32
	WParam  uintptr
	LParam  uintptr
	Time    uint32
	Pt      POINT
}

type BITMAPINFOHEADER struct {
	BiSize          uint32
	BiWidth         int32
	BiHeight        int32
	BiPlanes        uint16
	BiBitCount      uint16
	BiCompression   uint32
	BiSizeImage     uint32
	BiXPelsPerMeter int32
	BiYPelsPerMeter int32
	BiClrUsed       uint32
	BiClrImportant  uint32
}

type ICONINFO struct {
	FIcon    int32
	XHotspot uint32
	YHotspot uint32
	HbmMask  uintptr
	HbmColor uintptr
}

type Tray struct {
	mu          sync.Mutex
	hWnd        uintptr
	hIconBase   uintptr
	ownsBase    bool
	hIconOrigOn uintptr
	hIconOff    uintptr
	hIconOn     uintptr
	ownsTheme   bool
	connected   bool
	lastTooltip string
	nid         NOTIFYICONDATAW
}

var (
	cbMu             sync.RWMutex
	onShowCallback   func()
	onExitCallback   func()
	onToggleCallback func()
	isConnectedFunc  func() bool
	getStringsFunc   func() Strings
	activeTray       *Tray
	wmTaskbarCreated uint32
)

func clamp01(v float64) float64 {
	if v < 0 {
		return 0
	}
	if v > 1 {
		return 1
	}
	return v
}

// blendPremul composites straight RGBA (sr, sg, sb, sa in 0..1) over premultiplied BGRA pixel.
func blendPremul(px []byte, sr, sg, sb, sa float64) {
	if sa <= 0 {
		return
	}
	inv := 1.0 - sa
	b := sr*0 + sb*255.0*sa + float64(px[0])*inv
	g := sg*255.0*sa + float64(px[1])*inv
	r := sr*255.0*sa + float64(px[2])*inv
	a := sa*255.0 + float64(px[3])*inv
	if b > 255 {
		b = 255
	}
	if g > 255 {
		g = 255
	}
	if r > 255 {
		r = 255
	}
	if a > 255 {
		a = 255
	}
	px[0] = byte(b + 0.5)
	px[1] = byte(g + 0.5)
	px[2] = byte(r + 0.5)
	px[3] = byte(a + 0.5)
}

// createBadgedIcon renders baseIcon into a 32x32 32-bit ARGB icon.
// If tintRGB is non-nil, the icon is desaturated and tinted to that RGB color (for monochrome themes).
// If withBadge is true, an anti-aliased emerald indicator dot is drawn in the bottom-right corner.
func createStyledIcon(baseIcon uintptr, tintRGB *[3]byte, withBadge bool) uintptr {
	if baseIcon == 0 {
		return 0
	}
	const size = 32

	hdcScreen, _, _ := procGetDC.Call(0)
	if hdcScreen == 0 {
		return 0
	}
	defer procReleaseDC.Call(0, hdcScreen)

	hdcMem, _, _ := procCreateCompatibleDC.Call(hdcScreen)
	if hdcMem == 0 {
		return 0
	}
	defer procDeleteDC.Call(hdcMem)

	bmi := BITMAPINFOHEADER{
		BiSize:     uint32(unsafe.Sizeof(BITMAPINFOHEADER{})),
		BiWidth:    size,
		BiHeight:   -size, // top-down DIB
		BiPlanes:   1,
		BiBitCount: 32,
	}

	var bitsPtr *byte
	hbmColor, _, _ := procCreateDIBSection.Call(
		hdcScreen,
		uintptr(unsafe.Pointer(&bmi)),
		0,
		uintptr(unsafe.Pointer(&bitsPtr)),
		0,
		0,
	)
	if hbmColor == 0 || bitsPtr == nil {
		return 0
	}
	defer procDeleteObject.Call(hbmColor)

	oldObj, _, _ := procSelectObject.Call(hdcMem, hbmColor)
	procDrawIconEx.Call(hdcMem, 0, 0, baseIcon, size, size, 0, 0, DI_NORMAL)
	procSelectObject.Call(hdcMem, oldObj)

	pixels := unsafe.Slice(bitsPtr, size*size*4)

	// If legacy GDI icon left alpha == 0 across non-empty pixels, restore opaque alpha
	hasAlpha := false
	for i := 3; i < len(pixels); i += 4 {
		if pixels[i] != 0 {
			hasAlpha = true
			break
		}
	}
	if !hasAlpha {
		for i := 0; i < len(pixels); i += 4 {
			if pixels[i] != 0 || pixels[i+1] != 0 || pixels[i+2] != 0 {
				pixels[i+3] = 255
			}
		}
	}

	// Recolor to monochrome tint while preserving alpha & subtle shading
	if tintRGB != nil {
		tr := float64(tintRGB[0]) / 255.0
		tg := float64(tintRGB[1]) / 255.0
		tb := float64(tintRGB[2]) / 255.0
		for i := 0; i < len(pixels); i += 4 {
			a := float64(pixels[i+3])
			if a == 0 {
				continue
			}
			// Un-premultiply to compute luminance, then map dark/mid tones to bright monochrome
			invA := 255.0 / a
			b := clamp01(float64(pixels[i]) * invA / 255.0)
			g := clamp01(float64(pixels[i+1]) * invA / 255.0)
			r := clamp01(float64(pixels[i+2]) * invA / 255.0)
			lum := 0.299*r + 0.587*g + 0.114*b
			shade := 0.68 + 0.32*lum
			pixels[i] = byte(clamp01(tb*shade) * a + 0.5)
			pixels[i+1] = byte(clamp01(tg*shade) * a + 0.5)
			pixels[i+2] = byte(clamp01(tr*shade) * a + 0.5)
		}
	}

	if withBadge {
		// Draw anti-aliased status badge at bottom-right: dark ring (#141218) + emerald fill (#10B981)
		const (
			cx     = 25.0
			cy     = 25.0
			outerR = 6.2
			innerR = 4.6
			ringR  = 20.0 / 255.0
			ringG  = 18.0 / 255.0
			ringB  = 24.0 / 255.0
			dotR   = 16.0 / 255.0
			dotG   = 185.0 / 255.0
			dotB   = 129.0 / 255.0
		)

		for y := 17; y < size; y++ {
			for x := 17; x < size; x++ {
				dx := float64(x) + 0.5 - cx
				dy := float64(y) + 0.5 - cy
				dist := math.Sqrt(dx*dx + dy*dy)

				covRing := clamp01(outerR - dist + 0.5)
				if covRing > 0 {
					idx := (y*size + x) * 4
					blendPremul(pixels[idx:idx+4], ringR, ringG, ringB, covRing)
					covDot := clamp01(innerR - dist + 0.5)
					if covDot > 0 {
						blendPremul(pixels[idx:idx+4], dotR, dotG, dotB, covDot)
					}
				}
			}
		}
	}

	var maskBits [size * 4]byte
	hbmMask, _, _ := procCreateBitmap.Call(size, size, 1, 1, uintptr(unsafe.Pointer(&maskBits[0])))
	if hbmMask == 0 {
		return 0
	}
	defer procDeleteObject.Call(hbmMask)

	ii := ICONINFO{
		FIcon:    1,
		HbmMask:  hbmMask,
		HbmColor: hbmColor,
	}
	hIcon, _, _ := procCreateIconIndirect.Call(uintptr(unsafe.Pointer(&ii)))
	return hIcon
}

func wndProc(hWnd uintptr, msg uint32, wParam uintptr, lParam uintptr) uintptr {
	cbMu.RLock()
	tbMsg := wmTaskbarCreated
	tr := activeTray
	cbMu.RUnlock()
	if tbMsg != 0 && msg == tbMsg && tr != nil {
		tr.mu.Lock()
		if tr.hWnd != 0 {
			procShell_NotifyIconW.Call(NIM_ADD, uintptr(unsafe.Pointer(&tr.nid)))
		}
		tr.mu.Unlock()
		return 0
	}

	switch msg {
	case WM_TRAYICON:
		switch lParam {
		case WM_LBUTTONUP, NIN_BALLOONUSERCLICK:
			cbMu.RLock()
			fn := onShowCallback
			cbMu.RUnlock()
			if fn != nil {
				fn()
			}
		case WM_RBUTTONUP:
			var pt POINT
			procGetCursorPos.Call(uintptr(unsafe.Pointer(&pt)))
			hMenu, _, _ := procCreatePopupMenu.Call()

			cbMu.RLock()
			connFn := isConnectedFunc
			strFn := getStringsFunc
			cbMu.RUnlock()

			connected := connFn != nil && connFn()
			strs := defaultStrings()
			if strFn != nil {
				strs = strFn()
			}

			statusText, toggleText := strs.StatusDisconnected, strs.ActionConnect
			if connected {
				statusText, toggleText = strs.StatusConnected, strs.ActionDisconnect
			}
			statusStr, _ := syscall.UTF16PtrFromString(statusText)
			toggleStr, _ := syscall.UTF16PtrFromString(toggleText)
			showStr, _ := syscall.UTF16PtrFromString(strs.ActionShow)
			exitStr, _ := syscall.UTF16PtrFromString(strs.ActionExit)

			procAppendMenuW.Call(hMenu, MF_STRING|MF_GRAYED, 0, uintptr(unsafe.Pointer(statusStr)))
			procAppendMenuW.Call(hMenu, MF_STRING, ID_TOGGLE, uintptr(unsafe.Pointer(toggleStr)))
			procAppendMenuW.Call(hMenu, MF_SEPARATOR, 0, 0)
			procAppendMenuW.Call(hMenu, MF_STRING, ID_SHOW, uintptr(unsafe.Pointer(showStr)))
			procAppendMenuW.Call(hMenu, MF_SEPARATOR, 0, 0)
			procAppendMenuW.Call(hMenu, MF_STRING, ID_EXIT, uintptr(unsafe.Pointer(exitStr)))
			runtime.KeepAlive(statusStr)
			runtime.KeepAlive(toggleStr)
			runtime.KeepAlive(showStr)
			runtime.KeepAlive(exitStr)

			procSetForeground.Call(hWnd)
			procTrackPopupMenu.Call(hMenu, TPM_RIGHTBUTTON, uintptr(pt.X), uintptr(pt.Y), 0, hWnd, 0)
			procPostMessageW.Call(hWnd, WM_NULL, 0, 0)
			procDestroyMenu.Call(hMenu)
		}
		return 0
	case WM_COMMAND:
		cmdId := wParam & 0xFFFF
		cbMu.RLock()
		showFn := onShowCallback
		toggleFn := onToggleCallback
		exitFn := onExitCallback
		cbMu.RUnlock()

		switch cmdId {
		case ID_SHOW:
			if showFn != nil {
				showFn()
			}
		case ID_TOGGLE:
			if toggleFn != nil {
				go toggleFn() // starting sing-box is slow; don't block the tray message loop
			}
		case ID_EXIT:
			if exitFn != nil {
				exitFn()
			}
		}
		return 0
	case WM_CLOSE:
		procDestroyWindow.Call(hWnd)
		return 0
	case WM_DESTROY:
		procPostQuitMessage.Call(0)
		return 0
	}
	ret, _, _ := procDefWindowProcW.Call(hWnd, uintptr(msg), wParam, lParam)
	return ret
}

func themeTint(theme string) *[3]byte {
	switch theme {
	case "matte":
		return &[3]byte{237, 237, 239}
	case "gunmetal":
		return &[3]byte{243, 244, 246}
	case "oled":
		return &[3]byte{255, 255, 255}
	case "frost":
		return &[3]byte{240, 246, 252}
	// The taskbar may be dark or light, so light themes use a medium shade of their accent.
	case "pine":
		return &[3]byte{181, 205, 163}
	case "baltic":
		return &[3]byte{140, 195, 207}
	case "amber":
		return &[3]byte{233, 184, 114}
	case "cherry":
		return &[3]byte{232, 160, 166}
	case "snow":
		return &[3]byte{95, 158, 200}
	case "sage":
		return &[3]byte{132, 172, 134}
	case "powder":
		return &[3]byte{214, 132, 152}
	default:
		return nil
	}
}

func applyWindowIcon(taskbarIcon uintptr) {
	if taskbarIcon == 0 {
		return
	}
	wTitle, _ := syscall.UTF16PtrFromString("VPN")
	hwnd, _, _ := procFindWindowW.Call(0, uintptr(unsafe.Pointer(wTitle)))
	runtime.KeepAlive(wTitle)
	if hwnd != 0 {
		var pid uint32
		procGetWindowThreadProcessId.Call(hwnd, uintptr(unsafe.Pointer(&pid)))
		curPID, _, _ := procGetCurrentProcessId.Call()
		if pid == uint32(curPID) {
			procSendMessageW.Call(hwnd, WM_SETICON, ICON_SMALL, taskbarIcon)
			procSendMessageW.Call(hwnd, WM_SETICON, ICON_BIG, taskbarIcon)
		}
	}
}

func InitTray(
	tooltip string,
	onShow func(),
	onToggle func(),
	isConnected func() bool,
	getStrings func() Strings,
	onExit func(),
) (*Tray, error) {
	return InitTrayWithTheme(tooltip, "", onShow, onToggle, isConnected, getStrings, onExit)
}

func InitTrayWithTheme(
	tooltip string,
	theme string,
	onShow func(),
	onToggle func(),
	isConnected func() bool,
	getStrings func() Strings,
	onExit func(),
) (*Tray, error) {
	cbMu.Lock()
	onShowCallback = onShow
	onExitCallback = onExit
	onToggleCallback = onToggle
	isConnectedFunc = isConnected
	getStringsFunc = getStrings
	cbMu.Unlock()

	t := &Tray{}
	tbStr, _ := syscall.UTF16PtrFromString("TaskbarCreated")
	tbID, _, _ := procRegisterWindowMessageW.Call(uintptr(unsafe.Pointer(tbStr)))
	runtime.KeepAlive(tbStr)
	cbMu.Lock()
	activeTray = t
	wmTaskbarCreated = uint32(tbID)
	cbMu.Unlock()

	readyChan := make(chan struct{})

	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()

		hInst, _, _ := procGetModuleHandleW.Call(0)
		className, _ := syscall.UTF16PtrFromString("VPNTrayWindowClass")

		wc := WNDCLASSEXW{
			cbSize:        uint32(unsafe.Sizeof(WNDCLASSEXW{})),
			lpfnWndProc:   syscall.NewCallback(wndProc),
			hInstance:     hInst,
			lpszClassName: className,
		}
		procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc)))

		hWnd, _, _ := procCreateWindowExW.Call(
			0,
			uintptr(unsafe.Pointer(className)),
			uintptr(unsafe.Pointer(className)),
			0,
			0, 0, 0, 0,
			0,
			0,
			hInst,
			0,
		)
		runtime.KeepAlive(className)
		if hWnd != 0 && tbID != 0 && procChangeWindowMessageFilterEx.Find() == nil {
			procChangeWindowMessageFilterEx.Call(hWnd, tbID, MSGFLT_ALLOW, 0)
		}

		var hIconBase uintptr
		ownsBase := false
		if exePath, err := os.Executable(); err == nil {
			exePtr, _ := syscall.UTF16PtrFromString(exePath)
			res, _, _ := procExtractIconW.Call(hInst, uintptr(unsafe.Pointer(exePtr)), 0)
			runtime.KeepAlive(exePtr)
			if res > 1 {
				hIconBase = res
				ownsBase = true
			}
		}
		if hIconBase == 0 {
			hIconBase, _, _ = procLoadIconW.Call(0, 32512) // IDI_APPLICATION
		}

		var hIconOrigOn, hIconOff, hIconOn uintptr
		ownsTheme := false
		if tint := themeTint(theme); tint != nil {
			newOff := createStyledIcon(hIconBase, tint, false)
			newOn := createStyledIcon(hIconBase, tint, true)
			if newOff != 0 {
				hIconOff = newOff
			} else {
				hIconOff = hIconBase
			}
			if newOn != 0 {
				hIconOn = newOn
			}
			ownsTheme = true
		} else {
			hIconOrigOn = createStyledIcon(hIconBase, nil, true)
			hIconOff = hIconBase
			hIconOn = hIconOrigOn
		}

		t.mu.Lock()
		t.hWnd = hWnd
		t.hIconBase = hIconBase
		t.ownsBase = ownsBase
		t.hIconOrigOn = hIconOrigOn
		t.hIconOff = hIconOff
		t.hIconOn = hIconOn
		t.ownsTheme = ownsTheme
		t.nid = NOTIFYICONDATAW{
			cbSize:           uint32(unsafe.Sizeof(NOTIFYICONDATAW{})),
			hWnd:             hWnd,
			uID:              1,
			uFlags:           NIF_MESSAGE | NIF_ICON | NIF_TIP,
			uCallbackMessage: WM_TRAYICON,
			hIcon:            hIconOff,
		}
		setTipUTF16(&t.nid, tooltip)
		procShell_NotifyIconW.Call(NIM_ADD, uintptr(unsafe.Pointer(&t.nid)))
		t.mu.Unlock()

		applyWindowIcon(hIconOff)
		close(readyChan)

		var msg MSG
		for {
			ret, _, _ := procGetMessageW.Call(uintptr(unsafe.Pointer(&msg)), 0, 0, 0)
			if ret == 0 || int32(ret) == -1 {
				break
			}
			procTranslateMessage.Call(uintptr(unsafe.Pointer(&msg)))
			procDispatchMessageW.Call(uintptr(unsafe.Pointer(&msg)))
		}
	}()

	<-readyChan
	return t, nil
}

// SyncWindowIcon applies the active themed icon to the main VPN window taskbar/titlebar.
func (t *Tray) SyncWindowIcon() {
	if t == nil {
		return
	}
	t.mu.Lock()
	icon := t.hIconOff
	t.mu.Unlock()
	applyWindowIcon(icon)
}

func setTipUTF16(nid *NOTIFYICONDATAW, tooltip string) {
	nid.szTip = [128]uint16{}
	runes := []rune(tooltip)
	if len(runes) > 120 {
		runes = append(runes[:119], '…')
	}
	tipUTF16, _ := syscall.UTF16FromString(string(runes))
	copy(nid.szTip[:len(nid.szTip)-1], tipUTF16)
}

// UpdateState thread-safely updates both the tray status icon (connected badge) and hover tooltip.
func (t *Tray) UpdateState(connected bool, tooltip string) {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.hWnd == 0 {
		return
	}
	if t.connected == connected && t.lastTooltip == tooltip {
		return
	}
	t.connected = connected
	t.lastTooltip = tooltip
	icon := t.hIconOff
	if connected && t.hIconOn != 0 {
		icon = t.hIconOn
	}
	t.nid.hIcon = icon
	setTipUTF16(&t.nid, tooltip)
	procShell_NotifyIconW.Call(NIM_MODIFY, uintptr(unsafe.Pointer(&t.nid)))
}

// Notify shows a Windows notification, so important events are visible while the window is hidden.
func (t *Tray) Notify(title, text string) {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.hWnd == 0 {
		return
	}
	nid := t.nid // a copy: the flag must not stay set for later icon updates
	nid.uFlags |= NIF_INFO
	nid.dwInfoFlags = NIIF_WARNING
	copyUTF16(nid.szInfoTitle[:], title)
	copyUTF16(nid.szInfo[:], text)
	procShell_NotifyIconW.Call(NIM_MODIFY, uintptr(unsafe.Pointer(&nid)))
}

// copyUTF16 writes a zero-terminated string and cuts it to fit without splitting a surrogate pair.
func copyUTF16(dst []uint16, s string) {
	src := utf16.Encode([]rune(strings.ReplaceAll(s, "\x00", "")))
	if limit := len(dst) - 1; len(src) > limit {
		src = src[:limit]
		if last := src[limit-1]; last >= 0xD800 && last < 0xDC00 {
			src = src[:limit-1]
		}
	}
	clear(dst)
	copy(dst, src)
}

// SetTheme dynamically recolors the tray icon and main window taskbar icon to match the active UI theme.
func (t *Tray) SetTheme(theme string) {
	if t == nil {
		return
	}

	tint := themeTint(theme)

	t.mu.Lock()
	if t.hWnd == 0 {
		t.mu.Unlock()
		return
	}

	var oldOff, oldOn uintptr
	oldOwns := t.ownsTheme
	if oldOwns {
		oldOff = t.hIconOff
		oldOn = t.hIconOn
	}

	if tint == nil {
		if t.hIconOrigOn == 0 && t.hIconBase != 0 {
			t.hIconOrigOn = createStyledIcon(t.hIconBase, nil, true)
		}
		t.hIconOff = t.hIconBase
		t.hIconOn = t.hIconOrigOn
		t.ownsTheme = false
	} else {
		newOff := createStyledIcon(t.hIconBase, tint, false)
		newOn := createStyledIcon(t.hIconBase, tint, true)
		if newOff != 0 {
			t.hIconOff = newOff
		} else {
			t.hIconOff = t.hIconBase
		}
		if newOn != 0 {
			t.hIconOn = newOn
		} else {
			t.hIconOn = t.hIconOrigOn
		}
		t.ownsTheme = true
	}

	icon := t.hIconOff
	if t.connected && t.hIconOn != 0 {
		icon = t.hIconOn
	}
	t.nid.hIcon = icon
	procShell_NotifyIconW.Call(NIM_MODIFY, uintptr(unsafe.Pointer(&t.nid)))

	taskbarIcon := t.hIconOff
	baseIcon := t.hIconBase
	origOn := t.hIconOrigOn
	t.mu.Unlock()

	applyWindowIcon(taskbarIcon)

	if oldOwns {
		if oldOff != 0 && oldOff != baseIcon {
			procDestroyIcon.Call(oldOff)
		}
		if oldOn != 0 && oldOn != origOn {
			procDestroyIcon.Call(oldOn)
		}
	}
}

// SetTooltip updates the text shown when hovering the tray icon.
func (t *Tray) SetTooltip(tooltip string) {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.hWnd == 0 || t.lastTooltip == tooltip {
		return
	}
	t.lastTooltip = tooltip
	setTipUTF16(&t.nid, tooltip)
	procShell_NotifyIconW.Call(NIM_MODIFY, uintptr(unsafe.Pointer(&t.nid)))
}

func (t *Tray) Close() {
	if t == nil {
		return
	}
	cbMu.Lock()
	if activeTray == t {
		activeTray = nil
	}
	cbMu.Unlock()

	t.mu.Lock()
	defer t.mu.Unlock()
	if t.hWnd != 0 {
		procShell_NotifyIconW.Call(NIM_DELETE, uintptr(unsafe.Pointer(&t.nid)))
		procPostMessageW.Call(t.hWnd, WM_CLOSE, 0, 0)
		t.hWnd = 0
	}
	if t.ownsTheme {
		if t.hIconOff != 0 && t.hIconOff != t.hIconBase {
			procDestroyIcon.Call(t.hIconOff)
		}
		if t.hIconOn != 0 && t.hIconOn != t.hIconOrigOn {
			procDestroyIcon.Call(t.hIconOn)
		}
		t.ownsTheme = false
	}
	if t.hIconOrigOn != 0 {
		procDestroyIcon.Call(t.hIconOrigOn)
		t.hIconOrigOn = 0
	}
	if t.ownsBase && t.hIconBase != 0 {
		procDestroyIcon.Call(t.hIconBase)
		t.hIconBase = 0
	}
	t.hIconOff = 0
	t.hIconOn = 0
}
