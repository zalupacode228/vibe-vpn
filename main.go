package main

import (
	"context"
	"embed"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"
	"github.com/wailsapp/wails/v2/pkg/options/windows"
	wailsRuntime "github.com/wailsapp/wails/v2/pkg/runtime"
)

//go:embed all:frontend/dist
var assets embed.FS

var (
	shell32                 = syscall.NewLazyDLL("shell32.dll")
	procIsUserAnAdmin       = shell32.NewProc("IsUserAnAdmin")
	procShellExecuteW       = shell32.NewProc("ShellExecuteW")
	kernel32                = syscall.NewLazyDLL("kernel32.dll")
	procCreateMutexW        = kernel32.NewProc("CreateMutexW")
	procCloseHandle         = kernel32.NewProc("CloseHandle")
	user32                  = syscall.NewLazyDLL("user32.dll")
	procFindWindowW         = user32.NewProc("FindWindowW")
	procShowWindow          = user32.NewProc("ShowWindow")
	procSetForegroundWindow = user32.NewProc("SetForegroundWindow")
	procIsWindowVisible     = user32.NewProc("IsWindowVisible")
	procIsIconic            = user32.NewProc("IsIconic")

	appMutexHandle uintptr
)

func isAdmin() bool {
	ret, _, _ := procIsUserAnAdmin.Call()
	return ret != 0
}

func activateExistingWindow() {
	wTitle, _ := syscall.UTF16PtrFromString("VPN")
	hwnd, _, _ := procFindWindowW.Call(0, uintptr(unsafe.Pointer(wTitle)))
	runtime.KeepAlive(wTitle)
	if hwnd != 0 {
		procShowWindow.Call(hwnd, 5) // SW_SHOW
		procShowWindow.Call(hwnd, 9) // SW_RESTORE
		procSetForegroundWindow.Call(hwnd)
	}
}

// mainWindowVisible reports whether the user can see the program window now.
func mainWindowVisible() bool {
	wTitle, _ := syscall.UTF16PtrFromString("VPN")
	hwnd, _, _ := procFindWindowW.Call(0, uintptr(unsafe.Pointer(wTitle)))
	runtime.KeepAlive(wTitle)
	if hwnd == 0 {
		return false
	}
	visible, _, _ := procIsWindowVisible.Call(hwnd)
	minimized, _, _ := procIsIconic.Call(hwnd)
	return visible != 0 && minimized == 0
}

func releaseSingleInstanceMutex() {
	if appMutexHandle != 0 {
		procCloseHandle.Call(appMutexHandle)
		appMutexHandle = 0
	}
}

func tryAcquireSingleInstanceMutex() bool {
	name, _ := syscall.UTF16PtrFromString("Local\\VPN_App_Single_Instance_Mutex_9a8b")
	handle, _, err := procCreateMutexW.Call(0, 1, uintptr(unsafe.Pointer(name)))
	runtime.KeepAlive(name)
	const (
		ERROR_ACCESS_DENIED  = 5
		ERROR_ALREADY_EXISTS = 183
	)
	if err == syscall.Errno(ERROR_ALREADY_EXISTS) || (handle == 0 && err == syscall.Errno(ERROR_ACCESS_DENIED)) {
		if handle != 0 {
			procCloseHandle.Call(handle)
		}
		return false
	}
	appMutexHandle = handle
	return true
}

func checkSingleInstanceMutex() bool {
	if !tryAcquireSingleInstanceMutex() {
		activateExistingWindow()
		return false
	}
	return true
}

func elevateProcess() bool {
	exe, err := os.Executable()
	if err != nil {
		return false
	}
	verb, _ := syscall.UTF16PtrFromString("runas")
	file, _ := syscall.UTF16PtrFromString(exe)

	// Keep existing flags
	var filtered []string
	for _, a := range os.Args[1:] {
		filtered = append(filtered, `"`+a+`"`)
	}
	args := strings.Join(filtered, " ")
	params, _ := syscall.UTF16PtrFromString(args)
	cwd, _ := syscall.UTF16PtrFromString(filepath.Dir(exe))

	ret, _, _ := procShellExecuteW.Call(
		0,
		uintptr(unsafe.Pointer(verb)),
		uintptr(unsafe.Pointer(file)),
		uintptr(unsafe.Pointer(params)),
		uintptr(unsafe.Pointer(cwd)),
		1, // SW_SHOWNORMAL
	)
	runtime.KeepAlive(verb)
	runtime.KeepAlive(file)
	runtime.KeepAlive(params)
	runtime.KeepAlive(cwd)
	return ret > 32
}

func main() {
	// Tune Go GC for desktop utility footprint
	debug.SetMemoryLimit(64 * 1024 * 1024)
	debug.SetGCPercent(50)

	// Optimize WebView2/Chromium memory footprint (single renderer process, disable unneeded browser features)
	existingArgs := os.Getenv("WEBVIEW2_ADDITIONAL_BROWSER_ARGS")
	optArgs := "--renderer-process-limit=1 --disable-features=Translate,OptimizationHints,MediaRouter,CalculateNativeWinOcclusion --disable-background-networking --disable-component-update"
	if existingArgs == "" {
		os.Setenv("WEBVIEW2_ADDITIONAL_BROWSER_ARGS", optArgs)
	} else if !strings.Contains(existingArgs, "--renderer-process-limit") {
		os.Setenv("WEBVIEW2_ADDITIONAL_BROWSER_ARGS", existingArgs+" "+optArgs)
	}

	isAutoStart := false
	if !isBindingsBuild {
		restartWait := false
		for _, a := range os.Args[1:] {
			if a == "--restart-wait" {
				restartWait = true
				break
			}
		}
		if restartWait {
			time.Sleep(800 * time.Millisecond)
			acquired := false
			for i := 0; i < 6; i++ {
				if tryAcquireSingleInstanceMutex() {
					acquired = true
					break
				}
				time.Sleep(250 * time.Millisecond)
			}
			if !acquired {
				activateExistingWindow()
				os.Exit(0)
			}
		} else if !checkSingleInstanceMutex() {
			os.Exit(0)
		}

		noElevate := false
		for _, a := range os.Args {
			if a == "--no-elevate" {
				noElevate = true
			}
			if a == "--autostart" || a == "--minimized" {
				isAutoStart = true
			}
		}

		if !isAdmin() && !noElevate {
			releaseSingleInstanceMutex()
			if elevateProcess() {
				os.Exit(0)
			}
			if !checkSingleInstanceMutex() {
				os.Exit(0)
			}
		}
	}

	app := NewApp()

	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sigChan
		if app.ctx != nil {
			app.quit()
		} else {
			app.shutdown(context.Background())
			os.Exit(0)
		}
	}()

	wvDataPath := filepath.Join(os.Getenv("LOCALAPPDATA"), "VPN", "webview2")
	if os.Getenv("LOCALAPPDATA") == "" {
		wvDataPath = filepath.Join(os.Getenv("APPDATA"), "VPN", "webview2")
	}

	err := wails.Run(&options.App{
		Title:            "VPN",
		Width:            1000,
		Height:           740,
		MinWidth:         480,
		MinHeight:        720,
		Frameless:        true,
		StartHidden:      isAutoStart,
		BackgroundColour: themeBackground(app.storage.LoadSettings().Theme),
		AssetServer: &assetserver.Options{
			Assets: assets,
		},
		OnStartup:     app.startup,
		OnDomReady:    app.domReady,
		OnShutdown:    app.shutdown,
		OnBeforeClose: app.beforeClose,
		SingleInstanceLock: &options.SingleInstanceLock{
			UniqueId: "e9f0c23a-7a54-4a57-b087-vpn-client-single",
			OnSecondInstanceLaunch: func(secondInstanceData options.SecondInstanceData) {
				if app.ctx != nil {
					wailsRuntime.WindowShow(app.ctx)
					wailsRuntime.WindowUnminimise(app.ctx)
					wailsRuntime.WindowSetAlwaysOnTop(app.ctx, true)
					wailsRuntime.WindowSetAlwaysOnTop(app.ctx, false)
				}
			},
		},
		Bind: []interface{}{
			app,
		},
		Windows: &windows.Options{
			WebviewIsTransparent: false,
			WindowIsTranslucent:  false,
			DisableWindowIcon:    false,
			BackdropType:         windows.None,
			Theme:                windows.Dark,
			WebviewUserDataPath:  wvDataPath,
		},
	})

	if err != nil {
		println("Error:", err.Error())
	}
}
