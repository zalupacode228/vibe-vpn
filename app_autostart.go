package main

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"golang.org/x/sys/windows"

	"vibe-go/pkg/autostart"
)

var autostartMu sync.Mutex

// syncAutostart makes the system state match the setting.
func syncAutostart(enable bool) error {
	autostartMu.Lock()
	defer autostartMu.Unlock()
	if !enable {
		err := autostart.Disable()
		removeInstalledCopy()
		return err
	}
	exe, err := runningExe()
	if err != nil {
		return err
	}
	if !isAdmin() {
		return autostart.Enable(exe, os.TempDir())
	}
	// Autostart runs with administrator rights and without a UAC prompt, so the program must be in a folder that
	// only administrators can change. A copy in Downloads could be replaced by any program.
	dir, err := secureDir("app")
	if err != nil {
		return err
	}
	installed, err := installCopy(exe, dir, AppVersion)
	if err != nil {
		return err
	}
	return autostart.Enable(installed, dir)
}

// runningExe returns the current path of this program's file. Unlike os.Executable, it follows a rename,
// so another file placed at the original path is not mistaken for this program.
func runningExe() (string, error) {
	buf := make([]uint16, windows.MAX_LONG_PATH)
	size := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(windows.CurrentProcess(), 0, &buf[0], &size); err != nil {
		return os.Executable()
	}
	return windows.UTF16ToString(buf[:size]), nil
}

const installedExeName = "VPN.exe"

// installCopy keeps a copy of exe in dir and returns its path. A newer installed version is left in place.
func installCopy(exe, dir, version string) (string, error) {
	dst := filepath.Join(dir, installedExeName)
	versionFile := filepath.Join(dir, "version.txt")
	if strings.EqualFold(filepath.Clean(exe), dst) {
		return dst, os.WriteFile(versionFile, []byte(version), 0644) // the updater replaced this file in place
	}

	dstSum, dstErr := fileSHA256(dst)
	if dstErr == nil {
		if v, err := os.ReadFile(versionFile); err == nil && isNewerVersion(string(v), version) {
			return dst, nil
		}
		if sum, err := fileSHA256(exe); err == nil && sum == dstSum {
			return dst, os.WriteFile(versionFile, []byte(version), 0644)
		}
	}
	if err := copyFile(exe, dst); err != nil {
		if dstErr == nil {
			return dst, nil // the old copy is in use and still works
		}
		return "", err
	}
	return dst, os.WriteFile(versionFile, []byte(version), 0644)
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp := dst + ".tmp"
	defer os.Remove(tmp) // no-op after a successful rename
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0755)
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(out, in)
	if err := out.Close(); copyErr == nil {
		copyErr = err
	}
	if copyErr != nil {
		return copyErr
	}
	return os.Rename(tmp, dst)
}

// removeInstalledCopy deletes the autostart copy. A running copy cannot be deleted and stays.
func removeInstalledCopy() {
	base, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
	if err != nil {
		return
	}
	dir := filepath.Join(base, "VibeVPN", "app")
	if os.Remove(filepath.Join(dir, installedExeName)) == nil {
		_ = os.Remove(filepath.Join(dir, "version.txt"))
		_ = os.Remove(dir) // only succeeds when empty
	}
}
