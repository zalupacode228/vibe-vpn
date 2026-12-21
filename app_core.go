package main

import (
	"bufio"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
)

// secureDir returns a folder under Program Files, which only administrators can change.
// The elevated app must never run binaries from user-writable places such as %APPDATA% or %TEMP%:
// any program could replace them and gain administrator rights.
func secureDir(name string) (string, error) {
	// Known folder API rather than %ProgramFiles%: a user can override environment variables.
	base, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
	if err != nil {
		return "", fmt.Errorf("не удалось найти Program Files: %w", err)
	}
	dir := filepath.Join(base, "VibeVPN", name)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return "", fmt.Errorf("не удалось создать %s: %w", dir, err)
	}
	return dir, nil
}

// prepareCore unpacks the embedded core and reports the result through coreReady/coreErr.
func (a *App) prepareCore() {
	defer close(a.coreReady)

	var dir string
	if isAdmin() {
		var err error
		if dir, err = secureDir("core"); err != nil {
			a.coreErr = err
			return
		}
	} else {
		// Without elevation there are no extra rights to steal, and Program Files is not writable.
		dir = filepath.Join(a.storage.GetAppDir(), "core")
	}
	if err := unpackCore(dir); err != nil {
		a.coreErr = fmt.Errorf("не удалось подготовить ядро: %w", err)
		return
	}
	a.controller.SetCorePath(filepath.Join(dir, "sing-box.exe"))

	// Files left by versions up to v1.2.4; config.json contained server keys.
	appDir := a.storage.GetAppDir()
	_ = os.Remove(filepath.Join(appDir, "config.json"))
	if isAdmin() {
		for _, name := range []string{"sing-box.exe", "wintun.dll", ".core_version"} {
			_ = os.Remove(filepath.Join(appDir, "core", name))
		}
		_ = os.Remove(filepath.Join(appDir, "core")) // only succeeds when empty
	}
}

// unpackCore writes the embedded core files to dir unless files with the expected SHA-256 are already there.
func unpackCore(dir string) error {
	sums, err := coreChecksums()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	for _, f := range []struct{ asset, name string }{
		{"assets/core/sing-box.exe.gz", "sing-box.exe"},
		{"assets/core/wintun.dll", "wintun.dll"},
	} {
		want := sums[f.name]
		if want == "" {
			return fmt.Errorf("нет контрольной суммы для %s", f.name)
		}
		dst := filepath.Join(dir, f.name)
		if got, err := fileSHA256(dst); err == nil && got == want {
			continue
		}
		if err := unpackVerified(f.asset, dst, want); err != nil {
			return fmt.Errorf("%s: %w", f.name, err)
		}
	}
	return nil
}

func unpackVerified(asset, dst, want string) error {
	f, err := embeddedCore.Open(asset)
	if err != nil {
		return err
	}
	defer f.Close()
	var src io.Reader = f
	if strings.HasSuffix(asset, ".gz") {
		gz, err := gzip.NewReader(f)
		if err != nil {
			return err
		}
		defer gz.Close()
		src = gz
	}

	tmp := dst + ".tmp"
	defer os.Remove(tmp) // no-op after a successful rename
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0755)
	if err != nil {
		return err
	}
	h := sha256.New()
	_, copyErr := io.Copy(io.MultiWriter(out, h), src)
	closeErr := out.Close()
	if copyErr != nil {
		return copyErr
	}
	if closeErr != nil {
		return closeErr
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != want {
		return fmt.Errorf("контрольная сумма не совпала")
	}
	return os.Rename(tmp, dst)
}

// coreChecksums reads assets/core/checksums.txt ("<sha256>  <file name>" per line).
func coreChecksums() (map[string]string, error) {
	f, err := embeddedCore.Open("assets/core/checksums.txt")
	if err != nil {
		return nil, err
	}
	defer f.Close()
	sums := map[string]string{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if fields := strings.Fields(sc.Text()); len(fields) == 2 {
			sums[fields[1]] = strings.ToLower(fields[0])
		}
	}
	return sums, sc.Err()
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
