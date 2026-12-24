package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/wailsapp/wails/v2/pkg/runtime"
	"golang.org/x/sys/windows"

	"vibe-go/pkg/models"
)

const latestReleaseURL = "https://api.github.com/repos/zalupacode228/vibe-vpn/releases/latest"

type releaseAsset struct {
	Name               string `json:"name"`
	Size               int64  `json:"size"`
	Digest             string `json:"digest"` // "sha256:<hex>", calculated by GitHub on upload
	BrowserDownloadURL string `json:"browser_download_url"`
}

type releaseInfo struct {
	TagName     string         `json:"tag_name"`
	Body        string         `json:"body"`
	PublishedAt string         `json:"published_at"`
	Assets      []releaseAsset `json:"assets"`
}

func fetchLatestRelease() (*releaseInfo, error) {
	client := &http.Client{Timeout: 10 * time.Second}
	req, err := http.NewRequest("GET", latestReleaseURL, nil)
	if err != nil {
		return nil, fmt.Errorf("ошибка создания запроса: %w", err)
	}
	req.Header.Set("User-Agent", "VibeVPN-Client")
	req.Header.Set("Accept", "application/vnd.github+json")

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("ошибка проверки обновлений: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GitHub API ответил со статусом %d", resp.StatusCode)
	}
	var rel releaseInfo
	if err := json.NewDecoder(resp.Body).Decode(&rel); err != nil {
		return nil, fmt.Errorf("ошибка парсинга ответа GitHub: %w", err)
	}
	return &rel, nil
}

// pickExeAsset returns the application binary of a release, preferring VibeVPN*.exe.
func pickExeAsset(assets []releaseAsset) *releaseAsset {
	var best *releaseAsset
	for i := range assets {
		name := strings.ToLower(assets[i].Name)
		if !strings.HasSuffix(name, ".exe") {
			continue
		}
		if strings.Contains(name, "vibevpn") {
			return &assets[i]
		}
		if best == nil || strings.Contains(name, "vpn") {
			best = &assets[i]
		}
	}
	return best
}

// parseDigest extracts the hex SHA-256 from GitHub's "sha256:<hex>" value.
func parseDigest(digest string) (string, error) {
	sum, ok := strings.CutPrefix(strings.ToLower(strings.TrimSpace(digest)), "sha256:")
	if b, err := hex.DecodeString(sum); !ok || err != nil || len(b) != sha256.Size {
		return "", fmt.Errorf("GitHub не вернул контрольную сумму обновления, установка отменена")
	}
	return sum, nil
}

func (a *App) CheckUpdate() (*models.UpdateInfo, error) {
	rel, err := fetchLatestRelease()
	if err != nil {
		return nil, err
	}
	info := &models.UpdateInfo{
		Available:      isNewerVersion(rel.TagName, AppVersion),
		CurrentVersion: AppVersion,
		LatestVersion:  rel.TagName,
		ReleaseNotes:   rel.Body,
		PublishedAt:    rel.PublishedAt,
	}
	if asset := pickExeAsset(rel.Assets); asset != nil {
		info.DownloadURL = asset.BrowserDownloadURL
		info.AssetSize = asset.Size
	}
	return info, nil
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

	// Take the checksum from GitHub again instead of trusting values passed through the UI.
	rel, err := fetchLatestRelease()
	if err != nil {
		return err
	}
	asset := pickExeAsset(rel.Assets)
	if asset == nil || asset.BrowserDownloadURL != downloadURL {
		return fmt.Errorf("релиз изменился, проверьте обновления ещё раз")
	}
	wantSum, err := parseDigest(asset.Digest)
	if err != nil {
		return err
	}

	curExe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("не удалось определить путь к приложению: %w", err)
	}
	curExe, err = filepath.EvalSymlinks(curExe)
	if err != nil {
		return fmt.Errorf("не удалось разрешить путь к приложению: %w", err)
	}

	// Download to a protected folder so the verified file cannot be swapped before it is installed.
	tempDir := os.TempDir()
	if isAdmin() {
		if tempDir, err = secureDir("update"); err != nil {
			return err
		}
	}
	tempExe := filepath.Join(tempDir, fmt.Sprintf("VibeVPN_update_%d.exe", time.Now().UnixNano()))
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
	hash := sha256.New()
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
			hash.Write(buf[:n])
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
	if err := out.Close(); err != nil {
		os.Remove(tempExe)
		return fmt.Errorf("ошибка записи во временный файл: %w", err)
	}
	if hex.EncodeToString(hash.Sum(nil)) != wantSum {
		os.Remove(tempExe)
		return fmt.Errorf("контрольная сумма обновления не совпала, установка отменена")
	}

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
	a.wantVPN = false
	if a.controller != nil {
		_ = a.controller.Stop()
	}
	a.releaseGuardLocked()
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

	sysDir, err := windows.GetSystemDirectory()
	if err != nil {
		tryAcquireSingleInstanceMutex()
		return fmt.Errorf("не удалось найти системную папку: %w", err)
	}
	cmd := exec.Command(filepath.Join(sysDir, "WindowsPowerShell", "v1.0", "powershell.exe"), "-WindowStyle", "Hidden", "-NoProfile", "-Command", psScript)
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
