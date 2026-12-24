//go:build windows

package autostart

import (
	"bytes"
	"encoding/binary"
	"encoding/xml"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"unicode/utf16"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const (
	TaskName = "VibeVPN"
	RegKey   = `Software\Microsoft\Windows\CurrentVersion\Run`
	AppName  = "VibeVPN"
)

const taskTemplate = `<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>VibeVPN autostart</Description>
  </RegistrationInfo>
  <Triggers>
    <LogonTrigger>
      <Enabled>true</Enabled>
      <UserId>%[1]s</UserId>
    </LogonTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>%[1]s</UserId>
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>false</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>false</Hidden>
    <RunOnlyIfIdle>false</RunOnlyIfIdle>
    <WakeToRun>false</WakeToRun>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>5</Priority>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>%[2]s</Command>
      <Arguments>--autostart</Arguments>
    </Exec>
  </Actions>
</Task>
`

// taskXML describes the logon task. The schtasks options cannot turn off its defaults: such a task does not
// start on battery power, is stopped when the charger is unplugged and is killed after three days.
func taskXML(exePath, sid string) (string, error) {
	var exe bytes.Buffer
	if err := xml.EscapeText(&exe, []byte(exePath)); err != nil {
		return "", err
	}
	return fmt.Sprintf(taskTemplate, sid, exe.String()), nil
}

// writeUTF16 saves text in the encoding that schtasks expects.
func writeUTF16(path, text string) error {
	data := []byte{0xFF, 0xFE}
	for _, u := range utf16.Encode([]rune(text)) {
		data = binary.LittleEndian.AppendUint16(data, u)
	}
	return os.WriteFile(path, data, 0600)
}

func createTask(name, exePath, workDir string) error {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return err
	}
	text, err := taskXML(exePath, user.User.Sid.String())
	if err != nil {
		return err
	}
	file := filepath.Join(workDir, "autostart.xml")
	if err := writeUTF16(file, text); err != nil {
		return err
	}
	defer os.Remove(file)
	cmd := exec.Command("schtasks", "/Create", "/TN", name, "/XML", file, "/F")
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("schtasks: %w: %s", err, bytes.TrimSpace(out))
	}
	return nil
}

// Enable registers exePath in Windows Task Scheduler (for elevated startup without a UAC prompt).
// workDir holds a temporary task description; it must not be writable by ordinary programs.
func Enable(exePath, workDir string) error {
	// 1. Prefer Task Scheduler (runs elevated without UAC prompt at logon).
	// Do NOT register HKCU\Run at the same time, otherwise Windows launches two instances at logon.
	if err := createTask(TaskName, exePath, workDir); err == nil {
		if k, rErr := registry.OpenKey(registry.CURRENT_USER, RegKey, registry.SET_VALUE); rErr == nil {
			_ = k.DeleteValue(AppName)
			k.Close()
		}
		return nil
	}

	// 2. Fallback to HKCU Run key if Task Scheduler creation failed (e.g. non-admin)
	k, err := registry.OpenKey(registry.CURRENT_USER, RegKey, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	return k.SetStringValue(AppName, fmt.Sprintf("\"%s\" --autostart", exePath))
}

// Disable unregisters the application from Task Scheduler and the registry.
func Disable() error {
	// 1. Delete scheduled task
	taskCmd := exec.Command("schtasks", "/Delete", "/TN", TaskName, "/F")
	taskCmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	_ = taskCmd.Run()

	// 2. Delete registry key
	k, err := registry.OpenKey(registry.CURRENT_USER, RegKey, registry.SET_VALUE)
	if err == nil {
		defer k.Close()
		_ = k.DeleteValue(AppName)
	}

	return nil
}

// IsEnabled checks if autostart is configured either in Task Scheduler or in the registry.
func IsEnabled() bool {
	// Fast path: check Task Scheduler XML directly (avoids ~250ms schtasks.exe spawn when elevated)
	if sysRoot := os.Getenv("SystemRoot"); sysRoot != "" {
		taskFile := filepath.Join(sysRoot, "System32", "Tasks", TaskName)
		if _, err := os.Stat(taskFile); err == nil {
			return true
		} else if !os.IsNotExist(err) {
			taskCmd := exec.Command("schtasks", "/Query", "/TN", TaskName)
			taskCmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
			if taskCmd.Run() == nil {
				return true
			}
		}
	} else {
		taskCmd := exec.Command("schtasks", "/Query", "/TN", TaskName)
		taskCmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
		if taskCmd.Run() == nil {
			return true
		}
	}

	// Check registry
	k, err := registry.OpenKey(registry.CURRENT_USER, RegKey, registry.QUERY_VALUE)
	if err == nil {
		defer k.Close()
		if val, _, err := k.GetStringValue(AppName); err == nil && val != "" {
			return true
		}
	}

	return false
}
