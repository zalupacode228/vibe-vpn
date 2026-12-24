//go:build !windows

package autostart

func Enable(exePath, workDir string) error {
	return nil
}

func Disable() error {
	return nil
}

func IsEnabled() bool {
	return false
}
