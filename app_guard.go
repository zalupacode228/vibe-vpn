package main

import (
	"fmt"
	"net/netip"
	"os"
	"time"

	"github.com/wailsapp/wails/v2/pkg/runtime"

	"vibe-go/pkg/killswitch"
	"vibe-go/pkg/models"
	"vibe-go/pkg/singbox"
)

// engageGuardLocked turns the kill switch on, or rebuilds it with current settings. Requires vpnMu.
func (a *App) engageGuardLocked(settings models.Settings) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	guard, err := killswitch.Enable(killswitch.Options{
		Apps:     []string{a.controller.CorePath(), exe},
		TunAddrs: []netip.Addr{netip.MustParseAddr(singbox.TunAddr4), netip.MustParseAddr(singbox.TunAddr6)},
		AllowLAN: settings.BypassLAN,
	})
	if err != nil {
		return fmt.Errorf("Kill Switch не включился, подключение отменено: %w", err)
	}
	// Close the previous block only after the new one is active.
	a.releaseGuardLocked()
	a.guard = guard
	return nil
}

// releaseGuardLocked turns the kill switch off. Requires vpnMu.
func (a *App) releaseGuardLocked() {
	_ = a.guard.Close()
	a.guard = nil
}

// releaseGuardIfIdle unblocks the internet when the kill switch is disabled while the VPN is down.
// With a running VPN the scheduled config reload releases it.
func (a *App) releaseGuardIfIdle() {
	a.vpnMu.Lock()
	defer a.vpnMu.Unlock()
	if !a.controller.IsRunning() {
		a.releaseGuardLocked()
	}
}

func (a *App) notifyUser(msg string) {
	if a.ctx != nil {
		runtime.EventsEmit(a.ctx, "tray:error", msg)
	}
}

// onCoreExit runs when sing-box stops by itself. With the kill switch on, traffic stays blocked,
// so try to restore the tunnel instead of leaving the user offline.
func (a *App) onCoreExit() {
	a.updateTrayStatus()
	go func() {
		for i, delay := range []time.Duration{time.Second, 3 * time.Second, 8 * time.Second} {
			time.Sleep(delay)
			a.vpnMu.Lock()
			if a.guard == nil || a.controller.IsRunning() {
				a.vpnMu.Unlock()
				return
			}
			if i == 0 {
				a.notifyUser("VPN оборвался. Kill Switch заблокировал интернет, переподключаюсь…")
			}
			_, _, err := a.toggleVPNLocked(true)
			a.vpnMu.Unlock()
			if err == nil {
				return
			}
		}
		a.notifyUser("Переподключиться не удалось. Интернет заблокирован: подключитесь снова или выключите Kill Switch в настройках")
	}()
}

// watchHostIPv6 rebuilds the config when IPv6 appears on the computer after connecting (for example, after
// switching Wi-Fi). The TUN is created without IPv6 on IPv4-only networks, so otherwise IPv6 would bypass the VPN.
func (a *App) watchHostIPv6() {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-a.ctx.Done():
			return
		case <-ticker.C:
		}
		if !a.controller.IsRunning() || a.storage.LoadSettings().BlockIPv6 {
			continue
		}
		a.vpnMu.Lock()
		stale := !a.tunIPv6 && singbox.HostHasIPv6()
		if stale {
			a.tunIPv6 = true // reload once, even if it fails
		}
		a.vpnMu.Unlock()
		if stale && a.controller.IsRunning() {
			a.scheduleConfigReload()
		}
	}
}
