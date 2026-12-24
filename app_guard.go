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

// tr returns the text in the interface language.
func (a *App) tr(ru, en string) string {
	if a.effectiveLanguage() == "en" {
		return en
	}
	return ru
}

// notifyUser shows a message in the window, or as a Windows notification while the window is hidden.
func (a *App) notifyUser(msg string) {
	if a.ctx != nil {
		runtime.EventsEmit(a.ctx, "tray:error", msg)
	}
	if !mainWindowVisible() {
		if tr := a.getTray(); tr != nil {
			tr.Notify("VibeVPN", msg)
		}
	}
}

var reconnectDelays = []time.Duration{time.Second, 3 * time.Second, 8 * time.Second, 15 * time.Second, 30 * time.Second}

// onCoreExit runs when sing-box stops by itself.
func (a *App) onCoreExit() {
	a.updateTrayStatus()
	go func() {
		a.vpnMu.Lock()
		if time.Since(a.lastStart) < 30*time.Second {
			a.quickCrashes++
		} else {
			a.quickCrashes = 0
		}
		attempt := a.quickCrashes
		a.vpnMu.Unlock()
		a.reconnect(attempt)
	}()
}

// reconnect restores the tunnel after a failure, starting from the given attempt number.
// With the kill switch on, traffic stays blocked, so it keeps trying until the user steps in.
func (a *App) reconnect(attempt int) {
	last := len(reconnectDelays) - 1
	announce := attempt <= 1
	for ; ; attempt++ {
		time.Sleep(reconnectDelays[min(attempt, last)])

		a.vpnMu.Lock()
		if !a.wantVPN || a.controller.IsRunning() {
			a.vpnMu.Unlock()
			return
		}
		blocked := a.guard != nil
		giveUp := attempt > last && !blocked
		if giveUp {
			a.wantVPN = false
			a.quickCrashes = 0
		}
		a.vpnMu.Unlock()

		if giveUp {
			a.notifyUser(a.tr("VPN отключился, переподключиться не удалось. Трафик идёт напрямую",
				"The VPN is down and could not reconnect. Traffic goes directly"))
			return
		}
		if attempt == last+1 {
			a.notifyUser(a.tr("Переподключиться пока не удалось. Интернет заблокирован: дождитесь соединения или выключите Kill Switch в настройках",
				"Could not reconnect yet. The internet is blocked: wait or turn off Kill Switch in the settings"))
		}
		if announce {
			announce = false
			if blocked {
				a.notifyUser(a.tr("VPN оборвался. Kill Switch заблокировал интернет, переподключаюсь…",
					"The VPN connection dropped. Kill Switch blocked the internet, reconnecting…"))
			} else {
				a.notifyUser(a.tr("VPN оборвался, переподключаюсь…", "The VPN connection dropped, reconnecting…"))
			}
		}

		a.vpnMu.Lock()
		if !a.wantVPN || a.controller.IsRunning() {
			a.vpnMu.Unlock()
			return
		}
		_, _, err := a.toggleVPNLocked(true)
		a.vpnMu.Unlock()
		if err == nil {
			return
		}
	}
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
