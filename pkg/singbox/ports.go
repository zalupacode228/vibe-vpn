package singbox

import (
	"encoding/json"
	"net"
	"strconv"
)

// Preferred local ports. Other proxy clients often use the same ones, so a neighbouring port is taken when they are busy.
const (
	defaultAPIPort   = 9090
	defaultProbePort = 10809
)

// pickLocalPort returns the first free loopback port starting from preferred.
func pickLocalPort(preferred int) int {
	for port := preferred; port < preferred+200; port++ {
		if ln, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port))); err == nil {
			ln.Close()
			return port
		}
	}
	return preferred
}

// configPorts reads the ports of the control API and the probe proxy from a generated config.
func configPorts(config []byte) (api, probe int) {
	var c struct {
		Inbounds []struct {
			Tag        string `json:"tag"`
			ListenPort int    `json:"listen_port"`
		} `json:"inbounds"`
		Experimental struct {
			ClashAPI struct {
				ExternalController string `json:"external_controller"`
			} `json:"clash_api"`
		} `json:"experimental"`
	}
	_ = json.Unmarshal(config, &c)
	if _, port, err := net.SplitHostPort(c.Experimental.ClashAPI.ExternalController); err == nil {
		api, _ = strconv.Atoi(port)
	}
	for _, in := range c.Inbounds {
		if in.Tag == "internal-probe" {
			probe = in.ListenPort
		}
	}
	return api, probe
}
