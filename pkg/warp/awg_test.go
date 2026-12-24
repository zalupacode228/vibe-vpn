package warp

import (
	"strings"
	"testing"
)

const awg2Conf = `[Interface]
PrivateKey = aGVsbG9oZWxsb2hlbGxvaGVsbG9oZWxsb2hlbGxvISE=
Address = 10.8.0.2
MTU = 1420
Jc = 4
H1 = 100-200
H2 = 4294967295
I1 = <b 0x01>
I2 = <b 0x02>
I5 = <b 0x05>

[Peer]
PublicKey = aGVsbG9oZWxsb2hlbGxvaGVsbG9oZWxsb2hlbGxvISE=
Endpoint = 1.2.3.4:51820
`

func TestParseAmneziaWG2(t *testing.T) {
	for name, conf := range map[string]string{"plain": awg2Conf, "BOM": "\uFEFF" + awg2Conf, "CRLF": strings.ReplaceAll(awg2Conf, "\n", "\r\n")} {
		n, err := ParseWireguardConf(conf, "x")
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		for key, want := range map[string]any{"jc": 4, "h1": "100-200", "h2": 4294967295, "i1": "<b 0x01>", "i2": "<b 0x02>", "i5": "<b 0x05>"} {
			if n.AWG[key] != want {
				t.Errorf("%s: %s = %v, want %v", name, key, n.AWG[key], want)
			}
		}
		if n.MTU != 1420 || n.LocalAddress != "10.8.0.2/32" {
			t.Errorf("%s: mtu %d, address %q", name, n.MTU, n.LocalAddress)
		}
	}
	if _, err := ParseWireguardConf(strings.Replace(awg2Conf, "100-200", "abc", 1), "x"); err == nil {
		t.Error("a broken H1 must be reported, the connection cannot work without it")
	}
}
