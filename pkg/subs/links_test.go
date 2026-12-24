package subs

import (
	"encoding/base64"
	"reflect"
	"testing"
)

func TestVMessNodesWithDifferentSNIAreDifferent(t *testing.T) {
	link := func(host string) string {
		return "vmess://" + base64.StdEncoding.EncodeToString([]byte(`{"ps":"n","add":"1.2.3.4","port":"443","id":"b831381d-6324-4d53-ad4f-8cda48b30811","net":"ws","host":"`+host+`","path":"/p","tls":"tls","sni":"`+host+`"}`))
	}
	a, b := ParseNodeLink(link("a.example")), ParseNodeLink(link("b.example"))
	if a == nil || b == nil || a.ID == b.ID {
		t.Fatalf("nodes must have different IDs: %+v %+v", a, b)
	}
	if again := ParseNodeLink(link("a.example")); again.ID != a.ID {
		t.Fatal("ID must be stable")
	}
}

func TestLinkNames(t *testing.T) {
	for fragment, want := range map[string]string{
		"DE%2B1":          "DE+1",
		"DE%20+%20WARP":   "DE + WARP",
		"New+York":        "New York",
		"-50%25%20sale":   "-50% sale",
		"50% off":         "50% off",
		"%F0%9F%87%A9 x+": "\U0001F1E9 x+",
		"":                "1.2.3.4:443",
	} {
		n := ParseNodeLink("trojan://pw@1.2.3.4:443?sni=x.com#" + fragment)
		if n == nil {
			t.Errorf("%q: link rejected", fragment)
		} else if n.Name != want {
			t.Errorf("%q: name %q, want %q", fragment, n.Name, want)
		}
	}
}

func TestHysteria2PortHopping(t *testing.T) {
	want := []string{"443:443", "5000:6000"}
	for _, link := range []string{
		"hysteria2://user:pw@1.2.3.4:443,5000-6000/?sni=x.com#n",
		"hy2://pw@host.example:443,5000-6000",
		"hy2://pw@[2001:db8::1]:443,5000-6000?sni=x.com",
		"hysteria2://pw@1.2.3.4:443?mport=443,5000-6000",
	} {
		n := ParseNodeLink(link)
		if n == nil {
			t.Errorf("%s: rejected", link)
		} else if n.Port != 443 || !reflect.DeepEqual(n.ServerPorts, want) {
			t.Errorf("%s: port %d, ranges %v", link, n.Port, n.ServerPorts)
		}
	}
	if n := ParseNodeLink("hysteria2://pw@1.2.3.4:443?sni=x.com"); n == nil || n.ServerPorts != nil {
		t.Errorf("single port must not enable hopping: %+v", n)
	}
	if n := ParseNodeLink("hysteria2://pw@1.2.3.4:9000-100"); n != nil {
		t.Error("reversed range accepted")
	}
}

func TestShadowsocksPlugin(t *testing.T) {
	for _, link := range []string{
		"ss://YWVzLTI1Ni1nY206cHc@1.2.3.4:8388/?plugin=obfs-local%3Bobfs%3Dhttp%3Bobfs-host%3Dx.com#n",
		"ss://YWVzLTI1Ni1nY206cHc@1.2.3.4:8388?plugin=simple-obfs;obfs=http;obfs-host=x.com#n",
	} {
		n := ParseNodeLink(link)
		if n == nil || n.Plugin != "obfs-local" || n.PluginOpts != "obfs=http;obfs-host=x.com" || n.Password != "pw" {
			t.Errorf("%s: %+v", link, n)
		}
	}
	if ParseNodeLink("ss://YWVzLTI1Ni1nY206cHc@1.2.3.4:8388?plugin=shadow-tls%3Bhost%3Dx") != nil {
		t.Error("a plugin missing in the core must be rejected")
	}
}

func TestWireGuardLink(t *testing.T) {
	const key = "aGVsbG9oZWxsb2hlbGxvaGVsbG9oZWxsb2hlbGxvISE="
	const slashKey = "//+laGVsbG9oZWxsb2hlbGxvaGVsbG9oZWxsb2hlbGw="
	for _, link := range []string{
		"wireguard://" + slashKey + "@1.2.3.4:51820?publickey=" + key + "&address=10.0.0.2&reserved=1,2,3&mtu=1400#wg",
		"wireguard://%2F%2F%2BlaGVsbG9oZWxsb2hlbGxvaGVsbG9oZWxsb2hlbGw%3D@1.2.3.4:51820/?public_key=" + key + "&address=10.0.0.2%2F32&reserved=1%2C2%2C3&mtu=1400#wg",
	} {
		n := ParseNodeLink(link)
		if n == nil {
			t.Errorf("%s: rejected", link)
			continue
		}
		if n.PrivateKey != slashKey || n.PeerPublicKey != key || n.LocalAddress != "10.0.0.2/32" || n.MTU != 1400 ||
			!reflect.DeepEqual(n.Reserved, []int{1, 2, 3}) || n.Protocol != "wireguard" || n.Name != "wg" {
			t.Errorf("%s: %+v", link, n)
		}
	}
	for _, link := range []string{"warp://1.2.3.4:500", "wireguard://short@1.2.3.4:1?publickey=" + key, "wireguard://" + key + "@1.2.3.4:51820"} {
		if ParseNodeLink(link) != nil {
			t.Errorf("%s: a link without usable keys must be rejected", link)
		}
	}
}

func TestUnsupportedTransportRejected(t *testing.T) {
	const base = "vless://b831381d-6324-4d53-ad4f-8cda48b30811@1.2.3.4:443?type="
	if ParseNodeLink(base+"kcp") != nil {
		t.Error("kcp does not exist in the core")
	}
	for _, ok := range []string{"tcp", "raw", "ws", "grpc", "xhttp", "splithttp", "httpupgrade", "h2"} {
		if ParseNodeLink(base+ok) == nil {
			t.Errorf("%s rejected", ok)
		}
	}
}
