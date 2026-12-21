package warp

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"time"
	"vibe-go/pkg/models"
)

// Var so that tests can point it at a local server.
var masqueAPI = "https://api.cloudflareclient.com/v0a4471"

type masqueDevice struct {
	ID     string `json:"id"`
	Token  string `json:"token"`
	Config struct {
		Peers []struct {
			PublicKey string `json:"public_key"`
		} `json:"peers"`
		Interface struct {
			Addresses struct {
				V4 string `json:"v4"`
			} `json:"addresses"`
		} `json:"interface"`
	} `json:"config"`
}

// generateMasque registers a new WARP device directly with Cloudflare. The private key is created here
// and never leaves this computer: only its public half is sent.
func generateMasque() (*models.Node, error) {
	client := &http.Client{Timeout: 15 * time.Second}

	// Registration requires a WireGuard key first; it is replaced by the MASQUE key below and never used.
	wgKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("не удалось создать ключ: %w", err)
	}
	serial := make([]byte, 8)
	if _, err := rand.Read(serial); err != nil {
		return nil, fmt.Errorf("не удалось создать ключ: %w", err)
	}
	reg, err := masqueCall(client, http.MethodPost, "/reg", "", map[string]string{
		"key":           base64.StdEncoding.EncodeToString(wgKey.PublicKey().Bytes()),
		"install_id":    "",
		"fcm_token":     "",
		"tos":           time.Now().Format("2006-01-02T15:04:05.000-07:00"),
		"model":         "PC",
		"serial_number": hex.EncodeToString(serial),
		"os_version":    "",
		"key_type":      "curve25519",
		"tunnel_type":   "wireguard",
		"locale":        "en_US",
	})
	if err != nil {
		return nil, fmt.Errorf("Cloudflare не зарегистрировал устройство: %w", err)
	}
	if reg.ID == "" || reg.Token == "" {
		return nil, fmt.Errorf("Cloudflare не вернул данные устройства")
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("не удалось создать ключ: %w", err)
	}
	privDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, err
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return nil, err
	}
	dev, err := masqueCall(client, http.MethodPatch, "/reg/"+reg.ID, reg.Token, map[string]string{
		"key":         base64.StdEncoding.EncodeToString(pubDER),
		"key_type":    "secp256r1",
		"tunnel_type": "masque",
	})
	if err != nil {
		return nil, fmt.Errorf("Cloudflare не принял ключ MASQUE: %w", err)
	}

	addr, err := netip.ParseAddr(strings.TrimSpace(dev.Config.Interface.Addresses.V4))
	if err != nil || !addr.Is4() {
		return nil, fmt.Errorf("Cloudflare не вернул адрес туннеля")
	}
	serverKey := ""
	if len(dev.Config.Peers) > 0 {
		// Pin the server key issued with this registration; without one the config uses the built-in key.
		if block, _ := pem.Decode([]byte(dev.Config.Peers[0].PublicKey)); block != nil {
			serverKey = base64.StdEncoding.EncodeToString(block.Bytes)
		}
	}

	return &models.Node{
		ID:               fmt.Sprintf("node_warp_masque_%d", time.Now().UnixMilli()),
		Name:             "Cloudflare WARP (MASQUE)",
		Protocol:         "masque",
		ProtocolLabel:    "Cloudflare WARP (MASQUE)",
		Server:           "162.159.198.2",
		Port:             443,
		PrivateKey:       base64.StdEncoding.EncodeToString(privDER),
		PublicKey:        serverKey,
		SNI:              "www.microsoft.com",
		LocalAddress:     addr.String() + "/32",
		SubscriptionName: "Cloudflare WARP",
	}, nil
}

func masqueCall(client *http.Client, method, path, token string, body any) (*masqueDevice, error) {
	payload, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequest(method, masqueAPI+path, bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "WARP for Android")
	req.Header.Set("CF-Client-Version", "a-6.35-4471")
	req.Header.Set("Content-Type", "application/json; charset=UTF-8")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1024*1024))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	var dev masqueDevice
	if err := json.Unmarshal(data, &dev); err != nil {
		return nil, fmt.Errorf("неожиданный ответ: %w", err)
	}
	return &dev, nil
}
