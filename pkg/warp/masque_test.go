package warp

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestGenerateMasqueKeepsPrivateKeyLocal(t *testing.T) {
	serverKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serverDER, _ := x509.MarshalPKIXPublicKey(&serverKey.PublicKey)
	serverPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: serverDER}))

	var enrolled map[string]string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/reg":
			_, _ = w.Write([]byte(`{"id":"dev1","token":"tok"}`))
		case r.Method == http.MethodPatch && r.URL.Path == "/reg/dev1" && r.Header.Get("Authorization") == "Bearer tok":
			_ = json.NewDecoder(r.Body).Decode(&enrolled)
			_ = json.NewEncoder(w).Encode(map[string]any{"config": map[string]any{
				"peers":     []any{map[string]any{"public_key": serverPEM}},
				"interface": map[string]any{"addresses": map[string]any{"v4": "172.16.0.5"}},
			}})
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer srv.Close()
	defer func(old string) { masqueAPI = old }(masqueAPI)
	masqueAPI = srv.URL

	node, err := generateMasque()
	if err != nil {
		t.Fatal(err)
	}
	der, err := base64.StdEncoding.DecodeString(node.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	key, err := x509.ParseECPrivateKey(der)
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if enrolled["key"] != base64.StdEncoding.EncodeToString(pub) || enrolled["tunnel_type"] != "masque" {
		t.Errorf("enrolled key does not match the local private key: %v", enrolled)
	}
	if node.LocalAddress != "172.16.0.5/32" || node.PublicKey != base64.StdEncoding.EncodeToString(serverDER) {
		t.Errorf("unexpected node: %+v", node)
	}
}

func TestGenerateMasqueReportsRefusal(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer srv.Close()
	defer func(old string) { masqueAPI = old }(masqueAPI)
	masqueAPI = srv.URL
	if node, err := generateMasque(); err == nil {
		t.Fatalf("expected an error, got %+v", node)
	}
}
