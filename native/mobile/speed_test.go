// SPDX-License-Identifier: GPL-3.0-only
package mobile

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestVPNDownloadWithSelectiveRouting(t *testing.T) {
	var direct, proxied atomic.Int32
	local := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { direct.Add(1); w.WriteHeader(502) }))
	defer local.Close()
	downloading := make(chan struct{})
	gateway := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxied.Add(1)
		w.Header().Set("X-Blink-Speed", "v1")
		switch r.URL.Path {
		case "/redirect":
			http.Redirect(w, r, local.URL, http.StatusFound)
		case "/short":
			_, _ = w.Write([]byte("truncated"))
		case "/long":
			_, _ = w.Write(make([]byte, speedBytes+1))
		case "/hang":
			close(downloading)
			select {
			case <-r.Context().Done():
			case <-time.After(3 * time.Second):
			}
		case "/speed":
			_, _ = w.Write(make([]byte, speedBytes))
		default:
			w.WriteHeader(400)
		}
	}))
	defer gateway.Close()
	roots := x509.NewCertPool()
	roots.AddCert(gateway.Certificate())
	cfg := &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
	raw := []byte(fmt.Sprintf(`{"outbounds":[{"tag":"proxy","protocol":"freedom","settings":{"redirect":%q}}]}`, gateway.Listener.Addr().String()))
	policy := &RoutingPolicy{Schema: "blink.routing.v1", Mode: "selected", Revision: 1, IPs: []string{"192.0.2.0/24"}, ExcludeIPs: []string{"127.0.0.1/32"}}
	e, err := startRoutedConfig(raw, policy, &channelWriter{ctx: t.Context(), packets: make(chan []byte, 8)}, &allowWG{})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Stop()
	s, err := e.measureSpeedTo(local.URL+"/speed", cfg)
	var report struct {
		Bytes int
		Mbps  float64
	}
	if err != nil || json.Unmarshal([]byte(s), &report) != nil || report.Bytes != speedBytes || report.Mbps <= 0 {
		t.Fatal("invalid measurement", err)
	}
	for _, path := range []string{"/redirect", "/short", "/long"} {
		if _, err := e.measureSpeedTo(local.URL+path, cfg); err == nil {
			t.Fatal("invalid response accepted", path)
		}
	}
	done := make(chan error, 1)
	go func() { _, err := e.measureSpeedTo(local.URL+"/hang", cfg); done <- err }()
	select {
	case <-downloading:
	case <-time.After(4 * time.Second):
		t.Fatal("download not started")
	}
	if _, err := e.measureSpeedTo(local.URL+"/speed", cfg); err == nil {
		t.Fatal("overlapping download")
	}
	e.Stop()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("stopped measurement succeeded")
		}
	case <-time.After(4 * time.Second):
		t.Fatal("measurement did not cancel")
	}
	if direct.Load() != 0 || proxied.Load() != 5 {
		t.Fatal("unexpected exits", direct.Load(), proxied.Load())
	}
}

func TestCascadeNegotiatedWireGuardTURN(t *testing.T) {
	key := "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	config := "[Interface]\nPrivateKey = " + key + "\nAddress = 10.77.0.2/32\nDNS = 10.77.0.1\nMTU = 1280\n[Peer]\nPublicKey = " + key + "\nEndpoint = 127.0.0.1:51820\nAllowedIPs = 0.0.0.0/0\n"
	profile := VKProfile{UUID: "11111111-1111-4111-8111-111111111111", PeerHost: "test.example.org", PeerPort: 56007, Backend: "wireguard", Protocol: "srtp", WireGuard: config, Streams: 1, Mode: "vk", VKCallURL: "https://vk.ru/call/join/FIXTURE", ExpiresAt: 4102444800}
	if validCascadeVK(profile, false) {
		t.Fatal("legacy cascade accepted new backend")
	}
	bytes, _ := json.Marshal(profile)
	doc := cascadeProfile{Schema: cascadeSchemaV2, Name: "WG", ProbeURL: "https://example.org/check", ExpiresAt: profile.ExpiresAt, Steps: []cascadeStep{{Type: "vk_turn", ChannelID: "wg", NodeID: "local", Profile: bytes}}}
	raw, _ := json.Marshal(doc)
	if _, err := parseCascade(string(raw)); err != nil {
		t.Fatal(err)
	}
	profile.Protocol = "kcp"
	if validCascadeVK(profile, true) {
		t.Fatal("wireguard with kcp")
	}
	profile.Protocol = "srtp"
	profile.WireGuard = "invalid"
	if validCascadeVK(profile, true) {
		t.Fatal("invalid configuration")
	}
}
