// SPDX-License-Identifier: GPL-3.0-only
package mobile

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/core"
)

// Two loopback receivers make a fallback to the device exit observable.
// The proxy outbound redirects locally, without a remote account or VPN server.
func TestSelectedRoutingReceivers(t *testing.T) {
	var directHits, proxyHits atomic.Int32
	receiver := func(id string, hits *atomic.Int32) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			_, _ = io.WriteString(w, id)
		}))
	}
	local := receiver("device", &directHits)
	defer local.Close()
	gateway := receiver("gateway", &proxyHits)
	defer gateway.Close()
	cfg := []byte(fmt.Sprintf(`{"outbounds":[{"tag":"proxy","protocol":"freedom","settings":{"redirect":%q}}]}`, gateway.Listener.Addr().String()))
	for _, exclude := range []bool{false, true, false} {
		func() {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			p := &RoutingPolicy{Schema: "blink.routing.v1", Mode: "selected", Revision: 1, IPs: []string{"127.0.0.0/8"}}
			want := "gateway"
			if exclude {
				p.ExcludeIPs = []string{"127.0.0.1/32"}
				want = "device"
			}
			e, err := startRoutedConfig(cfg, p, &channelWriter{ctx: ctx, packets: make(chan []byte, 8)}, &allowWG{})
			if err != nil {
				t.Fatal(err)
			}
			defer e.Stop()
			tr := &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
				dest, err := xnet.ParseDestination("tcp:" + addr)
				if err != nil {
					return nil, err
				}
				return core.Dial(ctx, e.instance, dest)
			}}
			defer tr.CloseIdleConnections()
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, local.URL, nil)
			if err != nil {
				t.Fatal(err)
			}
			res, err := tr.RoundTrip(req)
			if err != nil {
				t.Fatal(err)
			}
			defer res.Body.Close()
			body, err := io.ReadAll(res.Body)
			if err != nil || string(body) != want {
				t.Fatalf("exit %q, want %q, err=%v", body, want, err)
			}
		}()
	}
	if directHits.Load() != 1 || proxyHits.Load() != 2 {
		t.Fatal("unexpected duplicate or direct request")
	}
}
