// SPDX-License-Identifier: GPL-3.0-only
package mobile

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
)

const speedURL = "https://u-nas-budet-svadba.ru/vokop-panel/api/vokop/v1/speed-test"
const speedBytes = 2 << 20

// MeasureSpeed measures one bounded download through the active proxy. A
// selective policy must never turn this explicit VPN diagnostic into a
// measurement of the device's own route. No URL or credential comes from UI.
func (e *Engine) MeasureSpeed() (string, error) {
	return e.measureSpeedTo(speedURL, &tls.Config{MinVersion: tls.VersionTLS12})
}

func (e *Engine) measureSpeedTo(url string, cfg *tls.Config) (string, error) {
	route := e
	if e.cascade != nil {
		route = e.cascade.connected()
	}
	if route == nil {
		return "", errors.New("VPN channel unavailable")
	}
	if state := route.Status(); state != "running" && state != "ready" {
		return "", errors.New("VPN not ready")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	route.mu.Lock()
	if route.stack == nil || route.instance == nil || route.speedCancel != nil {
		route.mu.Unlock()
		return "", errors.New("speed test unavailable or already running")
	}
	route.speedCancel = cancel
	instance := route.instance
	route.mu.Unlock()
	defer func() { route.mu.Lock(); route.speedCancel = nil; route.mu.Unlock() }()
	tr := &http.Transport{
		DisableKeepAlives: true, DisableCompression: true, TLSClientConfig: cfg,
		DialContext: func(dialCtx context.Context, _, address string) (net.Conn, error) {
			dest, err := xnet.ParseDestination("tcp:" + address)
			if err != nil {
				return nil, err
			}
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			forced := session.SetForcedOutboundTagToContext(dialCtx, "proxy")
			conn, err := core.Dial(forced, instance, dest)
			if err == nil {
				context.AfterFunc(ctx, func() { _ = conn.Close() })
			}
			return conn, err
		},
	}
	defer tr.CloseIdleConnections()
	client := http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", errors.New("invalid speed endpoint")
	}
	req.Header.Set("Accept-Encoding", "identity")
	req.Header.Set("Cache-Control", "no-cache")
	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return "", errors.New("VPN download failed")
	}
	defer resp.Body.Close()
	first := time.Now()
	if resp.StatusCode != http.StatusOK || resp.Header.Get("X-Blink-Speed") != "v1" || resp.Header.Get("Content-Encoding") != "" || (resp.ContentLength != -1 && resp.ContentLength != speedBytes) {
		return "", errors.New("speed response rejected")
	}
	n, err := io.Copy(io.Discard, io.LimitReader(resp.Body, speedBytes+1))
	elapsed := time.Since(first)
	if err != nil || n != speedBytes || elapsed <= 0 || ctx.Err() != nil || e.cascade != nil && e.cascade.connected() != route {
		return "", errors.New("speed measurement interrupted")
	}
	data, err := json.Marshal(map[string]any{"kind": "speed", "bytes": n, "mbps": float64(n) * 8 / elapsed.Seconds() / 1e6, "responseMs": first.Sub(start).Milliseconds(), "totalMs": time.Since(start).Milliseconds(), "checkedAt": time.Now().Unix(), "transport": e.ActiveTransport()})
	return string(data), err
}
