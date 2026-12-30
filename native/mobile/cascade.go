// SPDX-License-Identifier: GPL-3.0-only
package mobile

import (
	"context"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
)

const cascadeSchema = "blink.cascade.v1"
const cascadeSchemaV2 = "blink.cascade.v2"
const cascadeCapabilities = "v1,v2,direct,vk_turn,vk_turn_wg,vk_video,rtc,yandex_disk,wbstream,telemost"

var channelIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,47}$`)
var conferenceURL = map[string]*regexp.Regexp{
	"telemost": regexp.MustCompile(`^https://telemost\.yandex\.ru/j/[0-9]{6,32}$`),
	"wbstream": regexp.MustCompile(`^https://stream\.wb\.ru/room/[A-Za-z0-9_-]{1,128}$`),
}

func isCascade(schema string) bool { return schema == cascadeSchema || schema == cascadeSchemaV2 }

type cascadeProfile struct {
	ExpiresAt int64         `json:"expires_at,omitempty"`
	Schema    string        `json:"schema"`
	Name      string        `json:"name"`
	ProbeURL  string        `json:"probe_url"`
	DNS       string        `json:"bootstrap_dns,omitempty"`
	Steps     []cascadeStep `json:"steps"`
}

type cascadeStep struct {
	ChannelID string          `json:"channel_id,omitempty"`
	NodeID    string          `json:"node_id,omitempty"`
	Type      string          `json:"type"`
	Source    json.RawMessage `json:"source,omitempty"`
	Profile   json.RawMessage `json:"profile,omitempty"`
	RoomURL   string          `json:"room_url,omitempty"`
	Key       string          `json:"key,omitempty"`
	Transport string          `json:"transport,omitempty"`
}

func (s cascadeStep) proxySource() string {
	if len(s.Source) == 0 || s.Source[0] != '"' {
		return string(s.Source)
	}
	var source string
	_ = json.Unmarshal(s.Source, &source)
	return source
}

func profileSchema(source string) string {
	var header struct {
		Schema string `json:"schema"`
	}
	_ = json.Unmarshal([]byte(source), &header)
	return header.Schema
}

func cascadeHTTPS(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && len(raw) <= 2048 && u.Scheme == "https" && u.Hostname() != "" &&
		u.User == nil && u.RawQuery == "" && !u.ForceQuery && u.Fragment == ""
}

func parseCascade(raw string) (cascadeProfile, error) {
	var c cascadeProfile
	decoder := json.NewDecoder(strings.NewReader(raw))
	decoder.DisallowUnknownFields()
	if len(raw) > 1048576 || !uniqueProfileJSON([]byte(raw)) || decoder.Decode(&c) != nil ||
		!isCascade(c.Schema) || !cascadeHTTPS(c.ProbeURL) || len(c.Steps) < 1 || len(c.Steps) > 5 {
		return c, errors.New("invalid Blink cascade")
	}
	if c.DNS == "" {
		c.DNS = "1.1.1.1"
	}
	if net.ParseIP(c.DNS) == nil {
		return c, errors.New("cascade bootstrap DNS must be an IP address")
	}
	v2 := c.Schema == cascadeSchemaV2
	if v2 {
		if c.ExpiresAt <= time.Now().Unix() || c.ExpiresAt > 253402300799 {
			return c, errors.New("cascade has expired or has an invalid lifetime")
		}
	} else {
		// v1 must reject even empty v2-only fields (including explicit null).
		var legacy struct {
			Steps []map[string]json.RawMessage `json:"steps"`
		}
		var header map[string]json.RawMessage
		_ = json.Unmarshal([]byte(raw), &header)
		_ = json.Unmarshal([]byte(raw), &legacy)
		for key := range header {
			switch key {
			case "steps", "schema", "name", "probe_url", "bootstrap_dns":
			default:
				return c, errors.New("unknown v1 cascade field")
			}
		}
		for _, fields := range legacy.Steps {
			for key := range fields {
				switch key {
				case "type", "source", "profile", "room_url", "key", "transport":
				default:
					return c, errors.New("unknown v1 step field")
				}
			}
		}
	}
	budget := 0
	for _, s := range c.Steps {
		budget += 22
		if s.Type == "yandex_disk" {
			budget += 8
		}
	}
	if budget > 120 {
		return c, errors.New("cascade attempts exceed the connection budget")
	}
	seen := make(map[string]bool, len(c.Steps))
	for _, step := range c.Steps {
		id := step.Type
		if v2 {
			if !channelIDPattern.MatchString(step.ChannelID) || !channelIDPattern.MatchString(step.NodeID) {
				return c, errors.New("invalid cascade channel or node")
			}
			id = step.ChannelID
		}
		if seen[id] {
			return c, errors.New("duplicate cascade transport")
		}
		seen[id] = true
		switch step.Type {
		case "direct", "yandex_disk":
			if len(step.Profile) != 0 || step.RoomURL != "" || step.Key != "" || step.Transport != "" || isCascade(profileSchema(strings.TrimPrefix(strings.TrimSpace(step.proxySource()), "\ufeff"))) {
				return c, errors.New("invalid cascade proxy step")
			}
			if err := validateCascadeProxy(step); err != nil {
				return c, err
			}
		case "vk_turn":
			var p VKProfile
			if len(step.Source) != 0 || step.RoomURL != "" || step.Key != "" || step.Transport != "" ||
				decodeVKStep(step.Profile, c.DNS, &p) != nil || !validUUID(p.UUID) ||
				p.ExpiresAt < 1 || p.ExpiresAt > 253402300799 || p.Mode == "direct" || !validCascadeVK(p, v2) {
				return c, errors.New("invalid cascade VK TURN step")
			}
		case "vk_video", "rtc", "wbstream", "telemost":
			if pattern := conferenceURL[step.Type]; pattern != nil && (!v2 || !pattern.MatchString(step.RoomURL)) {
				return c, errors.New("invalid conference room")
			}
			key, err := hex.DecodeString(step.Key)
			if len(step.Source) != 0 || len(step.Profile) != 0 || err != nil || len(key) != 32 || !cascadeHTTPS(step.RoomURL) {
				return c, errors.New("invalid cascade WebRTC step")
			}
			if step.Transport != "" && step.Transport != "vp8channel" &&
				(step.Type == "vk_video" || step.Transport != "datachannel") {
				return c, errors.New("unsupported WebRTC transport")
			}
			if step.Type == "vk_video" {
				u, _ := url.Parse(step.RoomURL)
				host := strings.ToLower(u.Host)
				if (host != "vk.com" && host != "www.vk.com" && host != "vk.ru" && host != "www.vk.ru") ||
					!strings.HasPrefix(u.Path, "/call/join/") || u.Path == "/call/join/" {
					return c, errors.New("invalid VK video call URL")
				}
			}
		default:
			return c, errors.New("unknown cascade transport")
		}
	}
	return c, nil
}

func validCascadeVK(p VKProfile, v2 bool) bool {
	if p.Backend == "wireguard" {
		if !v2 || (p.Protocol != "srtp" && p.Protocol != "dtls" && p.Protocol != "wrap") {
			return false
		}
		_, err := vkWireGuardConfig(p.WireGuard, "127.0.0.1:1")
		return err == nil
	}
	return (p.Backend == "" || p.Backend == "vless") && (p.Protocol == "" || p.Protocol == "kcp") && p.WireGuard == ""
}

func decodeVKStep(raw []byte, dns string, p *VKProfile) error {
	d := json.NewDecoder(strings.NewReader(string(raw)))
	d.DisallowUnknownFields()
	if err := d.Decode(p); err != nil {
		return err
	}
	// Older panels sent the bootstrap DNS only at cascade level.
	if p.DNSServer == "" {
		p.DNSServer = dns
	}
	if net.ParseIP(p.DNSServer) == nil {
		return errors.New("invalid VK TURN bootstrap DNS")
	}
	return nil
}

func validateCascadeProxy(step cascadeStep) error {
	source := strings.TrimSpace(step.proxySource())
	if strings.HasPrefix(source, "{") && profileSchema(source) != "" {
		return errors.New("nested profile not allowed")
	}
	p, err := importProfile(source)
	if err != nil || (p.Kind != "xray" && p.Kind != "xray-json") {
		return errors.New("cascade requires an Xray proxy profile")
	}
	if p.Kind == "xray" && step.Type == "direct" {
		return nil
	}
	raw, _, err := prepareXrayJSON(p.Source)
	if err != nil {
		return errors.New("invalid Xray configuration in cascade")
	}
	var config struct {
		Outbounds []struct {
			Tag      string `json:"tag"`
			Protocol string `json:"protocol"`
			Stream   struct {
				Network string `json:"network"`
				Method  string `json:"method"`
				Drive   struct {
					Service  string `json:"service"`
					Template struct {
						Put struct {
							URL string `json:"url"`
						} `json:"put"`
					} `json:"template"`
				} `json:"xdriveSettings"`
			} `json:"streamSettings"`
		} `json:"outbounds"`
	}
	if json.Unmarshal(raw, &config) != nil || len(config.Outbounds) != 1 {
		return errors.New("cascade requires one Xray outbound per step")
	}
	o := config.Outbounds[0]
	if o.Tag != "proxy" || o.Protocol == "freedom" || o.Protocol == "blackhole" {
		return errors.New("cascade requires a VPN outbound tagged proxy")
	}
	network := o.Stream.Network
	if o.Stream.Method != "" {
		network = o.Stream.Method
	}
	isXDrive := strings.EqualFold(network, "xdrive")
	if step.Type == "yandex_disk" {
		if !isXDrive || o.Stream.Drive.Service != "template" ||
			!strings.HasPrefix(o.Stream.Drive.Template.Put.URL, "https://cloud-api.yandex.net/v1/disk/resources/upload?") {
			return errors.New("cascade Disk step requires a Yandex Disk XDrive profile")
		}
	} else if isXDrive {
		return errors.New("use the Disk cascade step with XDrive")
	}
	return nil
}

// All public engine starts share this gate. A cascade reserves it until its last
// child has closed, including the time between attempts.
var engineStart struct {
	sync.Mutex
	cascade bool
}

func startExclusive(start func() (*Engine, error)) (*Engine, error) {
	engineStart.Lock()
	defer engineStart.Unlock()
	if engineStart.cascade {
		return nil, errors.New("cascade already running")
	}
	return start()
}

type cascadeEngine struct {
	mu      sync.Mutex
	current *Engine
	ready   bool
	kind    string
	attempt string
	cancel  context.CancelFunc
	done    chan struct{}
}

func startCascade(p ImportedProfile, policy *RoutingPolicy, sink PacketWriter, protector Protector) (*Engine, error) {
	profile, err := parseCascade(p.Source)
	if err != nil || sink == nil || protector == nil {
		return nil, errors.New("invalid cascade start")
	}
	lifecycle.Lock()
	busy := active != nil
	lifecycle.Unlock()
	if busy {
		return nil, errors.New("engine already running")
	}
	ctx, cancel := context.WithCancel(context.Background())
	c := &cascadeEngine{cancel: cancel, done: make(chan struct{})}
	engineStart.cascade = true
	go c.run(ctx, profile, policy, sink, protector)
	return &Engine{cascade: c}, nil
}

type cascadeStarter func(context.Context, context.Context, string, cascadeStep, *RoutingPolicy, PacketWriter, Protector) (*Engine, func(), error)

func (c *cascadeEngine) run(ctx context.Context, p cascadeProfile, policy *RoutingPolicy, sink PacketWriter, protector Protector) {
	defer func() {
		engineStart.Lock()
		engineStart.cascade = false
		engineStart.Unlock()
		close(c.done)
	}()
	c.selectChannel(ctx, p, policy, sink, protector, startCascadeStep, waitCascadeRoute, monitorCascadeRoute)
}

// selectChannel owns every attempt, including cleanup. A ready session does
// not consume the next recovery window. An attempt can never reset its budget.
func (c *cascadeEngine) selectChannel(ctx context.Context, p cascadeProfile, policy *RoutingPolicy, sink PacketWriter, protector Protector, start cascadeStarter, wait func(context.Context, *Engine, string) bool, monitor func(context.Context, *Engine, string)) {
	deadline := time.Now().Add(135 * time.Second)
	if p.ExpiresAt > 0 {
		expiring, cancel := context.WithDeadline(ctx, time.Unix(p.ExpiresAt, 0))
		defer cancel()
		ctx = expiring
	}
	for index, step := range p.Steps {
		c.mu.Lock()
		c.attempt = fmt.Sprintf("%d/%d · %s", index+1, len(p.Steps), step.Type)
		if step.ChannelID != "" {
			c.attempt += " · " + step.ChannelID + " @ " + step.NodeID
		}
		c.mu.Unlock()
		if ctx.Err() != nil {
			break
		}
		budget := 22 * time.Second
		if step.Type == "yandex_disk" {
			budget = 30 * time.Second
		}
		if !time.Now().Before(deadline) {
			return
		}
		attempt, cancel := context.WithDeadline(ctx, minTime(deadline, time.Now().Add(budget)))
		engine, cleanup, err := start(ctx, attempt, p.DNS, step, policy, sink, protector)
		if err == nil {
			c.mu.Lock()
			c.current = engine
			c.mu.Unlock()
			if wait(attempt, engine, p.ProbeURL) && attempt.Err() == nil {
				c.mu.Lock()
				c.ready, c.kind = true, step.Type
				c.mu.Unlock()
				cancel()
				monitor(ctx, engine, p.ProbeURL)
				deadline = time.Now().Add(135 * time.Second)
			}
			c.mu.Lock()
			c.ready, c.current, c.kind = false, nil, ""
			c.mu.Unlock()
			engine.Stop()
		}
		cancel()
		if cleanup != nil {
			cleanup()
		}
	}
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

func startCascadeStep(ctx, attempt context.Context, dns string, step cascadeStep, policy *RoutingPolicy, sink PacketWriter, protector Protector) (*Engine, func(), error) {
	switch step.Type {
	case "vk_turn":
		var p VKProfile
		if err := decodeVKStep(step.Profile, dns, &p); err != nil {
			return nil, nil, errors.New("invalid cascade VK profile")
		}
		p.Routing = policy
		p.ManualCaptcha = false
		raw, _ := json.Marshal(p)
		e, err := startVKEngine(string(raw), sink, protector, true)
		return e, nil, err
	case "vk_video", "rtc", "wbstream", "telemost":
		return startCascadeRTC(ctx, attempt, dns, step, policy, sink, protector)
	default:
		p, err := ImportProfile(step.proxySource())
		if err != nil {
			return nil, nil, err
		}
		e, err := startProfileWithResolver(p, policy, sink, protector, cascadeResolver(attempt, dns, protector))
		return e, nil, err
	}
}

func cascadeResolver(ctx context.Context, dns string, protector Protector) func(string) (string, error) {
	dialer := net.Dialer{
		Timeout: 5 * time.Second,
		Control: func(_, _ string, conn syscall.RawConn) error {
			var protected bool
			if err := conn.Control(func(fd uintptr) { protected = protector.Protect(int64(fd)) }); err != nil {
				return err
			}
			if !protected {
				return errors.New("cascade DNS socket protection failed")
			}
			return nil
		},
	}
	resolver := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "tcp", net.JoinHostPort(dns, "53"))
		},
	}
	return func(host string) (string, error) {
		if net.ParseIP(host) != nil {
			return host, nil
		}
		lookup, cancel := context.WithTimeout(ctx, 6*time.Second)
		defer cancel()
		addresses, err := resolver.LookupIPAddr(lookup, host)
		if err != nil || len(addresses) == 0 {
			return "", errors.New("cascade endpoint DNS lookup failed")
		}
		for _, address := range addresses {
			if address.IP.To4() != nil {
				return address.IP.String(), nil
			}
		}
		return addresses[0].IP.String(), nil
	}
}

// ChannelStatus returns bounded identifiers and an attempt counter, never endpoint data.
func (e *Engine) ChannelStatus() string {
	if e.cascade == nil {
		return ""
	}
	e.cascade.mu.Lock()
	defer e.cascade.mu.Unlock()
	return e.cascade.attempt
}

// ActiveTransport returns a fixed transport identifier without profile data.
func (e *Engine) ActiveTransport() string {
	if e.cascade == nil {
		return ""
	}
	e.cascade.mu.Lock()
	defer e.cascade.mu.Unlock()
	return e.cascade.kind
}

func (c *cascadeEngine) status() string {
	select {
	case <-c.done:
		return "stopped"
	default:
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.ready {
		return "running"
	}
	return "connecting"
}

func (c *cascadeEngine) connected() *Engine {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.ready {
		return c.current
	}
	return nil
}

func waitCascadeRoute(ctx context.Context, e *Engine, target string) bool {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for ctx.Err() == nil {
		switch e.Status() {
		case "stopped", "captcha_required":
			return false
		case "running", "ready":
			if probeCascadeRoute(ctx, e, target) == nil && ctx.Err() == nil {
				return true
			}
		}
		select {
		case <-ctx.Done():
		case <-ticker.C:
		}
	}
	return false
}

func monitorCascadeRoute(ctx context.Context, e *Engine, target string) {
	monitorChannel(ctx, e.Status, func() bool { return probeCascadeRoute(ctx, e, target) == nil })
}

func monitorChannel(ctx context.Context, status func() string, probe func() bool) {
	ticker := time.NewTicker(25 * time.Second)
	defer ticker.Stop()
	failures := 0
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if status() == "stopped" {
				return
			}
			if probe() {
				failures = 0
			} else {
				failures++
				if failures >= 3 {
					return
				}
			}
		}
	}
}

func probeCascadeRoute(ctx context.Context, e *Engine, target string) error {
	if e.instance == nil {
		return errors.New("missing cascade proxy")
	}
	ctx, cancel := context.WithTimeout(ctx, 7*time.Second)
	defer cancel()
	tr := &http.Transport{
		DisableKeepAlives: true,
		TLSClientConfig:   &tls.Config{MinVersion: tls.VersionTLS12},
		DialContext: func(ctx context.Context, _, address string) (net.Conn, error) {
			dest, err := xnet.ParseDestination("tcp:" + address)
			if err != nil {
				return nil, err
			}
			dialCtx := session.SetForcedOutboundTagToContext(ctx, "proxy")
			conn, err := core.Dial(dialCtx, e.instance, dest)
			if err == nil {
				context.AfterFunc(ctx, func() { _ = conn.Close() })
			}
			return conn, err
		},
	}
	client := http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return err
	}
	res, err := client.Do(req)
	if err != nil {
		return err
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusNoContent {
		return errors.New("cascade endpoint did not return HTTP 204")
	}
	return nil
}
