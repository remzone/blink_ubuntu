// SPDX-License-Identifier: GPL-3.0-only
package mobile

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

func TestManagedCascadeImports(t *testing.T) {
	for _, version := range []string{"legacy", "v1", "v2", "transports"} {
		t.Run(version, func(t *testing.T) {
			raw, err := os.ReadFile("testdata/cascade-" + version + ".json")
			if err != nil {
				t.Fatal(err)
			}
			var doc struct {
				VPN []string `json:"vpn_profiles"`
			}
			if json.Unmarshal(raw, &doc) != nil || len(doc.VPN) == 0 {
				t.Fatal("empty fixture")
			}
			if version == "transports" && len(doc.VPN) != 7 {
				t.Fatal("expected base VPN, one automatic and five fixed channels")
			}
			for index, src := range doc.VPN {
				result, err := ImportProfiles(src)
				if err != nil {
					t.Fatal(err)
				}
				var parsed struct {
					Profiles []ImportedProfile `json:"profiles"`
					Rejected []json.RawMessage `json:"rejected"`
				}
				if json.Unmarshal([]byte(result), &parsed) != nil || len(parsed.Profiles) != 1 || len(parsed.Rejected) != 0 {
					t.Fatal("invalid import")
				}
				if version != "legacy" && strings.HasPrefix(src, "{") && parsed.Profiles[0].Kind != "cascade" {
					t.Fatal("lost cascade")
				}
				if version == "transports" && index > 0 {
					c, err := parseCascade(parsed.Profiles[0].Source)
					if err != nil {
						t.Fatal(err)
					}
					if index == 1 && len(c.Steps) != 5 {
						t.Fatal("missing automatic route")
					}
					if index > 1 && (len(c.Steps) != 1 || c.Steps[0].Type != []string{"direct", "vk_turn", "rtc", "wbstream", "telemost"}[index-2]) {
						t.Fatal("manual route was not pinned")
					}
				}
			}
		})
	}
}
func TestCascadeRejectsInvalidSteps(t *testing.T) {
	source := `"vless://11111111-1111-4111-8111-111111111111@192.0.2.1:443?security=tls"`
	step := `{"type":"direct","channel_id":"one","node_id":"local","source":` + source + `}`
	doc := `{"schema":"blink.cascade.v2","expires_at":4102444800,"probe_url":"https://probe.test/","steps":[` + step + `]}`
	if _, e := parseCascade(doc); e != nil {
		t.Fatal(e)
	}
	for _, invalid := range []string{
		strings.Replace(doc, "4102444800", "1", 1), strings.Replace(doc, "one", "../node", 1),
		strings.Replace(doc, "direct", "unsupported", 1), strings.Replace(doc, step, step+","+step, 1),
		strings.Replace(doc, "https://", "http://", 1), strings.Replace(doc, "steps", "unknown", 1),
		strings.Replace(doc, source, doc, 1), strings.Replace(doc, "v2", "v1", 1),
		strings.Replace(doc, step, strings.TrimSuffix(strings.Repeat(step+",", 6), ","), 1),
	} {
		if _, e := ImportProfile(invalid); e == nil {
			t.Fatal("invalid cascade accepted")
		}
	}
	for _, provider := range []string{"wbstream", "telemost"} {
		room := "https://stream.wb.ru/room/fixture"
		if provider == "telemost" {
			room = "https://telemost.yandex.ru/j/123456789"
		}
		rtc := `{"type":"` + provider + `","channel_id":"one","node_id":"local","room_url":"` + room + `","key":"` + strings.Repeat("12", 32) + `"}`
		if _, e := ImportProfile(strings.Replace(doc, step, rtc, 1)); e != nil {
			t.Fatal(e)
		}
		if _, e := ImportProfile(strings.Replace(doc, step, strings.Replace(rtc, room, "https://untrusted.invalid/j/123456789", 1), 1)); e == nil {
			t.Fatal("wrong room authority")
		}
	}
}
func TestCascadeWaitCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := &Engine{cascade: &cascadeEngine{done: make(chan struct{})}}
		ctx, cancel := context.WithTimeout(context.Background(), 67*time.Second)
		defer cancel()
		start := time.Now()
		if waitCascadeRoute(ctx, e, "https://invalid.test") || time.Since(start) != 67*time.Second {
			t.Fatal("connecting treated as ready")
		}
		if e.ActiveTransport() != "" || e.cascade.connected() != nil {
			t.Fatal("unverified transport exposed")
		}
	})
}
func TestSelectedRoutingExclusionsBeforeLists(t *testing.T) {
	cfg, _, err := splitConfig([]byte(`{"outbounds":[{"tag":"proxy","protocol":"vless"}]}`), &RoutingPolicy{ExcludeDomains: []string{"private.example.org"}, Domains: []string{"example.org"}, ExcludeIPs: []string{"192.0.2.3/32"}, IPs: []string{"192.0.2.0/24"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, pair := range [][2]string{{"private.example.org", "domain:example.org"}, {"192.0.2.3/32", "192.0.2.0/24"}} {
		first, last := strings.Index(string(cfg), pair[0]), strings.Index(string(cfg), pair[1])
		if first < 0 || last <= first {
			t.Fatal("exclusion did not take priority")
		}
	}
}

func TestCascadeLateSuccessAndRecovery(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		for _, cancelEarly := range []bool{false, true} {
			ctx, cancel := context.WithCancel(context.Background())
			c := &cascadeEngine{done: make(chan struct{})}
			steps := []cascadeStep{{Type: "direct"}, {Type: "rtc"}, {Type: "vk_turn"}}
			attempts, cleaned := 0, 0
			start := func(_ context.Context, attempt context.Context, _ string, _ cascadeStep, _ *RoutingPolicy, _ PacketWriter, _ Protector) (*Engine, func(), error) {
				if attempts != cleaned {
					t.Fatal("child overlap")
				}
				attempts++
				return &Engine{}, func() { cleaned++ }, nil
			}
			begin := time.Now()
			c.selectChannel(ctx, cascadeProfile{Steps: steps}, nil, nil, nil, start, func(attempt context.Context, _ *Engine, _ string) bool {
				if cancelEarly {
					cancel()
				}
				if attempts < 3 {
					<-attempt.Done()
					return false
				}
				time.Sleep(3 * time.Second)
				return true
			}, func(ctx context.Context, _ *Engine, _ string) {
				if elapsed := time.Since(begin); elapsed != 47*time.Second || c.status() != "running" {
					t.Fatal(elapsed, c.status())
				}
				checks := 0
				monitorChannel(ctx, c.status, func() bool { checks++; return checks == 2 })
				if checks != 5 {
					t.Fatal("three consecutive failures required")
				}
			})
			cancel()
			if attempts != cleaned || c.connected() != nil || attempts != map[bool]int{true: 1, false: 3}[cancelEarly] {
				t.Fatal(attempts, cleaned)
			}
		}
	})
}

func TestCascadeTURNBootstrapDNS(t *testing.T) {
	for _, tc := range []struct{ raw, want string }{
		{`{}`, "127.0.0.1"},
		{`{"dnsServer":"9.9.9.9"}`, "9.9.9.9"},
		{`{"dnsServer":"not-an-ip"}`, ""},
	} {
		var p VKProfile
		err := decodeVKStep([]byte(tc.raw), "127.0.0.1", &p)
		if (err == nil) != (tc.want != "") || (err == nil && p.DNSServer != tc.want) {
			t.Fatal("wrong DNS selection")
		}
	}
	// Exercise the real native engine with a legacy step. No socket may leave this test.
	raw, _ := json.Marshal(VKProfile{UUID: "00000000-0000-4000-8000-000000000001", PeerHost: "203.0.113.10", PeerPort: 56000, VKCallURL: "https://vk.com/call/join/TEST_ONLY", Streams: 1, ExpiresAt: time.Now().Unix() + 60})
	ctx := t.Context()
	e, _, err := startCascadeStep(ctx, ctx, "127.0.0.1", cascadeStep{Type: "vk_turn", Profile: raw}, nil, &fakeSink{}, denyAllSockets{})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Stop()
	if e.Status() != "connecting" {
		t.Fatal("unverified VK step must remain connecting")
	}
}
