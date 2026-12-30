package app

import (
	"os"
	"strings"
	"testing"
	"time"
)

func TestPanelCascadeContract(t *testing.T) {
	now := time.Unix(1800000000, 0)
	for _, v := range []string{"legacy", "v1", "v2"} {
		raw, e := os.ReadFile("../../native/mobile/testdata/cascade-" + v + ".json")
		if e != nil {
			t.Fatal(e)
		}
		result, e := Import(string(raw), now)
		if e != nil || len(result.Profiles) < 2 {
			t.Fatal(v, e)
		}
		if v == "legacy" {
			continue
		}
		if len(result.Profiles) != 3 || result.Profiles[2].Kind != "cascade" {
			t.Fatal("missing cascade", v)
		}
		raw = []byte(strings.ReplaceAll(string(raw), "blink.cascade."+v, "blink.cascade.v99"))
		if _, e = Import(string(raw), now); e == nil {
			t.Fatal("partial managed import")
		}
	}
}

func TestOverrideSurvivesRefresh(t *testing.T) {
	raw, e := os.ReadFile("../../native/mobile/testdata/cascade-v2.json")
	if e != nil {
		t.Fatal(e)
	}
	result, e := Import(string(raw), time.Unix(1800000000, 0))
	if e != nil {
		t.Fatal(e)
	}
	store := Store{Routing: RoutingOverride{Mode: "selected", Include: "example.org", Exclude: "private.example.org"}}
	for range 2 {
		if err := store.Merge(result, "https://subscription.invalid"); err != nil {
			t.Fatal(err)
		}
		p, err := store.EffectiveProfile(store.Profiles[2])
		if err != nil || p.Routing == nil || p.Routing.Mode != "selected" || len(p.Routing.ExcludeDomains) != 1 || store.Profiles[2].Routing != nil {
			t.Fatal("local overrides lost or persisted as server policy", err)
		}
	}
}

func TestManualAndAutomaticTransports(t *testing.T) {
	raw, e := os.ReadFile("../../native/mobile/testdata/cascade-transports.json")
	if e != nil {
		t.Fatal(e)
	}
	now := time.Unix(1800000000, 0)
	result, e := Import(string(raw), now)
	if e != nil || len(result.Profiles) != 8 {
		t.Fatal("expected two base profiles plus six transports", e)
	}
	for i, p := range result.Profiles[2:] {
		if p.Kind != "cascade" || !strings.Contains(p.Name, []string{"Авто", "direct", "vk_turn", "rtc", "wbstream", "telemost"}[i]) {
			t.Fatal("unexpected transport choice", i, p.Name)
		}
	}
}
