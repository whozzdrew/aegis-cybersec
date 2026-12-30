package netguard

import (
	"encoding/json"
	"net/netip"
	"os"
	"testing"
)

func TestSharedVectors(t *testing.T) {
	raw, err := os.ReadFile("../../../spec/address-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var vs []struct {
		Address string
		Allowed bool
	}
	if err := json.Unmarshal(raw, &vs); err != nil || len(vs) < 30 {
		t.Fatalf("%d vectors loaded, %v", len(vs), err)
	}
	g, _ := New("")
	for _, v := range vs {
		if got := g.Permits(netip.MustParseAddr(v.Address)); got != v.Allowed {
			t.Errorf("Permits(%s) = %v, want %v", v.Address, got, v.Allowed)
		}
	}
}
