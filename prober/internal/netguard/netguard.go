// Package netguard keeps the prober off networks it has no business touching.
// A public hostname can resolve to 169.254.169.254 or 10.0.0.5; checking the
// address actually dialled is what stops that (and DNS rebinding with it).
package netguard

import (
	"fmt"
	"net/netip"
	"strings"
)

// Keep in step with apps/server/src/outbound.ts; both run spec/address-vectors.json.
var blocked = mustPrefixes(
	"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
	"192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15",
	"198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
	"::/96", "64:ff9b::/96", "64:ff9b:1::/48", "100::/64", "2001::/23", "2001:db8::/32", "2002::/16",
	"fc00::/7", "fe80::/10", "fec0::/10", "ff00::/8",
)

func mustPrefixes(ss ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(ss))
	for i, s := range ss {
		out[i] = netip.MustParsePrefix(s)
	}
	return out
}

// Guard holds explicit exceptions, used only by the local lab.
type Guard struct{ allow []netip.Prefix }

func New(allowCIDRs string) (*Guard, error) {
	g := &Guard{}
	for _, s := range strings.Split(allowCIDRs, ",") {
		if s = strings.TrimSpace(s); s == "" {
			continue
		}
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return nil, fmt.Errorf("invalid allowed CIDR %q: %w", s, err)
		}
		g.allow = append(g.allow, p)
	}
	return g, nil
}

// Permits reports whether addr may be dialled.
func (g *Guard) Permits(addr netip.Addr) bool {
	addr = addr.Unmap().WithZone("")
	if !addr.IsValid() {
		return false
	}
	for _, p := range g.allow {
		if p.Contains(addr) {
			return true
		}
	}
	for _, p := range blocked {
		if p.Contains(addr) {
			return false
		}
	}
	return true
}

// HasExceptions reports whether the guard has been relaxed for a lab.
func (g *Guard) HasExceptions() bool { return len(g.allow) > 0 }
