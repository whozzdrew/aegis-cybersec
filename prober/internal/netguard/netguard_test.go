package netguard

import (
	"net/netip"
	"testing"
)

func TestPermits(t *testing.T) {
	g, _ := New("")
	for addr, want := range map[string]bool{
		"8.8.8.8": true, "2606:4700::1111": true,
		"127.0.0.1": false, "10.1.2.3": false, "172.31.0.1": false, "192.168.1.1": false,
		"169.254.169.254": false, "100.100.100.200": false, "0.0.0.0": false, "224.0.0.1": false,
		"::1": false, "fe80::1": false, "fd00:ec2::254": false,
		"::ffff:127.0.0.1": false, "::ffff:169.254.169.254": false, "64:ff9b::a00:1": false, "2002:7f00:1::": false,
	} {
		if got := g.Permits(netip.MustParseAddr(addr)); got != want {
			t.Errorf("Permits(%s) = %v, want %v", addr, got, want)
		}
	}
	lab, err := New("127.0.0.0/8")
	if err != nil || !lab.Permits(netip.MustParseAddr("127.0.0.2")) || lab.Permits(netip.MustParseAddr("10.0.0.1")) {
		t.Error("lab exception should open exactly the listed range")
	}
	if _, err := New("nonsense"); err == nil {
		t.Error("bad CIDR accepted")
	}
}
