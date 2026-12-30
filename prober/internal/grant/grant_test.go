package grant

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func sign(t *testing.T, priv ed25519.PrivateKey, g Grant) string {
	t.Helper()
	b, err := json.Marshal(g)
	if err != nil {
		t.Fatal(err)
	}
	m := prefix + "." + base64.RawURLEncoding.EncodeToString(b)
	return m + "." + base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv, []byte(m)))
}

func TestVerify(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	_, other, _ := ed25519.GenerateKey(nil)
	now := time.Unix(1_800_000_000, 0)
	base := Grant{Version: 1, ID: "g", Root: "example.com", Subdomains: true, Ops: []string{OpProbe}, RPS: 2, Budget: 10,
		IssuedAt: now.Unix(), ExpiresAt: now.Add(10 * time.Minute).Unix()}
	with := func(f func(*Grant)) Grant { g := base; f(&g); return g }

	good := sign(t, priv, base)
	p := strings.Split(good, ".")
	// Widen the root while keeping the old signature.
	forged := p[0] + "." + strings.Split(sign(t, other, with(func(g *Grant) { g.Root = "victim.net" })), ".")[1] + "." + p[2]

	cases := []struct {
		name, token string
		want        error
	}{
		{"valid", good, nil},
		{"wrong key", sign(t, other, base), ErrSignature},
		{"payload swapped", forged, ErrSignature},
		{"expired", sign(t, priv, with(func(g *Grant) { g.IssuedAt -= 1200; g.ExpiresAt = now.Unix() })), ErrExpired},
		{"future", sign(t, priv, with(func(g *Grant) { g.IssuedAt += 600 })), ErrExpired},
		{"lifetime too long", sign(t, priv, with(func(g *Grant) { g.ExpiresAt = now.Add(24 * time.Hour).Unix() })), ErrExpired},
		{"bare tld", sign(t, priv, with(func(g *Grant) { g.Root = "com" })), ErrMalformed},
		{"no budget", sign(t, priv, with(func(g *Grant) { g.Budget = 0 })), ErrMalformed},
		{"garbage", "aegis1.x", ErrMalformed},
		{"empty", "", ErrMalformed},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			g, err := Verify(c.token, pub, now)
			if !errors.Is(err, c.want) {
				t.Fatalf("got %v, want %v", err, c.want)
			}
			if (g == nil) != (c.want != nil) {
				t.Fatal("grant returned alongside an error, or missing on success")
			}
		})
	}
}
