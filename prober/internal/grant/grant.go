// Package grant verifies scope grants: short-lived Ed25519-signed statements of
// what a scan may do. The prober holds only the public key, so it can check a
// grant but never create one.
package grant

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/aegis-asm/aegis/prober/internal/scope"
)

const prefix = "aegis1"

// MaxLifetime caps how long any grant can be valid, whatever its issuer claims.
const MaxLifetime = 30 * time.Minute

const (
	OpVerify  = "verify"  // fetch the ownership challenge, nothing else
	OpResolve = "resolve" // DNS lookups
	OpProbe   = "probe"   // DNS, TLS handshake and HTTP GET
	OpInspect = "inspect" // after a probe, GET the compiled-in path allowlist
	OpPorts   = "ports"   // after a probe, check the compiled-in non-80/443 TCP port allowlist
	OpCrawl   = "crawl"   // after a probe, bounded same-origin GET crawl for passive DAST signals
)

type Grant struct {
	Version    int      `json:"v"`
	ID         string   `json:"gid"`
	ScanID     string   `json:"scan"`
	OrgID      string   `json:"org"`
	Root       string   `json:"root"`
	Subdomains bool     `json:"sub"`
	Exclude    []string `json:"exclude"`
	Ops        []string `json:"ops"`
	RPS        float64  `json:"rps"`
	Budget     int      `json:"budget"`
	IssuedAt   int64    `json:"iat"`
	ExpiresAt  int64    `json:"exp"`
}

var (
	ErrMalformed = errors.New("grant is malformed")
	ErrSignature = errors.New("grant signature is invalid")
	ErrExpired   = errors.New("grant is expired or not yet valid")
)

// Verify checks the signature before looking at any claim.
func Verify(token string, key ed25519.PublicKey, now time.Time) (*Grant, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 || parts[0] != prefix || len(token) > 32<<10 {
		return nil, ErrMalformed
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, ErrMalformed
	}
	if !ed25519.Verify(key, []byte(parts[0]+"."+parts[1]), sig) {
		return nil, ErrSignature
	}
	body, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, ErrMalformed
	}
	var g Grant
	if err := json.Unmarshal(body, &g); err != nil {
		return nil, ErrMalformed
	}
	if g.Version != 1 || g.ID == "" || !scope.ValidHostname(g.Root) || g.RPS <= 0 || g.Budget <= 0 || len(g.Ops) == 0 {
		return nil, ErrMalformed
	}
	iat, exp := time.Unix(g.IssuedAt, 0), time.Unix(g.ExpiresAt, 0)
	if now.Before(iat.Add(-30*time.Second)) || !now.Before(exp) || exp.Sub(iat) > MaxLifetime {
		return nil, ErrExpired
	}
	return &g, nil
}

func (g *Grant) Permits(op string) bool { return slices.Contains(g.Ops, op) }

func (g *Grant) Scope() scope.Scope {
	return scope.Scope{Root: g.Root, Subdomains: g.Subdomains, Exclude: g.Exclude}
}
