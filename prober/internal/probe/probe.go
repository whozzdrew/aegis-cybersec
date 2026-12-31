// Package probe performs the observations Aegis is built on. It is passive by
// design: DNS lookups, TLS handshakes and plain GET requests to two fixed
// paths. No payloads, no form submission, no port sweeps, no followed redirects.
package probe

import (
	"context"
	"crypto/x509"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/aegis-asm/aegis/prober/internal/dnsx"
	"github.com/aegis-asm/aegis/prober/internal/grant"
	"github.com/aegis-asm/aegis/prober/internal/limit"
	"github.com/aegis-asm/aegis/prober/internal/netguard"
)

type Engine struct {
	DNS       *dnsx.Client
	Guard     *netguard.Guard
	Targets   *limit.Limiter // connections to the monitored hosts
	Resolver  *limit.Limiter // queries to the configured resolver
	Roots     *x509.CertPool // nil means the system store
	PortMap   map[int]int    // lab only: 443 -> 18443
	UserAgent string
	Timeout   time.Duration
	Ledger    *Ledger
}

// Receipt records one network operation. Receipts are the product's answer to
// "what exactly did you send us?", so nothing may touch the network without one.
type Receipt struct {
	At      time.Time `json:"at"`
	Proto   string    `json:"proto"` // dns | tcp | tls | http
	Host    string    `json:"host"`
	Address string    `json:"address,omitempty"`
	Port    int       `json:"port,omitempty"`
	Detail  string    `json:"detail"`
	Outcome string    `json:"outcome"`
	Ms      int64     `json:"ms"`
}

// Session ties network activity to a verified grant.
type Session struct {
	e        *Engine
	g        *grant.Grant
	mu       sync.Mutex
	receipts []Receipt
}

var ErrScope = errors.New("hostname is outside the granted scope")

func (e *Engine) Session(g *grant.Grant) *Session { return &Session{e: e, g: g} }

func (s *Session) Receipts() []Receipt {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Receipt{}, s.receipts...)
}

func (s *Session) record(r Receipt, start time.Time) {
	r.At = start.UTC()
	r.Ms = time.Since(start).Milliseconds()
	s.mu.Lock()
	s.receipts = append(s.receipts, r)
	s.mu.Unlock()
	if s.e.Ledger != nil {
		s.e.Ledger.add(s.g.ID, r)
	}
}

// acquire is the only way to reach the network, and it re-checks scope each time.
func (s *Session) acquire(ctx context.Context, host string, dns bool) error {
	if !s.g.Scope().Allows(host) {
		return ErrScope
	}
	exp := time.Unix(s.g.ExpiresAt, 0)
	if !time.Now().Before(exp) {
		return grant.ErrExpired
	}
	if dns {
		return s.e.Resolver.Acquire(ctx, "dns", 1e6, "dns:"+s.g.ID, s.g.Budget*4, exp)
	}
	return s.e.Targets.Acquire(ctx, s.g.Root, s.g.RPS, s.g.ID, s.g.Budget, exp)
}

func (s *Session) query(ctx context.Context, host string, t dnsx.Type) (*dnsx.Response, error) {
	if err := s.acquire(ctx, host, true); err != nil {
		return nil, err
	}
	return s.e.DNS.Query(ctx, host, t, func(x dnsx.Exchange) {
		r := Receipt{Proto: "dns", Host: host, Detail: t.String(), Outcome: x.Status}
		if x.Network == "tcp" {
			r.Detail += " over TCP"
		}
		if x.Err != nil {
			r.Outcome = classify(x.Err)
		}
		s.record(r, x.Start)
	})
}

// dial connects to an address that has already been resolved and approved.
func (s *Session) dial(ctx context.Context, host string, addr netip.Addr, port int) (net.Conn, error) {
	if !s.e.Guard.Permits(addr) {
		return nil, errors.New("address is not publicly routable")
	}
	real := port
	if m, ok := s.e.PortMap[port]; ok {
		real = m
	}
	d := net.Dialer{Timeout: s.e.Timeout}
	return d.DialContext(ctx, "tcp", net.JoinHostPort(addr.Unmap().String(), strconv.Itoa(real)))
}

// classify reduces errors to a fixed vocabulary. "refused" is conclusive (the
// port is closed); everything else means we could not find out.
func classify(err error) string {
	var ne net.Error
	switch {
	case err == nil:
		return "ok"
	case errors.Is(err, limit.ErrBudget):
		return "budget"
	case errors.Is(err, ErrScope):
		return "out_of_scope"
	case errors.Is(err, syscall.ECONNREFUSED):
		return "refused"
	case errors.Is(err, syscall.EHOSTUNREACH), errors.Is(err, syscall.ENETUNREACH):
		return "unreachable"
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &ne) && ne.Timeout():
		return "timeout"
	}
	return "error"
}

type DNSResult struct {
	Status    string              `json:"status"` // ok | nxdomain | error
	Addresses []string            `json:"addresses"`
	Blocked   []string            `json:"blockedAddresses"` // resolved, but never contacted
	Chain     []string            `json:"cnameChain"`
	Records   map[string][]string `json:"records"`
	// Failed lists record types whose lookup did not complete, so absence of a
	// record is never confused with failure to ask.
	Failed []string `json:"failedTypes"`
}

type Result struct {
	Hostname    string       `json:"hostname"`
	ObservedAt  time.Time    `json:"observedAt"`
	DNS         DNSResult    `json:"dns"`
	TLS         TLSResult    `json:"tls"`
	HTTP        HTTPResult   `json:"http"`
	HTTPS       HTTPResult   `json:"https"`
	SecurityTxt *SecurityTxt `json:"securityTxt"`
	// Active is present only when the grant permitted OpInspect and the host was
	// reachable; nil otherwise, which the TypeScript side reads as "not run".
	Active   *ActiveResult `json:"active,omitempty"`
	// Ports is present only when the grant permitted OpPorts and the host resolved
	// to a public address; nil otherwise.
	Ports    []PortResult  `json:"ports,omitempty"`
	// Crawl is present only when the grant permitted OpCrawl and the host served HTTP(S).
	Crawl    *CrawlResult  `json:"crawl,omitempty"`
	Receipts []Receipt     `json:"receipts"`
}

// Resolve performs the DNS part for one name.
func (s *Session) Resolve(ctx context.Context, host string, full bool) DNSResult {
	res := DNSResult{Status: "ok", Addresses: []string{}, Blocked: []string{}, Chain: []string{}, Records: map[string][]string{}, Failed: []string{}}
	types := []dnsx.Type{dnsx.A, dnsx.AAAA}
	if full {
		types = append(types, dnsx.NS, dnsx.MX, dnsx.TXT, dnsx.CAA)
	}
	// Only the address lookups say whether the name exists: broken servers answer
	// NXDOMAIN for types they do not know.
	answered, nx := 0, 0
	for _, t := range types {
		r, err := s.query(ctx, host, t)
		if err != nil || (r.RCode != 0 && r.RCode != 3) {
			res.Failed = append(res.Failed, t.String())
			continue
		}
		address := t == dnsx.A || t == dnsx.AAAA
		if address {
			answered++
			if r.RCode == 3 {
				nx++
			}
		}
		chain := address && len(res.Chain) == 0 // A and AAAA repeat the same one
		for _, rr := range r.Answers {
			switch {
			case rr.Type == dnsx.CNAME && chain:
				res.Chain = append(res.Chain, rr.Data)
			case rr.Type != t:
			case address:
				a, err := netip.ParseAddr(rr.Data)
				if err != nil {
					continue
				}
				if s.e.Guard.Permits(a) {
					res.Addresses = append(res.Addresses, rr.Data)
				} else {
					res.Blocked = append(res.Blocked, rr.Data)
				}
			case rr.Name == host: // records reached through a CNAME belong to someone else
				res.Records[t.String()] = append(res.Records[t.String()], rr.Data)
			}
		}
	}
	slices.Sort(res.Addresses)
	slices.Sort(res.Blocked)
	for _, v := range res.Records {
		slices.Sort(v)
	}
	if len(res.Addresses)+len(res.Blocked) == 0 {
		switch {
		case nx == 2:
			res.Status = "nxdomain"
		case nx == answered: // at least one lookup failed and none found the name
			res.Status = "error"
		}
	}
	return res
}

// preferred picks IPv4 when there is a choice, because every deployment can reach it.
func preferred(addresses []string) netip.Addr {
	for _, a := range addresses {
		if p := netip.MustParseAddr(a); p.Is4() {
			return p
		}
	}
	return netip.MustParseAddr(addresses[0])
}

// Probe observes one host.
func (s *Session) Probe(ctx context.Context, host string) (*Result, error) {
	if !s.g.Scope().Allows(host) {
		return nil, ErrScope
	}
	out := &Result{Hostname: host, ObservedAt: time.Now().UTC(), DNS: s.Resolve(ctx, host, true)}
	if host == s.g.Root && s.g.Subdomains {
		name := "_dmarc." + host
		if r, err := s.query(ctx, name, dnsx.TXT); err != nil || (r.RCode != 0 && r.RCode != 3) {
			out.DNS.Failed = append(out.DNS.Failed, "DMARC")
		} else {
			recs := []string{}
			for _, rr := range r.Answers {
				if rr.Type == dnsx.TXT && strings.HasPrefix(strings.ToLower(rr.Data), "v=dmarc1") {
					recs = append(recs, rr.Data)
				}
			}
			out.DNS.Records["DMARC"] = recs
		}
	}

	why := map[string]string{"nxdomain": "no_dns", "error": "dns_error"}[out.DNS.Status]
	if why == "" && len(out.DNS.Addresses) == 0 {
		why = "no_public_address"
	}
	if why != "" {
		out.TLS = TLSResult{Status: "skipped", Reason: why}
		out.HTTP = HTTPResult{Status: "skipped", Reason: why, Scheme: "http"}
		out.HTTPS = HTTPResult{Status: "skipped", Reason: why, Scheme: "https"}
	} else {
		addr := preferred(out.DNS.Addresses)
		var httpBody, httpsBody []byte
		out.HTTP, httpBody = s.http(ctx, host, addr, "http", "/")
		out.TLS = s.tls(ctx, host, addr)
		if out.TLS.Status == "ok" {
			out.HTTPS, httpsBody = s.http(ctx, host, addr, "https", "/")
			if out.HTTPS.Status == "ok" && host == s.g.Root {
				out.SecurityTxt = s.securityTxt(ctx, host, addr)
			}
		} else {
			out.HTTPS = HTTPResult{Status: out.TLS.Status, Reason: "tls_" + out.TLS.Status, Scheme: "https"}
		}
		// Active inspection runs only when granted, and only over a scheme the
		// host actually served: HTTPS by preference, HTTP when 443 is not usable.
		if s.g.Permits(grant.OpInspect) {
			switch {
			case out.HTTPS.Status == "ok":
				out.Active = s.activeInspect(ctx, host, addr, "https", httpsBody)
			case out.HTTP.Status == "ok":
				out.Active = s.activeInspect(ctx, host, addr, "http", httpBody)
			}
		}
		if s.g.Permits(grant.OpPorts) {
			out.Ports = s.probePorts(ctx, host, addr)
		}
		if s.g.Permits(grant.OpCrawl) {
			switch {
			case out.HTTPS.Status == "ok":
				out.Crawl = s.crawl(ctx, host, addr, "https", httpsBody)
			case out.HTTP.Status == "ok":
				out.Crawl = s.crawl(ctx, host, addr, "http", httpBody)
			}
		}
	}
	out.Receipts = s.Receipts()
	return out, nil
}

const (
	ChallengeLabel = "_aegis-challenge"
	ChallengePath  = "/.well-known/aegis-verification.txt"
	ChallengeValue = "aegis-verify="
)

type VerifyResult struct {
	// Outcome is found, missing (we looked, it is not there) or error (we could
	// not look). Only "missing" may count against an existing authorization.
	Outcome  string    `json:"outcome"`
	Detail   string    `json:"detail"`
	Receipts []Receipt `json:"receipts"`
}

// Verify looks for the ownership token at the one location the method defines.
func (s *Session) Verify(ctx context.Context, method, token string) VerifyResult {
	v := s.verify(ctx, method, ChallengeValue+token)
	v.Receipts = s.Receipts()
	return v
}

func (s *Session) verify(ctx context.Context, method, want string) VerifyResult {
	root := s.g.Root
	if method == "dns" {
		name := ChallengeLabel + "." + root
		r, err := s.query(ctx, name, dnsx.TXT)
		if err != nil || (r.RCode != 0 && r.RCode != 3) {
			return VerifyResult{Outcome: "error", Detail: "The resolver could not answer the TXT lookup for " + name + "."}
		}
		n := 0
		for _, rr := range r.Answers {
			// The record must live at the challenge name itself: a CNAME
			// inherited from a wildcard could be controlled by a third party.
			if rr.Type == dnsx.TXT && rr.Name == name {
				n++
				if strings.TrimSpace(rr.Data) == want {
					return VerifyResult{Outcome: "found", Detail: "TXT record matched at " + name + "."}
				}
			}
		}
		if n > 0 {
			return VerifyResult{Outcome: "missing", Detail: "A TXT record exists at " + name + ", but its value does not match."}
		}
		return VerifyResult{Outcome: "missing", Detail: "No TXT record found at " + name + "."}
	}

	d := s.Resolve(ctx, root, false)
	if d.Status == "error" {
		return VerifyResult{Outcome: "error", Detail: "The resolver could not answer for " + root + "."}
	}
	if len(d.Addresses) == 0 {
		return VerifyResult{Outcome: "missing", Detail: root + " has no publicly routable address."}
	}
	body, status, err := s.get(ctx, root, preferred(d.Addresses), "https", ChallengePath, 1024, true)
	if err != nil {
		return VerifyResult{Outcome: "error", Detail: "Could not fetch https://" + root + ChallengePath + " over a valid TLS connection (" + classify(err) + ")."}
	}
	if status.StatusCode == 200 && strings.TrimSpace(string(body)) == want {
		return VerifyResult{Outcome: "found", Detail: "Verification file matched."}
	}
	if status.StatusCode >= 500 {
		return VerifyResult{Outcome: "error", Detail: "The server answered " + strconv.Itoa(status.StatusCode) + "."}
	}
	return VerifyResult{Outcome: "missing", Detail: "The file was not found or its content does not match (HTTP " + strconv.Itoa(status.StatusCode) + "; redirects are not followed)."}
}
