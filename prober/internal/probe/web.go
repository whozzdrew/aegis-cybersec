package probe

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"html"
	"io"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"
)

type TLSResult struct {
	Status      string    `json:"status"` // ok | refused | timeout | unreachable | error | skipped
	Reason      string    `json:"reason,omitempty"`
	Version     string    `json:"version,omitempty"`
	Cipher      string    `json:"cipher,omitempty"`
	Legacy      string    `json:"legacy,omitempty"` // "TLS 1.0"/"TLS 1.1" if accepted, "rejected", or "unknown"
	Certificate *CertInfo `json:"certificate,omitempty"`
}

type CertInfo struct {
	Fingerprint  string    `json:"fingerprint"`
	Subject      string    `json:"subject"`
	Issuer       string    `json:"issuer"`
	Serial       string    `json:"serial"`
	Names        []string  `json:"names"`
	NotBefore    time.Time `json:"notBefore"`
	NotAfter     time.Time `json:"notAfter"`
	Key          string    `json:"key"`
	KeyBits      int       `json:"keyBits"`
	Signature    string    `json:"signature"`
	SelfSigned   bool      `json:"selfSigned"`
	HostnameOK   bool      `json:"hostnameOk"`
	Trusted      bool      `json:"trusted"`
	TrustProblem string    `json:"trustProblem,omitempty"`
}

func (s *Session) tls(ctx context.Context, host string, addr netip.Addr) TLSResult {
	st, err := s.handshake(ctx, host, addr, tls.VersionTLS12, tls.VersionTLS13)
	legacy := "unknown"
	if o := classify(err); err == nil || o == "error" {
		// One more handshake that offers only TLS 1.0/1.1. This is an ordinary
		// connection attempt by an old client, not a downgrade attack.
		if old, lerr := s.handshake(ctx, host, addr, tls.VersionTLS10, tls.VersionTLS11); lerr == nil {
			legacy = tls.VersionName(old.Version)
			if err != nil {
				st, err = old, nil // the server speaks nothing newer
			}
		} else if c := classify(lerr); c == "error" {
			legacy = "rejected"
		}
	}
	if err != nil {
		return TLSResult{Status: classify(err)}
	}
	r := TLSResult{Status: "ok", Version: tls.VersionName(st.Version), Cipher: tls.CipherSuiteName(st.CipherSuite), Legacy: legacy}
	if len(st.PeerCertificates) > 0 {
		r.Certificate = s.inspect(host, st.PeerCertificates)
	}
	return r
}

func (s *Session) handshake(ctx context.Context, host string, addr netip.Addr, lo, hi uint16) (*tls.ConnectionState, error) {
	if err := s.acquire(ctx, host, false); err != nil {
		return nil, err
	}
	start := time.Now()
	ctx, cancel := context.WithTimeout(ctx, s.e.Timeout)
	defer cancel()
	raw, err := s.dial(ctx, host, addr, 443)
	var st tls.ConnectionState
	if err == nil {
		defer raw.Close()
		// Verification is disabled so that a broken certificate can be
		// described; inspect() then verifies it explicitly. No data is sent.
		c := tls.Client(raw, &tls.Config{ServerName: host, InsecureSkipVerify: true, MinVersion: lo, MaxVersion: hi})
		if err = c.HandshakeContext(ctx); err == nil {
			st = c.ConnectionState()
		}
	}
	s.record(Receipt{Proto: "tls", Host: host, Address: addr.String(), Port: 443,
		Detail: "handshake " + tls.VersionName(lo) + "–" + strings.TrimPrefix(tls.VersionName(hi), "TLS "), Outcome: classify(err)}, start)
	if err != nil {
		return nil, err
	}
	return &st, nil
}

func (s *Session) inspect(host string, chain []*x509.Certificate) *CertInfo {
	leaf := chain[0]
	sum := sha256.Sum256(leaf.Raw)
	c := &CertInfo{
		Fingerprint: hex.EncodeToString(sum[:]), Subject: clean(leaf.Subject.String()), Issuer: clean(leaf.Issuer.String()),
		Serial: leaf.SerialNumber.Text(16), Names: []string{}, NotBefore: leaf.NotBefore.UTC(), NotAfter: leaf.NotAfter.UTC(),
		Signature: leaf.SignatureAlgorithm.String(), Key: leaf.PublicKeyAlgorithm.String(),
		SelfSigned: leaf.CheckSignatureFrom(leaf) == nil || (len(chain) == 1 && leaf.Subject.String() == leaf.Issuer.String()),
		HostnameOK: leaf.VerifyHostname(host) == nil,
	}
	for _, n := range leaf.DNSNames {
		c.Names = append(c.Names, clean(strings.ToLower(n)))
	}
	slices.Sort(c.Names)
	switch k := leaf.PublicKey.(type) {
	case *rsa.PublicKey:
		c.KeyBits = k.N.BitLen()
	case *ecdsa.PublicKey:
		c.KeyBits = k.Curve.Params().BitSize
	case ed25519.PublicKey:
		c.KeyBits = 256
	}
	inter := x509.NewCertPool()
	for _, x := range chain[1:] {
		inter.AddCert(x)
	}
	// Expiry is reported on its own, so check trust at a moment inside the
	// certificate's validity period. Otherwise an expired cert also looks untrusted.
	at := time.Now()
	if at.After(leaf.NotAfter) {
		at = leaf.NotAfter.Add(-time.Minute)
	} else if at.Before(leaf.NotBefore) {
		at = leaf.NotBefore.Add(time.Minute)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: s.e.Roots, Intermediates: inter, CurrentTime: at}); err != nil {
		c.TrustProblem = clean(err.Error())
	} else {
		c.Trusted = true
	}
	return c
}

type HTTPResult struct {
	Status     string              `json:"status"`
	Reason     string              `json:"reason,omitempty"`
	Scheme     string              `json:"scheme"`
	StatusCode int                 `json:"statusCode,omitempty"`
	Location   string              `json:"location,omitempty"`
	Title      string              `json:"title,omitempty"`
	Headers    map[string][]string `json:"headers,omitempty"`
	Cookies    []Cookie            `json:"cookies,omitempty"`
}

// Cookie holds attributes only. Values may be session secrets and are dropped.
type Cookie struct {
	Name     string `json:"name"`
	Secure   bool   `json:"secure"`
	HTTPOnly bool   `json:"httpOnly"`
	SameSite string `json:"sameSite"`
}

// Headers kept for analysis. Everything else is discarded unread.
var keep = []string{
	"Content-Security-Policy", "Content-Security-Policy-Report-Only", "Cross-Origin-Opener-Policy",
	"Cross-Origin-Resource-Policy", "Permissions-Policy", "Referrer-Policy", "Server",
	"Strict-Transport-Security", "X-Aspnet-Version", "X-Content-Type-Options", "X-Frame-Options", "X-Powered-By",
	"Content-Type", "Www-Authenticate",
}

var titleRe = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)

func (s *Session) http(ctx context.Context, host string, addr netip.Addr, scheme, path string) HTTPResult {
	body, resp, err := s.get(ctx, host, addr, scheme, path, 64<<10, false)
	if err != nil {
		return HTTPResult{Status: classify(err), Scheme: scheme}
	}
	r := HTTPResult{Status: "ok", Scheme: scheme, StatusCode: resp.StatusCode, Location: clip(resp.Header.Get("Location"), 500), Headers: map[string][]string{}, Cookies: []Cookie{}}
	for _, k := range keep {
		for _, v := range resp.Header.Values(k) {
			r.Headers[strings.ToLower(k)] = append(r.Headers[strings.ToLower(k)], clip(v, 4000))
		}
	}
	for _, c := range resp.Cookies() {
		ss := map[http.SameSite]string{http.SameSiteLaxMode: "Lax", http.SameSiteStrictMode: "Strict", http.SameSiteNoneMode: "None"}[c.SameSite]
		r.Cookies = append(r.Cookies, Cookie{clip(c.Name, 200), c.Secure, c.HttpOnly, ss})
	}
	if m := titleRe.FindSubmatch(body); m != nil {
		r.Title = clip(strings.Join(strings.Fields(html.UnescapeString(string(m[1]))), " "), 200)
	}
	return r
}

// get issues exactly one GET to a pinned address. It never follows redirects,
// because a redirect can point anywhere, including out of scope.
func (s *Session) get(ctx context.Context, host string, addr netip.Addr, scheme, path string, max int64, verify bool) ([]byte, *http.Response, error) {
	if err := s.acquire(ctx, host, false); err != nil {
		return nil, nil, err
	}
	start := time.Now()
	ctx, cancel := context.WithTimeout(ctx, s.e.Timeout)
	defer cancel()
	port := 80
	if scheme == "https" {
		port = 443
	}
	tr := &http.Transport{
		Proxy:                  nil,
		DisableKeepAlives:      true,
		MaxResponseHeaderBytes: 128 << 10,
		ForceAttemptHTTP2:      true,
		TLSClientConfig:        &tls.Config{ServerName: host, InsecureSkipVerify: !verify, RootCAs: s.e.Roots, MinVersion: tls.VersionTLS10},
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return s.dial(ctx, host, addr, port)
		},
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	rec := Receipt{Proto: scheme, Host: host, Address: addr.String(), Port: port, Detail: "GET " + path}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, scheme+"://"+host+path, nil)
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("User-Agent", s.e.UserAgent)
	req.Header.Set("X-Aegis-Scan", s.g.ScanID)
	req.Header.Set("Accept", "text/html,*/*;q=0.5")
	resp, err := client.Do(req)
	if err != nil {
		rec.Outcome = classify(err)
		s.record(rec, start)
		return nil, nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, max)) // a partial body is still an answer
	rec.Outcome = resp.Status
	s.record(rec, start)
	return body, resp, nil
}

type SecurityTxt struct {
	Status  string `json:"status"` // present | absent | unknown
	Contact string `json:"contact,omitempty"`
	Expires string `json:"expires,omitempty"`
}

func (s *Session) securityTxt(ctx context.Context, host string, addr netip.Addr) *SecurityTxt {
	body, resp, err := s.get(ctx, host, addr, "https", "/.well-known/security.txt", 16<<10, false)
	if err != nil || resp.StatusCode >= 500 || (resp.StatusCode >= 300 && resp.StatusCode < 400) {
		return &SecurityTxt{Status: "unknown"}
	}
	out := &SecurityTxt{Status: "absent"}
	if resp.StatusCode == 200 {
		for line := range strings.Lines(string(body)) {
			k, v, ok := strings.Cut(line, ":")
			if !ok {
				continue
			}
			switch strings.ToLower(strings.TrimSpace(k)) {
			case "contact":
				if out.Contact == "" {
					out.Status, out.Contact = "present", clip(strings.TrimSpace(v), 200)
				}
			case "expires":
				out.Expires = clip(strings.TrimSpace(v), 60)
			}
		}
	}
	return out
}

func clean(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r == 0xfffd {
			return -1
		}
		return r
	}, strings.ToValidUTF8(s, ""))
}

func clip(s string, n int) string {
	s = clean(s)
	if len(s) <= n {
		return s
	}
	return strings.ToValidUTF8(s[:n], "") + "…"
}
