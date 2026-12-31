package probe

import (
	"context"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aegis-asm/aegis/prober/internal/dnsx"
	"github.com/aegis-asm/aegis/prober/internal/grant"
	"github.com/aegis-asm/aegis/prober/internal/limit"
	"github.com/aegis-asm/aegis/prober/internal/netguard"
)

func port(t *testing.T, raw string) int {
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	p, _ := strconv.Atoi(u.Port())
	return p
}

func session(allow string, ports map[int]int, roots *x509.CertPool) *Session {
	g, _ := netguard.New(allow)
	e := &Engine{DNS: &dnsx.Client{Server: "127.0.0.1:1", Timeout: 50 * time.Millisecond}, Guard: g, Targets: limit.New(1000), Resolver: limit.New(1000),
		Roots: roots, PortMap: ports, UserAgent: "Aegis/test", Timeout: 2 * time.Second}
	return e.Session(&grant.Grant{ID: "g", ScanID: "scan-1", Root: "example.com", Subdomains: true, Exclude: []string{"pay.example.com"},
		Ops: []string{"probe"}, RPS: 1000, Budget: 100, ExpiresAt: time.Now().Add(time.Minute).Unix()})
}

var lo = netip.MustParseAddr("127.0.0.1")

func TestRedirectsAreRecordedNotFollowed(t *testing.T) {
	var followed atomic.Bool
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { followed.Store(true) }))
	defer other.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Aegis-Scan") != "scan-1" || r.Header.Get("User-Agent") != "Aegis/test" {
			t.Error("request does not identify itself")
		}
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: "top-secret"})
		http.Redirect(w, r, other.URL, http.StatusFound)
	}))
	defer srv.Close()
	s := session("127.0.0.0/8", map[int]int{80: port(t, srv.URL)}, nil)
	r, _ := s.http(context.Background(), "a.example.com", lo, "http", "/")
	if r.StatusCode != 302 || r.Location != other.URL || followed.Load() {
		t.Fatalf("redirect handling: %+v followed=%v", r, followed.Load())
	}
	if len(r.Cookies) != 1 || r.Cookies[0].Secure {
		t.Fatalf("cookies: %+v", r.Cookies)
	}
	if n := len(s.Receipts()); n != 1 {
		t.Fatalf("%d receipts for one request", n)
	}
}

func TestPrivateAddressIsNeverDialled(t *testing.T) {
	var hit atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hit.Store(true) }))
	defer srv.Close()
	s := session("", map[int]int{80: port(t, srv.URL)}, nil)
	if r, _ := s.http(context.Background(), "a.example.com", lo, "http", "/"); r.Status == "ok" || hit.Load() {
		t.Fatal("contacted a loopback address without an exception")
	}
}

func TestOutOfScopeIsRefusedWithoutTraffic(t *testing.T) {
	s := session("127.0.0.0/8", nil, nil)
	for _, h := range []string{"example.org", "pay.example.com", "x.pay.example.com", "example.com.evil.net"} {
		if _, err := s.Probe(context.Background(), h); !errors.Is(err, ErrScope) {
			t.Errorf("%s: %v", h, err)
		}
		if _, _, err := s.get(context.Background(), h, lo, "http", "/", 10, false); !errors.Is(err, ErrScope) {
			t.Errorf("get %s: %v", h, err)
		}
		if _, err := s.query(context.Background(), h, dnsx.A); !errors.Is(err, ErrScope) {
			t.Errorf("query %s: %v", h, err)
		}
	}
	if len(s.Receipts()) != 0 {
		t.Fatal("refused targets produced traffic")
	}
}

func TestTLSInspection(t *testing.T) {
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	defer srv.Close()
	ports := map[int]int{443: port(t, srv.URL)}

	r := session("127.0.0.0/8", ports, nil).tls(context.Background(), "example.com", lo)
	if r.Status != "ok" || r.Certificate == nil || r.Certificate.Trusted || r.Certificate.TrustProblem == "" {
		t.Fatalf("untrusted certificate reported as %+v", r.Certificate)
	}
	if r.Legacy != "rejected" {
		t.Errorf("legacy = %q; Go servers refuse TLS 1.1", r.Legacy)
	}
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	r = session("127.0.0.0/8", ports, pool).tls(context.Background(), "example.com", lo)
	if !r.Certificate.Trusted || !r.Certificate.HostnameOK {
		t.Fatalf("%+v", r.Certificate)
	}
	if r = session("127.0.0.0/8", ports, pool).tls(context.Background(), "nope.example.com", lo); r.Certificate.HostnameOK {
		// httptest certificates cover example.com and *.example.com is not guaranteed
		t.Log("certificate also covers subdomains")
	}
}

func TestClosedPortIsConclusive(t *testing.T) {
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	p := l.Addr().(*net.TCPAddr).Port
	l.Close()
	if r := session("127.0.0.0/8", map[int]int{443: p}, nil).tls(context.Background(), "example.com", lo); r.Status != "refused" {
		t.Fatalf("status = %q", r.Status)
	}
}
