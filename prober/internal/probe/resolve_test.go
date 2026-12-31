package probe

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/aegis-asm/aegis/prober/internal/dnsx"
)

type reply struct {
	rcode  byte
	silent bool
	cname  string
	a      []byte
}

// resolver serves scripted answers per query type.
func resolver(t *testing.T, script map[dnsx.Type]reply) *dnsx.Client {
	c, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	name := func(s string) (b []byte) {
		for _, l := range strings.Split(s, ".") {
			b = append(append(b, byte(len(l))), l...)
		}
		return append(b, 0)
	}
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := c.ReadFrom(buf)
			if err != nil {
				return
			}
			m := append([]byte{}, buf[:n-11]...) // without the OPT record
			ty := dnsx.Type(binary.BigEndian.Uint16(m[len(m)-4:]))
			r := script[ty]
			if r.silent {
				continue
			}
			m[2], m[3], m[11] = 0x81, 0x80|r.rcode, 0
			add := func(ty dnsx.Type, d []byte) {
				m[7]++
				m = append(m, 0xc0, 12)
				m = binary.BigEndian.AppendUint16(m, uint16(ty))
				m = append(m, 0, 1, 0, 0, 0, 5)
				m = append(binary.BigEndian.AppendUint16(m, uint16(len(d))), d...)
			}
			if r.cname != "" {
				add(dnsx.CNAME, name(r.cname))
			}
			if r.a != nil {
				add(dnsx.A, r.a)
			}
			_, _ = c.WriteTo(m, from)
		}
	}()
	return &dnsx.Client{Server: c.LocalAddr().String(), Timeout: 100 * time.Millisecond}
}

func TestResolveStatus(t *testing.T) {
	nx, fail, quiet := reply{rcode: 3}, reply{rcode: 2}, reply{silent: true}
	dangling := reply{rcode: 3, cname: "gone.test"}
	for _, c := range []struct {
		what      string
		script    map[dnsx.Type]reply
		status    string
		chain     []string
		addresses int
	}{
		{"both say NXDOMAIN", map[dnsx.Type]reply{dnsx.A: nx, dnsx.AAAA: nx}, "nxdomain", nil, 0},
		{"NXDOMAIN for other types only", map[dnsx.Type]reply{dnsx.A: {a: []byte{8, 8, 8, 8}}, dnsx.NS: nx, dnsx.MX: nx, dnsx.TXT: nx, dnsx.CAA: nx}, "ok", nil, 1},
		{"broken AAAA beside a working A", map[dnsx.Type]reply{dnsx.A: {a: []byte{8, 8, 8, 8}}, dnsx.AAAA: nx}, "ok", nil, 1},
		{"half an answer is not NXDOMAIN", map[dnsx.Type]reply{dnsx.A: fail, dnsx.AAAA: nx}, "error", nil, 0},
		{"timeouts", map[dnsx.Type]reply{dnsx.A: quiet, dnsx.AAAA: quiet}, "error", nil, 0},
		{"no address yet", map[dnsx.Type]reply{}, "ok", nil, 0},
		{"dangling", map[dnsx.Type]reply{dnsx.A: dangling, dnsx.AAAA: dangling}, "nxdomain", []string{"gone.test"}, 0},
		{"chain known only from AAAA", map[dnsx.Type]reply{dnsx.A: fail, dnsx.AAAA: {cname: "edge.test"}}, "ok", []string{"edge.test"}, 0},
	} {
		s := session("", nil, nil)
		s.e.DNS = resolver(t, c.script)
		r := s.Resolve(context.Background(), "a.example.com", true)
		if r.Status != c.status || len(r.Addresses) != c.addresses || !(len(r.Chain) == 0 && c.chain == nil || reflect.DeepEqual(r.Chain, c.chain)) {
			t.Errorf("%s: %+v", c.what, r)
		}
	}
}

func TestEveryDNSExchangeHasAReceipt(t *testing.T) {
	s := session("", nil, nil)
	s.e.DNS = resolver(t, map[dnsx.Type]reply{dnsx.A: {silent: true}})
	if _, err := s.query(context.Background(), "a.example.com", dnsx.A); err == nil {
		t.Fatal("expected a timeout")
	}
	r := s.Receipts()
	if len(r) != 2 || r[0].Outcome != "timeout" || r[1].Outcome != "timeout" {
		t.Fatalf("two datagrams were sent; receipts: %+v", r)
	}
}

func TestHostileTextIsMadeStorable(t *testing.T) {
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			_, _ = c.Read(make([]byte, 4096))
			_, _ = io.WriteString(c, "HTTP/1.1 200 O\x00K\x01\r\nContent-Type: text/html\r\nContent-Length: 27\r\n\r\n<title>a\x00b\xffc</title>       ")
			c.Close()
		}
	}()
	s := session("127.0.0.0/8", map[int]int{80: l.Addr().(*net.TCPAddr).Port}, nil)
	r, _ := s.http(context.Background(), "a.example.com", lo, "http", "/")
	got := r.Title + s.Receipts()[0].Outcome
	if r.Status != "ok" || strings.ContainsAny(got, "\x00\x01") {
		t.Fatalf("%+v %q", r, got)
	}
}

func TestSecurityTxtAbsence(t *testing.T) {
	for code, want := range map[int]string{200: "absent", 404: "absent", 410: "absent", 301: "unknown", 401: "unknown", 403: "unknown", 429: "unknown", 500: "unknown"} {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(code) }))
		s := session("127.0.0.0/8", map[int]int{443: port(t, srv.URL)}, nil)
		if got := s.securityTxt(context.Background(), "example.com", lo).Status; got != want {
			t.Errorf("%d: %s, want %s", code, got, want)
		}
		srv.Close()
	}
}

func TestLegacyNeedsARefusal(t *testing.T) {
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	defer srv.Close()
	// Passes TLS 1.2 and later through, and drops older clients without a word.
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	defer l.Close()
	var n int
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			if n++; n > 1 {
				c.Close()
				continue
			}
			up, _ := net.Dial("tcp", srv.Listener.Addr().String())
			go func() { _, _ = io.Copy(up, c); up.Close() }()
			go func() { _, _ = io.Copy(c, up); c.Close() }()
		}
	}()
	r := session("127.0.0.0/8", map[int]int{443: l.Addr().(*net.TCPAddr).Port}, nil).tls(context.Background(), "example.com", lo)
	if r.Status != "ok" || r.Legacy != "unknown" {
		t.Fatalf("status %s, legacy %s", r.Status, r.Legacy)
	}
}

func TestLegacyIsFoundOnServersWithOldCiphersOnly(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.NotFoundHandler())
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS11, CipherSuites: []uint16{tls.TLS_RSA_WITH_AES_128_CBC_SHA}}
	srv.StartTLS()
	defer srv.Close()
	r := session("127.0.0.0/8", map[int]int{443: port(t, srv.URL)}, nil).tls(context.Background(), "example.com", lo)
	if r.Status != "ok" || r.Legacy != "TLS 1.1" {
		t.Fatalf("%+v", r)
	}
}

func TestDatesAreStorable(t *testing.T) {
	for _, y := range []int{-5, 0, 1, 2026, 9999, 12000} {
		if got := storable(time.Date(y, 1, 1, 0, 0, 0, 0, time.UTC)).Year(); got < 1 || got > 9999 {
			t.Errorf("year %d became %d", y, got)
		}
	}
}

func TestIPv4IsPreferred(t *testing.T) {
	if got := preferred([]string{"2606:4700::1111", "34.1.1.1"}).String(); got != "34.1.1.1" {
		t.Error(got)
	}
}
