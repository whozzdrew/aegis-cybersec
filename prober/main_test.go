package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/aegis-asm/aegis/prober/internal/dnsx"
	"github.com/aegis-asm/aegis/prober/internal/limit"
	"github.com/aegis-asm/aegis/prober/internal/netguard"
	"github.com/aegis-asm/aegis/prober/internal/probe"
)

func token(key ed25519.PrivateKey, gid, ops string) string {
	now := time.Now().Unix()
	b := base64.RawURLEncoding.EncodeToString(fmt.Appendf(nil, `{"v":1,"gid":%q,"scan":"s","org":"o","root":"example.com","sub":true,"exclude":[],"ops":[%q],"rps":10,"budget":9,"iat":%d,"exp":%d}`, gid, ops, now, now+60))
	m := "aegis1." + b
	return m + "." + base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, []byte(m)))
}

func TestAbortedRequestsAreStillAccountedFor(t *testing.T) {
	pub, key, _ := ed25519.GenerateKey(nil)
	silent, _ := net.ListenPacket("udp", "127.0.0.1:0") // a resolver that never answers
	defer silent.Close()
	guard, _ := netguard.New("")
	s := &server{key: pub, engine: &probe.Engine{Ledger: probe.NewLedger(), Guard: guard, Targets: limit.New(100), Resolver: limit.New(100), Timeout: time.Second,
		DNS: &dnsx.Client{Server: silent.LocalAddr().String(), Timeout: 30 * time.Second}}}
	srv := httptest.NewServer(s.routes())
	defer srv.Close()
	post := func(ctx context.Context, path string, body map[string]any) (int, string) {
		b, _ := json.Marshal(body)
		q, _ := http.NewRequestWithContext(ctx, "POST", srv.URL+path, bytes.NewReader(b))
		r, err := http.DefaultClient.Do(q)
		if err != nil {
			return 0, ""
		}
		defer r.Body.Close()
		var out bytes.Buffer
		_, _ = out.ReadFrom(r.Body)
		return r.StatusCode, out.String()
	}
	mine, other := token(key, "mine", "resolve"), token(key, "other", "verify")
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	if code, _ := post(ctx, "/v1/resolve", map[string]any{"grant": mine, "names": []string{"a.example.com"}}); code != 0 {
		t.Fatalf("expected the request to be aborted, got %d", code)
	}
	bg := context.Background()
	if _, b := post(bg, "/v1/receipts", map[string]any{"grant": other}); strings.Contains(b, "a.example.com") {
		t.Fatal("another grant's receipts were returned")
	}
	if code, b := post(bg, "/v1/receipts", map[string]any{"grant": mine}); code != 200 || strings.Count(b, `"a.example.com"`) == 0 {
		t.Fatalf("%d %s", code, b)
	}
	if _, b := post(bg, "/v1/receipts", map[string]any{"grant": mine}); strings.Contains(b, "a.example.com") {
		t.Fatal("receipts were returned twice")
	}
	if code, _ := post(bg, "/v1/resolve", map[string]any{"grant": mine, "names": []string{"b.example.com"}}); code != 409 {
		t.Fatalf("a closed grant was used again: %d", code)
	}
	if code, _ := post(bg, "/v1/receipts", map[string]any{"grant": mine + "x"}); code != 403 {
		t.Fatalf("a forged grant got %d", code)
	}
}
