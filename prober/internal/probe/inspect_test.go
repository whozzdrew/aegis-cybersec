package probe

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/aegis-asm/aegis/prober/internal/dnsx"
	"github.com/aegis-asm/aegis/prober/internal/grant"
)

// The real secret values the test server serves. They must never appear in any
// signal, snippet or marshalled result the prober produces.
const (
	envSecret1 = "supersecretvalue"
	envSecret2 = "hunter2"
	gitSecret  = "p4ssw0rd"
)

// inspectServer serves per-path content for the allowlist, 404 for anything else.
func inspectServer(t *testing.T, hits *atomic.Int64) *httptest.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("/.env", func(w http.ResponseWriter, _ *http.Request) {
		// Keys with real values, a comment, and a line that is not an assignment.
		_, _ = w.Write([]byte("AWS_SECRET_ACCESS_KEY=" + envSecret1 + "\nDB_PASSWORD=" + envSecret2 + "\n# a comment\nnot an assignment\nDB_PASSWORD=again\n"))
	})
	mux.HandleFunc("/.git/HEAD", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ref: refs/heads/main\n"))
	})
	mux.HandleFunc("/.git/config", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("[core]\n\trepositoryformatversion = 0\n[remote \"origin\"]\n\turl = https://alice:" + gitSecret + "@github.com/acme/private.git\n"))
	})
	mux.HandleFunc("/swagger.json", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"swagger":"2.0","paths":{}}`))
	})
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hits != nil {
			hits.Add(1)
		}
		mux.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func byID(a *ActiveResult, id string) *PathResult {
	for i := range a.Paths {
		if a.Paths[i].ID == id {
			return &a.Paths[i]
		}
	}
	return nil
}

func TestActiveInspectSignalsAndRedaction(t *testing.T) {
	srv := inspectServer(t, nil)
	s := session("127.0.0.0/8", map[int]int{443: port(t, srv.URL)}, nil)
	root := []byte("<html><title>home</title>body\x00text</html>")
	a := s.activeInspect(context.Background(), "example.com", lo, "https", root)

	// Every allowlist entry must produce a PathResult.
	if len(a.Paths) != len(allowlist.Paths) {
		t.Fatalf("got %d path results, allowlist has %d", len(a.Paths), len(allowlist.Paths))
	}

	// .env: KEY NAMES only, deduplicated, with a count — never the values.
	env := byID(a, "env")
	if env == nil || env.Status != 200 || env.Signals["envLooksReal"] != true {
		t.Fatalf("env not detected: %+v", env)
	}
	names, _ := env.Signals["envKeyNames"].([]string)
	if len(names) != 2 || names[0] != "AWS_SECRET_ACCESS_KEY" || names[1] != "DB_PASSWORD" {
		t.Fatalf("envKeyNames should be the two deduped names, got %#v", names)
	}
	if env.Signals["envCount"] != 3 { // three assignment lines (DB_PASSWORD twice)
		t.Fatalf("envCount = %v, want 3", env.Signals["envCount"])
	}

	// .git/HEAD: the ref line.
	head := byID(a, "git-head")
	if head == nil || head.Signals["gitRef"] != "ref: refs/heads/main" {
		t.Fatalf("git-head: %+v", head)
	}

	// .git/config: host only, credentials stripped.
	cfg := byID(a, "git-config")
	if cfg == nil || cfg.Signals["gitRemoteHost"] != "github.com" {
		t.Fatalf("git-config host should be github.com with creds stripped, got %+v", cfg)
	}

	// swagger.json: an API document.
	if sw := byID(a, "swagger"); sw == nil || sw.Signals["apiDoc"] != true {
		t.Fatalf("swagger: %+v", sw)
	}

	// A path the server 404s must record the status but confirm no signal, so the
	// TypeScript rule returns pass rather than unknown.
	php := byID(a, "phpinfo")
	if php == nil || php.Status != 404 || php.Outcome != "ok" || len(php.Signals) != 0 {
		t.Fatalf("404 path should carry no confirming signal: %+v", php)
	}

	// The control byte in the root body is stripped from the snippet.
	if strings.ContainsRune(a.BodySnippet, '\x00') || !strings.Contains(a.BodySnippet, "home") {
		t.Fatalf("bad snippet: %q", a.BodySnippet)
	}

	// Belt and suspenders: no raw secret may appear anywhere in the result.
	blob, _ := json.Marshal(a)
	for _, secret := range []string{envSecret1, envSecret2, gitSecret} {
		if strings.Contains(string(blob), secret) {
			t.Fatalf("a secret value leaked into the result: %q", secret)
		}
	}
}

func TestActiveInspectRefusesOutOfScope(t *testing.T) {
	var hits atomic.Int64
	srv := inspectServer(t, &hits)
	s := session("127.0.0.0/8", map[int]int{443: port(t, srv.URL)}, nil)
	// pay.example.com is excluded; example.org is a different root entirely.
	for _, host := range []string{"example.org", "pay.example.com"} {
		a := s.activeInspect(context.Background(), host, lo, "https", nil)
		for _, p := range a.Paths {
			if p.Outcome != "out_of_scope" || len(p.Signals) != 0 {
				t.Fatalf("%s: out-of-scope path was not refused: %+v", host, p)
			}
		}
	}
	if hits.Load() != 0 {
		t.Fatalf("out-of-scope inspection reached the server %d times", hits.Load())
	}
	if len(s.Receipts()) != 0 {
		t.Fatal("a refused target produced receipts")
	}
}

func TestActiveInspectRefusesPrivateAddress(t *testing.T) {
	var hits atomic.Int64
	srv := inspectServer(t, &hits)
	// No allow exception: the loopback target must be refused by the netguard.
	s := session("", map[int]int{443: port(t, srv.URL)}, nil)
	a := s.activeInspect(context.Background(), "example.com", lo, "https", nil)
	for _, p := range a.Paths {
		if p.Outcome == "ok" || len(p.Signals) != 0 {
			t.Fatalf("private address was contacted: %+v", p)
		}
	}
	if hits.Load() != 0 {
		t.Fatalf("private-address inspection reached the server %d times", hits.Load())
	}
}

// TestInspectRunsOnlyWhenGranted drives the full Probe path and proves the active
// result appears only when the grant permits OpInspect.
func TestInspectRunsOnlyWhenGranted(t *testing.T) {
	srv := inspectServer(t, nil)
	ports := map[int]int{443: port(t, srv.URL)}
	script := map[dnsx.Type]reply{dnsx.A: {a: []byte{127, 0, 0, 1}}}

	run := func(ops []string) *Result {
		s := session("127.0.0.0/8", ports, nil)
		s.e.DNS = resolver(t, script)
		s.g.Ops = ops
		out, err := s.Probe(context.Background(), "example.com")
		if err != nil {
			t.Fatalf("probe: %v", err)
		}
		if out.HTTPS.Status != "ok" {
			t.Fatalf("https was not reachable, cannot test inspection: %+v", out.HTTPS)
		}
		return out
	}

	if out := run([]string{grant.OpProbe}); out.Active != nil {
		t.Fatalf("inspection ran without the inspect op: %+v", out.Active)
	}

	out := run([]string{grant.OpProbe, grant.OpInspect})
	if out.Active == nil {
		t.Fatal("inspection did not run even though the grant permitted it")
	}
	if env := byID(out.Active, "env"); env == nil || env.Signals["envLooksReal"] != true {
		t.Fatalf("granted inspection missed the exposed .env: %+v", env)
	}
}
