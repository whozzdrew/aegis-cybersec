// Command prober is the only Aegis component that contacts monitored hosts.
// It has no database access and holds no signing key.
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/aegis-asm/aegis/prober/internal/dnsx"
	"github.com/aegis-asm/aegis/prober/internal/grant"
	"github.com/aegis-asm/aegis/prober/internal/limit"
	"github.com/aegis-asm/aegis/prober/internal/netguard"
	"github.com/aegis-asm/aegis/prober/internal/probe"
)

var version = "0.2.0"

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "healthcheck" {
		c := http.Client{Timeout: 3 * time.Second}
		if r, err := c.Get("http://127.0.0.1:" + env("PROBER_PORT", "8090") + "/healthz"); err != nil || r.StatusCode != 200 {
			os.Exit(1)
		}
		return
	}
	if err := run(); err != nil {
		slog.Error("prober stopped", "err", err)
		os.Exit(1)
	}
}

// grantKey reads the verifying key from the environment, or from the file
// named by AEGIS_GRANT_PUBLIC_KEY_FILE, which is how orchestrators mount a
// secret. The variable wins when both are set.
func grantKey() (ed25519.PublicKey, error) {
	encoded := os.Getenv("AEGIS_GRANT_PUBLIC_KEY")
	if encoded == "" {
		if f := os.Getenv("AEGIS_GRANT_PUBLIC_KEY_FILE"); f != "" {
			b, err := os.ReadFile(f)
			if err != nil {
				return nil, err
			}
			encoded = strings.TrimSpace(string(b))
		}
	}
	key, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil || len(key) != ed25519.PublicKeySize {
		return nil, errors.New("AEGIS_GRANT_PUBLIC_KEY (or AEGIS_GRANT_PUBLIC_KEY_FILE) must be a base64 Ed25519 public key (run `pnpm keygen`)")
	}
	return key, nil
}

func setup() (*server, error) {
	key, err := grantKey()
	if err != nil {
		return nil, err
	}
	guard, err := netguard.New(os.Getenv("PROBER_ALLOW_CIDRS"))
	if err != nil {
		return nil, err
	}
	resolver := os.Getenv("PROBER_RESOLVER")
	if resolver == "" {
		resolver = systemResolver()
	}
	if _, _, err := net.SplitHostPort(resolver); err != nil {
		resolver = net.JoinHostPort(resolver, "53")
	}
	maxRPS, err := strconv.ParseFloat(env("PROBER_MAX_RPS", "10"), 64)
	if err != nil || maxRPS <= 0 {
		return nil, errors.New("PROBER_MAX_RPS must be a positive number")
	}
	e := &probe.Engine{
		Ledger: probe.NewLedger(),
		DNS:    &dnsx.Client{Server: resolver, Timeout: 4 * time.Second},
		Guard:  guard, Targets: limit.New(maxRPS), Resolver: limit.New(50), Timeout: 10 * time.Second,
		UserAgent: "Aegis/" + version + " (authorized attack surface monitoring; " + env("AEGIS_CONTACT", "https://github.com/aegis-asm/aegis") + ")",
	}
	// Lab-only switches. They are refused unless the guard is already open, so
	// they cannot quietly change behaviour in a production deployment.
	if pm := os.Getenv("PROBER_PORT_MAP"); pm != "" {
		if !guard.HasExceptions() {
			return nil, errors.New("PROBER_PORT_MAP requires PROBER_ALLOW_CIDRS")
		}
		e.PortMap = map[int]int{}
		for _, p := range strings.Split(pm, ",") {
			var a, b int
			if _, err := fmt.Sscanf(p, "%d:%d", &a, &b); err != nil {
				return nil, fmt.Errorf("invalid PROBER_PORT_MAP entry %q", p)
			}
			e.PortMap[a] = b
		}
	}
	if f := os.Getenv("PROBER_EXTRA_CA_FILE"); f != "" {
		pem, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}
		if e.Roots, err = x509.SystemCertPool(); err != nil {
			e.Roots = x509.NewCertPool()
		}
		if !e.Roots.AppendCertsFromPEM(pem) {
			return nil, errors.New("PROBER_EXTRA_CA_FILE has no certificates")
		}
	}
	if guard.HasExceptions() {
		slog.Warn("network guard relaxed: private addresses in PROBER_ALLOW_CIDRS may be contacted")
	}
	slog.Info("prober ready", "resolver", resolver, "max_rps", maxRPS, "version", version)
	return &server{engine: e, key: key}, nil
}

func systemResolver() string {
	b, _ := os.ReadFile("/etc/resolv.conf")
	for line := range strings.Lines(string(b)) {
		if f := strings.Fields(line); len(f) >= 2 && f[0] == "nameserver" {
			return f[1]
		}
	}
	return "127.0.0.1"
}

type server struct {
	engine *probe.Engine
	key    ed25519.PublicKey
}

type request struct {
	Grant    string   `json:"grant"`
	Method   string   `json:"method"`
	Token    string   `json:"token"`
	Hostname string   `json:"hostname"`
	Names    []string `json:"names"`
}

func (s *server) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		reply(w, 200, map[string]string{"status": "ok", "version": version})
	})
	mux.HandleFunc("POST /v1/verify", s.with(grant.OpVerify, func(ctx context.Context, p *probe.Session, q *request) (any, error) {
		if (q.Method != "dns" && q.Method != "http") || len(q.Token) < 16 {
			return nil, errBad
		}
		return p.Verify(ctx, q.Method, q.Token), nil
	}))
	mux.HandleFunc("POST /v1/resolve", s.with(grant.OpResolve, func(ctx context.Context, p *probe.Session, q *request) (any, error) {
		if len(q.Names) == 0 || len(q.Names) > 200 {
			return nil, errBad
		}
		out := make(map[string]probe.DNSResult, len(q.Names))
		var mu sync.Mutex
		var wg sync.WaitGroup
		sem := make(chan struct{}, 16)
		for _, n := range q.Names {
			sem <- struct{}{}
			wg.Go(func() {
				defer func() { <-sem }()
				r := p.Resolve(ctx, n, false)
				mu.Lock()
				out[n] = r
				mu.Unlock()
			})
		}
		wg.Wait()
		return map[string]any{"results": out, "receipts": p.Receipts()}, nil
	}))
	mux.HandleFunc("POST /v1/probe", s.with(grant.OpProbe, func(ctx context.Context, p *probe.Session, q *request) (any, error) {
		return p.Probe(ctx, q.Hostname)
	}))
	// Accounts for requests whose response the caller never received. Any valid
	// grant will do: it can only read what was sent under itself.
	mux.HandleFunc("POST /v1/receipts", func(w http.ResponseWriter, r *http.Request) {
		if g, _ := s.authorize(w, r, ""); g != nil {
			reply(w, 200, map[string]any{"receipts": s.engine.Ledger.Close(r.Context(), g.ID)})
		}
	})
	return mux
}

var errBad = errors.New("invalid request")

type handler func(context.Context, *probe.Session, *request) (any, error)

// authorize reads the request and checks its grant, answering for itself when it refuses.
// An empty op accepts any grant.
func (s *server) authorize(w http.ResponseWriter, r *http.Request, op string) (*grant.Grant, *request) {
	var q request
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256<<10)).Decode(&q); err != nil {
		reply(w, 400, map[string]string{"error": errBad.Error()})
		return nil, nil
	}
	g, err := grant.Verify(q.Grant, s.key, time.Now())
	if err != nil {
		slog.Warn("grant refused", "op", op, "err", err)
		reply(w, 403, map[string]string{"error": err.Error()})
		return nil, nil
	}
	if op != "" && !g.Permits(op) {
		slog.Warn("operation not granted", "op", op, "grant", g.ID)
		reply(w, 403, map[string]string{"error": "operation is not covered by this grant"})
		return nil, nil
	}
	return g, &q
}

func (s *server) with(op string, h handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		g, q := s.authorize(w, r, op)
		if g == nil {
			return
		}
		exp := time.Unix(g.ExpiresAt, 0)
		ctx, cancel := context.WithDeadline(r.Context(), exp)
		defer cancel()
		done, err := s.engine.Ledger.Open(g.ID, exp, cancel)
		if err != nil {
			reply(w, 409, map[string]string{"error": err.Error()})
			return
		}
		defer done()
		out, err := h(ctx, s.engine.Session(g), q)
		switch {
		case errors.Is(err, probe.ErrScope):
			slog.Warn("out-of-scope target refused", "grant", g.ID, "root", g.Root, "host", q.Hostname)
			reply(w, 403, map[string]string{"error": err.Error()})
		case err != nil:
			reply(w, 400, map[string]string{"error": err.Error()})
		default:
			reply(w, 200, out)
		}
	}
}

func reply(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func run() error {
	s, err := setup()
	if err != nil {
		return err
	}
	srv := &http.Server{Addr: env("PROBER_HOST", "127.0.0.1") + ":" + env("PROBER_PORT", "8090"), Handler: s.routes(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		c, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = srv.Shutdown(c)
	}()
	if err := srv.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
