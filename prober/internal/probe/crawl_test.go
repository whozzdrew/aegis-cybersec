package probe

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestCrawlPassiveDASTAndRedaction(t *testing.T) {
	fakeAWSKey := "AKIA" + "IOSFODNN7EXAMPLE"
	fakeStripeKey := "sk_" + "live_" + "51H7xYzAbCdEfGhIjKlMnOpQrStUv"

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if orig := r.Header.Get("Origin"); orig != "" {
			w.Header().Set("Access-Control-Allow-Origin", orig)
			w.Header().Set("Access-Control-Allow-Credentials", "true")
		}
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<html><head>
			<meta name="generator" content="WordPress 5.8.1">
			<script src="http://cdn.example.com/legacy.js"></script>
			<script src="/app.js"></script>
		</head><body>
			<a href="/login">Login</a>
			<a href="https://evil.other/escape">External</a>
		</body></html>`))
	})
	mux.HandleFunc("/robots.txt", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("User-agent: *\nDisallow: /admin\n"))
	})
	mux.HandleFunc("/login", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		http.SetCookie(w, &http.Cookie{Name: "session_id", Value: "secret-cookie-val"})
		_, _ = w.Write([]byte(`<html><body>
			<form method="POST" action="http://example.com/auth">
				<input type="password" name="pw">
			</form>
		</body></html>`))
	})
	mux.HandleFunc("/admin", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<html><body>Admin panel ` + fakeAWSKey + `</body></html>`))
	})
	mux.HandleFunc("/app.js", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/javascript")
		_, _ = w.Write([]byte(`const stripe = "` + fakeStripeKey + `";`))
	})

	srv := httptest.NewTLSServer(mux)
	t.Cleanup(srv.Close)

	s := session("127.0.0.0/8", map[int]int{443: port(t, srv.URL)}, nil)
	s.g.Budget = 50

	rootBody, _, err := s.get(context.Background(), "example.com", lo, "https", "/", maxCrawlBytes, false)
	if err != nil {
		t.Fatal(err)
	}
	res := s.crawl(context.Background(), "example.com", lo, "https", rootBody)

	if len(res.CorsIssues) != 1 || !res.CorsIssues[0].Reflected || !res.CorsIssues[0].AllowCredentials {
		t.Fatalf("expected reflected CORS+credentials issue, got %+v", res.CorsIssues)
	}
	if len(res.MixedContent) != 1 || res.MixedContent[0].URL != "http://cdn.example.com/legacy.js" {
		t.Fatalf("expected mixed content finding, got %+v", res.MixedContent)
	}
	if len(res.Forms) != 1 || !res.Forms[0].HasPassword || !res.Forms[0].CleartextAction || res.Forms[0].HasCsrfToken {
		t.Fatalf("expected insecure password form, got %+v", res.Forms)
	}
	if len(res.InsecureCookies) != 1 || res.InsecureCookies[0].Name != "session_id" {
		t.Fatalf("expected insecure cookie on /login, got %+v", res.InsecureCookies)
	}
	if len(res.Technologies) != 1 || res.Technologies[0] != "WordPress 5.8.1" {
		t.Fatalf("expected WordPress 5.8.1 generator, got %+v", res.Technologies)
	}
	if len(res.SecretLeaks) != 2 {
		t.Fatalf("expected 2 redacted client secret leaks, got %+v", res.SecretLeaks)
	}

	// Raw secrets and cookie values must NEVER appear anywhere in serialized output.
	blob, _ := json.Marshal(res)
	for _, secret := range []string{fakeAWSKey, fakeStripeKey, "secret-cookie-val"} {
		if strings.Contains(string(blob), secret) {
			t.Fatalf("raw secret leaked in crawl result: %q", secret)
		}
	}
}
