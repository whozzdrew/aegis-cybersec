package probe

// Bounded, same-origin, read-only GET crawler for passive DAST signals.
// Runs only when the grant permits grant.OpCrawl. Never follows redirects,
// never submits forms, never sends exploit payloads, and never leaves the
// pinned target host/address. Any detected client-side secret is redacted to
// a 6-character prefix before leaving the prober.

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"
)

const (
	maxCrawlPages   = 15
	maxCrawlJS      = 4
	maxCrawlBytes   = 64 << 10
	corsProbeOrigin = "https://aegis-cors-check.invalid"
)

type CrawlForm struct {
	Page              string `json:"page"`
	Action            string `json:"action"`
	Method            string `json:"method"`
	HasPassword       bool   `json:"hasPassword"`
	HasCsrfToken      bool   `json:"hasCsrfToken"`
	CleartextAction   bool   `json:"cleartextAction"`
	CrossOriginAction bool   `json:"crossOriginAction"`
}

type CrawlSecretLeak struct {
	Page   string `json:"page"`
	Kind   string `json:"kind"`
	Prefix string `json:"prefix"`
}

type CrawlCorsIssue struct {
	Page             string `json:"page"`
	AllowOrigin      string `json:"allowOrigin"`
	AllowCredentials bool   `json:"allowCredentials"`
	Reflected        bool   `json:"reflected"`
}

type CrawlMixedContent struct {
	Page string `json:"page"`
	URL  string `json:"url"`
}

type CrawlCookieIssue struct {
	Page            string `json:"page"`
	Name            string `json:"name"`
	MissingSecure   bool   `json:"missingSecure"`
	MissingHTTPOnly bool   `json:"missingHttpOnly"`
}

type CrawlResult struct {
	PagesVisited    int                 `json:"pagesVisited"`
	Endpoints       []string            `json:"endpoints"`
	Forms           []CrawlForm         `json:"forms"`
	MixedContent    []CrawlMixedContent `json:"mixedContent"`
	CorsIssues      []CrawlCorsIssue    `json:"corsIssues"`
	InsecureCookies []CrawlCookieIssue  `json:"insecureCookies"`
	SecretLeaks     []CrawlSecretLeak   `json:"secretLeaks"`
	Technologies    []string            `json:"technologies"`
}

var (
	hrefRe      = regexp.MustCompile(`(?i)(?:href|src)\s*=\s*["']([^"'#]+)["']`)
	formBlockRe = regexp.MustCompile(`(?is)<form\b([^>]*)>(.*?)</form>`)
	attrAction  = regexp.MustCompile(`(?i)\baction\s*=\s*["']([^"']*)["']`)
	attrMethod  = regexp.MustCompile(`(?i)\bmethod\s*=\s*["']([^"']*)["']`)
	pwInputRe   = regexp.MustCompile(`(?i)<input\b[^>]*type\s*=\s*["']?password["']?`)
	csrfInputRe = regexp.MustCompile(`(?i)(?:csrf|xsrf|_token|authenticity_token|__requestverificationtoken)`)
	mixedRe     = regexp.MustCompile(`(?i)<(?:script|iframe|link)\b[^>]+(?:src|href)\s*=\s*["'](http://[^"']+)["']`)
	metaGenRe   = regexp.MustCompile(`(?i)<meta\b[^>]*name\s*=\s*["']generator["'][^>]*content\s*=\s*["']([^"']+)["']`)
	metaGenAlt  = regexp.MustCompile(`(?i)<meta\b[^>]*content\s*=\s*["']([^"']+)["'][^>]*name\s*=\s*["']generator["']`)
)

type secretPattern struct {
	kind string
	re   *regexp.Regexp
}

var clientSecretPatterns = []secretPattern{
	{kind: "AWS Access Key ID", re: regexp.MustCompile(`\b(AKIA[0-9A-Z]{16})\b`)},
	{kind: "Stripe Live Secret Key", re: regexp.MustCompile(`\b(sk_live_[0-9A-Za-z]{16,})\b`)},
	{kind: "GitHub Personal Access Token", re: regexp.MustCompile(`\b(ghp_[0-9A-Za-z]{30,})\b`)},
	{kind: "GitHub Fine-Grained PAT", re: regexp.MustCompile(`\b(github_pat_[0-9A-Za-z_]{30,})\b`)},
	{kind: "Google API Key", re: regexp.MustCompile(`\b(AIza[0-9A-Za-z_-]{35})\b`)},
	{kind: "Slack Token", re: regexp.MustCompile(`\b(xox[baprs]-[0-9A-Za-z-]{10,})\b`)},
	{kind: "Private Key Material", re: regexp.MustCompile(`(-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----)`)},
}

var skipExt = map[string]bool{
	".png": true, ".jpg": true, ".jpeg": true, ".gif": true, ".webp": true,
	".svg": true, ".ico": true, ".woff": true, ".woff2": true, ".ttf": true,
	".eot": true, ".otf": true, ".css": true, ".pdf": true, ".zip": true,
	".tar": true, ".gz": true, ".mp4": true, ".mp3": true, ".webm": true,
}

func (s *Session) crawl(ctx context.Context, host string, addr netip.Addr, scheme string, rootBody []byte) *CrawlResult {
	out := &CrawlResult{
		Endpoints:       []string{},
		Forms:           []CrawlForm{},
		MixedContent:    []CrawlMixedContent{},
		CorsIssues:      []CrawlCorsIssue{},
		InsecureCookies: []CrawlCookieIssue{},
		SecretLeaks:     []CrawlSecretLeak{},
		Technologies:    []string{},
	}

	seenPages := map[string]bool{"/": true}
	seenTech := map[string]bool{}
	seenSecrets := map[string]bool{}
	seenCookies := map[string]bool{}
	seenMixed := map[string]bool{}

	var pageQueue []string
	var jsQueue []string

	enqueueLinks := func(basePath string, body []byte) {
		for _, m := range hrefRe.FindAllSubmatch(body, 200) {
			raw := strings.TrimSpace(string(m[1]))
			p, isJS, ok := sameOriginPath(host, basePath, raw)
			if !ok || seenPages[p] {
				continue
			}
			seenPages[p] = true
			if isJS {
				if len(jsQueue) < maxCrawlJS {
					jsQueue = append(jsQueue, p)
				}
			} else if len(pageQueue) < maxCrawlPages {
				pageQueue = append(pageQueue, p)
			}
		}
	}

	analyzeBody := func(pagePath string, body []byte, isJS bool) {
		text := string(body)
		// Client-side secret detection (redacted to prefix only).
		for _, pat := range clientSecretPatterns {
			for _, m := range pat.re.FindAllStringSubmatch(text, 5) {
				val := m[1]
				prefix := val
				if len(prefix) > 8 {
					prefix = prefix[:8] + "…"
				}
				key := pagePath + "|" + pat.kind + "|" + prefix
				if !seenSecrets[key] && len(out.SecretLeaks) < 20 {
					seenSecrets[key] = true
					out.SecretLeaks = append(out.SecretLeaks, CrawlSecretLeak{
						Page: pagePath, Kind: pat.kind, Prefix: clip(prefix, 32),
					})
				}
			}
		}
		if isJS {
			return
		}
		// HTML generator / technology meta tags.
		for _, re := range []*regexp.Regexp{metaGenRe, metaGenAlt} {
			for _, m := range re.FindAllStringSubmatch(text, 5) {
				tech := clip(strings.TrimSpace(m[1]), 100)
				if tech != "" && !seenTech[tech] {
					seenTech[tech] = true
					out.Technologies = append(out.Technologies, tech)
				}
			}
		}
		// Active mixed content on HTTPS pages.
		if scheme == "https" {
			for _, m := range mixedRe.FindAllStringSubmatch(text, 10) {
				u := clip(strings.TrimSpace(m[1]), 200)
				key := pagePath + "|" + u
				if !seenMixed[key] && len(out.MixedContent) < 20 {
					seenMixed[key] = true
					out.MixedContent = append(out.MixedContent, CrawlMixedContent{Page: pagePath, URL: u})
				}
			}
		}
		// HTML form inspection.
		for _, m := range formBlockRe.FindAllStringSubmatch(text, 20) {
			if len(out.Forms) >= 30 {
				break
			}
			attrs, inner := m[1], m[2]
			method := "GET"
			if mm := attrMethod.FindStringSubmatch(attrs); mm != nil && strings.TrimSpace(mm[1]) != "" {
				method = strings.ToUpper(strings.TrimSpace(mm[1]))
			}
			action := pagePath
			if am := attrAction.FindStringSubmatch(attrs); am != nil && strings.TrimSpace(am[1]) != "" {
				action = strings.TrimSpace(am[1])
			}
			hasPw := pwInputRe.MatchString(inner)
			hasCsrf := csrfInputRe.MatchString(inner)
			cleartext := (scheme == "http" && hasPw) || strings.HasPrefix(strings.ToLower(action), "http://")
			crossOrigin := false
			if strings.Contains(action, "://") {
				if u, err := url.Parse(action); err == nil && u.Hostname() != "" && !strings.EqualFold(u.Hostname(), host) {
					crossOrigin = true
				}
			}
			out.Forms = append(out.Forms, CrawlForm{
				Page:              pagePath,
				Action:            clip(action, 200),
				Method:            method,
				HasPassword:       hasPw,
				HasCsrfToken:      hasCsrf,
				CleartextAction:   cleartext,
				CrossOriginAction: crossOrigin,
			})
		}
	}

	// 1. Analyze already-fetched root page.
	out.PagesVisited = 1
	out.Endpoints = append(out.Endpoints, "/")
	if len(rootBody) > 0 {
		analyzeBody("/", rootBody, false)
		enqueueLinks("/", rootBody)
	}

	// 2. One read-only CORS origin reflection check on "/".
	if issue := s.checkCORS(ctx, host, addr, scheme, "/"); issue != nil {
		out.CorsIssues = append(out.CorsIssues, *issue)
	}

	// 3. Check robots.txt for additional in-scope paths.
	if body, resp, err := s.get(ctx, host, addr, scheme, "/robots.txt", 16<<10, false); err == nil && resp.StatusCode == 200 {
		for _, line := range strings.Split(string(body), "\n") {
			line = strings.TrimSpace(line)
			lower := strings.ToLower(line)
			var raw string
			switch {
			case strings.HasPrefix(lower, "disallow:"):
				raw = strings.TrimSpace(line[len("disallow:"):])
			case strings.HasPrefix(lower, "allow:"):
				raw = strings.TrimSpace(line[len("allow:"):])
			}
			if raw == "" || strings.ContainsAny(raw, "*$?") {
				continue
			}
			if p, isJS, ok := sameOriginPath(host, "/", raw); ok && !isJS && !seenPages[p] && len(pageQueue) < maxCrawlPages {
				seenPages[p] = true
				pageQueue = append(pageQueue, p)
			}
		}
	}

	// 4. Visit discovered HTML pages (bounded).
	for i := 0; i < len(pageQueue) && out.PagesVisited < maxCrawlPages; i++ {
		p := pageQueue[i]
		body, resp, err := s.get(ctx, host, addr, scheme, p, maxCrawlBytes, false)
		if err != nil {
			continue
		}
		out.PagesVisited++
		if resp.StatusCode >= 200 && resp.StatusCode < 400 {
			out.Endpoints = append(out.Endpoints, p)
		}
		for _, c := range resp.Cookies() {
			if !c.Secure || !c.HttpOnly {
				key := p + "|" + c.Name
				if !seenCookies[key] && len(out.InsecureCookies) < 30 {
					seenCookies[key] = true
					out.InsecureCookies = append(out.InsecureCookies, CrawlCookieIssue{
						Page: p, Name: clip(c.Name, 100), MissingSecure: !c.Secure, MissingHTTPOnly: !c.HttpOnly,
					})
				}
			}
		}
		if resp.StatusCode == 200 {
			ct := strings.ToLower(resp.Header.Get("Content-Type"))
			if ct == "" || strings.Contains(ct, "html") || strings.Contains(ct, "json") || strings.Contains(ct, "text") {
				analyzeBody(p, body, false)
				if strings.Contains(ct, "html") {
					enqueueLinks(p, body)
				}
			}
		}
	}

	// 5. Inspect up to maxCrawlJS same-origin JavaScript bundles for leaked secrets.
	for _, jsPath := range jsQueue {
		body, resp, err := s.get(ctx, host, addr, scheme, jsPath, maxCrawlBytes, false)
		if err != nil || resp.StatusCode != 200 {
			continue
		}
		out.PagesVisited++
		analyzeBody(jsPath, body, true)
	}

	slices.Sort(out.Endpoints)
	slices.Sort(out.Technologies)
	return out
}

// checkCORS sends one read-only GET with a synthetic Origin header to test
// whether the host reflects arbitrary origins or pairs wildcard with credentials.
func (s *Session) checkCORS(ctx context.Context, host string, addr netip.Addr, scheme, reqPath string) *CrawlCorsIssue {
	if err := s.acquire(ctx, host, false); err != nil {
		return nil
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
		TLSClientConfig:        &tls.Config{ServerName: host, InsecureSkipVerify: true, RootCAs: s.e.Roots, MinVersion: tls.VersionTLS10},
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return s.dial(ctx, host, addr, port)
		},
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	rec := Receipt{Proto: scheme, Host: host, Address: addr.String(), Port: port, Detail: "GET " + reqPath + " (CORS check)"}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, scheme+"://"+host+reqPath, nil)
	if err != nil {
		return nil
	}
	req.Header.Set("User-Agent", s.e.UserAgent)
	req.Header.Set("X-Aegis-Scan", s.g.ScanID)
	req.Header.Set("Origin", corsProbeOrigin)
	resp, err := client.Do(req)
	if err != nil {
		rec.Outcome = classify(err)
		s.record(rec, start)
		return nil
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	rec.Outcome = clip(resp.Status, 100)
	s.record(rec, start)

	acao := strings.TrimSpace(resp.Header.Get("Access-Control-Allow-Origin"))
	acac := strings.EqualFold(strings.TrimSpace(resp.Header.Get("Access-Control-Allow-Credentials")), "true")
	reflected := strings.EqualFold(acao, corsProbeOrigin)
	if reflected || (acao == "*" && acac) {
		return &CrawlCorsIssue{
			Page:             reqPath,
			AllowOrigin:      clip(acao, 200),
			AllowCredentials: acac,
			Reflected:        reflected,
		}
	}
	return nil
}

// sameOriginPath resolves raw relative to basePath and accepts only clean
// same-origin paths without query parameters or binary file extensions.
func sameOriginPath(host, basePath, raw string) (cleaned string, isJS bool, ok bool) {
	if raw == "" || strings.HasPrefix(raw, "mailto:") || strings.HasPrefix(raw, "javascript:") || strings.HasPrefix(raw, "data:") || strings.HasPrefix(raw, "tel:") {
		return "", false, false
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", false, false
	}
	if u.Host != "" && !strings.EqualFold(u.Hostname(), host) {
		return "", false, false
	}
	if u.Scheme != "" && u.Scheme != "http" && u.Scheme != "https" {
		return "", false, false
	}
	p := u.Path
	if p == "" {
		return "", false, false
	}
	if !strings.HasPrefix(p, "/") {
		p = path.Join(path.Dir(basePath), p)
	}
	p = path.Clean(p)
	if !strings.HasPrefix(p, "/") || len(p) > 200 {
		return "", false, false
	}
	ext := strings.ToLower(path.Ext(p))
	if skipExt[ext] {
		return "", false, false
	}
	return p, ext == ".js" || ext == ".mjs", true
}
