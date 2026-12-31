package probe

// Active, non-destructive inspection. After the passive probe, and only when the
// grant permits grant.OpInspect, the prober issues a plain GET to each path in a
// fixed, compiled-in allowlist over the scheme and pinned address the probe
// already chose. It reuses every control: scope.Allows, the netguard public
// address check, the rate limiter and the per-grant budget (all via s.get), plus
// the response size cap from the allowlist. No payload, no redirect is followed,
// and no raw secret value is ever returned: each detector emits only a bounded,
// secret-free signal. The signal keys here MUST match packages/core/src/active.ts.

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
)

// inspect-paths.json is a compiled-in copy of the canonical spec/inspect-paths.json.
// go:embed cannot reach outside this module (prober/), so the allowlist is mirrored
// here and embedded at build time; the caller/grant can never add to it. After
// editing spec/inspect-paths.json, regenerate this copy with `go generate ./...`
// (equivalent to: cp spec/inspect-paths.json prober/internal/probe/inspect-paths.json).
//
//go:generate cp ../../../spec/inspect-paths.json inspect-paths.json
//go:embed inspect-paths.json
var inspectSpecJSON []byte

type inspectPath struct {
	ID      string   `json:"id"`
	Path    string   `json:"path"`
	Signals []string `json:"signals"`
	Note    string   `json:"note"`
}

type inspectSpec struct {
	MaxBodyBytes int64         `json:"maxBodyBytes"`
	Paths        []inspectPath `json:"paths"`
}

// allowlist is parsed once at startup from the embedded file. A malformed or
// unsafe entry is a build/release error, so it fails loudly rather than letting
// the prober run with a surprise path.
var allowlist = func() inspectSpec {
	var spec inspectSpec
	if err := json.Unmarshal(inspectSpecJSON, &spec); err != nil {
		panic("probe: embedded inspect-paths.json is invalid: " + err.Error())
	}
	if spec.MaxBodyBytes <= 0 {
		panic("probe: inspect-paths.json maxBodyBytes must be positive")
	}
	seen := map[string]bool{}
	for _, p := range spec.Paths {
		switch {
		case p.ID == "" || seen[p.ID]:
			panic("probe: inspect-paths.json has an empty or duplicate id: " + p.ID)
		case !strings.HasPrefix(p.Path, "/") || strings.ContainsAny(p.Path, "?#") || strings.Contains(p.Path, "://"):
			// A fixed, origin-relative GET path only: no query, no fragment, no
			// scheme/host that could redirect the request off the pinned address.
			panic("probe: inspect-paths.json path is not a plain absolute path: " + p.Path)
		}
		seen[p.ID] = true
	}
	return spec
}()

// PathResult is one allowlist GET. Field names and shapes match
// packages/core/src/types.ts PathResult exactly.
type PathResult struct {
	ID      string         `json:"id"`      // matches an id in the allowlist
	Status  int            `json:"status"`  // HTTP status code, 0 if no response
	Outcome string         `json:"outcome"` // ConnStatus: ok | refused | timeout | ...
	Signals map[string]any `json:"signals"` // bounded, secret-free; never raw values
}

// ActiveResult matches packages/core/src/types.ts ActiveResult exactly.
type ActiveResult struct {
	Paths       []PathResult `json:"paths"`
	BodySnippet string       `json:"bodySnippet"` // root body, for takeover fingerprinting only
}

// activeInspect runs the allowlist over an already-probed, in-scope host. scheme
// and addr are the ones the passive probe already used; rootBody is the body of
// the root "/" response already fetched over that scheme (for the snippet only).
func (s *Session) activeInspect(ctx context.Context, host string, addr netip.Addr, scheme string, rootBody []byte) *ActiveResult {
	out := &ActiveResult{Paths: make([]PathResult, 0, len(allowlist.Paths)), BodySnippet: snippetOf(rootBody, 2048)}
	for _, p := range allowlist.Paths {
		pr := PathResult{ID: p.ID, Signals: map[string]any{}}
		// s.get re-checks scope, enforces the budget and rate limit, dials only
		// the pinned public address, follows no redirect and caps the body.
		body, resp, err := s.get(ctx, host, addr, scheme, p.Path, allowlist.MaxBodyBytes, false)
		if err != nil {
			pr.Outcome = classify(err)
			out.Paths = append(out.Paths, pr)
			continue
		}
		pr.Status = resp.StatusCode
		pr.Outcome = "ok"
		// A confirming signal is attached only on a 200 within the body cap. A
		// non-200, or a 200 whose body does not confirm, leaves Signals empty so
		// the TypeScript rule returns "pass", never "unknown".
		if resp.StatusCode == 200 {
			extractSignals(p.ID, body, resp, pr.Signals)
		}
		out.Paths = append(out.Paths, pr)
	}
	return out
}

var envLineRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*=`)

// extractSignals maps one allowlist id to its bounded, secret-free signals. It
// reads KEY NAMES, hosts, booleans and lengths only — never a secret value.
func extractSignals(id string, body []byte, resp *http.Response, sig map[string]any) {
	switch id {
	case "git-head":
		// "ref: refs/heads/main" or a detached 40-hex commit sha.
		line := firstLine(body)
		if strings.HasPrefix(line, "ref: ") || isHex40(line) {
			sig["gitRef"] = clip(line, 100)
		}

	case "git-config":
		text := string(body)
		if strings.Contains(text, "[core]") || strings.Contains(text, "[remote") {
			if h := gitConfigRemoteHost(text); h != "" {
				sig["gitRemoteHost"] = h // host only; any user:password@ stripped
			}
		}

	case "env", "env-prod":
		var names []string
		seen := map[string]bool{}
		count := 0
		for _, raw := range strings.Split(string(body), "\n") {
			line := strings.TrimRight(raw, "\r")
			if !envLineRe.MatchString(line) {
				continue
			}
			count++
			key := line[:strings.IndexByte(line, '=')] // left of '=' only; value dropped
			if !seen[key] && len(names) < 50 {
				seen[key] = true
				names = append(names, key)
			}
		}
		if count > 0 {
			sig["envLooksReal"] = true
			sig["envKeyNames"] = names
			sig["envCount"] = count
		}

	case "actuator-env":
		text := string(body)
		if json.Valid(body) && (strings.Contains(text, "propertySources") || strings.Contains(text, "activeProfiles")) {
			sig["actuator"] = true
		}

	case "server-status":
		if strings.Contains(string(body), "Apache Server Status") {
			sig["serverStatus"] = true
		}

	case "phpinfo", "phpinfo-alt":
		if strings.Contains(string(body), "phpinfo()") {
			sig["phpinfo"] = true
		}

	case "ds-store":
		if bytes.HasPrefix(body, []byte{0x00, 0x00, 0x00, 0x01, 'B', 'u', 'd', '1'}) {
			sig["dsStore"] = true
		}

	case "backup-zip":
		ct := strings.ToLower(resp.Header.Get("Content-Type"))
		if strings.Contains(ct, "zip") || bytes.HasPrefix(body, []byte("PK\x03\x04")) {
			sig["archive"] = true
			sig["length"] = len(body)
		}

	case "db-sql", "dump-sql":
		text := string(body)
		if strings.Contains(text, "CREATE TABLE") || strings.Contains(text, "INSERT INTO") || strings.Contains(text, "MySQL dump") {
			sig["archive"] = true // the TS backup rule reads signals.archive
		}

	case "wp-config-bak":
		text := string(body)
		if strings.Contains(text, "<?php") && (strings.Contains(text, "DB_PASSWORD") || strings.Contains(text, "define(")) {
			sig["phpSource"] = true // served as text, so the key names are visible; we flag only the fact
		}

	case "swagger", "openapi":
		text := string(body)
		if json.Valid(body) && (strings.Contains(text, `"swagger"`) || strings.Contains(text, `"openapi"`) || strings.Contains(text, `"paths"`)) {
			sig["apiDoc"] = true
		}

	case "graphql":
		text := strings.ToLower(string(body))
		if strings.Contains(text, "graphiql") || strings.Contains(text, "graphql playground") || strings.Contains(text, "apollo sandbox") {
			sig["graphqlPlayground"] = true
		}

	case "metrics":
		text := string(body)
		if strings.Contains(text, "# HELP ") && strings.Contains(text, "# TYPE ") {
			sig["prometheusMetrics"] = true
		}

	case "pprof":
		if strings.Contains(string(body), "Types of profiles available:") {
			sig["goPprof"] = true
		}

	case "expvar":
		text := string(body)
		if json.Valid(body) && (strings.Contains(text, `"cmdline"`) || strings.Contains(text, `"memstats"`)) {
			sig["goExpvar"] = true
		}

	case "docker-compose":
		text := string(body)
		if strings.Contains(text, "services:") && (strings.Contains(text, "image:") || strings.Contains(text, "build:")) {
			sig["dockerCompose"] = true
		}
	}
}

// firstLine returns the first line of body, trimmed of surrounding whitespace.
func firstLine(body []byte) string {
	s := string(body)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	return strings.TrimSpace(s)
}

func isHex40(s string) bool {
	if len(s) != 40 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') && (c < 'A' || c > 'F') {
			return false
		}
	}
	return true
}

// gitConfigRemoteHost pulls the host out of the first `url = ...` line of a
// git config, stripping any embedded credentials. It returns "" if there is none.
func gitConfigRemoteHost(text string) string {
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(raw)
		rest, ok := strings.CutPrefix(line, "url")
		if !ok {
			continue
		}
		rest = strings.TrimSpace(rest)
		rest, ok = strings.CutPrefix(rest, "=")
		if !ok {
			continue
		}
		return hostOf(strings.TrimSpace(rest))
	}
	return ""
}

// hostOf extracts the host from a git remote URL, discarding any userinfo, port
// or path. It handles both scheme URLs (https://, ssh://) and scp-like
// git@host:path forms, and never returns a password.
func hostOf(raw string) string {
	if strings.Contains(raw, "://") {
		if u, err := url.Parse(raw); err == nil && u.Hostname() != "" {
			return u.Hostname() // Hostname() drops userinfo and port
		}
	}
	// scp-like syntax: [user@]host:path
	if at := strings.LastIndex(raw, "@"); at >= 0 {
		raw = raw[at+1:]
	}
	if i := strings.IndexAny(raw, ":/"); i >= 0 {
		raw = raw[:i]
	}
	return clip(strings.TrimSpace(raw), 253)
}

// snippetOf returns at most n bytes of body with control characters removed. It
// exists for subdomain-takeover fingerprinting on the TypeScript side, so it is
// deliberately small and carries no structure of its own.
func snippetOf(body []byte, n int) string {
	if len(body) > n {
		body = body[:n]
	}
	return clean(string(body))
}
