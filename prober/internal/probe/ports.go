package probe

// Grant-gated TCP port and banner observation beyond 80/443.
// Only runs when the grant permits grant.OpPorts. Every connection goes through
// s.acquire (scope, expiry, rate limit, budget), s.dial (netguard public IP
// check), and records a tcp receipt. Probes are strictly read-only and bounded.

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"
)

//go:generate cp ../../../spec/inspect-ports.json inspect-ports.json
//go:embed inspect-ports.json
var portSpecJSON []byte

type portSpecEntry struct {
	Port     int    `json:"port"`
	Service  string `json:"service"`
	Category string `json:"category"`
	Probe    string `json:"probe"` // connect | banner | mysql | redis | memcached | http-version | http-root
}

type portSpec struct {
	Ports []portSpecEntry `json:"ports"`
}

var portAllowlist = func() portSpec {
	var spec portSpec
	if err := json.Unmarshal(portSpecJSON, &spec); err != nil {
		panic("probe: embedded inspect-ports.json is invalid: " + err.Error())
	}
	seen := map[int]bool{}
	for _, p := range spec.Ports {
		if p.Port <= 0 || p.Port > 65535 || p.Port == 80 || p.Port == 443 || seen[p.Port] {
			panic(fmt.Sprintf("probe: invalid or duplicate port in inspect-ports.json: %d", p.Port))
		}
		if p.Service == "" || p.Category == "" {
			panic(fmt.Sprintf("probe: port %d missing service or category", p.Port))
		}
		seen[p.Port] = true
	}
	return spec
}()

// PortResult matches packages/core/src/types.ts PortResult.
type PortResult struct {
	Port     int    `json:"port"`
	Service  string `json:"service"`
	Category string `json:"category"`
	Status   string `json:"status"` // open | refused | timeout | unreachable | error | budget
	Banner   string `json:"banner,omitempty"`
	Unauth   bool   `json:"unauth,omitempty"`
}

const (
	portDialCap   = 2500 * time.Millisecond
	portBannerCap = 750 * time.Millisecond
	maxBannerRead = 512
)

func (s *Session) probePorts(ctx context.Context, host string, addr netip.Addr) []PortResult {
	results := make([]PortResult, len(portAllowlist.Ports))
	sem := make(chan struct{}, 4)
	var wg sync.WaitGroup
	for i, entry := range portAllowlist.Ports {
		sem <- struct{}{}
		wg.Add(1)
		go func(idx int, p portSpecEntry) {
			defer wg.Done()
			defer func() { <-sem }()
			results[idx] = s.probePort(ctx, host, addr, p)
		}(i, entry)
	}
	wg.Wait()
	slices.SortFunc(results, func(a, b PortResult) int { return a.Port - b.Port })
	return results
}

func (s *Session) probePort(ctx context.Context, host string, addr netip.Addr, p portSpecEntry) PortResult {
	out := PortResult{Port: p.Port, Service: p.Service, Category: p.Category}
	if err := s.acquire(ctx, host, false); err != nil {
		out.Status = classify(err)
		return out
	}
	start := time.Now()
	timeout := min(s.e.Timeout, portDialCap)
	dctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	conn, err := s.dial(dctx, host, addr, p.Port)
	if err != nil {
		status := classify(err)
		out.Status = status
		s.record(Receipt{
			Proto: "tcp", Host: host, Address: addr.String(), Port: p.Port,
			Detail: "TCP connect " + p.Service, Outcome: status,
		}, start)
		return out
	}
	defer conn.Close()

	out.Status = "open"
	banner, unauth := readServiceBanner(conn, host, p.Probe)
	out.Banner = banner
	out.Unauth = unauth

	outcome := "open"
	if unauth {
		outcome = "open (unauth)"
	}
	s.record(Receipt{
		Proto: "tcp", Host: host, Address: addr.String(), Port: p.Port,
		Detail: "TCP connect " + p.Service, Outcome: outcome,
	}, start)
	return out
}

// readServiceBanner performs a strictly read-only, bounded banner grab on an
// already-connected socket. Never sends destructive commands or credentials.
func readServiceBanner(conn net.Conn, host, kind string) (banner string, unauth bool) {
	if kind == "connect" {
		return "", false
	}
	_ = conn.SetDeadline(time.Now().Add(portBannerCap))
	switch kind {
	case "banner":
		buf := make([]byte, maxBannerRead)
		n, _ := conn.Read(buf)
		if n > 0 {
			return clip(firstLine(buf[:n]), 200), false
		}
	case "mysql":
		buf := make([]byte, maxBannerRead)
		n, _ := conn.Read(buf)
		if v := parseMySQLGreeting(buf[:n]); v != "" {
			return clip("MySQL/"+v, 120), false
		}
	case "redis":
		if _, err := conn.Write([]byte("PING\r\n")); err == nil {
			buf := make([]byte, 128)
			n, _ := conn.Read(buf)
			line := strings.TrimSpace(string(buf[:n]))
			if strings.HasPrefix(line, "+PONG") {
				return "Redis (no auth)", true
			}
			if strings.HasPrefix(line, "-NOAUTH") || strings.HasPrefix(line, "-ERR") {
				return "Redis (auth required)", false
			}
		}
	case "memcached":
		if _, err := conn.Write([]byte("version\r\n")); err == nil {
			buf := make([]byte, 128)
			n, _ := conn.Read(buf)
			line := firstLine(buf[:n])
			if strings.HasPrefix(line, "VERSION ") {
				ver := strings.TrimSpace(strings.TrimPrefix(line, "VERSION "))
				return clip("Memcached/"+ver, 120), true
			}
		}
	case "http-version":
		// Read-only GET /version for unencrypted Docker Engine API (2375).
		req := fmt.Sprintf("GET /version HTTP/1.0\r\nHost: %s\r\nUser-Agent: Aegis\r\n\r\n", host)
		if _, err := conn.Write([]byte(req)); err == nil {
			raw, _ := io.ReadAll(io.LimitReader(conn, 2048))
			if bytes.Contains(raw, []byte("200 OK")) && bytes.Contains(raw, []byte(`"ApiVersion"`)) {
				ver := extractJSONString(raw, "Version")
				if ver != "" {
					return clip("Docker/"+ver, 120), true
				}
				return "Docker Engine API (unauth)", true
			}
		}
	case "http-root":
		// Read-only GET / for Elasticsearch (9200).
		req := fmt.Sprintf("GET / HTTP/1.0\r\nHost: %s\r\nUser-Agent: Aegis\r\n\r\n", host)
		if _, err := conn.Write([]byte(req)); err == nil {
			raw, _ := io.ReadAll(io.LimitReader(conn, 2048))
			if bytes.Contains(raw, []byte("200 OK")) && bytes.Contains(raw, []byte(`"cluster_name"`)) {
				ver := extractJSONString(raw, "number")
				if ver != "" {
					return clip("Elasticsearch/"+ver, 120), true
				}
				return "Elasticsearch (unauth)", true
			}
		}
	}
	return "", false
}

// parseMySQLGreeting extracts the server version from a MySQL initial handshake
// packet: 4-byte header, 1-byte protocol version (0x0a), then NUL-terminated version.
func parseMySQLGreeting(b []byte) string {
	if len(b) < 7 || b[4] != 0x0a {
		return ""
	}
	rest := b[5:]
	end := bytes.IndexByte(rest, 0)
	if end <= 0 || end > 64 {
		return ""
	}
	return clean(string(rest[:end]))
}

func extractJSONString(raw []byte, key string) string {
	idx := bytes.Index(raw, []byte("\r\n\r\n"))
	if idx < 0 {
		return ""
	}
	var m map[string]any
	if err := json.Unmarshal(raw[idx+4:], &m); err != nil {
		return ""
	}
	if v, ok := m[key].(string); ok {
		return clean(v)
	}
	if ver, ok := m["version"].(map[string]any); ok {
		if v, ok := ver[key].(string); ok {
			return clean(v)
		}
	}
	return ""
}
