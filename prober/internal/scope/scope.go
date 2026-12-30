// Package scope decides whether a hostname may be contacted. The TypeScript
// implementation in packages/core must agree with this one; both run the
// shared vectors in spec/scope-vectors.json.
package scope

import "strings"

// Scope is a verified root domain plus the restrictions placed on it.
type Scope struct {
	Root       string
	Subdomains bool
	Exclude    []string // each entry removes that name and everything below it
}

// ValidHostname reports whether s is a canonical lower-case ASCII hostname.
// Underscores are allowed because DNS control names such as _dmarc use them.
func ValidHostname(s string) bool {
	if len(s) == 0 || len(s) > 253 {
		return false
	}
	labels := strings.Split(s, ".")
	if len(labels) < 2 {
		return false
	}
	for _, l := range labels {
		if len(l) == 0 || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return false
		}
		for i := 0; i < len(l); i++ {
			c := l[i]
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' && c != '_' {
				return false
			}
		}
	}
	// An all-numeric final label means an IP address, never a hostname.
	last := labels[len(labels)-1]
	return strings.Trim(last, "0123456789") != ""
}

// Within reports whether host equals root or sits below it on a label boundary.
func Within(host, root string) bool {
	return host == root || strings.HasSuffix(host, "."+root)
}

// Allows is the single decision point for "may we touch this name?".
func (s Scope) Allows(host string) bool {
	if !ValidHostname(host) || !ValidHostname(s.Root) {
		return false
	}
	if host != s.Root && !(s.Subdomains && Within(host, s.Root)) {
		return false
	}
	for _, x := range s.Exclude {
		if Within(host, x) {
			return false
		}
	}
	return true
}
