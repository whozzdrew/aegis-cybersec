package scope

import (
	"encoding/json"
	"os"
	"testing"
)

func TestSharedVectors(t *testing.T) {
	raw, err := os.ReadFile("../../../spec/scope-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var vs []struct {
		Name, Root, Host    string
		Subdomains, Allowed bool
		Exclude             []string
	}
	if err := json.Unmarshal(raw, &vs); err != nil {
		t.Fatal(err)
	}
	if len(vs) < 20 {
		t.Fatalf("only %d vectors loaded", len(vs))
	}
	for _, v := range vs {
		t.Run(v.Name, func(t *testing.T) {
			got := Scope{v.Root, v.Subdomains, v.Exclude}.Allows(v.Host)
			if got != v.Allowed {
				t.Errorf("Allows(%q) under %q = %v, want %v", v.Host, v.Root, got, v.Allowed)
			}
		})
	}
}
