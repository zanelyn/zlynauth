package main

import (
	"strings"
	"testing"

	"github.com/zanelyn/go-foundation/architecture"
)

func TestListModules(t *testing.T) {
	policy := projectPolicy()
	policy.Modules = append(policy.Modules, architecture.Module{Directory: "extra/consumer"})
	var out strings.Builder
	if err := listModules(&out, policy.Modules); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(out.String(), "\n"), "\n")
	if len(lines) != len(policy.Modules) {
		t.Fatalf("listed %d directories for %d modules", len(lines), len(policy.Modules))
	}
	for i, module := range policy.Modules {
		if lines[i] != module.Directory {
			t.Errorf("directory %d = %q, want %q", i, lines[i], module.Directory)
		}
	}
}
