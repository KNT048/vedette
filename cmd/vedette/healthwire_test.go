package main

import (
	"context"
	"slices"
	"testing"

	"github.com/knt048/vedette/core/health"
)

// Every check the box wires registers (each code is in the catalogue, no name twice) and reads a new box without failing and
// without finding a problem.
func TestWiringTheSystemLogChecksRegisterAndAQuietBoxHasNoProblem(t *testing.T) {
	s := newStackWith(t, func(d *deps) { d.DataDir = t.TempDir() })
	reg, err := healthChecks(t.Context(), *s.d, healthParts{})
	if err != nil {
		t.Fatal(err)
	}
	s.idle()
	checks := reg.Checks()
	if len(checks) < 40 {
		t.Fatalf("%d checks registered", len(checks))
	}
	box := healthBox{d: s.d} // a container-only install with no sensor: the parts that are not there are not read
	var covered []health.Code
	for _, c := range checks {
		covered = append(covered, c.Codes...)
		if c.Module != "core" && !box.Enabled(c.Module) || slices.ContainsFunc(c.Needs, func(n health.Need) bool { return !box.Installed(n) }) {
			continue
		}
		ctx, cancel := context.WithTimeout(t.Context(), 30e9)
		problems, _, err := c.Run(ctx)
		cancel()
		if err != nil {
			t.Errorf("%s: %v", c.Name, err)
		}
		for _, p := range problems {
			if !p.Unknown {
				t.Errorf("%s reports %s on a new box: %s %s", c.Name, p.Code, p.Object, p.Detail)
			}
		}
	}
	t.Logf("%d checks, %d codes", len(checks), len(covered))
}
