package health_test

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/knt048/vedette/core/health"
)

func TestEveryConditionIsComplete(t *testing.T) {
	codeRE := regexp.MustCompile(`^[a-z]+\.[a-z_]+$`)
	seen, titles := map[health.Code]bool{}, map[string]bool{}
	for _, e := range health.Catalogue() {
		if !codeRE.MatchString(string(e.Code)) || seen[e.Code] {
			t.Errorf("%s: a code is area.name and used once", e.Code)
		}
		seen[e.Code] = true
		for name, s := range map[string]string{"title": e.Title, "meaning": e.Meaning, "action": e.Action, "ending": e.EndsWhen} {
			if strings.TrimSpace(s) == "" {
				t.Errorf("%s: no %s", e.Code, name)
			}
		}
		if titles[e.Title] {
			t.Errorf("%s: its title is used by another condition", e.Code)
		}
		titles[e.Title] = true
		if e.Area == "" || e.Grace < 0 {
			t.Errorf("%s: no area, or a negative grace", e.Code)
		}
		if len(e.Levels) == 0 {
			t.Errorf("%s: no level", e.Code)
			continue
		}
		for i, s := range e.Levels {
			if !s.Level.Valid() {
				t.Errorf("%s: unknown level %q", e.Code, s.Level)
			}
			if len(e.Levels) > 1 && s.When == "" {
				t.Errorf("%s: level %s does not say which case it is", e.Code, s.Level)
			}
			if s.After > 0 && (i == 0 || s.Level.Rank() <= e.Levels[i-1].Level.Rank() || s.After <= e.Grace) {
				t.Errorf("%s: a timed step raises the level of an open episode", e.Code)
			}
		}
		if got, ok := health.Lookup(e.Code); !ok || got.Title != e.Title {
			t.Errorf("%s: Lookup does not find it", e.Code)
		}
	}
}

// A condition nothing reports is a promise the box does not keep: each code is named by some code outside the catalogue.
func TestEveryConditionHasAProducer(t *testing.T) {
	var src strings.Builder
	for _, top := range []string{"../../cmd", "../../modules", "../../core"} {
		err := filepath.WalkDir(top, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") || strings.HasSuffix(path, "catalogue.go") {
				return err
			}
			b, err := os.ReadFile(path) //nolint:gosec // G122: the repository's own sources
			src.Write(b)
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, e := range health.Catalogue() {
		if !strings.Contains(src.String(), `"`+string(e.Code)+`"`) {
			t.Errorf("%s: nothing reports it", e.Code)
		}
	}
}

// Every condition's area is one a check can register, and a check is refused when it is malformed.
func TestRegistry(t *testing.T) {
	run := func(context.Context) ([]health.Problem, bool, error) { return nil, true, nil }
	r := health.NewRegistry()
	for _, e := range health.Catalogue() {
		c := health.Check{Name: "core/" + strings.ReplaceAll(string(e.Code), ".", "-"), Area: e.Area, Module: "core", Codes: []health.Code{e.Code}, Run: run}
		if err := r.Add(c); err != nil {
			t.Fatalf("%s: %v", e.Code, err)
		}
	}
	if len(r.Checks()) != len(health.Catalogue()) {
		t.Fatalf("checks = %d", len(r.Checks()))
	}
	good := health.Check{Name: "logs/sources", Area: health.AreaLogs, Module: "logs", Codes: []health.Code{"logs.source_silent"}, Needs: []health.Need{health.NeedSensor}, Run: run}
	if err := r.Add(good); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*health.Check){
		"twice":        func(*health.Check) {},
		"name":         func(c *health.Check) { c.Name = "sources" },
		"area":         func(c *health.Check) { c.Name, c.Area = "logs/b", "nowhere" },
		"module":       func(c *health.Check) { c.Name, c.Module = "logs/c", "" },
		"run":          func(c *health.Check) { c.Name, c.Run = "logs/d", nil },
		"no code":      func(c *health.Check) { c.Name, c.Codes = "logs/e", nil },
		"unknown code": func(c *health.Check) { c.Name, c.Codes = "logs/f", []health.Code{"logs.none"} },
		"unknown part": func(c *health.Check) { c.Name, c.Needs = "logs/g", []health.Need{"printer"} },
	} {
		c := good
		change(&c)
		if err := r.Add(c); !errors.Is(err, health.ErrInvalid) {
			t.Errorf("%s: Add = %v, want ErrInvalid", name, err)
		}
	}
}
