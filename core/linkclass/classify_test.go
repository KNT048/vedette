package linkclass

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// Every facts file is classified with the kernel's own facts only; its expectation was checked by hand against what the link is.
func TestClassifyRealFacts(t *testing.T) {
	t.Parallel()
	files, err := filepath.Glob("testdata/facts/*.json")
	if err != nil || len(files) < 15 {
		t.Fatalf("facts files: %d, %v", len(files), err)
	}
	for _, path := range files {
		t.Run(filepath.Base(path), func(t *testing.T) {
			f := loadFacts(t, path)
			b := f.build(t)
			res, err := b.classifier().Classify(b.in)
			if err != nil {
				t.Fatal(err)
			}
			got := map[string]string{}
			for _, l := range f.Links {
				got[l.Name] = string(res.Links[l.Name].Kind)
			}
			if *updateFacts {
				f.Expect = got
				out, _ := json.MarshalIndent(f, "", " ")
				if err := os.WriteFile(path, append(out, '\n'), 0o644); err != nil {
					t.Fatal(err)
				}
				return
			}
			if len(f.Expect) != len(f.Links) {
				t.Fatalf("expectation for %d of %d links", len(f.Expect), len(f.Links))
			}
			for name, want := range f.Expect {
				if got[name] != want {
					t.Errorf("%s: kind %q, want %q", name, got[name], want)
				}
			}
		})
	}
}
