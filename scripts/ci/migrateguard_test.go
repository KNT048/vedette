package main

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// A test database is migrated once per process (storetest.Migrated); a store.Migrate in a test file or a *test helper package says why
// it stays.
func TestNoTestMigratesForEveryTest(t *testing.T) {
	t.Parallel()
	got, err := perTestMigrations(repoRoot, repoPackageDirs(t))
	if err != nil {
		t.Fatal(err)
	}
	for _, g := range got {
		t.Errorf("%s: store.Migrate in a test runs for every test: use storetest.Migrated (it copies a migrated database), or say why it stays with a comment %q on the line or the line above", g, "// migrates on purpose: <why>")
	}
}

func TestPerTestMigrationsFindsUnmarkedCalls(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	write := func(rel, body string) {
		t.Helper()
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	const head = "package %s\nimport \"github.com/knt048/vedette/core/store\"\nfunc f() {\n"
	// production code and a helper package that is not named *test may migrate
	write("modules/x/x.go", fmt.Sprintf(head, "x")+"\t_ = store.Migrate()\n}\n")
	write("modules/other/o.go", fmt.Sprintf(head, "other")+"\t_ = store.Migrate()\n}\n")
	// a test file: a bare call (line 4), the mark above, the mark on the line, a mark two lines above (line 10), another receiver
	write("modules/x/a_test.go", fmt.Sprintf(head, "x")+
		"\t_ = store.Migrate()\n"+
		"\t// migrates on purpose: the test is about the migration\n\t_ = store.Migrate()\n"+
		"\t_ = store.Migrate() // migrates on purpose: rows first\n"+
		"\t// migrates on purpose: too far\n\n\t_ = store.Migrate()\n"+
		"\t_ = other.Migrate()\n}\n")
	// a helper package named *test
	write("core/authtest/h.go", fmt.Sprintf(head, "authtest")+"\t_ = store.Migrate()\n}\n")
	got, err := perTestMigrations(root, []string{"modules/x", "modules/other", "core/authtest"})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"core/authtest/h.go:4", "modules/x/a_test.go:10", "modules/x/a_test.go:4"} // sorted as text
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Errorf("perTestMigrations = %v, want %v", got, want)
	}
}
