package ops

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/knt048/vedette/host/api"
)

func TestBigCoreFollowsTheHostRAM(t *testing.T) {
	t.Parallel()
	gib := func(g float64) string {
		return fmt.Sprintf("MemTotal:       %d kB\nMemFree: 1 kB\n", int64(g*1024*1024))
	}
	for name, tc := range map[string]struct {
		meminfo string
		want    bool
	}{
		"3.8 GiB":       {gib(3.8), false},
		"5.6 GiB":       {gib(5.6), false},
		"6.4 GiB":       {gib(6.4), false},
		"exactly 6.5":   {gib(6.5), true},
		"7.0 GiB":       {gib(7), true},
		"7.4 GiB":       {gib(7.4), true},
		"15.5 GiB":      {gib(15.5), true},
		"empty":         {"", false},
		"no MemTotal":   {"MemFree: 99999999 kB\n", false},
		"not a number":  {"MemTotal: lots kB\n", false},
		"no unit":       {"MemTotal: 99999999\n", false},
		"huge garbage":  {"MemTotal: 99999999999999999999999 kB\n", false},
		"negative":      {"MemTotal: -8388608 kB\n", false},
	} {
		if got := bigCoreFor([]byte(tc.meminfo)); got != tc.want {
			t.Errorf("%s: %t, want %t", name, got, tc.want)
		}
	}
	if bigCoreHost(filepath.Join(t.TempDir(), "meminfo")) {
		t.Error("a missing meminfo must give the small cap")
	}
	p := filepath.Join(t.TempDir(), "meminfo")
	if err := os.WriteFile(p, []byte(gib(7.2)), 0o600); err != nil {
		t.Fatal(err)
	}
	if !bigCoreHost(p) {
		t.Error("a 7.2 GiB meminfo file must give the big cap")
	}
}

// The big unit differs from the small one in the two memory lines only, and a unit of either size is ours on a host of
// either size: stale when it is not the size this host calls for, so the next unit write moves it.
func TestCoreUnitOfEitherMemorySizeIsOurs(t *testing.T) {
	t.Parallel()
	small, err := renderUnit(api.ServiceCore, goldFill(true))
	if err != nil {
		t.Fatal(err)
	}
	bf := goldFill(true)
	bf.BigCore = true
	big, err := renderUnit(api.ServiceCore, bf)
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range []string{"--memory=4g --memory-swap=4g", "Environment=GOMEMLIMIT=3600MiB\n"} {
		if !bytes.Contains(big, []byte(line)) || bytes.Contains(small, []byte(line)) {
			t.Errorf("%q must be in the big unit only", line)
		}
	}
	for hostBig, units := range map[bool]struct{ own, other []byte }{false: {small, big}, true: {big, small}} {
		o := legacyOps(t)
		o.bigCore = hostBig
		if _, _, stale, err := o.ourUnitAge(api.ServiceCore, units.own); err != nil || stale {
			t.Errorf("host big=%t, own size: stale=%t %v", hostBig, stale, err)
		}
		if _, _, stale, err := o.ourUnitAge(api.ServiceCore, units.other); err != nil || !stale {
			t.Errorf("host big=%t, other size: stale=%t %v", hostBig, stale, err)
		}
		// A stop keeps the cap the unit has.
		got, err := o.ownTemplate(api.ServiceCore, units.other, goldA, true, false)
		wantMem := "--memory=2g"
		if !hostBig {
			wantMem = "--memory=4g"
		}
		if err != nil || !bytes.Contains(got, []byte(wantMem)) || bytes.Contains(got, []byte("[Install]")) {
			t.Errorf("host big=%t ownTemplate: %v", hostBig, err)
		}
	}
}

// The big unit has its own golden files, next to the small ones (UPDATE_GOLDEN=1 rewrites them).
func TestBigCoreUnitMatchesTheGoldenFiles(t *testing.T) {
	t.Parallel()
	for _, install := range []bool{true, false} {
		f := goldFill(install)
		f.BigCore = true
		got, err := renderUnit(api.ServiceCore, f)
		if err != nil {
			t.Fatal(err)
		}
		name := "core.bigmem.container"
		if !install {
			name = "core.bigmem.noinstall.container"
		}
		path := filepath.Join("testdata", "units", name)
		if os.Getenv("UPDATE_GOLDEN") == "1" {
			if err := os.WriteFile(path, got, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		want, err := os.ReadFile(path) //nolint:gosec // a golden file under testdata
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Errorf("%s differs:\n%s", name, got)
		}
	}
}
