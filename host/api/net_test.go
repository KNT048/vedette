package api_test

import (
	"os"
	"regexp"
	"slices"
	"testing"

	"github.com/knt048/vedette/host/api"
)

// Every NetShape constant is in NetShapes, so core, the screen and the host's tests know it.
func TestNetShapeConstantsAreListed(t *testing.T) {
	t.Parallel()
	src, err := os.ReadFile("net.go")
	if err != nil {
		t.Fatal(err)
	}
	consts := regexp.MustCompile(`(?m)^\s+NetShape\w+\s+=\s+"([a-z0-9_]+)"`).FindAllStringSubmatch(string(src), -1)
	if len(consts) < 20 {
		t.Fatalf("only %d constants found", len(consts))
	}
	for _, c := range consts {
		if !slices.Contains(api.NetShapes, c[1]) {
			t.Errorf("%s is not in api.NetShapes", c[1])
		}
	}
	if len(consts) != len(api.NetShapes) {
		t.Errorf("%d constants, %d listed", len(consts), len(api.NetShapes))
	}
}
