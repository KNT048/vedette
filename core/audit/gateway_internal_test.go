package audit

import (
	"strings"
	"testing"
)

func TestDefaultGateway(t *testing.T) {
	t.Parallel()
	routes := "Iface\tDestination\tGateway\tFlags\neth0\t0000580A\t00000000\t0001\neth0\t00000000\t0100580A\t0003\n"
	if got := defaultGateway(strings.NewReader(routes)).String(); got != "10.88.0.1" {
		t.Fatalf("gateway = %s", got)
	}
}
