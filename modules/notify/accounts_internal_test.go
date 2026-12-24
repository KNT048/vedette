package notify

import (
	"slices"
	"strings"
	"testing"

	"github.com/knt048/vedette/core/health"
)

// The account incidents are left out by a constant list: it is the catalogue's.
func TestTheAccountCodesAreTheCataloguesAccounts(t *testing.T) {
	t.Parallel()
	var codes []string
	for _, e := range health.Catalogue() {
		if e.Area == health.AreaAccounts {
			codes = append(codes, "'"+string(e.Code)+"'")
		}
	}
	want := strings.Split(accountCodes, ", ")
	slices.Sort(want)
	slices.Sort(codes)
	if !slices.Equal(want, codes) {
		t.Fatalf("accountCodes = %v, the catalogue has %v", want, codes)
	}
}
