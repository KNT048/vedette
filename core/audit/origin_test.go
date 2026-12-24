package audit_test

import (
	"net/netip"
	"testing"

	"github.com/knt048/vedette/core/audit"
	"github.com/knt048/vedette/core/store"
)

func TestOriginTravelsInTheContext(t *testing.T) {
	if o, ok := audit.OriginFrom(t.Context()); ok {
		t.Fatalf("a bare context has origin %+v", o)
	}
	want := audit.Origin{IP: netip.MustParseAddr("192.0.2.7"), Via: audit.ViaWeb, Session: "se_1"}
	ctx := audit.WithOrigin(t.Context(), want)
	if got, ok := audit.OriginFrom(store.Detach(ctx)); !ok || got != want {
		t.Fatalf("OriginFrom = %+v, %v, want %+v", got, ok, want)
	}
}
