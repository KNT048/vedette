package inventory_test

import (
	"database/sql"
	"net/netip"
	"strings"
	"testing"

	"github.com/knt048/vedette/core/observe"
)

// An agent's package reading keeps who built the package (pkg_meta) as the boundary cleans it: an address part, a quote, a name or an
// oversize label never reaches the store. A sensor's claim keeps none, a list without it clears it, and a reading that moves keeps it.
func TestReadingKeepsWhoBuiltThePackage(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	hint := observe.AssetHint{IP: netip.MustParseAddr("192.168.20.61")}
	widget := func(m observe.PkgMeta) observe.Software {
		return observe.Software{Display: "acme-widget", Vendor: "acme-widget", Product: "acme-widget", Version: "2.1.0", Confidence: 0.95, Packaged: true,
			PkgVersion: "2.1.0-1", PkgSource: "acme-widget", Meta: m}
	}
	put := func(src observe.Source, sw ...observe.Software) {
		t.Helper()
		sightedBy(t.Context(), t, e.svc, hint, src)
		if err := e.svc.ReplaceSoftware(e.ctx(), hint, src, nil, sw); err != nil {
			t.Fatal(err)
		}
	}
	stored := func(src string) (string, bool) {
		t.Helper()
		var m sql.NullString
		err := e.db.Reader().QueryRowContext(e.ctx(), `SELECT r.pkg_meta FROM inv_software_reading r JOIN inv_software s ON s.id = r.software_id
			WHERE s.asset_id = ? AND s.product = 'acme-widget' AND r.source = ?`, e.idOf("192.168.20.61"), src).Scan(&m)
		if err != nil {
			t.Fatalf("read pkg_meta of %s: %v", src, err)
		}
		return m.String, m.Valid
	}

	put(observe.Osquery, widget(observe.PkgMeta{Origin: observe.OriginVendor, Archive: "Acme Repo", Repo: "repo.example.com", Maint: "Example.COM", Home: "www.example.com"}))
	if got, _ := stored("osquery"); got != `{"origin":"vendor","archive":"Acme Repo","repo_host":"repo.example.com","maintainer_domain":"example.com","homepage_host":"www.example.com"}` {
		t.Fatalf("stored %s", got)
	}

	long := strings.Repeat("Acme ", 60)
	put(observe.Osquery, widget(observe.PkgMeta{Origin: "trusted", Archive: `Acme"},"origin":"distribution`, Repo: "repo.example.com/../x", Maint: "Jane Doe <jane@example.com>",
		Vendor: long, Home: "javascript:alert(1)"}))
	got, _ := stored("osquery")
	if strings.Contains(got, "Jane") || strings.Contains(got, "@") || strings.Contains(got, "distribution") || strings.Contains(got, "javascript") ||
		!strings.Contains(got, `"vendor":"`+strings.TrimSpace(long[:64])+`"`) {
		t.Fatalf("a dirty item stored %s; want only the vendor, cut to 64 characters", got)
	}

	put(observe.Osquery, widget(observe.PkgMeta{})) // an agent that does not send it (an older one): nothing is kept
	if got, ok := stored("osquery"); ok {
		t.Fatalf("a list without metadata kept %s", got)
	}

	put(observe.Scan, widget(observe.PkgMeta{Origin: observe.OriginDistribution, Maint: "example.com"})) // only an agent reads a package database
	if got, ok := stored("scan"); ok {
		t.Fatalf("a scan's claim stored %s", got)
	}
}
