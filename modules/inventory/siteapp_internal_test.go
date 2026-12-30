package inventory

import "testing"

// A web site a browser installed as an app has a page's title, and the release in it is the server's, not a program's on this computer: the
// line keeps the browser's constant version, by which it is known. A program's name still gives the release its installer left out.
func TestIdentify_ASitesTitleGivesNoRelease(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ maker, name, version, want string }{
		{"db.corp.example", "phpMyAdmin 5.2.1", "1.0.0.0", "1.0.0.0"}, {`Google\Chrome`, "Acme Reports 2024.1", "1.0", "1.0"},
		{"OSGeo", "GDAL 3.10.0 (MSVC 2022 Win64)", "1.0.0.0", "3.10.0"}, {"Acme Reports 2024.1", "Acme Reports 2024.1", "1.0", "2024.1"},
	} {
		if _, got := identify(SoftwareItem{Display: c.name, Vendor: c.maker, Product: c.name, Version: c.version}, "osquery"); got != c.want {
			t.Errorf("%q by %q at %s is read as %q, want %q", c.name, c.maker, c.version, got, c.want)
		}
	}
}
