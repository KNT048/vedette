package productid

import "testing"

// A package row keeps the product's own name as its display: its build is read from its package name.
func TestBuildOf(t *testing.T) {
	t.Parallel()
	for name, want := range map[string]string{
		"temurin-17-jre":              "Temurin",
		"zulu17-ca":                   "Zulu",
		"java-17-amazon-corretto-jdk": "Corretto",
		"msopenjdk-17":                "Microsoft",
		"openjdk-17-jre-headless":     "OpenJDK",
		"Java SE":                     "",
		"jdk-17":                      "Oracle",
		"runtime-17":                  "",
	} {
		if got := BuildOf("oracle|java se", name); got != want {
			t.Errorf("BuildOf(%q) = %q, want %q", name, got, want)
		}
	}
	if got := BuildOf("nobody|nothing", "temurin-17-jre"); got != "" {
		t.Errorf("a product the catalogue does not know: %q", got)
	}
	if p, ok := Resolve(Linux, "msopenjdk-17", "", ""); !ok || p.ID != "openjdk" || p.Distribution != "Microsoft" {
		t.Errorf("Microsoft's package: %+v %v", p, ok)
	}
}
