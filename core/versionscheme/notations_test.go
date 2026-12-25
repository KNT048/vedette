package versionscheme

import (
	"slices"
	"strings"
	"testing"

	catalogdata "github.com/knt048/vedette/content/catalog"
)

// Every row of notations.json loads, with its maker's page, and orders its own test rows as they state (readNotation checks each one).
func TestNotations_EveryRowsOwnExamples(t *testing.T) {
	t.Parallel()
	ns, err := parseNotations(catalogdata.Notations)
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, n := range ns {
		ids = append(ids, n.id)
		if s, ok := NotationScheme(notationPrefix + n.id); !ok || s.Name != n.scheme.Name {
			t.Errorf("%s: no scheme of its name", n.id)
		}
	}
	if want := []string{"dlink-build", "checkpoint-take", "sonicwall-sv", "tenda-region", "brother-model-letter", "qnap-build", "minio-release"}; !slices.Equal(ids, want) {
		t.Errorf("rows %v, want %v", ids, want)
	}
}

// A row is data that changes verdicts: without the maker's page, without test rows (a "?" among them), with a group its grammar lacks,
// or with a test row its grammar does not order as stated, the file does not load.
func TestNotations_ARowWithoutProofOrTestsFailsToLoad(t *testing.T) {
	t.Parallel()
	good := `{"id":"x","vendors":["acme"],"re":"^(?P<line>[0-9]+\\.[0-9]+)(?:b(?P<build>[0-9]+))?$","line":"line","build":["build"],"claims":["build"],
		"missing":"unknown","proof":{"url":"https://example.test/notes","why":"Acme writes its build after a b."},
		"tests":[["1.2b3","<","1.2b4"],["1.2","?","1.2b4"]]}`
	if _, err := parseNotations([]byte(`{"notations":[` + good + `]}`)); err != nil {
		t.Fatalf("the well-formed row: %v", err)
	}
	for name, row := range map[string]string{
		"no proof":              strings.Replace(good, `"https://example.test/notes"`, `""`, 1),
		"proof not https":       strings.Replace(good, `"https://example.test/notes"`, `"http://example.test/notes"`, 1),
		"no tests":              strings.Replace(good, `[["1.2b3","<","1.2b4"],["1.2","?","1.2b4"]]`, `[]`, 1),
		"no unordered test":     strings.Replace(good, `["1.2","?","1.2b4"]`, `["1.2b5",">","1.2b4"]`, 1),
		"a wrong test":          strings.Replace(good, `["1.2b3","<","1.2b4"]`, `["1.2b3",">","1.2b4"]`, 1),
		"a test it cannot read": strings.Replace(good, `["1.2b3","<","1.2b4"]`, `["one","<","1.2b4"]`, 1),
		"a group it lacks":      strings.Replace(good, `"claims":["build"]`, `"claims":["region"]`, 1),
		"not anchored":          strings.Replace(good, `"re":"^(`, `"re":"(`, 1),
		"a misspelt key":        strings.Replace(good, `"claims":`, `"claim":`, 1),
	} {
		if _, err := parseNotations([]byte(`{"notations":[` + row + `]}`)); err == nil {
			t.Errorf("%s: loaded", name)
		}
	}
	// a row that orders every pair it reads (no build, no variant) has no unordered pair to show: it loads without a "?" row
	whole := `{"id":"y","vendors":["acme"],"re":"^(?P<line>[0-9]+\\.[0-9]+)(?:\\((?P<tag>[A-Z])\\))?$","line":"line","claims":["tag"],
		"proof":{"url":"https://example.test/notes","why":"Acme adds the model's letter."},"tests":[["1.2(A)","<","1.3"],["1.2","=","1.2(A)"]]}`
	if _, err := parseNotations([]byte(`{"notations":[` + whole + `]}`)); err != nil {
		t.Errorf("a row that orders every pair: %v", err)
	}
	if _, err := parseNotations([]byte(`{"notations":[` + good + `]}{"notations":[]}`)); err == nil {
		t.Error("data after the table: loaded")
	}
}

// A notation claims only its maker's versions written in it: the same text of another maker, and the maker's plain versions, stay with the
// generic comparison, and the notations are no schemes of the product catalogue (Names, Lookup), so nothing that reads those changes.
func TestNotations_GenericVersionsUnchanged(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		vendor string
		texts  []string
		want   string
	}{
		{"D-Link", []string{"1.14", "1.15"}, ""},
		{"Acme", []string{"1.14b06"}, ""},
		{"D-Link", []string{"1.14", "1.14b06"}, "notation:dlink-build"},
		{"dlink", []string{"v1.01b05-01"}, "notation:dlink-build"},
		{"TRENDnet", []string{"1.03B01"}, "notation:dlink-build"},
		{"Check Point", []string{"R81.20 Jumbo Hotfix Accumulator Take 54"}, "notation:checkpoint-take"},
		{"SonicWall", []string{"10.2.1.2", "10.2.1.2"}, ""},
		{"SonicWall", []string{"10.2.1.2-24sv"}, "notation:sonicwall-sv"},
		{"Tenda", []string{"15.03.05.18"}, ""},
		{"Tenda", []string{"15.03.05.20_multi"}, "notation:tenda-region"},
		{"Brother", []string{"1.20", "1.21"}, ""},
		{"Brother Industries", []string{"1.21", "1.20(L)"}, "notation:brother-model-letter"},
		{"brotherindustries", []string{"1.74(ZE)"}, "notation:brother-model-letter"},
		{"Acme", []string{"1.20(L)"}, ""},
	} {
		s, ok := NotationFor(c.vendor, c.texts...)
		got := ""
		if ok {
			got = s.Name
		}
		if got != c.want {
			t.Errorf("NotationFor(%q, %q) = %q, want %q", c.vendor, c.texts, got, c.want)
		}
	}
	for _, n := range Names() {
		if strings.HasPrefix(n, notationPrefix) {
			t.Errorf("a notation among the catalogue's schemes: %s", n)
		}
	}
	if _, ok := Lookup("notation:dlink-build"); ok {
		t.Error("Lookup finds a notation")
	}
	if c, ok := notationOrder(t, "notation:dlink-build", "1.14", "1.14b06"); ok {
		t.Errorf("1.14 against 1.14b06 ordered %d", c)
	}
}

func notationOrder(t *testing.T, name, a, b string) (int, bool) {
	t.Helper()
	s, ok := NotationScheme(name)
	if !ok {
		t.Fatalf("no notation %s", name)
	}
	return s.OrderTexts(a, b)
}
