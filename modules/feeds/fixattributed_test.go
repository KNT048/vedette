package feeds

import "testing"

// A record row speaks of a product of its maker under any spelling of the maker: a legal name's words, or a one-word vendor with its
// kind of company, are spelling.
func TestFixAttributed_AnySpellingOfTheMaker(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		rv, rp, vendor, product string
		want                    bool
	}{
		{"Fortinet, Inc.", "FortiOS IPS Engine", "fortinet", "fortios", true},
		{"brotherindustries", "HL-L2350DW", "Brother", "printer firmware", true},
		{"Fortra", "GoAnywhere", "fortinet", "fortios", false},
	} {
		if got := fixAttributed(tc.rv, tc.rp, tc.vendor, tc.product); got != tc.want {
			t.Errorf("%s %s for %s %s: %v, want %v", tc.rv, tc.rp, tc.vendor, tc.product, got, tc.want)
		}
	}
}
