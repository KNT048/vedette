package productid

import "testing"

// A name states a pre-release channel by a channel word its product's own name does not hold.
func TestPreReleaseChannel(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ name, product, want string }{
		{"example-browser-beta", "Example Browser", "beta"},
		{"Example Browser Canary", "Example Browser", "canary"},
		{"example-browser-unstable", "Example Browser", "unstable"},
		{"Example Browser Insiders", "Example Browser", "insiders"},
		{"Example Browser", "Example Browser", ""},
		{"example-browser-stable", "Example Browser", ""},
		{"Example Dev Studio", "Dev Studio", ""},
		{"Example Dev Studio Preview", "Dev Studio", "preview"},
		{"betamax-player", "Betamax Player", ""},
	} {
		if got := PreReleaseChannel(c.name, c.product); got != c.want {
			t.Errorf("%q of %q = %q, want %q", c.name, c.product, got, c.want)
		}
	}
}
