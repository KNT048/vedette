package productid

import (
	"slices"
	"testing"
)

func TestNameKeys_AKindWordIsNotPartOfTheProduct(t *testing.T) {
	t.Parallel()
	share := func(a, b [2]string) bool {
		ka := NameKeys(a[0], a[1])
		return slices.ContainsFunc(NameKeys(b[0], b[1]), func(k string) bool { return slices.Contains(ka, k) })
	}
	for _, c := range []struct {
		a, b [2]string
		want bool
	}{
		{[2]string{"dlink", "dir-600_firmware"}, [2]string{"D-Link", "DIR-600"}, true},
		{[2]string{"acme", "box"}, [2]string{"acme", "box_hardware"}, true},
		{[2]string{"siemens", "simatic_s7-1500"}, [2]string{"Siemens", "SIMATIC S7-1500"}, true},
		{[2]string{"acme", "box"}, [2]string{"acme", "boxer"}, false},
		{[2]string{"acme", "firmware"}, [2]string{"acme", "box"}, false},
	} {
		if got := share(c.a, c.b); got != c.want {
			t.Errorf("%v and %v share a key: %v, want %v (%v, %v)", c.a, c.b, got, c.want, NameKeys(c.a[0], c.a[1]), NameKeys(c.b[0], c.b[1]))
		}
	}
}
