//go:build linux

package linkclass

import "testing"

// IFLA_PERM_ADDRESS: a 6-byte burned-in address prints as net.HardwareAddr does; all zeros (a card without one) and any other
// length (InfiniBand's 20 bytes, a cut attribute) are no address.
func TestMacTextReadsOnlyAnEthernetBurnedInAddress(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"\x60\xbe\xb4\x23\x70\xc7": "60:be:b4:23:70:c7",
		"\x00\x00\x00\x00\x00\x00": "",
		"\x60\xbe\xb4\x23\x70":     "",
		"":                         "",
		"\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f\x10\x11\x12\x13": "",
	} {
		if got := macText([]byte(in)); got != want {
			t.Errorf("% x: %q, want %q", in, got, want)
		}
	}
}
