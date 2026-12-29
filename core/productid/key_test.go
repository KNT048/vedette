package productid

import "testing"

func TestNorm_TrademarkMarks(t *testing.T) {
	for in, want := range map[string]string{
		"Intel(R) Wireless Bluetooth(R)": "intelwirelessbluetooth", "AMD Ryzen(TM) Master": "amdryzenmaster", "Arena(r)": "arena",
		"Intel® Core™": "intelcore", "R (64-bit)": "r64bit",
	} {
		if got := Norm(in); got != want {
			t.Errorf("Norm(%q) = %q, want %q", in, got, want)
		}
	}
	if got := NormVendor("Intel(R) Corporation"); got != "intel" {
		t.Errorf("NormVendor: %q", got)
	}
	if got := NormProduct("Intel(R) Wireless Bluetooth(R)", "Intel Corporation"); got != "wirelessbluetooth" {
		t.Errorf("NormProduct: %q", got)
	}
}
