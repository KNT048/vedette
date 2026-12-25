package capture

import "testing"

func TestParseSysDesc_ArubaOSAndExtremeXOS(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ desc, model, os string }{
		{"ArubaOS (MODEL: Aruba7005), Version 8.6.0.4 (74969)", "Aruba7005", "ArubaOS 8.6.0.4"},
		{"AOS-8 (MODEL: 535), Version 8.12.0.2-8.12.0.2 LSR", "535", "ArubaOS 8.12.0.2"},
		{"ExtremeXOS (X450-G2) version 31.7.1.4 31.7.1.4 by release-manager on Mon", "X450-G2", "ExtremeXOS 31.7.1.4"},
		{"ArubaOS (MODEL: Aruba7005)", "", ""},
		{"ExtremeXOS version 31.7.1.4", "", ""},
	} {
		if model, os := ParseSysDesc(c.desc); model != c.model || os != c.os {
			t.Errorf("%q: %q %q, want %q %q", c.desc, model, os, c.model, c.os)
		}
	}
}
