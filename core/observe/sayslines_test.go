package observe

import (
	"strings"
	"testing"
)

func TestSaysLinesKeepsLeadingWholeLines(t *testing.T) {
	t.Parallel()
	ios := "Cisco IOS Software, C2960X Software (C2960X-UNIVERSALK9-M), Version 15.2(7)E8, RELEASE SOFTWARE (fc1)\r\n" +
		"Technical Support: http://www.cisco.com/techsupport\r\nCopyright (c) 1986-2023 by Cisco Systems, Inc.\r\nCompiled Fri 17-Feb-23 07:16 by mcpre"
	got, cut := SaysLines(ios)
	if cut || !strings.HasPrefix(got, "Cisco IOS Software, C2960X Software (C2960X-UNIVERSALK9-M), Version 15.2(7)E8, RELEASE SOFTWARE (fc1)") || len(got) >= MaxSaysText {
		t.Fatalf("IOS description: %q cut=%v", got, cut)
	}
	if strings.Contains(got, "Compiled") {
		t.Errorf("a line past the cap was kept: %q", got)
	}
	one := strings.Repeat("a", MaxSaysText)
	if got, cut := SaysLines(one); !cut || got != "" {
		t.Errorf("a first line over the cap: %q cut=%v, want cut", got, cut)
	}
	if got, cut := SaysLines("Juniper  Networks,\tInc. ex4200\x00"); cut || got != "Juniper Networks, Inc. ex4200" {
		t.Errorf("cleaning: %q cut=%v", got, cut)
	}
	if got, cut := SaysLines("\r\n \n"); cut || got != "" {
		t.Errorf("empty: %q cut=%v", got, cut)
	}
	if got, _ := SaysLines("line one\nline two"); got != "line one line two" || !ValidSaysText(got) {
		t.Errorf("join: %q", got)
	}
}
