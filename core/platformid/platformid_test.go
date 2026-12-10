package platformid

import (
	"slices"
	"testing"
)

func TestVocabulary_ParentsAndKeys(t *testing.T) {
	t.Parallel()
	if !Within("alpine", "linux") || Within("linux", "alpine") || Within("junos", "bsd") {
		t.Error("parents")
	}
	if got := Specific(In("Ubuntu Linux; protocol 2.0"), Within); !slices.Equal(got, []string{"ubuntu"}) {
		t.Errorf("Ubuntu Linux says %v", got)
	}
	if In("Cisco IOS XE 17.9") != nil {
		t.Error("Cisco IOS named an Apple system")
	}
	for os, key := range map[string]string{"Ubuntu 24.04.3 LTS": "ubuntu", "Ubuntu 26.04": "ubuntu", "Microsoft Windows 11 Pro": "windows",
		"Microsoft Windows 11 Enterprise": "windows", "Alpine Linux v3.21": "alpine", "JUNOS 15.1R7.9": "junos", "FortiOS 7.2.13": "fortios", "": ""} {
		if got := Key(os); got != key {
			t.Errorf("Key(%q) = %q, want %q", os, got, key)
		}
	}
}
