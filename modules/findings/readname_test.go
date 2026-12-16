package findings

import "testing"

// A person entered an ESXi line without a version and a device check read the host's own statement of its release: the line shows
// the person's name, and the build the device states in its reading's name still decides the release (statedBuild) and that the row
// is the device's own word (selfStated).
func TestReadName_FactsComeFromTheReadingNotThePersonsName(t *testing.T) {
	t.Parallel()
	named := Software{ID: "s", Display: "VMware ESXi", ReadName: "VMware ESXi 8.0 Update 3 (build 24022510)", Version: "8.0.3", Source: "nmap"}
	if got := statedBuild(named); got != "24022510" {
		t.Errorf("statedBuild = %q, want the build from the reading's name", got)
	}
	if !selfStated(named) {
		t.Error("selfStated = false, want true: the reading is the host's own statement")
	}
	plain := Software{ID: "s", Display: "VMware ESXi 8.0 Update 3 (build 24022510)", Version: "8.0.3", Source: "nmap"}
	if statedBuild(plain) != "24022510" || !selfStated(plain) {
		t.Error("a row with no reading name of its own is read from Display, as before")
	}
	bare := Software{ID: "s", Display: "VMware ESXi", Version: "8.0.3", Source: "nmap"}
	if statedBuild(bare) != "" || selfStated(bare) {
		t.Error("a name with no build states nothing")
	}
}
