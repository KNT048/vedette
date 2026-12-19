package ops

import (
	"os"
	"path"
	"strings"
	"testing"
)

// What install.sh writes, reads and recognises is what the host reads and writes: the folder of the markers, the marker names and
// the first lines of the host's own files. A change on one side turns this red.
func TestInstallSh_NetworkNamesAreTheHostsNames(t *testing.T) {
	t.Parallel()
	raw, err := os.ReadFile("../../install.sh")
	if err != nil {
		t.Fatal(err)
	}
	s := string(raw)
	if !strings.Contains(s, "\nSTATE=/"+path.Dir(keepNetworkMarker)+"\n") {
		t.Fatalf("install.sh's STATE is not /%s", path.Dir(keepNetworkMarker))
	}
	for _, m := range []string{keepNetworkMarker, installConsentMarker} {
		if path.Dir(m) != path.Dir(keepNetworkMarker) || !strings.Contains(s, `"$STATE/`+path.Base(m)) {
			t.Errorf("install.sh does not use %s under $STATE", path.Base(m))
		}
	}
	for _, w := range []string{
		`own_file_header "$COMPANION_FILE" "` + strings.TrimSuffix(companionHeader, "1"),
		`own_file_header "$NM_FILE" "` + strings.TrimSuffix(nmKeyHeader, "1 owner=nm"),
		`own_file_header "$UDEV_FILE" "` + udevHeader + `"`,
		"COMPANION_FILE=/" + spanNetDir + "/" + companionName + "\n",
		"NM_FILE=/" + nmDir + "/" + nmFile + "\n",
		"NM_SPAN_KEEP=/" + nmConfDir + "/" + nmSpanKeepName + "\n",
		`own_file_header "$NM_SPAN_KEEP" "` + strings.TrimSuffix(nmSpanKeepHeader, "1"),
		"/etc/NetworkManager/conf.d/90-vedette-mgmt.conf) ;;", // give_back_mgmt: nmKeepFile, the one conf.d path it accepts
		"UDEV_FILE=/" + udevDir + "/" + udevName + "\n",
		"SPAN_FILE=/" + spanNetDir + "/" + spanNetName + "\n",
		`sed 's/^` + ifupTakenPrefix + `//'`,
		`grep -q '^` + ifupTakenPrefix + `'`,
	} {
		if !strings.Contains(s, w) {
			t.Errorf("install.sh does not contain %q", w)
		}
	}
}
