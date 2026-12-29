package namemap

import (
	"encoding/json"
	"testing"
)

func TestHash_SpellingsOfOneProgramAgree(t *testing.T) {
	// the left side is what a box's name cleaning gives, the right what a package index writes
	for _, c := range [][2][2]string{
		{{"igor pavlov", "7 zip"}, {"igorpavlov", "7zip"}},
		{{"notepad notepad++", "notepad notepad++"}, {"notepad", "notepad"}},
		{{"videolan", "vlc media player"}, {"videolan", "vlcmediaplayer"}},
	} {
		if a, b := Hash(c[0][0], c[0][1]), Hash(c[1][0], c[1][1]); a != b {
			t.Errorf("%v and %v hash apart", c[0], c[1])
		}
	}
	if Hash("acme", "viewer") == Hash("acm", "eviewer") {
		t.Error("the publisher and the name must not run together")
	}
	if Hash("acme", "") != "" {
		t.Error("a name without words has no hash")
	}
}

func TestParse_SkipsWhatItDoesNotKnow(t *testing.T) {
	good := Entry{Hash: Hash("rarlab", "winrar"), Kind: "cpe", Vendor: "rarlab", Product: "winrar", Fit: FitExact, Model: "claude-haiku"}
	bad := good
	bad.Hash, bad.Fit = Hash("videolan", "vlc"), "suite"
	g, _ := json.Marshal(good)
	b, _ := json.Marshal(bad)
	data := []byte(`{"schema":"vedette.names.v1","version":"2026.12.29.1","key_version":1,"later":true,"names":[` +
		string(g[:len(g)-1]) + `,"new":1},` + string(b) + `,` + string(g) + `,7]}`)
	m, left, err := Parse(data)
	if err != nil || len(m.Names) != 1 || left != 3 || m.Names[0] != good {
		t.Fatalf("names=%+v left=%d err=%v", m.Names, left, err)
	}
	for _, bad := range []string{`{}`, `{"schema":"vedette.names.v1","version":"1","names":[]}`, `{"schema":"vedette.names.v1","version":"2026.12.29.1"}`, `[`} {
		if _, _, err := Parse([]byte(bad)); err == nil {
			t.Errorf("%s was read", bad)
		}
	}
}
