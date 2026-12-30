package communityfeed

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

func TestSealNames_OnlyTheKeyReadsAndTheSizeSaysLittle(t *testing.T) {
	t.Parallel()
	pub, priv, err := NewNamesKey()
	if err != nil {
		t.Fatal(err)
	}
	items := []StuckName{{Publisher: "acme", Name: "payroll bridge", Why: StuckNoProduct},
		{Publisher: "acme", Name: "tunnel", Why: StuckVersion, CVE: "CVE-2026-1234", Shape: ShapeBrackets},
		{Publisher: "john@acme", Name: "x", Why: StuckNoProduct},           // not words
		{Publisher: "acme", Name: "device 123456789", Why: StuckNoProduct}, // a long number
		{Publisher: "acme", Name: "x", Why: "because"}}
	body, sent, err := SealNames(pub, items, nil)
	if err != nil || len(sent) != 2 {
		t.Fatalf("sent %d, %v", len(sent), err)
	}
	if strings.Contains(string(body), "payroll") || strings.Contains(string(body), "contributor") {
		t.Fatal("a name or an id stands in clear")
	}
	one, _, err := SealNames(pub, items[:1], nil)
	if err != nil || len(one) != len(body) {
		t.Errorf("lists of one and two names have other sizes: %d, %d", len(one), len(body))
	}
	got, err := OpenNames(priv, body)
	if err != nil || len(got) != 2 || got[0] != items[0] || got[1] != items[1] {
		t.Fatalf("opened %+v, %v", got, err)
	}
	_, other, _ := NewNamesKey()
	if _, err := OpenNames(other, body); err == nil {
		t.Error("another key opened it")
	}
	var s SealedNames
	_ = json.Unmarshal(body, &s)
	raw, _ := base64.StdEncoding.DecodeString(s.Data)
	raw[len(raw)-1] ^= 1
	s.Data = base64.StdEncoding.EncodeToString(raw)
	changed, _ := json.Marshal(s)
	if _, err := OpenNames(priv, changed); err == nil {
		t.Error("a changed list opened")
	}
	if body, sent, err := SealNames(pub, nil, bytes.NewReader(nil)); body != nil || sent != nil || err != nil {
		t.Error("nothing to send builds a body")
	}
}

// The key built into the release is one a list can be sealed for, and a private key gives the public half it was made with.
func TestNamesPublicKey(t *testing.T) {
	t.Parallel()
	if body, sent, err := SealNames(NamesPublicKey, []StuckName{{Publisher: "acme", Name: "tunnel", Why: StuckNoProduct}}, nil); err != nil || len(sent) != 1 || body == nil {
		t.Fatalf("the built-in key seals nothing: %d, %v", len(sent), err)
	}
	pub, priv, err := NewNamesKey()
	if err != nil {
		t.Fatal(err)
	}
	if half, err := NamesPublicHalf(priv); err != nil || half != pub {
		t.Errorf("the public half is %q, %v; want %q", half, err, pub)
	}
	if _, err := NamesPublicHalf("not a key"); err == nil {
		t.Error("not a key, and it has a public half")
	}
}

// The form of a version holds nothing of the version.
func TestVersionShape(t *testing.T) {
	t.Parallel()
	for v, want := range map[string]string{"": ShapeNone, "latest": ShapeNone, "7": ShapeNumber, "1.2.3": ShapeDotted, "2026-12-01": ShapeDate,
		"20261201": ShapeDate, "2021 R2": ShapeYear, "R2021a": ShapeYear, "1.2a": ShapeLetter, "1.2.0-rc1": ShapeSuffix, "15.2(4)M3": ShapeBrackets,
		"build 77 of spring": ShapeWords, "N-129-g7deb": ShapeOtherMarks} {
		if got := VersionShape(v); got != want {
			t.Errorf("%q is %s, want %s", v, got, want)
		}
	}
}
