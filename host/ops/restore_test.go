package ops

import (
	"os"
	"testing"
)

// The marker is the only record of an unfinished restore: one that cannot be read, or says nothing usable, is kept.
func TestAMarkerThatCannotBeUsedIsKept(t *testing.T) {
	t.Parallel()
	o, _ := newNetOps(t)
	if err := os.WriteFile(o.markerPath(), []byte("{broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, ok := o.loadMarker(t.Context()); ok {
		t.Fatal("a broken marker was used")
	}
	if b, err := os.ReadFile(o.markerPath() + ".invalid"); err != nil || string(b) != "{broken" {
		t.Fatalf("the marker was thrown away: %q %v", b, err)
	}
	if os.Geteuid() == 0 {
		return
	}
	if err := os.WriteFile(o.markerPath(), []byte("{}"), 0o000); err != nil {
		t.Fatal(err)
	}
	if _, ok := o.loadMarker(t.Context()); ok || !o.restoreMarked() {
		t.Fatal("an unreadable marker must stay in place")
	}
}
