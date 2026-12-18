package ops

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/host/api"
)

func TestSpanIntentReadsOnlyAVersionOneTextOfValidEntries(t *testing.T) {
	t.Parallel()
	good := `{"v":1,"future":"ignored","spans":[{"mac":"60:be:b4:23:70:c7","perm":true,"name_hint":"enp1s0","set_at":"2026-12-18T10:00:00Z","by":"net.span","x":1}],"writes":["2026-12-18T10:01:00Z"]}`
	valid := `{"mac":"60:be:b4:23:70:c7","perm":true,"name_hint":"enp1s0","set_at":"2026-12-18T10:00:00Z","by":"net.span"}`
	cases := []struct {
		name, text string
		want       intentState
	}{
		{"good, unknown fields ignored", good, intentOK},
		{"empty spans", `{"v":1,"spans":[],"writes":[]}`, intentOK},
		{"a later version", `{"v":2,"spans":[]}`, intentBad},
		{"no version", `{"spans":[]}`, intentBad},
		{"not JSON", `v=1`, intentBad},
		{"bad address", strings.Replace(good, "60:be:b4:23:70:c7", "60:BE:B4:23:70:C7", 1), intentBad},
		{"zero address", strings.Replace(good, "60:be:b4:23:70:c7", "00:00:00:00:00:00", 1), intentBad},
		{"bad name", strings.Replace(good, "enp1s0", "eth*", 1), intentBad},
		{"five spans", `{"v":1,"spans":[` + strings.Repeat(valid+",", 4) + valid + `]}`, intentBad},
		{"four spans", `{"v":1,"spans":[` + strings.Repeat(valid+",", 3) + valid + `]}`, intentOK},
		{"seventeen writes", `{"v":1,"spans":[],"writes":[` + strings.Repeat(`"2026-12-18T10:01:00Z",`, 16) + `"2026-12-18T10:01:00Z"]}`, intentBad},
		{"over the size cap", `{"v":1,"spans":[],"pad":"` + strings.Repeat("a", spanIntentMax) + `"}`, intentBad},
	}
	for _, c := range cases {
		o, _ := newNetOps(t)
		if err := os.WriteFile(o.stateFile(spanIntentName), []byte(c.text), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, st := o.readSpanIntent(); st != c.want {
			t.Errorf("%s: state %v, want %v", c.name, st, c.want)
		}
	}
	o, _ := newNetOps(t)
	if _, st := o.readSpanIntent(); st != intentAbsent {
		t.Errorf("missing file: %v", st)
	}
	if err := os.Symlink("/etc/passwd", o.stateFile(spanIntentName)); err != nil {
		t.Fatal(err)
	}
	if _, st := o.readSpanIntent(); st != intentBad {
		t.Errorf("a link: %v", st)
	}
}

func TestSpanIntentIsWrittenPrivatelyAndReadsBack(t *testing.T) {
	t.Parallel()
	o, _ := newNetOps(t)
	at := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	in := spanIntent{Spans: []intentSpan{{MAC: "60:be:b4:23:70:c7", Perm: true, NameHint: "enp1s0", SetAt: at, By: spanByPerson}}, Writes: []time.Time{at}}
	if err := o.writeSpanIntent(in); err != nil {
		t.Fatal(err)
	}
	if st, err := os.Stat(filepath.Join(o.cfg.StateDir, spanIntentName)); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("stat %v %v", st, err)
	}
	got, st := o.readSpanIntent()
	if st != intentOK || got.V != 1 || len(got.Spans) != 1 || got.Spans[0] != in.Spans[0] || len(got.Writes) != 1 || !got.Writes[0].Equal(at) {
		t.Fatalf("read back %+v %v", got, st)
	}
	// An empty intent is still a text of its own: spans [] and writes [], never null.
	if err := o.writeSpanIntent(spanIntent{}); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(o.cfg.StateDir, spanIntentName))
	if string(b) != `{"v":1,"spans":[],"writes":[]}` {
		t.Fatalf("empty intent %s", b)
	}
}

func TestSetSpanOSMovesSinceOnlyWhenTheStatusDoes(t *testing.T) {
	t.Parallel()
	o, _ := newNetOps(t)
	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	o.d.Now = func() time.Time { return now }
	o.setSpanOS(api.NetSpanOSOK, "", "eth1", "02:00:00:00:00:02")
	first := o.spanOS.Load().Since
	now = now.Add(time.Hour)
	o.setSpanOS(api.NetSpanOSOK, "", "eth1", "02:00:00:00:00:02")
	if got := o.spanOS.Load().Since; got != first {
		t.Fatalf("since moved with the same status: %s -> %s", first, got)
	}
	o.setSpanOS(api.NetSpanOSBlocked, spanReasonEdited, "eth1", "02:00:00:00:00:02")
	if got := o.spanOS.Load(); got.Since == first || got.Reason != spanReasonEdited || got.Status != api.NetSpanOSBlocked {
		t.Fatalf("after a change: %+v", got)
	}
}
