package logs

import (
	"context"
	"database/sql"
	"net/netip"
	"reflect"
	"testing"
	"time"

	"github.com/knt048/vedette/modules/logs/signature"
	"github.com/knt048/vedette/modules/logs/story"
)

func addrOf(t *testing.T, s string) netip.Addr {
	t.Helper()
	a, err := netip.ParseAddr(s)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestSecRowReadsBackAsItWasStored(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	at := time.Date(2026, 11, 14, 9, 0, 0, 0, time.UTC)
	want := []story.Row{
		{FirstAt: at, At: at.Add(time.Minute), SourceID: "ls-1", Count: 6, Who: "anna", Tried: []string{"admin", "root"}, TriedN: []int{4, 2}, MoreTried: true, RefusedAddr: 6, RefusedWho: 5, RefusedAddrDay: 9, RefusedWhoDay: 7,
			LineFirst: 4, LineLast: 9, LineAt: at.Add(time.Minute),
			Event: signature.Event{Type: signature.EventSignin, OK: true, Class: signature.ClassVPN, Account: `OFFICE\Anna`, From: addrOf(t, "203.0.113.7"), Assigned: addrOf(t, "10.9.9.9"), General: true, Unsure: signature.UnsureCut}},
		{FirstAt: at, At: at, SourceID: "ls-2", Count: 1, Event: signature.Event{Type: signature.EventBackupDeleted, Admin: true, Object: "every backup", Group: "admins", Form: "task", Weight: 3, Copy: true, From: addrOf(t, "2001:db8::1")}},
		{FirstAt: at, At: at, SourceID: "ls-2", Count: 1, Targets: 15, Listed: &story.Listed{Dest: "bad.example", Lists: "a list", Blocked: true}, Event: signature.Event{Type: story.RowListed}},
		{FirstAt: at, At: at, Count: 1, Report: 7, Answer: &story.Answer{Story: "st-0a0b0c0d-a1", Value: story.AnswerYes, Remember: "address", By: "it@example.com"}, Event: signature.Event{Type: story.RowAnswer}},
	}
	err := e.vol.Write(t.Context(), func(tx *sql.Tx) error {
		for i := range want {
			id, seq, err := insertSecRow(t.Context(), tx, want[i])
			if err != nil {
				return err
			}
			want[i].ID, want[i].Seq = id, seq
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	got, err := secAfter(context.Background(), e.vol.Reader(), 0, 10)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v\nwant %+v", got, want)
	}
	if got, err = secAfter(context.Background(), e.vol.Reader(), want[1].Seq, 1); err != nil || len(got) != 1 || got[0].ID != want[2].ID {
		t.Fatalf("after the second row: %+v %v", got, err)
	}
	if got, err = secUpTo(context.Background(), e.vol.Reader(), want[1].Seq, at); err != nil || len(got) != 2 {
		t.Fatalf("up to the second row: %+v %v", got, err)
	}
}
