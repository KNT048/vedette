package logs

import "testing"

func TestIgnoreUnknownSender(t *testing.T) {
	t.Parallel()
	e := newHTTPEnv(t)
	ignored := func() int {
		v, err := e.svc.UnknownSenders(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		return len(v.Ignored)
	}
	for range 2 { // again: no change
		if err := e.svc.IgnoreSender(t.Context(), "admin@acme.example", "192.168.10.3", true); err != nil {
			t.Fatal(err)
		}
	}
	if err := e.svc.IgnoreSender(t.Context(), "admin@acme.example", "::ffff:192.168.10.3", true); err != nil {
		t.Fatal(err)
	}
	if got := ignored(); got != 1 {
		t.Fatalf("ignored = %d, want 1", got)
	}
	if err := e.svc.IgnoreSender(t.Context(), "admin@acme.example", "not an address", true); err == nil {
		t.Fatal("a word was ignored as an address")
	}
	if err := e.svc.IgnoreSender(t.Context(), "admin@acme.example", "192.168.10.3", false); err != nil {
		t.Fatal(err)
	}
	if got := ignored(); got != 0 {
		t.Fatalf("ignored after undo = %d", got)
	}
}
