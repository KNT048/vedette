package authoidc_test

import (
	"testing"
	"time"

	"github.com/knt048/vedette/core/health"
)

func TestSSOThatFailsAtTheProviderIsToldAfterThree(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	reg := health.NewRegistry()
	for _, c := range w.svc.HealthChecks() {
		if err := reg.Add(c); err != nil {
			t.Fatal(err)
		}
	}
	run := func() (problems, unknown int) {
		t.Helper()
		got, known, err := reg.Checks()[0].Run(t.Context())
		if err != nil || !known {
			t.Fatal(known, err)
		}
		for _, p := range got {
			if p.Unknown {
				unknown++
			} else {
				problems++
			}
		}
		return problems, unknown
	}
	if p, u := run(); p != 0 || u != 1 {
		t.Fatalf("nobody signed in since the start: %d %d", p, u)
	}
	// A wrong code is the browser's doing and never counts.
	w.idp.set(func(f *fakeIDP) { f.tokenErr = 400 })
	for range 4 {
		if _, err := w.signIn(); err == nil {
			t.Fatal("refused code signed in")
		}
	}
	if p, _ := run(); p != 0 {
		t.Fatal("wrong codes told as a failing provider")
	}
	w.idp.set(func(f *fakeIDP) { f.tokenErr = 0 })
	w.claim("aud", "another-app")
	for i := range 3 {
		if p, _ := run(); p != 0 {
			t.Fatalf("after %d failures", i)
		}
		if _, err := w.signIn(); err == nil {
			t.Fatal("a token for another app signed in")
		}
	}
	if p, _ := run(); p != 1 {
		t.Fatal("three in a row are a problem")
	}
	w.claim("aud", "vedette")
	if _, err := w.signIn(); err != nil {
		t.Fatal(err)
	}
	if p, u := run(); p != 0 || u != 0 {
		t.Fatalf("after a sign-in: %d %d", p, u)
	}
}

// A day with no sign-in: nothing can answer any more, and what was open ends without saying it works.
func TestSSOThatNobodyUsesStopsBeingJudged(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	c := w.svc.HealthChecks()[0]
	w.env.Clock.Advance(25 * time.Hour)
	if got, known, err := c.Run(t.Context()); err != nil || !known || len(got) != 0 {
		t.Fatalf("%+v, %v, %v", got, known, err)
	}
	if r, err := c.Ended(t.Context(), "sso.failing", ""); err != nil || r != health.EndQuiet {
		t.Fatal(r, err)
	}
}
