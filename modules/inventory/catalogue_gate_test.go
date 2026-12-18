package inventory

import (
	"context"
	"testing"
	"time"

	"github.com/knt048/vedette/core/audit"
)

// newBuild is a start of a build on b's database whose catalogue job has not run yet.
func (b *boxStart) newBuild(rev string) *Service {
	b.t.Helper()
	svc, err := New(Config{DB: b.db, Audit: audit.New(nil), Events: b, KEV: kevOf{}, Clock: func() time.Time { return b.now }})
	if err != nil {
		b.t.Fatal(err)
	}
	if rev != "" {
		svc.catRev = rev
	}
	return svc
}

// The catalogue did not change since the last start: nothing to wait for, though the job has not run yet.
func TestCatalogueSettled_AtOnceWhenTheCatalogueDidNotChange(t *testing.T) {
	t.Parallel()
	b := newBoxStart(t)
	b.start(false) // a start that stored this build's revision
	svc := b.newBuild("")
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	if err := svc.CatalogueSettled(ctx); err != nil {
		t.Fatalf("an unchanged catalogue held the match: %v", err)
	}
}

// The catalogue changed: the match waits for the catalogue job's first run, and goes on when it ends.
func TestCatalogueSettled_WaitsForTheFirstRunWhenTheCatalogueChanged(t *testing.T) {
	t.Parallel()
	b := newBoxStart(t)
	b.start(true) // the last start identified under an older catalogue
	svc := b.newBuild("")
	short, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	if err := svc.CatalogueSettled(short); err == nil {
		t.Fatal("the match did not wait for the catalogue job")
	}
	if err := svc.ReidentifyLines(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := svc.CatalogueSettled(t.Context()); err != nil {
		t.Fatalf("after the job ran: %v", err)
	}
}
