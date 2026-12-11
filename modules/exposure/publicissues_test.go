package exposure

import (
	"database/sql"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/knt048/vedette/core/store"
)

// Findings reads every issue of a public target that names a CVE, in every state, with how each was found, where it is, and what
// the matcher kept to key its fix; an issue that names no CVE is not read.
func TestPublicIssues_EveryStateWithItsFields(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	d := e.addVerifiedDomain()
	child, err := e.svc.AddDomain(e.ctx(), "admin@acme.example", "www.acme.example")
	if err != nil {
		t.Fatal(err)
	}
	e.exec(`UPDATE exp_target SET parent_id = ? WHERE id = ?`, d.ID, child.ID)
	php := e.addService(child.ID, 8080)
	fix := &IssueFix{Kind: "update", Version: "8.3.8", Channel: "public"}
	open := e.addEngineIssue(child.ID, php, EngineMatch, "CVE-2024-4577", "critical", IssueOpen, []string{"CVE-2024-4577", "CVE-2024-9999"},
		storedDetail{Match: &IssueMatch{Basis: "version", Product: "PHP", Version: "8.3.7", FixedIn: "8.3.8", CPE: "a:php:php", Fix: fix}}, -time.Hour)
	wp := e.addEngineIssue(d.ID, nil, EngineMatch, "CVE-2020-25213@wp:plugin:wp-file-manager@"+ipA+":8880", "critical", IssueOpen, []string{"CVE-2020-25213"},
		storedDetail{Match: &IssueMatch{Basis: "version", Product: "wp-file-manager", Version: "6.0"}}, -time.Hour)
	handled := e.addEngineIssue(d.ID, nil, EngineOpenVAS, "oid-1", "high", IssueHandled, []string{"CVE-2023-0001"},
		storedDetail{OpenVAS: &IssueOpenVAS{QoD: 98}}, -2*time.Hour)
	until := e.clock.Now().UTC().AddDate(0, 0, 30).Format(time.DateOnly)
	e.exec(`UPDATE exp_issue SET resolution = 'accepted', note = 'a partner needs it', accepted_until = ?, opened_at = ? WHERE id = ?`,
		until, store.FormatTS(e.clock.Now().Add(-3*time.Hour)), handled)
	gone := e.addEngineIssue(d.ID, nil, EngineNuclei, "tpl-1", "high", IssueGone, []string{"CVE-2023-0002"}, storedDetail{}, -3*time.Hour)
	noCVE := e.addEngineIssue(d.ID, nil, EngineSurface, "expired-cert", "low", IssueOpen, nil, storedDetail{}, -time.Hour)

	got, err := e.svc.PublicIssues(e.ctx())
	if err != nil {
		t.Fatal(err)
	}
	by := map[string]PublicIssueRow{}
	for _, r := range got {
		by[r.ID] = r
	}
	if len(got) != 4 || by[noCVE].ID != "" {
		t.Fatalf("issues read: %d (the one without a CVE must be left out)", len(got))
	}
	o := by[open]
	if !slices.Equal(o.CVEs, []string{"CVE-2024-4577", "CVE-2024-9999"}) || o.Target.ID != child.ID || o.Target.Kind != string(KindDomain) ||
		o.Target.Parent != d.ID || o.Target.ParentValue != d.Value || o.ServiceID != php || o.Host != ipA || o.Port != 8080 || o.Engine != EngineMatch ||
		o.Basis != "version" || o.Backport || !o.Strong || o.CPE != "a:php:php" || o.Product != "PHP" || o.Version != "8.3.7" || o.FixedIn != "8.3.8" ||
		o.Fix == nil || *o.Fix != *fix || o.State != IssueOpen || o.OpenedAt.IsZero() || !o.OpenedAt.Equal(o.FirstSeen) || o.LastSeen.IsZero() {
		t.Fatalf("open issue: %+v", o)
	}
	if w := by[wp]; w.ServiceID != "" || w.Host != ipA || w.Port != 8880 || w.CPE != "" || w.Fix != nil || w.Product != "wp-file-manager" {
		t.Fatalf("a WordPress component is its site's, bound to no service: %+v", w)
	}
	h := by[handled]
	if h.State != IssueHandled || h.Resolution != ResolvedAccepted || h.ResolvedBy != "operator@acme.example" || h.Note != "a partner needs it" ||
		h.AcceptedUntil.Format(time.DateOnly) != until || h.AcceptedUntil.Hour() != 0 || h.ResolvedAt.IsZero() || h.Basis != "openvas" ||
		h.QoD == nil || *h.QoD != 98 || !h.Strong || h.Target.Parent != "" || h.Host != d.Value || h.Port != 0 || !h.OpenedAt.Before(h.FirstSeen) {
		t.Fatalf("handled issue: %+v", h)
	}
	if g := by[gone]; g.State != IssueGone || g.Basis != "template" || !g.Strong {
		t.Fatalf("gone issue: %+v", g)
	}
}

// There is no cap: findings counts every public issue, so a list longer than the band's 500 is read whole.
func TestPublicIssues_NoCap(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	d := e.addVerifiedDomain()
	at := store.FormatTS(e.clock.Now())
	const n = ExploitedMax + 25
	err := e.db.Write(e.ctx(), func(tx *sql.Tx) error {
		for i := range n {
			if _, err := tx.ExecContext(e.ctx(), `INSERT INTO exp_issue (id, target_id, engine, key, title, severity, cves, detail, state, first_seen, last_seen, last_run_id)
				VALUES (?, ?, 'nuclei', ?, 't', 'high', '["CVE-2023-0001"]', '{}', 'gone', ?, ?, 'run-1')`, fmt.Sprintf("xi-%04d", i), d.ID, fmt.Sprintf("k%d", i), at, at); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	got, err := e.svc.PublicIssues(e.ctx())
	if err != nil || len(got) != n {
		t.Fatalf("read %d issues, want %d: %v", len(got), n, err)
	}
}

// Exposure says when issues change outside a scan: a person handles or reopens one, an accepted risk runs out, a target is deleted.
func TestIssuesChanged_EventOutsideAScan(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	d := e.addVerifiedDomain()
	id := e.addIssue(d.ID, "k", "critical")
	changed := func() (reasons []string) {
		e.pub.mu.Lock()
		defer e.pub.mu.Unlock()
		for _, ev := range e.pub.got {
			if c, ok := ev.Data.(IssuesChangedEvent); ok && ev.Name == EventIssuesChanged {
				reasons = append(reasons, fmt.Sprintf("%s:%d", c.Reason, c.Count))
			}
		}
		return reasons
	}
	until := e.clock.Now().UTC().AddDate(0, 0, 2).Format(time.DateOnly)
	if _, err := e.svc.HandleIssues(e.ctx(), "ana@acme.example", []string{id}, ResolvedAccepted, "a partner needs it", until); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.HandleIssues(e.ctx(), "ana@acme.example", []string{id}, ResolvedPatched, "", ""); err != nil { // not open any more: nothing changed
		t.Fatal(err)
	}
	if _, err := e.svc.ReopenIssues(e.ctx(), "ana@acme.example", []string{id}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.HandleIssues(e.ctx(), "ana@acme.example", []string{id}, ResolvedAccepted, "a partner needs it", until); err != nil {
		t.Fatal(err)
	}
	e.advance(5 * 24 * time.Hour)
	if err := e.svc.RunAcceptExpiry(e.ctx()); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.RunAcceptExpiry(e.ctx()); err != nil { // nothing left to expire: no event
		t.Fatal(err)
	}
	if err := e.svc.Delete(e.ctx(), "ana@acme.example", d.ID); err != nil {
		t.Fatal(err)
	}
	want := []string{"handled:1", "reopened:1", "handled:1", "accept_expired:1", "target_deleted:0"}
	if got := changed(); !slices.Equal(got, want) {
		t.Fatalf("events %v, want %v", got, want)
	}
}
