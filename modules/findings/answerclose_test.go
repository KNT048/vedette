package findings

import (
	"database/sql"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

// cveOtherSSL is a second made-up CVE of the same OpenSSL build that Red Hat lists nothing for: a question of another pair on the line.
const cveOtherSSL = "CVE-2024-71003"

// heldSSLWorld is sslWorld after Red Hat's row of cveOldSSL went away: a-1's finding of it is held open (nothing proves it gone) beside
// the question the match asks of the pair (distro_not_listed), and cveOtherSSL is asked on the same line. It returns the finding's id.
func heldSSLWorld(t *testing.T, pass bool) (e *env, id string, match func()) {
	t.Helper()
	e, match = sslWorld(t, pass)
	other := oldSSL(false)
	other.CVE = cveOtherSSL
	e.feeds.vulns = append(e.feeds.vulns, other)
	match()
	id = e.only(t).ID
	e.advance(time.Hour)
	e.feeds.vulns = []Vuln{oldSSL(false), other}
	match()
	if f := e.only(t); f.State != StateOpen || f.held() == "" {
		t.Fatalf("not held: %+v", f)
	}
	if questionOf(t, e, cveOldSSL).ID == "" || questionOf(t, e, cveOtherSSL).ID == "" {
		t.Fatal("no question of the pairs: the world asks nothing")
	}
	e.advance(time.Hour)
	return e, id, match
}

// questionOf is a-1's question of cve on line s-rssl (zero when none).
func questionOf(t *testing.T, e *env, cve string) Question {
	t.Helper()
	qs, err := questionsOf(t.Context(), e.db.Reader(), "a-1")
	if err != nil {
		t.Fatal(err)
	}
	if i := slices.IndexFunc(qs, func(q Question) bool { return q.CVE == cve && q.SoftwareID == "s-rssl" }); i >= 0 {
		return qs[i]
	}
	return Question{}
}

// A person's own "not affected" answer to the question of exactly a held finding's pair closes it as their answer, the same as their
// handling (via person, resolved by them, not detected): an event, an audit row and the closing note name them and the answer. Only theirs: an answer taken from the AI's proposal, an answer
// to another pair's question, Ignore questions (the question is answered, no longer open, but no one said this version is not
// affected) and no answer keep it held. Both match paths.
func TestHeld_APersonsNotAffectedAnswerClosesIt(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name   string
		answer func(*testing.T, *env)
		closes bool
	}{
		{"a person's not affected", func(t *testing.T, e *env) { answerAs(t, e, cveOldSSL, "") }, true},
		{"the AI's proposal taken", func(t *testing.T, e *env) { answerAs(t, e, cveOldSSL, AnsweredProposal) }, false},
		{"another pair's question", func(t *testing.T, e *env) { answerAs(t, e, cveOtherSSL, "") }, false},
		{"the line's questions ignored", func(t *testing.T, e *env) {
			if _, err := e.svc.IgnoreQuestions(t.Context(), "a-1", "s-rssl", nil, "", "qa@example.com"); err != nil {
				t.Fatal(err)
			}
		}, false},
		{"no answer", func(*testing.T, *env) {}, false},
	} {
		for _, pass := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s/pass=%v", c.name, pass), func(t *testing.T) {
				t.Parallel()
				e, id, match := heldSSLWorld(t, pass)
				c.answer(t, e)
				e.advance(time.Hour)
				match()
				f := e.only(t)
				t.Logf("after the match: %s %s %s by %s held=%q", f.State, f.Resolution, f.Via, f.ResolvedBy, f.held())
				if !c.closes {
					if f.State != StateOpen || !f.Detected || f.held() == "" {
						t.Fatalf("want held, got %+v", f)
					}
					return
				}
				if f.State != StateHandled || f.Resolution != ResolutionNotRelevant || f.Via != ViaPerson || f.ResolvedBy != "qa@example.com" || f.Detected ||
					!strings.Contains(f.Note, "qa@example.com answered not affected to the question about "+cveOldSSL+" on OpenSSL") {
					t.Fatalf("want handled as the person's answer, got %+v", f)
				}
				evs, err := e.svc.Events(t.Context(), id)
				if err != nil {
					t.Fatal(err)
				}
				if !slices.ContainsFunc(evs, func(ev Event) bool {
					return ev.Kind == EvHandled && ev.Actor == "qa@example.com" && ev.Detail.Via == ViaPerson && strings.Contains(ev.Detail.Note, "answered not affected")
				}) {
					t.Fatalf("no handled event of the person's: %+v", evs)
				}
				if n := e.count(`SELECT count(*) FROM core_audit WHERE action = 'findings.status' AND target = '` + id + `'
AND user = 'qa@example.com' AND detail LIKE '%closed: qa@example.com answered not affected to the question about%'`); n != 1 {
					t.Fatalf("%d audit rows of the answer's close", n)
				}
				e.advance(time.Hour)
				match()
				if g := e.only(t); g.State != StateHandled || g.Via != ViaPerson || g.Detected {
					t.Fatalf("the next match changed the answer's close: %+v", g)
				}
			})
		}
	}
}

// answerAs answers a-1's question of cve on s-rssl "not affected" as a person (how ""), or writes the answer as how says (the AI's
// proposal confirmed).
func answerAs(t *testing.T, e *env, cve, how string) {
	t.Helper()
	q := questionOf(t, e, cve)
	if how == "" {
		if _, err := e.svc.AnswerQuestion(t.Context(), q.ID, AnswerNotAffected, "", "qa@example.com"); err != nil {
			t.Fatal(err)
		}
		return
	}
	if err := e.db.Write(t.Context(), func(tx *sql.Tx) error {
		_, err := tx.ExecContext(t.Context(), `UPDATE fnd_question SET answer = 'not_affected', answered_by = 'qa@example.com', answered_at = ?,
answered_how = ? WHERE id = ?`, e.clock.UTC().Format(tsLayout), how, q.ID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

// A close made by a person's "not affected" answer is reversible: their reopen opens it again (held, and the answer is taken back, so the
// question is asked again and the next match does not close it again); taking the answer back opens it again held; a new reading that
// detects the flaw opens it again. Both match paths.
func TestHeld_AnAnswersCloseOpensAgain(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name string
		undo func(*testing.T, *env, string)
		held bool // open held after the undo and one match; else open and detected again
	}{
		{"the person reopens it", func(t *testing.T, e *env, id string) {
			if _, err := e.svc.Reopen(t.Context(), id, "", "qa@example.com"); err != nil {
				t.Fatal(err)
			}
			if q := questionOf(t, e, cveOldSSL); q.Answer != "" {
				t.Fatalf("the reopen kept the answer that closed it: %+v", q)
			}
		}, true},
		{"the answer is taken back", func(t *testing.T, e *env, _ string) {
			if err := e.svc.UnanswerQuestion(t.Context(), questionOf(t, e, cveOldSSL).ID, "qa@example.com"); err != nil {
				t.Fatal(err)
			}
		}, true},
		{"a new reading detects it", func(_ *testing.T, e *env, _ string) {
			e.feeds.vulns[0] = oldSSL(false, silRow(DistroRHEL, "9", "openssl", "fixed", "1:3.0.7-30.el9"))
		}, false},
	} {
		for _, pass := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s/pass=%v", c.name, pass), func(t *testing.T) {
				t.Parallel()
				e, id, match := heldSSLWorld(t, pass)
				answerAs(t, e, cveOldSSL, "")
				e.advance(time.Hour)
				match()
				if f := e.only(t); f.Via != ViaPerson || f.ResolvedBy != "qa@example.com" {
					t.Fatalf("not closed by the answer: %+v", f)
				}
				e.advance(time.Hour)
				c.undo(t, e, id)
				e.advance(time.Hour)
				match()
				f := e.only(t)
				if f.State != StateOpen || !f.Detected || c.held != (f.held() != "") {
					t.Fatalf("want open (held %v), got %+v", c.held, f)
				}
			})
		}
	}
}

// openQuestions reads whether a question is answered from its stored row: a group question a person answered (Ignore questions
// answers every question of a line) is not open for the CVEs it listed when answered, and a CVE answered under another kind is not
// open either; a CVE that joined the group since is, and so is one answered for another version than the line has now.
func TestOpenQuestions_AnsweredAsStored(t *testing.T) {
	t.Parallel()
	at := t0
	stored := []Question{
		{ID: "q-1", AssetID: "a-1", SoftwareID: "s-1", Kind: QuestionVersionNeeded, Cves: 1, Detail: QuestionDetail{CVEList: []string{"CVE-2024-0001"}},
			Answer: AnswerNotAffected, AnsweredBy: "qa@example.com", AnsweredAt: at, AnsweredHow: AnsweredIgnored},
		{ID: "q-2", AssetID: "a-1", SoftwareID: "s-1", CVE: "CVE-2024-0003", Kind: QuestionNoRangeData, Cves: 1,
			Answer: AnswerNotAffected, AnsweredBy: "qa@example.com", AnsweredAt: at, AnsweredHow: AnsweredByPerson},
		{ID: "q-3", AssetID: "a-1", SoftwareID: "s-1", CVE: "CVE-2024-0005", Kind: QuestionNoRangeData, Cves: 1, Detail: QuestionDetail{Version: "1.0"},
			Answer: AnswerNotAffected, AnsweredBy: "qa@example.com", AnsweredAt: at, AnsweredHow: AnsweredByPerson},
	}
	asked := []Question{
		{AssetID: "a-1", SoftwareID: "s-1", Kind: QuestionVersionNeeded, Cves: 2, Detail: QuestionDetail{CVEList: []string{"CVE-2024-0001", "CVE-2024-0002"}}},
		{AssetID: "a-1", SoftwareID: "s-1", CVE: "CVE-2024-0003", Kind: QuestionNotComparable, Cves: 1},
		{AssetID: "a-1", SoftwareID: "s-1", CVE: "CVE-2024-0004", Kind: QuestionNoRangeData, Cves: 1},
		{AssetID: "a-1", SoftwareID: "s-1", CVE: "CVE-2024-0005", Kind: QuestionNoRangeData, Cves: 1, Detail: QuestionDetail{Version: "2.0"}},
	}
	got := openQuestions(asked, stored)
	want := map[string]bool{lineKey("CVE-2024-0002", "s-1"): true, lineKey("CVE-2024-0004", "s-1"): true, lineKey("CVE-2024-0005", "s-1"): true}
	if len(got) != len(want) {
		t.Fatalf("open %v, want %v", got, want)
	}
	for k := range want {
		if !got[k] {
			t.Fatalf("open %v, want %v", got, want)
		}
	}
}

// A person's answer is their word on the version they answered for: when the line moves to another version before the answer is read,
// the question is asked again (its answer cleared) and the held finding stays held, at the next match and the one after, on both match
// paths alike.
func TestHeld_AnAnswerForAnotherVersionClosesNothing(t *testing.T) {
	t.Parallel()
	for _, pass := range []bool{true, false} {
		t.Run(fmt.Sprintf("pass=%v", pass), func(t *testing.T) {
			t.Parallel()
			e, _, match := heldSSLWorld(t, pass)
			answerAs(t, e, cveOldSSL, "")
			ssl := silPkg("s-rssl", "OpenSSL", "OpenSSL", "3.0.8", "1:3.0.8-1.el9", "openssl", "openssl|openssl")
			ssl.PkgOrigin = PkgOriginDistribution
			e.device(Asset{ID: "a-1", Name: "host-01", OS: silRocky, AgentOS: silRocky, Software: []Software{ssl}})
			for i := range 2 {
				e.advance(time.Hour)
				match()
				if f := e.only(t); f.State != StateOpen || f.held() == "" {
					t.Fatalf("match %d: an answer given for 3.0.7 decided 3.0.8: %+v", i+1, f)
				}
				if q := questionOf(t, e, cveOldSSL); q.ID == "" || q.Answer != "" || q.AnsweredHow != "" || q.Detail.Version != "3.0.8" {
					t.Fatalf("match %d: the question of 3.0.8 is not asked again: %+v", i+1, q)
				}
			}
		})
	}
}

// A finding a person's answer closed is undecided again when the line moves to another version: the answer is no word on the new
// version, so the question is asked again and the finding opens held in the same write, with a reopened event and an audit row that
// say why, and no status change (no notice or response rule runs on it). Both match paths.
func TestHeld_AnAnswersCloseReopensWhenTheVersionChanges(t *testing.T) {
	t.Parallel()
	for _, pass := range []bool{true, false} {
		t.Run(fmt.Sprintf("pass=%v", pass), func(t *testing.T) {
			t.Parallel()
			e, id, match := heldSSLWorld(t, pass)
			answerAs(t, e, cveOldSSL, "")
			e.advance(time.Hour)
			match()
			if f := e.only(t); f.State != StateHandled || f.Via != ViaPerson {
				t.Fatalf("not closed by the answer: %+v", f)
			}
			ssl := silPkg("s-rssl", "OpenSSL", "OpenSSL", "3.0.8", "1:3.0.8-1.el9", "openssl", "openssl|openssl")
			ssl.PkgOrigin = PkgOriginDistribution
			e.device(Asset{ID: "a-1", Name: "host-01", OS: silRocky, AgentOS: silRocky, Software: []Software{ssl}})
			e.advance(time.Hour)
			e.pub.take()
			match()
			if f := e.only(t); f.State != StateOpen || !f.Detected || f.held() == "" {
				t.Fatalf("the answer's close was not reopened held: %+v", f)
			}
			if q := questionOf(t, e, cveOldSSL); q.ID == "" || q.Answer != "" || q.Detail.Version != "3.0.8" {
				t.Fatalf("the question of 3.0.8 is not asked again: %+v", q)
			}
			for _, p := range e.pub.take() {
				if p.Name == EventStatusChanged {
					t.Fatalf("the reopen was announced: %+v", p.Payload)
				}
			}
			evs, err := e.svc.Events(t.Context(), id)
			if err != nil {
				t.Fatal(err)
			}
			const why = "the version changed after qa@example.com answered not affected; the question is asked again"
			if !slices.ContainsFunc(evs, func(ev Event) bool { return ev.Kind == EvReopened && strings.Contains(ev.Detail.Note, why) }) {
				t.Fatalf("no reopened event that says why: %+v", evs)
			}
			if n := e.count(`SELECT count(*) FROM core_audit WHERE action = 'findings.status' AND target = '` + id + `' AND detail LIKE '%` + why + `%'`); n != 1 {
				t.Fatalf("%d audit rows of the reopen", n)
			}
			e.advance(time.Hour)
			match()
			if f := e.only(t); f.State != StateOpen || f.held() == "" {
				t.Fatalf("the next match changed it: %+v", f)
			}
		})
	}
}
