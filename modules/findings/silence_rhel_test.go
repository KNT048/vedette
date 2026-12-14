package findings

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/core/cveset"
)

// Red Hat's VEX document of a CVE decides a Red Hat family build (INV-14 for Red Hat's data): when the document names releases of Red
// Hat Enterprise Linux but not the device's, the CVE was published before that release came out, and the box holds the document
// fresh, the pair is not matched. Each fact is cut away alone in the cases below.

const (
	rhelSSLCPE = "cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*"
	rhelAlma   = "AlmaLinux 9.4 (Seafoam Ocelot)"
	rhelRHEL   = "Red Hat Enterprise Linux release 9.2 (Plow)"
	rhelRHEL8  = "Red Hat Enterprise Linux release 8.9 (Ootpa)"
)

var rhelPublished = time.Date(2014, 4, 7, 0, 0, 0, 0, time.UTC)

// rhelHeartbleed is CVE-2014-0160 (CISA's list, published 2014-04-07) with no row of Red Hat's, as a box whose redhat-vex feed is fresh
// reads it: its document held and naming the releases named (none: a document that names no release of Red Hat Enterprise Linux).
func rhelHeartbleed(held bool, named ...string) Vuln {
	v := silKEV("CVE-2014-0160", "OpenSSL", "OpenSSL", nil, Affected{CPE: rhelSSLCPE, Range: VersionRange{StartIncl: "1.0.1", EndExcl: "1.0.1g"}})
	v.Published = rhelPublished
	return rhelDoc(v, held, named...)
}

// rhelDoc is v with the Red Hat family's freshness: the document of v's CVE held or not, naming the releases named.
func rhelDoc(v Vuln, held bool, named ...string) Vuln {
	key, _ := cveset.Key(v.CVE)
	one := cveset.Of([]uint64{key})
	fd := DistroFresh{Releases: []string{"8", "9"}, ContentAt: silContent, Listed: map[string]cveset.Set{"8": {}, "9": {}}}
	if held {
		fd.Docs = one
		if len(named) > 0 {
			fd.NamesAny = one
		}
		for _, r := range []string{"8", "9"} {
			if slices.Contains(named, r) {
				fd.Listed[r] = one
			}
		}
	}
	v.DistroFresh = cloneFresh(v.DistroFresh)
	v.DistroFresh[DistroRHEL] = fd
	return v
}

func cloneFresh(m map[string]DistroFresh) map[string]DistroFresh {
	out := make(map[string]DistroFresh, len(m)+1)
	for k, v := range m {
		out[k] = v
	}
	return out
}

func rhelSSL(version string) Software {
	s := silPkg("s-rssl", "OpenSSL", "OpenSSL", "3.0.7", version, "openssl", "openssl|openssl")
	s.PkgOrigin = PkgOriginDistribution
	return s
}

// The golden case: Heartbleed on a Rocky Linux 9 openssl, Red Hat's document naming releases 6 and 7 only. The sentence names the
// distribution (Rocky's build), and the pair is ruled out with the distribution rule's cause. The other rules' facts each failing alone
// keep it asked (a finding for the exploited CVE with NVD's range; here no row, so asked).
func TestSilence_RedHatDocumentNamesReleasesButNotTheDevices(t *testing.T) {
	t.Parallel()
	ssl := rhelSSL("1:3.0.7-27.el9")
	v := rhelHeartbleed(true, "6", "7")
	a := Asset{ID: "d-1", Name: "host-01", OS: silRocky, AgentOS: silRocky, Software: []Software{ssl}}
	res := MatchAsset(a, []Vuln{v}, nil, silNow)
	if len(res.Silenced) != 1 {
		t.Fatalf("silenced %+v, unchecked %+v, new %+v", res.Silenced, res.Unchecked, res.New)
	}
	res = MatchAsset(a, []Vuln{v}, map[string]bool{v.CVE: true}, silNow) // the sentence is listed for the CVEs of the window's set
	if got := silCause(t, a, []Vuln{v}, v.CVE); got != CauseDistroUnlisted {
		t.Errorf("cause %q", got)
	}
	want := "Red Hat's statement on CVE-2014-0160 names releases of Red Hat Enterprise Linux but not release 9, and Red Hat lists every release a CVE affects, " +
		"so Rocky Linux's openssl build 1:3.0.7-27.el9 on host-01 is not matched."
	if len(res.Unlisted) != 1 || res.Unlisted[0].Evidence.Summary != want {
		t.Errorf("sentence %+v, want %q", res.Unlisted, want)
	}
	// Red Hat Enterprise Linux itself: "the build"; an AlmaLinux device its own name; release 8 against a document naming 6, 7 and 9
	for _, c := range []struct {
		name, os, build string
		v               Vuln
		want            string
	}{
		{"Red Hat Enterprise Linux", rhelRHEL, "1:3.0.7-27.el9", v, "so the openssl build 1:3.0.7-27.el9 on host-01 is not matched."},
		{"AlmaLinux", rhelAlma, "1:3.0.7-27.el9.alma.1", v, "so AlmaLinux's openssl build 1:3.0.7-27.el9.alma.1 on host-01 is not matched."},
		{"release 8", rhelRHEL8, "1:1.1.1k-9.el8", rhelHeartbleed(true, "6", "7", "9"), "but not release 8,"},
	} {
		d := Asset{ID: "d-1", Name: "host-01", OS: c.os, AgentOS: c.os, Software: []Software{rhelSSL(c.build)}}
		r := MatchAsset(d, []Vuln{c.v}, map[string]bool{c.v.CVE: true}, silNow)
		if len(r.Unlisted) != 1 || !strings.Contains(r.Unlisted[0].Evidence.Summary, c.want) {
			t.Errorf("%s: %+v (unchecked %d)", c.name, r.Unlisted, len(r.Unchecked))
		}
	}
}

// Each fact of the rule failing alone keeps the pair asked (never silenced), and a rule that holds in full is the only way out.
func TestSilence_RedHatDocumentRuleNeedsEveryFact(t *testing.T) {
	t.Parallel()
	ssl := rhelSSL("1:3.0.7-27.el9")
	base := rhelHeartbleed(true, "6", "7")
	with := func(f func(*Vuln)) Vuln { v := base; v.DistroFresh = cloneFresh(v.DistroFresh); f(&v); return v }
	row := func(release, pkg, status, fixed string) []DistroFix {
		return []DistroFix{silRow(DistroRHEL, release, pkg, status, fixed)}
	}
	for _, c := range []struct {
		name string
		sw   Software
		v    Vuln
		want string
	}{
		{"every fact holds", ssl, base, "ruled out distro_unlisted"},
		// the document names release 9, maybe in a statement of this very package the feed keeps no row of (a module stream's, one
		// build's): asked, and never said to be about other packages only
		{"the document names the device's release", ssl, rhelHeartbleed(true, "6", "7", "9"), "asked distro_not_listed"},
		{"the document names the device's release, the package listed in another release", ssl, with(func(v *Vuln) {
			*v = rhelHeartbleed(true, "6", "7", "9")
			v.Distro = row("8", "openssl", "fixed", "1:1.1.1k-9.el8")
		}), "asked distro_other_releases"},
		{"the document names no release of Red Hat Enterprise Linux", ssl, rhelHeartbleed(true), "asked distro_not_listed"},
		{"the document is not held (not read, or its newer copy not read)", ssl, rhelHeartbleed(false, "6", "7"), "asked distro_not_listed"},
		{"the feed is not fresh", ssl, with(func(v *Vuln) { delete(v.DistroFresh, DistroRHEL) }), "asked distro_not_listed"},
		{"the feed does not answer for the release", ssl, with(func(v *Vuln) {
			fd := v.DistroFresh[DistroRHEL]
			fd.Releases = []string{"8"}
			v.DistroFresh[DistroRHEL] = fd
		}), "asked distro_not_listed"},
		{"published after the release came out", ssl, with(func(v *Vuln) { v.Published = time.Date(2022, 5, 18, 0, 0, 0, 0, time.UTC) }), "asked distro_not_listed"},
		{"published on the release's day", ssl, with(func(v *Vuln) { v.Published = time.Date(2022, 5, 17, 0, 0, 0, 0, time.UTC) }), "asked distro_not_listed"},
		{"no publication day", ssl, with(func(v *Vuln) { v.Published = time.Time{} }), "asked distro_not_listed"},
		{"a row of the release (another package)", ssl, with(func(v *Vuln) { v.Distro = row("9", "libssh", "not_affected", "") }), "asked distro_other_packages"},
		{"a triage row of the release", ssl, with(func(v *Vuln) { v.Distro = row("9", "openssl", distroTriage, "") }), "asked distro_triage"},
		{"another release's row beside the installed build", ssl, with(func(v *Vuln) { v.Distro = row("8", "openssl", "fixed", "1:1.1.1k-9.el8") }), "ruled out distro_unlisted"},
		{"installed below another release's fix", rhelSSL("1:1.0.2k-1.el9"), with(func(v *Vuln) { v.Distro = row("8", "openssl", "fixed", "1:1.1.1k-9.el8") }),
			"asked distro_other_releases"},
		{"a build left from another release", rhelSSL("1:1.1.1k-9.el8"), base, "asked distro_not_listed"},
		// judged as an upstream build: NVD's range (1.0.1 to 1.0.1g) does not hold 3.0.7
		{"a build the family did not make", func() Software { s := ssl; s.PkgOrigin = PkgOriginVendor; return s }(), base, "-"},
		// an rpm with the el mark whose builder the package manager did not say (one built locally): Red Hat's word is not about it
		{"a build whose builder is not known", func() Software { s := ssl; s.PkgOrigin = ""; return s }(), base, "asked distro_not_listed"},
		{"a CVE id no listing can hold", ssl, func() Vuln { v := base; v.CVE = "CVE-1998-0001"; return rhelDoc(v, true, "6", "7") }(), "asked distro_not_listed"},
		{"the data is still loading", ssl, with(func(v *Vuln) { v.DistroFirstLoad = map[string]DistroLoad{DistroRHEL: {Fixed: true}} }), "-"}, // waiting for the data: neither asked nor ruled out
	} {
		a := Asset{ID: "d-1", Name: "host-01", OS: silRocky, AgentOS: silRocky, Software: []Software{c.sw}}
		got := silOutcome(t, a, []Vuln{c.v})[c.v.CVE]
		if got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

// The content time and the release's track: a CVE published within DistroTriageGrace of the content time is not ruled out (published
// just before release 9 came out, 2022-05-10, against content times around it), nor is a release not tracked yet or no longer tracked at
// that time.
func TestSilence_RedHatDocumentRuleGraceAndTrack(t *testing.T) {
	t.Parallel()
	ssl := rhelSSL("1:3.0.7-27.el9")
	a := Asset{ID: "d-1", Name: "host-01", OS: silRocky, AgentOS: silRocky, Software: []Software{ssl}}
	at := func(published, content time.Time) Vuln {
		v := rhelHeartbleed(true, "6", "7")
		v.Published = published
		fd := v.DistroFresh[DistroRHEL]
		fd.ContentAt = content
		v.DistroFresh[DistroRHEL] = fd
		return v
	}
	pub := time.Date(2022, 5, 10, 0, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		name               string
		published, content time.Time
		want               string
	}{
		{"the content is made after the grace", pub, pub.Add(DistroTriageGrace + time.Hour), "ruled out distro_unlisted"},
		{"the CVE is published within the grace of the content", pub, pub.Add(DistroTriageGrace - time.Hour), "asked distro_not_listed"},
		{"the release is not tracked yet", rhelPublished, time.Date(2022, 5, 16, 0, 0, 0, 0, time.UTC), "asked distro_not_listed"},
		{"the release's track has ended", rhelPublished, time.Date(2032, 5, 31, 0, 0, 0, 0, time.UTC), "asked distro_not_listed"},
	} {
		v := at(c.published, c.content)
		if got := silOutcome(t, a, []Vuln{v})[v.CVE]; got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
	for rel, want := range map[string][2]string{"8": {"2019-05-07", "2029-05-31"}, "9": {"2022-05-17", "2032-05-31"}} {
		if rhelReleaseDays[rel].Format(time.DateOnly) != want[0] || rhelTrackEnds[rel].Format(time.DateOnly) != want[1] {
			t.Errorf("release %s: day %v, track end %v, want %v", rel, rhelReleaseDays[rel], rhelTrackEnds[rel], want)
		}
	}
	// the day table of Ubuntu and Debian does not carry Red Hat's, so releasedAfterFix reads none for it
	if _, ok := releaseDay(DistroRHEL, "9"); ok {
		t.Error("releaseDay answers for Red Hat's family: the released-after-fix rule would read it")
	}
	if !trackedWhen(DistroRHEL, "9", silNow) || trackedWhen(DistroRHEL, "7", silNow) {
		t.Error("trackedWhen for Red Hat's family")
	}
}

// An open finding of a pair the rule rules out is held with its cause, never closed (M-3a), and no question opens for it.
func TestSilence_RedHatDocumentRuleHoldsAnOpenFinding(t *testing.T) {
	t.Parallel()
	w := newSilWorld(t, silRocky, rhelSSL("1:3.0.7-27.el9"))
	before := rhelHeartbleed(true, "6", "7", "9")
	before.Distro = []DistroFix{silRow(DistroRHEL, "9", "openssl", "open", "")}
	fs, _ := w.pass(t, before)
	if len(fs) != 1 || fs[0].State != StateOpen || !fs[0].Detected {
		t.Fatalf("setup: want one open finding, got %+v", fs)
	}
	after := rhelHeartbleed(true, "6", "7")
	fs, qs := w.pass(t, after)
	if len(fs) != 1 || fs[0].State != StateOpen || !fs[0].Detected || fs[0].held() != CauseDistroUnlisted || w.e.heldEvents(t, fs[0].ID) != 1 {
		t.Fatalf("ruled out: want open, detected, held by %s with one held event; got %+v (held %q)", CauseDistroUnlisted, fs, fs[0].held())
	}
	if slices.ContainsFunc(qs, func(q Question) bool { return q.CVE == after.CVE }) {
		t.Errorf("a question of the ruled-out pair: %+v", qs)
	}
}

// Red Hat's "under investigation" beside a fixed release of the same release and package (an advisory's, or AlmaLinux's own build
// ahead of Red Hat) does not make the fixed build affected: the fix decides the pair as it does alone, at the fix and below it.
func TestDistro_RedHatTriageBesideAFixLeavesTheFixDeciding(t *testing.T) {
	t.Parallel()
	fix := silRow(DistroRHEL, "9", "openssl", "fixed", "1:3.0.7-27.el9")
	triage := silRow(DistroRHEL, "9", "openssl", distroTriage, "")
	for _, build := range []string{"1:3.0.7-27.el9", "1:3.0.7-28.el9", "1:3.0.7-20.el9"} {
		a := Asset{ID: "d-1", Name: "host-01", OS: silRocky, AgentOS: silRocky, Software: []Software{rhelSSL(build)}}
		alone, beside := rhelHeartbleed(false), rhelHeartbleed(false)
		alone.Distro, beside.Distro = []DistroFix{fix}, []DistroFix{fix, triage}
		want := silOutcome(t, a, []Vuln{alone})[alone.CVE]
		if got := silOutcome(t, a, []Vuln{beside})[beside.CVE]; got != want {
			t.Errorf("%s: %q beside the triage, %q with the fix alone", build, got, want)
		}
	}
}

// The closing gate reads the same: an open finding of a Red Hat family build that the fix now covers closes as it does with the fix
// alone; Red Hat's "under investigation" beside the fix holds nothing.
func TestGate_RedHatTriageBesideAFixHoldsNothing(t *testing.T) {
	t.Parallel()
	fix := silRow(DistroRHEL, "9", "openssl", "fixed", "1:3.0.7-27.el9")
	triage := silRow(DistroRHEL, "9", "openssl", distroTriage, "")
	end := func(rows ...DistroFix) (State, GateCause) {
		w := newSilWorld(t, silRocky, rhelSSL("1:3.0.7-27.el9"))
		open := rhelHeartbleed(false)
		open.Distro = []DistroFix{silRow(DistroRHEL, "9", "openssl", "open", "")}
		if fs, _ := w.pass(t, open); len(fs) != 1 || fs[0].State != StateOpen {
			t.Fatalf("setup: want one open finding, got %+v", fs)
		}
		after := rhelHeartbleed(false)
		after.Distro = rows
		fs, _ := w.pass(t, after)
		if len(fs) != 1 {
			t.Fatalf("after the fix: %+v", fs)
		}
		return fs[0].State, fs[0].held()
	}
	ws, wh := end(fix)
	if gs, gh := end(fix, triage); gs != ws || gh != wh {
		t.Errorf("beside the triage: %s held %q; the fix alone: %s held %q", gs, gh, ws, wh)
	}
}
