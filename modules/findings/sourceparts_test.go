package findings

import (
	"database/sql"
	"slices"
	"strings"
	"testing"
	"time"
)

// pppRow is an agent's apk row of a binary of Alpine's ppp source package the catalogue does not name, as the inventory gives it: its
// match key is its own name.
func pppRow(name, rel string) Software {
	return Software{ID: "l-" + name, Display: name, Vendor: name, Product: name, Version: "2.5.2", Source: "agent", Packaged: true, PkgVersion: rel,
		PkgSource: "ppp", KevKeys: []string{name + "|" + name}}
}

// pppHole is a CVE Alpine's data lists under the ppp source, fixed in 2.5.4-r0 on 3.23.
func pppHole() Vuln {
	return Vuln{CVE: "CVE-2026-75883", Vendor: "samba", Product: "ppp", Affected: []Affected{
		{CPE: "cpe:2.3:a:samba:ppp:*:*:*:*:*:*:*:*", Range: VersionRange{EndExcl: "2.5.3"}},
	}, Distro: []DistroFix{{Distro: DistroAlpine, Release: "3.23", Package: "ppp", Status: "fixed", Fixed: "2.5.4-r0"}}}
}

// matchedLines is every line a match result opens or keeps a finding on.
func matchedLines(res MatchResult) []string {
	var out []string
	for _, list := range [][]Match{res.New, res.Existing} {
		for _, m := range list {
			for _, x := range append([]Match{m}, m.Lines...) {
				out = append(out, x.SoftwareID)
			}
		}
	}
	slices.Sort(out)
	return out
}

// One flaw of a source package is one finding on a device, whatever number of its unnamed binaries the package database lists: the
// binary named as the source stands for the others at its release; a binary at another release is its own software; a binary the
// catalogue names, a kernel's package and an rpm are never parts.
func TestSourceParts_OneFindingPerSourcePackage(t *testing.T) {
	t.Parallel()
	router := func(rows ...Software) Asset {
		return Asset{ID: "a-gw-alpine", Name: "gw-alpine", OS: "Alpine Linux 3.23.8", AgentOS: "Alpine Linux 3.23.8", Software: rows}
	}
	all := router(pppRow("ppp-openrc", "2.5.2-r0"), pppRow("ppp-chat", "2.5.2-r0"), pppRow("ppp", "2.5.2-r0"), pppRow("ppp-daemon", "2.5.2-r0"))
	if got := matchedLines(MatchAsset(all, []Vuln{pppHole()}, nil, t0)); !slices.Equal(got, []string{"l-ppp"}) {
		t.Fatalf("the source's four binaries: findings on %v, want one on the binary named as the source", got)
	}
	want := map[string]string{"l-ppp-chat": "l-ppp", "l-ppp-daemon": "l-ppp", "l-ppp-openrc": "l-ppp"}
	if got := sourceParts(all); len(got) != len(want) || got["l-ppp-chat"] != "l-ppp" || got["l-ppp-daemon"] != "l-ppp" || got["l-ppp-openrc"] != "l-ppp" {
		t.Errorf("parts %v, want %v", got, want)
	}
	// none named as the source: the first by name stands for the others
	if got := matchedLines(MatchAsset(router(pppRow("ppp-openrc", "2.5.2-r0"), pppRow("ppp-chat", "2.5.2-r0")), []Vuln{pppHole()}, nil, t0)); !slices.Equal(got, []string{"l-ppp-chat"}) {
		t.Errorf("no binary named as the source: findings on %v", got)
	}
	// a binary left at an older release is exposed on its own
	stale := router(pppRow("ppp", "2.5.4-r0"), pppRow("ppp-chat", "2.5.2-r0"), pppRow("ppp-openrc", "2.5.2-r0"))
	if got := matchedLines(MatchAsset(stale, []Vuln{pppHole()}, nil, t0)); !slices.Equal(got, []string{"l-ppp-chat"}) {
		t.Errorf("ppp updated, its other binaries not: findings on %v, want the one that stands for the 2.5.2-r0 binaries", got)
	}
	// a device of no distribution with data, an rpm device: nothing is grouped
	if got := sourceParts(Asset{ID: "x", OS: "Arch Linux", AgentOS: "Arch Linux", Software: all.Software}); got != nil {
		t.Errorf("Arch: parts %v", got)
	}
	if got := sourceParts(Asset{ID: "r", OS: "Rocky Linux 9.4", AgentOS: "Rocky Linux 9.4", Software: all.Software}); got != nil {
		t.Errorf("Rocky Linux: parts %v", got)
	}
	// a row the catalogue names, a row of a person, a row of a scan: never a part
	named := pppRow("ppp-chat", "2.5.2-r0")
	named.KevKeys = []string{"samba|ppp"}
	person := pppRow("ppp-daemon", "2.5.2-r0")
	person.Source = "manual"
	if got := sourceParts(router(pppRow("ppp", "2.5.2-r0"), named, person)); len(got) != 0 {
		t.Errorf("named and a person's rows: parts %v", got)
	}
}

// pppEnv is a findings service with the Alpine router gw-alpine (lines l-ppp, l-ppp-chat, l-ppp-openrc) and pppHole as the only
// entry; device gives the router's three ppp binaries at the given releases, in that order.
func pppEnv(t *testing.T) (*env, func(rels ...string) Asset) {
	t.Helper()
	e := newEnv(t)
	ctx := t.Context()
	if err := e.db.Write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO inv_asset (id, origin, first_seen, last_seen) VALUES ('a-gw-alpine', 'discovered', '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z')`); err != nil {
			return err
		}
		for _, n := range []string{"ppp", "ppp-chat", "ppp-openrc"} {
			if _, err := tx.ExecContext(ctx, `INSERT INTO inv_software (id, asset_id, product_key, line, display, vendor, product, source, confidence, seen_at, first_seen, last_seen)
				VALUES (?1, 'a-gw-alpine', ?2 || '|' || ?2, '', ?2, ?2, ?2, 'osquery', 0.95, '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z')`, "l-"+n, n); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	e.feeds.vulns = []Vuln{pppHole()}
	e.inv.assets["a-gw-alpine"] = AssetView{ID: "a-gw-alpine", Hostname: ptr("gw-alpine"), IP: "192.0.2.1", Kind: "firewall"}
	return e, func(rels ...string) Asset {
		a := Asset{ID: "a-gw-alpine", Name: "gw-alpine", OS: "Alpine Linux 3.23.8", AgentOS: "Alpine Linux 3.23.8"}
		for i, n := range []string{"ppp", "ppp-chat", "ppp-openrc"} {
			a.Software = append(a.Software, pppRow(n, rels[i]))
		}
		return a
	}
}

// match runs the match of gw-alpine as device reads it and returns the result.
func (e *env) matchRouter(a Asset) UpsertResult {
	e.t.Helper()
	e.inv.match["a-gw-alpine"] = a
	res, err := e.svc.OnMatchChanged(e.t.Context(), "a-gw-alpine")
	if err != nil {
		e.t.Fatal(err)
	}
	return res
}

// routerFindings is every finding of gw-alpine: id -> "state line via".
func (e *env) routerFindings() map[string]string {
	e.t.Helper()
	rows, err := e.db.Reader().QueryContext(e.t.Context(), `SELECT id, state, ifnull(software_id, ''), ifnull(via, '') FROM fnd_finding WHERE asset_id = 'a-gw-alpine'`)
	if err != nil {
		e.t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	out := map[string]string{}
	for rows.Next() {
		var id, state, line, via string
		if err := rows.Scan(&id, &state, &line, &via); err != nil {
			e.t.Fatal(err)
		}
		out[id] = state + " " + line + " " + via
	}
	return out
}

// Findings an earlier match opened on each binary of a source package (each binary at its own release then) become one when the
// binaries read one release: the line that stands for them takes one, the others fold into it with their history, and none closes as
// if the software went from the device (a false "patched").
func TestSourceParts_EarlierFindingsOfTheBinariesFoldIntoOne(t *testing.T) {
	t.Parallel()
	e, device := pppEnv(t)
	res := e.matchRouter(device("2.5.2-r0", "2.5.2-r1", "2.5.2-r2")) // three releases: three software, three findings
	if len(res.Created) != 3 {
		t.Fatalf("the test needs a finding per binary: %+v", res)
	}
	was := res.Created
	if res := e.matchRouter(device("2.5.2-r0", "2.5.2-r0", "2.5.2-r0")); len(res.Created) != 0 {
		t.Errorf("one release: %d findings created, want none", len(res.Created))
	}
	got := e.routerFindings()
	if len(got) != 1 {
		t.Fatalf("findings %v, want one", got)
	}
	for id, v := range got {
		if !slices.Contains(was, id) || v != "open l-ppp " {
			t.Errorf("the finding %s is %q, want one of the binaries' (%v) open on l-ppp", id, v, was)
		}
	}
}

// The binaries' findings from before, folded, close once the update reaches every binary: none stays held open for want of a proof
// on a binary that is no longer matched on its own (review H1).
func TestSourceParts_TheUpdateOfEveryBinaryClosesTheFoldedFinding(t *testing.T) {
	t.Parallel()
	e, device := pppEnv(t)
	if res := e.matchRouter(device("2.5.2-r0", "2.5.2-r1", "2.5.2-r2")); len(res.Created) != 3 {
		t.Fatalf("the test needs a finding per binary: %+v", res)
	}
	e.advance(time.Hour)
	e.matchRouter(device("2.5.4-r0", "2.5.4-r0", "2.5.4-r0")) // Alpine's fixed release on every binary
	got := e.routerFindings()
	if len(got) != 1 {
		t.Fatalf("findings %v, want the binaries' one", got)
	}
	for id, v := range got {
		if !strings.HasPrefix(v, "handled l-ppp ") || strings.HasSuffix(v, " ") {
			t.Errorf("the finding %s is %q, want handled on l-ppp with the reason the update gives", id, v)
		}
	}
}

// A binary updated alone leaves the flaw on its source's other binaries: the finding goes to the line that now stands for them, open,
// with its id; nothing closes as fixed while the device still has the flaw, and no second finding opens (review M1).
func TestSourceParts_ABinaryUpdatedAloneLeavesTheFindingOnTheOthers(t *testing.T) {
	t.Parallel()
	e, device := pppEnv(t)
	res := e.matchRouter(device("2.5.2-r0", "2.5.2-r0", "2.5.2-r0"))
	if len(res.Created) != 1 {
		t.Fatalf("the test needs the source's one finding: %+v", res)
	}
	e.advance(time.Hour)
	if res := e.matchRouter(device("2.5.4-r0", "2.5.2-r0", "2.5.2-r0")); len(res.Created) != 0 {
		t.Errorf("ppp updated alone: %d findings created, want none", len(res.Created))
	}
	if got := e.routerFindings(); len(got) != 1 || got[res.Created[0]] != "open l-ppp-chat " {
		t.Errorf("findings %v, want %s open on l-ppp-chat", got, res.Created[0])
	}
}

// A package another party built (a vendor's repository) is matched as its upstream product and keeps its own row: never a source
// part, whatever its source package (review H2).
func TestSourceParts_AVendorsPackagesAreNotGrouped(t *testing.T) {
	t.Parallel()
	row := func(name string) Software {
		s := Software{ID: "l-" + name, Display: name, Vendor: name, Product: name, Version: "8.0.15", Source: "agent", Packaged: true,
			PkgVersion: "8.0.15", PkgSource: "mongodb-org", PkgOrigin: PkgOriginVendor, KevKeys: []string{name + "|" + name}}
		return s
	}
	a := Asset{ID: "db", Name: "db", OS: "Ubuntu 24.04.3 LTS", AgentOS: "Ubuntu 24.04.3 LTS", Software: []Software{row("mongodb-org-server"), row("mongodb-org-shell")}}
	if got := sourceParts(a); len(got) != 0 {
		t.Errorf("a vendor's packages: parts %v", got)
	}
	chosen := pppRow("ppp-chat", "2.5.2-r0")
	chosen.AIProduct = &AIProduct{}
	if got := sourceParts(Asset{ID: "r", OS: "Alpine Linux 3.23.8", AgentOS: "Alpine Linux 3.23.8", Software: []Software{pppRow("ppp", "2.5.2-r0"), chosen}}); len(got) != 0 {
		t.Errorf("a row whose product was chosen: parts %v", got)
	}
}
