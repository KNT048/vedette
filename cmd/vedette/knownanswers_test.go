package main

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/core/versionscheme"
	"github.com/knt048/vedette/core/winrel"
	"github.com/knt048/vedette/modules/findings"
	"github.com/knt048/vedette/modules/inventory"
)

// The known answers: real products at real versions, each with one CVE and what the maker's own advisory says of that version
// (testdata/known-answers.json, the advisory's address in "source"). Comparing two builds of Vedette on the same box shows what a change
// moved, never an answer both get wrong; this compares with the makers. Each case is a device made the way a customer's is (picked on the
// Add device page, or reported by osquery on a Windows machine), read back through the inventory and matched against the entries a box
// held (testdata/known-answers-entries.json.gz).
//
// "vedette" in a case is what the match answers today, right or not: affected, not_affected, undecided (the page asks or says it could
// not be checked) or silent (nothing about the CVE is shown). A change that moves any of them fails this test and names each one, better
// or worse; when every move is meant, VEDETTE_WRITE_ANSWERS=1 go test ./cmd/vedette/ -run TestKnownAnswers records them, and the
// difference in the file shows the reviewer which products a change reaches.
const (
	answersFile = "testdata/known-answers.json"
	entriesFile = "testdata/known-answers-entries.json.gz"
)

type knownAnswers struct {
	// Context are CVEs no case asks about, in the entries because they once changed what the match says of another CVE.
	Context []string       `json:"context"`
	Cases   []answerCase   `json:"cases"`
	byWay   map[string]int // cases per way in, for the log
}

type answerCase struct {
	Maker   string `json:"maker"`
	Line    string `json:"line"` // the product as its maker or Windows writes it
	Version string `json:"version"`
	CVE     string `json:"cve"`
	Truth   string `json:"truth"`   // affected or not_affected, by the maker
	Fixed   string `json:"fixed"`   // the first fixed release of the version's line, "" when the advisory names none
	Source  string `json:"source"`  // the advisory
	Vedette string `json:"vedette"` // what the match answers today

	// one of: Pick, the catalogue entry a person picks; Product, the vendor and product a person types; Program, the publisher of a
	// program osquery lists on a Windows machine; none, a Windows release osquery reports
	Pick    string     `json:"pick,omitempty"`
	Product *[2]string `json:"product,omitempty"`
	Program string     `json:"program,omitempty"`
}

func (c answerCase) String() string {
	return fmt.Sprintf("%s %s, %s (the maker: %s)", c.Line, c.Version, c.CVE, c.Truth)
}

// answerEntries is what a box held: the entries of the cases' CVEs, the exploited list's names in them, and Microsoft's monthly updates.
type answerEntries struct {
	Taken   time.Time       `json:"taken"`
	Updates []answerUpdate  `json:"updates"`
	Vulns   []findings.Vuln `json:"vulns"`
}

// answerUpdate is one monthly update of a Windows release (winrel.Update without its KB number).
type answerUpdate struct {
	Build  int    `json:"b"`
	Server bool   `json:"s,omitempty"`
	Rev    int    `json:"r"`
	Day    string `json:"d"`
}

const (
	answerAffected    = "affected"
	answerNotAffected = "not_affected"
	answerUndecided   = "undecided"
	answerSilent      = "silent"
)

// grade is what an answer is worth to the customer, best first: 3 right (a CVE that does not apply may also be left out), 2 undecided,
// 1 wrong but seen (called affected though fixed), 0 an affected device told nothing, -1 an affected device called safe.
func (c answerCase) grade(got string) int {
	switch {
	case got == c.Truth, got == answerSilent && c.Truth == answerNotAffected:
		return 3
	case got == answerUndecided:
		return 2
	case c.Truth == answerNotAffected:
		return 1
	case got == answerSilent:
		return 0
	}
	return -1
}

var gradeNames = map[int]string{3: "right", 2: "undecided", 1: "affected though fixed", 0: "missed", -1: "called safe though affected"}

func readAnswers(t *testing.T) knownAnswers {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(mustRead(t, answersFile)))
	dec.DisallowUnknownFields()
	k := knownAnswers{byWay: map[string]int{}}
	if err := dec.Decode(&k); err != nil {
		t.Fatalf("%s: %v", answersFile, err)
	}
	seen := map[string]bool{}
	for _, c := range k.Cases {
		id := c.Line + "|" + c.Version + "|" + c.CVE
		if seen[id] || c.Truth != answerAffected && c.Truth != answerNotAffected || !strings.HasPrefix(c.Source, "https://") {
			t.Fatalf("%s: a case twice, without the maker's answer or without its source: %+v", answersFile, c)
		}
		seen[id] = true
	}
	return k
}

func readAnswerEntries(t *testing.T) answerEntries {
	t.Helper()
	zr, err := gzip.NewReader(bytes.NewReader(mustRead(t, entriesFile)))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := io.ReadAll(zr)
	if err != nil {
		t.Fatal(err)
	}
	var e answerEntries
	if err := json.Unmarshal(raw, &e); err != nil {
		t.Fatalf("%s: %v", entriesFile, err)
	}
	for _, v := range e.Vulns { // a version scheme is written by its name: its reading rules are the code's
		for i := range v.Schemed {
			if r := &v.Schemed[i]; r.Scheme != nil {
				s, ok := versionscheme.Lookup(r.Scheme.Name)
				if !ok {
					t.Fatalf("%s: %s names an unknown version scheme %q", entriesFile, v.CVE, r.Scheme.Name)
				}
				r.Scheme = s
			}
		}
	}
	return e
}

// answerDevices makes one device per case through the ways a customer has and returns each as the matcher reads it. The entries' names are
// put on the box's exploited list first: the catalogue gives a picked product the names of that list.
func answerDevices(t *testing.T, k knownAnswers, vulns []findings.Vuln) []findings.Asset {
	t.Helper()
	ctx := t.Context()
	b := newReporterBox(t)
	b.s.setFindings(false) // the cases are matched here, against the entries, not by the box's own pass
	for _, v := range vulns {
		if v.Vendor != "" {
			b.s.kevAdded(v.CVE, v.Vendor, v.Product, v.DateAdded)
		}
	}
	inv := findingsInventory{b.s.d.Inventory}
	out := make([]findings.Asset, len(k.Cases))
	for i, c := range k.Cases {
		var id string
		in := inventory.AddInput{CatalogID: c.Pick, Version: c.Version}
		if c.Product != nil {
			in.Vendor, in.Product = c.Product[0], c.Product[1]
		}
		if c.Pick != "" || c.Product != nil {
			k.byWay["picked"]++
			r, err := b.s.d.Inventory.AddDevice(ctx, "it@acme.example", in)
			if err != nil {
				t.Fatalf("%s: %v", c, err)
			}
			id = r.ID
		} else {
			k.byWay["reported"]++
			id = b.windowsReport(i, c)
		}
		a, ok, err := inv.MatchInput(ctx, id)
		if err != nil || !ok || len(a.Software) == 0 {
			t.Fatalf("%s: the device has nothing to match (found %v): %v", c, ok, err)
		}
		out[i] = a
	}
	return out
}

// windowsReport is a Windows machine with the release of c, or for a program a release it runs on with the program in its list (windowsPC).
func (b *reporterBox) windowsReport(n int, c answerCase) string {
	name, version := c.Line, c.Version
	programs := []map[string]string{{"name": "Microsoft Edge", "version": "143.0.3650.80", "publisher": "Microsoft Corporation"}}
	if c.Program != "" {
		name, version = "Microsoft Windows 11 Pro", "10.0.26100.7462"
		if strings.Contains(c.Line, " Server ") {
			name, version = "Microsoft Windows Server 2022 Standard", "10.0.20348.4529"
		}
		programs = append(programs, map[string]string{"name": c.Line, "version": c.Version, "publisher": c.Program})
	}
	return b.windowsPC(n, name, version, programs...)
}

// windowsPC is a Windows machine's first osquery report: its release and its programs. n numbers the machine (its name, address and
// card). It returns the device.
func (b *reporterBox) windowsPC(n int, name, version string, programs ...map[string]string) string {
	t := b.t
	t.Helper()
	b.skew.Add(int64(time.Minute)) // machines enrol one after the other, not all at once
	addr := fmt.Sprintf("192.168.%d.%d", 40+n/200, 1+n%200)
	dot := strings.LastIndexByte(version, '.')
	build, rev := version[:dot], version[dot+1:]
	os := map[string]string{"name": name, "version": build, "build": strings.TrimPrefix(build, "10.0."), "platform": "windows", "arch": "64-bit"}
	m := b.machine(fmt.Sprintf("pc-%03d", n), addr, os, "programs")
	snap := func(name string, rows ...map[string]string) map[string]any {
		return map[string]any{"name": name, "action": "snapshot", "snapshot": rows}
	}
	m.post("/intake/osquery/log", map[string]any{"node_key": m.key, "log_type": "result", "data": []any{
		snap("os_version", os),
		snap("os_revision", map[string]string{"name": name, "version": build, "revision": rev, "arch": "64-bit"}),
		snap("interfaces", map[string]string{"mac": fmt.Sprintf("52:54:00:00:%02x:%02x", n/256, n%256), "address": addr}),
		snap("programs", programs...),
	}})
	addrs, err := b.s.d.Inventory.AddressMap(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if addrs[addr] == "" {
		t.Fatalf("%s %s: no device for the machine", name, version)
	}
	return addrs[addr]
}

// answer is what the device's match says of the CVE.
func answer(a findings.Asset, vulns []findings.Vuln, cve string, now time.Time) string {
	m := findings.MatchAsset(a, vulns, map[string]bool{cve: true}, now)
	has := func(ls ...[]findings.Match) bool {
		return slices.ContainsFunc(slices.Concat(ls...), func(x findings.Match) bool { return x.CVE == cve })
	}
	switch {
	case has(m.New, m.Existing):
		return answerAffected
	case has(m.NotAffected):
		return answerNotAffected
	// only what a person is shown: the lists of matches a rule set aside (Aged, NameOnly, Unlisted, OtherPlatform, Silenced) show nothing by
	// themselves, and a question is in Unchecked too
	case slices.ContainsFunc(m.Unchecked, func(u findings.Unchecked) bool { return u.CVE == cve }),
		slices.ContainsFunc(m.NotComparable, func(n findings.NotComparable) bool { return n.CVE == cve }),
		slices.ContainsFunc(m.NeedVersion, func(n findings.VersionNeeded) bool { return slices.Contains(n.CVEs, cve) }):
		return answerUndecided
	}
	return answerSilent
}

// scoreAnswers matches every case and returns what each answers; the log shows what they are worth by maker.
func scoreAnswers(t *testing.T, k knownAnswers, assets []findings.Asset, vulns []findings.Vuln, now time.Time) []string {
	t.Helper()
	got := make([]string, len(k.Cases))
	byMaker, all := map[string]map[int]int{}, map[int]int{}
	for i, c := range k.Cases {
		got[i] = answer(assets[i], vulns, c.CVE, now)
		if byMaker[c.Maker] == nil {
			byMaker[c.Maker] = map[int]int{}
		}
		byMaker[c.Maker][c.grade(got[i])]++
		all[c.grade(got[i])]++
	}
	line := func(name string, n map[int]int) {
		var parts []string
		for g := 3; g >= -1; g-- {
			if n[g] > 0 {
				parts = append(parts, fmt.Sprintf("%d %s", n[g], gradeNames[g]))
			}
		}
		t.Logf("%-20s %s", name, strings.Join(parts, ", "))
	}
	for _, m := range slices.Sorted(maps.Keys(byMaker)) {
		line(m, byMaker[m])
	}
	line(fmt.Sprintf("all %d", len(k.Cases)), all)
	return got
}

// movedAnswers names every case whose answer is not the recorded one, and every affected device called safe, recorded or not.
func movedAnswers(k knownAnswers, got []string) (moved, unsafe []string) {
	for i, c := range k.Cases {
		if c.grade(got[i]) < 0 {
			unsafe = append(unsafe, c.String())
		}
		if got[i] == c.Vedette {
			continue
		}
		how := "same worth"
		if was, is := c.grade(c.Vedette), c.grade(got[i]); is > was {
			how = "BETTER"
		} else if is < was {
			how = "WORSE"
		}
		moved = append(moved, fmt.Sprintf("%s: %s, was %q, now %q", how, c, c.Vedette, got[i]))
	}
	slices.Sort(moved)
	return moved, unsafe
}

func TestKnownAnswers(t *testing.T) { // not parallel: the monthly updates are the process's (core/winrel)
	k, e := readAnswers(t), readAnswerEntries(t)
	have := map[string]bool{}
	for _, v := range e.Vulns {
		have[v.CVE] = true
	}
	for _, c := range k.Cases {
		if !have[c.CVE] {
			t.Fatalf("%s: %s has no entry of it (TestPerfKnownAnswers writes the file)", c, entriesFile)
		}
	}
	findings.ParseCPEs(e.Vulns)
	assets := answerDevices(t, k, e.Vulns)
	learnAnswerUpdates(t, e)
	got := scoreAnswers(t, k, assets, e.Vulns, e.Taken)
	t.Logf("devices: %v", k.byWay)
	moved, unsafe := movedAnswers(k, got)
	for _, u := range unsafe {
		t.Errorf("an affected device is called safe: %s", u)
	}
	if os.Getenv("VEDETTE_WRITE_ANSWERS") == "1" {
		for i := range k.Cases {
			k.Cases[i].Vedette = got[i]
		}
		writeAnswers(t, k)
		t.Logf("%s written; %d answers moved:\n%s", answersFile, len(moved), strings.Join(moved, "\n"))
		return
	}
	if len(moved) > 0 {
		t.Errorf("%d answers moved from the recorded ones; when each is meant, record them with VEDETTE_WRITE_ANSWERS=1:\n%s", len(moved), strings.Join(moved, "\n"))
	}
}

// learnAnswerUpdates gives the match the monthly updates the box had read; the stacks' own (none) come back after the test.
func learnAnswerUpdates(t *testing.T, e answerEntries) {
	t.Helper()
	us := make([]winrel.Update, len(e.Updates))
	for i, u := range e.Updates {
		day, err := time.Parse(time.DateOnly, u.Day)
		if err != nil {
			t.Fatal(err)
		}
		us[i] = winrel.Update{Build: u.Build, Server: u.Server, Rev: u.Rev, Day: day}
	}
	t.Cleanup(func() { winrel.LearnUpdates(nil) })
	if n := winrel.LearnUpdates(us); n != len(us) || n == 0 {
		t.Fatalf("%d of %d monthly updates taken", n, len(us))
	}
}

func writeAnswers(t *testing.T, k knownAnswers) {
	t.Helper()
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", " ")
	if err := enc.Encode(k); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(answersFile, b.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
}
