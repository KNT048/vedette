package main

// review: the step between the aggregator and the signature in the feed repository's daily workflow. It decides what of the day's run
// is released, with no person in the loop:
//
//	vedette-feed review --base DIR (--run DIR | --carry) --out DIR --state DIR --summary FILE [--pack DIR] [--readings DIR] [--names DIR] [--identity-maintainer DIR] [--cap-usd X]
//
// --base holds the files of the latest release, verified (vedette-feed verify), with their signatures; --run what the aggregator
// wrote this run from them (research.json, report.json, and identity.json, bulletins.json, advisories.json when those steps ran).
// --state is the workflow's state between runs: the items reviewed before (reviewed.json: an item reviewed once is never sent to the
// model again), the quarantined ones (quarantine.json) and the day's spending on the model (budget.json).
//
// Each new or changed research claim and identity item a box submitted goes through deterministic checks first (the aggregator's
// own: schema, the quote found on the cited page read again this run, the box's validation; here: the product named on the page or
// in the CVE record), then, once, through the model's trust review (review_ai.go), which can only quarantine. A failed check
// quarantines; an item the model did not answer for (the day's cap, the API down) waits for the next run and is not released. A
// research claim leaves the feed only by a maintainer's withdrawal the aggregator applied; an identity item only by one in
// --identity-maintainer. The facts files (bulletins, advisories) carry no box's text and are not reviewed; the OpenJDK facts are
// never built here (a person saves those pages by hand) and are carried forward signed. A file that would take away an abnormal
// share of what the release before it held (core/feedguard, the box's own bound) is not released: the signed one is carried.
//
// It writes to --out the files of the release (each changed file unsigned, each carried one with its signature), plan.json (whether
// there is a release, its version and its files) and the run's Markdown summary to --summary (counts, cost, quarantined items).
// Nothing changed: plan.json says no release and the workflow ends.
//
// --pack is a new CVE pack (pack-build, cvepack.go): it makes a release even when no feed file changed, and gets the release's version.
// A pack that does not check out never stops the release: the base release's manifest is carried with its signature. --carry stands for
// --run when no aggregator ran (nothing it reads changed): every feed file is carried, and only a new pack or new readings make a
// release. --readings is what the readings job wrote (readings.go): a new file of CVE readings makes a release like a new pack; one
// that may not be released, or none, leaves the base release's file and ledger carried (readings_release.go). --names is what the
// names step wrote (names.go), carried and released the same way.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	iofs "io/fs"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/knt048/vedette/core/advisoryfacts"
	"github.com/knt048/vedette/core/bulletinfacts"
	"github.com/knt048/vedette/core/communityfeed"
	"github.com/knt048/vedette/core/feedguard"
	"github.com/knt048/vedette/core/openjdkfacts"
	"github.com/knt048/vedette/modules/feeds"
)

// reviewState is reviewed.json: what was decided about an item, by its key (evidenceKeyOf, identityKeyOf), and how many times the
// model gave no usable answer about it.
type reviewState struct {
	Reviewed map[string]reviewMark `json:"reviewed"`
	Attempts map[string]int        `json:"attempts"`
}

type reviewMark struct {
	Verdict string `json:"verdict"`
	Day     string `json:"day"`
}

// quarantined is one item of quarantine.json.
type quarantined struct {
	Key      string `json:"key"`
	Kind     string `json:"kind"` // claim, identity
	What     string `json:"what"` // the CVE and product, or the program and product
	URL      string `json:"url,omitempty"`
	Category string `json:"category"`
	Reason   string `json:"reason"`
	Day      string `json:"day"`
}

// reviewPlan is plan.json.
type reviewPlan struct {
	Release bool     `json:"release"`
	Version string   `json:"version,omitempty"`
	Files   []string `json:"files"`
	Signed  []string `json:"carried"` // the files carried with the signature they were published with
	Parts   []string `json:"parts"`   // the parts of a new CVE pack: assets of the release only, too large for a commit
	Assets  []string `json:"assets"`  // other unsigned assets of the release only: the ledgers beside the signed files
}

// maxAttempts is how many runs the model may fail to answer about an item before it is quarantined.
const maxAttempts = 3

type reviewRun struct {
	now        time.Time
	day        string
	ai         *trustReviewer
	state      reviewState
	quarantine []quarantined
	qset       map[string]bool

	// counts for the summary
	passed, waited, newlyQuarantined, skipped int
	notes                                     []string
	readingsDir, namesDir                     string // --readings, --names
	newQ                                      []quarantined
}

func evidenceKeyOf(c communityfeed.Claim) string {
	h := sha256.Sum256([]byte("evidence1\x1f" + communityfeed.GroupKey(c.Fact) + "\x1f" + c.URL + "\x1f" + c.Quote))
	return "c:" + hex.EncodeToString(h[:16])
}

func identityKeyOf(it communityfeed.Identity) string {
	h := sha256.Sum256([]byte("identity1\x1f" + itemKey(it)))
	return "i:" + hex.EncodeToString(h[:16])
}

func runReview(ctx context.Context, args []string, stdout, stderr io.Writer, getenv func(string) string) error {
	fs := flag.NewFlagSet("review", flag.ContinueOnError)
	fs.SetOutput(stderr)
	base := fs.String("base", "", "the verified files of the latest release")
	runDir := fs.String("run", "", "the aggregator's output of this run")
	out := fs.String("out", "", "where to write the release's files and plan.json")
	stateDir := fs.String("state", "", "the state kept between runs (reviewed.json, quarantine.json, budget.json)")
	summary := fs.String("summary", "", "where to write the run's Markdown summary")
	packDir := fs.String("pack", "", "a new CVE pack to release (pack-build's --dir)")
	carry := fs.Bool("carry", false, "no aggregator ran: carry every feed file")
	readingsDir := fs.String("readings", "", "what the readings job wrote (readings' --out)")
	namesDir := fs.String("names", "", "what the names step wrote (names' --out)")
	idMaint := fs.String("identity-maintainer", "", "the maintainer's identity withdrawals the aggregator was given")
	capUSD := fs.Float64("cap-usd", trMaxCapUSD, "the most the model review may spend in a day (UTC), in US dollars (at most 2)")
	if err := fs.Parse(args); err != nil || fs.NArg() > 0 || *base == "" || (*runDir == "") != *carry || *out == "" || *stateDir == "" || *summary == "" {
		return errUsage
	}
	if math.IsNaN(*capUSD) || *capUSD < 0 || *capUSD > trMaxCapUSD {
		return fmt.Errorf("review: --cap-usd must be between 0 and %.0f", trMaxCapUSD)
	}
	now := time.Now().UTC()
	r, err := newReviewRun(*stateDir, now)
	if err != nil {
		return err
	}
	r.readingsDir, r.namesDir = *readingsDir, *namesDir
	budgetPath := filepath.Join(*stateDir, "budget.json")
	budget, err := loadBudget(budgetPath, r.day)
	if err != nil {
		return err
	}
	r.ai = newTrustReviewer(getenv, int64(math.Round(*capUSD*1e9)), budget)
	if r.ai != nil {
		r.ai.persist = func() error { return r.save(*stateDir, budgetPath, budget) }
	}
	plan, err := r.review(ctx, *base, *runDir, *out, *idMaint, *packDir)
	// the reviews made are kept whatever happens next: they were paid for
	if serr := r.save(*stateDir, budgetPath, budget); serr != nil {
		err = errors.Join(err, serr)
	}
	if err != nil {
		return err
	}
	if err := writeFile(*summary, []byte(r.summary(plan, budget))); err != nil {
		return err
	}
	data, _ := json.MarshalIndent(plan, "", "  ")
	if err := writeFile(filepath.Join(*out, "plan.json"), append(data, '\n')); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(stdout, "vedette-feed: review: %d passed, %d quarantined, %d waiting; release %v %s\n", r.passed, r.newlyQuarantined, r.waited,
		plan.Release, plan.Version)
	return nil
}

func newReviewRun(stateDir string, now time.Time) (*reviewRun, error) {
	r := &reviewRun{now: now, day: now.Format(time.DateOnly), qset: map[string]bool{},
		state: reviewState{Reviewed: map[string]reviewMark{}, Attempts: map[string]int{}}}
	if err := os.MkdirAll(stateDir, 0o750); err != nil {
		return nil, err
	}
	if err := readJSONFile(filepath.Join(stateDir, "reviewed.json"), &r.state); err != nil {
		return nil, err
	}
	if r.state.Reviewed == nil {
		r.state.Reviewed = map[string]reviewMark{}
	}
	if r.state.Attempts == nil {
		r.state.Attempts = map[string]int{}
	}
	if err := readJSONFile(filepath.Join(stateDir, "quarantine.json"), &r.quarantine); err != nil {
		return nil, err
	}
	for _, q := range r.quarantine {
		r.qset[q.Key] = true
	}
	return r, nil
}

// readJSONFile reads path into v; a missing file leaves v as it is.
func readJSONFile(path string, v any) error {
	data, err := os.ReadFile(path) //nolint:gosec // G304: a state file the command was given
	if errors.Is(err, iofs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := json.Unmarshal(data, v); err != nil {
		return fmt.Errorf("review: %s does not read: %w", path, err)
	}
	return nil
}

func (r *reviewRun) save(stateDir, budgetPath string, budget *aiBudget) error {
	for path, v := range map[string]any{filepath.Join(stateDir, "reviewed.json"): r.state, filepath.Join(stateDir, "quarantine.json"): r.quarantine, budgetPath: budget} {
		data, err := json.MarshalIndent(v, "", "  ")
		if err != nil {
			return err
		}
		if err := writeFile(path, append(data, '\n')); err != nil {
			return err
		}
	}
	return nil
}

// decide is the fate of one item (or a group of items about one page): pass, wait, or quarantine (recorded). key names each item;
// ask is the model's question; check is the deterministic check's failure ("" when it passed).
func (r *reviewRun) decide(ctx context.Context, keys []string, what, url, check string, ask reviewItem) bool {
	quarantine := func(category, reason string) bool {
		for _, k := range keys {
			q := quarantined{Key: k, Kind: ask.kind, What: what, URL: url, Category: category, Reason: reason, Day: r.day}
			r.quarantine = append(r.quarantine, q)
			r.newQ = append(r.newQ, q)
			r.qset[k] = true
			delete(r.state.Attempts, k)
		}
		r.newlyQuarantined += len(keys)
		return false
	}
	if check != "" {
		return quarantine("check", check)
	}
	allOK := true
	for _, k := range keys {
		if r.state.Reviewed[k].Verdict != verdictOK {
			allOK = false
		}
	}
	if allOK { // reviewed before: never sent again
		r.passed += len(keys)
		return true
	}
	if r.ai == nil {
		r.waited += len(keys)
		return false
	}
	v, ok := r.ai.review(ctx, ask)
	if !ok {
		if r.ai.stopped == "" { // the model gave no usable answer: counted, and quarantined after maxAttempts runs
			n := 0
			for _, k := range keys {
				r.state.Attempts[k]++
				n = max(n, r.state.Attempts[k])
			}
			if n >= maxAttempts {
				return quarantine("no_answer", fmt.Sprintf("the trust review gave no usable answer %d times", n))
			}
		}
		r.waited += len(keys)
		return false
	}
	if v.Verdict == verdictQuarantine {
		return quarantine(v.Category, v.Reason)
	}
	for _, k := range keys {
		r.state.Reviewed[k] = reviewMark{Verdict: verdictOK, Day: r.day}
		delete(r.state.Attempts, k)
	}
	r.passed += len(keys)
	return true
}

// claimItem is one new or changed claim of the run's report.
type claimItem struct {
	added      bool
	claim, old communityfeed.FeedClaim
	page       string
	namesCVE   string
	context    string
	record     string
}

// review decides the release of one run; runDir is "" when no aggregator ran.
func (r *reviewRun) review(ctx context.Context, baseDir, runDir, outDir, idMaint, packDir string) (reviewPlan, error) {
	plan := reviewPlan{Files: []string{}, Signed: []string{}, Parts: []string{}, Assets: []string{}}
	if err := os.MkdirAll(outDir, 0o750); err != nil {
		return plan, err
	}
	base, leftOut, err := readFeed(filepath.Join(baseDir, communityfeed.FeedFile))
	if err != nil {
		return plan, fmt.Errorf("review: the base release: %w", err)
	}
	if base.Version == "" {
		return plan, errors.New("review: the base release has no research feed")
	}
	if len(leftOut) > 0 {
		r.notes = append(r.notes, fmt.Sprintf("Research feed: %d claims of the release before are left out: their quotes do not carry their versions by today's rules.", len(leftOut)))
	}
	rel := runRelease{feed: base, researchChanged: len(leftOut) > 0}
	if runDir == "" {
		return r.release(plan, base, rel, baseDir, outDir, packDir)
	}
	var rep reportFile
	if err := readJSONFile(filepath.Join(runDir, "report.json"), &rep); err != nil {
		return plan, err
	}
	if rep.Schema != ReportSchema || rep.OldVersion != base.Version {
		return plan, fmt.Errorf("review: the run's report is not of the base release (%q from %q, base %q)", rep.Schema, rep.OldVersion, base.Version)
	}
	run, _, err := readFeed(filepath.Join(runDir, communityfeed.FeedFile))
	if err != nil {
		return plan, fmt.Errorf("review: the run's feed: %w", err)
	}

	// --- research claims ---
	var items []claimItem
	for _, a := range rep.Added {
		items = append(items, claimItem{added: true, claim: a.Claim, page: a.Page, namesCVE: a.NamesCVE, context: a.Context, record: a.RecordText})
	}
	for _, u := range rep.Updated {
		if onlyContributors(u.Old, u.New) {
			r.skipped++
			continue
		}
		items = append(items, claimItem{claim: u.New, old: u.Old, page: u.Page, namesCVE: u.NamesCVE, context: u.Context, record: u.RecordText})
	}
	type group struct {
		cve, url string
		items    []claimItem
	}
	groups := map[string]*group{}
	var order []string
	for _, it := range items {
		k := it.claim.CVE + "\x1f" + it.claim.URL
		if groups[k] == nil {
			groups[k] = &group{cve: it.claim.CVE, url: it.claim.URL}
			order = append(order, k)
		}
		groups[k].items = append(groups[k].items, it)
	}
	slices.Sort(order)
	refused := map[string]bool{} // canonical claim of each item not released
	for _, k := range order {
		g := groups[k]
		var keys, lines []string
		check := ""
		var keep []claimItem
		for _, it := range g.items {
			ek := evidenceKeyOf(it.claim.Claim)
			if r.qset[ek] { // quarantined at an earlier run: never released, never asked again
				refused[string(canonical(it.claim))] = true
				continue
			}
			keep = append(keep, it)
			keys = append(keys, ek)
			lines = append(lines, claimLine(it))
			if c := claimCheck(it); c != "" && check == "" {
				check = c
			}
		}
		if len(keep) == 0 {
			continue
		}
		ctxText, record := "", ""
		for _, it := range keep {
			if it.context != "" && !strings.Contains(ctxText, it.context) {
				ctxText += it.context + "\n[…]\n"
			}
			record = cmpStr(record, it.record)
		}
		ask := reviewItem{kind: "claim", text: fmt.Sprintf("CVE: %s\nPage: %s\nClaims:\n%s", g.cve, g.url, strings.Join(lines, "\n")),
			pageText: ctxText, recordText: record}
		if !r.decide(ctx, keys, g.cve+" "+productName(keep[0].claim.Product), g.url, check, ask) {
			for _, it := range keep {
				refused[string(canonical(it.claim))] = true
			}
		}
	}
	finalClaims, err := applyRefused(run.Claims, items, refused)
	if err != nil {
		return plan, err
	}
	if problems := baseKept(base.Claims, finalClaims, rep); len(problems) > 0 {
		return plan, fmt.Errorf("review: the run's feed does not keep the base release:\n  %s", strings.Join(problems, "\n  "))
	}
	researchChanged := len(leftOut) > 0 || !sameClaims(base.Claims, finalClaims)
	if researchChanged {
		if closing, standing := droppedCVEs(claimCVEs(base.Claims), claimCVEs(finalClaims)); feedguard.Abnormal(closing, standing) {
			r.notes = append(r.notes, fmt.Sprintf("Research feed: the run would take away the claims of %d of %d CVEs at once; not released (the signed claims are kept).", closing, standing))
			finalClaims, researchChanged = base.Claims, len(leftOut) > 0
		}
	}

	// --- identity items ---
	idChanged, idBytes, err := r.reviewIdentity(ctx, baseDir, runDir, idMaint)
	if err != nil {
		return plan, err
	}

	// --- facts files: carried, or the run's when it changed and drops no abnormal share ---
	facts := map[string][]byte{}
	for _, f := range []struct {
		name string
		cves func([]byte) (map[string]bool, error)
	}{
		{bulletinfacts.File, bulletinCVEs},
		{advisoryfacts.File, advisoryCVEs},
		{bulletinfacts.ChannelsFile, channelCVEs},
	} {
		nb, err := os.ReadFile(filepath.Join(runDir, f.name)) //nolint:gosec // G304: the run's own file
		if err != nil {
			continue // the step did not run or failed: the signed file is carried
		}
		ob, oerr := os.ReadFile(filepath.Join(baseDir, f.name)) //nolint:gosec // G304: the base release's file
		if oerr == nil && bytes.Equal(nb, ob) {
			continue
		}
		newC, err := f.cves(nb)
		if err != nil {
			r.notes = append(r.notes, fmt.Sprintf("%s: the run's file does not read (%v); the signed one is carried.", f.name, err))
			continue
		}
		if oerr == nil {
			oldC, err := f.cves(ob)
			if err != nil {
				return plan, fmt.Errorf("review: the base release's %s: %w", f.name, err)
			}
			if closing, standing := droppedCVEs(oldC, newC); feedguard.Abnormal(closing, standing) {
				r.notes = append(r.notes, fmt.Sprintf("%s: the run would take away the facts of %d of %d CVEs at once; the signed file is carried.", f.name, closing, standing))
				continue
			}
		}
		facts[f.name] = nb
	}

	rel = runRelease{feed: run, researchChanged: researchChanged, newVersion: rep.NewVersion, facts: facts}
	rel.feed.Claims = finalClaims
	if idChanged {
		rel.identity = idBytes
	}
	return r.release(plan, base, rel, baseDir, outDir, packDir)
}

// runRelease is what a run changed and may release.
type runRelease struct {
	feed            communityfeed.Feed // the claims to release
	researchChanged bool
	newVersion      string            // the version the aggregator gave the feed
	identity        []byte            // nil: carried
	facts           map[string][]byte // the changed facts files by name
}

// release writes the release's files to outDir: what the run changed, the new CVE pack, and every other file of the base release with
// its signature. Nothing changed: the plan says no release.
func (r *reviewRun) release(plan reviewPlan, base communityfeed.Feed, rel runRelease, baseDir, outDir, packDir string) (reviewPlan, error) {
	changed := rel.researchChanged || rel.identity != nil || len(rel.facts) > 0
	pack := r.checkNewPack(packDir)
	paid := make([]*ledgeredFile, len(ledgeredFiles))
	for i, l := range ledgeredFiles {
		paid[i] = r.newLedgered(l, baseDir)
		changed = changed || paid[i] != nil
	}
	if !changed && pack == nil {
		return plan, nil
	}
	// the release: its version is the research feed's (a new one with the same claims when only another file changed)
	feed := rel.feed
	if !rel.researchChanged || rel.newVersion == "" || rel.newVersion == base.Version {
		v, err := nextVersion(base.Version, r.now)
		if err != nil {
			return plan, err
		}
		feed.Version = v
	} else {
		feed.Version = rel.newVersion
	}
	feed.Published = r.now.Format(time.RFC3339)
	data, err := encodeFeed(feed)
	if err != nil {
		return plan, err
	}
	if !communityfeed.NewerVersion(feed.Version, base.Version) {
		return plan, fmt.Errorf("review: the new version %s is not newer than %s", feed.Version, base.Version)
	}
	if pack != nil {
		if plan.Parts, err = releasePack(*pack, packDir, outDir, feed.Version); err != nil {
			r.notes = append(r.notes, fmt.Sprintf("CVE pack: the new one could not be taken (%s); the one before is carried.", oneLine(err.Error(), 200)))
			plan.Parts, pack = []string{}, nil
			if !changed {
				return plan, nil
			}
		}
	}
	plan.Release, plan.Version = true, feed.Version
	write := func(name string, b []byte) error {
		plan.Files = append(plan.Files, name)
		return writeFile(filepath.Join(outDir, name), b)
	}
	if err := write(communityfeed.FeedFile, data); err != nil {
		return plan, err
	}
	if rel.identity != nil {
		if err := write(communityfeed.IdentityFeedFile, rel.identity); err != nil {
			return plan, err
		}
	}
	for _, name := range []string{bulletinfacts.File, advisoryfacts.File, bulletinfacts.ChannelsFile} {
		if b, ok := rel.facts[name]; ok {
			if err := write(name, b); err != nil {
				return plan, err
			}
		}
	}
	// every other file of the base release goes with its signature: a release without it would make boxes drop it
	for _, name := range []string{communityfeed.IdentityFeedFile, openjdkfacts.File, bulletinfacts.File, advisoryfacts.File, bulletinfacts.ChannelsFile} {
		if slices.Contains(plan.Files, name) {
			continue
		}
		b, err := os.ReadFile(filepath.Join(baseDir, name)) //nolint:gosec // G304: the base release's file
		if errors.Is(err, iofs.ErrNotExist) {
			continue
		}
		if err != nil {
			return plan, err
		}
		sig, err := os.ReadFile(filepath.Join(baseDir, name+".minisig")) //nolint:gosec // G304: its signature
		if err != nil {
			return plan, fmt.Errorf("review: the base release's %s has no signature", name)
		}
		if err := write(name, b); err != nil {
			return plan, err
		}
		if err := writeFile(filepath.Join(outDir, name+".minisig"), sig); err != nil {
			return plan, err
		}
		plan.Signed = append(plan.Signed, name)
	}
	for i, l := range ledgeredFiles {
		if err := r.releaseLedgered(&plan, l, paid[i], baseDir, outDir); err != nil {
			return plan, err
		}
	}
	if pack != nil {
		plan.Files = append(plan.Files, feeds.PackManifestFile)
		return plan, nil
	}
	carried, err := r.carryPack(baseDir, outDir)
	if err != nil { // boxes read the other files from this release: a pack that does not read is left out, never in their way
		r.notes = append(r.notes, fmt.Sprintf("CVE pack: the one before could not be carried (%s); this release has none.", oneLine(err.Error(), 200)))
		return plan, nil
	}
	if carried {
		plan.Files = append(plan.Files, feeds.PackManifestFile)
		plan.Signed = append(plan.Signed, feeds.PackManifestFile)
	}
	return plan, nil
}

// reviewIdentity reviews the identity items the run added or changed (the model once per item), takes out those not released, and
// returns the identity feed to release (changed false: the signed one is carried). An item of the base release leaves only by a
// withdrawal in idMaint.
func (r *reviewRun) reviewIdentity(ctx context.Context, baseDir, runDir, idMaint string) (bool, []byte, error) {
	runPath := filepath.Join(runDir, communityfeed.IdentityFeedFile)
	if _, err := os.Stat(runPath); err != nil {
		return false, nil, nil // the step did not run
	}
	next, err := readIdentityFeed(runPath)
	if err != nil {
		return false, nil, fmt.Errorf("review: the run's identity feed: %w", err)
	}
	base, err := readIdentityFeed(filepath.Join(baseDir, communityfeed.IdentityFeedFile))
	if err != nil {
		return false, nil, fmt.Errorf("review: the base release's identity feed: %w", err)
	}
	withdrawn := map[string]bool{}
	if idMaint != "" {
		subs, err := readIdentityDir(idMaint, true)
		if err != nil {
			return false, nil, err
		}
		for _, w := range subs.withdrawals {
			withdrawn[w.key] = true
		}
	}
	old := map[string]communityfeed.FeedIdentity{}
	for _, it := range base.Items {
		old[itemKey(it.Identity)] = it
	}
	nextKeys := map[string]bool{}
	var items []communityfeed.FeedIdentity
	for _, it := range next.Items {
		k := itemKey(it.Identity)
		nextKeys[k] = true
		o, had := old[k]
		if had && o.Identity == it.Identity && o.First == it.First { // the same mapping (maybe more contributors)
			items = append(items, it)
			continue
		}
		ik := identityKeyOf(it.Identity)
		if r.qset[ik] {
			if had {
				items = append(items, o)
			}
			continue
		}
		ask := reviewItem{kind: "identity", text: fmt.Sprintf("Program publisher: %q\nProgram name: %q\nMaps to product: %s %s:%s\nExample CVE: %s",
			it.Publisher, it.Name, it.MapsTo.Kind, it.MapsTo.Vendor, it.MapsTo.Product, it.CVE)}
		if r.decide(ctx, []string{ik}, it.Publisher+" / "+it.Name+" → "+it.MapsTo.Vendor+":"+it.MapsTo.Product, "", "", ask) {
			items = append(items, it)
		} else if had {
			items = append(items, o)
		}
	}
	removed := 0
	for k := range old {
		if !nextKeys[k] {
			if !withdrawn[k] {
				return false, nil, errors.New("review: the run's identity feed lost an item no withdrawal names: nothing is released")
			}
			removed++
		}
	}
	if feedguard.Abnormal(removed, len(base.Items)) {
		r.notes = append(r.notes, fmt.Sprintf("Identity feed: the run would withdraw %d of %d items at once; the signed feed is carried.", removed, len(base.Items)))
		return false, nil, nil
	}
	slices.SortFunc(items, func(a, b communityfeed.FeedIdentity) int {
		return strings.Compare(itemKey(a.Identity), itemKey(b.Identity))
	})
	sortedNext := slices.Clone(next.Items)
	slices.SortFunc(sortedNext, func(a, b communityfeed.FeedIdentity) int {
		return strings.Compare(itemKey(a.Identity), itemKey(b.Identity))
	})
	baseItems := slices.Clone(base.Items)
	slices.SortFunc(baseItems, func(a, b communityfeed.FeedIdentity) int {
		return strings.Compare(itemKey(a.Identity), itemKey(b.Identity))
	})
	if slices.Equal(items, baseItems) {
		return false, nil, nil
	}
	f := next
	if !slices.Equal(items, sortedNext) { // some were taken out: keep the aggregator's order for the rest
		keep := map[string]communityfeed.FeedIdentity{}
		for _, it := range items {
			keep[itemKey(it.Identity)] = it
		}
		f.Items = nil
		for _, it := range next.Items {
			if k, ok := keep[itemKey(it.Identity)]; ok {
				f.Items = append(f.Items, k)
			}
		}
		for _, it := range items { // a base item put back in place of a refused change
			if !nextKeys[itemKey(it.Identity)] {
				f.Items = append(f.Items, it)
			}
		}
	}
	if !communityfeed.NewerVersion(f.Version, base.Version) {
		v, err := nextVersion(base.Version, r.now)
		if err != nil {
			return false, nil, err
		}
		f.Version = v
	}
	data, err := encodeIdentityFeed(f)
	return err == nil, data, err
}

// claimCheck is the deterministic check of an item this step adds to the aggregator's: the product is named on the cited page, in
// the CVE record, or in the page's address (a claim about one product quoted from a page about another is refused). "" passes.
func claimCheck(it claimItem) string {
	if it.page == pageKnown { // the page and quote of a claim reviewed before, not read again: the aggregator's check stands
		return ""
	}
	words := productWords(it.claim.Product)
	if len(words) == 0 {
		return ""
	}
	hay := strings.ToLower(it.context + "\n" + it.record + "\n" + it.claim.URL)
	for _, w := range words {
		if strings.Contains(hay, w) {
			return ""
		}
	}
	return "the product is named neither on the cited page, nor in the CVE record, nor in the page's address"
}

// productWords are the words of a product's name that tell it (at least 3 letters): the CPE's product part, or the purl's name.
func productWords(p communityfeed.Product) []string {
	name := ""
	switch {
	case p.CPE != "":
		parts := strings.Split(p.CPE, ":")
		if len(parts) >= 5 {
			name = parts[4]
		}
	case p.Purl != "":
		n := p.Purl
		if i := strings.IndexAny(n, "@?#"); i >= 0 {
			n = n[:i]
		}
		name = n[strings.LastIndex(n, "/")+1:]
	}
	var out []string
	for _, w := range strings.FieldsFunc(strings.ToLower(name), func(c rune) bool { return c == '_' || c == '-' || c == '.' || c == '~' }) {
		if len(w) >= 3 {
			out = append(out, w)
		}
	}
	return out
}

func claimLine(it claimItem) string {
	c := it.claim
	kind := "new"
	if !it.added {
		kind = "changed"
	}
	return fmt.Sprintf("- %s: product %s, %s %s, introduced %q, fixed %q, last affected %q; quote %q; the page names the CVE: %s",
		kind, productName(c.Product), c.Status, c.Scope, c.Introduced, c.Fixed, c.LastAffected, c.Quote, cmpStr(it.namesCVE, "unknown"))
}

func cmpStr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// onlyContributors says an update changes nothing but the count of contributors.
func onlyContributors(a, b communityfeed.FeedClaim) bool {
	a.Contributors, b.Contributors = 0, 0
	return bytes.Equal(canonical(a), canonical(b))
}

// applyRefused is the run's claims without the items not released: a new claim is left out, a changed one goes back to the claim the
// base release had.
func applyRefused(claims []communityfeed.FeedClaim, items []claimItem, refused map[string]bool) ([]communityfeed.FeedClaim, error) {
	if len(refused) == 0 {
		return claims, nil
	}
	revert := map[string]communityfeed.FeedClaim{}
	for _, it := range items {
		if !it.added {
			revert[string(canonical(it.claim))] = it.old
		}
	}
	var out []communityfeed.FeedClaim
	done := 0
	for _, c := range claims {
		key := canonical(c)
		if !refused[string(key)] {
			out = append(out, c)
			continue
		}
		done++
		if o, ok := revert[string(key)]; ok {
			out = append(out, o)
		}
	}
	if done < len(refused) {
		return nil, errors.New("review: a claim not released is not in the run's feed")
	}
	slices.SortFunc(out, compareClaims)
	return out, nil
}

// baseKept checks the claims keep every fact of the base release but those the aggregator withdrew, and hold no fact that is neither
// in the base nor among the report's new ones.
func baseKept(base, next []communityfeed.FeedClaim, rep reportFile) []string {
	have := map[string]bool{}
	for _, c := range next {
		have[communityfeed.GroupKey(c.Fact)] = true
	}
	withdrawn := map[string]bool{}
	for _, w := range rep.Withdrawn {
		withdrawn[communityfeed.GroupKey(w.Claim.Fact)] = true
	}
	known := map[string]bool{}
	var problems []string
	for _, c := range base {
		k := communityfeed.GroupKey(c.Fact)
		known[k] = true
		if !have[k] && !withdrawn[k] {
			problems = append(problems, c.CVE+": a claim of the base release is gone with no withdrawal")
		}
	}
	for _, a := range rep.Added {
		known[communityfeed.GroupKey(a.Claim.Fact)] = true
	}
	for _, c := range next {
		if !known[communityfeed.GroupKey(c.Fact)] {
			problems = append(problems, c.CVE+": a claim the report does not name")
		}
	}
	return problems
}

func sameClaims(a, b []communityfeed.FeedClaim) bool {
	if len(a) != len(b) {
		return false
	}
	ca, cb := map[string]int{}, map[string]int{}
	for _, c := range a {
		ca[string(canonical(c))]++
	}
	for _, c := range b {
		cb[string(canonical(c))]++
	}
	for k, n := range ca {
		if cb[k] != n {
			return false
		}
	}
	return true
}

func claimCVEs(cs []communityfeed.FeedClaim) map[string]bool {
	out := map[string]bool{}
	for _, c := range cs {
		out[c.CVE] = true
	}
	return out
}

// droppedCVEs counts the CVEs of old that next no longer has, of all of old's.
func droppedCVEs(old, next map[string]bool) (dropped, total int) {
	for c := range old {
		if !next[c] {
			dropped++
		}
	}
	return dropped, len(old)
}

func bulletinCVEs(b []byte) (map[string]bool, error) {
	f, err := bulletinfacts.Parse(b)
	if err != nil {
		return nil, err
	}
	out := map[string]bool{}
	for _, x := range f.Facts {
		out[x.CVE] = true
	}
	return out, nil
}

func advisoryCVEs(b []byte) (map[string]bool, error) {
	f, err := advisoryfacts.Parse(b)
	if err != nil {
		return nil, err
	}
	out := map[string]bool{}
	for _, x := range f.Facts {
		out[x.CVE] = true
	}
	return out, nil
}

// summary is the run's Markdown summary: what is released, the review's counts and cost, and every item quarantined this run.
func (r *reviewRun) summary(plan reviewPlan, budget *aiBudget) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Daily feed run %s\n\n", r.day)
	if plan.Release {
		fmt.Fprintf(&b, "Release **%s**: %s", plan.Version, strings.Join(plan.Files, ", "))
		if len(plan.Signed) > 0 {
			fmt.Fprintf(&b, " (carried with their signatures: %s)", strings.Join(plan.Signed, ", "))
		}
		b.WriteString(".\n\n")
	} else {
		b.WriteString("No release: nothing changed that may be released.\n\n")
	}
	fmt.Fprintf(&b, "Submitted items: %d released after review, %d quarantined, %d waiting for the next run, %d only gained contributors.\n\n",
		r.passed, r.newlyQuarantined, r.waited, r.skipped)
	if r.ai == nil {
		b.WriteString("Trust review: no API key, so nothing new from the boxes was released.\n\n")
	} else {
		fmt.Fprintf(&b, "Trust review (%s): %s this run (%d input and %d output tokens); %s of the day's cap %s spent in %d calls.\n\n", trModel,
			usdText(r.ai.runNano), r.ai.inTok, r.ai.outTok, usdText(budget.SpentNano), usdText(r.ai.capNano), budget.Calls)
		if r.ai.stopped != "" {
			fmt.Fprintf(&b, "The review stopped: %s.\n\n", oneLine(r.ai.stopped, 200))
		}
	}
	for _, n := range r.notes {
		fmt.Fprintf(&b, "- %s\n", n)
	}
	if len(r.notes) > 0 {
		b.WriteString("\n")
	}
	if len(r.newQ) > 0 {
		b.WriteString("## Quarantined this run\n\n| Kind | Item | Page | Category | Reason |\n|---|---|---|---|---|\n")
		for _, q := range r.newQ {
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %s |\n", q.Kind, reviewCell(q.What), reviewCell(q.URL), q.Category, reviewCell(q.Reason))
		}
		b.WriteString("\n")
	}
	return b.String()
}

// reviewCell is s safe in a Markdown table cell of a public page.
func reviewCell(s string) string {
	s = oneLine(s, 200)
	if s == "" {
		return ""
	}
	// a code span: a box's or the model's text never renders as a link or markup on the public page
	return "`" + strings.NewReplacer("|", "\\|", "`", "'").Replace(s) + "`"
}

// channelCVEs are the CVEs a channel build facts file lists.
func channelCVEs(b []byte) (map[string]bool, error) {
	f, err := bulletinfacts.ParseChannels(b)
	if err != nil {
		return nil, err
	}
	out := map[string]bool{}
	for _, s := range f.Sources {
		for _, r := range s.Releases {
			for _, c := range r.CVEs {
				out[c] = true
			}
		}
	}
	return out, nil
}
