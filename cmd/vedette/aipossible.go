package main

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/knt048/vedette/core/apierr"
	"github.com/knt048/vedette/core/auth"
	"github.com/knt048/vedette/core/modreg"
	"github.com/knt048/vedette/modules/ai"
	"github.com/knt048/vedette/modules/feeds"
	"github.com/knt048/vedette/modules/findings"
)

// possibleChecker is findings' PossibleChecker: the CVE record from feeds, the reference pages and the AI's proposal from the ai module
// (findings imports neither). The ai module off, or no profile for explaining findings: Ready says why, and no check runs.
type possibleChecker struct {
	feeds   *feeds.Store
	ai      *ai.Service
	reg     *modreg.Registry
	records *recordCache // nil: every Record reads the catalogue
	// sharing says the box shares its research (core.CommunitySharing): a research then also asks for the product's claims on every
	// release train (ai.ResearchRequest.ProductClaims). nil: never.
	sharing func(context.Context) bool
}

// recordCache keeps Record's answers by CVE while the feeds' stamps (MatchStamp, PullStamp) stay and for at most pinnedTTL: a record's
// text, rows and stamp change only with a pull, and the reporting window (Kept) by the day. The lists mark the older-build group from
// every possible CVE's record at each read (findings markOlderBuilds), several hundred CVEs of four reads each.
type recordCache struct {
	mu    sync.Mutex
	stamp string
	at    time.Time
	m     map[string]findings.CVERecordText
	used  map[string]bool // the CVEs a read other than the warm-reads job's asked for since the job's last renewal (refreshRecords)
}

func (c *recordCache) get(ctx context.Context, stamp string, now time.Time, cve string) (findings.CVERecordText, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.m == nil || c.stamp != stamp || now.Sub(c.at) >= pinnedTTL || now.Before(c.at) {
		c.m, c.stamp, c.at = map[string]findings.CVERecordText{}, stamp, now
	}
	if ctx.Value(warmKey{}) == nil {
		if c.used == nil {
			c.used = map[string]bool{}
		}
		c.used[cve] = true
	}
	r, ok := c.m[cve]
	return r, ok
}

func (c *recordCache) put(stamp, cve string, r findings.CVERecordText) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.stamp == stamp { // a newer stamp replaced the map meanwhile: what was read under the old one is not kept
		c.m[cve] = r
	}
}

// refreshRecords reads again the kept records read since its last run and puts them in at once under stamp (the stamps read before), as refreshPinned
// does for the entries: a list never finds them missing while they are read. Nothing is put in when a stamp moved during the read.
func (c possibleChecker) refreshRecords(ctx context.Context, stamp string, now time.Time) error {
	if c.records == nil {
		return nil
	}
	c.records.mu.Lock()
	var cves []string
	for cve := range c.records.m {
		if c.records.used[cve] { // the records read since the last renewal: the others leave the kept set
			cves = append(cves, cve)
		}
	}
	c.records.used = nil
	c.records.mu.Unlock()
	if len(cves) == 0 {
		return nil
	}
	fresh, err := c.readRecords(ctx, cves)
	if err != nil {
		return err
	}
	if moved, err := feedsStamps(ctx, c.feeds); err != nil || moved != stamp {
		return err
	}
	c.records.mu.Lock()
	c.records.m, c.records.stamp, c.records.at = fresh, stamp, now
	c.records.mu.Unlock()
	return nil
}

// clone gives each caller its own slices of a kept answer.
func cloneRecord(r findings.CVERecordText) findings.CVERecordText {
	r.Rows, r.Refs = slices.Clone(r.Rows), slices.Clone(r.Refs)
	return r
}

func (c possibleChecker) Ready(context.Context) error {
	if c.ai == nil || c.reg != nil && !c.reg.Enabled("ai") {
		return readyError("Checking possible findings needs the AI assistant module turned on (Settings, Modules).")
	}
	if err := c.ai.ResearchReady(); err != nil {
		if ae, ok := apierr.As(err); ok {
			return readyError(ae.Message)
		}
		return err
	}
	return nil
}

// readyError is why a check cannot run, in the words a person reads.
type readyError string

func (e readyError) Error() string { return string(e) }

func (c possibleChecker) Record(ctx context.Context, cve string) (findings.CVERecordText, error) {
	if c.records == nil {
		return c.readRecord(ctx, cve)
	}
	ms, err := c.feeds.MatchStamp(ctx)
	if err != nil {
		return findings.CVERecordText{}, err
	}
	ps, err := c.feeds.PullStamp(ctx)
	if err != nil {
		return findings.CVERecordText{}, err
	}
	stamp := ms + "\x00" + ps
	if r, ok := c.records.get(ctx, stamp, time.Now(), cve); ok {
		return cloneRecord(r), nil
	}
	r, err := c.readRecord(ctx, cve)
	if err != nil {
		return r, err
	}
	c.records.put(stamp, cve, cloneRecord(r))
	return r, nil
}

// Records is Record of each of these CVEs (findings.RecordsReader): the kept ones, the others read together, the window's reading and
// the record stamps once for all of them (a list's older-build group reads several hundred records at a time).
func (c possibleChecker) Records(ctx context.Context, cves []string) (map[string]findings.CVERecordText, error) {
	out := make(map[string]findings.CVERecordText, len(cves))
	stamp := ""
	if c.records != nil {
		var err error
		if stamp, err = feedsStamps(ctx, c.feeds); err != nil {
			return nil, err
		}
	}
	var miss []string
	for _, cve := range cves {
		if _, done := out[cve]; done || slices.Contains(miss, cve) {
			continue
		}
		if c.records != nil {
			if r, ok := c.records.get(ctx, stamp, time.Now(), cve); ok {
				out[cve] = cloneRecord(r)
				continue
			}
		}
		miss = append(miss, cve)
	}
	read, err := c.readRecords(ctx, miss)
	if err != nil {
		return nil, err
	}
	for cve, r := range read {
		if c.records != nil {
			c.records.put(stamp, cve, cloneRecord(r))
		}
		out[cve] = r
	}
	return out, nil
}

// readRecord is Record read from the catalogue.
func (c possibleChecker) readRecord(ctx context.Context, cve string) (findings.CVERecordText, error) {
	got, err := c.readRecords(ctx, []string{cve})
	return got[cve], err
}

// readRecords is readRecord of each of these CVEs: the brief of each, then one reading of the window and of the record stamps for
// the CVEs the catalogue holds. A CVE it does not hold has the zero record, as readRecord gives, without reading the window.
func (c possibleChecker) readRecords(ctx context.Context, cves []string) (map[string]findings.CVERecordText, error) {
	out := make(map[string]findings.CVERecordText, len(cves))
	briefs := make(map[string]feeds.Brief, len(cves))
	var held []string
	for _, cve := range cves {
		if _, done := out[cve]; done {
			continue
		}
		b, ok, err := c.feeds.Brief(ctx, cve)
		if err != nil {
			return nil, err
		}
		out[cve] = findings.CVERecordText{}
		if ok {
			briefs[cve] = b
			held = append(held, cve)
		}
	}
	if len(held) == 0 {
		return out, nil
	}
	now := time.Now()
	kept, err := c.feeds.Kept(ctx, held, now)
	if err != nil {
		return nil, err
	}
	stamps, err := c.feeds.RecordStamps(ctx, held)
	if err != nil {
		return nil, err
	}
	for _, cve := range held {
		out[cve] = recordText(briefs[cve], kept[cve], stamps[cve], now)
	}
	return out, nil
}

// recordText is the record findings reads from a CVE's brief, whether the window keeps it and its record stamp.
func recordText(b feeds.Brief, kept bool, stamp string, now time.Time) findings.CVERecordText {
	out := findings.CVERecordText{Description: b.Description, Solution: b.Solution, Workaround: b.Workaround, Read: b.RecordAt != nil,
		Kept: kept, Rows: recordRows(b.Ranges), Stamp: stamp}
	// The CVE record's last change: a shared research item older than it is not used. A date more than a day ahead of the clock is
	// read as unknown, so a record dated in the future neither travels in shared research nor makes every shared item look stale.
	if b.RecordUpdated != nil && !b.RecordUpdated.After(now.Add(24*time.Hour)) {
		out.Modified = *b.RecordUpdated
	}
	if b.Published != nil {
		out.Published = *b.Published
	}
	for _, r := range b.References {
		out.Refs = append(out.Refs, findings.RefLink{URL: r.URL, Tags: r.Tags})
	}
	return out
}

// rowPins are the CPE 2.3 attributes a record row's text names (sw_edition, target_sw, target_hw), with the words for a value and for
// the build of none of the values other rows name.
var rowPins = []struct {
	i         int
	word, not string
}{{9, "edition", "edition not"}, {10, "on", "not on"}, {11, "hardware", "hardware not"}}

// cpeValue is the attribute of a row's CPE at i as a person reads it ("" for ANY, "-" for NA), "" when the CPE has no such field.
func cpeValue(f []string, i int) string {
	if len(f) != 13 || f[i] == "*" {
		return ""
	}
	return strings.ReplaceAll(f[i], "\\", "")
}

// recordRows is each affected row of a CVE record as findings reads it (recordRowText), with the edition its CPE pins, or the editions
// it is not (a "-" beside other rows of its product that pin one).
func recordRows(rs []feeds.BriefRange) []findings.RecordRow {
	named := map[string]map[int][]string{} // vendor:product of the CPE -> attribute -> the values its rows pin
	key := func(f []string) string { return f[3] + ":" + f[4] }
	for _, r := range rs {
		f := strings.Split(r.CPE, ":")
		for _, p := range rowPins {
			if v := cpeValue(f, p.i); v != "" && v != "-" {
				if named[key(f)] == nil {
					named[key(f)] = map[int][]string{}
				}
				if !slices.Contains(named[key(f)][p.i], v) {
					named[key(f)][p.i] = append(named[key(f)][p.i], v)
				}
			}
		}
	}
	out := make([]findings.RecordRow, 0, len(rs))
	for _, r := range rs {
		f := strings.Split(r.CPE, ":")
		var others map[int][]string
		if len(f) == 13 {
			others = named[key(f)]
		}
		row := findings.RecordRow{Vendor: r.Vendor, Product: r.Product, Text: recordRowText(r, others), Origin: r.Origin, DefaultStatus: r.DefaultStatus,
			VendorCNA: r.VendorCNA}
		switch v := cpeValue(f, 9); v {
		case "":
		case "-":
			row.NotEditions = slices.Sorted(slices.Values(others[9]))
		default:
			row.Edition = v // the edition the row's CPE pins (sw_edition)
		}
		out = append(out, row)
	}
	return out
}

// recordRowText is one affected row of a CVE record as a person reads it: the product, the edition, system or hardware its CPE pins,
// the systems it runs on, the versions and its fixed release, and who wrote the row ("acme browser (edition esr): affected from
// 115.1.0 before 115.42.0 [nvd]"). A "-" (CPE 2.3's NA: no value) where other rows of the product name values (others, by attribute)
// is the build of none of them ("acme browser (edition not esr)"): read as no pin, it would seem to speak for every build.
func recordRowText(r feeds.BriefRange, others map[int][]string) string {
	var b strings.Builder
	b.WriteString(strings.TrimSpace(r.Vendor + " " + r.Product))
	if f := strings.Split(r.CPE, ":"); len(f) == 13 {
		var pins []string
		for _, p := range rowPins {
			switch v := cpeValue(f, p.i); {
			case v == "-" && len(others[p.i]) > 0:
				pins = append(pins, p.not+" "+strings.Join(slices.Sorted(slices.Values(others[p.i])), " or "))
			case v != "" && v != "-":
				pins = append(pins, p.word+" "+v)
			}
		}
		slices.Sort(pins)
		if len(pins) > 0 {
			b.WriteString(" (" + strings.Join(pins, ", ") + ")")
		}
	}
	if len(r.Platforms) > 0 {
		b.WriteString(" on " + strings.Join(r.Platforms, ", "))
	}
	b.WriteString(": affected " + r.Versions)
	if r.Fixed != "" && r.Fixed != r.EndExcl {
		b.WriteString(", fixed in " + r.Fixed)
	}
	if r.Origin != "" {
		b.WriteString(" [" + r.Origin + "]")
	}
	return b.String()
}

func (c possibleChecker) Fetch(ctx context.Context, urls []string) []findings.FetchedPage {
	var out []findings.FetchedPage
	for _, p := range c.ai.FetchReferences(ctx, urls) {
		out = append(out, findings.FetchedPage{URL: p.URL, Title: p.Title, Status: p.Status, Note: p.Note, Text: p.Text, JSON: p.JSON, Empty: p.Empty,
			Blocks: p.Blocks, Bytes: p.Bytes, Final: p.Final})
	}
	return out
}

// Research hands one research of a CVE's release line to the ai module (its research job: quick and strong profiles, mode, budget) and
// reads its answer for findings.
func (c possibleChecker) Research(ctx context.Context, actor string, req findings.ResearchRequest) (findings.ResearchAnswer, error) {
	r := ai.ResearchRequest{CVE: req.CVE, Vendor: req.Item.Vendor, Product: req.Item.Product, Line: req.Item.Line, Versions: req.Item.Version,
		Edition: req.Item.Edition, Shown: req.Item.Shown, Platforms: req.Platforms, Digest: req.Digest, Facts: req.Facts, VendorRows: req.VendorRows, VendorPage: req.VendorPage,
		Researched: req.Researched, Published: req.Published, ProductClaims: c.sharing != nil && c.sharing(ctx)}
	for _, p := range req.Pages {
		r.Pages = append(r.Pages, ai.RefPage{URL: p.URL, Title: p.Title, Status: p.Status, Text: p.Text, JSON: p.JSON})
	}
	for _, e := range req.Excerpts {
		r.Excerpts = append(r.Excerpts, ai.RefExcerpt{Source: e.Source, URL: e.URL, Text: e.Text})
	}
	if req.Ask != nil {
		r.Ask = &ai.AskQuery{Asked: ai.Asked{Kind: ai.AskResearch, Item: req.Ask.Item, Print: req.Ask.Print}, Have: req.Ask.Have}
	}
	ans, err := c.ai.Research(ctx, actor, r)
	if err != nil && ans.Layer == "" {
		return findings.ResearchAnswer{}, aiCallError(ctx, err)
	}
	if err != nil { // a stop after an answer was paid for: the answer comes back with the stop, findings keeps it
		err = aiCallError(ctx, err)
	}
	out := findings.ResearchAnswer{Partial: ans.Partial, Verdict: findings.ProposeVerdict{Status: ans.Verdict, Introduced: ans.Introduced, FixedIn: ans.FixedIn, LastAffected: ans.LastAffected,
		Line: ans.Line, Reason: ans.Reason, Quote: ans.Quote}, Confidence: ans.Confidence, Basis: ans.Basis, Trap: ans.Trap, URL: ans.URL,
		QuoteCheck: ans.QuoteCheck, QuotedText: ans.QuotedText, Mode: ans.Mode, Layer: ans.Layer, Note: ans.Note, Model: ans.Model, Profile: ans.Profile,
		ActivityID: ans.ActivityID, TokensIn: ans.TokensIn, TokensOut: ans.TokensOut, Fallback: ans.Fallback, Ground: ans.Ground,
		ReleaseQuote: ans.ReleaseQuote, ReleaseURL: ans.ReleaseURL, ReleaseCheck: ans.ReleaseCheck, FixQuote: ans.FixQuote, FixURL: ans.FixURL,
		FixCheck: ans.FixCheck}
	for _, st := range ans.Steps {
		out.Steps = append(out.Steps, researchStepOf(st))
	}
	for _, p := range ans.Read {
		out.Read = append(out.Read, findings.FetchedPage{URL: p.URL, Title: p.Title, Status: p.Status, Text: p.Text})
	}
	for _, pc := range ans.ProductClaims {
		out.Claims = append(out.Claims, findings.AnswerClaim{Status: pc.Status, Introduced: pc.Introduced, Fixed: pc.Fixed, LastAffected: pc.LastAffected,
			URL: pc.URL, Quote: pc.Quote, QuoteCheck: pc.QuoteCheck})
	}
	if ans.DefaultStatus == ai.ClaimAffected || ans.DefaultStatus == ai.ClaimUnaffected {
		out.Default = findings.AnswerClaim{Status: ans.DefaultStatus, URL: ans.DefaultURL, Quote: ans.DefaultQuote, QuoteCheck: ans.DefaultCheck}
	}
	return out, err
}

// The ledger of the questions the box asks by itself (findings.AskLedger over the ai module's).

var _ findings.AskLedger = possibleChecker{}

func askedOf(kind string, qs []findings.AskQuery) []ai.AskQuery {
	out := make([]ai.AskQuery, len(qs))
	for i, q := range qs {
		out[i] = ai.AskQuery{Asked: ai.Asked{Kind: ai.AskKind(kind), Item: q.Item, Print: q.Print}, Have: q.Have}
	}
	return out
}

func stateOf(st ai.AskState) findings.AskState {
	return findings.AskState{Known: st.Known, Due: st.Due, Kept: st.Kept, Final: st.Final, Alone: st.Alone, Asking: st.Asking, Resume: st.Resume, Until: st.Until,
		Fail: st.Fail, Mark: st.Mark}
}

func askStates(ctx context.Context, svc *ai.Service, kind string, qs []findings.AskQuery) (map[string]findings.AskState, error) {
	got, err := svc.AskStates(ctx, askedOf(kind, qs))
	if err != nil {
		return nil, err
	}
	out := make(map[string]findings.AskState, len(got))
	for a, st := range got {
		out[a.Item] = stateOf(st)
	}
	return out, nil
}

func askHeld(ctx context.Context, svc *ai.Service, kind string, items []string) (map[string]findings.AskState, error) {
	got, err := svc.AskHeld(ctx, ai.AskKind(kind), items)
	if err != nil {
		return nil, err
	}
	out := make(map[string]findings.AskState, len(got))
	for it, st := range got {
		out[it] = stateOf(st)
	}
	return out, nil
}

func asked(kind string, qs []findings.AskQuery) []ai.Asked {
	out := make([]ai.Asked, len(qs))
	for i, q := range qs {
		out[i] = ai.Asked{Kind: ai.AskKind(kind), Item: q.Item, Print: q.Print}
	}
	return out
}

func (c possibleChecker) AskStates(ctx context.Context, kind string, qs []findings.AskQuery) (map[string]findings.AskState, error) {
	return askStates(ctx, c.ai, kind, qs)
}

func (c possibleChecker) AskHeld(ctx context.Context, kind string, items []string) (map[string]findings.AskState, error) {
	return askHeld(ctx, c.ai, kind, items)
}

func (c possibleChecker) AskAdopt(ctx context.Context, kind string, qs []findings.AskQuery) error {
	return c.ai.AskAdopt(ctx, asked(kind, qs))
}

func (c possibleChecker) AskDone(ctx context.Context, kind string, qs []findings.AskQuery) error {
	return c.ai.AskDone(ctx, asked(kind, qs))
}

func (c possibleChecker) AskMark(ctx context.Context, kind string, items []string, mark string) error {
	return c.ai.AskMark(ctx, ai.AskKind(kind), items, mark)
}

// researchStepOf is one layer of a research as findings keeps it.
func researchStepOf(st ai.ResearchStep) findings.ResearchStep {
	return findings.ResearchStep{Layer: st.Layer, Model: st.Model, Profile: st.Profile, Web: st.Web, TokensIn: st.TokensIn,
		TokensOut: st.TokensOut, Searches: st.Searches, Pages: st.Pages, Verdict: st.Verdict, Confidence: st.Confidence, QuoteCheck: st.QuoteCheck, Error: st.Error,
		ExcerptChars: st.ExcerptChars, Refused: st.Refused}
}

// aiCallError sorts the error of one call of a background AI run over items (the reading of advisories, the identification of
// software), the same way for both: a refusal of that call's text or answer (a hook's decision, an answer outside the schema or cut off),
// a safety limit of that call's input (the run limit, the repeat limit) or a question the ai module's ledger does not let the box ask
// again is that call's items alone (findings.ItemRefused) and the run goes on with the next items; an unusable answer is Systemic too
// (several in a row stop the run: the model cannot do the reading). The AI unavailable (no profile, the skill or the reading switched
// off, the provider unreachable or held after it refused), a budget reached, the runaway fuse or the run's own time up (ctx ended) stops
// the run (findings.CheckStop). Anything else, hooks that could not finish in time among them (they decided nothing: retry_after), is
// that call's failure. The ai module's ledger keeps when the items of a failed call are asked again.
func aiCallError(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return &findings.CheckStop{Reason: "The run took longer than it may and stopped; it goes on at the next run."}
	}
	ae, ok := apierr.As(err)
	switch {
	case !ok:
		return err
	case ae.Code == "blocked_by_hook" && ae.Extra["retry_after"] != nil:
		return err
	case ae.Code == "blocked_by_hook", ae.Code == "already_asked":
		// the call's own text, or a question the ai module's ledger does not let the box ask again: that line alone
		return &findings.ItemRefused{Reason: ae.Message}
	case ae.Code == "ai_bad_format", ae.Code == "ai_cut_off", ae.Code == "run_limit", ae.Code == "repeat_limit":
		// that call's answer, or a safety limit of that call's input: its items alone (the ledger keeps when they are asked again)
		return &findings.ItemRefused{Reason: ae.Message, Systemic: ae.Code == "ai_bad_format" || ae.Code == "ai_cut_off"}
	case ae.Status == http.StatusConflict, ae.Status == http.StatusTooManyRequests, ae.Code == "unreachable":
		stop := &findings.CheckStop{Reason: ae.Message, DailyReads: errors.Is(err, ai.ErrDailyReads)}
		if n, ok := ae.Extra["retry_after"].(int); ok && n > 0 && (errors.Is(err, ai.ErrResearchHour) || errors.Is(err, ai.ErrResearchSlot) || errors.Is(err, ai.ErrAskHeld)) {
			stop.RetryAfter = time.Duration(n) * time.Second
		}
		return stop
	}
	return err
}

// Budget is how the automatic reading stands in the AI settings: on or off, and whether today's reads or this month's budget for
// background jobs hold it.
func (c possibleChecker) Budget(ctx context.Context) findings.ReadBudget {
	if c.ai == nil {
		return findings.ReadBudget{}
	}
	return readBudgetOf(c.ai.AutoReadState(ctx), c.ai.ResearchShareUsed(ctx), c.ai.ResearchBoxOnlyBefore(), c.ai.HeldUntil(ctx, ai.JobExplainFinding))
}

// readBudgetOf is findings' read budget from the ai module's state st: the reading of advisories and the research leave the reads the
// identifications still need (OtherLeft); the identification of software and the first-match check are held by their own share only,
// and say when today's reads come back (the next box day, unless this month's budget holds them) and whether all of them, not only
// the share, are used. held is the end of the provider's hold of their job (explain-finding).
func readBudgetOf(st ai.AutoRead, researchUsed bool, oldBefore, held time.Time) findings.ReadBudget {
	b := findings.ReadBudget{Auto: st.Auto, Reached: st.OtherLeft <= 0 || st.Paused, IdentifyReached: st.Left <= 0 || st.IdentifyLeft <= 0 || st.Paused,
		ResearchReached: researchUsed, OldBefore: oldBefore, IdentifyHeld: held}
	if b.IdentifyReached && !st.Paused {
		b.IdentifyBack, b.DailyUsed = st.NextDay, st.Left <= 0
	}
	return b
}

// VendorDomains is the registrable domains the CVE Program's CNA list gives for the vendors' own CNAs (feeds' VendorDomains).
func (c possibleChecker) VendorDomains(ctx context.Context, vendors []string) ([]string, error) {
	return c.feeds.VendorDomains(ctx, vendors)
}

// softwareIdentifier is findings' Identifier: the catalogue's products from feeds, the AI's choice from the ai module, and the names of
// the box's own devices and accounts, which never go to the AI inside a software name.
type softwareIdentifier struct {
	feeds *feeds.Store
	ai    *ai.Service
	inv   findings.Inventory
	users func(ctx context.Context) ([]auth.User, error)
}

func (c softwareIdentifier) Products(ctx context.Context) ([]findings.CatalogueName, error) {
	ps, err := c.feeds.CatalogueProducts(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]findings.CatalogueName, len(ps))
	for i, p := range ps {
		out[i] = findings.CatalogueName{Vendor: p.Vendor, Product: p.Product, Record: p.Record, Kev: p.Kev, CVEs: p.CVEs, Exploited: p.Exploited}
	}
	return out, nil
}

func (c softwareIdentifier) Identify(ctx context.Context, actor string, req findings.IdentifyRequest) (findings.IdentifyAnswer, error) {
	items := make([]ai.IdentifyItem, 0, len(req.Items))
	for _, it := range req.Items {
		x := ai.IdentifyItem{Index: it.Index, Publisher: it.Publisher, Name: it.Name, Version: it.Version}
		if it.Ask != nil {
			x.Ask = &askedOf(findings.AskKindSoftware, []findings.AskQuery{*it.Ask})[0]
		}
		for _, cand := range it.Candidates {
			x.Candidates = append(x.Candidates, ai.IdentifyCandidate{ID: cand.ID, Title: cand.Title, Product: cand.Product, CVEs: cand.CVEs})
		}
		items = append(items, x)
	}
	ans, err := c.ai.IdentifyProducts(ctx, actor, items)
	if err != nil {
		return findings.IdentifyAnswer{}, aiCallError(ctx, err)
	}
	out := findings.IdentifyAnswer{Model: ans.Model, ActivityID: ans.ActivityID}
	for _, ch := range ans.Choices {
		out.Choices = append(out.Choices, findings.IdentifyChoice{Index: ch.Index, Choice: ch.Choice, Match: ch.Match, Reason: ch.Reason})
	}
	return out, nil
}

var _ findings.FirstMatchChecker = softwareIdentifier{} // the identification's door is the first-match check's too

// CheckFirstMatch is findings' FirstMatchChecker: the ai module's first-match check of the lines (INV-4d).
func (c softwareIdentifier) CheckFirstMatch(ctx context.Context, actor string, req findings.FirstMatchRequest) (findings.FirstMatchAnswer, error) {
	items := make([]ai.FirstMatchItem, 0, len(req.Items))
	for _, it := range req.Items {
		x := ai.FirstMatchItem{Index: it.Index, Maker: it.Maker, Product: it.Product, Version: it.Version, Kind: it.Kind, Compared: it.Compared}
		if it.Ask != nil {
			x.Ask = &askedOf(findings.AskKindFirstMatch, []findings.AskQuery{*it.Ask})[0]
		}
		items = append(items, x)
	}
	ans, err := c.ai.CheckFirstMatch(ctx, actor, items)
	if err != nil {
		return findings.FirstMatchAnswer{}, aiCallError(ctx, err)
	}
	out := findings.FirstMatchAnswer{Model: ans.Model, ActivityID: ans.ActivityID}
	for _, r := range ans.Readings {
		out.Readings = append(out.Readings, findings.FirstMatchReading{Index: r.Index, Vendor: r.Vendor, Name: r.Name, CVEs: r.CVEs, Reason: r.Reason})
	}
	return out, nil
}

// ExampleCVE is the catalogue's CVE for a shared identification's product key (feeds' ExampleCVE: the key kinds are the same words).
func (c softwareIdentifier) ExampleCVE(ctx context.Context, kind, vendor, product string) (string, error) {
	return c.feeds.ExampleCVE(ctx, kind, vendor, product)
}

// ReportPending tells the ai module how many identification calls of software are still due: the other automatic jobs leave them
// that many of today's reads, within the identifications' share (AutoRead.Reserved).
func (c softwareIdentifier) ReportPending(calls int) {
	if c.ai != nil {
		c.ai.ReportIdentifyPending(ai.IdentifySoftware, calls)
	}
}

// PrivateNames are every device's name and hostname, and every account's name, email address and the part of it before the @.
func (c softwareIdentifier) PrivateNames(ctx context.Context) ([]string, error) {
	var out []string
	if c.inv != nil {
		ids, err := c.inv.AssetIDs(ctx)
		if err != nil {
			return nil, err
		}
		views, err := c.inv.Assets(ctx, ids)
		if err != nil {
			return nil, err
		}
		for _, v := range views {
			out = append(out, v.Name)
			if v.Hostname != nil {
				out = append(out, *v.Hostname)
			}
		}
	}
	if c.users != nil {
		us, err := c.users(ctx)
		if err != nil {
			return nil, err
		}
		for _, u := range us {
			local, _, _ := strings.Cut(u.Email, "@")
			out = append(out, u.Name, u.Email, local)
		}
	}
	return out, nil
}
