package main

// How the readings agree with NVD, on records NVD's analysts gave versions to: the measure of the prompt, the model and the checks
// (readings --eval, run by hand when one of them changes), and a bound before a run publishes (readings_release.go). NVD's own
// ends are asked of the reading: a release NVD calls fixed that the reading calls affected is the harmful error (it opens a wrong
// finding), one NVD calls affected that the reading does not is a miss.

import (
	"cmp"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/knt048/vedette/core/cvereadings"
)

// The verdicts of one reading against NVD.
const (
	evalAgrees  = "agrees with NVD"
	evalMisses  = "misses a version NVD calls affected"
	evalHarmful = "calls affected what NVD calls fixed"
	evalBelow   = "calls affected what lies before NVD's start"
	evalOther   = "another product"
	evalNothing = "no reading"
	evalSilent  = "NVD's versions are not in the record's text"
)

var cpeNoise = map[string]bool{"the": true, "for": true, "and": true, "inc": true, "software": true, "project": true, "firmware": true,
	"plugin": true, "server": true, "corporation": true, "a": true, "of": true, "by": true, "app": true, "application": true,
	"router": true, "series": true, "system": true}

// fitName says how well an affected entry names NVD's product; 0 is not at all.
func fitName(vendor, product string, a cvereadings.Affected) float64 {
	set := func(s string) map[string]bool {
		out := map[string]bool{}
		for _, w := range versionParts(strings.ReplaceAll(s, `\`, "")) {
			if !cpeNoise[w] {
				out[w] = true
			}
		}
		if len(out) == 0 {
			for _, w := range versionParts(s) {
				out[w] = true
			}
		}
		return out
	}
	ja, jc := squashName(product), squashName(a.Product)
	if ja == jc {
		return 3
	}
	x, y, v := set(product), set(a.Product), set(a.Vendor+" "+vendor)
	common, inX, inY := 0, true, true
	for w := range x {
		if y[w] {
			common++
		}
		inX = inX && (y[w] || v[w])
	}
	for w := range y {
		inY = inY && (x[w] || v[w])
	}
	switch {
	case common > 0 && (inX || inY):
		return 1 + float64(common)/float64(len(x)+len(y)-common)
	case len(jc) > 3 && (strings.Contains(ja, jc) || strings.Contains(jc, ja)):
		return 1
	}
	return 0
}

// readingAffects says the entry calls release v affected.
func readingAffects(v string, a cvereadings.Affected) bool {
	for _, r := range a.Versions {
		switch {
		case r.LessThan == "" && r.LessThanOrEqual == "":
			if r.Version == "0" || cmpVersion(v, r.Version) == 0 {
				return true
			}
		case r.Version != "0" && cmpVersion(v, r.Version) < 0:
		case r.LessThan != "" && r.LessThan != "*" && cmpVersion(v, r.LessThan) >= 0:
		case r.LessThanOrEqual != "" && cmpVersion(v, r.LessThanOrEqual) > 0:
		default:
			return true
		}
	}
	return false
}

// nvdAffects says NVD's row calls release v affected.
func nvdAffects(v string, r cvereadings.NVDRow) bool {
	if r.StartIncl != "" || r.StartExcl != "" || r.EndIncl != "" || r.EndExcl != "" {
		outside := r.StartIncl != "" && cmpVersion(v, r.StartIncl) < 0 || r.StartExcl != "" && cmpVersion(v, r.StartExcl) <= 0 ||
			r.EndIncl != "" && cmpVersion(v, r.EndIncl) > 0 || r.EndExcl != "" && cmpVersion(v, r.EndExcl) >= 0
		return !outside
	}
	return r.Version == "" || r.Version == "*" || r.Version == "-" || cmpVersion(v, strings.ReplaceAll(r.Version, `\`, "")) == 0
}

// predecessor is a release just before v.
func predecessor(v string) (string, bool) {
	at := numberRE.FindAllStringIndex(v, -1)
	for i := len(at) - 1; i >= 0; i-- {
		n, err := strconv.Atoi(v[at[i][0]:at[i][1]])
		if err == nil && n > 0 {
			return v[:at[i][0]] + strconv.Itoa(n-1) + v[at[i][1]:], true
		}
	}
	return "", false
}

// judge is the verdict of one record's reading against NVD's rows.
func judge(rec cvereadings.Record, affected []cvereadings.Affected) string {
	return judgeFrom(recTextOf(trimRecord(rec)), rec, affected)
}

// judgeFrom is judge with the text the reading was read from: NVD's ends are asked only where it writes them.
func judgeFrom(e recText, rec cvereadings.Record, affected []cvereadings.Affected) string {
	if len(affected) == 0 {
		return evalNothing
	}
	affected = whole(affected)
	inText := func(v string) bool {
		return v != "" && v != "*" && v != "-" && (e.writes(v) || e.writes(strings.TrimSuffix(strings.TrimSuffix(v, ".0"), ".0")))
	}
	type product struct{ vendor, product string }
	byProduct := map[product][]cvereadings.NVDRow{}
	var order []product
	for _, r := range rec.NVD {
		k := product{r.Vendor, r.Product}
		if _, ok := byProduct[k]; !ok {
			order = append(order, k)
		}
		byProduct[k] = append(byProduct[k], r)
	}
	matched := map[int][]cvereadings.NVDRow{}
	for _, k := range order {
		best, score := -1, 0.0
		for i, a := range affected {
			if s := fitName(k.vendor, k.product, a); s > score {
				best, score = i, s
			}
		}
		if best >= 0 {
			matched[best] = append(matched[best], byProduct[k]...)
		}
	}
	if len(matched) == 0 {
		return evalOther
	}
	good, harmful, below, misses := 0, 0, 0, 0
	for i, rows := range matched {
		a := affected[i]
		anyRow := func(v string) bool {
			return slices.ContainsFunc(rows, func(r cvereadings.NVDRow) bool { return nvdAffects(v, r) })
		}
		for _, r := range rows {
			var yes []string
			if inText(r.EndIncl) {
				yes = append(yes, r.EndIncl)
			}
			if inText(r.EndExcl) {
				if v, ok := predecessor(strings.TrimSuffix(strings.TrimSuffix(r.EndExcl, ".0"), ".0")); ok && anyRow(v) {
					yes = append(yes, v)
				}
				if !anyRow(r.EndExcl) {
					if readingAffects(r.EndExcl, a) {
						harmful++
					} else {
						good++
					}
				}
			}
			if r.EndIncl == "" && r.EndExcl == "" && inText(r.Version) {
				yes = append(yes, r.Version)
			}
			if inText(r.StartIncl) {
				if v, ok := predecessor(r.StartIncl); ok && !anyRow(v) && readingAffects(v, a) {
					below++
				}
			}
			for _, v := range yes {
				if readingAffects(v, a) {
					good++
				} else {
					misses++
				}
			}
		}
	}
	switch {
	case harmful > 0:
		return evalHarmful
	case below > 0:
		return evalBelow
	case misses > 0:
		return evalMisses
	case good > 0:
		return evalAgrees
	}
	return evalSilent
}

// evalSample is n records NVD analysed, the same ones for the same list.
func (r *rdRun) evalSample(n int) []cvereadings.Record {
	var out []cvereadings.Record
	for _, rec := range r.records {
		if len(rec.NVD) > 0 && notAsked(rec) == "" {
			out = append(out, rec)
		}
	}
	slices.SortFunc(out, func(a, b cvereadings.Record) int { return cmp.Compare(textHash(a.CVE), textHash(b.CVE)) })
	return out[:min(n, len(out))]
}

// evalDue is the sample's records the ledger has no answer for.
func (r *rdRun) evalDue(n int) []cvereadings.Record {
	var out []cvereadings.Record
	for _, rec := range r.evalSample(n) {
		t := trimRecord(rec)
		if e, ok := r.ledger[rec.CVE]; !ok || e.Hash != textHash(sentTextOf(t)) || e.Prompt < rdPrompt {
			out = append(out, t)
		}
	}
	return out
}

// evalCounts judges every answered record of the sample with the checks named in off switched off.
func (r *rdRun) evalCounts(n int, off map[string]bool) (map[string]int, map[string]int, []string) {
	c := r.checker.quiet()
	c.off = off
	verdicts, bad := map[string]int{}, []string{}
	for _, rec := range r.evalSample(n) {
		e, ok := r.ledger[rec.CVE]
		if !ok {
			continue
		}
		v := judge(rec, c.check(trimRecord(rec), e.Answer))
		verdicts[v]++
		if v == evalHarmful || v == evalBelow || v == evalOther {
			bad = append(bad, rec.CVE+" "+v)
		}
	}
	return verdicts, c.count, bad
}

var allChecks = []string{chkDistroCNA, chkDistro, chkPlatform, chkProductWord, chkVendorWord, chkNotInText, chkNotRelease, chkDate,
	chkOpenEnd, chkAll, chkFixIncluded, chkLineStart, chkReader}

// evalReport prints the agreement with every check, with none, and with each one alone switched off.
func (r *rdRun) evalReport(n int) string {
	row := func(label string, v map[string]int, hits int) string {
		given := v[evalAgrees] + v[evalMisses] + v[evalHarmful] + v[evalBelow] + v[evalOther] + v[evalSilent]
		share := func(k string) string {
			return fmt.Sprintf("%d (%.1f%%)", v[k], 100*float64(v[k])/float64(max(given, 1)))
		}
		return fmt.Sprintf("| %s | %d | %d | %d | %s | %s | %d | %s | %s |\n", label, hits, given, v[evalAgrees], share(evalHarmful),
			share(evalBelow), v[evalMisses], share(evalOther), strconv.Itoa(v[evalNothing]))
	}
	all, hits, bad := r.evalCounts(n, map[string]bool{})
	var b strings.Builder
	total := 0
	for _, x := range all {
		total += x
	}
	fmt.Fprintf(&b, "## Readings against NVD, %d records\n\n| checks | hits | readings | agree | fixed called affected | before NVD's start | misses | other product | no reading |\n|---|---:|---:|---:|---:|---:|---:|---:|---:|\n", total)
	b.WriteString(row("all", all, 0))
	none := map[string]bool{}
	for _, name := range allChecks {
		none[name] = true
	}
	v, _, _ := r.evalCounts(n, none)
	b.WriteString(row("none", v, 0))
	for _, name := range allChecks {
		v, _, _ := r.evalCounts(n, map[string]bool{name: true})
		b.WriteString(row("without "+name, v, hits[name]))
	}
	fmt.Fprintf(&b, "\n| Taken out or changed by a check | |\n|---|---:|\n%s\n", counts(hits))
	for _, x := range bad {
		b.WriteString(x + "\n")
	}
	pages := map[string]int{}
	for _, e := range r.ledger {
		if e.Page != nil && e.Page.Verdict != "" {
			pages[e.Page.Verdict]++
			if e.Page.Verdict == evalHarmful || e.Page.Verdict == evalBelow || e.Page.Verdict == evalOther {
				fmt.Fprintf(&b, "%s (page) %s %s\n", e.CVE, e.Page.Verdict, e.Page.URL)
			}
		}
	}
	if len(pages) > 0 {
		fmt.Fprintf(&b, "\n| Readings from pages against NVD | |\n|---|---:|\n%s", counts(pages))
	}
	return b.String()
}

// mixDue is n records NVD analysed that the ledger has no answer for, to stand unmarked among the questions.
func (r *rdRun) mixDue(n int) []cvereadings.Record {
	var out []cvereadings.Record
	for _, rec := range r.evalSample(len(r.records)) {
		if _, ok := r.ledger[rec.CVE]; !ok && len(out) < n {
			out = append(out, trimRecord(rec))
		}
	}
	return out
}

// againstNVD is how the answers given outside the API agree with NVD, on the records it analysed: the measure of that reader,
// for texts and for pages apart.
func (r *rdRun) againstNVD() string {
	text, pages := map[string]int{}, map[string]int{}
	quiet := r.checker.quiet()
	for _, rec := range r.records {
		if len(rec.NVD) == 0 {
			continue
		}
		if e, ok := r.ledger[rec.CVE]; ok && e.Outside {
			text[judge(rec, quiet.check(trimRecord(rec), e.Answer))]++
		}
		if e, ok := r.ledger[rec.CVE+pageKey]; ok && e.Outside && e.Page.Verdict != "" {
			pages[e.Page.Verdict]++
		}
	}
	var b strings.Builder
	for _, t := range []struct {
		name string
		m    map[string]int
	}{{"texts", text}, {"pages", pages}} {
		if len(t.m) > 0 {
			fmt.Fprintf(&b, "| Answers about %s against NVD | |\n|---|---:|\n%s\n", t.name, counts(t.m))
		}
	}
	return b.String()
}

// whole puts a product's entries of different systems together: NVD's rows name no system.
func whole(affected []cvereadings.Affected) []cvereadings.Affected {
	var out []cvereadings.Affected
	at := map[string]int{}
	for _, a := range affected {
		k := a.Vendor + "\x1f" + a.Product
		if i, ok := at[k]; ok {
			out[i].Versions = append(out[i].Versions, a.Versions...)
			continue
		}
		at[k] = len(out)
		a.Versions = slices.Clone(a.Versions)
		out = append(out, a)
	}
	return out
}
