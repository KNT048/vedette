package main

import (
	"encoding/json"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/knt048/vedette/core/communityfeed"
)

// ReportSchema is the machine-readable report of a run (--report): what the run would add, change and withdraw, with what kind of
// page each new piece of evidence is on and the text around its quote, so a release tool can review the change without fetching any
// page a sender named.
const ReportSchema = "vedette.research.report.v1"

// The kinds of page the evidence a group publishes is on.
const (
	pageVendor  = "vendor"  // the vendor's own word (evidence.VendorRule, or the vendor's own CNA's text in the record)
	pageRecord  = "record"  // the CVE record's text, of any CNA or ADP: only they can change it
	pageKnown   = "known"   // the same page and quote as a reviewed claim of another fact: not read again this run
	pageProject = "project" // a page a receiving box can re-read on a host the record references (evidence.Rereadable)
	pageOther   = "other"   // any other page
)

// contextBytes is how much text the report gives on each side of a quote; leadBytes how much from the start when the quote is
// not found as written (the page check folds more than whitespace and case).
const (
	contextBytes = 2000
	leadBytes    = 4000
	recordBytes  = 3000
)

func pageClass(m candidate, rereadable bool) string {
	switch {
	case m.vendor != "":
		return pageVendor
	case m.where == "record":
		return pageRecord
	case m.where == "feed":
		return pageKnown
	case rereadable:
		return pageProject
	default:
		return pageOther
	}
}

type reportFile struct {
	Schema     string             `json:"schema"`
	OldVersion string             `json:"old_version"`
	NewVersion string             `json:"new_version"`
	Added      []reportAdded      `json:"added"`
	Updated    []reportUpdated    `json:"updated"`
	Withdrawn  []reportWithdrawal `json:"withdrawn"`
}

type reportAdded struct {
	Claim      communityfeed.FeedClaim `json:"claim"`
	Page       string                  `json:"page"`
	NamesCVE   string                  `json:"names_cve"`
	Context    string                  `json:"context"`
	RecordText string                  `json:"record_text"`
}

type reportUpdated struct {
	Old        communityfeed.FeedClaim `json:"old"`
	New        communityfeed.FeedClaim `json:"new"`
	What       string                  `json:"what"`
	Page       string                  `json:"page"`
	NamesCVE   string                  `json:"names_cve"`
	Context    string                  `json:"context"`
	RecordText string                  `json:"record_text"`
}

type reportWithdrawal struct {
	Claim communityfeed.FeedClaim `json:"claim"`
	File  string                  `json:"file"`
}

// reportJSON is the run's report as --report writes it.
func reportJSON(rep *report) ([]byte, error) {
	recordText := func(cve string) string {
		if r := rep.records[cve]; r != nil {
			return prefix(r.CNAText(), recordBytes)
		}
		return ""
	}
	out := reportFile{Schema: ReportSchema, OldVersion: rep.oldVersion, NewVersion: rep.newVersion,
		Added: []reportAdded{}, Updated: []reportUpdated{}, Withdrawn: []reportWithdrawal{}}
	for _, e := range rep.added {
		out.Added = append(out.Added, reportAdded{Claim: e.claim, Page: e.class, NamesCVE: e.namesCVE, Context: e.context,
			RecordText: recordText(e.claim.CVE)})
	}
	for _, c := range rep.updated {
		out.Updated = append(out.Updated, reportUpdated{Old: c.old, New: c.new, What: c.what, Page: c.class, NamesCVE: c.namesCVE,
			Context: c.context, RecordText: recordText(c.new.CVE)})
	}
	for _, r := range rep.withdrawn {
		out.Withdrawn = append(out.Withdrawn, reportWithdrawal{Claim: r.claim, File: r.w.file})
	}
	b, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// contextAround is the text around quote in text, whitespace runs folded to one space: up to contextBytes on each side of the first
// place the quote is found ignoring case, or the first leadBytes of the text when it is not found as written.
func contextAround(text, quote string) string {
	t, q := strings.Join(strings.Fields(text), " "), strings.Join(strings.Fields(quote), " ")
	lt, lq := strings.ToLower(t), strings.ToLower(q)
	if len(lt) != len(t) { // lower-casing changed the length (some non-ASCII letters): search and cut the lower-case text
		t = lt
	}
	i := -1
	if lq != "" {
		i = strings.Index(lt, lq)
	}
	if i < 0 {
		return prefix(t, leadBytes)
	}
	start, end := max(0, i-contextBytes), min(len(t), i+len(lq)+contextBytes)
	for start > 0 && !utf8.RuneStart(t[start]) {
		start--
	}
	for end < len(t) && !utf8.RuneStart(t[end]) {
		end++
	}
	return strings.TrimFunc(t[start:end], unicode.IsSpace)
}

// prefix is the first n bytes of s, cut at a character boundary.
func prefix(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}
