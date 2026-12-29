package main

// What keeps a run's readings from being published, and how a release carries them and the other files made with a ledger. The bounds compare the run's readings with the
// release before: an abnormal share lost, an abnormal number of new products of one maker (the maker's new readings are held back),
// and too many readings that NVD, which analysed their records since, says are wrong. The release step takes the file the readings
// job made, or carries the one before with its signature; the ledger is an asset of the release beside it, unsigned: the signed
// file names its SHA-256.

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	iofs "io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/knt048/vedette/core/communityfeed"
	"github.com/knt048/vedette/core/cvereadings"
	"github.com/knt048/vedette/core/namemap"
)

const (
	// A run may lose rdMaxLost readings or rdMaxLostShare percent of them, whichever is more: a record edited so that its text no
	// longer states the version loses its reading, a few a day.
	rdMaxLost      = 50
	rdMaxLostShare = 5
	// rdMaxNewProducts is the most products of one maker that a day's readings may name for the first time, once rdSettled readings
	// are published (the first load names every product).
	rdMaxNewProducts = 100
	rdSettled        = 500
	// Of at least rdJudged readings NVD has answered since, at most rdMaxWrongPercent may call affected what it calls fixed.
	rdJudged          = 50
	rdMaxWrongPercent = 8
)

// bounded is the readings a run may publish of next, the release before having old.
func bounded(old, next []cvereadings.Reading, withdrawn map[string]bool, records []cvereadings.Record) ([]cvereadings.Reading, []string) {
	var notes []string
	before := make([]cvereadings.Reading, 0, len(old))
	for _, r := range old {
		if !withdrawn[r.CVE] {
			before = append(before, r)
		}
	}
	now := map[string]cvereadings.Reading{}
	for _, r := range next {
		now[r.CVE] = r
	}
	// a record that left the list is read by the box itself now, or is older than the list reaches: its reading going is no loss,
	// unless most go at once, as with a list that was cut short
	listed := map[string]bool{}
	for _, rec := range records {
		listed[rec.CVE] = true
	}
	lost, gone := 0, 0
	for _, r := range before {
		if _, ok := now[r.CVE]; !ok {
			if records == nil || listed[r.CVE] {
				lost++
			} else {
				gone++
			}
		}
	}
	if gone > len(before)/2 && gone > rdMaxLost {
		return before, []string{fmt.Sprintf("%d of %d readings are of records no longer listed: the readings before are kept.", gone, len(before))}
	}
	if lost > max(rdMaxLost, len(before)*rdMaxLostShare/100) {
		return before, []string{fmt.Sprintf("The run would take away %d of %d readings: the readings before are kept.", lost, len(before))}
	}
	answered, wrong := 0, 0
	for _, rec := range records {
		if r, ok := now[rec.CVE]; ok && len(rec.NVD) > 0 {
			switch judge(rec, r.Affected) {
			case evalHarmful:
				answered, wrong = answered+1, wrong+1
			case evalAgrees, evalMisses, evalBelow:
				answered++
			}
		}
	}
	if answered >= rdJudged && wrong*100 > answered*rdMaxWrongPercent {
		return before, []string{fmt.Sprintf("Of %d readings NVD has answered since, %d call affected what NVD calls fixed: the readings before are kept.", answered, wrong)}
	}
	if len(before) < rdSettled {
		return next, nil
	}
	known, had := map[string]bool{}, map[string]bool{}
	for _, r := range before {
		had[r.CVE] = true
		for _, a := range r.Affected {
			known[squashName(a.Vendor)+"\x1f"+squashName(a.Product)] = true
		}
	}
	fresh := map[string]map[string]bool{} // maker -> products not named before
	for _, r := range next {
		for _, a := range r.Affected {
			if v, p := squashName(a.Vendor), squashName(a.Product); !known[v+"\x1f"+p] {
				if fresh[v] == nil {
					fresh[v] = map[string]bool{}
				}
				fresh[v][p] = true
			}
		}
	}
	flooded := map[string]bool{}
	for v, ps := range fresh {
		if len(ps) > rdMaxNewProducts {
			flooded[v] = true
			notes = append(notes, fmt.Sprintf("%d new products of the maker %q at once: its new readings are held back.", len(ps), oneLine(v, 60)))
		}
	}
	if len(flooded) == 0 {
		return next, notes
	}
	out := next[:0:0]
	for _, r := range next {
		held := false
		for _, a := range r.Affected {
			held = held || flooded[squashName(a.Vendor)]
		}
		if !held || had[r.CVE] {
			out = append(out, r)
		}
	}
	return out, notes
}

// signedLedgered is a signed file of a release that a paid step makes, with the ledger of its answers beside it: the CVE readings
// and the placed program names. The signed file names the ledger's SHA-256; the ledger is an asset of the release, unsigned, and
// never in a commit.
type signedLedgered struct {
	file, ledger, title string
	report              string // the summary the step writes beside the file
	// read reads data whole, as a box does: its version and the SHA-256 it names for the ledger
	read      func(data []byte) (version, ledgerSum string, err error)
	statement func(data []byte) ([]byte, error)
	dir       func(r *reviewRun) string // what the review was given of this run's step
}

var ledgeredFiles = []signedLedgered{
	{file: cvereadings.File, ledger: cvereadings.LedgerFile, title: "CVE readings", report: rdReportFile,
		read: func(data []byte) (string, string, error) {
			f, left, err := cvereadings.Parse(data)
			if err == nil && left > 0 {
				err = fmt.Errorf("%d readings a box would leave out", left)
			}
			return f.Version, f.Ledger, err
		},
		statement: func(d []byte) ([]byte, error) { return cvereadings.Statement(cvereadings.VersionOf(d), d) },
		dir:       func(r *reviewRun) string { return r.readingsDir }},
	{file: namemap.File, ledger: namemap.LedgerFile, title: "Program names", report: namesReportFile,
		read: func(data []byte) (string, string, error) {
			m, left, err := namemap.Parse(data)
			if err == nil && left > 0 {
				err = fmt.Errorf("%d names a box would leave out", left)
			}
			return m.Version, m.Ledger, err
		},
		statement: func(d []byte) ([]byte, error) { return namemap.Statement(headVersion(d), d) },
		dir:       func(r *reviewRun) string { return r.namesDir }},
}

// ledgeredFile is a step's file and ledger.
type ledgeredFile struct {
	data, ledger []byte
}

// newLedgered is the step's file when it is one a box reads, newer than the base release's, with the ledger it names; nil when the
// step made none or one that may not be released (noted).
func (r *reviewRun) newLedgered(l signedLedgered, baseDir string) *ledgeredFile {
	dir := l.dir(r)
	if dir == "" {
		return nil
	}
	data, err := os.ReadFile(filepath.Join(dir, l.file)) //nolint:gosec // G304: the step's file
	if errors.Is(err, iofs.ErrNotExist) {
		return nil
	}
	refuse := func(why string) *ledgeredFile {
		r.notes = append(r.notes, l.title+": the new file is not released ("+why+"); the one before is carried.")
		return nil
	}
	if err != nil {
		return refuse(err.Error())
	}
	version, sum, err := l.read(data)
	if err != nil {
		return refuse("it does not read as a box reads it: " + oneLine(err.Error(), 120))
	}
	if old, err := os.ReadFile(filepath.Join(baseDir, l.file)); err == nil { //nolint:gosec // G304: the base release's file
		if before, _, err := l.read(old); err == nil && !communityfeed.NewerVersion(version, before) {
			return refuse("its version " + version + " is not newer than " + before)
		}
	}
	ledgerData, err := os.ReadFile(filepath.Join(dir, l.ledger)) //nolint:gosec // G304: the ledger beside it
	if err != nil {
		return refuse("its ledger is missing")
	}
	if got := sha256.Sum256(ledgerData); hex.EncodeToString(got[:]) != sum {
		return refuse("the ledger is not the one it names")
	}
	if report, err := os.ReadFile(filepath.Join(dir, l.report)); err == nil { //nolint:gosec // G304: the step's summary
		r.notes = append(r.notes, l.title+": "+oneLine(strings.TrimPrefix(firstParagraphs(string(report), 3), "## "), 300))
	}
	return &ledgeredFile{data: data, ledger: ledgerData}
}

func firstParagraphs(s string, n int) string {
	p := strings.SplitN(s, "\n\n", n+1)
	return strings.Join(p[:min(n, len(p))], " ")
}

// releaseLedgered writes l of the release to outDir: the new one, or the base release's with its signature. A carried file whose
// ledger was not downloaded, or is not the one it names, goes without it.
func (r *reviewRun) releaseLedgered(plan *reviewPlan, l signedLedgered, next *ledgeredFile, baseDir, outDir string) error {
	var data, ledgerData, sig []byte
	if next != nil {
		data, ledgerData = next.data, next.ledger
	} else {
		var err error
		data, err = os.ReadFile(filepath.Join(baseDir, l.file)) //nolint:gosec // G304: the base release's file
		if errors.Is(err, iofs.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		if sig, err = os.ReadFile(filepath.Join(baseDir, l.file+".minisig")); err != nil { //nolint:gosec // G304: its signature
			return fmt.Errorf("review: the base release's %s has no signature", l.file)
		}
		ledgerData, err = os.ReadFile(filepath.Join(baseDir, l.ledger)) //nolint:gosec // G304: the ledger beside it
		if err != nil && !errors.Is(err, iofs.ErrNotExist) {
			return err
		}
		if ledgerData == nil {
			r.notes = append(r.notes, l.title+": the ledger of the release before was not taken; this release goes without it, and the next run takes it from an earlier release.")
		}
		// a ledger that is not the one the signed file names would fail the check of the release: it stays out, never in its way
		if ledgerData != nil && verifyLedger(baseDir, l, data) != nil {
			r.notes = append(r.notes, l.title+": the ledger of the release before is not the one its file names; it is not carried.")
			ledgerData = nil
		}
	}
	if err := writeFile(filepath.Join(outDir, l.file), data); err != nil {
		return err
	}
	plan.Files = append(plan.Files, l.file)
	if sig != nil {
		if err := writeFile(filepath.Join(outDir, l.file+".minisig"), sig); err != nil {
			return err
		}
		plan.Signed = append(plan.Signed, l.file)
	}
	if ledgerData != nil {
		if err := writeFile(filepath.Join(outDir, l.ledger), ledgerData); err != nil {
			return err
		}
		plan.Assets = append(plan.Assets, l.ledger)
	}
	return nil
}
