// Command vedette-feed builds the shared research feed from what Vedette boxes submit. It runs in the workflow of the public feed
// repository (github.com/KNT048/vedette-feed), never on a box:
//
//	vedette-feed aggregate --submissions DIR [--maintainer DIR] --out feed/research.json --summary summary.md
//
// It reads every submission file under DIR (untrusted: only the schema vedette.research.v2, keys matched exactly, unknown fields
// refused, size caps, every claim through communityfeed's Claim.Validate and NamesBound), reads each cited page once with the box's own
// guarded page reader and checks each quote with the box's own quote check, groups the claims that state the same fact and counts the
// distinct boxes that sent it, accepts what the rules allow (an affected range: a checked quote; an unaffected range: two boxes that
// agree on pages a box can re-read, or a checked quote on the vendor's own domain as the CVE Program's CNA list gives it, read once a
// run as a box reads it; a default: the vendor's own domain only; a claim dated after its CVE record's last change is held; the
// contributors published count only boxes quoted on pages no sender writes), holds back the same bounds (or one page's default) stated both
// affected and unaffected, and merges the result into the reviewed feed at --out. The feed file is rewritten only when its claims
// change, sorted and with a newer version. The summary at --summary is Markdown for the person who reviews the change.
//
// Files under --maintainer are the feed maintainer's withdrawals (WithdrawalSchema), the only files read there and the only place a
// published fact is withdrawn: it leaves the feed and boxes that send it again are held back.
//
// Bad files, bad claims and pages that cannot be read are listed in the summary and never stop the run; it fails only when the
// reviewed feed cannot be read whole or a file cannot be written.
//
// With --identity-submissions DIR it also builds the identity feed (identity.go): the identity submissions under DIR (a top-level
// directory of their own, never the research submissions) and the maintainer's identity withdrawals (--identity-maintainer) are
// checked and merged into the feed at --identity-out, rewritten only when its items change; --identity-summary is the Markdown the
// maintainer reviews before signing it, and --identity-known the verdicts of the public-data checks (default: identity-known.json
// next to --identity-out). An NVD API key, when one is set in NVD_API_KEY, is sent to NVD only.
//
// With --openjdk-dir DIR it also writes the facts of the OpenJDK Vulnerability Group's advisories (openjdk.go), read from the pages a
// person saved by hand into DIR (YYYY-MM-DD.html, an optional .meta, and index.html; nothing is fetched), to --openjdk-out (default:
// openjdk.json next to --out), the file there being the current one whose version is counted on from. Without --submissions only
// that step runs. One page that does not read, or an index that links an advisory not saved, writes no facts file: every error is
// printed and the command exits 3 (after the research feed's files, when asked, are written).
//
// With --bulletins-dir DIR it also writes the facts of device makers' security bulletins (bulletins.go) to --bulletins-out (default:
// bulletins.json next to --out) and their one-screen review to --bulletins-summary, from the pages and readings in DIR and the
// sources built into the tool (content/catalog/bulletin-sources.json; --bulletins-sources reads another file), with no network and
// no model; --kev names a saved CISA KEV catalogue for the review's KEV column.
// A file that does not read writes no facts file: every error is printed and the command exits 4. The pages come from
//
//	vedette-feed bulletins-fetch --dir DIR
//
// (bulletins_fetch.go: each source's index, then its new pages, politely and under caps) and their readings from
//
//	vedette-feed bulletins-read --dir DIR
//
// (bulletins_read.go: code that reads the fixed releases each page states per CVE, with no network and no model; a page whose
// text was read before is not read again). Neither runs in the feed repository's workflow.
//
// With --advisories-dir DIR it also writes the facts of device makers' advisories (advisories.go: CSAF documents and bulletin pages
// listing affected products) to --advisories-out (default: advisories.json next to --out) and their review to --advisories-summary,
// from the documents saved in DIR and the sources built into the tool (content/catalog/advisory-sources.json; --advisories-sources
// reads another file), with no network; --kev is required: only exploited CVEs become facts. A file that does not read writes no facts
// file: every error is printed and the command exits 5. The CSAF documents of the sources whose terms allow it come from
//
//	vedette-feed advisories-fetch --dir DIR [--kev FILE] [--max-docs N] [--source ID]
//
// (advisories_fetch.go: each source's provider-metadata.json or directory, then its new documents, politely and under caps); a person
// saves the others by hand.
//
// The feed repository's daily workflow then releases the result with no person in the loop:
//
//	vedette-feed review --base DIR --run DIR --out DIR --state DIR --summary FILE
//	vedette-feed sign --dir DIR --pubkey KEY
//	vedette-feed verify --dir DIR --pubkey KEY [--pubkey KEY ...]
//
// (review.go: deterministic checks, then a once-per-item trust review by the model that can only quarantine, under a daily cap of
// US$2; sign.go: the feed key's signatures over each file's statement, and the box's own check of them).
//
// The CVE pack a new box starts with (cvepack.go) is built beside them, with no secret, by
//
//	vedette-feed pack-build --dir DIR [--previous FILE]
//
// and joins the release through review --pack DIR.
//
// The CVE records whose affected versions stand only in words (pack-build --unread) are read by a model, once each, by
//
//	vedette-feed readings --unread FILE --base DIR --out DIR --state DIR
//
// (readings.go: a ledger of every answer, checks in code, a daily cap; a job of its own in the workflow, with the model's key and no
// signing key), and join the release through review --readings DIR.
//
// The program names no box's own code can tie to a product are placed beside them (names.go), from a public package index and from
// the sealed lists boxes send, each asked about once; also with the model's key and no signing key:
//
//	vedette-feed names --winget FILE (--pack DIR --kev FILE | --catalogue-db FILE) --state DIR --out DIR [--base DIR] [--submissions DIR]
//	vedette-feed names-key
//
// and join the release through review --names DIR.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/knt048/vedette/cmd/vedette-feed/evidence"
	"github.com/knt048/vedette/core/advisoryfacts"
	"github.com/knt048/vedette/core/bulletinfacts"
	"github.com/knt048/vedette/core/openjdkfacts"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stdout, os.Stderr, newAggregator()); err != nil {
		fmt.Fprintln(os.Stderr, "vedette-feed:", err)
		if errors.Is(err, errUsage) {
			os.Exit(2)
		}
		if errors.Is(err, errOpenJDK) {
			os.Exit(exitOpenJDK)
		}
		if errors.Is(err, errBulletins) {
			os.Exit(exitBulletins)
		}
		if errors.Is(err, errAdvisories) {
			os.Exit(exitAdvisories)
		}
		os.Exit(1)
	}
}

var errUsage = errors.New("usage: vedette-feed aggregate [--submissions DIR [--maintainer DIR] --out FILE --summary FILE [--report FILE]] " +
	"[--identity-submissions DIR [--identity-maintainer DIR] --identity-out FILE --identity-summary FILE [--identity-known FILE]] " +
	"[--openjdk-dir DIR [--openjdk-out FILE]] " +
	"[--bulletins-dir DIR --bulletins-summary FILE [--bulletins-out FILE] [--bulletins-sources FILE] [--kev FILE]] " +
	"[--advisories-dir DIR --advisories-summary FILE --kev FILE [--advisories-out FILE] [--advisories-sources FILE] [--advisories-keep FILE]]\n" +
	"       vedette-feed bulletins-fetch --dir DIR [--sources FILE] [--max-pages N] [--source ID]\n" +
	"       vedette-feed bulletins-read --dir DIR [--sources FILE]\n" +
	"       vedette-feed advisories-fetch --dir DIR [--sources FILE] [--kev FILE] [--max-docs N] [--source ID]\n" +
	"       vedette-feed pack-build --dir DIR [--work DIR] [--previous FILE] [--accept-loss] [--unread FILE]\n" +
	"       vedette-feed pack-build --unread FILE --records ZIP --nvd XZ --kev FILE\n" +
	"       vedette-feed review --base DIR (--run DIR | --carry) --out DIR --state DIR --summary FILE [--pack DIR] [--readings DIR] [--names DIR] [--identity-maintainer DIR] [--cap-usd X]\n" +
	"       vedette-feed readings --unread FILE --base DIR --out DIR --state DIR [--withdrawn FILE] [--cap-usd X] [--deadline D] [--calls N] [--eval N] [--questions DIR | --answers DIR --model NAME] [--mix-eval N] [--max-new N]\n" +
	"       vedette-feed names --winget FILE (--pack DIR --kev FILE | --catalogue-db FILE) --state DIR --out DIR [--base DIR] [--submissions DIR] [--identity-dir DIR] [--identity-maintainer DIR] [--summary FILE] [--cap-usd X] [--max N] [--deadline D] [--accept-bounds]\n" +
	"       vedette-feed names-key\n" +
	"       vedette-feed sign --dir DIR --pubkey KEY\n" +
	"       vedette-feed verify --dir DIR --pubkey KEY [--pubkey KEY ...] [--drop-bad-pack]")

func newAggregator() *aggregator {
	return &aggregator{read: evidence.NewReader(), cnas: fetchCNAs, now: time.Now, hostGap: time.Second, recordGap: 250 * time.Millisecond, workers: 4,
		idSources: defaultIdentitySources()}
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer, a *aggregator) error {
	if len(args) > 0 {
		switch args[0] {
		case "bulletins-fetch":
			return runBulletinsFetch(ctx, args[1:], stdout, stderr)
		case "bulletins-read":
			return runBulletinsRead(ctx, args[1:], stdout, stderr)
		case "advisories-fetch":
			return runAdvisoriesFetch(ctx, args[1:], stdout, stderr)
		case "pack-build":
			return runPackBuild(ctx, args[1:], newPackBuilder(stdout), stderr)
		case "readings":
			return runReadings(ctx, args[1:], stdout, stderr, os.Getenv)
		case "names":
			return newNamesRunner(stdout).run(ctx, args[1:], stderr)
		case "names-key":
			return runNamesKey(stdout)
		case "sign":
			return runSign(args[1:], stdout, stderr, os.Getenv)
		case "verify":
			return runVerify(args[1:], stdout, stderr)
		case "review":
			return runReview(ctx, args[1:], stdout, stderr, os.Getenv)
		}
	}
	if len(args) == 0 || args[0] != "aggregate" {
		return errUsage
	}
	fs := flag.NewFlagSet("aggregate", flag.ContinueOnError)
	fs.SetOutput(stderr)
	subs := fs.String("submissions", "", "the directory of submission files (the submissions branch's submissions/)")
	out := fs.String("out", "", "the feed file to read and update (feed/research.json)")
	summary := fs.String("summary", "", "where to write the Markdown summary for the reviewer")
	maintainer := fs.String("maintainer", "", "the directory of the maintainer's withdrawal files (the submissions branch's maintainer/)")
	reportPath := fs.String("report", "", "where to write the run's report as JSON for a release tool (optional)")
	maxTime := fs.Duration("max-time", 40*time.Minute, "time for every fetch of the run; pages not read by then are tried on the next run")
	ojDir := fs.String("openjdk-dir", "", "the directory of the OpenJDK advisory pages saved by hand (YYYY-MM-DD.html, .meta, index.html); read only, never fetched")
	idSubs := fs.String("identity-submissions", "", "the directory of identity submission files (a top-level directory of its own, outside --submissions)")
	idMaintainer := fs.String("identity-maintainer", "", "the directory of the maintainer's identity withdrawal files")
	idOut := fs.String("identity-out", "", "the identity feed file to read and update (identity.json)")
	idSummary := fs.String("identity-summary", "", "where to write the identity feed's Markdown summary for the reviewer")
	idKnown := fs.String("identity-known", "", "the verdicts of the public-data checks to read and update (default: identity-known.json next to --identity-out)")
	ojOut := fs.String("openjdk-out", "", "the OpenJDK facts file to read and update (default: openjdk.json next to --out)")
	bDir := fs.String("bulletins-dir", "", "the directory of the vendor bulletin pages and readings (bulletins-fetch, bulletins-read); read only")
	bSources := fs.String("bulletins-sources", "", "a bulletin sources file (default: the copy built into the tool, content/catalog/bulletin-sources.json)")
	bOut := fs.String("bulletins-out", "", "the bulletin facts file to read and update (default: bulletins.json next to --out)")
	bSummary := fs.String("bulletins-summary", "", "where to write the bulletin facts' Markdown review")
	kevFile := fs.String("kev", "", "a saved CISA KEV catalogue (JSON): the bulletin review's KEV column, and the CVEs the advisory facts are kept for")
	aDir := fs.String("advisories-dir", "", "the directory of the makers' advisories (advisories-fetch, or saved by hand); read only")
	aSources := fs.String("advisories-sources", "", "an advisory sources file (default: the copy built into the tool, content/catalog/advisory-sources.json)")
	aOut := fs.String("advisories-out", "", "the advisory facts file to read and update (default: advisories.json next to --out)")
	aSummary := fs.String("advisories-summary", "", "where to write the advisory facts' Markdown review")
	aKeep := fs.String("advisories-keep", "", "more CVEs to keep the CSAF facts of, beside the KEV catalogue's: one CVE id a line (optional)")
	if err := fs.Parse(args[1:]); err != nil {
		return errUsage
	}
	research, identity := *subs != "", *idSubs != ""
	bulletins, advisories := *bDir != "", *aDir != ""
	if bulletins && (*bSummary == "" || *bOut == "" && *out == "") || !bulletins && (*bSources != "" || *bSummary != "" || *bOut != "" || *kevFile != "" && !advisories) {
		return errUsage
	}
	if advisories && (*aSummary == "" || *kevFile == "" || *aOut == "" && *out == "") || !advisories && (*aSources != "" || *aSummary != "" || *aOut != "" || *aKeep != "") {
		return errUsage
	}
	if fs.NArg() > 0 || *maxTime <= 0 || research && (*out == "" || *summary == "") || !research && !identity && *ojDir == "" && !bulletins && !advisories ||
		*ojDir != "" && *ojOut == "" && *out == "" || identity && (*idOut == "" || *idSummary == "") ||
		research && identity && (nested(*subs, *idSubs) || nested(*idSubs, *subs)) {
		return errUsage
	}
	if identity && *idKnown == "" {
		*idKnown = filepath.Join(filepath.Dir(*idOut), identityKnownFile)
	}
	if *ojDir != "" && *ojOut == "" {
		*ojOut = filepath.Join(filepath.Dir(*out), openjdkfacts.File)
	}
	if bulletins && *bOut == "" {
		*bOut = filepath.Join(filepath.Dir(*out), bulletinfacts.File)
	}
	if advisories && *aOut == "" {
		*aOut = filepath.Join(filepath.Dir(*out), advisoryfacts.File)
	}
	// --max-time bounds the whole run: the identity step gets what the research step left, so the job never outlives its own limit
	// (a job cut by its runner writes nothing, not even the identity checks it made)
	deadline := time.Now().Add(*maxTime)
	if research {
		if err := a.research(ctx, *subs, *out, *summary, *maintainer, *reportPath, *maxTime, stdout); err != nil {
			return err
		}
	}
	if identity {
		left := time.Until(deadline)
		if left < time.Minute {
			left = time.Minute // enough to carry the feed forward and write the summary; the checks wait for the next run
		}
		rep, err := a.identity(ctx, identityRun{subs: *idSubs, maintainer: *idMaintainer, out: *idOut, known: *idKnown, summary: *idSummary}, left)
		if err != nil {
			return err
		}
		_, _ = fmt.Fprint(stdout, identityLine(rep))
	}
	var errs []error
	if *ojDir != "" {
		errs = append(errs, runOpenJDK(*ojDir, *ojOut, a.now(), stdout, stderr))
	}
	if bulletins {
		errs = append(errs, runBulletins(bulletinsRun{sources: *bSources, dir: *bDir, out: *bOut, summary: *bSummary, kev: *kevFile}, a.now(), stdout, stderr))
	}
	if advisories {
		errs = append(errs, runAdvisories(advisoriesRun{sources: *aSources, dir: *aDir, out: *aOut, summary: *aSummary, kev: *kevFile, keep: *aKeep}, a.now(), stdout, stderr))
	}
	return errors.Join(errs...)
}

// research is the research feed's step: the submissions read, checked and merged into the feed at out, the summary and the report.
func (a *aggregator) research(ctx context.Context, subs, out, summary, maintainer, reportPath string, maxTime time.Duration, stdout io.Writer) error {
	a.maxTime, a.maintainer = maxTime, maintainer
	rep, feed, err := a.aggregate(ctx, subs, out)
	if err != nil {
		return err
	}
	if feed != nil {
		if err := writeFile(out, feed); err != nil {
			return err
		}
	}
	if err := writeFile(summary, []byte(summaryMarkdown(rep))); err != nil {
		return err
	}
	if reportPath != "" {
		data, err := reportJSON(rep)
		if err != nil {
			return err
		}
		if err := writeFile(reportPath, data); err != nil {
			return err
		}
	}
	_, _ = fmt.Fprintf(stdout, "vedette-feed: %d files, %d valid claims, %d rejected; %d new, %d changed, %d withdrawn, %d held, %d conflicts; version %s\n",
		rep.subs.files, len(rep.subs.claims), len(rep.subs.rejected), len(rep.added), len(rep.updated), len(rep.withdrawn), len(rep.held), len(rep.conflicts),
		orNone(rep.newVersion))
	return nil
}

// writeFile replaces path with data through a temporary file in the same directory.
func writeFile(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".vedette-feed-*")
	if err != nil {
		return fmt.Errorf("writing %s: %w", path, err)
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("writing %s: %w", path, err)
	}
	if err := tmp.Chmod(0o644); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("writing %s: %w", path, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("writing %s: %w", path, err)
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return fmt.Errorf("writing %s: %w", path, err)
	}
	return nil
}

// nested says dir is inner or inside it: the identity submissions are never read as research submissions, nor the other way.
func nested(outer, inner string) bool {
	o, err1 := filepath.Abs(outer)
	i, err2 := filepath.Abs(inner)
	if err1 != nil || err2 != nil {
		return true
	}
	r, err := filepath.Rel(o, i)
	return err == nil && (r == "." || r != ".." && !strings.HasPrefix(r, ".."+string(filepath.Separator)))
}
