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
	"syscall"
	"time"

	"github.com/knt048/vedette/cmd/vedette-feed/evidence"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stdout, os.Stderr, newAggregator()); err != nil {
		fmt.Fprintln(os.Stderr, "vedette-feed:", err)
		if errors.Is(err, errUsage) {
			os.Exit(2)
		}
		os.Exit(1)
	}
}

var errUsage = errors.New("usage: vedette-feed aggregate --submissions DIR [--maintainer DIR] --out FILE --summary FILE [--report FILE]")

func newAggregator() *aggregator {
	return &aggregator{read: evidence.NewReader(), cnas: fetchCNAs, now: time.Now, hostGap: time.Second, recordGap: 250 * time.Millisecond, workers: 4}
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer, a *aggregator) error {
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
	if err := fs.Parse(args[1:]); err != nil {
		return errUsage
	}
	if *subs == "" || *out == "" || *summary == "" || fs.NArg() > 0 || *maxTime <= 0 {
		return errUsage
	}
	a.maxTime, a.maintainer = *maxTime, *maintainer
	rep, feed, err := a.aggregate(ctx, *subs, *out)
	if err != nil {
		return err
	}
	if feed != nil {
		if err := writeFile(*out, feed); err != nil {
			return err
		}
	}
	if err := writeFile(*summary, []byte(summaryMarkdown(rep))); err != nil {
		return err
	}
	if *reportPath != "" {
		data, err := reportJSON(rep)
		if err != nil {
			return err
		}
		if err := writeFile(*reportPath, data); err != nil {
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
