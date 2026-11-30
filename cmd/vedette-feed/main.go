// Command vedette-feed builds the shared research feed from what Vedette boxes submit. It runs in the workflow of the public feed
// repository (github.com/KNT048/vedette-feed), never on a box:
//
//	vedette-feed aggregate --submissions DIR --out feed/research.json --summary summary.md
//
// It reads every submission file under DIR (untrusted: keys matched exactly, unknown fields refused, size caps, every item through
// communityfeed's Item.Validate), reads each cited page once with the box's own guarded page reader and checks each quote with the
// box's own quote check, groups the items that state the same fact and counts the distinct boxes that sent it, accepts what the
// rules allow (affected or fixed: a checked quote; not affected: two boxes that agree, or a checked quote on the vendor's own
// domain), holds back opposite verdicts on one release line, and merges the result into the reviewed feed at --out. The feed file
// is rewritten only when its items change, sorted and with a newer version. The summary at --summary is Markdown for the person
// who reviews the change.
//
// Bad files, bad items and pages that cannot be read are listed in the summary and never stop the run; it fails only when the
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

	"github.com/knt048/vedette/modules/ai"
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

var errUsage = errors.New("usage: vedette-feed aggregate --submissions DIR --out FILE --summary FILE")

func newAggregator() *aggregator {
	reader := ai.NewPageReader(ai.PageNetwork{})
	return &aggregator{read: reader.Read, now: time.Now, hostGap: time.Second, recordGap: 250 * time.Millisecond, workers: 4}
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
	maxTime := fs.Duration("max-time", 40*time.Minute, "time for every fetch of the run; pages not read by then are tried on the next run")
	if err := fs.Parse(args[1:]); err != nil {
		return errUsage
	}
	if *subs == "" || *out == "" || *summary == "" || fs.NArg() > 0 || *maxTime <= 0 {
		return errUsage
	}
	a.maxTime = *maxTime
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
	_, _ = fmt.Fprintf(stdout, "vedette-feed: %d files, %d valid items, %d rejected; %d new, %d changed, %d held, %d conflicts; version %s\n",
		rep.subs.files, len(rep.subs.items), len(rep.subs.rejected), len(rep.added), len(rep.updated), len(rep.held), len(rep.conflicts),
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
