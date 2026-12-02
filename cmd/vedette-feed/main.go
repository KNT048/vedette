// Command vedette-feed builds the shared research feed from what Vedette boxes submit. It runs in the workflow of the public feed
// repository (github.com/KNT048/vedette-feed), never on a box:
//
//	vedette-feed aggregate --submissions DIR [--maintainer DIR] [--community DIR] --out feed/research.json [--questions feed/questions.json]
//	    [--unresolved unresolved] --summary summary.md
//	vedette-feed check-community --community DIR [--feed feed/research.json] [--summary summary.md]
//
// It reads every submission file under DIR (untrusted: keys matched exactly, unknown fields refused, size caps, every item through
// communityfeed's Item.Validate), reads each cited page once with the box's own guarded page reader and checks each quote with the
// box's own quote check, groups the items that state the same fact and counts the distinct boxes that sent it, accepts what the
// rules allow (affected or fixed: a checked quote; not affected: two boxes that agree, or a checked quote on the vendor's own
// domain as the CVE Program's CNA list gives it, read once a run as a box reads it), holds back opposite verdicts on one release line, and merges the result into the reviewed feed at --out. The feed file
// is rewritten only when its items change, sorted and with a newer version. The summary at --summary is Markdown for the person
// who reviews the change.
//
// Files under --maintainer are the feed maintainer's own submissions: the only place an item whose quote a person read on the page
// is accepted (and every item there is accepted as the maintainer's), and the only place a published item is withdrawn (a file of
// WithdrawalSchema: the item leaves the feed and boxes that send it again are held back). The questions boxes could not settle are grouped into
// --questions, most needed first, for the maintainer to research (QuestionsFile); it is rewritten on every run. --unresolved writes
// the same questions as a public directory of unresolved CVEs, a page per CVE with the template of its answer (writeUnresolved),
// also on every run.
//
// Files under --community are answers anyone proposes with a pull request (CommunitySchema): untrusted like the relay's
// submissions, never like the maintainer's. The summary lists what the run did with each. check-community runs the same reading on
// the community files alone, against the feed at --feed, and fails when a file or item is refused or its quote is not found on its
// page: the check of a pull request that adds one.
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
	"strings"
	"syscall"
	"time"
	"unicode"

	"github.com/knt048/vedette/cmd/vedette-feed/evidence"
	"github.com/knt048/vedette/core/communityfeed"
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

var errUsage = errors.New("usage: vedette-feed aggregate --submissions DIR [--maintainer DIR] [--community DIR] --out FILE [--questions FILE] " +
	"[--unresolved DIR] --summary FILE\n       vedette-feed check-community --community DIR [--feed FILE] [--summary FILE]")

func newAggregator() *aggregator {
	return &aggregator{read: evidence.NewReader(), kev: fetchKEV, cnas: fetchCNAs, now: time.Now, hostGap: time.Second, recordGap: 250 * time.Millisecond, workers: 4}
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer, a *aggregator) error {
	if len(args) > 0 && args[0] == "check-community" {
		return checkCommunity(ctx, args[1:], stdout, stderr, a)
	}
	if len(args) == 0 || args[0] != "aggregate" {
		return errUsage
	}
	fs := flag.NewFlagSet("aggregate", flag.ContinueOnError)
	fs.SetOutput(stderr)
	subs := fs.String("submissions", "", "the directory of submission files (the submissions branch's submissions/)")
	out := fs.String("out", "", "the feed file to read and update (feed/research.json)")
	summary := fs.String("summary", "", "where to write the Markdown summary for the reviewer")
	maintainer := fs.String("maintainer", "", "the directory of the maintainer's own submission files (the submissions branch's maintainer/)")
	questions := fs.String("questions", "", "where to write the open questions (feed/questions.json); not written when empty")
	community := fs.String("community", "", "the directory of community files (main's community/); none read when empty")
	unresolved := fs.String("unresolved", "", "the directory of unresolved CVEs to write (unresolved/); not written when empty")
	maxTime := fs.Duration("max-time", 40*time.Minute, "time for every fetch of the run; pages not read by then are tried on the next run")
	if err := fs.Parse(args[1:]); err != nil {
		return errUsage
	}
	if *subs == "" || *out == "" || *summary == "" || fs.NArg() > 0 || *maxTime <= 0 {
		return errUsage
	}
	a.maxTime, a.maintainer, a.community = *maxTime, *maintainer, *community
	rep, feed, err := a.aggregate(ctx, *subs, *out)
	if err != nil {
		return err
	}
	if feed != nil {
		if err := writeFile(*out, feed); err != nil {
			return err
		}
	}
	if *questions != "" {
		data, err := encodeQuestions(rep.questions.file)
		if err != nil {
			return err
		}
		if err := writeFile(*questions, data); err != nil {
			return err
		}
	}
	if *unresolved != "" {
		if err := writeUnresolved(*unresolved, rep.questions); err != nil {
			return err
		}
	}
	if err := writeFile(*summary, []byte(summaryMarkdown(rep))); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(stdout, "vedette-feed: %d files, %d valid items, %d rejected; %d new, %d changed, %d withdrawn, %d held, %d conflicts; version %s; %d open questions; %d community results\n",
		rep.subs.files, len(rep.subs.items), len(rep.subs.rejected), len(rep.added), len(rep.updated), len(rep.withdrawn), len(rep.held), len(rep.conflicts),
		orNone(rep.newVersion), len(rep.questions.file.Questions), len(rep.community))
	return nil
}

// errCommunity is check-community's failure: a community file or item that must change before it can be accepted.
var errCommunity = errors.New("community files need changes (see above)")

// checkCommunity reads the community files at --community as a run does, against the feed at --feed (none: an empty feed), with
// no submissions; it prints each result, writes the summary at --summary when given, and fails when a file or item is broken.
func checkCommunity(ctx context.Context, args []string, stdout, stderr io.Writer, a *aggregator) error {
	fs := flag.NewFlagSet("check-community", flag.ContinueOnError)
	fs.SetOutput(stderr)
	community := fs.String("community", "", "the directory of community files")
	feed := fs.String("feed", "", "the reviewed feed to check against (feed/research.json)")
	summary := fs.String("summary", "", "where to write the Markdown summary")
	maxTime := fs.Duration("max-time", 20*time.Minute, "time for every fetch of the check")
	if err := fs.Parse(args); err != nil {
		return errUsage
	}
	if *community == "" || fs.NArg() > 0 || *maxTime <= 0 {
		return errUsage
	}
	if _, err := os.Stat(*community); err != nil {
		return fmt.Errorf("the community directory: %w", err)
	}
	a.maxTime, a.maintainer, a.community, a.kev = *maxTime, "", *community, nil
	rep, _, err := a.aggregate(ctx, "", *feed)
	if err != nil {
		return err
	}
	if *summary != "" {
		if err := writeFile(*summary, []byte(summaryMarkdown(rep))); err != nil {
			return err
		}
	}
	broken := 0
	for _, r := range rep.community {
		where := r.file
		if r.index >= 0 {
			where = fmt.Sprintf("%s, item %d", r.file, r.index)
		}
		_, _ = fmt.Fprintf(stdout, "%s: %s\n", plainLine(where), plainLine(r.result))
		if r.broken {
			broken++
		}
	}
	_, _ = fmt.Fprintf(stdout, "vedette-feed: %d community files, %d results, %d need changes\n", rep.subs.files, len(rep.community), broken)
	if broken > 0 {
		return errCommunity
	}
	return nil
}

// plainLine is text from a community file or a page as one printable line, at most 300 characters.
func plainLine(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return ' '
	}, s)
	return communityfeed.Clip(s, 300)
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
