package feeds

import (
	"context"
	"errors"
	"net/http"
	"slices"

	"github.com/knt048/vedette/core/openjdkfacts"
	"github.com/knt048/vedette/core/productid"
	"github.com/knt048/vedette/core/versionscheme"
)

// The OpenJDK Vulnerability Group's advisories (openjdk-advisories). Each advisory names, per release train, the newest affected
// release ("The affected versions are 27, 25.0.4.1, 21.0.12.1, 17.0.20.1, 11.0.32.1, 8u504, and earlier") and per CVE the trains it
// affects. They speak for the builds of OpenJDK's source (Temurin, Zulu, Microsoft's, Red Hat's, …), where Oracle's CSAF speaks for
// Oracle's own builds only. A box never reads openjdk.org: the project reads the advisories it saves by hand into a facts file
// (core/openjdkfacts, written by cmd/vedette-feed) and publishes it signed with the release key in the GitHub releases of the feed
// repository, next to the research feed. A box downloads the file and its signature only while a device runs the product, checks the
// signature with the release keys pinned in its build before it reads the file as anything but bytes, refuses a version older than
// the one it applied, and states per CVE one row per train the advisory names: affected up to the train's release, or not affected.

const (
	openjdkFeedID = "openjdk-advisories"

	// DecoderOpenJDK is the decoder of the OpenJDK advisories' facts (buildOpenJDKLines).
	DecoderOpenJDK Decoder = "openjdk-advisories"

	// openjdkURL is the facts file of the latest release of the feed repository; its signature is openjdkURL + ".minisig".
	openjdkURL    = "https://github.com/KNT048/vedette-feed/releases/latest/download/" + openjdkfacts.File
	openjdkNotice = "Facts from the OpenJDK Vulnerability Group's advisories (openjdk.org), read by the Vedette project from pages it saves by hand " +
		"and published signed in its feed releases on GitHub; the box never reads openjdk.org. Facts only: CVE ids, release trains and the newest " +
		"affected release of each; no text is kept."

	// openjdkSigMax bounds the signature file (a minisign signature is about 300 bytes).
	openjdkSigMax = 4 << 10

	// openjdkUnpublished is the Feeds page note of a pull that found no facts in the latest feed release before any were applied.
	openjdkUnpublished = "The Vedette project has not published the OpenJDK advisory facts yet; Vedette checks again at the next pull."
)

// deviceLineFeeds are the line sources fetched only while a device runs (yes or maybe) a product they are read for (osvNeeds): when
// none does nothing is fetched, the rows stay, and the Feeds page and the readiness panel say they are not needed (lineIdleNote).
var deviceLineFeeds = map[string]bool{osvGoFeedID: true, openjdkFeedID: true, bulletinsFeedID: true, announcementsFeedID: true, officeFeedID: true}

// buildOpenJDKLines pulls the OpenJDK facts while a device runs a product the source speaks for: the file and its signature (each read
// whole under its cap, GitHub's release download redirecting to its asset host), the signature checked with the release keys
// (Deps.VerifyRelease) over the file's statement (openjdkfacts.Statement) before the file is parsed, the file read whole or refused
// (openjdkfacts.Parse), and a version older than the one applied (feeds_source.catalog_version) refused. Any failure fails the pull:
// the stored statements stay and the Feeds page shows why.
func (s *Service) buildOpenJDKLines(ctx context.Context, src sourceRow, p pullPlan) (pullPlan, error) {
	cat, err := lineCat()
	if err != nil {
		return p, err
	}
	need := s.osvNeeds(ctx, cat.keys[src.ID])
	s.setDistroIdle(src.ID, !need)
	if !need {
		return p, errDistroNoDevice
	}
	data, sig, published, err := s.signedFacts(ctx, src, openjdkfacts.MaxBytes, "OpenJDK facts")
	if err != nil {
		return p, err
	}
	if !published {
		p.out = outcome{OK: true, Note: openjdkUnpublished}
		return p, nil
	}
	stmts, st, version, err := openjdkRead(data, sig, s.VerifyRelease, orEmpty(src.CatalogVersion), src.ID)
	if err != nil {
		return p, err
	}
	p.lines, p.hasLines = stmts, true
	p.factsHash = factsHash(data, sig) // what the hold judges: the file as published, not this build's reading of it (guard.go)
	p.out = outcome{OK: true, Bytes: len(data) + len(sig), CatalogVersion: version}
	p.out.fill(st, len(stmts))
	return p, nil
}

// signedFacts downloads a facts file of the project's feed releases and its signature for source src (what names the file in the
// Feeds page's sentences: "OpenJDK facts"): each read whole under its cap (the file's maxBytes, a signature's openjdkSigMax), GitHub's
// release download redirecting to its asset host. published is false, with no error, when no release carries the file yet and none
// was ever applied here: nothing is wrong and nothing changes (once a version was applied, a release without the file is a fault).
// A build without release keys, a missing or oversized signature and a failed download are errors: the stored statements stay.
func (s *Service) signedFacts(ctx context.Context, src sourceRow, maxBytes int64, what string) (data, sig []byte, published bool, err error) {
	if s.VerifyRelease == nil {
		return nil, nil, false, fail(ErrBadConfig, "This build has no release keys to check the %s with, so they were not read; the stored statements were kept.", what)
	}
	ctx, cancel := context.WithTimeout(ctx, DefaultFetchTimeout)
	defer cancel()
	resp, err := s.Fetcher.Fetch(ctx, Request{URL: src.URL, MaxBytes: maxBytes, RedirectHosts: recordHosts})
	var se *StatusError
	if errors.As(err, &se) && (se.Code == http.StatusNotFound || se.Code == http.StatusGone) && orEmpty(src.CatalogVersion) == "" {
		return nil, nil, false, nil
	}
	if err != nil {
		return nil, nil, false, err
	}
	sigResp, err := s.Fetcher.Fetch(ctx, Request{URL: src.URL + ".minisig", MaxBytes: openjdkSigMax, RedirectHosts: recordHosts})
	switch {
	case errors.As(err, &se) && (se.Code == http.StatusNotFound || se.Code == http.StatusGone):
		return nil, nil, false, fail(ErrBadSample, "The %s have no signature, so they were refused; the stored statements were kept.", what)
	case errors.Is(err, ErrTooLarge):
		return nil, nil, false, fail(ErrBadSample, "The %s' signature is larger than a signature, so they were refused; the stored statements were kept.", what)
	case err != nil:
		return nil, nil, false, err
	}
	return resp.Body, sigResp.Body, true, nil
}

// openjdkRead reads a downloaded facts file and its signature for source id: the signature checked with verify over the file's
// statement before the file is parsed, the file read whole (openjdkfacts.Parse), a version older than applied refused, then the line
// statements of every product the source speaks for. version is the file's.
func openjdkRead(data, sig []byte, verify func(msg, sig []byte) error, applied, id string) (stmts []lineStatement, st Stats, version string, err error) {
	cat, err := lineCat()
	if err != nil {
		return nil, Stats{}, "", err
	}
	stmt, err := openjdkfacts.Statement(openjdkfacts.VersionOf(data), data)
	if err != nil {
		return nil, Stats{}, "", fail(ErrBadSample, "The OpenJDK facts have no valid version, so they were refused; the stored statements were kept.")
	}
	if err := verify(stmt, sig); err != nil {
		return nil, Stats{}, "", fail(ErrBadSample, "The OpenJDK facts' signature does not verify with the release keys, so they were refused; the stored statements were kept.")
	}
	f, err := openjdkfacts.Parse(data)
	if err != nil {
		return nil, Stats{}, "", fail(ErrBadSample, "The signed OpenJDK facts are not well formed, so they were refused; the stored statements were kept.")
	}
	if openjdkfacts.NewerVersion(applied, f.Version) {
		return nil, Stats{}, "", fail(ErrBadSample, "The OpenJDK facts offered (%s) are older than the ones already applied (%s), so they were refused.", f.Version, applied)
	}
	tl := newTally()
	for _, key := range cat.keys[id] {
		stmts = append(stmts, openjdkStatements(f, key, cat.sources[id].OnlyBuilds, tl)...)
	}
	st = tl.stats()
	if err := accepted(st); err != nil {
		return nil, Stats{}, "", err
	}
	return stmts, st, f.Version, nil
}

// openjdkStatements is the line statements of the facts for catalogue product key: per CVE one statement, dated by its advisory and
// linking it, limited to the builds only (line-sources.json only_builds: OpenJDK's word is not Oracle's on Oracle's own builds), with
// one explicit row per train the advisory names: affected up to the train's release (read through the product's version_map, "8u512"
// = 1.8.0_512), or not affected. A train whose release the product's scheme does not read, or reads as another release line, gives no
// row (counted): a train the advisory does not name is not stated.
func openjdkStatements(f openjdkfacts.Facts, key string, only []string, tl *tally) []lineStatement {
	p, ok := productid.ByKey(key)
	if !ok {
		return nil
	}
	sc, hasScheme := versionscheme.Lookup(p.Scheme)
	hasScheme = hasScheme && p.Scheme != ""
	var out []lineStatement
	row := 0
	for _, a := range f.Advisories {
		last := map[string]string{} // train -> its newest affected release, canonical
		for _, train := range a.SortedTrains() {
			rel := p.Canonical(a.Trains[train])
			readable := true
			if hasScheme {
				_, readable = sc.Parse(rel)
			}
			if !readable || p.Line(rel) != train {
				tl.reject(row, "advisory %s: the release %s of train %s is not a release of that line", a.Date, a.Trains[train], train)
				continue
			}
			last[train] = rel
		}
		for _, c := range a.CVEs {
			row++
			st := lineStatement{CVE: c.CVE, Product: key, Ref: openjdkfacts.Ref(a.Date), StatedAt: a.Date, OnlyBuilds: slices.Clone(only)}
			for _, train := range a.SortedTrains() {
				rel, ok := last[train]
				switch {
				case !ok:
				case slices.Contains(c.Affected, train):
					st.Rows = append(st.Rows, lineRow{Line: train, Status: "affected", LastAffected: rel, Explicit: true})
				default:
					st.Rows = append(st.Rows, lineRow{Line: train, Status: "unaffected", Explicit: true})
				}
			}
			if len(st.Rows) == 0 {
				continue
			}
			tl.Accepted++
			out = append(out, st)
		}
	}
	return out
}

// lineIdleNote is the Feeds page line of a line source fetched only while a device runs a product it is read for (deviceLineFeeds),
// when no device does; "" when it is pulled.
func (s *Service) lineIdleNote(id string) string {
	s.idleMu.Lock()
	idle := s.distroIdle[id]
	s.idleMu.Unlock()
	if !idle || !deviceLineFeeds[id] {
		return ""
	}
	names := "the products it is read for"
	if cat, err := lineCat(); err == nil && osvProducts(cat.keys[id]) != "" {
		names = osvProducts(cat.keys[id])
	}
	return "Not updated: no device runs " + names + " now. Vedette fetches it on the next check after a device reports one."
}
