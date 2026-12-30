package main

// The names step: which product of the public CVE data a program is, for the names no box's own code ties to one, read once by a
// model and shared as hashes (core/namemap, names.json).
//
//	vedette-feed names --state DIR --winget FILE (--pack DIR --kev FILE | --catalogue-db FILE) --out DIR
//	    [--base DIR] [--submissions DIR] [--identity-dir DIR] [--identity-maintainer DIR] [--summary FILE] [--cap-usd X] [--max N]
//	    [--deadline D] [--accept-bounds]
//	vedette-feed names-key
//
// The names come from a public package index (winget's source index or its index.db; its package names are those of
// github.com/microsoft/winget-pkgs, MIT). Each is read as a box reads an agent's program; one the box's own names already reach
// (findings.NameCatalogue.Reached) or no catalogue product is like costs nothing. The others are asked about with the candidates a box
// would offer its own AI, and the box's check of the choice is applied to the answer.
//
// The ledger (namemap.LedgerFile, released beside names.json) keeps every answer, "none" and a refusal too: a name is asked once,
// and again only when the product it was given left the catalogue or a product really like it appeared that was not among those it
// was shown. It is read from --base (the verified files of the latest release) and from --state, which also keeps the answers of a
// run that published nothing, and every answer is appended to --state as it arrives.
//
// The new file takes the version after the base's. A run that changes neither a name nor the ledger writes no file, so no release is
// made for nothing; one that would take away an abnormal share of the base's names keeps them (--accept-bounds after a look).
//
// With --submissions the names boxes send because only they know them are placed too (communityfeed.SealNames): each file is opened
// with the run's private key (NAMES_PRIVATE_KEY, the workflow's secret; names-key prints a new pair). Such a name stands nowhere: the
// ledger knows it only by a keyed hash, and only a placed one is published, as the salted hash every name is.
//
// With --identity-dir the answers that pass the identity feed's own rule (every word a public product's) are also written there as
// submissions of the project, so the aggregate step checks and publishes them in identity.json, which released boxes read.

import (
	"archive/zip"
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	iofs "io/fs"
	"log/slog"
	"maps"
	"math"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/ulikunitz/xz"

	"github.com/knt048/vedette/core/communityfeed"
	"github.com/knt048/vedette/core/cvereadings"
	"github.com/knt048/vedette/core/namemap"
	"github.com/knt048/vedette/core/store"
	agentintake "github.com/knt048/vedette/modules/agent-intake"
	"github.com/knt048/vedette/modules/ai/provider"
	"github.com/knt048/vedette/modules/feeds"
	"github.com/knt048/vedette/modules/findings"
	"github.com/knt048/vedette/modules/inventory"
)

const (
	namesKeyEnv     = "ANTHROPIC_API_KEY"
	namesPrivateEnv = "NAMES_PRIVATE_KEY"
	// namesContributor is the contributor id the project's own answers are submitted to the identity feed under.
	namesContributor = "c-vedetteprojectnamesaaa"
	// namesMaxCapUSD is the most a run may spend, whatever --cap-usd says.
	namesMaxCapUSD = 2.0
	namesAtOnce    = 8
	// bounds of the files read
	namesMaxIndex   = 512 << 20
	namesMaxLedger  = 512 << 20
	namesJournal    = "names-ledger.journal.jsonl" // the answers of a run under way, in --state
	namesReportFile = "names.md"                   // the run's summary, beside the file it writes
	// A run may lose namesMaxLost names or namesMaxLostShare percent of the base's, whichever is more.
	namesMaxLost      = 50
	namesMaxLostShare = 5
	namesNotice       = "Program names placed by the Vedette project with an AI model; each name is published as a salted hash only. The products are named as " +
		"NVD and the CVE Program name them (CVE is a registered trademark of The MITRE Corporation). Package names: microsoft/winget-pkgs, " +
		"Copyright (c) Microsoft Corporation, MIT License."
)

// nameEntry is one line of the ledger: a name asked about and what was answered. It holds no name: only hashes, and the words of
// the answers whose every word is a public product's (Words, the identity feed's rule). The ledger is public, so of a name a box
// sent it holds neither hash nor word (Hashes, Words) until the answer is published: only the keyed Key.
type nameEntry struct {
	Key string `json:"h"`
	Src string `json:"src"`           // "index": a public package index; "box": a name a box sent
	Ref string `json:"ref,omitempty"` // the public package's id
	// Hashes are the hashes the answer is published under, when it names a product.
	Hashes  []string                   `json:"hashes,omitempty"`
	Shown   []string                   `json:"shown"`            // the candidates offered (short hashes of their keys)
	Answer  string                     `json:"answer,omitempty"` // "product", "none", "unsure", "" (refused or cut off)
	Product *communityfeed.IdentityKey `json:"product,omitempty"`
	Fit     string                     `json:"fit,omitempty"`
	// Checked is the second question's answer about a chosen product ("same", "part", "no"), "" while it waits for one: only a
	// checked choice is published.
	Checked string   `json:"checked,omitempty"`
	Words   []string `json:"words,omitempty"` // publisher and name, only when they are public words
	Model   string   `json:"m"`
	Rev     string   `json:"rev"`
	Day     string   `json:"day"`
}

// nameAsk is one name of this run's sources.
type nameAsk struct {
	key, src, ref           string
	publisher, name         string // as the model is told them
	cleanPublisher, cleaned string // findings.IdentityKey
	hashes                  []string
	cands                   []findings.NameCandidate
	line                    findings.Software // the program as a box reads it
	publishers              []string          // the package index's spellings of the maker
	secret                  []byte            // of a name a box sent: the ledger's hashes are keyed with it
	file                    int               // of a name a box sent: which submission first held it, the oldest 0
	exploited, mostCVEs     int
}

// namesCounts is what a run did.
type namesCounts struct {
	Bound                                                                                                                      string
	Unchanged                                                                                                                  bool
	Sent, Unreadable                                                                                                           int
	shapes                                                                                                                     map[string]int
	Packages, Reached, NoCandidate, Known, Asked, Product, Family, None, Unsure, Refused, Unchecked, Left, Published, Identity int
	Stopped, Key                                                                                                               string
}

func shortKey(k communityfeed.IdentityKey) string {
	sum := sha256.Sum256([]byte(k.Kind + "\x00" + k.Vendor + "\x00" + k.Product))
	return hex.EncodeToString(sum[:6])
}

// keyed is s under the run's secret: what the public ledger holds of a name a box sent, and of the candidates it was shown (which
// would otherwise tell what the name is like).
func keyed(secret []byte, s string) string {
	m := hmac.New(sha256.New, secret)
	m.Write([]byte(s))
	return hex.EncodeToString(m.Sum(nil))
}

// mark is how a candidate the name was shown stands in the ledger.
func (a *nameAsk) mark(k communityfeed.IdentityKey) string {
	if a.secret != nil {
		return keyed(a.secret, a.key+"\x00"+shortKey(k))[:12]
	}
	return shortKey(k)
}

// indexPackage is one package of the index.
type indexPackage struct {
	id, name, version string
	publishers, names []string // the index's normalised spellings
}

// readIndex reads the packages of a winget source index: its index.db, or the source package (a zip) that holds it.
func readIndex(ctx context.Context, path, tmp string) ([]indexPackage, error) {
	if z, err := zip.OpenReader(path); err == nil {
		defer func() { _ = z.Close() }()
		f, err := z.Open("Public/index.db")
		if err != nil {
			return nil, errors.New("names: the source package holds no index")
		}
		defer func() { _ = f.Close() }()
		out, err := os.Create(filepath.Join(tmp, "index.db")) //nolint:gosec // G304: the run's own temporary directory
		if err != nil {
			return nil, err
		}
		n, err := io.Copy(out, io.LimitReader(f, namesMaxIndex+1))
		if err = errors.Join(err, out.Close()); err != nil {
			return nil, err
		}
		if n > namesMaxIndex {
			return nil, errors.New("names: the index is too large")
		}
		path = out.Name()
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite", (&url.URL{Scheme: "file", Path: abs, RawQuery: "mode=ro"}).String())
	if err != nil {
		return nil, err
	}
	defer func() { _ = db.Close() }()
	rows, err := db.QueryContext(ctx, `SELECT p.id, p.name, p.latest_version,
		ifnull((SELECT group_concat(norm_publisher, char(10)) FROM norm_publishers2 WHERE package = p.rowid), ''),
		ifnull((SELECT group_concat(norm_name, char(10)) FROM norm_names2 WHERE package = p.rowid), '')
		FROM packages p ORDER BY p.id`)
	if err != nil {
		return nil, fmt.Errorf("names: the index does not read: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []indexPackage
	for rows.Next() {
		var p indexPackage
		var pubs, names string
		if err := rows.Scan(&p.id, &p.name, &p.version, &pubs, &names); err != nil {
			return nil, fmt.Errorf("names: the index does not read: %w", err)
		}
		p.publishers, p.names = strings.Fields(pubs), strings.Split(names, "\n")
		out = append(out, p)
	}
	return out, rows.Err()
}

// boxLine is a program of this publisher and name as a box's match reads it from an agent's list.
func boxLine(publisher, name, version string) findings.Software {
	vendor, product, release, kev := agentintake.ProgramNames(name, publisher, version)
	keys := inventory.AgentKeys(inventory.SoftwareItem{Display: name, Vendor: vendor, Product: product, Version: release, KevKeys: kev})
	return findings.Software{Display: name, Vendor: vendor, Product: product, Version: release, Source: "agent", KevKeys: keys}
}

// indexNames reads the index's packages as a box would. asks are those no box's own names reach and a catalogue product is like, one
// per cleaned name; spelled is every package by its id, asked or not: what an answer given before is checked and published with.
func indexNames(ctx context.Context, pkgs []indexPackage, cat *findings.NameCatalogue, n *namesCounts) (asks []*nameAsk, spelled map[string]*nameAsk, err error) {
	byKey := map[string]*nameAsk{}
	spelled = map[string]*nameAsk{}
	for _, p := range pkgs {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		n.Packages++
		maker, _, _ := strings.Cut(p.id, ".")
		publishers := append([]string{maker}, p.publishers...)
		lines := []findings.Software{boxLine(maker, p.name, p.version)}
		if len(p.publishers) > 0 {
			lines = append(lines, boxLine(p.publishers[0], p.name, p.version))
		}
		unreached := slices.IndexFunc(lines, func(s findings.Software) bool { return !cat.Reached(s) })
		line := lines[max(unreached, 0)]
		pub, name, ok := findings.IdentityKey(line)
		key := ""
		if ok {
			key = namemap.Hash(pub, name)
		}
		if key == "" {
			n.NoCandidate++
			continue
		}
		info := &nameAsk{key: key, src: "index", ref: p.id, publisher: maker, name: p.name, cleanPublisher: pub, cleaned: name, hashes: []string{key},
			line: line, publishers: publishers}
		for _, v := range publishers {
			for _, w := range append([]string{p.name}, p.names...) {
				if vp, vn, ok := findings.IdentityKey(boxLine(v, w, p.version)); ok {
					if h := namemap.Hash(vp, vn); h != "" && !slices.Contains(info.hashes, h) {
						info.hashes = append(info.hashes, h)
					}
				}
			}
		}
		spelled[p.id] = info
		if unreached < 0 {
			n.Reached++
			continue
		}
		if a := byKey[key]; a != nil { // another package of the same name: its spellings are the name's too
			for _, h := range info.hashes {
				if !slices.Contains(a.hashes, h) {
					a.hashes = append(a.hashes, h)
				}
			}
			continue
		}
		info.cands = cat.Candidates(pub, name)
		if len(info.cands) == 0 {
			n.NoCandidate++
			continue
		}
		for _, c := range info.cands {
			info.exploited, info.mostCVEs = max(info.exploited, min(c.Exploited, 1)), max(info.mostCVEs, c.CVEs)
		}
		byKey[key] = info
		asks = append(asks, info)
	}
	return asks, spelled, nil
}

// makers are the words that may show who made a's program.
func (a *nameAsk) makers() string {
	return strings.Join(append([]string{a.publisher, a.cleanPublisher}, a.publishers...), " ")
}

// dueName says a name is to be asked: never asked, asked by an older question with no product to show for it, given a product the
// catalogue no longer offers it, or without a product while one really like it appeared that was not among those it was shown.
func dueName(a *nameAsk, e *nameEntry) bool {
	if e == nil {
		return true
	}
	if e.Product != nil {
		return !slices.ContainsFunc(a.cands, func(c findings.NameCandidate) bool { return c.Key == *e.Product })
	}
	if e.Rev != namesRevision {
		return true
	}
	return slices.ContainsFunc(a.cands, func(c findings.NameCandidate) bool {
		return !slices.Contains(e.Shown, a.mark(c.Key)) && findings.NameCovered(c.Key.Vendor, c.Key.Product, a.makers(), a.cleaned)
	})
}

// namesBoxShare: of --max, one part in namesBoxShare goes to names boxes sent ahead of the index. They come first because boxes
// run them, and no further because anyone can post a list.
const namesBoxShare = 3

// askingOrder is the order due names are asked in: the box names' share, the index (the exploited and the most CVEs first), then
// the box names left (every one when most is 0). Box names are taken one from each submission in turn, by turns from the newest day
// on and from the oldest day on: a new honest name does not wait behind one flood, and a waiting one is reached whatever is posted
// after it. Nothing a sender chooses in a name moves it forward.
func askingOrder(due []*nameAsk, most int) []*nameAsk {
	var box, index []*nameAsk
	files := map[int][]*nameAsk{}
	for _, a := range due {
		if a.src == "box" {
			files[a.file] = append(files[a.file], a)
		} else {
			index = append(index, a)
		}
	}
	slices.SortStableFunc(index, func(a, b *nameAsk) int {
		return cmp.Or(cmp.Compare(b.exploited, a.exploited), cmp.Compare(b.mostCVEs, a.mostCVEs), strings.Compare(a.ref, b.ref))
	})
	oldest := slices.Sorted(maps.Keys(files))
	newest := slices.Clone(oldest)
	slices.Reverse(newest)
	inTurn := func(order []int) (out []*nameAsk) {
		for round, more := 0, true; more; round++ {
			more = false
			for _, f := range order {
				if round < len(files[f]) {
					out, more = append(out, files[f][round]), true
				}
			}
		}
		return out
	}
	byNew, byOld := inTurn(newest), inTurn(oldest)
	taken := map[*nameAsk]bool{}
	for i := range byNew {
		for _, a := range []*nameAsk{byNew[i], byOld[i]} {
			if !taken[a] {
				taken[a], box = true, append(box, a)
			}
		}
	}
	share := len(box)
	if most > 0 {
		share = min(share, max(1, most/namesBoxShare))
	}
	return slices.Concat(box[:share], index, box[share:])
}

// entryOf is the ledger's line of an answer about a (ok false: the model gave none for it), after the box's own check: a product only
// when it was offered and shares a word with the program's name.
func entryOf(a *nameAsk, c namesChoice, answered bool, day string) *nameEntry {
	e := &nameEntry{Key: a.key, Src: a.src, Ref: a.ref, Model: communityfeed.ModelFamily(namesModel), Rev: namesRevision, Day: day}
	for _, x := range a.cands {
		e.Shown = append(e.Shown, a.mark(x.Key))
	}
	if !answered {
		return e
	}
	e.Answer = findings.ChoiceUnsure
	if c.Choice == findings.ChoiceNone {
		e.Answer = findings.ChoiceNone
	}
	for i, x := range a.cands {
		if c.Choice != candidateID(i) || !findings.NameShares(x.Key.Product, a.cleaned) {
			continue
		}
		k := x.Key
		e.Answer, e.Product, e.Fit = findings.ChoiceProduct, &k, namemap.FitFamily
		if c.Match == namemap.FitExact {
			e.Fit = namemap.FitExact
		}
		if a.src == "box" {
			continue // written when the second question has let it be published (checkNames)
		}
		e.Hashes = a.hashes
		if communityfeed.PublicIdentity(a.cleanPublisher, a.cleaned, k) {
			e.Words = []string{a.cleanPublisher, a.cleaned}
		}
	}
	return e
}

func candidateID(i int) string { return fmt.Sprintf("c%d", i+1) }

// readLedger reads the ledgers of paths in order (xz by their suffix; "" or missing: none). Of two lines of one name the later
// day's stands, and of one day the one that was checked.
func readLedger(paths ...string) (map[string]*nameEntry, error) {
	out := map[string]*nameEntry{}
	read := func(r io.Reader) error {
		sc := bufio.NewScanner(io.LimitReader(r, namesMaxLedger))
		sc.Buffer(nil, 1<<20)
		for sc.Scan() {
			e := &nameEntry{}
			if json.Unmarshal(sc.Bytes(), e) != nil || e.Key == "" {
				continue // a line cut by a stop: that name is asked again
			}
			if old := out[e.Key]; old == nil || e.Day > old.Day || e.Day == old.Day && (e.Checked != "" || old.Checked == "") {
				out[e.Key] = e
			}
		}
		return sc.Err()
	}
	for _, p := range paths {
		if p == "" {
			continue
		}
		f, err := os.Open(p) //nolint:gosec // G304: the run's own files
		if errors.Is(err, iofs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		var r io.Reader = f
		if strings.HasSuffix(p, ".xz") {
			if r, err = xz.NewReader(bufio.NewReader(f)); err != nil {
				_ = f.Close()
				return nil, fmt.Errorf("names: the ledger does not read: %w", err)
			}
		}
		err = read(r)
		_ = f.Close()
		if err != nil {
			return nil, fmt.Errorf("names: the ledger does not read: %w", err)
		}
	}
	return out, nil
}

func encodeLedger(entries map[string]*nameEntry) ([]byte, error) {
	var b bytes.Buffer
	w, err := xz.NewWriter(&b)
	if err != nil {
		return nil, err
	}
	enc := json.NewEncoder(w)
	for _, k := range slices.Sorted(maps.Keys(entries)) {
		if err := enc.Encode(entries[k]); err != nil {
			return nil, err
		}
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// inBatches runs call over items a few at a time and some calls at once. It stops at the cap, at the deadline and after failures in a
// row; keep is run for one batch at a time.
func inBatches[T any](ctx context.Context, items []T, n *namesCounts, call func([]T) (keep func() error, err error)) error {
	var mu sync.Mutex
	var wg sync.WaitGroup
	var fail error
	streak := 0
	slots := make(chan struct{}, namesAtOnce)
	stop := func() bool {
		mu.Lock()
		defer mu.Unlock()
		return n.Stopped != "" || fail != nil || ctx.Err() != nil
	}
	for batch := range slices.Chunk(items, namesBatch) {
		slots <- struct{}{}
		if stop() {
			<-slots
			break
		}
		wg.Add(1)
		go func() {
			defer func() { <-slots; wg.Done() }()
			keep, err := call(batch)
			mu.Lock()
			defer mu.Unlock()
			switch {
			case errors.Is(err, errNamesCap):
				n.Stopped = err.Error()
			case err != nil:
				if streak++; streak >= namesFailStreak {
					n.Stopped = err.Error()
				}
			default:
				streak = 0
				if err := keep(); err != nil {
					fail = fmt.Errorf("names: writing the ledger: %w", err)
				}
			}
		}()
	}
	wg.Wait()
	return fail
}

// keepEntry puts an answer in the ledger and writes it to the journal at once: what was paid for survives a stop.
func keepEntry(ledger map[string]*nameEntry, journal io.Writer, e *nameEntry) error {
	ledger[e.Key] = e
	line, err := json.Marshal(e)
	if err == nil {
		_, err = journal.Write(append(line, '\n'))
	}
	return err
}

// askNames asks which candidate each due name is.
func askNames(ctx context.Context, caller *namesCaller, due []*nameAsk, ledger map[string]*nameEntry, journal io.Writer, day string,
	n *namesCounts) error {
	return inBatches(ctx, due, n, func(batch []*nameAsk) (func() error, error) {
		programs := make([]namesProgram, len(batch))
		for i, a := range batch {
			programs[i] = namesProgram{Index: i + 1, Publisher: plain(a.publisher), Name: plain(a.name)}
			for k, c := range a.cands {
				programs[i].Candidates = append(programs[i].Candidates, namesCandidate{ID: candidateID(k), Title: plain(c.Title),
					Product: plain(c.Key.Vendor + ":" + c.Key.Product), CVEs: c.CVEs})
			}
		}
		choices, err := askModel[namesProgram, namesChoice](ctx, caller, chooseQuestion, programs)
		return func() error {
			by := map[int]namesChoice{}
			for _, c := range choices {
				by[c.Index] = c
			}
			for i, a := range batch {
				c, ok := by[i+1]
				n.Asked++
				if err := keepEntry(ledger, journal, entryOf(a, c, ok, day)); err != nil {
					return err
				}
			}
			return nil
		}, err
	})
}

// uncheckedNames are the names of this run whose chosen product waits for the second question.
func uncheckedNames(asks []*nameAsk, ledger map[string]*nameEntry) []*nameAsk {
	return slices.DeleteFunc(slices.Clone(asks), func(a *nameAsk) bool {
		e := ledger[a.key]
		return e == nil || e.Product == nil || e.Checked != ""
	})
}

// checkNames asks, of each chosen product, whether the program really is it, with the description of one of its CVEs beside it: a
// name alone ties many programs to a product of the same word.
func checkNames(ctx context.Context, caller *namesCaller, asks []*nameAsk, ledger map[string]*nameEntry, journal io.Writer,
	about func(communityfeed.IdentityKey) string, n *namesCounts) error {
	return inBatches(ctx, asks, n, func(batch []*nameAsk) (func() error, error) {
		pairs := make([]namesPair, len(batch))
		for i, a := range batch {
			k := *ledger[a.key].Product
			pairs[i] = namesPair{Index: i + 1, Publisher: plain(a.publisher), Name: plain(a.name), Package: plain(a.ref),
				Product: plain(k.Vendor + ":" + k.Product), About: plain(about(k))}
		}
		verdicts, err := askModel[namesPair, namesVerdict](ctx, caller, checkQuestion, pairs)
		return func() error {
			by := map[int]string{}
			for _, v := range verdicts {
				by[v.Index] = v.Is
			}
			for i, a := range batch {
				e := *ledger[a.key]
				switch by[i+1] {
				case "same": // the program itself only when both answers say so
				case "part":
					e.Fit = namemap.FitFamily
				default:
					e.Answer, e.Product, e.Fit, e.Hashes, e.Words = findings.ChoiceNone, nil, "", nil, nil
				}
				e.Checked = cmp.Or(by[i+1], "no")
				if e.Product != nil && a.src == "box" {
					e.Fit = fitOf(&e, a) // the name is at hand only now
					if e.Fit != "" {
						e.Hashes = a.hashes
					}
					if e.Fit == namemap.FitExact && communityfeed.PublicIdentity(a.cleanPublisher, a.cleaned, *e.Product) {
						e.Words = []string{a.cleanPublisher, a.cleaned}
					}
				}
				if err := keepEntry(ledger, journal, &e); err != nil {
					return err
				}
			}
			return nil
		}, err
	})
}

// fitOf is how an answer's product may be published for a: "exact" only when the maker shows in the program (findings.MakerLinked),
// else not at all, so the box's own AI is still asked; "family" when the program is another part of the product (findings.SamePart).
func fitOf(e *nameEntry, a *nameAsk) string {
	switch {
	case e.Fit != namemap.FitExact:
		return e.Fit
	case !findings.MakerLinked(e.Product.Vendor, a.makers(), a.name):
		return ""
	case !findings.SamePart(a.name, e.Product.Vendor, e.Product.Product):
		return namemap.FitFamily
	}
	return namemap.FitExact
}

// publication is how an entry's answer is published today: its fit ("": not at all) and the hashes. An index name is judged on the
// package as the index has it now (one that left the index is not published); a name a box sent was judged when it was answered.
func publication(e *nameEntry, current, spelled map[string]*nameAsk) (fit string, hashes []string) {
	if e.Product == nil || e.Checked == "" {
		return "", nil
	}
	if e.Src != "index" {
		return e.Fit, e.Hashes
	}
	a := current[e.Key]
	if a == nil {
		a = spelled[e.Ref]
	}
	if a == nil || findings.SaysAnother(a.line, e.Product.Vendor, e.Product.Product) {
		return "", nil
	}
	// the spellings of today and those of the day it was read: a name once placed stays reachable as it was written then
	return fitOf(e, a), slices.Compact(slices.Sorted(slices.Values(slices.Concat(a.hashes, e.Hashes))))
}

// submissionAsks are the names of the sealed lists under dir ("" none) a catalogue product is like, each once, with the secret
// the ledger keys them with. A file that does not open is skipped: anyone can post one. Without a key, none.
func submissionAsks(dir, private string, cat *findings.NameCatalogue, n *namesCounts) ([]*nameAsk, error) {
	if dir == "" || private == "" {
		return nil, nil
	}
	paths, _, err := jsonFiles(dir)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256([]byte("vedette names ledger\x00" + private))
	secret := sum[:]
	byKey := map[string]*nameAsk{}
	var out []*nameAsk
	slices.Sort(paths) // the relay files a submission under its day: the oldest first
	for i, p := range paths {
		data, err := readCapped(p)
		var items []communityfeed.StuckName
		if err == nil {
			items, err = communityfeed.OpenNames(private, data)
		}
		if err != nil {
			n.Unreadable++
			continue
		}
		for _, it := range items {
			if it.Why == communityfeed.StuckVersion { // the product is known to the box: counted by the version's form alone
				n.shapes[it.Shape]++
				continue
			}
			public := namemap.Hash(it.Publisher, it.Name)
			key := keyed(secret, public)
			if public == "" || byKey[key] != nil {
				continue
			}
			cands := cat.Candidates(it.Publisher, it.Name)
			if len(cands) == 0 {
				n.NoCandidate++
				continue
			}
			a := &nameAsk{key: key, src: "box", publisher: it.Publisher, name: it.Name, cleanPublisher: it.Publisher, cleaned: it.Name,
				hashes: []string{public}, cands: cands, secret: secret, file: i}
			byKey[key] = a
			out = append(out, a)
			n.Sent++
		}
	}
	return out, nil
}

// publishedNames are the file's entries: every answer of the ledger that names a product the catalogue still has and may be
// published (publication), but those a maintainer withdrew; a hash two answers give different products is left out.
func publishedNames(ledger map[string]*nameEntry, current, spelled map[string]*nameAsk, known func(communityfeed.IdentityKey) bool,
	withdrawn map[string]bool) []namemap.Entry {
	by := map[string]namemap.Entry{}
	conflict := map[string]bool{}
	for _, k := range slices.Sorted(maps.Keys(ledger)) {
		e := ledger[k]
		fit, hashes := publication(e, current, spelled)
		if fit == "" || !known(*e.Product) {
			continue
		}
		// one withdrawn spelling withdraws the answer, under every spelling
		if slices.ContainsFunc(hashes, func(h string) bool { return withdrawn[h+"\x00"+shortKey(*e.Product)] }) {
			continue
		}
		for _, h := range hashes {
			x := namemap.Entry{Hash: h, Kind: e.Product.Kind, Vendor: e.Product.Vendor, Product: e.Product.Product, Fit: fit, Model: e.Model}
			if x.Check() != nil {
				continue
			}
			if have, ok := by[h]; ok && have.Key() != x.Key() {
				conflict[h] = true
				continue
			} else if ok && have.Fit == namemap.FitExact {
				continue
			}
			by[h] = x
		}
	}
	out := make([]namemap.Entry, 0, len(by))
	for _, h := range slices.Sorted(maps.Keys(by)) {
		if !conflict[h] {
			out = append(out, by[h])
		}
	}
	return out
}

// boundNames is the names a run may publish of next, the base release having old: all of old but the withdrawn when next would take
// away an abnormal share of it.
func boundNames(old, next []namemap.Entry, withdrawn map[string]bool) ([]namemap.Entry, string) {
	now := map[string]bool{}
	for _, e := range next {
		now[e.Hash] = true
	}
	before := slices.DeleteFunc(slices.Clone(old), func(e namemap.Entry) bool { return withdrawn[e.Hash+"\x00"+shortKey(e.Key())] })
	lost := 0
	for _, e := range before {
		if !now[e.Hash] {
			lost++
		}
	}
	if lost > max(namesMaxLost, len(before)*namesMaxLostShare/100) {
		return before, fmt.Sprintf("The run would take away %d of %d names: the names before are kept.", lost, len(before))
	}
	return next, ""
}

// baseNames is the names file of the release before; ok is false when it has none.
func baseNames(dir string) (m namemap.Map, ok bool, err error) {
	if dir == "" {
		return m, false, nil
	}
	data, err := os.ReadFile(filepath.Join(dir, namemap.File)) //nolint:gosec // G304: a file of the directory the command was given
	if errors.Is(err, iofs.ErrNotExist) {
		return m, false, nil
	}
	if err != nil {
		return m, false, err
	}
	m, _, err = namemap.Parse(data)
	return m, err == nil, err
}

// identitySubmissions writes the answers that pass the identity feed's rule as the project's submissions, under dir in the relay's
// layout, one day directory per day a name was read: the aggregate step holds, checks and publishes them like any other.
func identitySubmissions(dir string, ledger map[string]*nameEntry, current, spelled map[string]*nameAsk, known func(communityfeed.IdentityKey) bool,
	example func(communityfeed.IdentityKey) string) (int, error) {
	byDay := map[string][]communityfeed.Identity{}
	for _, k := range slices.Sorted(maps.Keys(ledger)) {
		e := ledger[k]
		if fit, _ := publication(e, current, spelled); fit != namemap.FitExact || e.Checked != "same" || len(e.Words) != 2 || !known(*e.Product) {
			continue
		}
		it := communityfeed.Identity{Kind: communityfeed.KindSoftware, KeyVersion: communityfeed.IdentityKeyVersion, Publisher: e.Words[0],
			Name: e.Words[1], MapsTo: *e.Product, CVE: example(*e.Product), Model: e.Model, Made: e.Day}
		if it.Validate() == nil {
			byDay[e.Day] = append(byDay[e.Day], it)
		}
	}
	total := 0
	for _, day := range slices.Sorted(maps.Keys(byDay)) {
		items := byDay[day]
		for len(items) > 0 {
			body, covered, _, err := communityfeed.EncodeIdentities(namesContributor, "dev", items)
			if err != nil || len(covered) == 0 {
				return total, fmt.Errorf("names: the project's identity submission: %w", err)
			}
			sum := sha256.Sum256(body)
			p := filepath.Join(dir, filepath.FromSlash(strings.ReplaceAll(day, "-", "/")), namesContributor+"-"+hex.EncodeToString(sum[:4])+".json")
			if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
				return total, err
			}
			if err := writeFile(p, body); err != nil {
				return total, err
			}
			total, items = total+len(covered), items[len(covered):]
		}
	}
	return total, nil
}

// namesCatalogue is the catalogue the run reads: the products and one CVE of each.
type namesCatalogue struct {
	names   []findings.OutsideName
	example func(communityfeed.IdentityKey) string
	// about is the description of the product's example CVE
	about func(communityfeed.IdentityKey) string
}

func outsideName(p feeds.CatalogueProduct) findings.OutsideName {
	v, pr := feeds.MatchName(p.Vendor, p.Product, p.Record && !p.Kev)
	return findings.OutsideName{CatalogueName: findings.CatalogueName{Vendor: p.Vendor, Product: p.Product, Record: p.Record, Kev: p.Kev, CVEs: p.CVEs,
		Exploited: p.Exploited}, MatchVendor: v, MatchProduct: pr}
}

// packCatalogue reads the products of the pack in dir (pack-build's), CISA's list and the CVE readings of the release in baseDir.
func packCatalogue(ctx context.Context, dir, kevFile, baseDir string) (namesCatalogue, error) {
	var none namesCatalogue
	b, err := os.ReadFile(filepath.Join(dir, feeds.PackManifestFile)) //nolint:gosec // G304: the run's own directory
	if err != nil {
		return none, err
	}
	m, err := feeds.ParsePackManifest(b)
	if err != nil {
		return none, err
	}
	data, err := readLimited(kevFile, feeds.MaxBodyBytes)
	if err != nil {
		return none, err
	}
	kev, err := feeds.ParseKEV(data)
	if err != nil {
		return none, err
	}
	parts := make([]io.Reader, len(m.Files))
	for i, f := range m.Files {
		h, err := os.Open(filepath.Join(dir, f.Name)) //nolint:gosec // G304: a name ParsePackManifest checked
		if err != nil {
			return none, err
		}
		defer func() { _ = h.Close() }()
		parts[i] = h
	}
	var readings cvereadings.Readings
	if baseDir != "" {
		if readings, _, err = readBaseReadings(baseDir); err != nil {
			return none, fmt.Errorf("names: the base release's %s: %w", cvereadings.File, err)
		}
	}
	ps, err := feeds.PackProducts(ctx, m, parts, kev.Vulns, readings.Readings)
	if err != nil {
		return none, err
	}
	out := namesCatalogue{names: make([]findings.OutsideName, len(ps))}
	examples, texts := map[communityfeed.IdentityKey]string{}, map[communityfeed.IdentityKey]string{}
	for i, p := range ps {
		out.names[i] = outsideName(p.CatalogueProduct)
		kind := communityfeed.KeyCPE
		vendor, product := p.Vendor, p.Product
		switch {
		case p.Kev:
			kind = communityfeed.KeyKEV
			vendor, product = strings.ToLower(strings.TrimSpace(vendor)), strings.ToLower(strings.TrimSpace(product))
		case p.Record:
			kind = communityfeed.KeyRecord
		}
		k := communityfeed.IdentityKey{Kind: kind, Vendor: vendor, Product: product}
		examples[k], texts[k] = p.Example, p.About
	}
	out.example = func(k communityfeed.IdentityKey) string { return examples[k] }
	out.about = func(k communityfeed.IdentityKey) string { return texts[k] }
	return out, nil
}

// boxCatalogue reads the products of a box's database (a copy: it is opened for writing), for measuring.
func boxCatalogue(ctx context.Context, path string) (namesCatalogue, func(), error) {
	var none namesCatalogue
	db, err := store.Open(ctx, path, slog.New(slog.DiscardHandler))
	if err != nil {
		return none, nil, err
	}
	st := feeds.NewStore(db)
	ps, err := st.CatalogueProducts(ctx)
	if err != nil {
		_ = db.Close()
		return none, nil, err
	}
	out := namesCatalogue{names: make([]findings.OutsideName, len(ps))}
	for i, p := range ps {
		out.names[i] = outsideName(p)
	}
	out.example = func(k communityfeed.IdentityKey) string {
		cve, err := st.ExampleCVE(ctx, k.Kind, k.Vendor, k.Product)
		if err != nil {
			return ""
		}
		return cve
	}
	out.about = func(k communityfeed.IdentityKey) string {
		text, err := st.CVEText(ctx, out.example(k))
		if err != nil {
			return ""
		}
		return text
	}
	return out, func() { _ = db.Close() }, nil
}

func readLimited(path string, limit int) ([]byte, error) {
	f, err := os.Open(path) //nolint:gosec // G304: a file named on the command line
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, int64(limit)+1))
	if err == nil && len(b) > limit {
		err = fmt.Errorf("%s is too large", path)
	}
	return b, err
}

// namesRunner is the names step with what tests replace.
type namesRunner struct {
	client *http.Client
	base   string
	now    func() time.Time
	sleep  func(context.Context, time.Duration) error
	key    provider.Secret
	// namesKey is the private half of public, "" without it
	namesKey string
	public   string // communityfeed.NamesPublicKey; tests set another
	out      io.Writer
	cat      *namesCatalogue // tests': the catalogue, instead of --pack or --catalogue-db
}

func newNamesRunner(out io.Writer) *namesRunner {
	return &namesRunner{client: &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		base: trAPIBase, now: time.Now, sleep: sleepCtx, key: provider.NewSecret(strings.TrimSpace(os.Getenv(namesKeyEnv))),
		namesKey: strings.TrimSpace(os.Getenv(namesPrivateEnv)), public: communityfeed.NamesPublicKey, out: out}
}

// namesKeyNote says that the run cannot read what the boxes of this release send: its private key is not there, or is not the other
// half of the key they seal for (every list is then skipped like junk, and a box sends a name once). "" when it can, or when the
// release has no key.
func namesKeyNote(private, public string) string {
	switch {
	case public == "":
		return ""
	case private == "":
		return "the secret " + namesPrivateEnv + " is not set: the names boxes send are not read"
	}
	if half, err := communityfeed.NamesPublicHalf(private); err == nil && half == public {
		return ""
	}
	return "the secret " + namesPrivateEnv + " does not belong to the key built into this release: the names its boxes send cannot be read"
}

// runNamesKey prints a new key pair: the public half goes into communityfeed.NamesPublicKey, the private one into the workflow's
// secrets and nowhere else.
func runNamesKey(out io.Writer) error {
	public, private, err := communityfeed.NewNamesKey()
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(out, "public (communityfeed.NamesPublicKey): %s\nprivate (the workflow's secret %s): %s\n", public, namesPrivateEnv, private)
	return err
}

func (r *namesRunner) run(ctx context.Context, args []string, stderr io.Writer) error {
	fs := flag.NewFlagSet("names", flag.ContinueOnError)
	fs.SetOutput(stderr)
	state := fs.String("state", "", "where the ledger is kept between runs (put the released one there first)")
	index := fs.String("winget", "", "winget's source index (source2.msix) or its index.db")
	pack := fs.String("pack", "", "the CVE pack pack-build wrote, the catalogue")
	kevFile := fs.String("kev", "", "CISA's list, with --pack")
	boxDB := fs.String("catalogue-db", "", "a copy of a box's database as the catalogue, instead of --pack")
	out := fs.String("out", "", "where to write "+namemap.File+" and "+namemap.LedgerFile)
	base := fs.String("base", "", "the verified files of the latest release")
	accept := fs.Bool("accept-bounds", false, "publish a run that trips the bound (after looking at why)")
	submissions := fs.String("submissions", "", "the sealed lists of names boxes sent")
	identityDir := fs.String("identity-dir", "", "where to write the answers the identity feed may publish, as submissions")
	maintainer := fs.String("identity-maintainer", "", "the maintainer's identity withdrawals, which apply to names too")
	summary := fs.String("summary", "", "where to write the run's summary (Markdown)")
	capUSD := fs.Float64("cap-usd", 0.5, "the most the run may spend")
	most := fs.Int("max", 0, "the most names the run asks about (0: every due one)")
	deadline := fs.Duration("deadline", 30*time.Minute, "when the run stops asking")
	if err := fs.Parse(args); err != nil {
		return fmt.Errorf("%w: %w", errUsage, err)
	}
	if *state == "" || *index == "" || *out == "" || (*pack == "") == (*boxDB == "") || *pack != "" && *kevFile == "" ||
		math.IsNaN(*capUSD) || *capUSD < 0 || fs.NArg() > 0 {
		return fmt.Errorf("%w: names needs --state, --winget, --out and either --pack with --kev or --catalogue-db", errUsage)
	}
	now := r.now().UTC()
	tmp, err := os.MkdirTemp("", "names")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(tmp) }()
	var cat namesCatalogue
	if r.cat != nil {
		cat = *r.cat
	} else if *pack != "" {
		cat, err = packCatalogue(ctx, *pack, *kevFile, *base)
	} else {
		var done func()
		if cat, done, err = boxCatalogue(ctx, *boxDB); err == nil {
			defer done()
		}
	}
	if err != nil {
		return fmt.Errorf("names: the catalogue: %w", err)
	}
	pkgs, err := readIndex(ctx, *index, tmp)
	if err != nil {
		return err
	}
	old, had, err := baseNames(*base)
	if err != nil {
		return fmt.Errorf("names: the base release's file: %w", err)
	}
	n := namesCounts{shapes: map[string]int{}}
	names := findings.NewNameCatalogue(cat.names)
	asks, spelled, err := indexNames(ctx, pkgs, names, &n)
	if err != nil {
		return err
	}
	if n.Key = namesKeyNote(r.namesKey, r.public); n.Key != "" {
		_, _ = fmt.Fprintf(stderr, "::warning::names: %s\n", n.Key)
	}
	boxAsks, err := submissionAsks(*submissions, r.namesKey, names, &n)
	if err != nil {
		return err
	}
	asks = append(asks, boxAsks...)
	journalPath := filepath.Join(*state, namesJournal)
	released := ""
	if *base != "" {
		released = filepath.Join(*base, namemap.LedgerFile)
	}
	ledger, err := readLedger(released, filepath.Join(*state, namemap.LedgerFile), journalPath)
	if err != nil {
		return err
	}
	if had && old.Ledger != "" && len(ledger) == 0 { // every name would be asked, and paid for, a second time
		return errors.New("names: the ledger of the release before is missing: nothing is asked")
	}
	current := map[string]*nameAsk{}
	var due []*nameAsk
	for _, a := range asks {
		current[a.key] = a
		if dueName(a, ledger[a.key]) {
			due = append(due, a)
		} else {
			n.Known++
		}
	}
	due = askingOrder(due, *most)
	if *most > 0 && len(due) > *most {
		n.Left, due = len(due)-*most, due[:*most]
	}
	caller := &namesCaller{client: r.client, base: r.base, key: r.key, capNano: int64(min(*capUSD, namesMaxCapUSD) * 1e9), sleep: r.sleep}
	if len(due) > 0 && !r.key.IsSet() {
		n.Stopped, n.Left, due = "no model key", n.Left+len(due), nil
	}
	if err := os.MkdirAll(*state, 0o750); err != nil {
		return err
	}
	journal, err := os.OpenFile(journalPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600) //nolint:gosec // G304: in --state
	if err != nil {
		return err
	}
	defer func() { _ = journal.Close() }()
	askCtx, cancel := context.WithTimeout(ctx, *deadline)
	defer cancel()
	if err := askNames(askCtx, caller, due, ledger, journal, communityfeed.Day(now), &n); err != nil {
		return err
	}
	n.Left += max(0, len(due)-n.Asked)
	if r.key.IsSet() {
		if err := checkNames(askCtx, caller, uncheckedNames(asks, ledger), ledger, journal, cat.about, &n); err != nil {
			return err
		}
	}
	for _, e := range ledger {
		switch {
		case e.Product != nil && e.Checked == "":
			n.Unchecked++
		case e.Product != nil && e.Fit == namemap.FitExact:
			n.Product++
		case e.Product != nil:
			n.Family++
		case e.Answer == findings.ChoiceNone:
			n.None++
		case e.Answer == findings.ChoiceUnsure:
			n.Unsure++
		default:
			n.Refused++
		}
	}

	withdrawn := map[string]bool{}
	if *maintainer != "" {
		in, err := readIdentityDir(*maintainer, true)
		if err != nil {
			return err
		}
		active, _, _ := identityInForce(in.withdrawals, now)
		for _, w := range active {
			k := w.ref.MapsTo
			withdrawn[namemap.Hash(w.ref.Publisher, w.ref.Name)+"\x00"+shortKey(k)] = true
		}
	}
	have := map[communityfeed.IdentityKey]bool{}
	for _, a := range asks {
		for _, c := range a.cands {
			have[c.Key] = true
		}
	}
	known := func(k communityfeed.IdentityKey) bool { return have[k] || cat.example(k) != "" }
	version := now.Format("2006.01.02") + ".1"
	published := publishedNames(ledger, current, spelled, known, withdrawn)
	if had {
		if version, err = nextVersion(old.Version, now); err != nil {
			return fmt.Errorf("names: %w", err)
		}
		if kept, note := boundNames(old.Names, published, withdrawn); note != "" && !*accept {
			published, n.Bound = kept, note
		}
	}
	m := namemap.Map{Schema: namemap.Schema, Version: version, KeyVersion: communityfeed.IdentityKeyVersion, Notice: namesNotice, Names: published}
	n.Published = len(m.Names)
	enc, err := encodeLedger(ledger)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(enc)
	m.Ledger = hex.EncodeToString(sum[:])
	data, err := json.Marshal(m)
	if err != nil {
		return err
	}
	if len(data) > namemap.MaxBytes || len(m.Names) > namemap.MaxEntries {
		return errors.New("names: the file is larger than a box reads")
	}
	if *identityDir != "" {
		if n.Identity, err = identitySubmissions(*identityDir, ledger, current, spelled, known, cat.example); err != nil {
			return err
		}
	}
	if err := os.MkdirAll(*out, 0o750); err != nil {
		return err
	}
	// the ledger first: what was paid for is kept whatever follows
	if err := writeFile(filepath.Join(*state, namemap.LedgerFile), enc); err != nil {
		return err
	}
	if err := os.Remove(journalPath); err != nil {
		return err
	}
	// nothing new: no file, and so no release for it
	n.Unchanged = had && m.Ledger == old.Ledger && slices.Equal(m.Names, old.Names) || !had && len(ledger) == 0
	text := n.summary(caller)
	if !n.Unchanged {
		for _, f := range []struct {
			name string
			data []byte
		}{{namemap.LedgerFile, enc}, {namemap.File, data}, {namesReportFile, []byte(text)}} {
			if err := writeFile(filepath.Join(*out, f.name), f.data); err != nil {
				return err
			}
		}
	}
	_, _ = io.WriteString(r.out, text)
	if *summary != "" {
		return writeFile(*summary, []byte(text))
	}
	return nil
}

func (n namesCounts) summary(c *namesCaller) string {
	s := fmt.Sprintf("## Program names\n\n- packages of the index: %d; reached by a box's own names: %d; no product like them: %d\n"+
		"- answered before: %d; asked now: %d; left: %d\n- the ledger: %d the product, %d of its family, %d none, %d unsure, %d refused, %d unchecked\n"+
		"- published hashes: %d; offered to the identity feed: %d\n- calls: %d, %d tokens in, %d out, US$%.4f\n",
		n.Packages, n.Reached, n.NoCandidate, n.Known, n.Asked, n.Left, n.Product, n.Family, n.None, n.Unsure, n.Refused, n.Unchecked, n.Published, n.Identity,
		c.calls, c.inTok, c.outTok, float64(c.spent)/1e9)
	if n.Sent+n.Unreadable+len(n.shapes) > 0 {
		s += fmt.Sprintf("- names boxes sent: %d; files that did not open: %d; versions not comparable, by form:", n.Sent, n.Unreadable)
		for _, k := range slices.Sorted(maps.Keys(n.shapes)) {
			s += fmt.Sprintf(" %s %d", k, n.shapes[k])
		}
		s += "\n"
	}
	if n.Key != "" {
		s += "- " + n.Key + "\n"
	}
	if n.Bound != "" {
		s += "- " + n.Bound + "\n"
	}
	if n.Unchanged {
		s += "- nothing changed: no file is written\n"
	}
	if n.Stopped != "" {
		s += "- stopped: " + n.Stopped + "\n"
	}
	return s
}
