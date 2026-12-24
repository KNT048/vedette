package findings

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"hash"
	"slices"
	"sync"
	"time"

	"github.com/knt048/vedette/core/winrel"
)

// Match only what changed. The hourly pass matches a device again only when something its match reads moved since the device's last
// pass: its input (MatchInput: rows, OS, corrections, rows a person said are not installed), the catalogue entries that can concern it
// (each entry hashed, the distributions' part of it only for a device with packages of that distribution: a new box loads the
// distributions' data one after another, and none of it says anything about a printer or a Windows computer), which of its findings'
// CVEs the pass judges, its findings and questions as its last write left them (a person's
// decision, a safe check, a merge or any other write changes them), Home's "I have this" scope, the Windows releases and updates learned
// from Microsoft (winrel.Generation), and every rule that reads the clock (the age and settle rules, the Windows listing margin, news
// against backlog, SNMP freshness, the daily step of last_seen, the end of an accepted risk). The calendar day is in it too, so every
// device is matched in full at least once a day whatever the rules. A device a person ignored, deleted or merged away leaves the pass,
// and its stamp with it: it is matched in full when it comes back. The stamps live in memory: the first pass after a start matches
// every device.

// deviceStamp is a device's match stamp of its last full match, and the distributions whose data that match read (distrosRead): the
// device's input is in the stamp, so it still names them when the stamps are compared.
type deviceStamp struct {
	sum     [32]byte
	distros []string
}

// stamps are the devices' match stamps of their last full match (matchStamp), by device id.
type stamps struct {
	mu sync.Mutex
	m  map[string]deviceStamp
}

func (st *stamps) get(id string) (deviceStamp, bool) {
	st.mu.Lock()
	defer st.mu.Unlock()
	v, ok := st.m[id]
	return v, ok
}

func (st *stamps) set(id string, v deviceStamp) {
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.m == nil {
		st.m = map[string]deviceStamp{}
	}
	st.m[id] = v
}

func (st *stamps) drop(id string) {
	st.mu.Lock()
	defer st.mu.Unlock()
	delete(st.m, id)
}

// clear drops every stamp: the next pass matches every device in full.
func (st *stamps) clear() {
	st.mu.Lock()
	defer st.mu.Unlock()
	st.m = nil
}

// keepOnly drops the stamps of the devices not in live.
func (st *stamps) keepOnly(live map[string]bool) {
	st.mu.Lock()
	defer st.mu.Unlock()
	for id := range st.m {
		if !live[id] {
			delete(st.m, id)
		}
	}
}

// deviceRows are a device's findings and questions as one read of the database gives them.
type deviceRows struct {
	findings  []Finding
	questions []Question
}

// cves are the CVEs of the findings and questions.
func (r deviceRows) cves() map[string]bool {
	out := map[string]bool{}
	for _, f := range r.findings {
		out[f.CVE] = true
	}
	for _, q := range r.questions {
		out[q.CVE] = true
		for _, cve := range q.Detail.CVEList {
			out[cve] = true
		}
	}
	return out
}

func readDeviceRows(ctx context.Context, q querier, assetID string) (deviceRows, error) {
	fs, err := findingsOf(ctx, q, assetID)
	if err != nil {
		return deviceRows{}, err
	}
	qs, err := questionsOf(ctx, q, assetID)
	if err != nil {
		return deviceRows{}, err
	}
	return deviceRows{findings: fs, questions: qs}, nil
}

// passInput is what one pass reads once for every device's stamp: the set, Home's scope, and whether the stamps can be read at all
// (false when the scope could not be read: every device is matched).
type passInput struct {
	set   *matchSet
	since map[string]Have
	ok    bool
	// shadow: the pass records the closing gate's shadow (Service.ShadowGate, read once when the pass starts).
	shadow bool
}

// distrosRead are the distributions whose data the match of a device with rows infos reads, sorted: those that judge its packages, and
// the one its OS names. Nothing else of a match reads a distribution's rows or state (Vuln.Distro and the fields beside it) but a
// platform-limited CVE, whose rows are in every device's stamp (entryHash).
func distrosRead(infos []swInfo) []string {
	var out []string
	for _, in := range infos {
		if in.pkgDistro != nil {
			out = append(out, in.pkgDistro.id)
		}
		if d, _ := distroOf(in); d != "" {
			out = append(out, d)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// matchStamp hashes everything the match pass reads for device a against the entries idx of the pass's set, with the device's rows
// rows, at now, with the learned Windows releases and updates at generation gen (winrel.Generation, read before the match was
// computed: what is learned during a match is not in it) (see the top of this file). distros are the distributions whose data the
// device's match reads (distrosRead). ok is false when something could not be hashed: the device is then matched.
func (s *Service) matchStamp(a Asset, in passInput, idx []int, distros []string, rows deviceRows, now time.Time, gen uint64) (stamp [32]byte, ok bool) {
	h := sha256.New()
	enc := json.NewEncoder(h)
	if err := enc.Encode(a); err != nil {
		return stamp, false
	}
	backlog, recent := s.judgedParts(in.set)
	_, _ = fmt.Fprintf(h, "winrel %d day %s rates %t backlog %t shadow %t\n", gen, now.UTC().Format(time.DateOnly), s.rates(), s.cfg.Backlog != nil, in.shadow)
	cut := in.set.splitAt.Add(-RecentKEV) // the pass splits news from backlog at one time (judgedParts)
	words := make([][][32]byte, len(distros))
	for k, d := range distros {
		if words[k], ok = in.set.distroHash(d); !ok {
			return stamp, false
		}
	}
	held := rows.cves() // the closing gate reads their entries whatever the device runs
	for _, i := range idx {
		v := in.set.vulns[i]
		if in.set.unnamed[i] && !held[v.CVE] && !slices.ContainsFunc(v.Distro, func(f DistroFix) bool { return slices.Contains(distros, f.Distro) }) {
			continue // no row of the device reaches it
		}
		e, ok := in.set.entryHash(i)
		if !ok {
			return stamp, false
		}
		_, _ = h.Write(e[:])
		for k := range words {
			_, _ = h.Write(words[k][i][:])
		}
		news := !v.DateAdded.IsZero() && !v.DateAdded.Before(cut)
		listedLongAgo := !v.DateAdded.IsZero() && !v.DateAdded.Add(winListedMargin).After(now)
		writeBits(h, aged(v, now), settled(v, now), listedLongAgo, news, held[v.CVE] && v.EPSS >= 0.5) // the score raises a finding's severity, nothing else
	}
	for _, sw := range slices.Concat(a.Software, a.NotInstalled) {
		writeBits(h, snmpFresh(sw.SeenAt, now))
	}
	var stated []time.Time
	for _, st := range a.StatedOS {
		stated = append(stated, st.At)
	}
	first := time.Time{}
	if len(stated) > 0 {
		first, stated = stated[0], stated[1:]
	}
	writeBits(h, snmpFresh(a.SNMPOSAt, now), snmpFresh(first, now), snmpFresh(a.SNMPModelAt, now))
	for _, at := range stated { // a device's second and later announced OS
		writeBits(h, snmpFresh(at, now))
	}
	for _, f := range rows.findings {
		if err := enc.Encode(f); err != nil {
			return stamp, false
		}
		writeBits(h, now.Sub(f.LastSeen) >= lastSeenStep, backlog[f.CVE], recent[f.CVE], !now.Before(AcceptanceEnds(f.AcceptedUntil)))
	}
	for _, q := range rows.questions {
		if err := enc.Encode(q); err != nil {
			return stamp, false
		}
	}
	if hv, asked := in.since[a.ID]; asked {
		if err := enc.Encode(hv); err != nil {
			return stamp, false
		}
	}
	h.Sum(stamp[:0])
	return stamp, true
}

func writeBits(h hash.Hash, bits ...bool) {
	b := make([]byte, len(bits)+1)
	for i, x := range bits {
		if x {
			b[i] = '1'
		} else {
			b[i] = '0'
		}
	}
	b[len(bits)] = '|'
	_, _ = h.Write(b)
}

// unchanged says whether device a reads now exactly what it read at its last full match (its stamp): its match would write nothing.
func (s *Service) unchanged(ctx context.Context, a Asset, in passInput) bool {
	if !in.ok {
		return false
	}
	kept, ok := s.stamps.get(a.ID)
	if !ok {
		return false
	}
	rows, err := readDeviceRows(ctx, s.cfg.DB.Reader(), a.ID)
	if err != nil {
		return false
	}
	now := s.now()
	stamp, ok := s.matchStamp(a, in, in.set.devIdx(a), kept.distros, rows, now, winrel.Generation())
	return ok && stamp == kept.sum
}
