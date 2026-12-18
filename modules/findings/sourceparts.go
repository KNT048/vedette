package findings

import (
	"cmp"
	"context"
	"database/sql"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/knt048/vedette/core/audit"
	"github.com/knt048/vedette/core/productid"
	"github.com/knt048/vedette/core/store"
)

// The binaries of one source package. A distribution's security data lists a fix under the source package (Debian's and Ubuntu's
// trackers by source, Alpine's secdb by origin), and the package database lists every binary the source builds (ppp, ppp-chat,
// ppp-daemon, ppp-openrc). A package the catalogue names is already one row of its product (agent-intake joins the binaries of one
// product and release). A package it does not name keeps its binary's name, so each binary took the same CVE from the same data: one
// flaw, one finding per binary (eleven for one ppp flaw on an Alpine router). So the unnamed binaries of one source package that the
// device's distribution built, at one package release, are one software for findings: the binary named as the source, else the first
// by name, stands for the others, its source parts (sourceParts).
//   - A part is never matched on its own (withoutSourceParts in deviceSoftware: every surface reads one row).
//   - A finding on a part goes to the line that stands for it, folded with that line's own, before the device's findings are read
//     (foldSourceParts): the match, the closing gate and every exit then read one finding per flaw, never one closing as if the
//     software went.
//   - A binary at another package release is its own software (a binary an update left behind is exposed on its own). When the line
//     that holds a finding no longer has the flaw while another binary of its source still does (that binary updated alone), the
//     other's line takes the finding rather than one closing and another opening (applyMatch, sourceLines).
//
// Only a package the device's distribution built is grouped (its data speaks for the source): a vendor's or another party's package
// is matched as its upstream product, and its binary's name tells a server from a client (metaidentity.go), so it keeps its own row,
// as does a row whose product a person, the AI or the package metadata chose (AIProduct), a catalogue product's row, a kernel's part
// (the Kernel row stands for those) and a person's or a scan's row. The inventory still lists every binary.
//
// The Red Hat family names a fix by binary package, and the package database lists every binary rpm on its own, so one flaw of one
// source rpm became one finding per binary (httpd, httpd-core, httpd-tools, httpd-filesystem, mod_lua for one httpd flaw). There the
// binaries of one source rpm (the inventory's PkgMeta.SourcePackage, from the agent) at one binary release are one software the same
// way (rpmGroups), with two differences: a catalogue product's row built from that source (OpenSSL of openssl and openssl-libs) stands
// for its unnamed siblings, and since the family's data lists each binary under its own name, the row that stands reads the data of
// every binary of its group (sourceNames, swInfo.pkgNames): a fix listed under rpm-libs only still speaks for the rpm row that stands
// for it. A row without the source rpm (an older agent, Wazuh) is never grouped.

// sourceGroups is how device a's agent rows of one source package are one software: parts maps the line of every part to the line
// that stands for it; names gives, on the Red Hat family, the binary package names of the group a row stands for (keyed by the row's
// line and package release, its own name first), nil elsewhere.
type sourceGroups struct {
	parts map[string]string
	names map[string][]string
}

// sourceParts maps the line of every source part of device a to the line that stands for it; nil when there is none.
func sourceParts(a Asset) map[string]string { return sourceGroupsOf(a).parts }

// sourceNames is the binary package names of the group row s of device a stands for, its own first (the Red Hat family, sourceGroups);
// nil when it stands for none. Without a memo it reads only the rows of s's source rpm (rpmGroupNames), so a caller that reads every
// row of a device stays linear.
func sourceNames(a Asset, s Software) []string {
	if a.memo != nil {
		return sourceGroupsOf(a).names[s.ID+"\x00"+s.PkgVersion]
	}
	if d := distroOfOS(a.OS); d != nil && d.id == DistroRHEL {
		return rpmGroupNames(d, a, s)
	}
	return nil
}

// sourceGroupsOf is groupSources of device a, read once while its rows stay the same (deviceMemo).
func sourceGroupsOf(a Asset) sourceGroups {
	if m := a.memo; m != nil {
		if !m.groupsDone {
			m.groups, m.groupsDone = groupSources(a), true
		}
		return m.groups
	}
	return groupSources(a)
}

// groupSources groups device a's rows (sourceGroups): by source package on a distribution whose data names it (debGroups), by source
// rpm and binary release on the Red Hat family (rpmGroups); none elsewhere.
func groupSources(a Asset) sourceGroups {
	switch d := distroOfOS(a.OS); {
	case d == nil:
		return sourceGroups{}
	case d.id == DistroRHEL:
		return rpmGroups(d, a)
	default:
		return debGroups(d, a)
	}
}

// debGroups groups the unnamed binaries of one source package at one release (unnamedBinary): the binary named as the source, else
// the first by name, stands for the others.
func debGroups(d *distroData, a Asset) sourceGroups {
	groups := map[string][]Software{}
	var keys []string
	for _, s := range a.Software {
		src, ok := unnamedBinary(d, s)
		if !ok {
			continue
		}
		k := src + "\x00" + s.PkgVersion
		if _, held := groups[k]; !held {
			keys = append(keys, k)
		}
		groups[k] = append(groups[k], s)
	}
	var out sourceGroups
	for _, k := range keys {
		g := groups[k]
		if len(g) < 2 {
			continue
		}
		src, _, _ := strings.Cut(k, "\x00")
		slices.SortFunc(g, func(x, y Software) int {
			xn, yn := strings.ToLower(x.Product), strings.ToLower(y.Product)
			if (xn == src) != (yn == src) { // the binary named as its source stands for the others
				if xn == src {
					return -1
				}
				return 1
			}
			return cmp.Or(cmp.Compare(xn, yn), cmp.Compare(x.ID, y.ID))
		})
		for _, s := range g[1:] {
			if s.ID != g[0].ID {
				out.part(s.ID, g[0].ID)
			}
		}
	}
	return out
}

// part records line as a part of the line stand.
func (g *sourceGroups) part(line, stand string) {
	if g.parts == nil {
		g.parts = map[string]string{}
	}
	g.parts[line] = stand
}

// rpmGroups groups the binaries of one source rpm at one binary release on a device of the Red Hat family (rpmSibling, rpmStand).
func rpmGroups(d *distroData, a Asset) sourceGroups {
	groups := map[string][]rpmMember{}
	var keys []string
	for _, s := range a.Software {
		src, named, ok := rpmSibling(d, s)
		if !ok {
			continue
		}
		k := src + "\x00" + s.PkgVersion
		if _, held := groups[k]; !held {
			keys = append(keys, k)
		}
		groups[k] = append(groups[k], rpmMember{s, named})
	}
	var out sourceGroups
	for _, k := range keys {
		src, _, _ := strings.Cut(k, "\x00")
		stand, parts, names := rpmStand(src, groups[k])
		if len(names) < 2 {
			continue
		}
		for _, p := range parts {
			out.part(p, stand.ID)
		}
		if out.names == nil {
			out.names = map[string][]string{}
		}
		out.names[stand.ID+"\x00"+stand.PkgVersion] = names
	}
	return out
}

// rpmGroupNames is the names rpmGroups gives row s of device a (sourceNames) without grouping every row: only the rows of s's own
// source rpm and release are read.
func rpmGroupNames(d *distroData, a Asset, s Software) []string {
	src, _, ok := rpmSibling(d, s)
	if !ok {
		return nil
	}
	var g []rpmMember
	for _, r := range a.Software {
		if r.PkgVersion != s.PkgVersion || strings.TrimSpace(r.Meta.SourcePackage) != src {
			continue
		}
		if _, named, ok := rpmSibling(d, r); ok {
			g = append(g, rpmMember{r, named})
		}
	}
	stand, _, names := rpmStand(src, g)
	if len(names) < 2 || stand.ID != s.ID {
		return nil
	}
	return names
}

// rpmMember is a row of one group of rpmGroups; named: a catalogue product's row.
type rpmMember struct {
	s     Software
	named bool
}

// rpmStand is the row that stands for group g (the rows of source rpm src at one release), the lines of its parts and the binary names
// of the group, the row's own first. The row that stands is the catalogue product's row, else the binary named as the source rpm (case
// aside), else the shortest name, then the first by name. A catalogue row of another product than the one that stands keeps its own
// row (its product's own data and identity); another reading of the line that stands is not a part.
func rpmStand(src string, g []rpmMember) (stand Software, parts, names []string) {
	if len(g) == 0 {
		return Software{}, nil, nil
	}
	g = slices.Clone(g)
	slices.SortFunc(g, func(x, y rpmMember) int {
		if x.named != y.named { // a catalogue product's row stands for its unnamed siblings
			if x.named {
				return -1
			}
			return 1
		}
		xn, yn := strings.TrimSpace(x.s.PkgSource), strings.TrimSpace(y.s.PkgSource)
		if xs, ys := strings.EqualFold(xn, src), strings.EqualFold(yn, src); xs != ys { // the binary named as its source rpm
			if xs {
				return -1
			}
			return 1
		}
		return cmp.Or(cmp.Compare(len(xn), len(yn)), cmp.Compare(xn, yn), cmp.Compare(x.s.ID, y.s.ID))
	})
	stand = g[0].s
	names = []string{strings.TrimSpace(stand.PkgSource)}
	for _, m := range g[1:] {
		if m.s.ID == stand.ID || m.named && !strings.EqualFold(productid.Key(m.s.Vendor, m.s.Product), productid.Key(stand.Vendor, stand.Product)) {
			continue
		}
		if !slices.Contains(parts, m.s.ID) {
			parts = append(parts, m.s.ID)
		}
		if n := strings.TrimSpace(m.s.PkgSource); !slices.Contains(names, n) {
			names = append(names, n)
		}
	}
	slices.Sort(names[1:])
	return stand, parts, names
}

// rpmSibling is the source rpm (PkgMeta.SourcePackage) of an agent's rpm row the Red Hat family could group (rpmBinary), with named
// true for a catalogue product's row; ok is false for a row without its source rpm and for a row never grouped.
func rpmSibling(d *distroData, s Software) (src string, named, ok bool) {
	src = strings.TrimSpace(s.Meta.SourcePackage)
	if named, ok = rpmBinary(d, s); !ok || src == "" {
		return "", false, false
	}
	return src, named, true
}

// rpmBinary says an agent's rpm row the Red Hat family built (its el mark, no vendor's origin: upstreamPackage) on device distribution
// d may be grouped with the other binaries of its source rpm, with named true for a catalogue product's row; ok is false for a row
// without its binary name or full version, a kernel's package (the Kernel row and its parts), a row whose product a person, the AI or
// the package metadata chose (AIProduct), and an unnamed row with a key of another product's.
func rpmBinary(d *distroData, s Software) (named, ok bool) {
	if s.ID == "" || !s.Packaged || s.builtBy() != "agent" || strings.TrimSpace(s.PkgSource) == "" || s.PkgVersion == "" ||
		s.AIProduct != nil || isKernelRow(s) || d.kernelPart(s) || upstreamPackage(d, s) || !rpmOwn(s.PkgVersion) {
		return false, false
	}
	own := productid.NormalizeKey(productid.Key(s.Vendor, s.Product))
	if _, catalogue := productid.ByKey(own); catalogue {
		return true, true
	}
	if !strings.EqualFold(s.Vendor, s.Product) {
		return false, false
	}
	for _, k := range s.KevKeys { // an unnamed package's only key is its own name (inventory gives every line its key)
		if productid.NormalizeKey(k) != own {
			return false, false
		}
	}
	return false, true
}

// sourceLines maps the line of every binary of device a that sourceGroups groups, at any release, to its source package. On the Red
// Hat family a row that could be grouped but names no source rpm (a list from an agent without the column: an older one, Wazuh, the
// package reporter) maps to its binary release instead ("@" and the release): a group's finding on the row that stood for it, which
// no longer reads its siblings' names once the rows stop naming their source, then goes to the binary of that release that now finds
// the flaw (applyMatch), rather than staying open on a row nothing proves it gone from while a second one opens.
func sourceLines(a Asset) map[string]string {
	d := distroOfOS(a.OS)
	if d == nil {
		return nil
	}
	var out map[string]string
	for _, s := range a.Software {
		var src string
		var ok bool
		switch {
		case d.id != DistroRHEL:
			src, ok = unnamedBinary(d, s)
		default:
			if src, _, ok = rpmSibling(d, s); !ok {
				if _, ok = rpmBinary(d, s); ok {
					src = "@" + s.PkgVersion
				}
			}
		}
		if ok {
			if out == nil {
				out = map[string]string{}
			}
			out[s.ID] = src
		}
	}
	return out
}

// unnamedBinary is the source package, as the data of d (the distribution of the device's OS) names it (securitySource), of an agent's
// package row that d built and the catalogue does not name: its vendor and product its own name and its match key that name alone
// (no exploited-list key of another product), no product of the catalogue by that name, no product chosen for it (AIProduct), not a
// kernel's part. ok is false for any other row.
func unnamedBinary(d *distroData, s Software) (string, bool) {
	if s.ID == "" || !s.Packaged || s.builtBy() != "agent" || s.PkgSource == "" || s.PkgVersion == "" || s.AIProduct != nil ||
		!strings.EqualFold(s.Vendor, s.Product) {
		return "", false
	}
	own := productid.NormalizeKey(productid.Key(s.Vendor, s.Product))
	if _, named := productid.ByKey(own); named {
		return "", false
	}
	for _, k := range s.KevKeys { // an unnamed package's only key is its own name (inventory gives every line its key)
		if productid.NormalizeKey(k) != own {
			return "", false
		}
	}
	if upstreamPackage(d, s) || d.kernelPart(s) { // a package another party built is read as its upstream product, never by d's data
		return "", false
	}
	return securitySource(d.id, strings.ToLower(strings.TrimSpace(s.PkgSource))), true
}

// withoutSourceParts is rows without device a's source parts (sourceParts); rows itself when it has none.
func withoutSourceParts(a Asset, rows []Software) []Software {
	parts := sourceParts(a)
	if len(parts) == 0 {
		return rows
	}
	out := make([]Software, 0, len(rows))
	for _, s := range rows {
		if _, part := parts[s.ID]; !part {
			out = append(out, s)
		}
	}
	return out
}

// foldSourceParts gives every finding on a source part of device a the line that stands for it: alone it takes that line, beside the
// line's own finding of the same CVE (or another part's) the group folds into the one that ranks highest (a person's decision, else a
// confirmed one), with its history (FindingFolded), which then takes the line. On a tie the newest decision of a person keeps its id,
// else the finding already on the line that stands, else the oldest (foldOrder). An answered question of a part goes to the line that
// stands too (moveAnswers). In tx, before the device's findings and questions are read.
func (s *Service) foldSourceParts(ctx context.Context, tx *sql.Tx, a Asset) error {
	parts := sourceParts(a)
	if len(parts) == 0 {
		return nil
	}
	fs, err := findingsOf(ctx, tx, a.ID)
	if err != nil {
		return err
	}
	groups := map[string][]Finding{}
	var keys []string
	onPart := map[string]bool{}
	for _, f := range fs {
		line := f.SoftwareID
		r, part := parts[line]
		if part {
			line = r
		}
		k := lineKey(f.CVE, line)
		if _, held := groups[k]; !held {
			keys = append(keys, k)
		}
		groups[k] = append(groups[k], f)
		onPart[k] = onPart[k] || part
	}
	moved := 0
	for _, k := range keys {
		if !onPart[k] {
			continue
		}
		_, line, _ := strings.Cut(k, "\x1f")
		g := groups[k]
		slices.SortStableFunc(g, foldOrder(line))
		kept := g[0]
		if len(g) > 1 {
			if kept, err = s.foldGroup(ctx, tx, g, true); err != nil { // an open finding over one the data closed
				return err
			}
		}
		if kept.SoftwareID != line {
			if _, err := s.takeLine(ctx, tx, kept, line); err != nil {
				return err
			}
		}
		moved++
	}
	if moved > 0 {
		if err := s.cfg.Audit.Append(ctx, tx, audit.Entry{User: SystemUser, Action: "findings.moved_with_line", Target: a.ID,
			Detail: clipBytes(fmt.Sprintf("%d findings of a source package's binaries are now on the binary that stands for them", moved), 1000)}); err != nil {
			return err
		}
	}
	return s.moveAnswers(ctx, tx, a.ID, parts)
}

// foldOrder orders the findings of one CVE on the binaries of one source, folded onto line, for foldGroup's tie (it keeps the first of
// those that rank highest): the newest decision of a person first, then the finding already on line, then the oldest.
func foldOrder(line string) func(x, y Finding) int {
	decided := func(f Finding) time.Time {
		if f.ResolvedBy != "" && f.ResolvedBy != SystemUser {
			return f.ResolvedAt
		}
		return time.Time{}
	}
	return func(x, y Finding) int {
		if c := decided(y).Compare(decided(x)); c != 0 {
			return c
		}
		if xl, yl := x.SoftwareID == line, y.SoftwareID == line; xl != yl {
			if xl {
				return -1
			}
			return 1
		}
		return cmp.Or(x.FirstSeen.Compare(y.FirstSeen), cmp.Compare(x.ID, y.ID))
	}
}

// moveAnswers gives the line that stands for each source part (parts) the questions a person answered on the part: of each CVE and
// kind, the newest answer of the part's and the line's own stays, on the line's question; the part's go. The binaries of one group
// share the release (sourceGroups), so the answer still holds for the version it was given for (answeredFor).
func (s *Service) moveAnswers(ctx context.Context, tx *sql.Tx, assetID string, parts map[string]string) error {
	qs, err := questionsOf(ctx, tx, assetID)
	if err != nil {
		return err
	}
	type slot struct {
		line, cve string
		kind      QuestionKind
	}
	own := map[slot]Question{}  // the line that stands: its question of each CVE and kind
	best := map[slot]Question{} // the newest answer on a part
	var gone []string           // the parts' answered questions
	for _, q := range qs {
		if r, part := parts[q.SoftwareID]; part {
			if q.Answer == "" {
				continue
			}
			k := slot{r, q.CVE, q.Kind}
			if b, ok := best[k]; !ok || q.AnsweredAt.After(b.AnsweredAt) {
				best[k] = q
			}
			gone = append(gone, q.ID)
			continue
		}
		own[slot{q.SoftwareID, q.CVE, q.Kind}] = q
	}
	if len(gone) == 0 {
		return nil
	}
	moved := 0
	for _, k := range slices.SortedFunc(maps.Keys(best), func(x, y slot) int {
		return cmp.Or(cmp.Compare(x.line, y.line), cmp.Compare(x.cve, y.cve), cmp.Compare(x.kind, y.kind))
	}) {
		b := best[k]
		o, held := own[k]
		switch {
		case held && o.Answer != "" && !b.AnsweredAt.After(o.AnsweredAt):
			continue // the line's own answer is the newest
		case held:
			if _, err := tx.ExecContext(ctx, `UPDATE fnd_question SET answer = ?, answered_by = ?, answered_at = ?, answered_how = ? WHERE id = ?`,
				b.Answer, b.AnsweredBy, store.FormatTS(b.AnsweredAt), nullString(b.AnsweredHow), o.ID); err != nil {
				return fmt.Errorf("findings: moving an answer to the line that stands: %w", err)
			}
		default:
			if _, err := tx.ExecContext(ctx, `UPDATE fnd_question SET software_id = ? WHERE id = ?`, k.line, b.ID); err != nil {
				return fmt.Errorf("findings: moving an answer to the line that stands: %w", err)
			}
			gone = slices.DeleteFunc(gone, func(id string) bool { return id == b.ID })
		}
		moved++
	}
	for _, id := range gone {
		if _, err := tx.ExecContext(ctx, `DELETE FROM fnd_question WHERE id = ?`, id); err != nil {
			return fmt.Errorf("findings: removing a source part's answered question: %w", err)
		}
	}
	if moved == 0 {
		return nil
	}
	return s.cfg.Audit.Append(ctx, tx, audit.Entry{User: SystemUser, Action: "findings.answers_moved_with_line", Target: assetID,
		Detail: clipBytes(fmt.Sprintf("%d answers on a source package's binaries are now on the binary that stands for them", moved), 1000)})
}
