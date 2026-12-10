package findings

import (
	"cmp"
	"context"
	"database/sql"
	"fmt"
	"slices"
	"strings"

	"github.com/knt048/vedette/core/audit"
	"github.com/knt048/vedette/core/productid"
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
// (the Kernel row stands for those) and a person's or a scan's row. The Red Hat family names a fix by binary package: nothing is grouped
// there. The inventory still lists every binary.

// sourceParts maps the line of every source part of device a to the line that stands for it; nil when there is none.
func sourceParts(a Asset) map[string]string {
	d := distroOfOS(a.OS)
	if d == nil || d.id == DistroRHEL {
		return nil
	}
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
	var out map[string]string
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
		if out == nil {
			out = map[string]string{}
		}
		for _, s := range g[1:] {
			if s.ID != g[0].ID {
				out[s.ID] = g[0].ID
			}
		}
	}
	return out
}

// sourceLines maps the line of every unnamed binary of device a that sourceParts groups, at any release, to its source package.
func sourceLines(a Asset) map[string]string {
	d := distroOfOS(a.OS)
	if d == nil || d.id == DistroRHEL {
		return nil
	}
	var out map[string]string
	for _, s := range a.Software {
		if src, ok := unnamedBinary(d, s); ok {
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
// confirmed one), with its history (FindingFolded), which then takes the line. In tx, before the device's findings are read.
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
		kept := groups[k][0]
		if len(groups[k]) > 1 {
			if kept, err = s.foldGroup(ctx, tx, groups[k], true); err != nil { // an open finding over one the data closed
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
	if moved == 0 {
		return nil
	}
	return s.cfg.Audit.Append(ctx, tx, audit.Entry{User: SystemUser, Action: "findings.moved_with_line", Target: a.ID,
		Detail: clipBytes(fmt.Sprintf("%d findings of a source package's binaries are now on the binary that stands for them", moved), 1000)})
}
