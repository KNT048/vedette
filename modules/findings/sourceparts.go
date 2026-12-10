package findings

import (
	"cmp"
	"slices"
	"strings"

	"github.com/knt048/vedette/core/productid"
)

// The binaries of one source package. A distribution's security data lists a fix under the source package (Debian's and Ubuntu's
// trackers by source, Alpine's secdb by origin), and the package database lists every binary the source builds (ppp, ppp-chat,
// ppp-daemon, ppp-openrc). A package the catalogue names is already one row of its product (agent-intake joins the binaries of one
// product and release). A package it does not name keeps its binary's name, so each binary of the source took the same CVE from the
// same data: one flaw, one finding per binary (eleven for one ppp flaw on an Alpine router). So, on a device whose distribution has
// data, the unnamed binaries of one source package at one package release are one software for findings: the binary named as the
// source, else the first by name, stands for the others, its source parts (sourceParts). A part is never matched on its own
// (withoutSourceParts), and a finding an earlier match opened on a part goes to the line that stands for it, folded with that line's
// own (applyMatch), never closed as if the software went. The inventory still lists every binary.
//
// A binary at another package release is its own software (a binary left behind by an update is exposed on its own). A package the
// catalogue names is never a part, nor a kernel's package (kernelPart already leaves those to the Kernel row). The Red Hat family
// names a fix by binary package (its rows state the binary as the source): nothing is grouped there.

// sourceParts maps the line of every source part of device a to the line that stands for it; nil when there is none.
func sourceParts(a Asset) map[string]string {
	d := distroOfDevice(a)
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

// unnamedBinary is the source package, as the distribution's data names it (securitySource), of an agent's package row of distribution
// d that the catalogue does not name: no exploited-list key, its vendor and product its own name, and no product of the catalogue by
// that name. ok is false for any other row.
func unnamedBinary(d *distroData, s Software) (string, bool) {
	if s.ID == "" || !s.Packaged || s.builtBy() != "agent" || s.PkgSource == "" || s.PkgVersion == "" || len(s.KevKeys) > 0 ||
		!strings.EqualFold(s.Vendor, s.Product) || d.kernelPart(s) {
		return "", false
	}
	if _, named := productid.ByKey(productid.Key(s.Vendor, s.Product)); named {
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

// partsByLine is, for each line that stands for source parts, the lines of its parts in a fixed order.
func partsByLine(parts map[string]string) map[string][]string {
	if len(parts) == 0 {
		return nil
	}
	out := map[string][]string{}
	for part, line := range parts {
		out[line] = append(out[line], part)
	}
	for _, ps := range out {
		slices.Sort(ps)
	}
	return out
}
