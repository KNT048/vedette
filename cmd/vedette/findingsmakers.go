package main

import (
	"context"
	"sync"

	"github.com/knt048/vedette/modules/feeds"
	"github.com/knt048/vedette/modules/findings"
)

// findingsMakers is findings' door to feeds' identity index (findings.Makers): who made a package no catalogue names, from its package
// metadata. Every device findings reads asks for its packages; the answers are kept for one state of the index (feeds IdentityStamp),
// so a device read costs one read of the stamp, and a change of the index (a pull of the CNA list or of the CVE records) is followed
// at the next read.
type findingsMakers struct {
	st *feeds.Store
	on func() bool // whether the feeds module is on (no answer while it is off); nil: on

	mu    sync.Mutex
	stamp string
	by    map[findings.MakerQuery]findings.MakerAnswer
}

// makersKeep bounds the answers kept for one stamp (distinct packages with metadata across the devices); past it they are read again.
const makersKeep = 20000

func (m *findingsMakers) answer(ctx context.Context, qs []findings.MakerQuery) ([]findings.MakerAnswer, error) {
	out := make([]findings.MakerAnswer, len(qs))
	if m.on != nil && !m.on() {
		return out, nil
	}
	stamp, err := m.st.IdentityStamp(ctx)
	if err != nil {
		return nil, err
	}
	m.mu.Lock()
	if m.stamp != stamp || len(m.by) > makersKeep {
		m.stamp, m.by = stamp, map[findings.MakerQuery]findings.MakerAnswer{}
	}
	var miss []int
	for i, q := range qs {
		if a, ok := m.by[q]; ok {
			out[i] = a
		} else {
			miss = append(miss, i)
		}
	}
	m.mu.Unlock()
	for _, i := range miss {
		q := qs[i]
		a, err := m.st.IdentityCandidates(ctx, feeds.IdentityQuery{Package: q.Package, Source: q.Source, Maint: q.Maint, Home: q.Home, Repo: q.Repo, Label: q.Label})
		if err != nil {
			return nil, err
		}
		out[i] = makerAnswer(a)
	}
	m.mu.Lock()
	if m.stamp == stamp { // read under the stamp: kept unless the index moved meanwhile
		for _, i := range miss {
			m.by[qs[i]] = out[i]
		}
	}
	m.mu.Unlock()
	return out, nil
}

// makerAnswer is feeds' answer as findings reads it. A product without a CPE of its own gets the name the catalogue knows the record's
// product by (feeds MatchName), when that is another name: the record's rows and NVD's reach the line by it.
func makerAnswer(a feeds.IdentityAnswer) findings.MakerAnswer {
	var out findings.MakerAnswer
	for _, v := range a.Vendors {
		mv := findings.MakerVendor{CNA: v.CNA, Organization: v.Organization}
		for _, sg := range v.Signals {
			mv.Signals = append(mv.Signals, findings.MakerSignal{Field: sg.Field, Domain: sg.Domain})
		}
		for _, p := range v.Products {
			cpe := p.CPE
			if cpe == "" {
				if mvn, mp := feeds.MatchName(p.Vendor, p.Product, true); mvn != p.Vendor || mp != p.Product {
					cpe = "cpe:2.3:*:" + mvn + ":" + mp + ":*:*:*:*:*:*:*:*"
				}
			}
			mv.Products = append(mv.Products, findings.MakerProduct{Vendor: p.Vendor, Product: p.Product, CPE: cpe, Records: p.Records, Fit: p.Fit,
				Left: p.Left})
		}
		out.Vendors = append(out.Vendors, mv)
	}
	return out
}
