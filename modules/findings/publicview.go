package findings

import (
	"cmp"
	"context"
	"slices"
	"strings"
	"time"

	"github.com/knt048/vedette/core/store"
)

// The public findings read one at a time (GET /findings/{id}/view of an ext: id) and the ones listed in Needs review.

// publicView is the view of one public finding from ctx's read: its target, product line, severity and reasons as a LAN finding's, the
// other places of its CVE on the target, and the issues behind it (View.public); no history (exposure keeps it). ErrNotFound when the
// read has no such finding.
func (s *Service) publicView(ctx context.Context, id string) (View, error) {
	ps, err := s.public(ctx)
	if err != nil {
		return View{}, err
	}
	u := ps.byID[id]
	only := readsFindingsOnly(ctx) // a reader outside the lists: a CVE to review is not a finding (INV-60)
	if u == nil || only && !u.strong {
		return View{}, ErrNotFound
	}
	fs := []Finding{u.f}
	for _, o := range ps.units {
		if o != u && o.f.AssetID == u.f.AssetID && o.f.CVE == u.f.CVE && (o.strong || !only) {
			fs = append(fs, o.f)
		}
	}
	vs, err := s.views(ctx, fs)
	if err != nil {
		return View{}, err
	}
	v := vs[0]
	v.Same, v.public = vs[1:], u
	if v.Reasons, err = s.reasons(ctx, u.f); err != nil {
		s.cfg.Log.WarnContext(ctx, "findings: the reasons of a public finding could not be read", "finding", id, "error", err)
		v.Reasons = nil
	}
	return v, nil
}

// publicFactsJS is contract.ts View.public: what External exposure states of a public finding.
type publicFactsJS struct {
	TargetID string   `json:"target_id"`
	Host     string   `json:"host"`
	Port     *int     `json:"port"`
	Issues   []string `json:"issues"`
	Others   []string `json:"others"`
	Basis    string   `json:"basis"`
	Backport bool     `json:"backport"`
	QoD      *int     `json:"qod"`
	Strong   bool     `json:"strong"`
	Gone     bool     `json:"gone"`
}

func publicFactsOf(u *publicUnit) *publicFactsJS {
	if u == nil {
		return nil
	}
	out := &publicFactsJS{TargetID: strings.TrimPrefix(u.f.AssetID, PublicDevicePrefix), Host: u.host, Issues: slices.Clone(u.issues),
		Others: slices.Clone(u.others), Basis: u.basis, Backport: u.backport, QoD: u.qod, Strong: u.strong, Gone: u.gone}
	if u.port > 0 {
		p := u.port
		out.Port = &p
	}
	if out.Others == nil {
		out.Others = []string{}
	}
	return out
}

// PublicReviewRowJS is contract.ts PublicReviewRow: a public target's CVE whose evidence does not prove the flaw.
type PublicReviewRowJS struct {
	ID        string         `json:"id"`
	CVE       string         `json:"cve"`
	Device    deviceRefJS    `json:"device"`
	Software  *softwareRefJS `json:"software"`
	Status    string         `json:"status"`
	Severity  *cveSeverityJS `json:"severity"`
	Public    *publicFactsJS `json:"public"`
	FirstSeen string         `json:"first_seen"`
}

// PublicReview is contract.ts PublicReview.
type PublicReview struct {
	Items []PublicReviewRowJS `json:"items"`
	Total int                 `json:"total"`
}

// PublicReview lists the public targets' open CVEs whose evidence does not prove the flaw (Needs review's public group, counted apart
// from the open findings): the most urgent first, then the most severe, then the target and the CVE.
func (s *Service) PublicReview(ctx context.Context) (PublicReview, error) {
	out := PublicReview{Items: []PublicReviewRowJS{}}
	ps, err := s.public(ctx)
	if err != nil {
		return out, err
	}
	weak := ps.weak()
	fs := make([]Finding, len(weak))
	for i, u := range weak {
		fs[i] = u.f
	}
	vs, err := s.views(ctx, fs)
	if err != nil {
		return out, err
	}
	slices.SortFunc(vs, func(a, b View) int {
		return cmp.Or(cmp.Compare(a.Finding.Urgency, b.Finding.Urgency), cmp.Compare(score(b.Severity), score(a.Severity)),
			cmp.Compare(strings.ToLower(a.Device.Name), strings.ToLower(b.Device.Name)), cmp.Compare(a.Finding.CVE, b.Finding.CVE), cmp.Compare(a.Finding.ID, b.Finding.ID))
	})
	for _, v := range vs {
		out.Items = append(out.Items, PublicReviewRowJS{ID: v.Finding.ID, CVE: v.Finding.CVE, Device: deviceRef(v.Device), Software: softwareRef(v),
			Status: v.Status(), Severity: severityJS(v.Severity), Public: publicFactsOf(ps.byID[v.Finding.ID]), FirstSeen: store.FormatTS(v.Finding.FirstSeen)})
	}
	out.Total = len(out.Items)
	return out, nil
}

// publicInternet is the day an exposure scan last saw a public finding's place from outside (Urgency.internet); nil for any other.
func publicInternet(f Finding) *string {
	if !isPublic(f.AssetID) || f.LastSeen.IsZero() {
		return nil
	}
	d := f.LastSeen.UTC().Format(time.DateOnly)
	return &d
}
