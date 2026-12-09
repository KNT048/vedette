package findings

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"testing/synctest"
)

// External exposure's exploited issues are read at every call of Home's overview, counted apart from the findings: null without a source
// (or with the module off, which the binary's source answers nil for), the first PublicTop items, and never a kept answer's.
func TestOverview_PublicExploitedReadAtEveryCall(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newHTTPEnv(t)
		e.seed()
		o, err := e.fh.Overview(t.Context())
		if err != nil || o.Public != nil {
			t.Fatalf("no source: public %+v (%v), want null", o.Public, err)
		}
		n := 0
		e.fh.SetHome(HomeSources{Public: func(context.Context) (*PublicExploited, error) {
			n++
			p := &PublicExploited{Exploited: 7, Strong: 3}
			for i := range 7 {
				p.Items = append(p.Items, PublicIssue{IssueID: fmt.Sprint("xi-", i, "-", n), Severity: "critical", Basis: "version", Strong: i < 3})
			}
			return p, nil
		}})
		for call := 1; call <= 2; call++ {
			o, err := e.fh.Overview(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			if o.Public == nil || o.Public.Exploited != 7 || o.Public.Strong != 3 || len(o.Public.Items) != PublicTop || o.Public.Items[0].IssueID != fmt.Sprint("xi-0-", call) {
				t.Fatalf("call %d: public %+v", call, o.Public)
			}
			if o.Open.Findings != 1 {
				t.Fatalf("the open findings count the public issues: %d", o.Open.Findings)
			}
		}
		e.fh.SetHome(HomeSources{Public: func(context.Context) (*PublicExploited, error) { return nil, nil }})
		if o, err := e.fh.Overview(t.Context()); err != nil || o.Public != nil {
			t.Fatalf("module off: public %+v (%v), want null", o.Public, err)
		}
		e.fh.SetHome(HomeSources{Public: func(context.Context) (*PublicExploited, error) { return nil, errors.New("disk") }})
		if _, err := e.fh.Overview(t.Context()); err == nil {
			t.Fatal("a failed read of the public issues answered")
		}
	})
}
