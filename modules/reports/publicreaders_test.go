package reports

import (
	"testing"
)

// A document reads its findings once: the rows and the reasons of the ones it lists come from one Read of the findings (the public
// targets' findings of External exposure are read once per document, so a reason never names a finding the rows do not hold).
func TestDocumentReadsItsFindingsOnce(t *testing.T) {
	e := newEnv(t)
	e.seed()
	if _, err := e.svc.Document(e.ctx()); err != nil {
		t.Fatal(err)
	}
	if e.views.reads != 1 || len(e.views.outside) != 0 {
		t.Fatalf("reads %d, calls outside a read %v: want one read for the whole document", e.views.reads, e.views.outside)
	}
	if len(e.views.asked) == 0 {
		t.Fatal("no reasons asked: the fixture lists open findings with a reason")
	}
}

// A public target's open finding is a PDPL risk named by the target's own address (the inventory holds no device of it).
func TestPdplRiskOfAPublicTarget(t *testing.T) {
	in := pdplInput{now: t0, findings: []Finding{{ID: "ext:xt-1:xs-1:CVE-2026-7001", AssetID: "ext:xt-1", DeviceName: "203.0.113.10", CVE: "CVE-2026-7001",
		Status: "confirmed", Severity: "critical", FirstSeen: t0.AddDate(0, 0, -1)}}}
	rows := pdplRisks(in)
	if len(rows) != 1 || rows[0].Device != "203.0.113.10" || !rows[0].DeviceApproved {
		t.Fatalf("rows %+v: want the target named by its address", rows)
	}
}
