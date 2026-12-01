package main

import (
	"database/sql"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/modules/findings"
)

// NVD's description reaches the match through the wiring: a CVE whose CPEs list Java 7 only up to Update 15 while its description states
// "Oracle Java SE 7 Update 17 and earlier" (CVE-2013-2423's shape) gives Java 7 Update 16 a finding and closes Update 21, and a
// description without such words is not read at all.
func TestMatchSet_CarriesDescribedStatements(t *testing.T) {
	t.Parallel()
	s := newStack(t)
	ctx := t.Context()
	pub := time.Now().AddDate(0, -1, 0)
	const cve, plain = "CVE-2099-12423", "CVE-2099-12424"
	err := s.d.DB.Write(ctx, func(tx *sql.Tx) error {
		for _, c := range []string{cve, plain} {
			if err := seedNVD(ctx, tx, c, pub, 8); err != nil {
				return err
			}
			for _, u := range []string{"update11", "update13", "update15"} {
				if err := seedRange(ctx, tx, c, "cpe:2.3:a:oracle:jre:1.7.0:"+u+":*:*:*:*:*:*", "", "", "", ""); err != nil {
					return err
				}
			}
		}
		if _, err := tx.ExecContext(ctx, `UPDATE feeds_cve SET assigner = 'oracle'`); err != nil { // Oracle's own records
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE feeds_cve SET description = ? WHERE cve = ?`,
			"Unspecified vulnerability in the Java Runtime Environment (JRE) component in Oracle Java SE 7 Update 17 and earlier, and OpenJDK 7, allows remote attackers to affect integrity.", cve); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `UPDATE feeds_cve SET description = ? WHERE cve = ?`, "A flaw in Oracle Java SE allows remote attackers to affect integrity.", plain)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	fs, err := feedsService(*s.d)
	if err != nil {
		t.Fatal(err)
	}
	java := func(version string) findings.Asset {
		return findings.Asset{ID: "pc", Name: "pc01", Software: []findings.Software{{ID: "java", Display: "Java 7 Update", Vendor: "Oracle", Product: "Java SE", Version: version, Source: "agent"}}}
	}
	set, err := findingsFeeds{st: fs.Store()}.MatchSet(ctx, findings.NewMatchScope([]findings.Asset{java("7.0.160")}, nil))
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range set {
		if v.CVE == plain && len(v.Described) > 0 || v.CVE == cve && len(v.Described) != 1 {
			t.Errorf("%s: described %+v", v.CVE, v.Described)
		}
	}
	if res := findings.MatchAsset(java("7.0.160"), set, nil, time.Now()); len(res.New) != 1 || res.New[0].CVE != cve || !strings.Contains(res.New[0].Evidence.Summary, "7 Update 17 and earlier") {
		t.Fatalf("Java 7u16: new %+v", res.New)
	}
	if res := findings.MatchAsset(java("7.0.210"), set, map[string]bool{cve: true}, time.Now()); len(res.NotAffected) != 1 || res.NotAffected[0].CVE != cve {
		t.Fatalf("Java 7u21: not affected %+v", res.NotAffected)
	}
}
