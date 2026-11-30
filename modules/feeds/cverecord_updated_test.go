package feeds

import (
	"database/sql"
	"os"
	"testing"
	"time"

	"github.com/knt048/vedette/core/store"
)

// The CVE record's own dateUpdated is stored with the record and is a different fact from NVD's lastModified: a newer record moves it,
// a later NVD answer does not.
func TestCVERecords_StoresTheRecordsOwnDateUpdated(t *testing.T) {
	t.Parallel()
	e := briefStore(t, true)
	recData, err := os.ReadFile("testdata/brief/" + briefCVE + ".record.json")
	if err != nil {
		t.Fatal(err)
	}
	rec, err := ParseCVERecord(recData, briefCVE)
	if err != nil || rec.Updated.IsZero() {
		t.Fatalf("record %v, dateUpdated %v", err, rec.Updated)
	}
	b, ok, err := e.svc.st.Brief(t.Context(), briefCVE)
	if err != nil || !ok || b.RecordUpdated == nil || !b.RecordUpdated.Equal(rec.Updated) || b.Modified == nil {
		t.Fatalf("brief %+v %v %v, want the record's dateUpdated %v", b.RecordUpdated, ok, err, rec.Updated)
	}
	nvdModified := *b.Modified

	newer := rec
	newer.Updated = rec.Updated.Add(72 * time.Hour)
	write(t, e.db, func(tx *sql.Tx) error {
		k, err := recordKeepOf(t.Context(), tx, e.clock(), nil)
		if err != nil {
			return err
		}
		_, err = writeRecords(t.Context(), tx, []CVERecord{newer}, k, e.clock())
		return err
	})
	b, _, err = e.svc.st.Brief(t.Context(), briefCVE)
	if err != nil || b.RecordUpdated == nil || !b.RecordUpdated.Equal(newer.Updated) || !b.Modified.Equal(nvdModified) {
		t.Fatalf("after a newer record: dateUpdated %v, NVD's %v (was %v) %v", b.RecordUpdated, b.Modified, nvdModified, err)
	}

	// NVD's lastModified moving on its own leaves the record's dateUpdated alone
	write(t, e.db, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(t.Context(), `UPDATE feeds_cve SET modified = ? WHERE cve = ?`, store.FormatTS(nvdModified.Add(24*time.Hour)), briefCVE)
		return err
	})
	b, _, err = e.svc.st.Brief(t.Context(), briefCVE)
	if err != nil || b.RecordUpdated == nil || !b.RecordUpdated.Equal(newer.Updated) {
		t.Fatalf("after an NVD-only change: dateUpdated %v %v", b.RecordUpdated, err)
	}
}
