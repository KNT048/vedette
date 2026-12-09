package feeds

import (
	"database/sql"
	"fmt"
	"testing"
)

// PublishedOf answers every CVE asked for that NVD dated, across more than one chunk, and leaves the others out (#825: one query
// per chunk, not one per CVE).
func TestPublishedOfReadsEveryAskedCVEAcrossChunks(t *testing.T) {
	t.Parallel()
	s, db := newStore(t)
	n := publishedChunk + 37
	write(t, db, func(tx *sql.Tx) error {
		for i := range n {
			if _, err := tx.ExecContext(t.Context(), `INSERT INTO feeds_cve (cve, published, updated_at) VALUES (?, ?, '2026-11-01T00:00:00.000Z')`, fmt.Sprintf("CVE-2024-%05d", i), fmt.Sprintf("2024-%02d-01T10:00:00.000Z", 1+i%12)); err != nil {
				return err
			}
		}
		return nil
	})
	ask := []string{"CVE-2099-0001"} // never dated
	for i := range n {
		ask = append(ask, fmt.Sprintf("CVE-2024-%05d", i))
	}
	got, err := s.PublishedOf(t.Context(), ask)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != n || got["CVE-2024-00000"] != "2024-01-01" || got[fmt.Sprintf("CVE-2024-%05d", n-1)] != fmt.Sprintf("2024-%02d-01", 1+(n-1)%12) {
		t.Fatalf("got %d of %d, first %q", len(got), n, got["CVE-2024-00000"])
	}
	if _, ok := got["CVE-2099-0001"]; ok {
		t.Fatal("a CVE NVD never dated has a day")
	}
	if got, err := s.PublishedOf(t.Context(), nil); err != nil || len(got) != 0 {
		t.Fatalf("nothing asked: %v %v", got, err)
	}
}

// RefURLs answers the reference URLs of every CVE asked for, across more than one chunk, sorted, and leaves out a CVE with none.
func TestRefURLsReadsEveryAskedCVEAcrossChunks(t *testing.T) {
	t.Parallel()
	s, db := newStore(t)
	n := publishedChunk + 3
	write(t, db, func(tx *sql.Tx) error {
		for i := range n {
			cve := fmt.Sprintf("CVE-2024-%05d", i)
			if _, err := tx.ExecContext(t.Context(), `INSERT INTO feeds_cve (cve, updated_at) VALUES (?, '2026-11-01T00:00:00.000Z')`, cve); err != nil {
				return err
			}
			for _, u := range []string{"https://wordpress.org/plugins/b-plugin/", "https://a.example/advisory"} {
				if _, err := tx.ExecContext(t.Context(), `INSERT INTO feeds_cve_ref (cve, url, source) VALUES (?, ?, 'nvd')`, cve, u); err != nil {
					return err
				}
			}
		}
		_, err := tx.ExecContext(t.Context(), `INSERT INTO feeds_cve (cve, updated_at) VALUES ('CVE-2099-0001', '2026-11-01T00:00:00.000Z')`)
		return err
	})
	ask := []string{"CVE-2099-0001"} // no reference
	for i := range n {
		ask = append(ask, fmt.Sprintf("CVE-2024-%05d", i))
	}
	got, err := s.RefURLs(t.Context(), ask)
	if err != nil {
		t.Fatal(err)
	}
	last := got[fmt.Sprintf("CVE-2024-%05d", n-1)]
	if len(got) != n || len(last) != 2 || last[0] != "https://a.example/advisory" || last[1] != "https://wordpress.org/plugins/b-plugin/" {
		t.Fatalf("got %d of %d, last %q", len(got), n, last)
	}
	if _, ok := got["CVE-2099-0001"]; ok {
		t.Fatal("a CVE with no reference has some")
	}
}
