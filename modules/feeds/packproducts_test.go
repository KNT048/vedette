package feeds

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// The feed run's catalogue of products is the box's: what a box holds after loading a pack is what PackProducts reads from it.
func TestPackProducts_NamesWhatALoadedBoxNames(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 22, 8, 0, 0, 0, time.UTC)
	dir, m := buildTestPack(t, now)
	var parts []io.Reader
	for _, f := range m.Files {
		b, err := os.ReadFile(filepath.Join(dir, f.Name)) //nolint:gosec // G304: a file the test itself wrote
		if err != nil {
			t.Fatal(err)
		}
		parts = append(parts, bytes.NewReader(b))
	}
	got, err := PackProducts(t.Context(), m, parts, []Vuln{{CVE: "CVE-2021-7000", Vendor: "Acme", Product: "Listed"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	find := func(vendor, product string, record, kev bool) *PackProduct {
		for i, p := range got {
			if p.Vendor == vendor && p.Product == product && p.Record == record && p.Kev == kev {
				return &got[i]
			}
		}
		return nil
	}
	if p := find("acme", "box", true, false); p == nil || p.CVEs != 1 || p.Example != "CVE-2026-7000" || p.Exploited != 0 {
		t.Errorf("a record's product: %+v", p)
	}
	if p := find("acme", "listed", true, false); p == nil || p.Exploited != 1 {
		t.Errorf("an exploited CVE's product: %+v", p)
	}
	if p := find("Acme", "Listed", true, true); p == nil || p.Example != "CVE-2021-7000" {
		t.Errorf("the list's own name: %+v", p)
	}
	if _, err := PackProducts(t.Context(), m, parts[:1], nil, nil); err == nil {
		t.Error("a missing part was accepted")
	}
}

func TestPackProducts_HoldsEveryProductOfALoadedBox(t *testing.T) {
	t.Parallel()
	b := newPackBox(t)
	if err := b.svc.RunPack(t.Context()); err != nil {
		t.Fatal(err)
	}
	box, err := b.svc.st.CatalogueProducts(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	m, err := ParsePackManifest(b.srv.manifest)
	if err != nil {
		t.Fatal(err)
	}
	var parts []io.Reader
	for _, f := range m.Files {
		parts = append(parts, bytes.NewReader(b.srv.files[m.Tag+"/"+f.Name]))
	}
	pack, err := PackProducts(t.Context(), m, parts, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	has := map[CatalogueProduct]bool{}
	for _, p := range pack {
		has[CatalogueProduct{Vendor: p.Vendor, Product: p.Product, Record: p.Record}] = true
	}
	n := 0
	for _, p := range box {
		if p.Kev {
			continue
		}
		n++
		if !has[CatalogueProduct{Vendor: p.Vendor, Product: p.Product, Record: p.Record}] {
			t.Errorf("the box names %+v, the pack's list does not", p)
		}
	}
	if n < 2 {
		t.Fatalf("the loaded box names %d products: nothing was compared", n)
	}
}
