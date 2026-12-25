package feeds

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// recordNamesAt is what recordReader was last set for: the revision, then a hash of the catalogue's products with a version scheme, their names and
// the scheme. The reader keeps the versions of such a product in its maker's notation.
const recordNamesAt = "ranges-28:7fbc2c552e3b"

// A product that gets a version scheme, or a name of one, changes what the reader makes of the records that name it, and a box reads its stored
// records again only when recordReader changes (INV-68): Junos OS Evolved entered the catalogue and 52 stored records would have kept their old rows.
func TestRecordReader_ChangesWithTheNamesItReads(t *testing.T) {
	t.Parallel()
	files, err := filepath.Glob(filepath.Join("..", "..", "content", "catalog", "products", "*.json"))
	if err != nil || len(files) == 0 {
		t.Fatalf("the catalogue's files: %v, %v", files, err)
	}
	slices.Sort(files)
	h, n := sha256.New(), 0
	for _, f := range files {
		raw, err := os.ReadFile(f) //nolint:gosec // the repository's own files
		if err != nil {
			t.Fatal(err)
		}
		var file struct {
			Products []struct {
				ID, Vendor, Product, Scheme string
				Also, KEV, Record, CPE      []string
			}
		}
		if err := json.Unmarshal(raw, &file); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		for _, p := range file.Products {
			if p.Scheme == "" {
				continue
			}
			n++
			b, err := json.Marshal(p)
			if err != nil {
				t.Fatal(err)
			}
			_, _ = h.Write(b)
		}
	}
	if n == 0 {
		t.Fatal("no product with a version scheme")
	}
	if got := recordReader + ":" + hex.EncodeToString(h.Sum(nil))[:12]; got != recordNamesAt {
		t.Errorf("the catalogue's products with a version scheme changed: %s, was %s. Raise recordReader so that every box reads its stored CVE "+
			"records again with them, then set recordNamesAt.", got, recordNamesAt)
	}
}
