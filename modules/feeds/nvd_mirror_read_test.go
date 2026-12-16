package feeds

import (
	"errors"
	"fmt"
	"io"
	"reflect"
	"strings"
	"testing"
	"time"
)

func mirrorJSON(count int, items ...string) string {
	return fmt.Sprintf(`{"timestamp":"t","cve_count":%d,"feed_name":"CVE-all","source":"x","cve_items":[%s]}`, count, strings.Join(items, ","))
}

var mirrorT0 = time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)

// One rule reads a record whether the API or the copy gave it: the copy's cve object and the API's {"cve": …} give the same record.
func TestReadNVDMirror_SameRecordAsTheAPI(t *testing.T) {
	t.Parallel()
	obj := mirrorRec("CVE-2026-0042", mirrorT0, mirrorT0, "2.0")
	page, err := ParseNVD([]byte(`{"totalResults":1,"vulnerabilities":[{"cve":` + obj + `}]}`))
	if err != nil || len(page.Records) != 1 {
		t.Fatal(page, err)
	}
	var got []NVDRecord
	sum, err := readNVDMirror(strings.NewReader(mirrorJSON(1, obj)), 0, func(r []NVDRecord, next int) error { got = append(got, r...); return nil })
	if err != nil || sum.Count != 1 || sum.Elements != 1 || sum.Accepted != 1 {
		t.Fatalf("%+v %v", sum, err)
	}
	if !reflect.DeepEqual(got, page.Records) {
		t.Fatalf("the copy's record is not the API's:\n%+v\n%+v", got, page.Records)
	}
}

// A record the API's rules reject is rejected and counted, the rest are read.
func TestReadNVDMirror_RejectsRecordsAndBatches(t *testing.T) {
	t.Parallel()
	var items []string
	for i := range 2500 {
		items = append(items, mirrorRec(fmt.Sprintf("CVE-2026-%05d", i), mirrorT0, mirrorT0, "2.0"))
	}
	items[3] = `{"id":"not a cve","published":"2026-01-01T00:00:00.000","lastModified":"2026-01-01T00:00:00.000","vulnStatus":"Analyzed"}`
	items[4] = `{"id":42}`
	var sizes, nexts []int
	sum, err := readNVDMirror(strings.NewReader(mirrorJSON(2500, items...)), 0, func(r []NVDRecord, next int) error {
		sizes, nexts = append(sizes, len(r)), append(nexts, next)
		return nil
	})
	if err != nil || sum.Accepted != 2498 || sum.Rejected != 2 || sum.Elements != 2500 {
		t.Fatalf("%+v %v", sum, err)
	}
	if !reflect.DeepEqual(nexts, []int{1000, 2000, 2500}) || !reflect.DeepEqual(sizes, []int{998, 1000, 500}) {
		t.Fatalf("groups %v ending at %v", sizes, nexts)
	}
	// from: the records before are scanned, not handed over
	var again int
	if _, err := readNVDMirror(strings.NewReader(mirrorJSON(2500, items...)), 2000, func(r []NVDRecord, next int) error { again += len(r); return nil }); err != nil || again != 500 {
		t.Fatalf("resumed read handed %d records: %v", again, err)
	}
}

// Whatever is wrong with the file, nothing is handed over after the fault and the error is a clean one.
func TestReadNVDMirror_BrokenFiles(t *testing.T) {
	t.Parallel()
	rec := mirrorRec("CVE-2026-0001", mirrorT0, mirrorT0, "2.0")
	cases := map[string]string{
		"count too high":         mirrorJSON(2, rec),
		"count too low":          mirrorJSON(0, rec),
		"no count":               `{"cve_items":[` + rec + `]}`,
		"no items":               `{"cve_count":0}`,
		"items twice":            `{"cve_count":0,"cve_items":[],"cve_items":[]}`,
		"count twice":            `{"cve_count":0,"cve_count":0,"cve_items":[]}`,
		"negative count":         `{"cve_count":-1,"cve_items":[]}`,
		"count not a number":     `{"cve_count":"1","cve_items":[` + rec + `]}`,
		"not an object":          `[` + rec + `]`,
		"items not a list":       `{"cve_count":0,"cve_items":{}}`,
		"truncated":              mirrorJSON(1, rec)[:60],
		"truncated in a record":  mirrorJSON(1, rec)[:150],
		"something follows":      mirrorJSON(1, rec) + `{}`,
		"garbage follows":        mirrorJSON(1, rec) + `x`,
		"empty":                  ``,
		"a record that is no ob": `{"cve_count":1,"cve_items":[1]}`,
	}
	for name, in := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			_, err := readNVDMirror(strings.NewReader(in), 0, func([]NVDRecord, int) error { return nil })
			if name == "a record that is no ob" { // one record of the wrong shape is rejected alone, like the API's
				if err != nil {
					t.Fatalf("%v", err)
				}
				return
			}
			var fe *Error
			if err == nil || !errors.As(err, &fe) {
				t.Fatalf("%q: %v", name, err)
			}
		})
	}
}

// endless is a reader that yields the start of a record and then never ends a string: a record that would fill the memory.
type endless struct{ read int }

func (e *endless) Read(p []byte) (int, error) {
	head := `{"cve_count":1,"cve_items":[{"id":"CVE-2026-0001","descriptions":[{"value":"`
	if e.read < len(head) {
		n := copy(p, head[e.read:])
		e.read += n
		return n, nil
	}
	for i := range p {
		p[i] = 'x'
	}
	e.read += len(p)
	return len(p), nil
}

// A record above 4 MB is refused while it is read: the reader does not take what it never sees the end of.
func TestReadNVDMirror_OneRecordIsBounded(t *testing.T) {
	t.Parallel()
	src := &endless{}
	_, err := readNVDMirror(src, 0, func([]NVDRecord, int) error { return nil })
	if !errors.Is(err, errMirrorElement) {
		t.Fatalf("%v", err)
	}
	if src.read > mirrorMaxElement+mirrorElementSlack+(1<<20) {
		t.Fatalf("the reader took %d bytes of one record", src.read)
	}
	// a value of another key counts too
	_, err = readNVDMirror(io.MultiReader(strings.NewReader(`{"feed_name":"`), &repeat{b: 'y'}), 0, func([]NVDRecord, int) error { return nil })
	if !errors.Is(err, errMirrorElement) {
		t.Fatalf("%v", err)
	}
	// a record just under the bound is read
	big := strings.Replace(mirrorRec("CVE-2026-0001", mirrorT0, mirrorT0, "2.0"), "Record", strings.Repeat("z", mirrorMaxElement-2000), 1)
	sum, err := readNVDMirror(strings.NewReader(mirrorJSON(1, big)), 0, func([]NVDRecord, int) error { return nil })
	if err != nil || sum.Accepted != 1 {
		t.Fatalf("%+v %v", sum, err)
	}
}

type repeat struct{ b byte }

func (r *repeat) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = r.b
	}
	return len(p), nil
}

// A fault of the writer's batch stops the read and comes back as it is.
func TestReadNVDMirror_BatchErrorStops(t *testing.T) {
	t.Parallel()
	boom := errors.New("boom")
	var items []string
	for i := range 1500 {
		items = append(items, mirrorRec(fmt.Sprintf("CVE-2026-%05d", i), mirrorT0, mirrorT0, "2.0"))
	}
	calls := 0
	_, err := readNVDMirror(strings.NewReader(mirrorJSON(1500, items...)), 0, func([]NVDRecord, int) error { calls++; return boom })
	if !errors.Is(err, boom) || calls != 1 {
		t.Fatalf("%v after %d calls", err, calls)
	}
}

func TestParseMirrorMeta(t *testing.T) {
	t.Parallel()
	sum := strings.Repeat("ab", 32)
	m, err := parseMirrorMeta([]byte("lastModifiedDate:2026-12-16T00:24:04Z\r\nsize:3466039809\r\nzsize:120244560\r\ngzsize:0\r\nsha256:" + sum + "\r\n"))
	if err != nil || !m.Modified.Equal(time.Date(2026, 12, 16, 0, 24, 4, 0, time.UTC)) || m.Size != 3466039809 || m.SHA256 != sum {
		t.Fatalf("%+v %v", m, err)
	}
	for name, in := range map[string]string{
		"no sha":       "lastModifiedDate:2026-12-16T00:24:04Z\nsize:5\n",
		"short sha":    "lastModifiedDate:2026-12-16T00:24:04Z\nsize:5\nsha256:abcd\n",
		"not hex":      "lastModifiedDate:2026-12-16T00:24:04Z\nsize:5\nsha256:" + strings.Repeat("zz", 32) + "\n",
		"bad time":     "lastModifiedDate:yesterday\nsize:5\nsha256:" + sum + "\n",
		"zero size":    "lastModifiedDate:2026-12-16T00:24:04Z\nsize:0\nsha256:" + sum + "\n",
		"size too big": "lastModifiedDate:2026-12-16T00:24:04Z\nsize:99999999999\nsha256:" + sum + "\n",
		"html":         "<html>Not found</html>",
		"too large":    strings.Repeat("a:b\n", 5000),
	} {
		if _, err := parseMirrorMeta([]byte(in)); err == nil {
			t.Errorf("%s: parsed", name)
		}
	}
}
