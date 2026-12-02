package communityfeed

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func validItem() Item {
	return Item{
		CVE: "CVE-2014-6278", Product: Product{CPE: "cpe:2.3:a:gnu:bash"}, Line: "5.3", Verdict: VerdictFixed,
		Scope: Scope{FixedIn: "4.3.30", Note: "the stated fix and the releases after it are not affected"}, Basis: BasisStated,
		URL: "https://bugzilla.example.org/show_bug.cgi?id=1147414", Quote: "This parser bug was corrected upstream in bash 4.3p30.",
		QuoteCheck: QuoteTool, Model: "claude-haiku", ResearchedAt: "2026-11-28", Ranges: []Range{{Introduced: "0", Fixed: "4.3.30"}},
		AppliesTo: AppliesRanges, Reason: ReasonStatedRange, RecordModified: "2026-11-20T08:59:00Z", PageFetched: "2026-11-28", LineRule: LineRule, Scheme: SchemeDotted,
	}
}

func TestValidate_AcceptsTheExampleAndRefusesEachBadField(t *testing.T) {
	if err := validItem().Validate(); err != nil {
		t.Fatalf("valid item refused: %v", err)
	}
	bad := map[string]func(*Item){
		"cve":                   func(i *Item) { i.CVE = "CVE-14-1" },
		"no product id":         func(i *Item) { i.Product = Product{} },
		"cpe with a version":    func(i *Item) { i.Product.CPE = "cpe:2.3:a:gnu:bash:5.2.21" },
		"purl with a version":   func(i *Item) { i.Product.Purl = "pkg:deb/debian/bash@5.2" },
		"verdict unsure":        func(i *Item) { i.Verdict = "unsure" },
		"basis free text":       func(i *Item) { i.Basis = "the model said so" },
		"quote unchecked":       func(i *Item) { i.QuoteCheck = "not_found" },
		"quote too long":        func(i *Item) { i.Quote = strings.Repeat("a", 301) },
		"quote control char":    func(i *Item) { i.Quote = "a\x00b" },
		"note too long":         func(i *Item) { i.Scope.Note = strings.Repeat("n", 201) },
		"line too long":         func(i *Item) { i.Line = strings.Repeat("1", 65) },
		"url private address":   func(i *Item) { i.URL = "https://10.0.0.5/advisory" },
		"url single label":      func(i *Item) { i.URL = "https://intranet/advisory" },
		"url local suffix":      func(i *Item) { i.URL = "https://wiki.corp/advisory" },
		"url with a token":      func(i *Item) { i.URL = "https://vendor.example.com/a?access_token=abc" },
		"url with a user":       func(i *Item) { i.URL = "https://admin@vendor.example.com/a" },
		"too many ranges":       func(i *Item) { i.Ranges = make([]Range, 9) },
		"range without end":     func(i *Item) { i.Ranges = []Range{{Introduced: "1.0"}} },
		"line without a line":   func(i *Item) { i.AppliesTo, i.Line = AppliesLine, "" },
		"reason free text":      func(i *Item) { i.Reason = "because" },
		"record date":           func(i *Item) { i.RecordModified = "yesterday" },
		"line rule":             func(i *Item) { i.LineRule = 0 },
		"model id not family":   func(i *Item) { i.Model = "My Company Model" },
		"version too long":      func(i *Item) { i.Scope.FixedIn = strings.Repeat("9", 65) },
		"hidden format letter":  func(i *Item) { i.Quote = "fixed in\u202e 4.3" },
		"scheme not known":      func(i *Item) { i.Scheme = "tomcat/1" },
		"scheme rule not known": func(i *Item) { i.Scheme = "dotted/2" },
		"fix not canonical":     func(i *Item) { i.Scope.FixedIn = "v4.3.30" },
		"range not canonical":   func(i *Item) { i.Ranges = []Range{{Introduced: "0", Fixed: "4.3-p30"}} },
		"start not canonical":   func(i *Item) { i.Ranges = []Range{{Introduced: "4.03", Fixed: "4.3.30"}} },
		"milestone":             func(i *Item) { i.Ranges = []Range{{Introduced: "0", Fixed: "9.0.0.M1"}} },
		"scheme of the other":   func(i *Item) { i.Scheme = "juniper-junos/1" },
	}
	for name, f := range bad {
		it := validItem()
		f(&it)
		if err := it.Validate(); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestPublicURL(t *testing.T) {
	for raw, want := range map[string]string{
		"http://vendor.example.com/a#frag":        "https://vendor.example.com/a",
		"https://Vendor.Example.com:443/a?id=7":   "https://vendor.example.com/a?id=7",
		"https://192.168.1.10/a":                  "",
		"https://[fd00::1]/a":                     "",
		"https://vendor.example.com:8443/a":       "",
		"ftp://vendor.example.com/a":              "",
		"https://nas.local/a":                     "",
		"https://vendor.example.com/a?Signature=": "",
	} {
		got, ok := PublicURL(raw)
		if want == "" && ok || want != "" && got != want {
			t.Errorf("PublicURL(%q) = %q, %v; want %q", raw, got, ok, want)
		}
	}
}

func TestModelFamily_NeverTheModelsOwnName(t *testing.T) {
	for in, want := range map[string]string{
		"claude-haiku-4-5-20251001":       "claude-haiku",
		"anthropic/claude-sonnet-4-5":     "claude-sonnet",
		"gpt-4o-mini":                     "gpt-4o",
		"openai:gpt-5.1-2026":             "gpt-5.1",
		"o3-mini":                         "o3",
		"gemini-2.5-flash":                "gemini-flash",
		"gemini-4-hydrogen":               "gemini",
		"models/gemini-4-neon-preview":    "gemini",
		"claude-fable-5-2":                "claude",
		"gemma-3-27b":                     "gemma",
		"llama3.1:70b-instruct":           "llama",
		"acme-corp-finetune-hanoi-office": "other",
		"":                                "other",
	} {
		if got := ModelFamily(in); got != want {
			t.Errorf("ModelFamily(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestContributor_RandomShapeAndMonthly(t *testing.T) {
	a, err := NewContributor(rand.Reader)
	if err != nil || !ValidContributor(a) {
		t.Fatalf("contributor %q: %v", a, err)
	}
	b, _ := NewContributor(rand.Reader)
	if a == b {
		t.Fatal("two contributor ids are the same")
	}
	if Month(time.Date(2026, 11, 30, 23, 0, 0, 0, time.UTC)) == Month(time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)) {
		t.Fatal("the month does not change on the first")
	}
}

func TestEncode_DropsInvalidCapsItemsAndBytes(t *testing.T) {
	c, _ := NewContributor(rand.Reader)
	bad := validItem()
	bad.Verdict = "unsure"
	items := []Item{validItem(), bad}
	for range 700 {
		it := validItem()
		it.Quote = strings.Repeat("q", 300)
		items = append(items, it)
	}
	body, sent, _, dropped, err := Encode(c, "0.1.12", items, nil)
	if err != nil {
		t.Fatal(err)
	}
	if dropped != 1 || len(sent) > MaxItems || len(body) > MaxBody || len(sent) == 0 {
		t.Fatalf("dropped %d, sent %d, body %d", dropped, len(sent), len(body))
	}
	var sub Submission
	if err := json.Unmarshal(body, &sub); err != nil || sub.Schema != Schema || sub.Contributor != c || len(sub.Items) != len(sent) {
		t.Fatalf("body does not read back: %v", err)
	}
	if _, _, _, _, err := Encode("box-01", "0.1", items, nil); err == nil {
		t.Fatal("a contributor id that is not random was accepted")
	}
}

func TestParseFeed_FailClosedAndDropsBadItems(t *testing.T) {
	good := FeedItem{Item: validItem(), Contributors: 2}
	bad := FeedItem{Item: validItem(), Contributors: 0}
	b, _ := json.Marshal(Feed{Schema: FeedSchema, Version: "2026.11.29.1", Items: []FeedItem{good, bad}})
	f, dropped, err := ParseFeed(b)
	if err != nil || len(f.Items) != 1 || dropped != 1 {
		t.Fatalf("items %d dropped %d err %v", len(f.Items), dropped, err)
	}
	for name, data := range map[string][]byte{
		"schema":        bytes.Replace(b, []byte(FeedSchema), []byte("other.v1"), 1),
		"unknown field": bytes.Replace(b, []byte(`"schema"`), []byte(`"extra":1,"schema"`), 1),
		"trailing":      append(slicesClone(b), []byte(`{}`)...),
		"not json":      []byte("<html>"),
	} {
		if _, _, err := ParseFeed(data); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	extra := bytes.Replace(b, []byte(`"contributors":2`), []byte(`"contributors":2,"device":"nas-01"`), 1)
	if f, dropped, err := ParseFeed(extra); err != nil || len(f.Items) != 0 || dropped != 2 {
		t.Fatalf("an item with an unknown field was kept: %d %d %v", len(f.Items), dropped, err)
	}
}

func slicesClone(b []byte) []byte { return append([]byte(nil), b...) }

func TestFeedStatement_BindsVersionAndBytes(t *testing.T) {
	a, _ := FeedStatement("1", []byte("x"))
	b, _ := FeedStatement("2", []byte("x"))
	c, _ := FeedStatement("1", []byte("y"))
	if bytes.Equal(a, b) || bytes.Equal(a, c) || !bytes.HasPrefix(a, []byte(FeedStatementHeader+"\n")) {
		t.Fatal("the statement does not bind the version and the bytes")
	}
	if _, err := FeedStatement("1\nversion 9", nil); err == nil {
		t.Fatal("a version with a new line was accepted")
	}
}

func TestNewerVersion(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{{"2026.11.30.1", "2026.11.29.4", true}, {"2026.11.29.10", "2026.11.29.9", true}, {"1", "", true}, {"1", "1", false}, {"1.2", "1.10", false}} {
		if got := NewerVersion(c.a, c.b); got != c.want {
			t.Errorf("NewerVersion(%q, %q) = %v", c.a, c.b, got)
		}
	}
}

func TestParseResponse_Clamped(t *testing.T) {
	r, err := ParseResponse([]byte(`{"accepted":900,"rejected":[{"index":1,"reason":"bad\u0007 quote"}]}`), 3)
	if err != nil || r.Accepted != 3 || r.Rejected[0].Reason != "bad quote" {
		t.Fatalf("%+v %v", r, err)
	}
}

func FuzzParseFeed(f *testing.F) {
	b, _ := json.Marshal(Feed{Schema: FeedSchema, Version: "1", Items: []FeedItem{{Item: validItem(), Contributors: 1}}})
	f.Add(b)
	f.Fuzz(func(t *testing.T, data []byte) {
		feed, _, err := ParseFeed(data)
		if err != nil {
			return
		}
		for _, it := range feed.Items {
			if it.Validate() != nil {
				t.Fatal("an invalid item was returned")
			}
		}
	})
}

func TestItemKey_ChangesWithTheClaimOnly(t *testing.T) {
	base := ItemKey(validItem())
	if len(base) != 64 || ItemKey(validItem()) != base {
		t.Fatalf("the key is not a stable sha256 hex: %q", base)
	}
	same := map[string]func(*Item){
		"researched at": func(i *Item) { i.ResearchedAt = "2026-11-29" },
		"page fetched":  func(i *Item) { i.PageFetched = "2026-11-29" },
		"model":         func(i *Item) { i.Model = "gpt-5" },
		"quote check":   func(i *Item) { i.QuoteCheck = QuotePerson },
		"scope note":    func(i *Item) { i.Scope.Note = "another note" },
		"nil and empty ranges": func(i *Item) {
			i.Ranges = nil
		},
	}
	for name, edit := range same {
		it := validItem()
		edit(&it)
		want := base
		if name == "nil and empty ranges" {
			e := validItem()
			e.Ranges = []Range{}
			want = ItemKey(e)
		}
		if got := ItemKey(it); got != want {
			t.Errorf("%s changed the key", name)
		}
	}
	changed := map[string]func(*Item){
		"cve":             func(i *Item) { i.CVE = "CVE-2014-6271" },
		"cpe":             func(i *Item) { i.Product.CPE = "cpe:2.3:a:gnu:readline" },
		"purl":            func(i *Item) { i.Product.Purl = "pkg:deb/debian/bash" },
		"line":            func(i *Item) { i.Line = "5.2" },
		"line rule":       func(i *Item) { i.LineRule = LineRule + 1 },
		"verdict":         func(i *Item) { i.Verdict = VerdictAffected },
		"scheme":          func(i *Item) { i.Scheme = "vmware-esxi/1" },
		"applies to":      func(i *Item) { i.AppliesTo = AppliesLine },
		"range fixed":     func(i *Item) { i.Ranges[0].Fixed = "4.3.31" },
		"range added":     func(i *Item) { i.Ranges = append(i.Ranges, Range{Introduced: "5.0", Fixed: "5.0.1"}) },
		"scope fixed":     func(i *Item) { i.Scope.FixedIn = "4.3.31" },
		"scope intro":     func(i *Item) { i.Scope.Introduced = "4.0" },
		"scope last":      func(i *Item) { i.Scope.LastAffected = "4.3.29" },
		"basis":           func(i *Item) { i.Basis = BasisInferred },
		"reason":          func(i *Item) { i.Reason = ReasonOther },
		"url":             func(i *Item) { i.URL = "https://bugzilla.example.org/show_bug.cgi?id=1" },
		"quote":           func(i *Item) { i.Quote = "Fixed in 4.3p31." },
		"record modified": func(i *Item) { i.RecordModified = "2026-11-21T08:59:00Z" },
	}
	for name, edit := range changed {
		it := validItem()
		edit(&it)
		if ItemKey(it) == base {
			t.Errorf("a change of the %s kept the key", name)
		}
	}
}
