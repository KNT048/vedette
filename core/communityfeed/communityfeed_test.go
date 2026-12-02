package communityfeed

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

func validClaim() Claim {
	return Claim{
		Fact: Fact{CVE: "CVE-2014-6278", Product: Product{CPE: "cpe:2.3:a:gnu:bash"}, Scheme: SchemeDotted, Status: StatusAffected, Scope: ScopeRange,
			Introduced: "0", Fixed: "4.3p30"},
		URL: "https://bugzilla.example.org/show_bug.cgi?id=1147414", Quote: "This parser bug was corrected upstream in bash 4.3p30.",
		QuoteCheck: QuoteTool, Model: "claude-haiku", ResearchedAt: "2026-11-28", RecordModified: "2026-11-20T08:59:00Z",
	}
}

func TestValidate_AcceptsTheExampleAndRefusesEachBadField(t *testing.T) {
	if err := validClaim().Validate(); err != nil {
		t.Fatalf("valid claim refused: %v", err)
	}
	good := map[string]func(*Claim){
		"last affected":         func(c *Claim) { c.Fixed, c.LastAffected = "", "4.3p29" },
		"one release":           func(c *Claim) { c.Introduced, c.Fixed, c.LastAffected = "4.3p29", "", "4.3p29" },
		"open range":            func(c *Claim) { c.Introduced, c.Fixed = "4.3", "" },
		"unaffected range":      func(c *Claim) { c.Status, c.Introduced = StatusUnaffected, "4.3" },
		"default unaffected":    func(c *Claim) { c.Status, c.Scope, c.Introduced, c.Fixed = StatusUnaffected, ScopeDefault, "", "" },
		"default affected":      func(c *Claim) { c.Scope, c.Introduced, c.Fixed = ScopeDefault, "", "" },
		"unaffected from 0 end": func(c *Claim) { c.Status, c.Fixed, c.LastAffected = StatusUnaffected, "", "4.2" },
	}
	for name, f := range good {
		c := validClaim()
		f(&c)
		if err := c.Validate(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	bad := map[string]func(*Claim){
		"cve":                   func(c *Claim) { c.CVE = "CVE-14-1" },
		"no product id":         func(c *Claim) { c.Product = Product{} },
		"cpe with a version":    func(c *Claim) { c.Product.CPE = "cpe:2.3:a:gnu:bash:5.2.21" },
		"purl with a version":   func(c *Claim) { c.Product.Purl = "pkg:deb/debian/bash@5.2" },
		"status unknown":        func(c *Claim) { c.Status = "unknown" },
		"status fixed":          func(c *Claim) { c.Status = "fixed" },
		"scope line":            func(c *Claim) { c.Scope = "line" },
		"default with a bound":  func(c *Claim) { c.Scope = ScopeDefault },
		"range from nothing":    func(c *Claim) { c.Introduced = "" },
		"two ends":              func(c *Claim) { c.LastAffected = "4.3p29" },
		"empty range":           func(c *Claim) { c.Introduced = "4.3p30" },
		"an end of 0":           func(c *Claim) { c.Fixed = "0" },
		"unaffected from 0":     func(c *Claim) { c.Status, c.Fixed = StatusUnaffected, "" },
		"quote unchecked":       func(c *Claim) { c.QuoteCheck = "not_found" },
		"quote by a person":     func(c *Claim) { c.QuoteCheck = "person" },
		"quote too long":        func(c *Claim) { c.Quote = strings.Repeat("a", 301) },
		"quote too short":       func(c *Claim) { c.Quote = "4.3p30 fix" },
		"quote control char":    func(c *Claim) { c.Quote = "fixed in bash\x00 4.3p30" },
		"url private address":   func(c *Claim) { c.URL = "https://10.0.0.5/advisory" },
		"url single label":      func(c *Claim) { c.URL = "https://intranet/advisory" },
		"url local suffix":      func(c *Claim) { c.URL = "https://wiki.corp/advisory" },
		"url with a token":      func(c *Claim) { c.URL = "https://vendor.example.com/a?access_token=abc" },
		"url with a user":       func(c *Claim) { c.URL = "https://admin@vendor.example.com/a" },
		"record date":           func(c *Claim) { c.RecordModified = "yesterday" },
		"research date":         func(c *Claim) { c.ResearchedAt = "2026-11-31" },
		"model id not family":   func(c *Claim) { c.Model = "My Company Model" },
		"version too long":      func(c *Claim) { c.Fixed = strings.Repeat("9", 65) },
		"hidden format letter":  func(c *Claim) { c.Quote = "fixed upstream in\u202e bash 4.3" },
		"scheme not known":      func(c *Claim) { c.Scheme = "tomcat/1" },
		"scheme rule not known": func(c *Claim) { c.Scheme = "dotted/2" },
		"fix not canonical":     func(c *Claim) { c.Fixed = "v4.3.30" },
		"start not canonical":   func(c *Claim) { c.Introduced = "4.03" },
		"milestone":             func(c *Claim) { c.Fixed = "9.0.0.M1" },
		"scheme of the other":   func(c *Claim) { c.Scheme = "juniper-junos/1" },
	}
	for name, f := range bad {
		c := validClaim()
		f(&c)
		if err := c.Validate(); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: accepted", name)
		}
	}
}

// The relay applies every rule but the scheme being known and the bounds being canonical: those fail last, after every field the
// relay checks, so both name the same first failure.
func TestValidate_TheRulesOnlyThisPackageKnowsComeLast(t *testing.T) {
	c := validClaim()
	c.Scheme, c.Model = "tomcat/1", "Bad Model"
	if err := c.Validate(); err == nil || !strings.HasSuffix(err.Error(), ": model") {
		t.Fatalf("%v, want model", err)
	}
	c.Model = "claude-haiku"
	if err := c.Validate(); err == nil || !strings.HasSuffix(err.Error(), ": scheme: not known") {
		t.Fatalf("%v, want scheme: not known", err)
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

func TestEncode_DropsInvalidDedupsSortsAndCaps(t *testing.T) {
	c, _ := NewContributor(rand.Reader)
	bad := validClaim()
	bad.Status = "unsure"
	unnamed := validClaim()
	unnamed.Fixed = "4.3p31" // the quote names 4.3p30 only
	later := validClaim()
	later.CVE = "CVE-2014-6271"
	claims := []Claim{later, validClaim(), bad, unnamed, validClaim()}
	body, covered, dropped, err := Encode(c, "0.1.12", claims)
	if err != nil || dropped != 2 || len(covered) != 3 {
		t.Fatalf("dropped %d, covered %d: %v", dropped, len(covered), err)
	}
	var sub Submission
	if err := json.Unmarshal(body, &sub); err != nil || sub.Schema != Schema || sub.Contributor != c {
		t.Fatalf("body does not read back: %v", err)
	}
	if len(sub.Claims) != 2 || sub.Claims[0].CVE != "CVE-2014-6271" || sub.Claims[1].CVE != "CVE-2014-6278" {
		t.Fatalf("each fact once, sorted by fact: %+v", sub.Claims)
	}
	var many []Claim
	for i := range 700 {
		cl := validClaim()
		cl.CVE = fmt.Sprintf("CVE-2026-%05d", i)
		cl.Quote = "fixed in bash 4.3p30 " + strings.Repeat("q", 279)
		many = append(many, cl)
	}
	body, covered, _, err = Encode(c, "0.1.12", many)
	if err != nil || len(covered) > MaxClaims || len(body) > MaxBody || len(covered) == 0 || covered[0].CVE != "CVE-2026-00000" {
		t.Fatalf("covered %d, body %d: %v", len(covered), len(body), err)
	}
	if _, _, _, err := Encode("box-01", "0.1", claims); err == nil {
		t.Fatal("a contributor id that is not random was accepted")
	}
}

func TestParseFeed_FailClosedAndDropsBadClaims(t *testing.T) {
	good := FeedClaim{Claim: validClaim(), Contributors: 2}
	bad := FeedClaim{Claim: validClaim(), Contributors: 0}
	unnamed := FeedClaim{Claim: validClaim(), Contributors: 2}
	unnamed.Fixed = "4.3p31"
	b, _ := json.Marshal(Feed{Schema: FeedSchema, Version: "2026.11.29.1", Claims: []FeedClaim{good, bad, unnamed}})
	f, dropped, err := ParseFeed(b)
	if err != nil || len(f.Claims) != 1 || dropped != 2 {
		t.Fatalf("claims %d dropped %d err %v", len(f.Claims), dropped, err)
	}
	for name, data := range map[string][]byte{
		"schema":        bytes.Replace(b, []byte(FeedSchema), []byte("vedette.research.feed.v1"), 1),
		"unknown field": bytes.Replace(b, []byte(`"schema"`), []byte(`"extra":1,"schema"`), 1),
		"trailing":      append(slicesClone(b), []byte(`{}`)...),
		"not json":      []byte("<html>"),
	} {
		if _, _, err := ParseFeed(data); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	extra := bytes.Replace(b, []byte(`"contributors":2`), []byte(`"contributors":2,"line":"4.3"`), 1)
	if f, dropped, err := ParseFeed(extra); err != nil || len(f.Claims) != 0 || dropped != 3 {
		t.Fatalf("a claim with an unknown field was kept: %d %d %v", len(f.Claims), dropped, err)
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
	b, _ := json.Marshal(Feed{Schema: FeedSchema, Version: "1", Claims: []FeedClaim{{Claim: validClaim(), Contributors: 1}}})
	f.Add(b)
	f.Fuzz(func(t *testing.T, data []byte) {
		feed, _, err := ParseFeed(data)
		if err != nil {
			return
		}
		for _, c := range feed.Claims {
			if !Sendable(c.Claim) {
				t.Fatal("an invalid claim was returned")
			}
		}
	})
}

func TestClaimKey_ChangesWithTheClaimOnly(t *testing.T) {
	base := ClaimKey(validClaim())
	if len(base) != 64 || ClaimKey(validClaim()) != base {
		t.Fatalf("the key is not a stable sha256 hex: %q", base)
	}
	for name, edit := range map[string]func(*Claim){
		"researched at": func(c *Claim) { c.ResearchedAt = "2026-11-29" },
		"model":         func(c *Claim) { c.Model = "gpt-5" },
		"quote check":   func(c *Claim) { c.QuoteCheck = QuoteLive },
	} {
		c := validClaim()
		edit(&c)
		if ClaimKey(c) != base || GroupKey(c.Fact) != GroupKey(validClaim().Fact) {
			t.Errorf("%s changed the key", name)
		}
	}
	for name, edit := range map[string]func(*Claim){
		"cve":             func(c *Claim) { c.CVE = "CVE-2014-6271" },
		"cpe":             func(c *Claim) { c.Product.CPE = "cpe:2.3:a:gnu:readline" },
		"purl":            func(c *Claim) { c.Product.Purl = "pkg:deb/debian/bash" },
		"scheme":          func(c *Claim) { c.Scheme = "vmware-esxi/1" },
		"status":          func(c *Claim) { c.Status = StatusUnaffected },
		"scope":           func(c *Claim) { c.Scope = ScopeDefault },
		"introduced":      func(c *Claim) { c.Introduced = "4.0" },
		"fixed":           func(c *Claim) { c.Fixed = "4.3p31" },
		"last affected":   func(c *Claim) { c.Fixed, c.LastAffected = "", "4.3p30" },
		"url":             func(c *Claim) { c.URL = "https://bugzilla.example.org/show_bug.cgi?id=1" },
		"quote":           func(c *Claim) { c.Quote = "Fixed upstream in bash 4.3p30." },
		"record modified": func(c *Claim) { c.RecordModified = "2026-11-21T08:59:00Z" },
	} {
		c := validClaim()
		edit(&c)
		if ClaimKey(c) == base {
			t.Errorf("a change of the %s kept the key", name)
		}
	}
	// the evidence is no part of the fact
	c := validClaim()
	c.URL, c.Quote, c.RecordModified = "https://bugzilla.example.org/show_bug.cgi?id=1", "Fixed upstream in bash 4.3p30.", "2026-11-21T08:59:00Z"
	if GroupKey(c.Fact) != GroupKey(validClaim().Fact) {
		t.Fatal("the evidence changed the fact")
	}
}
