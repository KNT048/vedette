package feeds

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/core/communityfeed"
	"github.com/knt048/vedette/core/observe"
	"github.com/knt048/vedette/core/store"
)

// identityNow is the day the identity tests store their records on (inside the reporting window of every record they write).
var identityNow = time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)

// cnaEntry is a CNA list entry in the published form, with addresses.
type cnaEntry struct {
	short, org, types string
	mails, links      []string
}

func cnaListWith(t testing.TB, entries ...cnaEntry) []byte {
	t.Helper()
	var out []map[string]any
	for _, e := range entries {
		var mails, links []any
		for _, m := range e.mails {
			mails = append(mails, map[string]any{"label": "Email", "emailAddr": m})
		}
		for _, l := range e.links {
			links = append(links, map[string]any{"label": "Advisories", "url": l})
		}
		out = append(out, map[string]any{
			"shortName": e.short, "cnaID": "CNA-2026-0001", "organizationName": e.org, "scope": e.org + " products only.",
			"contact":            []any{map[string]any{"email": mails, "contact": []any{}, "form": []any{}}},
			"disclosurePolicy":   []any{},
			"securityAdvisories": map[string]any{"alerts": []any{}, "advisories": links},
			"CNA":                map[string]any{"isRoot": false, "type": strings.Split(e.types, ","), "roles": []any{map[string]any{"role": "CNA"}}},
			"country":            "USA",
		})
	}
	b, err := json.Marshal(out)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// storeCNAList stores a list as a good pull of cve-cna-list does.
func storeCNAList(t testing.TB, db *store.DB, list []byte) {
	t.Helper()
	l, err := readCNAList(strings.NewReader(string(list)), cnaMaxBytes)
	if err != nil {
		t.Fatal(err)
	}
	write(t, db, func(tx *sql.Tx) error {
		if _, err := applyCNAList(t.Context(), tx, cnaFeedID, l.Rows); err != nil {
			return err
		}
		return applyIdentityContacts(t.Context(), tx, l.Domains)
	})
}

// storeIdentityRecords stores CVE JSON 5 records as the record reader does.
func storeIdentityRecords(t testing.TB, db *store.DB, raws map[string][]byte) {
	t.Helper()
	var recs []CVERecord
	for cve, raw := range raws {
		r, err := ParseCVERecord(raw, cve)
		if err != nil {
			t.Fatalf("%s: %v", cve, err)
		}
		recs = append(recs, r)
	}
	write(t, db, func(tx *sql.Tx) error {
		k, err := recordKeepOf(t.Context(), tx, identityNow, nil)
		if err != nil {
			return err
		}
		w, err := writeRecords(t.Context(), tx, recs, k, identityNow)
		if err == nil && w.Stored != len(recs) {
			err = fmt.Errorf("stored %d of %d records", w.Stored, len(recs))
		}
		return err
	})
}

// acmeRecord is a record of the given CNA naming one product of a vendor, citing refs.
func acmeRecord(cve, assigner, vendor, product string, refs ...string) []byte {
	var rs []string
	for _, r := range refs {
		rs = append(rs, `{"url":"`+r+`"}`)
	}
	return []byte(`{"dataType":"CVE_RECORD","dataVersion":"5.1","cveMetadata":{"cveId":"` + cve + `","state":"PUBLISHED","assignerShortName":"` +
		assigner + `","datePublished":"2026-10-01T10:00:00.000Z","dateUpdated":"2026-10-01T12:00:00.000Z"},"containers":{"cna":{"affected":[{"vendor":"` +
		vendor + `","product":"` + product + `","defaultStatus":"unaffected","versions":[{"version":"2.0","lessThan":"2.4.1","status":"affected","versionType":"semver"}]}],` +
		`"references":[` + strings.Join(rs, ",") + `]}}}`)
}

func sameProduct(a, b IdentityProduct) bool {
	return a.Vendor == b.Vendor && a.Product == b.Product && a.CPE == b.CPE && a.Records == b.Records && a.Fit == b.Fit && slices.Equal(a.Left, b.Left)
}

func rebuilt(t testing.TB, db *store.DB) identityStats {
	t.Helper()
	st, err := rebuildIdentity(t.Context(), db)
	if err != nil {
		t.Fatal(err)
	}
	return st
}

func candidates(t testing.TB, s *Store, q IdentityQuery) IdentityAnswer {
	t.Helper()
	a, err := s.IdentityCandidates(t.Context(), q)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func vendorsOf(a IdentityAnswer) []string {
	var out []string
	for _, v := range a.Vendors {
		out = append(out, v.CNA)
	}
	return out
}

// Hosts are one owner's when they share the registrable domain under the Public Suffix List, both sections: a vendor's repository
// host and its company domain under another top-level domain are two owners as far as names tell; a private suffix (github.io) is a
// suffix like com; an address, a suffix and what is not a DNS name have none.
func TestRegistrableDomain_FollowsThePublicSuffixList(t *testing.T) {
	t.Parallel()
	for host, want := range map[string]string{
		"repo.mongodb.org":         "mongodb.org",
		"www.mongodb.org":          "mongodb.org",
		"mongodb.com":              "mongodb.com",
		"downloads.mongodb.com":    "mongodb.com",
		"pkg.acme.example":         "acme.example",
		"Packages.Acme.Example.":   "acme.example",
		"widget.acme.co.uk":        "acme.co.uk",
		"acme.github.io":           "acme.github.io",
		"docs.acme.github.io":      "acme.github.io",
		"github.io":                "",
		"co.uk":                    "",
		"com":                      "",
		"192.0.2.10":               "",
		"localhost":                "",
		"":                         "",
		"acme widget.example":      "",
		"xn--bcher-kva.example":    "xn--bcher-kva.example",
		"ppa.launchpadcontent.net": "launchpadcontent.net",
	} {
		if got := registrableDomain(host); got != want {
			t.Errorf("registrableDomain(%q) = %q, want %q", host, got, want)
		}
	}
	if mailRegistrable("MongoDB Packaging <packaging@mongodb.com>") != "mongodb.com" || urlRegistrable("http://www.mongodb.org") != "mongodb.org" ||
		urlRegistrable("ftp://acme.example/x") != "" || mailRegistrable("acme.example") != "" {
		t.Error("address forms")
	}
}

// Of the CNA list the index keeps, for each CNA that may be a vendor, the registrable domains of its addresses: every e-mail domain,
// and every other address's domain unless more than two CNAs name it (a platform: a bug bounty service, a code host), where it counts
// only for a CNA with an e-mail address there. A researcher CNA gets no row. Only domains are kept, never an address.
func TestCNADomains_KeepOrganizationsDomainsNotPlatforms(t *testing.T) {
	t.Parallel()
	l, err := readCNAList(strings.NewReader(string(cnaListWith(t,
		cnaEntry{"acme", "Acme Corp", "Vendor", []string{"psirt@acme.example"}, []string{"https://support.acme.example/security", "https://bounty.example/acme"}},
		cnaEntry{"beta", "Beta Systems", "Vendor,Open Source", []string{"sec@beta.example"}, []string{"https://bounty.example/beta", "https://beta-docs.example/"}},
		cnaEntry{"gamma", "Gamma", "Open Source", nil, []string{"https://bounty.example/gamma", "https://gamma.example/advisories"}},
		cnaEntry{"bounty", "Bounty Platform Inc.", "Vendor", []string{"cna@bounty.example"}, []string{"https://bounty.example/bounty"}},
		cnaEntry{"labx", "Labx Research", "Researcher", []string{"cna@labx.example"}, nil},
		cnaEntry{"odd", "Odd Ltd", "Vendor", []string{"not-an-address", "a@192.0.2.1"}, []string{"javascript:alert(1)", "https://co.uk/"}},
	))), cnaMaxBytes)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, d := range l.Domains {
		got = append(got, d.Short+" "+d.Domain)
	}
	want := []string{"acme acme.example", "beta beta-docs.example", "beta beta.example", "bounty bounty.example", "gamma gamma.example"}
	if !slices.Equal(got, want) {
		t.Errorf("contact rows %q, want %q", got, want)
	}
	// a contact field of another shape is read as no address; the list stays readable
	broken := strings.Replace(string(cnaListWith(t, cnaEntry{"acme", "Acme Corp", "Vendor", []string{"psirt@acme.example"}, nil})), `"contact":[`, `"contact":"x","was":[`, 1)
	if l, err := readCNAList(strings.NewReader(broken), cnaMaxBytes); err != nil || len(l.Rows) != 1 || len(l.Domains) != 0 {
		t.Errorf("a contact field of another shape: %v %+v", err, l)
	}
}

// A vendor CNA whose scope also takes others' reports "unless covered by the scope of another CNA" is still the vendor of its own
// products: the wording limits which CVEs it assigns, not who makes what it ships. Its domains stay its own, its organization name
// still matches a label, and its own records' products are its candidates.
func TestIdentityCandidates_AVendorWhoseScopeDefersToOtherCNAsKeepsItsDomains(t *testing.T) {
	t.Parallel()
	s, db := newStore(t)
	list := strings.Replace(string(cnaListWith(t, cnaEntry{"hashicorp", "HashiCorp, Inc.", "Vendor", []string{"security@hashicorp.example"},
		[]string{"https://discuss.hashicorp.example/c/security"}})), `"scope":"HashiCorp, Inc. products only."`,
		`"scope":"HashiCorp products and vulnerabilities discovered by HashiCorp unless covered by the scope of another CNA."`, 1)
	if !strings.Contains(list, "another CNA") {
		t.Fatal("scope not set")
	}
	storeCNAList(t, db, []byte(list))
	storeIdentityRecords(t, db, map[string][]byte{
		"CVE-2026-7001": acmeRecord("CVE-2026-7001", "hashicorp", "HashiCorp", "Vault"),
		"CVE-2026-7002": acmeRecord("CVE-2026-7002", "hashicorp", "HashiCorp", "Consul"),
	})
	rebuilt(t, db)
	a := candidates(t, s, IdentityQuery{Package: "vault", Maint: "hashicorp.example", Label: "HashiCorp"})
	if len(a.Vendors) != 1 || a.Vendors[0].CNA != "hashicorp" || a.Vendors[0].Organization != "HashiCorp, Inc." {
		t.Fatalf("vendors %+v", a.Vendors)
	}
	v := a.Vendors[0]
	want := []IdentitySignal{{IdentityMaintainer, "hashicorp.example", IdentityViaContact}, {IdentityLabel, "", IdentityViaOrganization}}
	if !slices.Equal(v.Signals, want) {
		t.Errorf("signals %+v", v.Signals)
	}
	if len(v.Products) != 2 || v.Products[0].Product != "vault" || v.Products[0].Fit != 1 {
		t.Errorf("products %+v", v.Products)
	}
}

// The synthetic vendor of a vendor repository: Acme's CNA lists acme.example and writes the records of "Widget Server"; a package
// acme-widget-server whose maintainer is at acme.example gets Acme and Widget Server, the product its name spells. A maintainer at a
// distribution's domain gets nothing, even with the distribution's own CNA in the list. Two CNAs sharing a domain are both returned
// (the tie is the caller's). A package with no metadata gets nothing.
func TestIdentityCandidates_SyntheticVendorRepository(t *testing.T) {
	t.Parallel()
	s, db := newStore(t)
	storeCNAList(t, db, cnaListWith(t,
		cnaEntry{"acme", "Acme Corp", "Vendor", []string{"psirt@acme.example"}, []string{"https://support.acme.example/advisories"}},
		cnaEntry{"betasys", "Beta Systems Inc.", "Vendor", []string{"security@beta.example"}, nil},
		cnaEntry{"betalabs", "Beta Labs", "Vendor", []string{"cna@beta.example"}, nil},
		cnaEntry{"debian", "Debian GNU/Linux", "Vendor,Open Source", []string{"security@debian.org"}, []string{"https://www.debian.org/security/"}},
		cnaEntry{"labx", "Labx Research", "Researcher", []string{"cna@labx.example"}, nil},
	))
	storeIdentityRecords(t, db, map[string][]byte{
		"CVE-2026-5001": acmeRecord("CVE-2026-5001", "acme", "Acme", "Widget Server"),
		"CVE-2026-5002": acmeRecord("CVE-2026-5002", "acme", "Acme Corp", "Widget Agent"),
		"CVE-2026-5003": acmeRecord("CVE-2026-5003", "labx", "Acme", "Widget Console"), // a researcher's record: not Acme's own word
		"CVE-2026-5004": acmeRecord("CVE-2026-5004", "betasys", "Beta Systems", "Relay"),
		"CVE-2026-5005": acmeRecord("CVE-2026-5005", "betalabs", "Beta Labs", "Probe"),
		"CVE-2026-5006": acmeRecord("CVE-2026-5006", "debian", "Debian", "adequate"),
	})
	st := rebuilt(t, db)
	if st.Contacts != 4 || st.Products != 5 || st.References != 0 {
		t.Errorf("index %+v, want 4 contacts and 5 products", st)
	}
	if again := rebuilt(t, db); again.Written != 0 {
		t.Errorf("a rebuild with nothing changed wrote %d rows", again.Written)
	}

	a := candidates(t, s, IdentityQuery{Package: "acme-widget-server", Source: "acme-widget", Maint: "acme.example", Home: "www.acme.example"})
	if len(a.Vendors) != 1 || a.Vendors[0].CNA != "acme" || a.Vendors[0].Organization != "Acme Corp" {
		t.Fatalf("vendors %+v", a.Vendors)
	}
	v := a.Vendors[0]
	wantSig := []IdentitySignal{{IdentityMaintainer, "acme.example", IdentityViaContact}, {IdentityHomepage, "acme.example", IdentityViaContact}}
	if !slices.Equal(v.Signals, wantSig) {
		t.Errorf("signals %+v", v.Signals)
	}
	if len(v.Products) != 2 || !sameProduct(v.Products[0], IdentityProduct{Vendor: "acme", Product: "widgetserver", Records: 1, Fit: 2}) ||
		v.Products[1].Product != "widgetagent" || v.Products[1].Fit != -1 {
		t.Errorf("products %+v", v.Products)
	}

	if a := candidates(t, s, IdentityQuery{Package: "acme-widget-server", Maint: "debian.org", Home: "acme-widget.example"}); len(a.Vendors) != 0 ||
		!slices.Equal(a.Distribution, []string{IdentityMaintainer}) {
		t.Errorf("a maintainer at debian.org: %+v", a)
	}
	if a := candidates(t, s, IdentityQuery{Package: "adequate", Label: "Debian GNU/Linux"}); len(a.Vendors) != 0 {
		t.Errorf("a label naming the distribution's CNA: %+v", a)
	}
	if a := candidates(t, s, IdentityQuery{Package: "beta-relay", Maint: "lists.beta.example"}); !slices.Equal(vendorsOf(a), []string{"betalabs", "betasys"}) {
		t.Errorf("two CNAs of one domain: %v", vendorsOf(a))
	}
	if a := candidates(t, s, IdentityQuery{Package: "acme-widget-server"}); len(a.Vendors) != 0 || len(a.Distribution) != 0 {
		t.Errorf("no metadata: %+v", a)
	}
	if a := candidates(t, s, IdentityQuery{Package: "acme-widget-server", Maint: "labx.example"}); len(a.Vendors) != 0 {
		t.Errorf("a researcher CNA's domain: %+v", a)
	}
	if a := candidates(t, s, IdentityQuery{Package: "widget", Label: "ACME CORP"}); !slices.Equal(vendorsOf(a), []string{"acme"}) ||
		a.Vendors[0].Signals[0] != (IdentitySignal{Field: IdentityLabel, Via: IdentityViaOrganization}) {
		t.Errorf("a vendor label: %+v", a)
	}

	// a record gone from the catalogue takes its product out of the index at the next rebuild
	write(t, db, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(t.Context(), `DELETE FROM feeds_cve WHERE cve = 'CVE-2026-5002'`)
		return err
	})
	if st := rebuilt(t, db); st.Products != 4 || st.Written != 1 {
		t.Errorf("after a record left: %+v", st)
	}
}

// A domain that many unrelated organizations use (a code host, a mailing list service) points at no one, even when a CNA's own
// address is there: vendor repositories set a code host as the Homepage of many packages (Docker's compose and buildx plugins,
// MongoDB's shell, most of HashiCorp's tools) and a GitHub noreply address as the Maintainer (Caddy), and the code host's own CNA
// writes records only for its hosted service, never for a package. Counted as a signal, it ties the package's real vendor with the
// code host's CNA, or makes the code host the only vendor of a package it did not make.
func TestIdentityCandidates_SharedHostingDomainsPointAtNoOne(t *testing.T) {
	t.Parallel()
	s, db := newStore(t)
	storeCNAList(t, db, cnaListWith(t,
		cnaEntry{"acme", "Acme Corp", "Vendor", []string{"psirt@acme.example"}, nil},
		cnaEntry{"github_p", "GitHub, Inc. (Products Only)", "Vendor", []string{"product-cna@github.com"}, nil},
		cnaEntry{"jenkins", "Jenkins Project", "Open Source", []string{"jenkinsci-cert@googlegroups.com"}, []string{"https://www.jenkins.io/security/"}},
	))
	storeIdentityRecords(t, db, map[string][]byte{
		"CVE-2026-5101": acmeRecord("CVE-2026-5101", "acme", "Acme", "Compose"),
		"CVE-2026-5102": acmeRecord("CVE-2026-5102", "github_p", "GitHub", "Enterprise Server"),
	})
	rebuilt(t, db)
	if a := candidates(t, s, IdentityQuery{Package: "acme-compose-plugin", Maint: "acme.example", Home: "github.com", Repo: "download.acme.example"}); !slices.Equal(vendorsOf(a), []string{"acme"}) {
		t.Errorf("a vendor's package with its homepage on a code host: %v", vendorsOf(a))
	}
	for _, q := range []IdentityQuery{
		{Package: "caddy", Maint: "users.noreply.github.com", Home: "caddyserver.example"},
		{Package: "widget-tool", Home: "github.com", Repo: "widget.example"},
		{Package: "widget-tool", Home: "gitlab.com"},
		{Package: "widget-tool", Maint: "googlegroups.com"},
	} {
		if a := candidates(t, s, q); len(a.Vendors) != 0 {
			t.Errorf("%+v: vendors %v, want none", q, vendorsOf(a))
		}
	}
}

// The case the index exists for, on the real data: MongoDB's CNA list entry and two of its CVE records (CVE-2025-14847, exploited,
// vendor "MongoDB Inc.", product "MongoDB Server", no packageName, CPE or purl), and the control fields of mongodb-org-server from
// MongoDB's own apt repository (Maintainer "MongoDB Packaging <packaging@mongodb.com>", Homepage http://www.mongodb.org, the
// repository repo.mongodb.org, archive Origin "mongodb"). The maintainer's domain is the CNA's own address; mongodb.org is not
// mongodb.com, and reaches the CNA only through its own records, which cite MongoDB's issue tracker at jira.mongodb.org. The product
// the package name spells comes first.
func TestIdentityCandidates_MongoDBServerFromItsVendorRepository(t *testing.T) {
	t.Parallel()
	s, db := newStore(t)
	storeCNAList(t, db, []byte(testFile(t, "identity/cnas.json")))
	recs := map[string][]byte{}
	for _, cve := range []string{"CVE-2025-14847", "CVE-2025-14345"} {
		recs[cve] = []byte(testFile(t, "identity/"+cve+".json"))
	}
	storeIdentityRecords(t, db, recs)
	st := rebuilt(t, db)
	if st.Contacts != 3 || st.References != 1 || st.Products != 1 {
		t.Errorf("index %+v, want 3 contacts (debian, mongodb, zabbix), 1 reference (mongodb.org), 1 product", st)
	}
	q := IdentityQuery{
		Package: "mongodb-org-server", Source: "mongodb-org",
		Maint: observe.MailDomain("MongoDB Packaging <packaging@mongodb.com>"), Home: observe.URLHost("http://www.mongodb.org"),
		Repo: "repo.mongodb.org", Label: "mongodb",
	}
	a := candidates(t, s, q)
	if len(a.Vendors) != 1 || a.Vendors[0].CNA != "mongodb" || a.Vendors[0].Organization != "MongoDB, Inc." {
		t.Fatalf("vendors %+v", a.Vendors)
	}
	v := a.Vendors[0]
	want := []IdentitySignal{
		{IdentityMaintainer, "mongodb.com", IdentityViaContact},
		{IdentityHomepage, "mongodb.org", IdentityViaReference},
		{IdentityRepository, "mongodb.org", IdentityViaReference},
		{IdentityLabel, "", IdentityViaOrganization},
	}
	if !slices.Equal(v.Signals, want) {
		t.Errorf("signals %+v, want %+v", v.Signals, want)
	}
	if len(v.Products) != 1 || !sameProduct(v.Products[0], IdentityProduct{Vendor: "mongodb", Product: "server", Records: 2, Fit: 1, Left: []string{"org"}}) {
		t.Errorf("products %+v", v.Products)
	}
	// the repository host alone, without the records' citations, names no one: mongodb.org is not the CNA's address
	write(t, db, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(t.Context(), `DELETE FROM feeds_cve_ref`)
		return err
	})
	rebuilt(t, db)
	if a := candidates(t, s, IdentityQuery{Package: "mongodb-org-server", Repo: "repo.mongodb.org"}); len(a.Vendors) != 0 {
		t.Errorf("repository host alone: %+v", a)
	}
	if a := candidates(t, s, IdentityQuery{Package: "mongodb-org-server", Maint: "mongodb.com"}); !slices.Equal(vendorsOf(a), []string{"mongodb"}) {
		t.Errorf("maintainer alone: %+v", a)
	}
}

// A domain the CNA's own records cite becomes its reference only when its records are nearly all of those citing it: a code host
// many CNAs cite is no one's, and a record the CNA wrote about another vendor's product does not count.
func TestIdentityReferences_OnlyADomainTheCNAsOwnRecordsHold(t *testing.T) {
	t.Parallel()
	s, db := newStore(t)
	storeCNAList(t, db, cnaListWith(t,
		cnaEntry{"acme", "Acme Corp", "Vendor", []string{"psirt@acme.example"}, nil},
		cnaEntry{"zeta", "Zeta", "Vendor", []string{"psirt@zeta.example"}, nil},
	))
	storeIdentityRecords(t, db, map[string][]byte{
		"CVE-2026-6001": acmeRecord("CVE-2026-6001", "acme", "Acme", "Widget", "https://issues.acme-project.example/W-1", "https://code.example/acme/widget"),
		"CVE-2026-6002": acmeRecord("CVE-2026-6002", "acme", "Acme", "Widget", "https://issues.acme-project.example/W-2", "https://code.example/acme/widget"),
		"CVE-2026-6003": acmeRecord("CVE-2026-6003", "acme", "Other Vendor", "Thing", "https://blog.other.example/a", "https://blog.other.example/b"),
		"CVE-2026-6004": acmeRecord("CVE-2026-6004", "acme", "Other Vendor", "Thing", "https://blog.other.example/c"),
		"CVE-2026-6005": acmeRecord("CVE-2026-6005", "zeta", "Zeta", "Gate", "https://code.example/zeta/gate"),
		"CVE-2026-6006": acmeRecord("CVE-2026-6006", "zeta", "Zeta", "Gate", "https://code.example/zeta/gate2"),
	})
	rebuilt(t, db)
	var got []string
	rows, err := db.Reader().QueryContext(t.Context(), `SELECT cna || ' ' || domain || ' ' || records FROM feeds_identity WHERE kind = 'reference' ORDER BY 1`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			t.Fatal(err)
		}
		got = append(got, s)
	}
	if err := rows.Close(); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got, []string{"acme acme-project.example 2"}) {
		t.Errorf("references %q", got)
	}
	if a := candidates(t, s, IdentityQuery{Package: "widget", Home: "code.example"}); len(a.Vendors) != 0 {
		t.Errorf("a code host: %+v", a)
	}
}

// The CNA list's pull writes the contact rows and rebuilds the index; a box whose stored list predates the contact rows reads the
// list whole once instead of conditionally.
func TestCNAList_PullFillsTheIdentityIndex(t *testing.T) {
	t.Parallel()
	e, o := pullEnv(t)
	e.only(cnaFeedID)
	e.setURL(cnaFeedID, o.url("/cnas.json"))
	o.body("/cnas.json", `"c1"`, string(cnaListWith(t, cnaEntry{"acme", "Acme Corp", "Vendor", []string{"psirt@acme.example"}, nil})))
	if c, b := e.fetch(cnaFeedID); c != 200 || at(b, "status") != "ok" {
		t.Fatalf("%d %v", c, b)
	}
	if n := count(t, e.db, `SELECT count(*) FROM feeds_identity WHERE kind = 'contact' AND cna = 'acme' AND domain = 'acme.example'`); n != 1 {
		t.Fatalf("%d contact rows", n)
	}
	write(t, e.db, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(t.Context(), `DELETE FROM feeds_identity`)
		return err
	})
	e.setNow(e.clock().Add(8 * 24 * time.Hour))
	if c, b := e.fetch(cnaFeedID); c != 200 || at(b, "status") != "ok" {
		t.Fatalf("%d %v", c, b)
	}
	hits := o.all()
	if last := hits[len(hits)-1]; last.header.Get("If-None-Match") != "" {
		t.Errorf("a list stored without contact rows was asked conditionally: %v", last.header)
	}
	if n := count(t, e.db, `SELECT count(*) FROM feeds_identity WHERE kind = 'contact'`); n != 1 {
		t.Errorf("%d contact rows after the whole read", n)
	}
}

// Fit says how specific a product is for a package name; Left says what of the package's own name the product and vendor do not
// account for. A product named after the vendor fits an extension's package with 0, but leaves the extension's own word: the
// PostgreSQL project's apt repository ships postgresql-16 and postgresql-16-pgvector, and only the first is "PostgreSQL".
func TestProductFit(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		vendor, product, pkg, src string
		want                      int
		left                      []string
	}{
		{"acme", "widgetserver", "acme-widget-server", "", 2, nil},
		{"mongodb", "server", "mongodb-org-server", "mongodb-org", 1, []string{"org"}},
		{"mongodb", "mongodb", "mongodb-org-server", "", 0, []string{"org", "server"}},
		{"mongodb", "compass", "mongodb-org-server", "", -1, []string{"org", "server"}},
		{"zabbix", "agent2", "zabbix-agent2", "zabbix", 1, nil},
		{"acme", "widgetserver", "acme-widget-doc", "acme-widget-server", 2, []string{"widget", "doc"}},
		{"acme", "widgetserver", "acme-widget-doc", "", -1, []string{"widget", "doc"}},
		{"acme", "server", "", "", -1, nil},
		{"postgresql", "postgresql", "postgresql-16", "postgresql-16", 0, nil},
		{"postgresql", "postgresql", "postgresql-16-pgvector", "pgvector", 0, []string{"pgvector"}},
	} {
		got, left := productFit(c.vendor, c.product, [][]string{nameWords(c.pkg), nameWords(c.src)})
		if got != c.want || !slices.Equal(left, c.left) {
			t.Errorf("productFit(%q, %q, %q, %q) = %d %q, want %d %q", c.vendor, c.product, c.pkg, c.src, got, left, c.want, c.left)
		}
	}
}

// BenchmarkIdentityIndex measures a rebuild of the index over a catalogue the size of a box's (records of several hundred CNAs, each
// with ranges and references), one query, and the heap the index keeps once a rebuild is done (it keeps nothing: the index is read
// from the database for every query).
func BenchmarkIdentityIndex(b *testing.B) {
	const cnas, perCNA = 400, 50 // 20,000 records
	_, db := newStore(b)
	var entries []cnaEntry
	for i := range cnas {
		entries = append(entries, cnaEntry{fmt.Sprintf("v%03d", i), fmt.Sprintf("Vendor %03d Inc.", i), "Vendor",
			[]string{fmt.Sprintf("psirt@v%03d.example", i)}, []string{fmt.Sprintf("https://www.v%03d.example/security", i)}})
	}
	storeCNAList(b, db, cnaListWith(b, entries...))
	for i := range cnas {
		raws := map[string][]byte{}
		for j := range perCNA {
			cve := fmt.Sprintf("CVE-2026-%d", 100000+i*perCNA+j)
			raws[cve] = acmeRecord(cve, fmt.Sprintf("v%03d", i), fmt.Sprintf("Vendor %03d", i), fmt.Sprintf("Product %d", j%7),
				fmt.Sprintf("https://issues.v%03d.example/%d", i, j), "https://code.example/x")
		}
		storeIdentityRecords(b, db, raws)
	}
	s := NewStore(db)
	b.Run("rebuild", func(b *testing.B) {
		for b.Loop() {
			write(b, db, func(tx *sql.Tx) error {
				_, err := tx.ExecContext(b.Context(), `DELETE FROM feeds_identity WHERE kind <> 'contact'`)
				return err
			})
			if _, err := rebuildIdentity(b.Context(), db); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("query", func(b *testing.B) {
		for b.Loop() {
			if _, err := s.IdentityCandidates(b.Context(), IdentityQuery{Package: "v123-product-3", Maint: "v123.example", Home: "www.v123.example",
				Repo: "repo.code.example"}); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("retained", func(b *testing.B) {
		var before, after runtime.MemStats
		var st identityStats
		for b.Loop() {
			runtime.GC()
			runtime.ReadMemStats(&before)
			var err error
			if st, err = rebuildIdentity(b.Context(), db); err != nil {
				b.Fatal(err)
			}
			runtime.GC()
			runtime.ReadMemStats(&after)
		}
		b.ReportMetric((float64(after.HeapAlloc)-float64(before.HeapAlloc))/1024, "retained-KiB")
		b.ReportMetric(float64(st.Products+st.References+st.Contacts), "rows")
	})
}

// The records feed changes rows nearly every hour: its changes rebuild the index at most every identityRebuildEvery (the first after
// the box starts at once), after the pull's events; a change of the CNA list rebuilds it at once.
func TestIdentityRebuild_RecordsAtMostEverySixHoursTheCNAListAtOnce(t *testing.T) {
	t.Parallel()
	e, _ := pullEnv(t)
	storeCNAList(t, e.db, cnaListWith(t, cnaEntry{"acme", "Acme Corp", "Vendor", []string{"psirt@acme.example"}, nil}))
	products := func() int {
		return count(t, e.db, `SELECT count(*) FROM feeds_identity WHERE kind = 'product'`)
	}
	add := func(cve, product string) {
		storeIdentityRecords(t, e.db, map[string][]byte{cve: acmeRecord(cve, "acme", "Acme", product)})
		e.svc.identityWanted(cveOrgFeedID, false)
		e.svc.identityAfterPull(t.Context())
	}
	add("CVE-2026-8001", "Widget")
	if n := products(); n != 1 {
		t.Fatalf("first change after start: %d products", n)
	}
	add("CVE-2026-8002", "Gadget")
	if n := products(); n != 1 {
		t.Errorf("a second records change within the hour rebuilt the index: %d products", n)
	}
	e.svc.identityAfterPull(t.Context()) // nothing asked: nothing done
	e.setNow(e.clock().Add(identityRebuildEvery))
	e.svc.identityAfterPull(t.Context())
	if n := products(); n != 2 {
		t.Errorf("the waiting records change after %v: %d products", identityRebuildEvery, n)
	}
	storeIdentityRecords(t, e.db, map[string][]byte{"CVE-2026-8003": acmeRecord("CVE-2026-8003", "acme", "Acme", "Gizmo")})
	e.svc.identityWanted(cnaFeedID, true)
	e.svc.identityAfterPull(t.Context())
	if n := products(); n != 3 {
		t.Errorf("a CNA list change: %d products", n)
	}
}

// VendorDomains gives the registrable domains of the vendor's own CNA, found by its short name or its organization name, without a
// code host's domain; a researcher's CNA naming the vendor in its own name and a vendor the list does not hold give nothing.
func TestVendorDomains_TheVendorsOwnCNA(t *testing.T) {
	t.Parallel()
	s, db := newStore(t)
	storeCNAList(t, db, cnaListWith(t,
		cnaEntry{"f5", "F5, Inc.", "Vendor", []string{"f5sirt@f5.com"}, []string{"https://my.f5.com/manage/s/article/K4602"}},
		cnaEntry{"zz", "Zenith Widgets, Inc.", "Vendor", []string{"psirt@zenith.example"}, []string{"https://github.com/zenith/security"}},
		cnaEntry{"acmelab", "Acme Lab", "Researcher", []string{"cna@acmelab.example"}, nil},
	))
	for _, tc := range []struct {
		vendors []string
		want    []string
	}{
		{[]string{"f5"}, []string{"f5.com"}},
		{[]string{"F5"}, []string{"f5.com"}},
		{[]string{"zenith widgets"}, []string{"zenith.example"}},
		{[]string{"nobody", "zenith widgets, inc."}, []string{"zenith.example"}},
		{[]string{"acme lab"}, nil},
		{[]string{"acme"}, nil},
		{[]string{""}, nil},
		{nil, nil},
	} {
		got, err := s.VendorDomains(t.Context(), tc.vendors)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(got, tc.want) {
			t.Errorf("%q: %q, want %q", tc.vendors, got, tc.want)
		}
	}
}

// The CNA list read in memory (CNAIndex, the shared feed's aggregator) gives the same vendor domains as the stored list (Store,
// every box), but for a vendor whose scope also takes others' reports; it tells a vendor's own CNA and the sites its addresses name.
func TestCNAIndex_SameAnswerAsTheStoredList(t *testing.T) {
	t.Parallel()
	list := cnaListWith(t,
		cnaEntry{"f5", "F5, Inc.", "Vendor", []string{"f5sirt@f5.com"}, []string{"https://my.f5.com/manage/s/article/K4602"}},
		cnaEntry{"zz", "Zenith Widgets, Inc.", "Vendor", []string{"psirt@zenith.example"}, []string{"https://github.com/zenith/security"}},
		cnaEntry{"acmelab", "Acme Lab", "Researcher", []string{"cna@acmelab.example"}, nil},
		// a scope that defines itself against other CNAs' (the helper writes "<org> products only.")
		cnaEntry{"coord", "Coord Desk, or any other CNA's", "Vendor", []string{"cna@coord.example"}, nil},
	)
	s, db := newStore(t)
	storeCNAList(t, db, list)
	x, err := ReadCNAIndex(strings.NewReader(string(list)))
	if err != nil {
		t.Fatal(err)
	}
	for _, vendors := range [][]string{{"f5"}, {"F5"}, {"zenith widgets"}, {"nobody", "zenith widgets, inc."}, {"acme lab"}, {"acme"},
		{""}, nil} {
		want, err := s.VendorDomains(t.Context(), vendors)
		if err != nil {
			t.Fatal(err)
		}
		if got := x.VendorDomains(vendors); !slices.Equal(got, want) {
			t.Errorf("%q: %q, the stored list %q", vendors, got, want)
		}
	}
	// a vendor whose scope also takes others' reports keeps its domains in memory only (the aggregator reads them beside exact sites)
	if got := x.VendorDomains([]string{"coord"}); !slices.Equal(got, []string{"coord.example"}) {
		t.Errorf("a vendor whose scope also takes others' reports: %q", got)
	}
	if got, err := s.VendorDomains(t.Context(), []string{"coord"}); err != nil || got != nil {
		t.Errorf("the stored list gives a vendor whose scope also takes others' reports %q (%v)", got, err)
	}
	for _, c := range []struct {
		short   string
		vendors []string
		want    bool
	}{{"f5", []string{"f5"}, true}, {"F5", []string{"F5"}, true}, {"zz", []string{"zenith widgets"}, true}, {"zz", []string{"f5"}, false},
		{"acmelab", []string{"acme lab"}, false}, {"nobody", []string{"nobody"}, false}} {
		if got := x.VendorCNA(c.short, c.vendors); got != c.want {
			t.Errorf("VendorCNA(%q, %q) = %v, want %v", c.short, c.vendors, got, c.want)
		}
	}
	// the sites of a vendor's own addresses on its own domains; a code host's page (a platform's) is none
	if got := x.VendorSites([]string{"f5"}); !slices.Equal(got, []communityfeed.Site{{Host: "my.f5.com", First: "manage"}}) {
		t.Errorf("VendorSites(f5) = %v", got)
	}
	if got := x.VendorSites([]string{"zenith widgets"}); len(got) != 0 {
		t.Errorf("VendorSites(zenith) = %v, want none (github.com is a platform)", got)
	}
	if n, digest := x.Summary(); n != 4 || len(digest) != 64 {
		t.Errorf("Summary() = %d, %q", n, digest)
	}
	if _, err := ReadCNAIndex(strings.NewReader(`{"not":"the list"}`)); err == nil {
		t.Error("a file that is not the list was read")
	}
}
