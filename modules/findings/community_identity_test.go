package findings

import (
	"reflect"
	"testing"
	"time"

	"github.com/knt048/vedette/core/communityfeed"
)

// widgetKey is the catalogue product the identity world's program is: a CPE's names.
var widgetKey = communityfeed.IdentityKey{Kind: communityfeed.KeyCPE, Vendor: "acme", Product: "widget_studio"}

// feedItem is one item of the identity feed for the cleaned publisher and name, naming key.
func feedItem(pub, name string, key communityfeed.IdentityKey) communityfeed.FeedIdentity {
	return communityfeed.FeedIdentity{Identity: communityfeed.Identity{Kind: communityfeed.KindSoftware, KeyVersion: communityfeed.IdentityKeyVersion,
		Publisher: pub, Name: name, MapsTo: key, CVE: cveWidgetIn, Model: "claude-sonnet", Made: communityfeed.Day(t0)}, Contributors: 2,
		First: communityfeed.Day(t0)}
}

// widgetItem is the feed's item for the identity world's program ("Widget Studio" of "Acme Software, Inc.").
func widgetItem(key communityfeed.IdentityKey) communityfeed.FeedIdentity {
	return feedItem("acme software", "widget studio player", key)
}

func sharedWidgetFindings(t *testing.T, e *env) int {
	t.Helper()
	return e.count(`SELECT count(*) FROM fnd_finding WHERE cve = '` + cveWidgetIn + `' AND state = 'open' AND detected = 1
		AND json_extract(evidence, '$.identity.shared') = 1`)
}

func widgetFindingID(t *testing.T, e *env) string {
	t.Helper()
	var id string
	if err := e.db.Reader().QueryRowContext(t.Context(), `SELECT id FROM fnd_finding WHERE asset_id = 'pc-01' AND cve = ?`, cveWidgetIn).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

// The box's own identification leaves it only after the hold, with only the fields of an identity: the cleaned publisher and name, the
// product's key, one CVE the catalogue ties to it, the model's family and the day. The position never passes a row still waiting.
func TestSharedIdentity_SentOnlyAfterTheHold(t *testing.T) {
	t.Parallel()
	e, _, fi := identityWorld(t)
	fi.examples = map[string]string{"cpe:acme:widget_studio": cveWidgetIn}
	runIdentify(t, e)
	items, _, last, err := e.svc.SharedIdentities(t.Context(), communityfeed.Mark{}, 100)
	if err != nil || len(items) != 0 || !last.At.IsZero() {
		t.Fatalf("before the hold: %v items, last %v, %v; want none and the position unmoved", len(items), last, err)
	}
	e.advance(shareHold - time.Minute)
	if items, _, _, _ := e.svc.SharedIdentities(t.Context(), communityfeed.Mark{}, 100); len(items) != 0 {
		t.Fatalf("%d items a minute before the hold ends", len(items))
	}
	e.advance(2 * time.Minute)
	items, marks, last, err := e.svc.SharedIdentities(t.Context(), communityfeed.Mark{}, 100)
	if err != nil || len(items) != 1 || len(marks) != 1 || last != marks[0] {
		t.Fatalf("after the hold: %d items, %d marks, last %v, %v", len(items), len(marks), last, err)
	}
	want := communityfeed.Identity{Kind: communityfeed.KindSoftware, KeyVersion: communityfeed.IdentityKeyVersion, Publisher: "acme software",
		Name: "widget studio player", MapsTo: widgetKey, CVE: cveWidgetIn, Model: "other", Made: communityfeed.Day(t0)}
	if items[0] != want {
		t.Errorf("item %+v, want %+v", items[0], want)
	}
	if items, _, _, _ := e.svc.SharedIdentities(t.Context(), last, 100); len(items) != 0 {
		t.Errorf("%d items again after the position", len(items))
	}
}

// A row is held back, and the position moves past it, when a person said the name is not the product, when the box's scrubber would
// change its name (a name of the box's own is never sent, changed or not), or when the catalogue ties no CVE to its product.
func TestSharedIdentity_HeldBackRows(t *testing.T) {
	t.Parallel()
	for name, hold := range map[string]func(e *env, fi *fakeIdentifier){
		"rejected": func(e *env, _ *fakeIdentifier) {
			e.exec(`INSERT INTO fnd_identity (publisher, name, kind, choice, vendor, product, by, at) VALUES ('acme software', 'widget studio player',
				'rejected', 'product', 'acme', 'widget_studio', 'ana@example.com', '` + formatTS(t0) + `')`)
			e.svc.idCache.drop()
		},
		"scrubbed":   func(_ *env, fi *fakeIdentifier) { fi.private = append(fi.private, "Widget") },
		"no example": func(_ *env, fi *fakeIdentifier) { fi.examples = nil },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e, _, fi := identityWorld(t)
			fi.examples = map[string]string{"cpe:acme:widget_studio": cveWidgetIn}
			runIdentify(t, e)
			hold(e, fi)
			e.advance(shareHold + time.Hour)
			items, _, last, err := e.svc.SharedIdentities(t.Context(), communityfeed.Mark{}, 100)
			if err != nil || len(items) != 0 {
				t.Fatalf("%d items, %v: want the row held back", len(items), err)
			}
			if last.Key != "acme software\x00widget studio player" {
				t.Errorf("position %q: want it past the row held back", last.Key)
			}
		})
	}
}

// The key kind follows the catalogue: a CPE's names when a range names the product by a CPE, else the CVE record's product key, else the
// exploited list's own vendor and product.
func TestSharedIdentity_TheKeyKindFollowsTheCatalogue(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		catalog []CatalogueName
		choice  string
		want    communityfeed.IdentityKey
	}{
		{"cpe", []CatalogueName{{Vendor: "acme", Product: "widget_studio", CVEs: 2}, {Vendor: "acme", Product: "widget_studio", Record: true, CVEs: 1}},
			"acme:widget_studio", widgetKey},
		{"record", []CatalogueName{{Vendor: "acme", Product: "widgetstudio", Record: true, CVEs: 1}},
			"acme:widgetstudio", communityfeed.IdentityKey{Kind: communityfeed.KeyRecord, Vendor: "acme", Product: "widgetstudio"}},
		{"kev", []CatalogueName{{Vendor: "Acme", Product: "Widget Studio", Record: true, Kev: true, CVEs: 1, Exploited: 1}},
			"Acme:Widget Studio", communityfeed.IdentityKey{Kind: communityfeed.KeyKEV, Vendor: "acme", Product: "widget studio"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			e, _, fi := identityWorld(t)
			fi.products, fi.choose = tc.catalog, choose(tc.choice)
			fi.examples = map[string]string{tc.want.Kind + ":" + tc.want.Vendor + ":" + tc.want.Product: cveWidgetIn}
			runIdentify(t, e)
			e.advance(shareHold + time.Hour)
			items, _, _, err := e.svc.SharedIdentities(t.Context(), communityfeed.Mark{}, 100)
			if err != nil || len(items) != 1 {
				t.Fatalf("%d items, %v", len(items), err)
			}
			if items[0].MapsTo != tc.want {
				t.Errorf("key %+v, want %+v", items[0].MapsTo, tc.want)
			}
		})
	}
}

// A shared identification opens the finding its product's range holds, labelled as another box's, while this box's AI has not answered
// for the name; the box never stores it.
func TestSharedIdentity_OpensOnlyWhereTheBoxHasNoAnswer(t *testing.T) {
	t.Parallel()
	e, _, _ := identityWorld(t)
	if n := e.svc.SetIdentityFeed(t.Context(), "2026.12.18", []communityfeed.FeedIdentity{widgetItem(widgetKey)}); n != 1 {
		t.Fatalf("the feed applies %d names, want 1", n)
	}
	if n := sharedWidgetFindings(t, e); n != 2 {
		t.Fatalf("%d open findings from the shared identification, want one per PC", n)
	}
	if n := e.count(`SELECT count(*) FROM fnd_identity`); n != 0 {
		t.Errorf("%d rows in fnd_identity: a shared identification is never stored", n)
	}
	v, err := e.svc.View(t.Context(), widgetFindingID(t, e))
	if err != nil {
		t.Fatal(err)
	}
	if got := v.JSON().Identity; got == nil || got.Method != "ai_shared" || got.Reason != "" || got.Model != "" {
		t.Errorf("view identity %+v: want method ai_shared with no reason or model", got)
	}
	if _, err := e.svc.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	if n := sharedWidgetFindings(t, e); n != 2 {
		t.Errorf("%d open findings after the next pass, want 2", n)
	}
	if got := identityLines(t, e); got[IdentityAI] != 2 {
		t.Errorf("coverage %v: the shared identification counts as ai", got)
	}
}

// The box's own answer, a product, none or unsure, wins over the shared one: its AI is still asked about the name, and the devices are
// matched again on its answer.
func TestSharedIdentity_TheBoxsOwnAnswerWins(t *testing.T) {
	t.Parallel()
	for _, choice := range []string{ChoiceProduct, ChoiceNone, ChoiceUnsure} {
		t.Run(choice, func(t *testing.T) {
			t.Parallel()
			e, _, fi := identityWorld(t)
			e.svc.SetIdentityFeed(t.Context(), "2026.12.18", []communityfeed.FeedIdentity{widgetItem(widgetKey)})
			if choice != ChoiceProduct {
				fi.choose = func(IdentifyItem) (string, string) { return choice, "Cannot tell from the name." }
			}
			runIdentify(t, e)
			if len(fi.sent) != 1 {
				t.Fatalf("asked %d times: a name the feed covers is still asked", len(fi.sent))
			}
			if n := e.count(`SELECT count(*) FROM fnd_finding WHERE cve = '` + cveWidgetIn + `' AND via = 'shared_research_withdrawn'`); n != 0 {
				t.Errorf("%d findings closed as a withdrawal after the box's own %s: an own answer is data the closing gate judges", n, choice)
			}
			if choice == ChoiceProduct {
				if n := sharedWidgetFindings(t, e); n != 0 {
					t.Errorf("%d findings still rest on the shared identification", n)
				}
				if n := widgetFindings(t, e, cveWidgetIn); n != 2 {
					t.Errorf("%d open findings after the box's own product, want 2", n)
				}
				return
			}
			// none or unsure: the line takes no product any more; the closing gate decides each finding (held open for want of proof, or
			// closed as corrected data), never the withdrawal's exit
			if n := e.count(`SELECT count(*) FROM fnd_finding WHERE cve = '` + cveWidgetIn + `' AND ((state = 'open' AND coalesce(json_extract(evidence, '$.held'), '') <> '')
				OR (state = 'handled' AND via = 'data_corrected'))`); n != 2 {
				t.Errorf("%d findings judged by the closing gate after the box's own %s, want 2", n, choice)
			}
		})
	}
}

// While the box has held no verified identity feed since it started (a restart, a failed download), a finding a shared identification
// opened is not withdrawn: the closing gate judges it as any change of data.
func TestSharedIdentity_NoFeedSinceStartWithdrawsNothing(t *testing.T) {
	t.Parallel()
	e, _, _ := identityWorld(t)
	e.svc.SetIdentityFeed(t.Context(), "2026.12.18", []communityfeed.FeedIdentity{widgetItem(widgetKey)})
	if n := sharedWidgetFindings(t, e); n != 2 {
		t.Fatalf("%d findings before, want 2", n)
	}
	// a restart: the index is empty and nothing was loaded yet
	e.svc.sharedIDs.snap.Store(nil)
	e.svc.idCache.drop()
	if _, err := e.svc.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	if n := e.count(`SELECT count(*) FROM fnd_finding WHERE cve = '` + cveWidgetIn + `' AND via = 'shared_research_withdrawn'`); n != 0 {
		t.Errorf("%d findings withdrawn before any feed was loaded", n)
	}
}

// A person's "Not this product" on a shared identification is stored for the name and wins: the findings close and stay closed while
// the feed still carries the item.
func TestSharedIdentity_APersonsRejectionBlocksIt(t *testing.T) {
	t.Parallel()
	e, _, _ := identityWorld(t)
	e.svc.SetIdentityFeed(t.Context(), "2026.12.18", []communityfeed.FeedIdentity{widgetItem(widgetKey)})
	id := widgetFindingID(t, e)
	if err := e.svc.RejectIdentity(t.Context(), id, "ana@example.com"); err != nil {
		t.Fatal(err)
	}
	if n := widgetFindings(t, e, cveWidgetIn); n != 0 {
		t.Errorf("%d findings open after Not this product", n)
	}
	if n := e.count(`SELECT count(*) FROM fnd_identity WHERE kind = 'rejected' AND publisher = 'acme software' AND name = 'widget studio player'
		AND vendor = 'acme' AND product = 'widget_studio'`); n != 1 {
		t.Error("the rejection is not stored for the name and product")
	}
	if n := e.count(`SELECT count(*) FROM core_audit WHERE action = 'findings.ai_identity_rejected' AND detail LIKE '%another Vedette box%'`); n != 1 {
		t.Error("the audit line does not say the identification was shared")
	}
	e.svc.SetIdentityFeed(t.Context(), "2026.12.19", []communityfeed.FeedIdentity{widgetItem(widgetKey)})
	if _, err := e.svc.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	if n := widgetFindings(t, e, cveWidgetIn); n != 0 {
		t.Errorf("%d findings reopened from the feed after the rejection", n)
	}
}

// A feed that no longer carries an item, or the feed switched off, takes its identification away at once: the devices are matched again.
func TestSharedIdentity_AWithdrawnItemDisappears(t *testing.T) {
	t.Parallel()
	for name, next := range map[string][]communityfeed.FeedIdentity{
		"off":     nil,
		"removed": {feedItem("zyxo labs", "zyxo orbital notes", communityfeed.IdentityKey{Kind: communityfeed.KeyCPE, Vendor: "zyxo", Product: "orbital_notes"})},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e, _, _ := identityWorld(t)
			e.svc.SetIdentityFeed(t.Context(), "2026.12.18", []communityfeed.FeedIdentity{widgetItem(widgetKey)})
			if n := sharedWidgetFindings(t, e); n != 2 {
				t.Fatalf("%d findings before, want 2", n)
			}
			version := "2026.12.19"
			if next == nil {
				version = ""
			}
			e.svc.SetIdentityFeed(t.Context(), version, next)
			if n := widgetFindings(t, e, cveWidgetIn); n != 0 {
				t.Errorf("%d findings still detected after the item went", n)
			}
			if n := e.count(`SELECT count(*) FROM fnd_finding WHERE cve = '` + cveWidgetIn + `' AND state = 'handled' AND via = 'shared_research_withdrawn'`); n != 2 {
				t.Errorf("%d findings closed as the shared data's withdrawal, want 2 (an exit, never held open on nothing)", n)
			}
		})
	}
}

// Two items that give one name different products are both dropped, and an item whose product shares no telling word with the name is
// not used.
func TestSharedIdentity_ConflictsAndUnrelatedNamesAreDropped(t *testing.T) {
	t.Parallel()
	e, _, _ := identityWorld(t)
	other := communityfeed.IdentityKey{Kind: communityfeed.KeyCPE, Vendor: "acme", Product: "widget_cloud"}
	n := e.svc.SetIdentityFeed(t.Context(), "2026.12.18", []communityfeed.FeedIdentity{
		widgetItem(widgetKey), widgetItem(other), widgetItem(widgetKey),
		feedItem("acme", "studio", communityfeed.IdentityKey{Kind: communityfeed.KeyCPE, Vendor: "acme", Product: "acme"}),
	})
	if n != 0 {
		t.Errorf("the feed applies %d names, want 0", n)
	}
	if n := widgetFindings(t, e, cveWidgetIn); n != 0 {
		t.Errorf("%d findings from a contested item", n)
	}
}

// A name the feed covers is asked about after every other name.
func TestSharedIdentity_ACoveredNameIsAskedLast(t *testing.T) {
	t.Parallel()
	e, _, fi := identityWorld(t)
	fi.products = append(fi.products, CatalogueName{Vendor: "zyxo", Product: "orbital_notes", CVEs: 1})
	if _, err := e.svc.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	e.svc.SetIdentityFeed(t.Context(), "2026.12.18", []communityfeed.FeedIdentity{widgetItem(widgetKey)})
	runIdentify(t, e)
	if asked := fi.asked(); len(asked) != 2 || asked[0] != "Zyxo Orbital Notes" || asked[1] != "Widget Studio Player 3.2.1 (x64)" {
		t.Errorf("asked %v: want the name the feed covers last", asked)
	}
}

// A device read before the first feed arrived (the pass reads every device first, the feed job runs at the same start) decides from its
// own read: the feed loaded meanwhile does not make its lines' missing shared product look withdrawn.
func TestSharedIdentity_ADeviceReadBeforeTheFeedIsNotWithdrawn(t *testing.T) {
	t.Parallel()
	e, _, _ := identityWorld(t)
	e.svc.SetIdentityFeed(t.Context(), "2026.12.18", []communityfeed.FeedIdentity{widgetItem(widgetKey)})
	var f Finding
	if err := e.db.Reader().QueryRowContext(t.Context(), `SELECT id FROM fnd_finding WHERE asset_id = 'pc-01' AND cve = ?`, cveWidgetIn).Scan(&f.ID); err != nil {
		t.Fatal(err)
	}
	f.Evidence = &Evidence{Identity: &IdentityNote{Shared: true, Publisher: "acme software", Name: "widget studio player", Vendor: "acme", Product: "widget_studio"}}
	e.svc.sharedIDs.snap.Store(nil) // a restart
	e.svc.idCache.drop()
	a, ok, err := e.svc.cfg.Inventory.MatchInput(t.Context(), "pc-01")
	if err != nil || !ok {
		t.Fatalf("read: %v %v", ok, err)
	}
	e.svc.SetIdentityFeed(t.Context(), "2026.12.18", []communityfeed.FeedIdentity{widgetItem(widgetKey)}) // arrives mid-pass
	for _, sw := range a.Software {
		if a.sharedGone.gone(sw, f) {
			t.Fatalf("line %q read before the feed counts as withdrawn", sw.Display)
		}
	}
	b, _, err := e.svc.cfg.Inventory.MatchInput(t.Context(), "pc-01")
	if err != nil || !b.sharedGone.loaded {
		t.Fatalf("a read after the feed does not see it loaded: %v", err)
	}
}

// The kept parts of the pages are told which names a new identity feed gives another product, and nothing when it changes none: a feed
// that says what it said costs the next page nothing.
func TestSharedIdentity_AFeedTellsTheNamesItChanges(t *testing.T) {
	t.Parallel()
	e, _, _ := identityWorld(t)
	var told []map[string]bool
	e.svc.idCache.dropped = func(names map[string]bool) { told = append(told, names) }
	feed := func(version string, items ...communityfeed.FeedIdentity) {
		e.svc.SetIdentityFeed(t.Context(), version, items)
	}
	feed("2026.12.18", widgetItem(widgetKey))
	feed("2026.12.19", widgetItem(widgetKey))
	feed("2026.12.20")
	widget := map[string]bool{nameKey{"acme software", "widget studio player"}.String(): true}
	if want := []map[string]bool{widget, {}, widget}; !reflect.DeepEqual(told, want) {
		t.Errorf("told %v, want %v", told, want)
	}
}
