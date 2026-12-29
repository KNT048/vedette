package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/knt048/vedette/core/auth"
	"github.com/knt048/vedette/core/conn"
	"github.com/knt048/vedette/core/conn/read"
	"github.com/knt048/vedette/core/events"
	"github.com/knt048/vedette/core/jobs"
	"github.com/knt048/vedette/core/logexport"
	"github.com/knt048/vedette/core/productid"
	"github.com/knt048/vedette/core/server"
	"github.com/knt048/vedette/core/store"
	"github.com/knt048/vedette/core/versionscheme"
	hostclient "github.com/knt048/vedette/host/client"
	agentintake "github.com/knt048/vedette/modules/agent-intake"
	authoidc "github.com/knt048/vedette/modules/auth-oidc"
	"github.com/knt048/vedette/modules/core"
	"github.com/knt048/vedette/modules/exposure"
	"github.com/knt048/vedette/modules/feeds"
	"github.com/knt048/vedette/modules/findings"
	"github.com/knt048/vedette/modules/honeypot"
	idsmodule "github.com/knt048/vedette/modules/ids"
	"github.com/knt048/vedette/modules/inventory"
	"github.com/knt048/vedette/modules/logs"
	"github.com/knt048/vedette/modules/mitigation"
	"github.com/knt048/vedette/modules/notify"
	"github.com/knt048/vedette/modules/scan"
	sensoractive "github.com/knt048/vedette/modules/sensor-active"
)

// Modules do not import each other. Each module declares the port it needs; the adapters below convert
// between that port and the neutral exported methods of the module that provides it (issues #38, #39), so
// the provider's tables stay private. They live here because only the binary knows both.

// ---- inventory -> feeds (feeds.Inventory) ----

// feedsInventory implements feeds.Inventory, and feeds.TxSettler so the inventory events of "I have it" go out
// only after feeds' own transaction committed.
type feedsInventory struct{ inv *inventory.Service }

func (a feedsInventory) MatchProducts(ctx context.Context, products []feeds.Product) (map[string][]feeds.MatchedAsset, error) {
	q := make([]inventory.ProductQuery, len(products))
	for i, p := range products {
		q[i] = inventory.ProductQuery{Vendor: p.Vendor, Product: p.Product}
	}
	got, err := a.inv.DevicesRunning(ctx, q)
	if err != nil {
		return nil, err
	}
	out := make(map[string][]feeds.MatchedAsset, len(got))
	for key, list := range got {
		for _, m := range list {
			how := feeds.HaveMaybe
			if m.Exact {
				how = feeds.HaveYes
			}
			out[key] = append(out[key], feeds.MatchedAsset{ID: m.ID, Hostname: m.NameOrHost(), IP: m.IP, Display: m.Display, How: how})
		}
	}
	return out, nil
}

// NotAffected implements feeds.PlatformChecker: the devices the findings matcher's platform rules prove are
// not affected by the CVE, read as findings reads them (findingsInventory.MatchInput), so the CVE page agrees with their findings.
func (a feedsInventory) NotAffected(ctx context.Context, cve, vendor, product string, distro []feeds.DistroFix, ids []string) (map[string]bool, error) {
	out := map[string]bool{}
	if !findings.HasPlatformLimit(cve) { // only a platform-limited CVE reads the devices
		return out, nil
	}
	now := time.Now()
	fixes := make([]findings.DistroFix, len(distro)) // the release a person gave is read against the distribution's feed
	for i, d := range distro {
		fixes[i] = findings.DistroFix{Distro: d.Distro, Release: d.Release, Package: d.Package, Status: d.Status, Fixed: d.Fixed, Pro: d.Pro, Reason: d.Reason, AlmaOwn: d.AlmaOwn}
	}
	for _, id := range ids {
		d, ok, err := findingsInventory(a).MatchInput(ctx, id)
		if err != nil {
			return nil, err
		}
		if ok && findings.PlatformRuledOut(d, cve, vendor, product, fixes, now) {
			out[id] = true
		}
	}
	return out, nil
}

// feedsInventoryWord is feedsInventory with the findings' word on the devices the CVE page matched by a vendor's name
// (feeds.FindingsWord), read from the findings' own tables while the findings module is on (on), so the page agrees with the device
// page. "Not affected" is the matcher's own answer for this CVE, run now on the device as findings reads it (MatchInput) against the
// CVE's entry as findings reads it (catalogue: findingsFeeds.MatchSet), never a device-wide "checked".
type feedsInventoryWord struct {
	feedsInventory
	db        *store.DB
	on        func() bool
	catalogue func(ctx context.Context, scope findings.MatchScope) ([]findings.Vuln, error) // nil: no entry, nothing decided
}

// FindingsWord implements feeds.FindingsWord: findings.CVEWords; no word while the findings module is off.
func (a feedsInventoryWord) FindingsWord(ctx context.Context, cve string, ids []string) (map[string]feeds.Word, error) {
	out := map[string]feeds.Word{}
	if a.on != nil && !a.on() {
		return out, nil
	}
	var entry *findings.Vuln
	if a.catalogue != nil && findings.ValidCVE(cve) {
		vs, err := a.catalogue(ctx, findings.NewMatchScope(nil, []string{cve})) // the pinned CVE's entry alone
		if err != nil {
			return nil, err
		}
		if i := slices.IndexFunc(vs, func(v findings.Vuln) bool { return v.CVE == cve }); i >= 0 {
			entry = &vs[i]
		}
	}
	now := time.Now()
	decides := func(ctx context.Context, id string) (bool, error) {
		if entry == nil { // a CVE the catalogue does not have: no device was checked for it
			return false, nil
		}
		d, ok, err := findingsInventory(a.feedsInventory).MatchInput(ctx, id)
		if err != nil || !ok {
			return false, err
		}
		return findings.DecidesClear(d, *entry, now), nil
	}
	got, err := findings.CVEWords(ctx, a.db, cve, ids, decides)
	if err != nil {
		return nil, err
	}
	for id, w := range got {
		switch w {
		case findings.CVEWordFinding:
			out[id] = feeds.WordFinding
		case findings.CVEWordQuestion:
			out[id] = feeds.WordQuestion
		case findings.CVEWordClear:
			out[id] = feeds.WordClear
		}
	}
	return out, nil
}

// AddManualDevice declares the "I have this" device and returns its id, so feeds records it on the answer and the
// "I have this" scope of findings (INV-11) covers that one device.
func (a feedsInventory) AddManualDevice(ctx context.Context, tx *sql.Tx, actor string, d feeds.ManualDevice) (string, error) {
	return a.inv.AddManualDevice(ctx, tx, actor, inventory.ManualDevice{Kind: d.Kind, Vendor: d.Vendor, Product: d.Product, Display: d.Display, Key: d.Key})
}

// Distros implements feeds.DistroLister: the distributions of the devices whose packages the distributions' data names, as
// findings decides it, each with those devices' source packages as the security data names them (findings.DevicePackages), so a distribution feed is pulled only while a device needs it and keeps tier rows for those packages;
// and "alpine" while a device states Alpine Linux (findings.StatesAlpine), with its apk source packages when an agent read them.
func (a feedsInventory) Distros(ctx context.Context) (map[string]feeds.DistroDevices, error) {
	ids, err := a.inv.AssetIDs(ctx)
	if err != nil {
		return nil, err
	}
	out := map[string]feeds.DistroDevices{}
	add := func(dist string) feeds.DistroDevices {
		d, ok := out[dist]
		if !ok {
			d = feeds.DistroDevices{Packages: map[string]bool{}}
			out[dist] = d
		}
		return d
	}
	for _, id := range ids {
		d, ok, err := a.inv.MatchInput(ctx, id)
		if err != nil {
			return nil, err
		}
		if !ok {
			continue
		}
		// the same rows as the matcher's (vendor and product too: a person's Debian release names its source package by them)
		fa := findingsAsset(d)
		if findings.StatesAlpine(fa) { // fetched while a device states Alpine, even with no apk row yet
			add(findings.DistroAlpine)
		}
		if findings.StatesRHEL(fa) { // fetched while a device states Red Hat's family, even with no rpm row yet
			add(findings.DistroRHEL)
		}
		dist, rel, pkgs := findings.DevicePackages(fa)
		if dist == "" {
			continue
		}
		dd := add(dist)
		for _, p := range pkgs {
			dd.Packages[p] = true
		}
		if rel != "" { // "" (Alpine): every release's rows are read
			if dd.Releases == nil {
				dd.Releases = map[string]bool{}
			}
			dd.Releases[rel] = true
			out[dist] = dd
		}
	}
	return out, nil
}

// ---- feeds -> inventory (inventory.KEV) ----

// feedsKEV implements inventory.KEV from the CISA rows of the feeds service. Until the first pull (the table is
// empty) or while feeds is off it answers like inventory.EmbeddedKEV: the product list shipped with the box, no CVEs.
// The service is looked up on each call because it is built after the inventory (feeds needs the inventory).
type feedsKEV struct{ d *deps }

func (k feedsKEV) store() (*feeds.Store, bool) {
	if k.d.Reg != nil && !k.d.Reg.Enabled("feeds") {
		return nil, false
	}
	s, err := feedsService(*k.d)
	if err != nil {
		return nil, false
	}
	return s.Store(), true
}

func (k feedsKEV) Products(ctx context.Context) (string, []inventory.KEVProduct, error) {
	st, ok := k.store()
	if !ok {
		return inventory.EmbeddedKEV{}.Products(ctx)
	}
	version, list, err := st.KevProducts(ctx)
	if err != nil {
		return "", nil, err
	}
	if len(list) == 0 {
		return inventory.EmbeddedKEV{}.Products(ctx)
	}
	out := make([]inventory.KEVProduct, len(list))
	for i, p := range list {
		out[i] = inventory.KEVProduct{Vendor: p.Vendor, Product: p.Product, Count: p.Count}
	}
	return version, out, nil
}

// CVEIndex is feeds' index of the exploited-list CVEs by product key (Store.KevIndex, kept under its stamp): no CVE while feeds is off.
func (k feedsKEV) CVEIndex(ctx context.Context) (inventory.KEVIndex, error) {
	st, ok := k.store()
	if !ok {
		return inventory.EmbeddedKEV{}.CVEIndex(ctx)
	}
	idx, err := st.KevIndex(ctx)
	if err != nil {
		return nil, err
	}
	return idx.CVEs, nil
}

// ---- inventory -> findings (findings.Inventory) and feeds -> findings (findings.Feeds) ----

type findingsInventory struct{ inv *inventory.Service }

func (a findingsInventory) Assets(ctx context.Context, ids []string) (map[string]findings.AssetView, error) {
	refs, err := a.inv.DeviceRefs(ctx, ids)
	if err != nil {
		return nil, err
	}
	names, err := a.inv.Names(ctx) // the Devices page's name (hostname, else vendor and model, else IP), as notify and reports use it
	if err != nil {
		return nil, err
	}
	out := make(map[string]findings.AssetView, len(refs))
	for id, r := range refs {
		out[id] = findings.AssetView{ID: r.ID, Name: names[id], Hostname: r.Hostname, IP: r.IP, Kind: r.Kind, Display: assetDisplay(r), Approved: r.Approved, Ignored: r.Ignored, Box: r.IsBox}
	}
	return out, nil
}

// assetDisplay is what a finding's device is shown running when the finding's page cannot name the matched software (findings
// matchedRow): its operating system, else its kind; never the device's first software by name, which read "Microsoft Edge" under a
// Windows finding (#905). DeviceRef.Display keeps that first row for the callers that name a declared device by it (notify, audit).
func assetDisplay(r inventory.DeviceRef) string {
	if os := strings.TrimSpace(r.OS); os != "" {
		return os
	}
	return r.Kind
}

// AssetIDs lists every device id for findings' reconcile job: inventory's unfiltered read (no kind filter, no row cap) returns a
// read error as an error, which is what reconcile needs (a short list would make it remove findings of devices that still exist).
func (a findingsInventory) AssetIDs(ctx context.Context) ([]string, error) {
	return a.inv.AssetIDs(ctx)
}

// ToReviewIDs lists the devices of To review for findings' Needs your input (inventory.ToReviewIDs).
func (a findingsInventory) ToReviewIDs(ctx context.Context) ([]string, error) {
	return a.inv.ToReviewIDs(ctx)
}

// Lines names software lines for findings' lists (inventory.LineRefs).
func (a findingsInventory) Lines(ctx context.Context, ids []string) (map[string]findings.Line, error) {
	refs, err := a.inv.LineRefs(ctx, ids)
	if err != nil {
		return nil, err
	}
	out := make(map[string]findings.Line, len(refs))
	for id, r := range refs {
		out[id] = findings.Line{ID: r.ID, AssetID: r.AssetID, Display: r.Display, ProductKey: r.ProductKey, Version: r.Version}
	}
	return out, nil
}

// IgnoredIDs and IsIgnored are the devices a person ignored, for findings' reconcile and its write-time check.
func (a findingsInventory) IgnoredIDs(ctx context.Context) ([]string, error) {
	return a.inv.IgnoredIDs(ctx)
}

// textOf is an optional text, "" when absent.
func textOf(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

// EffectiveSoftware is findings' port on inventory's one line: the lines the device runs (a line a person said is not installed is
// left out), each with its other readings.
func (a findingsInventory) EffectiveSoftware(ctx context.Context, id string) ([]findings.EffectiveSoftware, error) {
	lines, err := a.inv.SoftwareLines(ctx, id)
	if err != nil {
		return nil, err
	}
	out := make([]findings.EffectiveSoftware, 0, len(lines))
	for _, r := range lines {
		if r.NotInstalled {
			continue
		}
		e := findings.EffectiveSoftware{ID: r.ID, Vendor: r.Vendor, Product: r.Product, Display: r.Display, Version: textOf(r.Version), PkgVersion: textOf(r.PkgVersion),
			Packaged: r.Packaged, CPE: r.CPE, Source: r.Source, SetBy: r.SetBy, SeenAt: r.SeenAt, Differs: r.Differs, AlsoSeen: make([]findings.AlsoSeen, len(r.AlsoSeen))}
		for j, o := range r.AlsoSeen {
			e.AlsoSeen[j] = findings.AlsoSeen{ID: o.ID, Source: o.Source, Version: o.Version, PkgVersion: o.PkgVersion, SeenAt: o.SeenAt, SameRelease: o.SameRelease}
		}
		out = append(out, e)
	}
	return out, nil
}

func (a findingsInventory) IsIgnored(ctx context.Context, id string) (bool, error) {
	return a.inv.IsIgnored(ctx, id)
}

// findingsJobs is findings' reconcile job: it heals what a lost event left behind; its KEV reachability audit (reachJob); the
// shared research feed (communityJobs); and the warm-reads job (warmreads.go).
func findingsJobs(d deps) []jobs.Job {
	return append(append(append(findings.Jobs(d.Findings), reachJob(d)), communityJobs(d)...), warmReadsJob(d))
}

// communityJobs share the research readings with the relay an administrator set and receive the signed feed (core community.go,
// PRIVACY.md flow 17). They run while findings is on: the readings are findings', and so is what the feed is applied to.
func communityJobs(d deps) []jobs.Job {
	m, err := core.NewCommunity(core.CommunityConfig{Proxy: d.Proxy, DB: d.DB, Audit: d.Audit, Log: d.Log, Clock: d.Clock, Version: version, Source: d.Findings,
		Trust: d.PackTrust, Alert: systemAlert(d)}) // a held feed release (core/feedguard) is told to the administrators
	if err != nil {
		d.Log.Error("core: the shared research feed is not wired", "error", err)
		return nil
	}
	return []jobs.Job{
		{Module: "findings", Name: "community-share", Every: core.CommunityTick, Run: m.Share},
		{Module: "findings", Name: "community-feed", Every: core.CommunityFeedRun, Run: m.Feed},
	}
}

func (a findingsInventory) MatchInput(ctx context.Context, assetID string) (findings.Asset, bool, error) {
	d, ok, err := a.inv.MatchInput(ctx, assetID)
	if err != nil || !ok {
		return findings.Asset{}, false, err
	}
	out := findingsAsset(d)
	if d.Name == d.ID { // no hostname and no IP (hand-added, LLDP only): the evidence names it as the Devices page does, never by its id
		names, err := a.inv.Names(ctx)
		if err != nil {
			return findings.Asset{}, false, err
		}
		if n := names[d.ID]; n != "" && n != d.ID {
			out.Name = n
		}
	}
	return out, true, nil
}

// findingsAsset is a device as the matcher reads it. The device page asks the matcher which OS a person's declared row gives it
// (inventory Config.DeclaredOS, findings.DeclaredOSRow) through the same conversion.
func findingsAsset(d inventory.MatchDevice) findings.Asset {
	out := findings.Asset{ID: d.ID, Name: d.Name, OS: d.OS, Model: d.Model, AgentOS: d.AgentOS, SNMPOS: d.SNMPOS, SNMPModel: d.SNMPModel, MAC: d.MAC, ManualOS: d.ManualOS,
		Software: make([]findings.Software, len(d.Software)), OSCorrection: d.OSCorrection, ModelCorrection: d.ModelCorrection, StaleCorrections: d.StaleCorrections}
	for i, s := range d.Software {
		out.Software[i] = findingsSoftware(s)
	}
	for _, a := range d.StatedOS { // every OS the device announces that counts, each its own (inventory announcedOS)
		st := findings.Announcement{OS: a.OS}
		if t, err := time.Parse(time.RFC3339Nano, a.At); err == nil {
			st.At = t
		}
		out.StatedOS = append(out.StatedOS, st)
	}
	for _, a := range d.AskedOS { // the firmware the device stated in answer to the box's question (inventory askedOS)
		st := findings.Announcement{OS: a.OS}
		if t, err := time.Parse(time.RFC3339Nano, a.At); err == nil {
			st.At = t
		}
		out.AskedOS = append(out.AskedOS, st)
	}
	if t, err := time.Parse(time.RFC3339Nano, d.SNMPOSAt); err == nil {
		out.SNMPOSAt = t
	}
	if t, err := time.Parse(time.RFC3339Nano, d.SNMPModelAt); err == nil {
		out.SNMPModelAt = t
	}
	for _, s := range d.NotInstalled { // INV-41 (6): rows a person said are not installed; findings closes what only they produce
		out.NotInstalled = append(out.NotInstalled, findingsSoftware(s))
	}
	return out
}

// declaredOS is inventory's Config.DeclaredOS: the matcher's choice among a device's declared OS rows (INV-45).
func declaredOS(d inventory.MatchDevice, candidates []string) (id, version string, err error) {
	id, version = findings.DeclaredOSRow(findingsAsset(d), candidates)
	return id, version, nil
}

func findingsSoftware(s inventory.MatchSoftware) findings.Software {
	out := findings.Software{ID: s.ID, Display: s.Display, Vendor: s.Vendor, Product: s.Product, Version: s.Version, KevKeys: s.KevKeys, CPE: s.CPE,
		Source: s.Source, Packaged: s.Packaged, PkgVersion: s.PkgVersion, PkgSource: s.PkgSource, ReportedSource: s.ReportedSource, Correction: s.Correction, Superseded: s.Superseded,
		Key: s.Key, ReadName: s.ReadName, MarkedBy: s.MarkedBy, Guess: s.Guess, SelfStated: s.SelfStated, SetBy: s.SetBy, PkgOrigin: s.PkgOrigin, Meta: s.Meta, Ports: s.Ports}
	if p := s.Platform; p != nil { // a person's answer about the line's system (inventory INV-60), while its evidence holds
		out.Platform = findings.PlatformSaid{Is: p.Is, Not: p.Not, By: p.By, On: p.Day}
	}
	if r := s.Replaced; r != nil { // a person's value a newer reading replaced (inventory INV-73)
		at, _ := time.Parse(time.RFC3339Nano, r.At)
		out.Replaced = &findings.Replaced{Entered: r.Entered, EnteredBy: r.EnteredBy, Reads: r.Reads, Source: r.Source, At: at}
	}
	if t, err := time.Parse(time.RFC3339Nano, s.MarkedAt); err == nil {
		out.MarkedAt = t
	}
	if t, err := time.Parse(time.RFC3339Nano, s.SeenAt); err == nil {
		out.SeenAt = t
	}
	for _, p := range s.LinePorts { // what every network reading of the line says, for a mitigation's check (findings M-3c)
		if t, err := time.Parse(time.RFC3339Nano, p.SeenAt); err == nil {
			out.LinePorts = append(out.LinePorts, findings.PortRead{Port: p.Port, SeenAt: t})
		}
	}
	if t, err := time.Parse(time.RFC3339Nano, s.LineReadAt); err == nil {
		out.LineReadAt = t
	}
	return out
}

type findingsFeeds struct {
	st    *feeds.Store
	cache *vulnCache  // nil: read the list every time
	on    func() bool // whether the feeds module is on (MatchSet reads nothing while it is off); nil: on
}

// distroFirstLoad is feeds' DistroFirstLoad as findings reads it.
func distroFirstLoad(ctx context.Context, st *feeds.Store, now time.Time) (map[string]findings.DistroLoad, error) {
	got, err := st.DistroFirstLoad(ctx, now)
	if err != nil {
		return nil, err
	}
	out := make(map[string]findings.DistroLoad, len(got))
	for d, l := range got {
		out[d] = findings.DistroLoad{Fixed: l.Fixed, Statements: l.Statements}
	}
	return out, nil
}

// vulnCache keeps the last list for matching with the feeds stamp it was read under (a rematch of every
// device read the 33k NVD rows once per device and ran out of time).
type vulnCache struct {
	mu    sync.Mutex
	stamp string
	vulns []findings.Vuln // read only once built: the matcher never changes it
	// reading: closed when the read of readingStamp's list ends. Every list, list page and match of a box asks for the same list
	// at once after a start or a pull (about 5 s on a small box, several times that while each read its own copy). Each read has a
	// number (reads); the list kept is the one of the latest read that ended well (vulnsRead), never one that began before it.
	reading      chan struct{}
	readingStamp string
	reads        uint64
	vulnsRead    uint64
	// askedAt: when a person's read (a request a signed-in viewer made) last asked for the list or pinned entries (warmreads.go)
	askedAt time.Time
	// base ends the shared reads when the service stops (nil: they run to their end); read under mu
	base context.Context
	// testRead and testWait, in tests only: called when a read of the list starts and when a reader starts waiting for one
	testRead, testWait func()
	// pinned: the entries of a few CVEs (a reader of pinned CVEs alone: the release of a fix block, a CVE's page, the lines of possible
	// CVEs), by CVE, without the distributions' state (distro); nil: a CVE read with no entry. The lists read the same few thousand
	// CVEs at every call, and reading their ranges again took most of each answer. It has a lock of its own.
	pinned cveKept[*findings.Vuln]
	// distro: the distributions' state as the pinned entries are given it at every read, as read under distroStamp (PullStamp) at
	// distroAt; distroSays is distroState.says of it
	distro      distroState
	distroSays  string
	distroStamp string
	distroAt    time.Time
	now         func() time.Time // the clock of pinnedTTL; nil: time.Now
	// match: the entries every device's match set is put together from, under the current feeds state (matchkept.go); testBuilt and
	// testAwait, in tests only (set before any read): called when a build of them starts and when a set waits for another's (the CVEs
	// built or asked for; nil: the exploited lists' entries)
	match *matchKept
	// fresh: the distributions' freshness as last read (distroFresh), under freshStamp (feeds' DistroFreshStamp) at freshAt; nil before
	// the first read
	fresh      map[string]findings.DistroFresh
	freshStamp string
	freshAt    time.Time
	testBuilt  func(cves []string)
	testAwait  func(cves []string)
}

// vulnCaches holds the one vulnCache of each database (vulnCacheOf): findings' port, exposure's matcher and the warm-reads job read
// and drop the same kept data, and no reader builds again what another one keeps.
var vulnCaches sync.Map // *store.DB -> *vulnCache

// vulnCacheOf is db's vulnCache, the only one the wiring makes (TestWiringOneVulnCachePerDatabase).
func vulnCacheOf(db *store.DB) *vulnCache {
	v, _ := vulnCaches.LoadOrStore(db, &vulnCache{})
	return v.(*vulnCache)
}

// endWith has the reads c's callers share end with base, the service's life.
func (c *vulnCache) endWith(base context.Context) {
	c.mu.Lock()
	c.base = base
	c.mu.Unlock()
}

// clipVuln caps each slice of an entry at its length, so a caller's append makes a copy and never writes into an array a kept entry
// shares with other callers.
func clipVuln(v findings.Vuln) findings.Vuln {
	v.Affected, v.Schemed, v.Lines, v.LineCovers = slices.Clip(v.Affected), slices.Clip(v.Schemed), slices.Clip(v.Lines), slices.Clip(v.LineCovers)
	v.LineSupport, v.UnlistedUnaffected, v.Distro = slices.Clip(v.LineSupport), slices.Clip(v.UnlistedUnaffected), slices.Clip(v.Distro)
	v.Releases, v.FixBounds, v.VendorLists, v.Described = slices.Clip(v.Releases), slices.Clip(v.FixBounds), slices.Clip(v.VendorLists), slices.Clip(v.Described)
	v.Ends = slices.Clip(v.Ends)
	v.StatedUnaffected = slices.Clip(v.StatedUnaffected)
	return v
}

// pinnedTTL bounds how long an entry read for pinned CVEs is kept when no write concerns it (cveKept): the line sources' support ends
// and staleness are read against the clock.
const pinnedTTL = 10 * time.Minute

// Exploited is feeds' reading of every exploitation signal of any age (findings.Feeds.Exploited): findings never groups such a CVE under
// a fix its line already needs, it researches it.
func (a findingsFeeds) Exploited(ctx context.Context, cves []string) (map[string]bool, error) {
	return a.st.ExploitationSignalled(ctx, cves)
}

// Unsupported is feeds' reading of the CVE Program's unsupported-when-assigned tag (findings.Feeds.Unsupported).
func (a findingsFeeds) Unsupported(ctx context.Context, cves []string) (map[string]bool, error) {
	return a.st.UnsupportedWhenAssigned(ctx, cves)
}

func (a findingsFeeds) KevInfo(ctx context.Context, cves []string) (map[string]findings.KevInfo, error) {
	rows, err := a.st.KevVulnsByCVE(ctx, cves)
	if err != nil {
		return nil, err
	}
	pub, err := a.st.PublishedOf(ctx, cves) // Only the CVEs asked for (#803)
	if err != nil {
		return nil, err
	}
	out := make(map[string]findings.KevInfo, len(rows))
	for _, v := range rows {
		var due *string
		if v.DueDate != "" {
			due = &v.DueDate
		}
		out[v.CVE] = findings.KevInfo{Name: v.Name, Vendor: v.Vendor, Product: v.Product, Display: feeds.DisplayOf(v.Vendor, v.Product),
			RequiredAction: v.RequiredAction, Links: v.Links, DateAdded: v.DateAdded, DueDate: due, Ransomware: v.Ransomware, EPSS: v.EPSS, HasTemplate: safeCheckFor(v.CVE), Source: v.SourceID}
		if d, ok := pub[v.CVE]; ok {
			k := out[v.CVE]
			k.Published = &d
			out[v.CVE] = k
		}
	}
	return out, nil
}

// CVSS is feeds' CVSS base score of each CVE that has one (findings INV-22, feeds INV-28).
func (a findingsFeeds) CVSS(ctx context.Context, cves []string) (map[string]findings.CVSS, error) {
	got, err := a.st.CVSSOf(ctx, cves)
	if err != nil {
		return nil, err
	}
	out := make(map[string]findings.CVSS, len(got))
	for cve, c := range got {
		out[cve] = findings.CVSS{Score: c.Score, Version: c.Version, Source: c.Source, Vector: c.Vector}
	}
	return out, nil
}

// Listed says which of these CVEs are on the exploited lists (findings.Feeds.Listed): their owner entries alone.
func (a findingsFeeds) Listed(ctx context.Context, cves []string) (map[string]bool, error) {
	rows, err := a.st.KevVulnsByCVE(ctx, cves)
	if err != nil {
		return nil, err
	}
	out := make(map[string]bool, len(rows))
	for _, v := range rows {
		out[v.CVE] = true
	}
	return out, nil
}

// ListedDistro is the distributions' word on these CVEs of the exploited lists (findings.Feeds.ListedDistro), read for those alone;
// a CVE not listed, or with no word, is absent. It reads the catalogue whether the feeds module is on or not, as Vulns does.
func (a findingsFeeds) ListedDistro(ctx context.Context, cves []string) (map[string][]findings.DistroFix, error) {
	got, err := a.st.KevDistroFixesOf(ctx, cves)
	if err != nil {
		return nil, err
	}
	out := make(map[string][]findings.DistroFix, len(got))
	for cve, ds := range got {
		for _, d := range ds {
			out[cve] = append(out[cve], findings.DistroFix{Distro: d.Distro, Release: d.Release, Package: d.Package, Status: d.Status, Fixed: d.Fixed, Pro: d.Pro, Reason: d.Reason, AlmaOwn: d.AlmaOwn})
		}
	}
	return out, nil
}

// Vulns returns the CISA list for matching, each CVE with the NVD affected versions feeds pulled (nvd-kev), or
// those of the CNA's CVE.org record when NVD has none (cve-org). A CVE with neither has none, and findings then
// cannot decide by version.
func (a findingsFeeds) Vulns(ctx context.Context) ([]findings.Vuln, error) {
	if a.cache == nil {
		return a.readVulns(ctx)
	}
	c := a.cache
	c.noteAsk(ctx)
	for {
		stamp, err := a.st.MatchStamp(ctx) // read again after a wait: a reader joins the newest read
		if err != nil {
			return nil, err
		}
		c.mu.Lock()
		if c.vulns != nil && c.stamp == stamp {
			v := c.vulns
			c.mu.Unlock()
			return v, nil
		}
		if c.reading != nil && c.readingStamp == stamp { // one read at a time per stamp: its callers wait for it
			ch, wait := c.reading, c.testWait
			c.mu.Unlock()
			if wait != nil {
				wait()
			}
			select {
			case <-ch:
				continue // its list, or a new read when it failed
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		ch := make(chan struct{})
		c.reads++
		c.reading, c.readingStamp = ch, stamp
		n, hook, base := c.reads, c.testRead, c.base
		c.mu.Unlock()
		// the others wait for it: the first caller leaving ends nothing, the service stopping does
		return a.readShared(sharedReadCtx(ctx, base), stamp, n, ch, hook)
	}
}

// sharedReadCtx is the context of a read that callers share: the first caller's values, and the service's life (base, nil for none)
// instead of that caller's. It is done the moment base is (no goroutine passes the stop on), so a read that starts or asks the
// database after the service stopped is cancelled.
func sharedReadCtx(ctx, base context.Context) context.Context {
	if base == nil {
		return store.Detach(ctx)
	}
	return serviceLife{Context: store.Detach(ctx), base: base}
}

// serviceLife has the values of its Context and the deadline, done channel and error of base.
type serviceLife struct {
	context.Context
	base context.Context
}

func (c serviceLife) Deadline() (time.Time, bool) { return c.base.Deadline() }
func (c serviceLife) Done() <-chan struct{}       { return c.base.Done() }
func (c serviceLife) Err() error                  { return c.base.Err() }

// readShared is the read number n of stamp's list that the others wait for on ch.
func (a findingsFeeds) readShared(ctx context.Context, stamp string, n uint64, ch chan struct{}, hook func()) ([]findings.Vuln, error) {
	c := a.cache
	defer func() { // also on a panic: nobody waits forever
		c.mu.Lock()
		if c.reading == ch { // a read of a newer stamp may have taken the mark
			c.reading = nil
		}
		c.mu.Unlock()
		close(ch)
	}()
	if hook != nil {
		hook()
	}
	out, err := a.readVulns(ctx)
	if err == nil {
		findings.ParseCPEs(out) // before the list is shared: every match reads it
		c.mu.Lock()
		if n > c.vulnsRead { // the stamp was read first: the list is at least as new as it; a later read's list stays
			c.stamp, c.vulns, c.vulnsRead = stamp, out, n
		}
		c.mu.Unlock()
	}
	return out, err
}

// warmKey marks the warm-reads job's reads: they are not a person's (noteAsk).
type warmKey struct{}

// noteAsk records a person's read of the kept data (a signed-in viewer's request, not a match pass, an event or a job): the
// warm-reads job keeps it warm while someone looks at findings.
func (c *vulnCache) noteAsk(ctx context.Context) {
	if _, person := server.PrincipalFrom(ctx); !person {
		return
	}
	now := c.clock()
	c.mu.Lock()
	c.askedAt = now
	c.mu.Unlock()
}

// now is the moment a feed's age is read at: the clock of the kept data, so one read of the feeds never mixes two clocks (a measurement
// on a copy of a database runs at the time the copy was taken).
func (a findingsFeeds) now() time.Time {
	if a.cache == nil {
		return time.Now()
	}
	return a.cache.clock()
}

func (a findingsFeeds) readVulns(ctx context.Context) ([]findings.Vuln, error) {
	return a.readVulnsOf(ctx, nil)
}

// readVulnsOf is the list's entries of these CVEs alone (nil: of every one), each the same entry the whole list's read gives: a
// reader of a few CVEs (the fix blocks' releases, a CVE's page) reads those, not the whole list (2,800 entries for the 20 listed ones
// a box's findings name).
func (a findingsFeeds) readVulnsOf(ctx context.Context, only []string) ([]findings.Vuln, error) {
	out, _, err := a.listEntries(ctx, only)
	return out, err
}

// listEntries is readVulnsOf with what it read of each entry's ranges and record (feeds MatchReads), from which the kept list's build
// adds the rows a version scheme reads (withKept) without reading them again.
func (a findingsFeeds) listEntries(ctx context.Context, only []string) ([]findings.Vuln, map[string]feeds.MatchRead, error) {
	type reads struct {
		rows       []feeds.VulnRow
		affected   map[string][]feeds.AffectedRow
		fromCVEOrg map[string]string
		distro     map[string][]feeds.DistroFix
		published  map[string]time.Time
	}
	var r reads
	var err error
	if only == nil {
		if r.rows, err = a.st.KevVulns(ctx); err != nil {
			return nil, nil, err
		}
		if r.affected, err = a.st.KevAffected(ctx); err != nil {
			return nil, nil, err
		}
		if r.fromCVEOrg, err = a.st.RangesFromCVEOrg(ctx); err != nil { // ranges of the CNA's CVE.org record where NVD has none
			return nil, nil, err
		}
		if r.distro, err = a.st.DistroFixes(ctx); err != nil { // Ubuntu's and Debian's word on their own packages
			return nil, nil, err
		}
		if r.published, err = a.st.KevPublished(ctx); err != nil { // An old KEV CVE is a finding only on confirmed evidence
			return nil, nil, err
		}
	} else {
		only = slices.Compact(slices.Sorted(slices.Values(only))) // each CVE once: one entry each, whatever the caller repeats
		if r.rows, err = a.st.KevVulnsByCVE(ctx, only); err != nil {
			return nil, nil, err
		}
		if len(r.rows) == 0 { // none of them is on a list, as nearly every CVE a pull writes
			return []findings.Vuln{}, map[string]feeds.MatchRead{}, nil
		}
		listed := make([]string, len(r.rows))
		for i, v := range r.rows {
			listed[i] = v.CVE
		}
		if r.affected, err = a.st.KevAffectedOf(ctx, listed); err != nil {
			return nil, nil, err
		}
		if r.fromCVEOrg, err = a.st.RangesFromCVEOrgOf(ctx, listed); err != nil {
			return nil, nil, err
		}
		if r.distro, err = a.st.KevDistroFixesOf(ctx, listed); err != nil {
			return nil, nil, err
		}
		if r.published, err = a.st.KevPublishedOf(ctx, listed); err != nil {
			return nil, nil, err
		}
	}
	rows, affected, fromCVEOrg, distro, published := r.rows, r.affected, r.fromCVEOrg, r.distro, r.published
	ds, err := a.distroState(ctx)
	if err != nil {
		return nil, nil, err
	}
	ids := make([]string, len(rows))
	for i, v := range rows {
		ids[i] = v.CVE
	}
	// the record stamp a check of a CVE's advisories is keyed on, and the vendor's own word on the versions its record does not list
	rangeReads, err := a.st.MatchReads(ctx, ids)
	if err != nil {
		return nil, nil, err
	}
	var vendorRows []string
	for _, v := range rows {
		if slices.ContainsFunc(affected[v.CVE], func(r feeds.AffectedRow) bool { return r.VendorCNA }) {
			vendorRows = append(vendorRows, v.CVE)
		}
	}
	facts, err := a.matchFacts(ctx, ids, vendorRows, ids)
	if err != nil {
		return nil, nil, err
	}
	out := make([]findings.Vuln, len(rows))
	for i, v := range rows {
		read := rangeReads[v.CVE]
		out[i] = findings.Vuln{CVE: v.CVE, Vendor: v.Vendor, Product: v.Product, Name: v.Name, Ransomware: v.Ransomware, Source: v.SourceID, HasTemplate: v.HasTemplate,
			Stamp: read.Stamp, UnlistedUnaffected: read.Unlisted, VendorLists: vendorLists(read.Lists), StatedUnaffected: statedUnaffected(read.Unaffected),
			RequiredAction: v.RequiredAction, Read: recordReading(read.Reading),
			ReadAnswered: read.Answered, ReadOff: read.ReadingOff}
		facts.set(&out[i])
		ds.set(&out[i])
		_, out[i].NVDAnswered = affected[v.CVE] // KevAffected has an entry, even empty, for every CVE NVD or the CVE record answered for
		for _, row := range read.VendorUnread { // the maker's ends for Windows releases before 10, which NVD states without builds
			if findings.LegacyWindowsEnd(row.EndExcl, row.EndIncl) {
				out[i].VendorRecord = append(out[i].VendorRecord, findings.Affected{CPE: row.CPE, AffectedOnly: true, Lost: row.Lost, VendorCNA: true,
					Range: findings.VersionRange{StartIncl: row.StartIncl, EndIncl: row.EndIncl, EndExcl: row.EndExcl}})
			}
		}
		out[i].RangesFrom = rangesFrom(fromCVEOrg[v.CVE])
		for _, r := range affected[v.CVE] {
			out[i].Affected = append(out[i].Affected, findings.Affected{CPE: r.CPE, AffectedOnly: r.AffectedOnly, VendorList: r.VendorList, Lost: r.Lost, VendorCNA: r.VendorCNA, ADPRow: r.ADPRow, DefaultUnaffected: r.DefaultUnaffected, LineFix: r.LineFix,
				Platforms: r.Platforms, PlatformsRead: r.PlatformsRead, Hardware: r.Hardware, HardwareRead: r.HardwareRead, Range: findings.VersionRange{StartIncl: r.StartIncl, StartExcl: r.StartExcl, EndIncl: r.EndIncl, EndExcl: r.EndExcl}})
		}
		for _, d := range distro[v.CVE] {
			out[i].Distro = append(out[i].Distro, findings.DistroFix{Distro: d.Distro, Release: d.Release, Package: d.Package, Status: d.Status, Fixed: d.Fixed, Pro: d.Pro, Reason: d.Reason, AlmaOwn: d.AlmaOwn})
		}
		if t, err := time.Parse(time.DateOnly, v.DateAdded); err == nil { // an unreadable date stays zero: backlog, never news
			out[i].DateAdded = t
		}
		if v.EPSS != nil {
			out[i].EPSS = *v.EPSS
		}
		out[i].Published = published[v.CVE] // zero when NVD has not answered: counts as recent
	}
	return out, rangeReads, nil
}

// MatchSet is what findings' match pass compares the devices with (findings.Feeds.MatchSet): the exploited lists' entries (Vulns),
// then every other catalogue CVE whose ranges name a product the devices run (scope.Keep), whose vendor states versions of such a
// product in its own notation (SchemeCVEs), that a distribution fixed in a package the devices run (scope.Packages) or that a finding
// holds (scope.Pinned), with the ranges as feeds reads them for matching (matchRows: NVD's with the CVE record's CNA rows beside them,
// else the record's), the vendor's rows read in the product's version scheme (Schemed), the publication day, EPSS and the distributions' word.
// Every entry, the exploited lists' included, carries the same data whichever of these found it; a catalogue CVE outside the reporting
// window is marked (OutsideWindow), never left out, so findings keeps judging the findings that hold it. Nothing while the feeds module is off.
func (a findingsFeeds) MatchSet(ctx context.Context, scope findings.MatchScope) ([]findings.Vuln, error) {
	if a.on != nil && !a.on() {
		return nil, nil
	}
	if scope.PinnedOnly() && a.cache != nil {
		return a.pinnedSet(ctx, scope.Pinned)
	}
	return a.matchSet(ctx, scope)
}

// pinnedSet is MatchSet for a scope of pinned CVEs alone: the kept entries, the others read now (one MatchSet of them) and kept, each
// with the distributions' state as it is now. Each entry is the one MatchSet gives for the same CVEs: a pinned read's entry never
// depends on the other CVEs asked with it.
func (a findingsFeeds) pinnedSet(ctx context.Context, cves []string) ([]findings.Vuln, error) {
	c := a.cache
	c.noteAsk(ctx)
	at, err := c.pinned.follow(ctx, a.st, c.clock())
	if err != nil {
		return nil, err
	}
	ds, _, err := a.distroNow(ctx)
	if err != nil {
		return nil, err
	}
	view, miss := c.pinned.get(ctx, cves)
	if len(miss) > 0 {
		read, err := a.pinnedEntries(ctx, miss)
		if err != nil {
			return nil, err
		}
		if err := c.pinned.put(ctx, a.st, at, read); err != nil {
			return nil, err
		}
		maps.Copy(view, read)
	}
	out := make([]findings.Vuln, 0, len(view))
	for _, v := range view {
		if v != nil {
			e := *v
			ds.set(&e)
			out = append(out, e)
		}
	}
	slices.SortFunc(out, func(x, y findings.Vuln) int { return strings.Compare(x.CVE, y.CVE) })
	return out, nil
}

// pinnedEntries is the entry of each of these CVEs, nil for one the catalogue holds nothing of: put together from the entries the
// devices' match sets keep (keptPinned: a match just read the entries of the findings it opened), else read from the catalogue.
func (a findingsFeeds) pinnedEntries(ctx context.Context, cves []string) (map[string]*findings.Vuln, error) {
	out, cves, err := a.keptPinned(ctx, cves)
	if err != nil || len(cves) == 0 {
		return out, err
	}
	read, err := a.matchSet(ctx, findings.MatchScope{Pinned: cves})
	if err != nil {
		return nil, err
	}
	for _, cve := range cves {
		out[cve] = nil
	}
	for i := range read {
		if _, asked := out[read[i].CVE]; asked {
			v := clipVuln(read[i])
			out[v.CVE] = &v
		}
	}
	return out, nil
}

// distroNow is distroState as the kept pinned entries are given it, with what it says of the distributions' feeds in words
// (distroState.says): read again once a write of the feeds moved PullStamp, and after distroFreshTTL (what the clock changes).
func (a findingsFeeds) distroNow(ctx context.Context) (distroState, string, error) {
	c := a.cache
	if c == nil {
		ds, err := a.distroState(ctx)
		return ds, ds.says(), err
	}
	stamp, err := a.st.PullStamp(ctx) // before the data: what is kept under it is at least as new as it
	if err != nil {
		return distroState{}, "", err
	}
	now := c.clock()
	c.mu.Lock()
	if c.distroStamp == stamp && now.Sub(c.distroAt) < distroFreshTTL && !now.Before(c.distroAt) {
		ds, says := c.distro, c.distroSays
		c.mu.Unlock()
		return ds, says, nil
	}
	c.mu.Unlock()
	ds, err := a.distroState(ctx)
	if err != nil {
		return distroState{}, "", err
	}
	says := ds.says()
	c.mu.Lock()
	c.distro, c.distroSays, c.distroStamp, c.distroAt = ds, says, stamp, now
	c.mu.Unlock()
	return ds, says, nil
}

// feedsStamps is MatchStamp and PullStamp: they move with every write of the feeds' data.
func feedsStamps(ctx context.Context, st *feeds.Store) (string, error) {
	ms, err := st.MatchStamp(ctx)
	if err != nil {
		return "", err
	}
	ps, err := st.PullStamp(ctx)
	if err != nil {
		return "", err
	}
	return ms + "\x00" + ps, nil
}

var _ findings.FollowedFeeds = findingsFeeds{}

// Changed implements findings.FollowedFeeds from feeds' journal (feedsSince). A position is the journal's, with which distributions'
// feeds are on or loading: whether a package's own distribution speaks for it decides how its ranges are read (findings distroDecides).
func (a findingsFeeds) Changed(ctx context.Context, since string) (now string, all bool, cves []string, err error) {
	if a.on != nil && !a.on() { // the module is off: it answers nothing, whatever its data
		return "off", since != "off", nil, nil
	}
	if a.cache != nil { // every page that shows findings asks: a person looking keeps the reads warm, also when the answer is a kept one
		a.cache.noteAsk(ctx)
	}
	var at feedsAt
	seq, rest, _ := strings.Cut(since, ";")
	set, rest, _ := strings.Cut(rest, ";")
	global, was, known := strings.Cut(rest, "\x00")
	if known {
		at.global = global
		at.seq, _ = strconv.ParseUint(seq, 10, 64)
		at.set, _ = strconv.ParseUint(set, 10, 64)
	}
	to, all, cves, err := feedsSince(ctx, a.st, at)
	if err != nil {
		return "", false, nil, err
	}
	_, says, err := a.distroNow(ctx)
	if err != nil {
		return "", false, nil, err
	}
	return fmt.Sprintf("%d;%d;%s\x00%s", to.seq, to.set, to.global, says), all || !known || says != was, cves, nil
}

// matchSet reads the match set of scope from the catalogue (MatchSet without the kept pinned entries): from the kept entries with a
// cache (keptMatchSet), else all read for this call.
func (a findingsFeeds) matchSet(ctx context.Context, scope findings.MatchScope) ([]findings.Vuln, error) {
	if a.cache != nil && !scope.PinnedOnly() {
		return a.keptMatchSet(ctx, scope)
	}
	var kev []findings.Vuln
	var err error
	if scope.PinnedOnly() { // a reader of a few CVEs (findings.Feeds.MatchSet): the list's entries of those alone, read alone
		if kev, err = a.readVulnsOf(ctx, scope.Pinned); err == nil {
			findings.ParseCPEs(kev) // read for this call alone
		}
	} else {
		kev, err = a.Vulns(ctx)
	}
	if err != nil {
		return nil, err
	}
	out := slices.Clone(kev) // the cached list is never written: Schemed is added to the copy
	listed := make(map[string]bool, len(kev))
	for _, v := range kev {
		listed[v.CVE] = true
	}
	more, err := a.catalogueEntries(ctx, scope, listed)
	if err != nil {
		return nil, err
	}
	findings.ParseCPEs(more) // this call's own entries: each CPE parsed once, not once per software line the match compares
	// the reporting window: a catalogue CVE outside it (old, not exploited, no new exploit) is marked, and findings sets it aside; an
	// exploited list's entry never is. A reader of pinned CVEs alone matches no device (a fix's target, a CVE's page): it reads their
	// ranges, not the mark, whose reading of every signal costs more than the rest of its set
	if !scope.PinnedOnly() {
		cves := make([]string, len(more))
		for i, v := range more {
			cves[i] = v.CVE
		}
		outside, err := a.st.OutsideWindow(ctx, cves, a.now())
		if err != nil {
			return nil, err
		}
		for i := range more {
			more[i].OutsideWindow = outside[more[i].CVE]
		}
	}
	out = append(out, more...)
	if err := a.withSchemed(ctx, out); err != nil {
		return nil, err
	}
	if err := a.withDescribed(ctx, out); err != nil {
		return nil, err
	}
	if err := a.withLines(ctx, out); err != nil {
		return nil, err
	}
	if err := a.withReleases(ctx, out); err != nil {
		return nil, err
	}
	return out, nil
}

// withDescribed adds to each entry of vulns the statements its NVD description makes about releases of a product
// (findings.DescribedStatements: "Oracle Java SE 7 Update 17 and earlier"), which findings reads for a line past the last release its
// train's exact rows list. Only descriptions with such words are read (feeds DescribedTexts); an entry with none gets nothing.
func (a findingsFeeds) withDescribed(ctx context.Context, vulns []findings.Vuln) error {
	cves := make([]string, len(vulns))
	for i := range vulns {
		cves[i] = vulns[i].CVE
		vulns[i].Described = nil // a copy of a cached entry shares its slice
	}
	texts, err := a.st.DescribedTexts(ctx, cves)
	if err != nil {
		return err
	}
	for i := range vulns {
		if d, ok := texts[vulns[i].CVE]; ok {
			vulns[i].Described = findings.DescribedStatements(d)
		}
	}
	return nil
}

// withReleases adds to each entry of vulns what findings' closing gate reads for a release line first released after the fix
// (findings lineAfterFix): the release lines of the products its rows name (feeds ReleaseLines: one slice per product, shared by
// every entry that names it; a product no source dates takes the lines of its sibling name of the same maker, under both names:
// productid.ReleaseSiblings) and, for an entry with some, the fixes its sources state with the bound of their time (feeds FixBounds:
// none for a product a row of which is open, unreadable, a third party's or undated). An entry whose rows name no dated product gets
// neither.
func (a findingsFeeds) withReleases(ctx context.Context, vulns []findings.Vuln) error {
	asked := map[string]feeds.ProductKey{} // by productid.NormKey: the rows' products and their siblings
	siblings := map[string][]string{}      // by NormKey, the NormKeys whose lines a product takes when it has none
	type name struct {
		key string // productid.NormKey
		ref findings.ProductRef
	}
	named := make([][]name, len(vulns)) // per entry, the products its rows name, each as its first row spells it
	ask := func(v, p string) string {
		k := productid.NormKey(v, p)
		if _, seen := asked[k]; !seen {
			asked[k] = feeds.ProductKey{Vendor: v, Product: p}
		}
		return k
	}
	for i := range vulns {
		vulns[i].Releases, vulns[i].FixBounds, vulns[i].Ends = nil, nil, nil // a copy of a cached entry shares its slices
		for _, af := range vulns[i].Affected {
			v, p, ok := cpeNames(af.CPE)
			if !ok {
				continue
			}
			k := ask(v, p)
			if _, seen := siblings[k]; !seen {
				siblings[k] = nil
				for _, s := range productid.ReleaseSiblings(v, p) {
					siblings[k] = append(siblings[k], ask(v, s))
				}
			}
			if !slices.ContainsFunc(named[i], func(n name) bool { return n.key == k }) {
				named[i] = append(named[i], name{k, findings.ProductRef{Vendor: v, Product: p}})
			}
		}
	}
	if len(asked) == 0 {
		return nil
	}
	lines, err := a.st.ReleaseLines(ctx, slices.Collect(maps.Values(asked)))
	if err != nil {
		return err
	}
	if len(lines) == 0 {
		return nil
	}
	byKey := make(map[string]findings.ProductReleases, len(lines))
	for k, ls := range lines {
		rl := make([]findings.ReleaseLine, len(ls))
		for i, l := range ls {
			rl[i] = findings.ReleaseLine{Line: l.Line, Released: l.Released, EOL: l.EOL}
		}
		byKey[productid.NormKey(k.Vendor, k.Product)] = findings.ProductReleases{Product: findings.ProductRef{Vendor: k.Vendor, Product: k.Product}, Lines: rl}
	}
	// a named product takes its own lines, else its first dated sibling's under its own name and the sibling's (the release a device runs
	// is matched under either). What an entry gets depends on its own rows alone, never on the entries read with it or on the order of a
	// map: one that read otherwise after a write that changed nothing would have its devices matched again.
	taken := map[string]string{} // by NormKey, the product whose lines it takes
	for k, others := range siblings {
		for _, s := range append([]string{k}, others...) {
			if _, ok := byKey[s]; ok {
				taken[k] = s
				break
			}
		}
	}
	var dated []string
	for i := range vulns {
		var has []string
		add := func(k string, pr findings.ProductReleases) {
			if !slices.Contains(has, k) {
				has = append(has, k)
				vulns[i].Releases = append(vulns[i].Releases, pr)
			}
		}
		for _, n := range named[i] {
			from, ok := taken[n.key]
			if !ok {
				continue
			}
			if from != n.key {
				add(n.key, findings.ProductReleases{Product: n.ref, Lines: byKey[from].Lines})
			}
			add(from, byKey[from])
		}
		if len(vulns[i].Releases) > 0 {
			dated = append(dated, vulns[i].CVE)
		}
	}
	bounds, err := a.st.FixBounds(ctx, dated)
	if err != nil {
		return err
	}
	for i := range vulns {
		for _, b := range bounds[vulns[i].CVE] {
			vulns[i].FixBounds = append(vulns[i].FixBounds, findings.FixBound{Product: findings.ProductRef{Vendor: b.Vendor, Product: b.Product}, At: b.At, Origin: b.Origin,
				Fixes: b.Fixes})
		}
	}
	return a.withEnds(ctx, vulns)
}

// withEnds adds to each entry of vulns with a release line released after it was published the ends every row of it states per
// product (feeds ProductEnds), which findings reads before it rules out a later line with no fix named.
func (a findingsFeeds) withEnds(ctx context.Context, vulns []findings.Vuln) error {
	var later []string
	for _, v := range vulns {
		if !v.Published.IsZero() && slices.ContainsFunc(v.Releases, func(p findings.ProductReleases) bool {
			return slices.ContainsFunc(p.Lines, func(l findings.ReleaseLine) bool { return l.Released.After(v.Published) })
		}) {
			later = append(later, v.CVE)
		}
	}
	if len(later) == 0 {
		return nil
	}
	ends, err := a.st.ProductEnds(ctx, later)
	if err != nil {
		return err
	}
	for i := range vulns {
		for _, e := range ends[vulns[i].CVE] {
			vulns[i].Ends = append(vulns[i].Ends, findings.ProductEnds{Product: findings.ProductRef{Vendor: e.Vendor, Product: e.Product},
				Open: e.Open, Before: e.Before, UpTo: e.UpTo})
		}
	}
	return nil
}

// cpeNames is the vendor and product of a CPE 2.3 match string, lower case and without escapes; false when it names none.
func cpeNames(cpe string) (vendor, product string, ok bool) {
	f := strings.SplitN(cpe, ":", 6)
	if len(f) < 5 || f[0] != "cpe" || f[1] != "2.3" {
		return "", "", false
	}
	vendor, product = strings.ToLower(strings.ReplaceAll(f[3], `\`, "")), strings.ToLower(strings.ReplaceAll(f[4], `\`, ""))
	if vendor == "" || product == "" || vendor == "*" || product == "*" || vendor == "-" || product == "-" {
		return "", "", false
	}
	return vendor, product, true
}

// withLines adds to each entry of vulns what the vendor line sources that are on state about its CVE (findings M-13): the rows per
// release line, the products they speak about it for (with the source's convention and freshness) and the support of those
// products' lines. An entry no line source speaks about is left without any.
func (a findingsFeeds) withLines(ctx context.Context, vulns []findings.Vuln) error {
	at := make(map[string]int, len(vulns))
	cves := make([]string, len(vulns))
	for i, v := range vulns {
		cves[i], at[v.CVE] = v.CVE, i
		vulns[i].Lines, vulns[i].LineCovers, vulns[i].LineSupport = nil, nil, nil // a copy of a cached entry shares its slices
	}
	now := a.now()
	rows, covers, support, err := a.st.LineData(ctx, cves, now)
	if err != nil {
		return err
	}
	sup := map[string][]findings.LineSupport{}
	for _, l := range support {
		sup[l.Product] = append(sup[l.Product], findings.LineSupport{Source: l.Source, Product: l.Product, Line: l.Line, Released: l.Released, AssessedUntil: l.AssessedUntil,
			Ended: !l.AssessedUntil.IsZero() && !l.AssessedUntil.After(now)})
	}
	for _, c := range covers {
		i := at[c.CVE]
		var absent []findings.LineAbsence // the builds known to ship none of the parts the statement places the CVE in
		for _, a := range c.AbsentFrom {
			absent = append(absent, findings.LineAbsence{Build: a.Build, FromLine: a.FromLine, Refs: a.Refs})
		}
		var in []findings.LinePart
		for _, p := range c.In {
			in = append(in, findings.LinePart(p))
		}
		vulns[i].LineCovers = append(vulns[i].LineCovers, findings.LineCover{Source: c.Source, Product: c.Product, Ref: c.Ref, Name: c.Name, StatedAt: c.StatedAt, Absent: c.Absent, Builds: c.Builds,
			OnlyBuilds: c.OnlyBuilds, Parts: c.Parts, AbsentFrom: absent, Stale: c.Stale, Rank: c.Rank, Listed: c.Listed, NeedsRanges: c.NeedsRanges, RaiseOnly: c.RaiseOnly, Line: c.Line, ByName: c.ByName, In: in})
		if !slices.ContainsFunc(vulns[i].LineSupport, func(l findings.LineSupport) bool { return l.Product == c.Product }) {
			vulns[i].LineSupport = append(vulns[i].LineSupport, sup[c.Product]...)
		}
	}
	for _, r := range rows {
		i := at[r.CVE]
		vulns[i].Lines = append(vulns[i].Lines, findings.LineRow{Source: r.Source, Product: r.Product, Line: r.Line, Status: r.Status,
			Introduced: r.Introduced, LastAffected: r.LastAffected, Fixed: r.Fixed, Explicit: r.Explicit, Platforms: r.Platforms})
	}
	return nil
}

// reachedCVEs are the catalogue CVEs the scope's products reach: by a generic range (named, sorted), by a vendor's own rows or a
// distribution's word (more: read only, a kept state shares it) and by a line source (line). None for a scope of pinned CVEs alone
// (PinnedOnly): it reaches no product. g is the kept state whose products and reaches are read (keptProducts, keptReach); nil: all
// read now.
func (a findingsFeeds) reachedCVEs(ctx context.Context, scope findings.MatchScope, g *matchKept) (named []string, more map[string]bool, line []string, err error) {
	if scope.PinnedOnly() {
		return nil, nil, nil, nil
	}
	var products []feeds.RangeProduct
	var both map[feeds.ProductKey]bool // the names a kept product may share with another one of the other kind (keptProducts)
	if g != nil {
		kp, err := a.keptProducts(ctx, g)
		if err != nil {
			return nil, nil, nil, err
		}
		products, both = kp.p, kp.both
	} else if products, err = a.st.RangeProducts(ctx); err != nil {
		return nil, nil, nil, err
	}
	var keys []feeds.ProductKey
	var check []feeds.RangeProduct
	for _, k := range products {
		v, p := feeds.MatchName(k.Vendor, k.Product, k.Record)
		if scope.Keep(v, p, k.Record) || k.Record && scope.Keep(k.Vendor, k.Product, true) {
			key := feeds.ProductKey{Vendor: k.Vendor, Product: k.Product}
			if both[key] {
				check = append(check, k)
				continue
			}
			keys = append(keys, key)
		}
	}
	if len(check) > 0 { // a kept product of names the other kind's ranges also carry: its names only while its own kind's range is there
		live, err := a.st.RangeProductsLive(ctx, check)
		if err != nil {
			return nil, nil, nil, err
		}
		for _, k := range live {
			keys = append(keys, feeds.ProductKey{Vendor: k.Vendor, Product: k.Product})
		}
	}
	pkgs := make([]feeds.DistroPackage, len(scope.Packages))
	for i, p := range scope.Packages {
		pkgs[i] = feeds.DistroPackage{Distro: p.Distro, Release: p.Release, Package: p.Package}
	}
	if g != nil {
		named, more, err = a.keptReach(ctx, g, keys, pkgs)
	} else {
		named, more, err = a.reachOf(ctx, keys, pkgs)
	}
	if err != nil {
		return nil, nil, nil, err
	}
	var lineProducts []string // the catalogue products of the scope a vendor line source may speak about
	for _, key := range feeds.LineProducts() {
		if p, ok := productid.ByKey(key); ok && scope.Keep(p.Vendor, p.Product, false) {
			lineProducts = append(lineProducts, key)
		}
	}
	line, err = a.st.LineCVEs(ctx, lineProducts) // a table no write names by CVE (feeds_line_cve): read for every set
	if err != nil {
		return nil, nil, nil, err
	}
	// the makers' advisories name products as their makers do: a CVE only a bulletin ties to a product the devices run is compared too
	byName, err := a.st.LineNamedCVEs(ctx, func(vendor, product string) bool { return scope.Keep(vendor, product, false) })
	if err != nil {
		return nil, nil, nil, err
	}
	if len(byName) > 0 {
		line = slices.Compact(slices.Sorted(slices.Values(append(line, byName...))))
	}
	return named, more, line, nil
}

// catalogueEntries is MatchSet's part beyond the exploited lists (listed): the catalogue CVEs the scope reaches, each once.
func (a findingsFeeds) catalogueEntries(ctx context.Context, scope findings.MatchScope, listed map[string]bool) ([]findings.Vuln, error) {
	cves, keep, err := a.scopeCVEs(ctx, scope, listed, nil)
	if err != nil || len(cves) == 0 {
		return nil, err
	}
	built, _, err := a.entriesOf(ctx, cves) // matchSet adds the scheme rows of the whole set (withSchemed)
	if err != nil {
		return nil, err
	}
	ds, err := a.distroState(ctx)
	if err != nil {
		return nil, err
	}
	var out []findings.Vuln
	for _, v := range built {
		if keep(v) {
			ds.set(&v)
			out = append(out, v)
		}
	}
	return out, nil
}

// scopeCVEs are the catalogue CVEs the scope reaches beyond the exploited lists (listed), sorted, and which of their entries the match
// set holds (keep): an entry with rows, a model's reading or a distribution's word, and any entry of a pinned CVE or of one a vendor's, a distribution's
// or a line source's word reaches. g is the kept state the reach is read in (reachedCVEs); nil: read now.
func (a findingsFeeds) scopeCVEs(ctx context.Context, scope findings.MatchScope, listed map[string]bool, g *matchKept) ([]string, func(findings.Vuln) bool, error) {
	named, more, line, err := a.reachedCVEs(ctx, scope, g)
	if err != nil {
		return nil, nil, err
	}
	// Every CVE the scope reaches (a range of its products, a finding's pin, a vendor's or a distribution's word) carries every range of
	// it, as an exploited list's entry does: the rows of a CVE never depend on which devices one pass matches or which findings they
	// hold, so the match after one device's change and the hourly pass over every device decide each (device, CVE) alike.
	pinSet := map[string]bool{}
	for _, c := range scope.Pinned {
		pinSet[c] = true
	}
	lineSet := make(map[string]bool, len(line))
	for _, c := range line {
		lineSet[c] = true
	}
	want := make(map[string]bool, len(named)+len(more))
	for _, c := range slices.Concat(named, scope.Pinned, line) {
		if !listed[c] {
			want[c] = true
		}
	}
	for c := range more {
		if !listed[c] {
			want[c] = true
		}
	}
	keep := func(v findings.Vuln) bool {
		return len(v.Affected) > 0 || v.Read != nil || len(v.Distro) > 0 || pinSet[v.CVE] || more[v.CVE] || lineSet[v.CVE]
	}
	return slices.Sorted(maps.Keys(want)), keep, nil // a pinned CVE whose ranges are all gone (rejected) is still judged: its findings go away
}

// distroFreshTTL is how long the distributions' freshness (feeds' DistroFresh) is kept for the match sets that follow (a pass, the
// devices an inventory change rematches one by one) while its stamp (feeds' DistroFreshStamp: a pull, a failure, an on/off of a
// distribution feed) stays the same: within it only the five days' clock moves, and a minute's lag there holds nothing back that matters.
const distroFreshTTL = time.Minute

// distroFresh is feeds' DistroFresh as findings reads it, read again when its stamp changes or after distroFreshTTL while the kept data
// is shared (a.cache): what the files list is decoded once for all the match sets of a pass.
func (a findingsFeeds) distroFresh(ctx context.Context) (map[string]findings.DistroFresh, error) {
	now := a.now()
	stamp, err := a.st.DistroFreshStamp(ctx)
	if err != nil {
		return nil, err
	}
	if c := a.cache; c != nil {
		c.mu.Lock()
		if c.fresh != nil && c.freshStamp == stamp && now.Sub(c.freshAt) < distroFreshTTL && !now.Before(c.freshAt) {
			out := c.fresh
			c.mu.Unlock()
			return out, nil
		}
		c.mu.Unlock()
	}
	got, err := a.st.DistroFresh(ctx, now)
	if err != nil {
		return nil, err
	}
	out := make(map[string]findings.DistroFresh, len(got))
	for d, f := range got {
		out[d] = findings.DistroFresh{Releases: f.Releases, ContentAt: f.ContentAt, Listed: f.Listed, Docs: f.Docs, NamesAny: f.NamesAny}
	}
	if c := a.cache; c != nil {
		c.mu.Lock()
		c.fresh, c.freshStamp, c.freshAt = out, stamp, now
		c.mu.Unlock()
	}
	return out, nil
}

// matchFacts is what an entry carries for the matcher's rules of what it no longer opens (findings INV-14y, INV-14z), read per chunk
// of CVEs like its other data: whether the record's own CNA tagged a reference as the fix (feeds FixReferenced) and the latest date of its
// evidence of exploitation (feeds EvidenceAt). Neither depends on the clock: the entries keep them, and a change of a reference, a list
// entry or a signal names its CVE in feeds' journal (feeds MatchChanges).
type matchFacts struct {
	fixRefs     map[string]feeds.FixRef
	evidence    map[string]time.Time
	unsupported map[string]bool
}

// matchFacts reads the facts of cves; vendorRows are those of them with a row of a record the product's own vendor assigned, the only
// ones whose fix references the matcher reads (findings fixKnown); listed are those of them on an exploited list, the only ones whose
// record's unsupported-when-assigned tag the matcher reads (findings endOfLife).
func (a findingsFeeds) matchFacts(ctx context.Context, cves, vendorRows, listed []string) (matchFacts, error) {
	var f matchFacts
	var err error
	if f.fixRefs, err = a.st.FixReferenced(ctx, vendorRows); err != nil {
		return f, err
	}
	if f.unsupported, err = a.st.UnsupportedWhenAssigned(ctx, listed); err != nil {
		return f, err
	}
	f.evidence, err = a.st.EvidenceAt(ctx, cves)
	return f, err
}

// set puts f's facts of v's CVE on v.
func (f matchFacts) set(v *findings.Vuln) {
	v.FixRefs, v.FixAdvisory, v.EvidenceAt = f.fixRefs[v.CVE] == feeds.FixRefShipped, f.fixRefs[v.CVE] == feeds.FixRefAdvisory, f.evidence[v.CVE]
	v.Unsupported = f.unsupported[v.CVE]
}

// distroState is the distributions' state every entry carries, read at one time (feeds' DistroLoading, DistroOn, DistroKept and
// DistroFirstLoad): what the distribution rows were kept for and which first downloads are due depend on the clock.
type distroState struct {
	loading, on map[string]bool
	kept        map[string][]string
	fresh       map[string]findings.DistroFresh
	first       map[string]findings.DistroLoad
}

func (a findingsFeeds) distroState(ctx context.Context) (distroState, error) {
	var d distroState
	var err error
	if d.loading, err = a.st.DistroLoading(ctx, a.now()); err != nil { // a feed on but not loaded keeps Alpine's questions (NVD would raise a false finding)
		return d, err
	}
	if d.on, err = a.st.DistroOn(ctx, a.now()); err != nil { // a package Ubuntu or Debian built is judged by its data alone while its feeds are on
		return d, err
	}
	if d.kept, err = a.st.DistroKept(ctx); err != nil { // what the distribution rows were kept for: a package outside it waits for the next pull
		return d, err
	}
	if d.fresh, err = a.distroFresh(ctx); err != nil { // a distribution whose data is fresh: its silence about a release it holds decides
		return d, err
	}
	d.first, err = distroFirstLoad(ctx, a.st, a.now()) // a distribution whose first download is to come: its packages wait for it
	return d, err
}

// says is which distributions' feeds are on, loading or owe their first download, as one text.
func (d distroState) says() string {
	return fmt.Sprint(d.loading, d.on, d.first) // fmt writes a map by its sorted keys
}

// set puts d on v.
func (d distroState) set(v *findings.Vuln) {
	v.DistroLoading, v.DistroOn, v.DistroKept, v.DistroFirstLoad, v.DistroFresh = d.loading, d.on, d.kept, d.first, d.fresh
}

// entriesOf is the catalogue entry of each of cves that the catalogue holds (a range or a record), in cves' order, every range of it
// read for matching, without the distributions' state (distroState) and the reporting window: the same entry for every device. reads
// is what was read of each CVE's ranges and record (feeds MatchReads), from which a build adds the rows a version scheme reads (withKept)
// without reading them again.
func (a findingsFeeds) entriesOf(ctx context.Context, cves []string) (_ []findings.Vuln, reads map[string]feeds.MatchRead, _ error) {
	// the rows read for matching, the record stamp, and the vendor's own word on the versions its record does not list (its lists are
	// already the rows read here: matchRows marks a whole list VendorList, so only the exploited-list entries' path passes them on,
	// VendorLists)
	reads, err := a.st.MatchReads(ctx, cves)
	if err != nil {
		return nil, nil, err
	}
	cat, err := a.st.Catalogue(ctx, cves)
	if err != nil {
		return nil, nil, err
	}
	distro, err := a.st.DistroFixesFor(ctx, cves)
	if err != nil {
		return nil, nil, err
	}
	// any exploitation signal of any age: a distribution's "affected, no fix yet" of such a CVE is a finding, of any other a decided pair
	signalled, err := a.st.ExploitationSignalled(ctx, cves)
	if err != nil {
		return nil, nil, err
	}
	var vendorRows []string
	for _, cve := range cves {
		if slices.ContainsFunc(reads[cve].Ranges, func(r feeds.Range) bool { return r.VendorCNA }) {
			vendorRows = append(vendorRows, cve)
		}
	}
	facts, err := a.matchFacts(ctx, cves, vendorRows, nil) // no entry here is an exploited list's (endOfLife reads only those)
	if err != nil {
		return nil, nil, err
	}
	out := make([]findings.Vuln, 0, len(cves))
	for _, cve := range cves {
		e, inCatalogue := cat[cve]
		read := reads[cve]
		rows := feeds.CutCatchAll(read.Ranges) // a record's "every later version" row stops at the trains it names fixes for
		if len(rows) == 0 && !inCatalogue {
			continue // not in the catalogue at all: nothing says anything about it, so it is not judged
		}
		// a range the vendor states for one release line in its own notation (Range.VendorBranch) only opens: it is no part of the record's
		// list, so it neither sets the origin of the ranges nor makes the list complete
		base := slices.DeleteFunc(slices.Clone(rows), func(r feeds.Range) bool { return r.VendorBranch })
		onlyBranch := len(base) == 0 && len(rows) > 0
		if onlyBranch {
			base = rows
		}
		v := findings.Vuln{CVE: cve, NVDAnswered: true, HasTemplate: safeCheckFor(cve), Origin: recordOrigin(base), Stamp: read.Stamp,
			UnlistedUnaffected: read.Unlisted, StatedUnaffected: statedUnaffected(read.Unaffected), Signalled: signalled[cve]}
		v.Read, v.ReadAnswered, v.ReadOff = recordReading(read.Reading), read.Answered, read.ReadingOff
		facts.set(&v)
		complete := !onlyBranch
		for _, r := range rows {
			// the list is complete when its author's every row says what is not listed (the CNA's, as an exploited-list entry reads
			// it): another publisher's row beside it (an ADP's row of another product) neither completes nor breaks it. Such a row that
			// does not say what it does not list only ever says "affected": the author's complete word is about its own products, so a
			// version outside that row proves nothing
			stated := r.StatesUnlisted() // never a lost row's, nor a third party's "every version" on one system
			if r.Origin == v.Origin && !r.VendorBranch {
				complete = complete && stated
			}
			if row, ok := r.MatchRow(); ok {
				v.Affected = append(v.Affected, findings.Affected{CPE: row.CPE, AffectedOnly: row.AffectedOnly || r.Origin != v.Origin && !stated, VendorList: row.VendorList, Lost: row.Lost, VendorCNA: row.VendorCNA, DefaultUnaffected: row.DefaultUnaffected,
					CNARow: r.Origin == feeds.OriginCNA, ADPRow: r.Origin == feeds.OriginADP, LineFix: row.LineFix, Platforms: row.Platforms, PlatformsRead: row.PlatformsRead, Hardware: row.Hardware, HardwareRead: row.HardwareRead, Range: findings.VersionRange{StartIncl: row.StartIncl, StartExcl: row.StartExcl, EndIncl: row.EndIncl, EndExcl: row.EndExcl, VendorBranch: row.VendorBranch}})
			}
		}
		for _, row := range read.VendorUnread { // the vendor's own rows the match does not compare: their products and systems only
			v.VendorRecord = append(v.VendorRecord, findings.Affected{CPE: row.CPE, AffectedOnly: true, Lost: row.Lost, VendorCNA: true,
				Range: findings.VersionRange{StartIncl: row.StartIncl, EndIncl: row.EndIncl, EndExcl: row.EndExcl}})
		}
		switch {
		case v.Origin == feeds.OriginNVD || len(rows) == 0:
		case complete:
			v.RangesFrom = findings.RangesCVEOrg
		default:
			v.RangesFrom = findings.RangesCVEOrgPartial
		}
		if e.Published != nil {
			v.Published = *e.Published
		}
		if e.EPSS != nil {
			v.EPSS = *e.EPSS
		}
		for _, d := range distro[cve] {
			v.Distro = append(v.Distro, findings.DistroFix{Distro: d.Distro, Release: d.Release, Package: d.Package, Status: d.Status, Fixed: d.Fixed, Pro: d.Pro, Reason: d.Reason, AlmaOwn: d.AlmaOwn})
		}
		out = append(out, v)
	}
	return out, reads, nil
}

// recordReading is a CVE's record as a model read it (feeds MatchRead.Reading) as findings reads it: apart from the affected entries,
// each only ever "affected" (findings reading.go).
func recordReading(r *feeds.ReadByAI) *findings.RecordReading {
	if r == nil {
		return nil
	}
	out := &findings.RecordReading{Model: r.Model, Day: r.Day, Page: r.Page, Affected: make([]findings.Affected, len(r.Rows))}
	for i, row := range r.Rows {
		out.Affected[i] = findings.Affected{CPE: row.CPE, AffectedOnly: true, Systems: row.Systems, Range: findings.VersionRange{StartIncl: row.StartIncl, StartExcl: row.StartExcl,
			EndIncl: row.EndIncl, EndExcl: row.EndExcl}}
	}
	return out
}

// unreadLine is the release line a vendor's row that does not read as a range names: it has a start and an end, every bound it states
// reads in the scheme, and all name one line and variant (VMware's "7.0" through "7.0", a whole line). nil when a side is open (CVE JSON
// 5's "0" lessThan "8.0" is every release before 8.0, not line 8.0), a bound does not read, the bounds name two lines, or the row states
// none (feeds.UnreadNotation): such a row may cover any version.
func unreadLine(s *versionscheme.Scheme, r feeds.Range) *versionscheme.Version {
	open := func(b string) bool { // a start Span reads as none: the row reaches every earlier line
		w := strings.ToLower(strings.TrimSpace(b))
		return w == "" || w == "0" || w == "*" || w == "n/a"
	}
	if open(r.StartIncl) && open(r.StartExcl) || r.EndIncl == "" && r.EndExcl == "" {
		return nil // a side left open reaches past the line its other bound names
	}
	var line *versionscheme.Version
	for _, b := range []string{r.StartIncl, r.StartExcl, r.EndIncl, r.EndExcl} {
		if b == "" {
			continue
		}
		v, ok := s.Parse(b)
		if !ok || line != nil && (line.Variant != v.Variant || !slices.Equal(line.Line, v.Line)) {
			return nil
		}
		line = &v
	}
	return line
}

// withSchemed adds to each entry of vulns the ranges its vendor states in its own notation, read in the version scheme of the
// product they name (feeds.RangeScheme): what the matcher and findings.FixOf read the vendor's fixed release of a device's train from;
// and the rows that only support "not affected" (feeds.StatementScheme: ranges the vendor states unaffected, model-limited ranges).
// An entry no such range names is left without any.
func (a findingsFeeds) withSchemed(ctx context.Context, vulns []findings.Vuln) error {
	if len(vulns) == 0 {
		return nil
	}
	cves := make([]string, len(vulns))
	for i, v := range vulns {
		cves[i] = v.CVE
	}
	reads, err := a.st.MatchReads(ctx, cves)
	if err != nil {
		return err
	}
	setSchemed(vulns, reads)
	return nil
}

// setSchemed is withSchemed with the CVEs' ranges already read (feeds MatchReads: MatchRead.Schemed).
func setSchemed(vulns []findings.Vuln, reads map[string]feeds.MatchRead) {
	for i := range vulns {
		vulns[i].Schemed = nil // a copy of a cached entry shares its slice: never append to it
		for _, r := range reads[vulns[i].CVE].Schemed {
			if sr, ok := schemedRange(r); ok {
				vulns[i].Schemed = append(vulns[i].Schemed, sr)
			}
		}
	}
}

// schemedRange is one row a version scheme reads (feeds MatchRead.Schemed) as findings reads it; ok is false for a row of no product
// with a scheme.
func schemedRange(r feeds.Range) (_ findings.SchemedRange, ok bool) {
	unaffected, modelOnly := false, false
	s, sp, _, ok := feeds.RangeScheme(r)
	if !ok { // a range the vendor states unaffected, or one limited to some models: only ever "not affected"
		if s, sp, unaffected, ok = feeds.StatementScheme(r); !ok {
			// a vendor's affected row of a product with a scheme that does not read in it (Juniper's "22.2" lessThan "22.2*"):
			// kept as unread, so the rows that do read are not taken as the vendor's whole word
			if p, found := productid.ByRangeName(r.Part, r.Vendor, r.Product); found && p.Scheme != "" && r.Origin != feeds.OriginNVD && !r.Unaffected() {
				if ps, found := versionscheme.Lookup(p.Scheme); found {
					// with the hardware the row holds on: a row of other hardware than the device's says nothing of it (findings)
					return findings.SchemedRange{Product: p.Key, Scheme: ps, Origin: r.Origin, Unread: true, UnreadLine: unreadLine(ps, r), Platforms: r.Platforms}, true
				}
			}
			return findings.SchemedRange{}, false
		}
		modelOnly = !unaffected
	}
	p, ok := productid.ByRangeName(r.Part, r.Vendor, r.Product)
	if !ok {
		return findings.SchemedRange{}, false
	}
	if sp.Words { // read from words (Junos's "22.2*", a bare line, "12.3 prior to 12.3R11"): an unread row that also raises, never closes
		return findings.SchemedRange{Product: p.Key, Scheme: s, Span: sp, Origin: r.Origin, Unread: true, UnreadLine: unreadLine(s, r), Platforms: r.Platforms}, true
	}
	// Complete: the vendor's own record states the rest unaffected. A row kept in the vendor's notation keeps the record's
	// defaultStatus whoever assigned it (feeds trustRow), so the assigner is checked here (VendorCNA); NVD's and an ADP's rows
	// never say what an unlisted version is
	sr := findings.SchemedRange{Product: p.Key, Scheme: s, Span: sp, Origin: r.Origin, Unaffected: unaffected, ModelOnly: modelOnly,
		Complete: r.Origin == feeds.OriginCNA && r.VendorCNA && r.DefaultStatus == feeds.DefaultUnaffected, VendorCNA: r.Origin == feeds.OriginCNA && r.VendorCNA}
	if modelOnly { // the hardware it holds on
		sr.Platforms = r.Platforms
	}
	return sr, true
}

// recordOrigin is the origin of a CVE's ranges as the catalogue's precedence gave them: nvd when any is NVD's, else cna when the CNA
// gave any, else adp ("" for none).
func recordOrigin(rows []feeds.Range) string {
	origin := ""
	for _, r := range rows {
		switch {
		case r.Origin == feeds.OriginNVD:
			return feeds.OriginNVD
		case r.Origin == feeds.OriginCNA || origin == "":
			origin = r.Origin
		}
	}
	return origin
}

// rangesFrom maps the source feeds stored for a CVE's ranges to what findings may do with them: "" (NVD), a
// complete CVE.org list (may close), or a partial one (may only raise).
func rangesFrom(src string) string {
	switch src {
	case "cve.org":
		return findings.RangesCVEOrg
	case "cve.org-partial":
		return findings.RangesCVEOrgPartial
	}
	return ""
}

// findingsHave is feeds' "I have this" scopes, by declared device, as findings reads them (INV-11).
func findingsHave(st *feeds.Store) func(ctx context.Context) (map[string]findings.Have, error) {
	return func(ctx context.Context) (map[string]findings.Have, error) {
		got, err := st.HaveSince(ctx)
		if err != nil {
			return nil, err
		}
		out := make(map[string]findings.Have, len(got))
		for id, h := range got {
			out[id] = findings.Have{Key: h.Key, Since: h.Since}
		}
		return out, nil
	}
}

// findingsPublisher writes findings' events to the event log, in the transaction of the change they announce.
type findingsPublisher struct{ bus *events.Bus }

func (p findingsPublisher) AddTx(ctx context.Context, tx *sql.Tx, name string, payload any) error {
	return p.bus.AddTx(ctx, tx, events.Event{Name: name, Data: payload})
}

// ---- inventory -> mitigation (mitigation.Vendors) ----

type mitigationVendors struct {
	inv *inventory.Service
}

func (a mitigationVendors) HasFirewallVendor(ctx context.Context, vendor string) (bool, error) {
	return a.inv.HasDevice(ctx, []string{"firewall", "router"}, vendor)
}

// ---- building the services ----

// buildServices builds the module services that others reach through ports, once, in dependency order, and
// subscribes the cross-module reactions. serve calls it after deps has its base fields; the handlers, jobs and
// subscribers all share these instances.
func buildServices(ctx context.Context, d *deps) error {
	// Order: inventory and notify first, then auth with notify's code mailer, then core. notify needs the user
	// directory, the time zone and the device names, which come from auth, core and inventory: its adapters
	// (notifyUsers, orgZone, notifyDevices) read d.Auth and d.Core when asked, so one instance of each service
	// exists and no setter is needed. Without the notify module on, the mailer says it is not available and email
	// two-step accounts get 503 twofa_email_unavailable (INV-8, never password-only).
	var err error
	d.Proxy = newRouter(d)                    // before the modules: every client of theirs that reaches the Internet is made with it
	if d.Runs, err = newRuns(d); err != nil { // before the modules: each registers its kinds of run on it
		return fmt.Errorf("runs: %w", err)
	}
	if d.Schedules, err = newSchedules(d); err != nil { // before the modules: each registers its schedules on it
		return fmt.Errorf("schedules: %w", err)
	}
	d.Inventory = newInventory(d) // before feeds: feeds takes the inventory (feeds.Inventory)
	d.Inventory.EndWith(ctx)      // its background re-reading stops with the server
	d.BoxName.useRow(boxRowName(d.Inventory))
	notifySvc := newNotify(d)
	if d.Auth, err = auth.New(auth.Config{DB: d.DB, Secrets: d.Secrets, Audit: d.Audit, Mailer: notifySvc.CodeMailer(), Clock: d.Clock, Log: d.Log, Argon2: d.Argon2}); err != nil {
		return fmt.Errorf("auth: %w", err)
	}
	if d.Conn, err = newConn(d); err != nil {
		return fmt.Errorf("connections: %w", err)
	}
	if d.ConnReader, err = read.New(read.Config{Conns: d.Conn, Log: d.Log}); err != nil {
		return fmt.Errorf("connection reader: %w", err)
	}
	if d.OIDC, err = authoidc.New(authoidc.Deps{Proxy: d.Proxy, DB: d.DB, Secrets: d.Secrets, Auth: d.Auth, Audit: d.Audit, Log: d.Log, Clock: d.Clock, Zone: orgTimeZone(d)}); err != nil {
		return fmt.Errorf("auth-oidc: %w", err)
	}
	intakeCfg := agentintake.Config{Zone: orgTimeZone(d), DB: d.DB, Audit: d.Audit, Sink: d.Inventory, Software: d.Inventory, Services: d.Inventory, Approver: d.Inventory, Secrets: d.Secrets, Conn: d.Conn, Clock: d.Clock, Log: d.Log,
		TrustAnchor: d.TrustAnchor, HostAllowed: d.HostAllowed, BoxURL: d.BaseURL, MirrorDir: d.OsqueryDir}
	if d.Schedules != nil { // a nil *schedule.Service inside the field would not compare equal to nil
		intakeCfg.Schedules = d.Schedules
	}
	if d.AgentIntake, err = agentintake.New(intakeCfg); err != nil {
		return fmt.Errorf("agent-intake: %w", err)
	}
	if d.Schedules != nil { // the Wazuh pull is a core/schedule owner
		if err := d.Schedules.Register(d.AgentIntake.ScheduleOwner()); err != nil {
			return fmt.Errorf("agent-intake: %w", err)
		}
	}
	d.Logs = logexport.New()
	d.PurgeGate = &core.PurgeGate{}
	var scope core.SetupScope // the wizard's LAN ranges become the inventory's scope (INV-15, #350)
	if d.Inventory != nil {
		scope = d.Inventory
	}
	if d.Core, err = core.NewAPIHandlers(core.HandlersConfig{Scope: scope, BoxLAN: func(ctx context.Context) (netip.Prefix, bool) { return d.Network.ManagementLAN(ctx) }, BoxNetwork: func(ctx context.Context) (string, bool) { return d.Network.BoxNetwork(ctx) }, Logs: d.Logs, SpoolDir: logSpoolDir(d.DataDir), DB: d.DB, Auth: d.Auth, Reg: d.Reg, Audit: d.Audit, Secrets: d.Secrets, Log: d.Log, Clock: d.Clock, Facts: privacyFacts{conns: d.Conn, d: d}, Names: auditNamer{d: d}, Conns: d.Conn,
		DataDir: d.DataDir, DataFiles: moduleDataFiles, Schema: schemaSets(wiredModules()), Restart: d.Restart, KeyPath: d.KeyPath,
		Host: purgeHost(d), OSBusy: func(ctx context.Context) bool { return d.OS != nil && d.OS.Busy(ctx) }, BeforeWipe: purgeBeforeWipe(d), Gate: d.PurgeGate, AlsoKept: purgeAlsoKept(d), KeepRows: purgeKeptRows(d), AlsoFreeze: purgeFreezes(d)}); err != nil {
		return fmt.Errorf("core: %w", err)
	}
	//nolint:contextcheck // the start-up settle of a first-run restore runs on the OS handlers' own context, bounded to 10 s, like resume
	if d.OS, err = newOSHandlers(*d); err != nil {
		return fmt.Errorf("os updates: %w", err)
	}
	if d.HostSocket != "" && d.Runs != nil && d.Schedules != nil { // scheduled backups: only a box with the helper keeps backups
		if err := d.Runs.Register(d.OS.BackupRunKind()); err != nil {
			return fmt.Errorf("scheduled backups: %w", err)
		}
		if err := d.Schedules.Register(d.OS.BackupScheduleOwner()); err != nil {
			return fmt.Errorf("scheduled backups: %w", err)
		}
	}
	sensor := &spanSensor{reg: d.Reg} // its service comes below: the Box network page needs the sensor and the sensor needs the page's settings
	//nolint:contextcheck // AddressesChanged (core) has no context; Invalidate bounds its own read (boxAddrTimeout)
	if d.Network, err = newNetworkHandlers(d, sensor); err != nil {
		return fmt.Errorf("box network: %w", err)
	}
	if d.Honeypot, err = newHoneypot(d); err != nil {
		return fmt.Errorf("honeypot: %w", err)
	}
	if d.HostSocket != "" {
		d.SensorStart = &startWatch{now: d.Clock}
		d.ScanStart = &startWatch{now: d.Clock, busyOnly: true}
	}
	sp, err := newSensorPassive(*d)
	if err != nil {
		return fmt.Errorf("sensor-passive: %w", err)
	}
	d.SensorPassive = sp
	sensor.svc = sp
	d.SensorDispatcher = sensoractive.NewDispatcher(sensoractive.DispatcherOptions{Now: d.Clock, Log: d.Log, ContainerOnly: d.Reg != nil && d.Reg.ContainerOnly()})
	fs, err := feedsService(*d)
	if err != nil {
		return fmt.Errorf("feeds: %w", err)
	}
	// The built-in feeds are rows from the first start on: a job that reads a feed's state before any request or pull asked for them
	// (the warm reads, four seconds after a fresh install) finds them, not "feeds: not found".
	if err := fs.Seed(ctx); err != nil {
		return fmt.Errorf("feeds: %w", err)
	}
	// The stored Windows releases are known before findings exists, so no match (an event's or the hourly pass's, a run the start
	// resumes, a sensor's report) ever reads a build with the hand table alone and decides it differently from the next one.
	learnWindowsReleases(ctx, *d)
	inv := findingsInventory{d.Inventory}
	cache := vulnCacheOf(d.DB)
	cache.endWith(ctx)
	feed := findingsFeeds{st: fs.Store(), cache: cache}
	if d.Reg != nil {
		feed.on = func() bool { return d.Reg.Enabled("feeds") }
	}
	// Backlog: findings the reconcile job creates for old KEV entries are backlog, silent for notify (findings does not import notify).
	cfg := findings.ServiceConfig{DB: d.DB, Audit: d.Audit, Inventory: inv, Feeds: feed, Log: d.Log, Clock: d.Clock, Zone: orgTimeZone(d), Backlog: events.WithBaseline,
		Life:      ctx,                      // a match a person's write left running ends with the server
		HaveSince: findingsHave(fs.Store()), // "I have this" on Home scopes the one device it declared
		Applied:   mitigationApplied,        // a merge keeps the finding a person marked a mitigation item applied on
		Lifecycle: d.Lifecycle,              // a merge that folds two findings tells mitigation and response (registerLifecycle)
		SafeCheck: safeCheckFor}             // "a safe check exists": the scan's own pack, the same answer as KevInfo.HasTemplate
	if d.Wake != nil {
		cfg.Wake = func() { d.Wake("findings", "reconcile") } // a person's "Rematch now"
	}
	cfg.DataLoad = func(ctx context.Context) ([]string, []string, error) { // before the vulnerability data loaded once, devices wait for it
		if feed.on != nil && !feed.on() {
			return nil, nil, nil
		}
		l, err := fs.Store().DataLoadState(ctx, d.Clock())
		return l.Waiting, l.GaveUp, err
	}
	reach := oldReachHoldOf(d.DB)
	cfg.Reached = func(r findings.Reach) { // the older CVEs of the devices' software feeds keeps (feeds old tier)
		reach.set(r)
		if feed.on == nil || feed.on() {
			fs.ReachMoved(ctx) // a fill owed (an update from a release without the tier, a new rule) starts now, not at the feed's next pull
		}
	}
	cfg.OlderLoading = func(ctx context.Context) bool { // the coverage says their first fill is still to come
		loading, err := fs.OldTierLoading(ctx)
		return err == nil && loading
	}
	cfg.OlderAwaited = func(ctx context.Context, r findings.Reach) (bool, error) { // a new device waits for the older CVEs of its software
		if feed.on != nil && !feed.on() {
			return false, nil
		}
		state, err := fs.OlderFor(ctx, feedsReach(r))
		return state == feeds.OlderLoading, err
	}
	if d.Inventory != nil {
		d.CatalogueGate = newCatalogueGate(d.Inventory.CatalogueSettled)
		cfg.StartGate = d.CatalogueGate.wait
	}
	cfg.Urgency = urgencySources(d) // the urgency pass: feeds' signals, the devices' types and exposure, the intrusion alerts
	if d.Bus != nil {
		cfg.Publisher = findingsPublisher{d.Bus}
		// the outcome of a person's write: whether a device was matched past the write, and whether the reader is (findings outcome.go)
		cfg.EventHead = d.Bus.Head
		cfg.MatchPast = func(seq int64) bool { return d.Bus.Past(subFindingsMatch, seq) }
		cfg.PendingFor = func(ctx context.Context, devices []string) (bool, error) { return matchPending(ctx, d, devices) }
		cfg.BaselineFor = func(ctx context.Context, devices []string) ([]string, error) { return matchBaseline(ctx, d, devices) }
		cfg.WaitingSince = func(ctx context.Context, devices []string) (map[string]time.Time, error) {
			return matchWaitingSince(ctx, d, devices)
		}
	}
	if d.Inventory != nil {
		cfg.OthersChanged = d.Inventory.OthersChangedSoftware // "includes other changes": the software history since the write
		invSvc := d.Inventory
		cfg.Identify = func(ctx context.Context, actor string) error { // a person's "Rematch now" identifies every device again first
			r, err := invSvc.ReidentifyAll(ctx, actor)
			d.Log.InfoContext(ctx, "inventory: every device identified again, as asked", "devices", r.Devices, "changed", r.Changed, "failed", r.Failed)
			return err
		}
	}
	// a vendor's package no catalogue names gets its product from its package metadata and feeds' identity index (metaidentity.go)
	makers := &findingsMakers{st: fs.Store(), on: feed.on}
	cfg.Makers = makers.answer
	if d.Findings, err = findings.NewService(cfg); err != nil { //nolint:contextcheck // it follows every commit for as long as the service lives, not this call
		return err
	}
	d.FindingsFeeds = &feed
	// The devices that wait are matched first, then every other one. The wake alone (feedsDeps) is dropped while a pass runs.
	fs.OlderLoaded = func(context.Context) {
		if d.Reg == nil || d.Reg.Enabled("findings") {
			d.Findings.OlderLoaded()
		}
	}
	var gate server.ModuleGate // a nil *modreg.Registry inside the interface would not compare equal to nil
	if d.Reg != nil {
		gate = d.Reg
	}
	d.FindingHandlers = findings.NewFindingHandlers(ctx, d.Findings, inv, feed, gate) // their background ends with the service
	// Home's one read (GET /findings/overview; also the shell's nav badges) carries inventory's device counts and notify's sent
	// messages and open incidents; findings imports neither.
	home := findings.HomeSources{Alerts: notifySvc.SentSince, Incidents: notifySvc.OpenIncidents}
	if d.Inventory != nil {
		home.Devices = d.Inventory.DeviceCounts
	}
	d.FindingHandlers.SetHome(home)
	d.FindingHandlers.SetPublic(publicIssues{d: *d}) // External exposure's issues, assets of the findings as devices are
	// switching the module on or off adds or removes them from every count
	if d.Reg != nil {
		d.Reg.OnChange(func(id string, _ bool) {
			if id == exposure.ModuleID {
				d.FindingHandlers.PublicChanged(ctx, true)
			}
		})
	}
	d.FindingHandlers.SetScanReach(scanReach(d))
	// The ai service comes before mitigation: mitigation reaches the AI only through this door (mitigation.AI), and the door is
	// unavailable while no profile is assigned, so the page offers no AI button then.
	cases := caseSource{findings: d.Findings, feeds: fs.Store()}
	d.AIFacts = aiFacts{feeds: fs.Store(), cases: cases, inv: inv, boxID: aiBoxID(d.Inventory)}
	ask := aiAsk{feeds: fs.Store(), findings: d.Findings, cases: cases, inv: d.Inventory, gate: gate}
	if d.AI, err = newAI(ctx, d, d.AIFacts, ask, ask); err != nil { // ask is also device_updates' door, typed (#935)
		return fmt.Errorf("ai: %w", err)
	}
	// a check of possible findings reads a CVE's references and asks the AI through this door (findings imports neither)
	checker := possibleChecker{feeds: fs.Store(), ai: d.AI, reg: d.Reg, records: &recordCache{},
		sharing: func(ctx context.Context) bool { return core.CommunitySharing(ctx, d.DB) }}
	d.FindingsChecker = &checker // the warm-reads job renews its kept records (warmreads.go)
	d.Findings.SetChecker(checker)
	d.AI.OnSettingsChanged(d.Findings.ResumeResearch) // a raised budget or the research turned on goes on at once
	// software no standard data names is identified by the AI among the catalogue's products through this door (aiidentity.go)
	ident := softwareIdentifier{feeds: fs.Store(), ai: d.AI, inv: inv}
	if d.Auth != nil {
		ident.users = d.Auth.ListUsers
	}
	d.Findings.SetIdentifier(ident)
	// what a device says about itself is read by the AI, for the devices no other layer names, through this door (inventory appliedai.go)
	if d.Inventory != nil {
		d.Inventory.SetDeviceReader(deviceReader{feeds: fs.Store(), ai: d.AI, reg: d.Reg, cands: &deviceCandidates{}})
	}
	aiDoor := aiMitigation{svc: d.AI, cases: cases, inv: d.Inventory, log: d.Log}
	if d.HostSocket != "" { // the box's subnets and gateways decide which firewalls are on a device's path; no host, not known
		aiDoor.net = aiNetReader(hostclient.New(d.HostSocket))
	}
	provider, err := mitigation.NewProvider(d.DB, mitigationVendors{d.Inventory}, aiDoor)
	if err != nil {
		return err
	}
	provider.SetAgents(agentReports(d)) // "How to check" never promises an agent that no longer reports the device
	d.FindingHandlers.SetGuidance(provider)
	if d.MitigationHandlers, err = mitigation.NewActionHandlers(d.DB, d.Audit, d.Findings, d.FindingHandlers, aiDoor, d.Clock); err != nil {
		return err
	}
	d.PackLoader = mitigation.NewLoader(d.DB, d.Audit, packVerifier{trust: d.PackTrust}, d.Log, d.Clock)
	if d.Response, err = newResponse(d); err != nil { //nolint:contextcheck // response's BoxAddrs port has no context: it reads the decoys with its own short budget
		return fmt.Errorf("response: %w", err)
	}
	registerLogSources(d)
	registerLifecycle(d, notifySvc, fs)
	subscribe(*d)
	if d.Internet, err = newInternet(ctx, d); err != nil { // after feeds: a change of the proxy asks its sources to try again
		return fmt.Errorf("internet access: %w", err)
	}
	return nil
}

// rematchTimeout bounds the work of a baseline re-match: a baseline can mean many devices and CVEs. It runs on the goroutine of the
// inventory.rematch reader, so it holds only that reader meanwhile.
const rematchTimeout = 2 * time.Minute

// Names of the readers of the event log subscribe wires (core/events): a durable one's place is stored under its name.
const (
	subFindingsMatch = "findings.match"
	subInventoryHint = "inventory.rematch"
	subScanNewKEV    = "scan.new-kev"
)

// subscribe wires the events between modules on d.Bus (core/events). Each reader says how it may miss events: a durable one is handed
// every event until it succeeds (its effect is stored and nothing else would bring it back), a hint names the job that rebuilds what it
// keeps (TestEveryEventReaderSaysHowItMayMissEvents). A reader acts only while its module is on (SYS-5).
// scan.finding.confirmed -> findings.ConfirmFromScan stays unwired until the scan module exists (deferred).
func subscribe(d deps) {
	if d.Bus == nil {
		return
	}
	on := func(module string, fn func(ctx context.Context, data any) error) func(ctx context.Context, data any) error {
		return func(ctx context.Context, data any) error {
			if d.Reg != nil && !d.Reg.Enabled(module) {
				return nil
			}
			return fn(ctx, data)
		}
	}
	// by event name, in one reader: its events are handled in the order they were written
	byName := func(m map[string]func(ctx context.Context, data any) error) (names []string, h events.Handler) {
		return slices.Sorted(maps.Keys(m)), func(ctx context.Context, e events.Event) error { return m[e.Name](ctx, e.Data) }
	}
	// An attack here is layer 1 at once: the urgency pass runs now; its own job runs it every few minutes anyway.
	d.Bus.Subscribe(events.Subscriber{Name: "findings.urgency-alerts", Events: []string{idsmodule.EventAlertDetected}, ReconciledBy: "findings/urgency",
		Handle: urgencyOnAlerts(&d)})
	// A device whose software, OS or model changed is matched again (a device's OS or model can decide its findings by itself: an LLDP
	// switch stating "JUNOS 15.1R7.9" has no software row), once per device for the events of a page (matchDevices). Other field
	// changes (hostname, kind, last seen) do not match it again (#703). The findings it makes are announced from this reader's work:
	// the reader is durable, so a busy writer or a restart cannot lose a finding's first alert.
	d.Bus.Subscribe(events.Subscriber{Name: subFindingsMatch, Events: []string{inventory.EventMatchChanged, inventory.EventAssetDiscovered,
		inventory.EventAssetUpdated, inventory.EventSoftwareChanged}, Durable: true, Timeout: matchBatchTimeout, Batch: matchDevices(&d)})
	// The findings lists show devices (their names, whether they are added, ignored): a change of a device has the kept lists computed
	// again, once such changes are quiet, though no finding changed. They are computed at every start.
	d.Bus.Subscribe(events.Subscriber{Name: "findings.kept-lists", Events: []string{inventory.EventAssetDiscovered, inventory.EventAssetUpdated,
		inventory.EventAssetDeleted, inventory.EventAssetApproved, inventory.EventAssetIgnored, inventory.EventAssetUnignored, inventory.EventSoftwareChanged},
		ReconciledBy: events.AtStart, Handle: func(ctx context.Context, e events.Event) error {
			return on("findings", func(ctx context.Context, data any) error {
				var ev inventory.AssetEvent
				if err := eventInto(data, &ev); err != nil {
					return err
				}
				d.FindingHandlers.DevicesChanged(ctx, ev.AssetID)
				return nil
			})(ctx, e.Data)
		}})
	// The public targets' issues are assets of the lists too: a scan that wrote them, a person's handling and an acceptance that ran
	// out outside a scan, and a target's deletion count them again, and so does the module's being switched on or off.
	d.Bus.Subscribe(events.Subscriber{Name: "findings.public-issues", Events: []string{exposure.EventScanWritten, exposure.EventIssuesChanged},
		ReconciledBy: events.AtStart, Handle: func(ctx context.Context, e events.Event) error {
			return on(exposure.ModuleID, func(ctx context.Context, _ any) error {
				d.FindingHandlers.PublicChanged(ctx, e.Name == exposure.EventScanWritten)
				return nil
			})(ctx, e.Data)
		}})
	// An ignored device's findings stay as they are: ignoring is an attribute of the device, and every list leaves its findings out
	// (while it is ignored nothing new is made: MatchInput says it is not there, AssetIDs leaves it out). It is silent too: the urgency
	// pass does not rate its findings, so no rise of them reaches notify, response, the SIEM export or To review. Stop ignoring sends
	// inventory.asset.updated with match, so the device is matched and rated again at once: a rise that happened while it was ignored
	// is told then, by the one Tell rule.
	// A finding on a device, or a honeypot hit from it, is a reason to look at a private-address device that was held out of To review:
	// it joins To review with its one new-device notice (inventory INV-49). EarnReview is idempotent (the device earns it once), and
	// nothing else would bring the device to To review: durable.
	reviewNames, review := byName(map[string]func(ctx context.Context, data any) error{
		findings.EventCreated: on("inventory", func(ctx context.Context, data any) error {
			var ev struct {
				AssetID string `json:"asset_id"`
			}
			if err := eventInto(data, &ev); err != nil {
				return err
			}
			return d.Inventory.EarnReview(ctx, ev.AssetID)
		}),
		// so is a finding that becomes exploited or under attack here (its CVE joined an exploited list)
		findings.EventUrgencyRaised: on("inventory", func(ctx context.Context, data any) error {
			var ev struct {
				AssetID string `json:"asset_id"`
				To      int    `json:"to"`
			}
			if err := eventInto(data, &ev); err != nil {
				return err
			}
			if ev.To < findings.UrgencyUnderAttack || ev.To > findings.UrgencyExploited {
				return nil
			}
			return d.Inventory.EarnReview(ctx, ev.AssetID)
		}),
		honeypot.EventHitCreated: on("inventory", func(ctx context.Context, data any) error {
			var ev struct {
				SrcAssetID string `json:"src_asset_id"`
			}
			if err := eventInto(data, &ev); err != nil {
				return err
			}
			if ev.SrcAssetID == "" {
				return nil
			}
			return d.Inventory.EarnReview(ctx, ev.SrcAssetID)
		}),
	})
	d.Bus.Subscribe(events.Subscriber{Name: "inventory.review", Events: reviewNames, Durable: true, Handle: review})
	// The feeds' news decides devices again: inventory announces the devices to match (inventory.match.changed, read by findings.match).
	// A missed one is caught by findings' hourly match pass (reconcile), which also matches every device again after a lost baseline.
	rematchNames, rematch := byName(map[string]func(ctx context.Context, data any) error{
		feeds.EventNewKEV:        newKEV(&d, on),
		feeds.EventVulnUpdated:   on("inventory", rematchUpdated(d)), // a CVE whose vendor or product changed
		feeds.EventRangesUpdated: on("inventory", rangesUpdated(&d)), // new NVD affected versions: the first fill is backlog
		feeds.EventSyncBaseline: on("inventory", func(ctx context.Context, _ any) error {
			ctx, cancel := context.WithTimeout(ctx, rematchTimeout)
			defer cancel()
			_, err := d.Inventory.RematchAll(events.WithBaseline(ctx))
			return err
		}),
	})
	// How this reader may miss news: it is a hint, not durable (several feeds events are published outside a transaction, which a durable
	// reader refuses). A restart runs the reconcile job at start, and a hint that fails wakes it (findings NoteNews: now, or right after
	// the pass that runs), so a failed hint costs the time of one pass, never the next hourly one.
	d.Bus.Subscribe(events.Subscriber{Name: subInventoryHint, Events: rematchNames, ReconciledBy: "findings/reconcile", Timeout: rematchTimeout,
		Handle: wakeOnFailure(rematch, func() {
			if d.Findings != nil {
				d.Findings.NoteNews()
			}
		})})
	// The scan module records a new KEV entry for its rescan job once findings matched the entry's devices (newKEVForScan), in a reader
	// of its own so a wait holds no other work. A missed one is recorded by the rescan job's catch-up, which reads the entries feeds
	// recorded as announced in the list's own transaction (feeds_kev.announced_at).
	d.Bus.Subscribe(events.Subscriber{Name: subScanNewKEV, Events: []string{feeds.EventNewKEV}, ReconciledBy: "scan/rescan", Timeout: newKEVTimeout,
		Handle: func(ctx context.Context, e events.Event) error { return on("scan", newKEVForScan(&d))(ctx, e.Data) }})
	// A device whose network scan was turned off (or that may no longer be scanned) stops being scanned now; the scan job reads the
	// devices' settings again at every run.
	d.Bus.Subscribe(events.Subscriber{Name: "scan.devices", Events: []string{inventory.EventAssetUpdated}, ReconciledBy: "scan/rescan",
		Handle: func(ctx context.Context, e events.Event) error {
			return on("scan", func(ctx context.Context, data any) error {
				var ev inventory.AssetEvent
				if err := eventInto(data, &ev); err != nil {
					return err
				}
				return scanService(d).DeviceChanged(ctx, ev.AssetID)
			})(ctx, e.Data)
		}})
	// The first device that states Alpine Linux (its SNMP answer, its agent, a person's OS) pulls alpine-osv now, not at the next feeds
	// check: until it is loaded that device's Alpine-only CVEs stay questions.
	d.Bus.Subscribe(events.Subscriber{Name: "feeds.distro-wake", Events: []string{inventory.EventAssetDiscovered, inventory.EventAssetUpdated},
		ReconciledBy: "feeds/pull", Handle: func(ctx context.Context, e events.Event) error { return on("feeds", alpineWake(d))(ctx, e.Data) }})
	// A story of the logs that turns serious, or asks a question, is checked by the AI (modules/ai logcheck.go); a missed one would
	// leave its incident unchecked. Queuing the same state twice queues it once.
	d.Bus.Subscribe(events.Subscriber{Name: "ai.log-check", Events: []string{logs.EventStoryChanged}, Durable: true,
		Handle: func(ctx context.Context, e events.Event) error {
			return on("ai", func(ctx context.Context, data any) error { return d.AI.StoryChanged(ctx, data) })(ctx, e.Data)
		}})
	// new_port, the one reader of a new port: response records it as a trigger keyed by the port and the scan's day, so one handed
	// again is recorded once.
	d.Bus.Subscribe(events.Subscriber{Name: "response.ports", Events: []string{exposure.EventScanWritten}, Durable: true,
		Handle: func(ctx context.Context, e events.Event) error {
			return on("response", exposurePortsOpened(d))(ctx, e.Data)
		}})
}

// matchBatchTimeout bounds one call of the findings.match reader: a page of events can name several large devices (a device of 1,245
// findings takes seconds on a small box); each device's match has its own bounds (findings' eventRunTimeout).
const matchBatchTimeout = 30 * time.Minute

// matchDevices is the findings.match reader: the devices a page of events names are matched once each (matchGroups). A device deleted
// after its event went out is done. A match that failed for a reason that passes (the writer busy or locked, the disk full:
// store.IsTransient), or because the reader's own call ended, is handed again; any other failure, the device's own match deadline
// included, is logged and the reader goes on, so one device cannot hold the matches of every other one: the hourly match pass
// (reconcile) matches it again.
func matchDevices(d *deps) events.BatchHandler {
	return func(ctx context.Context, ds []events.Delivery) (int, error) {
		if d.Reg != nil && !d.Reg.Enabled("findings") {
			return len(ds), nil
		}
		if err := d.CatalogueGate.hold(ctx, d.Log); err != nil {
			return 0, err // the reader's own call ended: its events are handed again
		}
		for _, g := range matchGroups(ds) {
			mctx := ctx
			if g.baseline {
				mctx = events.WithBaseline(ctx)
			}
			_, err := d.Findings.MatchForEvents(mctx, g.asset, g.at, g.last)
			switch {
			case err == nil, errors.Is(err, findings.ErrUnknownAsset):
			case ctx.Err() != nil: // the reader's own call ended (its timeout, the stop): from this device on, handed again
				return g.first, err
			case errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled):
				// the device's own match deadline (findings' eventRunTimeout): it would run out again and hold every device behind it
				d.Log.WarnContext(ctx, "findings: matching a device ran out of time; the hourly match pass matches it again", "asset", g.asset, "error", err)
			case store.IsTransient(err):
				return g.first, err // the events before this device's first one are done; from it on they are handed again
			default: // it would fail again and hold every device behind it: the hourly match pass (reconcile) matches it again
				d.Log.WarnContext(ctx, "findings: matching a device failed; the hourly match pass matches it again", "asset", g.asset, "error", err)
			}
		}
		return len(ds), nil
	}
}

// matchPending says whether the findings.match reader has events still to handle that ask a match of one of the devices (findings'
// PendingFor: a person's write made while they wait includes their change in its outcome), by the reader's own rule (matchGroups).
func matchPending(ctx context.Context, d *deps, devices []string) (bool, error) {
	return d.Bus.Waiting(ctx, subFindingsMatch, "asset_id", devices, func(dl events.Delivery) bool { return len(matchGroups([]events.Delivery{dl})) > 0 })
}

// matchWaitingSince is, for each of devices the findings.match reader still has an event to match, when that event was written (the
// device's check state is checking until the reader has matched it).
func matchWaitingSince(ctx context.Context, d *deps, devices []string) (map[string]time.Time, error) {
	since := map[string]time.Time{}
	_, err := d.Bus.WaitingFor(ctx, subFindingsMatch, "asset_id", devices, func(dl events.Delivery) bool {
		if len(matchGroups([]events.Delivery{dl})) == 0 {
			return false
		}
		var ev struct {
			AssetID string `json:"asset_id"`
		}
		if dl.Decode(&ev) == nil {
			if t, ok := since[ev.AssetID]; !ok || dl.At.Before(t) {
				since[ev.AssetID] = dl.At
			}
		}
		return true
	})
	return since, err
}

// matchBaseline is the devices of devices for which the findings.match reader still has an event under the old-news mark (findings'
// BaselineFor: a person's write leaves them to the reader, so their backlog stays old news).
func matchBaseline(ctx context.Context, d *deps, devices []string) ([]string, error) {
	w, err := d.Bus.WaitingFor(ctx, subFindingsMatch, "asset_id", devices, func(dl events.Delivery) bool {
		return dl.Baseline && len(matchGroups([]events.Delivery{dl})) > 0
	})
	if err != nil {
		return nil, err
	}
	return slices.Sorted(maps.Keys(w)), nil
}

// matchGroup is one match of a device for a page of events: under the old-news mark or not, the index of its first event, when that
// event was written (at), and the last of its events (last: a match of the device that read past it makes this one needless; 0 for a
// baseline, which is always matched under its mark).
type matchGroup struct {
	asset    string
	baseline bool
	first    int
	at       time.Time
	last     int64
}

// matchGroups is the matches a page of events asks for, in the order their devices first appear: one per device and old-news mark
// (events.WithBaseline). A device named both with and without the mark is matched twice, so a baseline never silences news and news
// never alerts a baseline. A device's discovered or updated event asks for a match only when what the matcher reads of it changed
// (AssetEvent.Match); its software changes and inventory.match.changed always do.
func matchGroups(ds []events.Delivery) []matchGroup {
	var out []matchGroup
	seen := map[matchGroup]int{} // by device and mark: the group's index in out
	for i, dl := range ds {
		var ev struct {
			AssetID string `json:"asset_id"`
			Match   bool   `json:"match"`
		}
		if err := dl.Decode(&ev); err != nil || ev.AssetID == "" {
			continue // not a device's event: nothing to match
		}
		if (dl.Name == inventory.EventAssetDiscovered || dl.Name == inventory.EventAssetUpdated) && !ev.Match {
			continue // the device changed, but nothing the matcher reads of it
		}
		k := matchGroup{asset: ev.AssetID, baseline: dl.Baseline}
		if j, ok := seen[k]; ok {
			if !k.baseline {
				out[j].last = dl.Seq
			}
			continue
		}
		seen[k] = len(out)
		k.first, k.at = i, dl.At
		if !k.baseline {
			k.last = dl.Seq
		}
		out = append(out, k)
	}
	return out
}

// newKEVTimeout bounds one call of the scan.new-kev reader: its waits for the other readers (matchWait each), then one write.
const newKEVTimeout = 5 * time.Minute

// matchWait bounds one wait of a reader for another one (WaitFor): the other may be failing or working through a long backlog, and
// the waiting reader holds its own events meanwhile.
const matchWait = 2 * time.Minute

// newKEV handles feeds.vuln.new_kev for inventory: the devices of the entry's product are announced, for findings.match.
func newKEV(d *deps, on func(module string, fn func(ctx context.Context, data any) error) func(ctx context.Context, data any) error) func(ctx context.Context, data any) error {
	return on("inventory", func(ctx context.Context, data any) error {
		var ev feeds.NewKEVEvent
		if err := eventInto(data, &ev); err != nil {
			return err
		}
		_, err := d.Inventory.RematchCVE(ctx, ev.CVE, ev.Vendor, ev.Product)
		return err
	})
}

// newKEVForScan is the scan.new-kev reader: the scan module records a new KEV entry once findings matched its devices (inventory.rematch
// passed the event, so the devices are announced, and findings.match passed the announcements): its rescan job looks for the entry's
// findings and closes an entry that has none, so it should not look before they exist. The wait is bounded (matchWait: findings.match
// may be failing or working through a long backlog); past it the entry is recorded all the same, never dropped, and the rescan job
// still lets it settle a minute (scan's rescanSettle) before it looks.
func newKEVForScan(d *deps) func(ctx context.Context, data any) error {
	record := onNewKEVForScan(*d)
	return func(ctx context.Context, data any) error {
		seq, _ := events.Seq(ctx)
		wctx, cancel := context.WithTimeout(ctx, matchWait)
		err := d.Bus.WaitPast(wctx, subInventoryHint, seq)
		if err == nil {
			err = d.Bus.WaitFor(wctx, subFindingsMatch)
		}
		cancel()
		if err != nil {
			d.Log.WarnContext(ctx, "scan: the findings of a new KEV entry were not matched in time; the entry is recorded all the same", "error", err)
		}
		return record(ctx, data)
	}
}

// rangesUpdated is the subscriber of feeds.ranges.updated: new affected versions decide findings again. The first fill rematches every
// device as backlog; a later update rematches the devices of the changed exploited-list CVEs. A change of a catalogue CVE's ranges
// (RangesUpdatedEvent.Catalogue, or a CVE no list holds) runs findings' match pass now instead of at its next hour: it is the one
// reader of those CVEs.
func rangesUpdated(d *deps) func(ctx context.Context, data any) error {
	return func(ctx context.Context, data any) error {
		var ev feeds.RangesUpdatedEvent
		if err := eventInto(data, &ev); err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(ctx, rematchTimeout)
		defer cancel()
		// now, or right after the pass that runs (a plain wake-up of a running job is dropped, and two feeds of one pull reach the box
		// seconds apart: the second one's answers would wait for the next hour)
		wake := func() {
			if d.Findings != nil {
				d.Findings.NoteNews()
			}
		}
		if len(ev.CVEs) == 0 {
			if ev.Catalogue {
				wake()
			}
			return nil
		}
		st, ok := feedsKEV{d}.store()
		if ev.First || !ok {
			if ev.Catalogue { // RematchAll reads the lines of listed CVEs only: the catalogue CVEs need the match pass too
				wake()
			}
			if ev.First {
				ctx = events.WithBaseline(ctx)
			}
			_, err := d.Inventory.RematchAll(ctx)
			return err
		}
		rows, err := st.KevVulnsByCVE(ctx, ev.CVEs)
		if err != nil {
			return err
		}
		refs := make([]inventory.KevRef, len(rows))
		listed := make(map[string]bool, len(rows))
		for i, r := range rows {
			refs[i] = inventory.KevRef{CVE: r.CVE, Vendor: r.Vendor, Product: r.Product}
			listed[r.CVE] = true
		}
		if ev.Catalogue || catalogueChanged(ev.CVEs, listed) {
			wake()
		}
		_, err = d.Inventory.RematchMany(ctx, refs)
		return err
	}
}

// catalogueChanged says a ranges update names a CVE that is on no exploited list (listed): only findings' match pass compares those
// with the devices.
func catalogueChanged(cves []string, listed map[string]bool) bool {
	return slices.ContainsFunc(cves, func(c string) bool { return !listed[c] })
}

// alpineWake wakes the feeds pull job when a device whose OS changed states Alpine Linux and alpine-osv is on but not loaded yet
// (feeds' DistroLoading), or states Red Hat's family (Red Hat Enterprise Linux, Rocky Linux, AlmaLinux) and its feeds are not loaded
// yet: the job pulls it at once, the gate (feedsInventory.Distros) now finding the device. Only a change of what the matcher reads of
// the device (AssetEvent.Match) reads it, so a scan's routine updates cost nothing.
func alpineWake(d deps) func(ctx context.Context, data any) error {
	return func(ctx context.Context, data any) error {
		var ev inventory.AssetEvent
		if err := eventInto(data, &ev); err != nil || !ev.Match || d.Wake == nil {
			return err
		}
		st, ok := feedsKEV{&d}.store()
		if !ok {
			return nil
		}
		loading, err := st.DistroLoading(ctx, time.Now())
		if err != nil || !loading[feeds.DistroAlpine] && !loading[feeds.DistroRHEL] {
			return err
		}
		a, ok, err := findingsInventory{d.Inventory}.MatchInput(ctx, ev.AssetID)
		if err != nil || !ok {
			return err
		}
		if states := loading[feeds.DistroAlpine] && findings.StatesAlpine(a) || loading[feeds.DistroRHEL] && findings.StatesRHEL(a); !states {
			return nil
		}
		d.Wake("feeds", "pull")
		return nil
	}
}

// rematchUpdated handles feeds.vuln.updated: the payload names the CISA entries that changed, any field, and the has_template flips
// of a template pull (hundreds at once). Each is announced (inventory.match.changed) to the devices that run its current product and do
// not already have a finding for it, at most once per device per event, so a CVE whose vendor or product changed reaches its new devices.
// A change that moved no key announces nothing to a device that has the finding; a device whose software matches the CVE and has no
// finding for it (a "Multiple Products" entry of its vendor that findings did not turn into a finding, or a missed baseline) is
// announced once per event, and findings then matches the whole device. A finding on a device of the old product stays: findings'
// matcher only adds (its INV-6), and a person or a scan closes a finding. With findings off nothing is left out (its own subscription is off too).
func rematchUpdated(d deps) func(ctx context.Context, data any) error {
	return func(ctx context.Context, data any) error {
		var ev feeds.VulnUpdatedEvent
		if err := eventInto(data, &ev); err != nil {
			return err
		}
		st, ok := feedsKEV{&d}.store()
		if !ok || len(ev.CVEs) == 0 {
			return nil
		}
		ctx, cancel := context.WithTimeout(ctx, rematchTimeout)
		defer cancel()
		rows, err := st.KevVulnsByCVE(ctx, ev.CVEs)
		if err != nil {
			return err
		}
		known := findingKnown(d)
		var errs []error
		for _, v := range rows {
			if _, err := d.Inventory.RematchCVEExcept(ctx, v.CVE, v.Vendor, v.Product, known); err != nil {
				errs = append(errs, fmt.Errorf("%s: %w", v.CVE, err))
				if ctx.Err() != nil {
					break
				}
			}
		}
		return errors.Join(errs...)
	}
}

// findingKnown says whether the device needs no announcement for the CVE: it already has a finding for it, open or closed (findings
// never re-creates a pair, INV-6), or it was already announced in this event (findings' OnMatchChanged matches the whole device against
// every CVE, so one announcement per device per event is enough). nil when findings is off or absent, so nothing is left out. Make one
// per event: it remembers what it read and what it let through.
func findingKnown(d deps) func(ctx context.Context, assetID, cve string) (bool, error) {
	if d.Findings == nil || (d.Reg != nil && !d.Reg.Enabled("findings")) {
		return nil
	}
	have := map[string]map[string]bool{} // one read per device for the whole event: a flip of hundreds of CVEs reads each device once
	announced := map[string]bool{}
	return func(ctx context.Context, assetID, cve string) (bool, error) {
		if announced[assetID] {
			return true, nil
		}
		cves, ok := have[assetID]
		if !ok {
			recs, err := d.Findings.List(ctx, assetID)
			if err != nil {
				return false, err
			}
			cves = make(map[string]bool, len(recs))
			for _, r := range recs {
				cves[r.CVE] = true
			}
			have[assetID] = cves
		}
		if cves[cve] {
			return true, nil
		}
		announced[assetID] = true
		return false, nil
	}
}

// privacyFacts answers what the Privacy page asks of other modules: the AI flow is on when a profile is usable, flow 11 when
// auth-oidc has an issuer, flow 12 while a connection is enabled. NTP (flow 10) is always on: the servers of Box network are added
// to the distribution's own chrony sources, which the box never removes (PRIVACY.md), and core cannot see whether the
// owner removed them by hand. ponytail: "off" needs the host to report chrony's whole source list (`chronyc sources`), a host API change.
type privacyFacts struct {
	conns *conn.Service
	d     *deps // read lazily: the ai service is built after core, which takes this value
}

// AIConfigured: flow 3 is on while an AI profile can be used (a key, or a model inside the network).
func (p privacyFacts) AIConfigured(context.Context) bool {
	return p.d != nil && p.d.AI != nil && p.d.AI.Configured()
}

func (privacyFacts) NTPPublic(context.Context) bool { return true } // see privacyFacts

// OIDCConfigured: flow 11 and the SSO button (auth-options) while auth-oidc has an issuer saved; the caller checks that the module is
// on. A store that cannot be read counts as "yes", like ConnectionsConfigured: the page must not say nothing leaves when it does not know.
func (p privacyFacts) OIDCConfigured(ctx context.Context) bool {
	if p.d == nil || p.d.OIDC == nil {
		return false
	}
	on, err := p.d.OIDC.Configured(ctx)
	return err != nil || on
}

// ConnectionsConfigured: flow 12 is on while an enabled connection exists. A store that cannot be read counts as "on": the
// Privacy page must never say that nothing leaves the box when it does not know.
func (p privacyFacts) ConnectionsConfigured(ctx context.Context) bool {
	if p.conns == nil {
		return false
	}
	on, err := p.conns.HasEnabled(ctx)
	return err != nil || on
}

// GreenboneEnabled: flow 16 (OpenVAS's images and feed) is on while an administrator has OpenVAS enabled on this box,
// whether the module is on or not (turning the module off stops the containers; the badge then errs on the side of "on"). It reads the exposure service that
// carries cfg.Greenbone, so the badge and the containers cannot disagree; without vedette-host nothing can be enabled.
func (p privacyFacts) GreenboneEnabled(ctx context.Context) bool {
	if p.d == nil || p.d.DB == nil {
		return false
	}
	return exposureService(*p.d).GreenboneEnabled(ctx)
}

// WazuhConnected: flow 14 is on while agent-intake has a Wazuh server saved; the caller checks that the module is on. A store
// that cannot be read counts as "on", like the others.
func (p privacyFacts) WazuhConnected(ctx context.Context) bool {
	if p.d == nil || p.d.AgentIntake == nil {
		return false
	}
	on, err := p.d.AgentIntake.WazuhConnected(ctx)
	return err != nil || on
}

// newOSHandlers wires the OS update and backup handlers. The host client is built from the socket path and
// connects on each call, so a box whose vedette-host starts later, or an install that has none, needs no
// restart: a missing socket file answers 409 not_appliance at call time (core.hostErr).
func newOSHandlers(d deps) (*core.OSHandlers, error) {
	var h core.Host
	if d.HostSocket != "" {
		h = hostclient.New(d.HostSocket)
	}
	var moduleOn func(string) bool // an update or rollback never starts the container of a module that is off
	if d.Reg != nil {
		moduleOn = d.Reg.Enabled
	}
	return core.NewOSHandlers(core.OSConfig{Proxy: d.Proxy,
		DB: d.DB, Auth: d.Auth, Audit: d.Audit, Log: d.Log, Host: h, DataDir: d.DataDir, KeyPath: d.KeyPath,
		Zone: d.Core.OrgTimeZone, Setup: d.Core, Clock: d.Clock, Gate: d.PurgeGate, ModuleOn: moduleOn,
		Runs:    d.Runs,
		Version: version, // the software update check: release documents from core.DefaultReleaseBase with core's own client and the embedded keys
		Wake: func() { // the job of coreJobs (sensorwire.go)
			if d.Wake != nil {
				d.Wake("core", "software-update")
			}
		},
		Installed: func() { // the box's packages changed: read them again now, not at the next hourly box run
			if d.Wake != nil {
				d.Wake("inventory", "box")
			}
		},
	})
}

// systemAlert tells the administrators' alert channels that a feed release is held (core/feedguard): an incident-kind notice,
// high, sent once per id. newNotify is read at send time. Notify off: ErrModuleOff, which the caller only logs.
func systemAlert(d deps) func(ctx context.Context, id, title, text string) error {
	return func(ctx context.Context, id, title, text string) error {
		return newNotify(&d).Publish(ctx, notify.Notice{ID: id, Kind: notify.KindIncident, Severity: notify.High, Title: title, What: text, At: d.Clock()})
	}
}

// newNetworkHandlers wires the Box network handlers (S-CORE-8) on the host client of the socket path (nil without
// a host: every route answers 409 not_appliance). After a change of the box's addresses the shared cache of
// them (conn, sensor-active, honeypot) is dropped.
//
// d is the pointer buildServices fills in: the honeypot is built after this handler, so its decoys are looked up
// when an address is asked about, not now.
func newNetworkHandlers(d *deps, sensor core.SpanSensor) (*core.NetworkHandlers, error) {
	var h core.NetHost
	if d.HostSocket != "" {
		h = hostclient.New(d.HostSocket)
	}
	return core.NewNetworkHandlers(core.NetworkConfig{
		DB: d.DB, Auth: d.Auth, Audit: d.Audit, Log: d.Log, Host: h, Sensor: sensor, Clock: d.Clock, Gate: d.PurgeGate,
		AddressInUse: func(ctx context.Context, ip netip.Addr) (bool, error) {
			return addressInUse(ctx, d.Inventory, d.Honeypot, ip)
		},
		// AddressesChanged: the cached addresses are dropped and the box's certificate follows its management address and its
		// Box address (a save, or a new management address that is its default).
		BoxLinks: func(context.Context) core.BoxLinks {
			var base string
			if d.BaseURL != nil {
				base = d.BaseURL()
			}
			return core.BoxLinks{Base: base, SelfSigned: d.SelfSigned}
		},
		AddressesChanged: func() {
			d.HostNet.Invalidate()
			d.BoxAddr.Invalidate()
			if d.CertKick != nil {
				d.CertKick()
			}
		},
	})
}

// addressInUse says whether a device of the inventory or a decoy of the honeypot has the address.
func addressInUse(ctx context.Context, inv *inventory.Service, hp *honeypot.Service, ip netip.Addr) (bool, error) {
	if hp != nil && slices.Contains(hp.DecoyIPs(ctx), ip) {
		return true, nil
	}
	return inventoryHasAddress(ctx, inv, ip)
}

// inventoryHasAddress says whether a device of the inventory has the address (the box itself excluded: it is the
// page's own address).
func inventoryHasAddress(ctx context.Context, inv *inventory.Service, ip netip.Addr) (bool, error) {
	if inv == nil {
		return false, nil
	}
	return inv.AddressInUse(ctx, ip.String()) // uncapped: the 2000 row list forgets the oldest device
}

// mitigationApplied tells findings which findings have a mitigation item a person marked applied (mit_applied): the binary
// reads mitigation's table, inside the merge's transaction, so that findings does not.
func mitigationApplied(ctx context.Context, tx *sql.Tx, ids []string) (map[string]bool, error) {
	out := map[string]bool{}
	list, err := json.Marshal(ids)
	if err != nil {
		return nil, err
	}
	rows, err := tx.QueryContext(ctx, `SELECT DISTINCT finding_id FROM mit_applied WHERE finding_id IN (SELECT value FROM json_each(?))`, string(list))
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out[id] = true
	}
	return out, rows.Err()
}

// agentReports is findings' AgentReports: whether an agent of this box reads the device's software now, by agent-intake's report
// state, the answer the finding page's "I updated it" line reads (an osquery node that calls and is not stale, the Wazuh pull, the
// box itself). agent-intake off, no agent, a silent node or a state that cannot be read: false, so Updates to plan says the version is
// the one an agent last reported, as the finding page does.
func agentReports(d *deps) findings.AgentReports {
	return func(ctx context.Context, id string) bool {
		if d.Inventory != nil {
			if dev, found, err := d.Inventory.AgentDevice(ctx, id); err == nil && found && dev.IsBox {
				return true // the box reads its own packages, agent-intake on or off
			}
		}
		if d.AgentIntake == nil || d.Reg != nil && !d.Reg.Enabled("agent-intake") {
			return false
		}
		st, err := d.AgentIntake.ReportState(ctx, id)
		if err != nil {
			return false
		}
		switch {
		case st.Off: // a person turned the agent off for this device: its data is refused
			return false
		case st.Agent == agentintake.ReportBox:
			return true
		case st.Agent == agentintake.ReportOsquery, st.Agent == agentintake.ReportWazuh:
			return !st.Stale // NodeHealth: quiet is "no agent reports this device now"
		}
		return false
	}
}

// scanReach is how the vulnerability scan stands to a device, for the finding page's "why only suspected" line: unknown (""
// = the line says nothing about the scan) when the scan module cannot be read, off while its module is off.
func scanReach(d *deps) findings.ScanReach {
	return func(ctx context.Context, id string) string {
		if d.Reg != nil && !d.Reg.Enabled("scan") {
			return findings.ScanOff
		}
		r, err := scanService(*d).Reach(ctx, id)
		if err != nil {
			return ""
		}
		switch r {
		case scan.ReachOutside:
			return findings.ScanOutside
		case scan.ReachOff:
			return findings.ScanOff
		case scan.ReachNoRanges:
			return findings.ScanNoRanges
		case scan.ReachDeviceOff:
			return findings.ScanDeviceOff
		case scan.ReachExcluded:
			return findings.ScanExcluded
		case scan.ReachNever:
			return findings.ScanNever
		}
		return ""
	}
}

// eventInto reads an event's data, whatever type the publisher gave it, through its JSON form.
func eventInto(data, into any) error { return events.Decode(data, into) }

// statedUnaffected is findings' Vuln.StatedUnaffected of a CVE: the ranges its product's own CNA states unaffected (feeds
// MatchRead.Unaffected).
func statedUnaffected(rows []feeds.AffectedRow) []findings.Affected {
	if len(rows) == 0 {
		return nil
	}
	out := make([]findings.Affected, len(rows))
	for i, r := range rows {
		out[i] = findings.Affected{CPE: r.CPE, VendorCNA: true, Range: findings.VersionRange{StartIncl: r.StartIncl, StartExcl: r.StartExcl, EndIncl: r.EndIncl, EndExcl: r.EndExcl}}
	}
	return out
}

// vendorLists is findings' Vuln.VendorLists of a CVE: the rows of the lists whose product's own CNA states every unlisted version
// unaffected (feeds UnlistedUnaffected).
func vendorLists(rows []feeds.AffectedRow) []findings.Affected {
	if len(rows) == 0 {
		return nil
	}
	out := make([]findings.Affected, len(rows))
	for i, r := range rows {
		out[i] = findings.Affected{CPE: r.CPE, VendorList: true, VendorCNA: true, DefaultUnaffected: true, Platforms: r.Platforms,
			Range: findings.VersionRange{StartIncl: r.StartIncl, StartExcl: r.StartExcl, EndIncl: r.EndIncl, EndExcl: r.EndExcl}}
	}
	return out
}
