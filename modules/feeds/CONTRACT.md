# Feeds contract

> Tier: standard · Stories: S-FEED-1…5 · Tables: `feeds_*` ([`docs/DATA_MODEL.md`](../../docs/DATA_MODEL.md) 4.1)

Feeds pulls vulnerability knowledge and indicator lists straight from their publishers, parses them on the box, and keeps one
vulnerability catalogue plus the signals that make a CVE urgent. Other modules read it through Go functions, never through its
tables.

## Endpoints

| Route | Minimum role |
|---|---|
| `GET /feeds/status`, `/feeds/hot`, `/feeds/weekly`, `/feeds/cve/{id}`, `/feeds/cve/{id}/tier`, `/feeds/search`, `/feeds/sources`, `/feeds/window`, `/feeds/readiness` | viewer |
| `POST /feeds/weekly/{id}` | operator |
| `PUT /feeds/sources/{id}`, `PUT /feeds/window`, `POST /feeds/sources/{id}/fetch`, `POST /feeds/fetch-all`, `POST /feeds/custom`, `PUT`/`DELETE /feeds/custom/{id}`, `POST /feeds/parse-test` | admin |

Request and response shapes: `web/src/features/feeds/contract.ts` (the source of `api/openapi.json`).

## Invariants

IDs are stable (code comments cite them); a retired ID is not reused.

**Outbound traffic**
- **INV-1** The box pulls only declared sources that are on: the built-in list (`sources.go`) and custom feeds. A pull is a GET to
  exactly the feed's URL and sends no customer data (a built-in feed of documents asks, on the same host, for the documents its list or
  its own rule names: the CVE records, Red Hat's VEX documents beside `changes.csv`, INV-22c). Feed data comes from its publisher, never through a central server, except the project's own signed files in the
  releases of its feed repository: the facts files (INV-64) and the CVE pack (INV-69). `TestContract_INV1_OnlyDeclaredSources`.
- **INV-2** A feed URL is `https`; `http` only to an internal host. Limits of a pull: 5,000,000 bytes, 50,000 rows (a built-in
  source may set its own byte and row caps, counted after the transport's decoding: Oracle's CSAF documents 16 MB each, read as a stream),
  60 seconds; redirects only to the same host, at most 5.
- **INV-13** Every built-in host is listed in `PRIVACY.md` flow 1 and on Settings → Privacy.
- **INV-17** No pull connects to Vedette itself (loopback, the core container, the honeypot decoys, Vedette's own ports on the
  machine's address), to link-local or to cloud metadata addresses. The guard runs on the resolved address right before connect
  and on every redirect. A literal address it would refuse is already refused when the feed is saved (`blocked_host`).
- **INV-21** VulnCheck KEV needs the customer's own key: it cannot be turned on without one and sends nothing until then.
  It reads the whole list by VulnCheck's cursor paging (`start_cursor`, then each page's `_meta.next_cursor`, 100 entries a page,
  at most 500 pages), whatever the number of pages. A read that is not provably complete (no `total_documents`, a repeated or
  ignored cursor, an empty page, fewer entries than `total_documents`, more than 500 pages) fails the pull and keeps the rows
  loaded before. A refused key (401, 403), a rate limit (429, with VulnCheck's `Retry-After`) and a plan without the list (402)
  each say so in the feed's error.
- **INV-22** After its first fill, a distribution feed is pulled only while a device runs that distribution. alpine-osv, redhat-osv,
  alma-osv and redhat-vex (`statedOnly`) are pulled only while a device's agent, SNMP answer or a person states the distribution (Alpine;
  Red Hat Enterprise Linux, Rocky Linux or AlmaLinux for the three Red Hat family feeds), with no first fill, and never when the inventory cannot
  be read (`TestAlpinePullOnlyWhileADeviceStatesAlpine`, `TestRHELPullOnlyWhileADeviceStatesRHEL`).
- **INV-22a** A distribution feed keeps, for every CVE of the CISA list, the distribution's stated word fixed, not affected, "affected, no
  fix yet" (`open`) and "being triaged" (`under_investigation`: Ubuntu VEX's under_investigation, Debian's undetermined), and for
  every other CVE the file lists, whether the catalogue holds it or not (a CVE that enters it later already has its rows,
  `TestDistroPullKeepsTheRowsOfEveryCVE`), the same words for the source packages and releases the devices run (`DistroWant`,
  `DistroLister`: Alpine every branch; RHEL the binary rpm packages, case kept, of the devices' major releases); ubuntu-osv and debian-tracker keep those packages' rows of every release
  (`DistroWant.EveryRelease`) and ubuntu-vex of the devices' releases and every newer one (`DistroWant.Since`), with its affected and under-investigation words of every release (`DistroWant.Unfixed`, `TestParseUbuntuVEXKeepsEveryReleasesUnfixedWord`), so findings sees every
  release the data lists for a CVE and package (findings INV-14r, `TestDistroWant_KeepsEveryReleaseOfTheDevicesPackages`). ubuntu-vex reads its statements through one table of OpenVEX statuses (`vexStatuses`; another
  status rejects the CVE file), of a plain release and of the release's Ubuntu Pro pockets esm-apps and esm-infra (`Pro` set: the word
  is about the package as Ubuntu Pro ships it); it keeps one row per release and package, the most cautious (`vexRank`), and no row
  for "fixed" (the current version, not the first fixed one: ubuntu-osv gives that). Ubuntu Pro's streams of other builds (fips,
  fips-updates, fips-preview, realtime, bluefield: `UbuntuStreams`) are read from both files, an OSV ecosystem
  `Ubuntu:[Pro:]<stream>:<release>[:LTS]` (`ubuntuOSVStreams`: BlueField written either way; a stream word it does not list is left
  out) and a VEX pocket `distro=<stream>/<codename>` (`ubuntuVEXStreams`), and kept under the stream's package key `<package>:<stream>`
  (`UbuntuStreamPackage`: no source package name has a ":", a key over 100 characters is not kept), for the devices' packages of its
  name, by the release's own rules (one row per key; an OSV stream entry with no fixed event is the stream's open row under its key, unlike an Ubuntu Pro release's,
  which keeps none: it never reaches the plain package and makes a stream build another stream calls fixed a question);
  findings reads them only for a build that carries the stream's mark (findings INV-14u). No migration: a release that does not know the
  keys reads them as packages no device runs. `TestParseUbuntuOSV_KeepsEachUbuntuProStreamUnderItsOwnKey`,
  `TestParseUbuntuVEX_KeepsEachStreamPocketApart`, `TestUbuntuStreamPackage`, `TestDistroCVEs_AStreamsRowsReachOnlyItsKey`. A
  statement naming another CVE than its file's is
  rejected, as is a Debian release status other than resolved, open and undetermined (counted in the source's stats). Triage rows live
  in `feeds_distro_triage` and are replaced with the feed's other rows by each good pull, which writes only the rows that differ from the stored ones (a row stored as stated is not written again; `TestApplyDistro_SameResultAsReplacingEveryRow`, `TestApplyDistro_WritesOnlyTheRowsThatChanged`). A row is only ever a stated token: silence is never read as
  "not affected". Every CVE a feed that is on states anything about for a device's package, whatever the status (fixed, not affected,
  open, being triaged) and the catalogue holds reaches findings' match pass (`DistroCVEs`, `TestDistroCVEs_EveryStatedStatusReachesTheMatchPass`): a CVE only
  the distribution lists for the package is a pair all the same. Findings reads them all (`DistroFixes`, `DistroFixesFor`) and judges a package the
  distribution built by that word alone while the distribution's feed of fixed and affected rows (debian-tracker, ubuntu-osv,
  redhat-osv, alma-osv or redhat-vex; never ubuntu-vex or alpine-osv) is on (`DistroOn`: on and loaded, or still waited for). A feed that never completed a pull and holds no row is waited for 48 hours from
  its source's creation (`DistroFirstLoadWindow`; ubuntu-vex 3 hours), however many pulls failed, and only while the CISA list is on the
  box or can still come: `DistroFirstLoad`, `DistroLoading`, `DistroOn` and the readiness answer read this one rule
  (`TestDistroFirstLoadOneRule`). Its silence decides only
  while its data is fresh (`DistroFresh`, findings INV-14): every feed of the distribution that states rows (ubuntu-osv and ubuntu-vex
  for Ubuntu, debian-tracker for Debian) is on and had a good pull, however many failed since, less than
  `DistroFreshAge` (five days, as Grype's `max-allowed-built-age` of 120 hours; a feed an admin has pulled less often: a day past its
  interval, `freshAge`) before now. Such a file is read whole at each pull that
  parses it, beside the rows it keeps, for what it lists (`DistroResult.Listed`): for each release, every CVE an entry names for it in
  any package (source or binary), stream or pocket (Ubuntu Pro, FIPS, ESM) and status, and the CVE of an entry the reader cannot read in
  every release (`DistroListedEvery`, "*"): an empty entry, a value whose JSON escape or percent-encoding does not read, an entry the
  decoder rejects, and an Ubuntu product naming no release this Vedette knows (a codename it does not know, "noble-esm" or a release
  newer than its table; in a decoded entry, a product with no distro qualifier, which the scan cannot see) too. Canonical's entries are
  scanned as they stream for their Ubuntu ecosystems and distro qualifiers (`osvScan`, `vexScan`, `scanEntry`: never decoded nor held
  whole, a value's escapes read as the decoder reads them, the codename before or after a pocket, "esm-apps/noble" or "trusty/esm",
  each release once per entry; measured on 2026-12-14, a full pull on a four-core low-power Intel mini PC went from 1 min 29 s to 1 min 33 s
  for ubuntu-osv and from 3 min 16 s to 3 min 50 s for ubuntu-vex, peak RSS from 519 to 556 MB; ubuntu-vex's parse on a desktop from
  138.9 s to 154.3 s), Debian's from the releases of each entry. Every entry the devices need is decoded anyway, and the releases the
  decoder reads in it (before the devices' packages narrow them) are checked against its scan (`distroListed.check`): a release the scan
  missed lists the CVE in every release and counts as drift (an id `core/cveset` cannot hold, which findings never rules out, is never
  drift). A pull with any drift deletes the source's listing in its transaction, so the distribution's silence decides nothing until a
  pull reads the file cleanly (a first pull with drift writes none), logs a warning and says so with the count in the feed's status line
  (`driftNote`). The pull stores it in its transaction (`feeds_distro_listed`, one row per release, the ids as a `core/cveset`
  blob) with the time of the file's content (`listedAt`: its Last-Modified, a time ahead of the download's start read as the start,
  else the start of the download; for Ubuntu's files, whose entries carry the date they were last changed (OSV's `modified`, OpenVEX's
  `timestamp` and `last_updated`), never later than the newest such date of a decoded entry; for Debian's undated file served with no
  Last-Modified from an address other than its built-in one, the zero time, so its silence rules nothing out); a pull answered "not
  modified" keeps both (the file did not change), and more than `distroListedMaxReleases` releases (the listing stops keeping releases
  there, `distroListed.add`) or `distroListedMaxCVEs` CVEs of one release fails the pull, which writes nothing (rows nor listing). The
  table's distro may also be `rhel`, for a Red Hat file none writes yet. The upgrade that brings the table (migration 0017) clears
  the stored validators of ubuntu-osv, ubuntu-vex and debian-tracker, and at its next start the module asks for a pull of each such feed
  on, pulled before and with no listing (`askListingParse`), so the first pull downloads in full and writes the listing at once, not a
  day or more later when a "not modified" answer stops repeating. `TestMigration0017_TheNextDistroPullParsesInFull`. `DistroFresh` then lists, per fresh distribution, the releases every
  file lists, the oldest content time of the files (a zero time included) and per release the CVEs any file lists (decoded once: the
  wiring keeps it per `DistroFreshStamp`, which changes with every pull, failure and switch of those feeds); a distribution with a stale
  feed, or one whose file was not parsed since the box kept this, has none. `TestParse_EachFileListsEveryReleasesCVEsWhateverThePackage`,
  `TestParse_WhatTheScanCannotReadIsListedEverywhere`, `TestDistroPull_StoresWhatTheFileListsAndKeepsItWhenNotModified`,
  `TestDistroPull_DatesTheListingByItsEntriesAndNeverWritesAPartOne`, `TestDistroPull_DriftClearsTheListingUntilACleanPull`,
  `TestDistroListed_StopsAtTheReleaseBound`, `TestDistroListed_StoresTheKnownDistributionsOnly`, `TestDistroFresh_WhatEveryFreshFeedLists`.
  redhat-osv and alma-osv
  read OSV.dev's archives of advisories (one record per RHSA/RHBA/RHEA or ALSA/ALBA/ALEA, its CVEs in `upstream` and `related`) and
  keep, under distro `rhel` and the major release ("8", "9"), each binary package's fixed epoch:version-release as written
  (`ParseRedHatOSV`, `ParseAlmaOSV`): only the mainline streams of RHEL 8 and 9 (`Red Hat:enterprise_linux:<8|9>::<stream>`) and
  AlmaLinux 8 and 9 are read (extended support streams, RHEL 10 and other products are skipped, not rejected), debug packages are
  skipped, and a package name or version rpm would not write (`rpmver`, with a release) drops that row only. Several advisories that
  fix one CVE in one package of one release leave a row each (a row is one fixed version: the unique index
  `feeds_distro_fix_uq` includes it): one CVE is fixed on several build lines of a package (module streams, a rebase inside the
  release) and findings reads the installed build's own line; a pull stores, compares and replaces each of them (`distroKeyOf`: the
  fixed version is part of a Red Hat family row's key, `TestRHELPullKeepsEveryFixOfAPackageAndCVE`). A fix of AlmaLinux's own advisory
  (`ALSA-YYYY:A…`, also ALBA and ALEA: a build AlmaLinux made itself, often before Red Hat and with no `.alma` mark) is marked
  (`DistroFix.AlmaOwn`, `feeds_distro_fix.alma_own`) unless one of AlmaLinux's rebuilds of Red Hat's advisories states the same build;
  findings reads a marked row for AlmaLinux devices only (findings INV-14). An advisory's kept rows are bounded as one CVE's are (20,000). An archive with no fixed version of a RHEL 8 or 9 package for any CVE fails the
  pull (`TestParseRPMOSVFailsClosed`). Debian's open entries it will not fix in a security update (no DSA,
  postponed, ignored, unimportant, end-of-life) are kept with that reason (`feeds_distro_fix.reason`, `DistroReasons`), and so is
  Ubuntu's negligible, its lowest priority, read from the OSV record's own Ubuntu severity for a release's package with no fixed event
  (`TestParseUbuntuOSV_NegligibleIsTheReasonOfAPackageWithNoFix`). The readers of the exploited lists' entries (`DistroFixes`,
  `KevDistroFixesOf`, `DistroFixesOf`) and the re-match of a distribution feed turned on or off (`distroCVEs`) read the same CVEs as the
  entries themselves (`KevVulns`, `KevAffected`: the CISA list and VulnCheck KEV, `exploitedCVEsSQL`): an entry without its
  distribution's rows leaves the distribution's own package with no pair (`TestDistroFixes_ReadForEveryExploitedListTheMatcherReads`).
- **INV-22b** A distribution pull depends on the inventory. The packages and releases it kept rows for are stored with them
  (`distro_packages`, always a list opened by `distroKeptAll`; the mark alone: kept for no package). A feed whose last good pull
  kept rows for no package while packages are known now (`distroPartial`: the first pulls of a new box come before any package is
  known) shows as an error on the Feeds page and is pulled again at the next check, not a day later; a device's new package or
  release pulls it again at the next check after 6 hours (`distroBehind`). A list without the mark, or NULL, was stored by a release
  that kept the catalogue's CVEs alone: one full unconditional pull reads the file again at the next check
  (`TestDistroPullReadsAnOlderReleasesRowsAgainOnce`). `DistroKept` follows what was stored, not the feed's health: a failing feed
  keeps its list, unless the other feed of its distribution had a good pull more than 3 h after its last one (never ubuntu-osv, whose
  rows name the fixed versions): one broken source does not hold back what the other states
  (`TestDistroKept_ABrokenFeedDoesNotHoldBackTheOther`). A pull whose rows of a CVE on no exploited list changed runs findings' match pass now
  (`RangesUpdatedEvent.Catalogue`), as does turning a distribution feed on or off. `TestDistroPullRunsAgainWhenPackagesAppear`.
- **INV-22c** Red Hat's VEX documents (`redhat-vex`, `redhatvex.go`) are read document by document, never chosen by the devices: the
  documents of the CVEs every box with the same public data keeps (`vexWanted`: every CVE of the CISA list and VulnCheck KEV, and the
  catalogue's CVEs kept for a public reason, a public list or signal or a publication since the window's start as INV-37 reads them,
  whose ranges name a product a Linux distribution ships as its own package, `productid.Product.DistroPackaged`; a vendor's own package
  and the Linux kernel aside) that Red Hat's `changes.csv` lists and that are new or changed since the copy read (`vexDue`: the
  exploited lists' first, then the newest IDs), at most `vexDocsPerPull` (1,000) a pull, `vexPause` (250 ms) apart, within
  `vexReadBudget`; the rest goes on at the next check (`distroBehind`, the Feeds page's "Partly loaded" line, a background load of the
  readiness panel). Each document is a GET on the list's host, beside it (`<year>/<cve>.json`, the CVE checked); the list (32 MB) and
  each document (64 MB: the largest, CVE-2023-44487's, was 34.2 MB on 2026-12-11) are bounded after the transport's decoding, and the list is asked conditionally on the copy kept in memory.
  A document is read through its relationships only (`ParseRedHatVEX`): a statement's product id names a relationship, whose platform's
  CPE must be a mainline stream of Red Hat Enterprise Linux 8 or 9 (`vexPlatformRE`: extended support streams, RHEL 10 and other
  products are skipped) and whose component's purl an rpm binary package (source and debug packages skipped). It keeps, under distro
  `rhel` and the major release, fixed with the build's epoch:version-release (a module stream's build keeps its stream's mark), not
  affected and affected (`open`) of the release's package with no version, with Red Hat's reason in `DistroReasons`'s words (`vexReason`:
  Fix deferred `postponed`, Will not fix `ignored`, Out of support scope `end_of_life`, Affected none); a release's word on a package
  that is only "under investigation" is kept as a triage row (`feeds_distro_triage`, distro `rhel`, migration 0019; beside another word
  it is a disagreement and none is kept; a pull that reads no document again keeps it, `vexStoredRows`); an unfixed statement of a
  module stream's package or of one build keeps nothing.
  The document's releases of Red Hat Enterprise Linux (`vexNamedReleases`: any support stream of it named in `vexNamedRE`'s list, not a
  prefix, so RHEL AI, the Satellite client and Software Collections are not releases; any package, status and release, by the
  platform's CPE; a status whose product is a platform counts by its own) are kept per CVE in `vexMemory.Named` (an empty list: names
  none; no entry: not read by this code, so `vexDue` reads the held document once more) only while the document is held at the copy the
  list names; `DistroFresh` answers for `rhel` from it when the feed is fresh (`FreshDistro.Docs`, `.NamesAny`, `.Listed` for
  `RHELFreshReleases`, content time the earlier of `vexMemory.ListAt` and the latest change among the documents held), which findings
  reads for INV-14's Red Hat rule (`rhelUnlisted`). `TestParseRedHatVEX_NamedReleases`, `TestVexDue_ReadsAHeldDocumentThatHasNoNamedReleases`,
  `TestDistroFresh_RedHatFamily`, `TestRedHatVEXPull_ReadsHeldDocumentsAgainForTheirReleases`,
  `TestRedHatVEXPull_UnderInvestigationIsATriageRow`, `TestMigration0019_TriageRowsMayBeRedHats`. Every binary package's rows of a document read
  are kept, not only the devices' packages: a device's new package then needs no document read again (about 25 rows a document; about
  65,000 for the 2,900 documents a test box keeps, 2026-12-14). Its rows are kept for no package, so it takes no part in `DistroKept`,
  `distroPartial`, and its first load holds back no finding nor keeps a question waiting (`DistroFirstLoad`,
  `DistroLoading`: the load comes in parts over several checks, and Red Hat's fixed builds come with redhat-osv); it is a feed of fixed
  and affected rows for `DistroOn`. Every pull until one has read every document due (`vexMemory.Loaded`) is part of the first load:
  its changed rows rematch as a baseline (`RangesUpdatedEvent.First`), as the first pull's do, so no part of the first load sends an
  alert. Where the release's own statements of one package
  disagree (fixed beside affected or not affected, a triage beside a word, two reasons) none of them is kept (`TestParseRedHatVEX_*`,
  the real `dotnet-host` case). A document that is not the CVE's own CSAF VEX document, breaks a bound or cannot be read is not asked
  for again until the list shows another change, nor is one that is gone (404, 410). A document whose request fails without saying
  anything about the document (another error status such as 403, 429 or 5xx, a body cut on the way, an answer that is not a JSON
  document such as an error page served with 200 (`vexNotJSON`), a copy older than the change the list names, by its
  `tracking.current_release_date` (a cache's copy: `errVEXOlderCopy`), its own `vexDocTimeout` running out, told from the reading's
  budget; `vexFailed`), and one that gets no answer at all (a connection that fails, a redirect to another host refused, a stream
  reset; `vexBroken`), is not skipped and is asked again at the next pull after every other document (`vexMemory.Retry`, `vexDue`),
  so a document that keeps failing at the head of the queue never holds back the rest; a compressed body that does not decode is asked
  again until it did not decode at `vexCorruptPulls` (3) pulls in a row (another failure between them starts the count again), then
  skipped until it changes. The reading stops at a request with no answer or at `vexFailsInRow` (5) failed documents in a row: it
  keeps what was read and fails the pull only when no document was read (the failed documents' place at the back is written then
  too, so a network outage moves one document back a pull). The reading ends `vexAfterRead` (30 s) before the pull's own deadline
  (`pullBudget`) at the latest, so what was read is never lost to it. A kept CVE whose document was not read keeps its stored rows,
  but only its fixed builds once those rows are of a copy Red Hat no longer serves as its word (`vexStale`): the list no longer names
  the document (withdrawn), the newer copy the list names was skipped (gone, unreadable, too large), or its request failed at
  `vexStaleRuns` (3) pulls in a row. Its "not affected" and "affected" statements then go (a "not affected" may have become
  "affected" in the copy the box cannot read, and findings' closing gate must not rest on an older copy's proof; the exploited CVE
  is rematched), and come back when a copy is read; a fixed build stays fixed. A CVE the feed no longer keeps loses its rows. What
  was read of each document (the list's change time of the copy, or of the answer that skipped it), the documents whose request
  failed, how many are still to read and whether a pull read every document due are kept in `core_setting` (`feeds.redhat_vex`,
  `vexMemory`), written in the transaction that writes the rows, so a restart reads nothing again. `TestRedHatVEXPull`,
  `TestRedHatVEXPullInParts`, `TestRedHatVEXPull_AFailingDocumentHoldsNothingBack`,
  `TestRedHatVEXPull_ACorruptBodyIsAskedAgainABoundedNumberOfTimes`, `TestRedHatVEXPull_StatementsOfACopyNoLongerServedStopCounting`,
  `TestRedHatVEXPull_AnErrorPageOrACachedCopyIsAskedAgain`, `TestRedHatVEXPull_TheReadingEndsBeforeThePullsDeadline`,
  `FuzzParseRedHatVEX`.
- **INV-38** Spamhaus DROP (`spamhaus-drop`) is on on a new box and, by migration 0014, on a box that holds the row off and never
  attempted a pull; an administrator can turn it off (Settings → Feeds, the first-run setup) and the box then asks `www.spamhaus.org` nothing. While on, it reads Spamhaus's
  `drop_v4.json` once a day by default, conditional on the last file. Spamhaus asks that the list be downloaded at most once a day,
  and automated downloads at least an hour apart (`Source.MinHours` = 24): the feed's schedule cannot be set below 24 hours
  (`sourceLimits`, the schedule's `LimitsOf`: the editor says "Spamhaus DROP asks for at most one download every 24 hours."), and
  neither the pull job nor Fetch now asks it sooner than 24 hours after its last good pull or an hour after any attempt, a failed one
  included (`fetchFloor`); Fetch now then answers 409 `fetch_too_soon` with the time it becomes possible (orgtime, zone named).
  `TestSpamhausDROPIsOnByDefaultAndMatchesTheAddressesInsideItsNetworks`, `TestSpamhausDROPIsFetchedAtMostOnceADay`.

**Parsing**
- **INV-3** The parser fails closed: an invalid row is dropped and counted by reason, never stored. Feed text is untrusted plain
  text; consumers escape it for their own output.
- **INV-7** `POST /feeds/parse-test` writes nothing and makes no network call: it parses the caller's sample or the built-in one.
- **INV-39** The Spamhaus DROP list is read by `ParseSpamhausDROP` (its JSON form, and the text form for a mirror: comments after
  `;`). A row is kept only as a canonical network (no host bits, not IPv4-mapped) of IPv4 /8 to /32 or IPv6 /16 to /128 that is
  neither inside nor around a private, reserved or documentation range; a network of one address is stored as the address. The list
  is refused whole (the networks stored before stay) when it is over 5,000,000 bytes or 20,000 rows, has no accepted network, or
  its JSON form does not end with exactly one metadata record whose `records` equals the rows read. `TestParseSpamhausDROP`,
  `FuzzParseSpamhausDROP`.

- **INV-41** The CVE Program's list of CNAs (`cve-cna-list`, `CNAsList.json` from `CVEProject/cve-website`, the list cve.org shows) is
  pulled once a week, at most 2,000,000 bytes, conditional on its ETag, and replaces `feeds_cna` whole: per CNA its short name (lower
  case; a short name two CNAs share is left out), organization name and whether it may be a vendor (`cnaMayBeVendor`: typed Vendor or
  Open Source, and a scope that does not define itself against another CNA's scope); of its contact data only the registrable domains
  of its addresses, for the identity index (INV-42), never an address. A list that is not one JSON array,
  holds no usable entry, or holds fewer than half the CNAs stored is refused and the stored list kept. A record's CNA is the vendor's
  own by the list when one form of its organization name (`cnaOrgForms`: case, punctuation, a leading "The", parts in parentheses and
  trailing legal-form words set aside) is the row's vendor; no name of a vendor or CNA is written in code or data. The list is read only
  while its feed is on and its last good pull is under 30 days before the box's newest pull of any feed; else the rules of INV-35
  stand alone. A list that changes what is read emits `RangesUpdatedEvent` (`Catalogue`), and the feed's pulls move `MatchStamp`, so
  findings matches again without the records being read again. `TestOwnCNA_TheCNAListNamesTheOrganization`, `TestParseCNAList_RefusesWhatIsNotTheList`,
  `TestCNAList_PullDecidesWhoseUnaffectedCounts`, `TestCNAList_ArrivingLaterDecidesOnlyTheVendorsOwnRecord` (cmd/vedette).

- **INV-42** The identity index (`feeds_identity`, `identity_index.go`) is derived from what the box already pulls and never edited:
  per CNA the list types a vendor or an open-source project (whatever its scope says of others' reports: that limits which CVEs it
  assigns, not who makes its products), the registrable domains (Public Suffix List, both sections) of its e-mail addresses and of
  its other addresses, a domain more than two CNAs name counting only for a CNA with an e-mail address there (a platform); the domains
  a CNA's own records cite at least twice where they are at least 90% of the records of any CNA citing them; and the vendor and product
  of every record row the CNA wrote as the vendor's own CNA (`ownCNA`). The CNA list's pull replaces the domains of the list (read
  whole, not conditionally, while none is stored); the rest is rebuilt, after the pull's events are out and writing only the rows that
  changed, after a pull of the list that changed it, and after a pull of the CVE records that changed rows at most every 6 hours (the
  first after a start at once). `IdentityCandidates` proposes, for one package's names and metadata
  (maintainer domain, homepage and repository hosts, archive or rpm vendor label), the CNAs they point at with the signals and the
  products of each, with how well the product's name fits the package's (`Fit`) and the package name's words it leaves
  (`Left`). A vendor domain, repository host or label alone never identifies a product: one repository ships the vendor's product
  and others' add-ons (apt.postgresql.org ships postgresql-16 and postgresql-16-pgvector, both pointing at PostgreSQL), so a consumer
  must also require the package name to fit a candidate product, and a product of `Fit` 0 (named after the vendor) with words
  `Left` is not that package's product: the server's CVEs never open on an extension. A repository host that no maintainer or
  homepage agrees with is the weakest signal. A domain of a distribution project (core/productid `DistributionDomain`) is
  never a signal, nor is a label naming a CNA with an address there, nor is a domain of a service many organizations use
  (core/productid `SharedDomain`: code hosts, mailing list services). The index proposes only: package metadata is self-declared, so
  an identity from it may open an "affected" pair and never decides "not affected"; nothing in this module matches from it (findings
  P-9m is its consumer). `IdentityStamp` changes with the index's rows, so a consumer keeps answers for one stamp. `VendorDomains`
  gives the contact domains of the vendors' own CNAs only (a CNA that may be a vendor, by short name or organization name, without
  `SharedDomain`): they come from the CNA list, never from package metadata, so findings P-4 reads them as where a vendor's own
  CSAF or OpenVEX document may come from (`TestVendorDomains_TheVendorsOwnCNA`). `CNAIndex` (`ReadCNAIndex`) reads the same list in
  memory for the shared feed's aggregator (`cmd/vedette-feed`, which keeps no database) and answers `VendorDomains` as the stored
  list does but for a vendor whose scope also takes others' reports, which keeps its domains there (the aggregator reads them only
  beside exact sites and the vendor's own records); it also keeps the sites (`communityfeed.Site`: exact host and first path segment) of each such CNA's own addresses on its
  own domains (`VendorSites`) and tells whether a record's CNA is the product vendor's own (`VendorCNA`), which the aggregator's
  vendor-page rule reads (`TestCNAIndex_SameAnswerAsTheStoredList`).
  `TestIdentityCandidates_SyntheticVendorRepository`, `TestIdentityCandidates_MongoDBServerFromItsVendorRepository`,
  `TestIdentityCandidates_SharedHostingDomainsPointAtNoOne`,
  `TestIdentityReferences_OnlyADomainTheCNAsOwnRecordsHold`, `TestCNADomains_KeepOrganizationsDomainsNotPlatforms`,
  `TestCNAList_PullFillsTheIdentityIndex`, `TestIdentityCandidates_AVendorWhoseScopeDefersToOtherCNAsKeepsItsDomains`,
  `TestIdentityRebuild_RecordsAtMostEverySixHoursTheCNAListAtOnce`, `TestProductFit`, `TestIdentityStamp_MovesWithTheIndex`.

**Feeds and pulls**
- **INV-4** A built-in feed cannot be deleted, only switched off or pointed at a mirror. Deleting a custom feed deletes what it
  loaded and its schedule. A built-in feed the code no longer lists is deleted at start with its rows (INV-16).
- **INV-5** A feed's schedule is the `core_schedule` row `feeds.source:<id>`, an interval of 1 to 168 hours. Feed names are unique
  ignoring case; a custom feed's URL may not equal another feed's (`duplicate_url`).
- **INV-6** Feed credentials are sealed with `core/secrets`; the API returns only the last four characters, and a blank secret on
  save keeps the stored one.
- **INV-8** One pull at a time per feed; "fetch now" on a feed that is off is 409 `feed_disabled`. A pull's result is one
  transaction (an indicator list goes in batches of 2,000 rows so the single writer is not held); a feed edited, switched off or
  deleted while it pulls has its result dropped (`rev`). A failed pull records the error and backs off (5 minutes, doubling, never
  past the feed's interval) without stopping the job. A built-in feed whose last failure was not an answer of its source (no HTTP
  answer: `NoAnswerError` of `Fetch`, a time-out, a body cut on the way) or came before this process is tried again within 30 minutes
  (`netback.go`, remembered in memory); an HTTP status or a body Vedette cannot use keeps the long back-off; NVD's own waits, a
  source's download floor and the setup gate still hold (`TestFetch_NoAnswerIsTyped`, `TestDueNow_NoAnswerIsRetriedSoon`).
- **INV-9** A feed that is on and reachable is never more than 60 minutes past its interval (`IsStale`); the UI always shows when
  the data was fetched.
- **INV-44** Two pull jobs (`lanes.go`): `pull-heavy` runs nvd-kev, cve-org, nvd-recent and nvd-fix-history in that order (cve-org's
  records by ID, when a CISA list load asked for them, right after nvd-kev; its whole-list pull last); `pull` runs every other feed,
  the CISA list first, then the distribution feeds. Whether a feed is pulled is decided in one place, `dueNow`, with the feed's row and
  the clock read when its turn comes (a feed pulled meanwhile by Fetch now is not pulled again); the lanes and `GET /feeds/sources`
  (`state`, `next_at`) read the same decision; a feed whose last pull was good and that only waits for its source's floor is `ok` with
  `next_at` the time the floor ends, never `waiting`. A request (`POST /feeds/fetch-all`, a CISA list's first load, a feed turned on or
  given a new API key through `PUT /feeds/sources/{id}`, which also wakes the feed's lane) lifts a feed's schedule and
  back-off for one pull, never Spamhaus DROP's floor (INV-38), a wait NVD asked for, or the setup gate; Fetch all skips a feed fetched
  and up to date. In the heavy lane a feed someone waits for goes first (`waitedFor`): a source the first load still waits for
  (`DataLoadState`: the devices stay `waiting_data` until it ends a pull), and the feed of the older-CVE fill's phase (cve-org while a
  fill is owed or reads the list, its record read first; nvd-recent while the fill reads NVD's copy); heavyRank's order stays among
  them. Each feed is pulled once a lane run, except that a waited-for feed its pull left owed (a pull that paused on its 10-minute
  budget) goes on at once, before the other heavy feeds: on a new box nvd-recent's catch-up waited about 20 minutes behind
  nvd-fix-history and the CVE Program's whole list after NVD's copy took the first pull's budget. A pull of it that ended sooner
  than `resumeAfter` (1 minute: it waited for something, such as nvd-kev pulled by the other lane) goes on `resumeAfter` after its
  end, still before the others, at most `maxQuickResumes` (60) times a run. A feed a person asked for (Fetch all, a feed turned on
  or given a new key: `personRequest`) goes before such a resume; the box's own requests (the older-CVE fill's, a CISA list's
  hand-off: `request`) rank as the feed's plain pull, and a person's ask is answered by the first pull that starts after it: the box
  asking during that pull stays the box's (`TestLanes_TheBoxsOwnRequestWaitsBehindAWaitedResume`). No feed starves: a run resumes
  the waited-for feeds for at most `waitedHold` (1 hour); past it they go back to once a run, so a held-back feed is pulled before
  the next run puts them first again. NVD's own waits keep a feed from being due at all
  (`TestLanes_AWaitedSourceGoesOnBeforeTheOtherHeavyFeeds`, `TestLanes_AnOwedFillGoesBeforeTheFixHistory`,
  `TestLanes_ATurnRecordsWhenItsPullEnded`).
  The CISA list's first load (one `feeds.sync.baseline`, INV-36) leaves nvd-kev and cve-org to the heavy lane; every
  later load still pulls them before its events (pull), waiting for a pull of them the heavy lane is running and then asking again. Spamhaus DROP is never asked before first-run setup is complete
  (`core_org.setup_complete`). `TestLanes_*`, `TestDueNow_RequestsAndHolds`, `TestFeedState_AFloorWithoutAGoodPullIsWaiting`, `TestFetchAll_AsksForWhatIsNotUpToDate`.
- **INV-61** The first load of NVD's records reads NVD's copy on GitHub (`nvd_mirror.go`, `loadMirror`: fkie-cad/nvd-json-data-feeds
  `CVE-all.json.xz` and `CVE-all.meta`) instead of NVD's API, in two places only: the start of the first fill of a box that never pulled
  the feed (`freshFill`: no `recent` cursor yet; the exploited lists' records nvd-kev stored before it do not count, the copy never writes
  them), or of a fill on a box that holds **no CVE of the window**; a box with data that pulled the feed before, however old its cursor,
  refills from the API, which replaces the rows NVD changed; a load from the copy that a pull left unfinished goes on, though it has stored some CVEs; and
  the pass over NVD's whole set that `catchUp` owes for missing records (not a re-read of rows an older reader wrote: the copy never
  replaces a row). Only with NVD's own address (`nvdDefaultURL`): another address never reads the copy. A box that has data goes on
  with NVD's API (the update from one day before the copy's time T). The copy is used only when: its sha256 equals the meta file's
  (one new download of both after a mismatch, then the API); the xz file is at most 512 MB, the dictionary 64 MB, the JSON at most the
  meta file's size plus 1% and 8 GB, every element at most 4 MB (enforced while it is read), `cve_count` equals the elements read, at
  most `walkMaxTotal`; its T (the meta file's `lastModifiedDate`, the newest record's time; never later than now) is at most 7 days old
  and no more than a minute after the newest `lastModified` the file holds; the file's own `timestamp` (its daily build time) is no
  more than 1 hour before T, no more than 7 days after it (a gap of a day is normal: it is how long NVD changed nothing before the
  build) and no more than a day after the box's clock; and it agrees
  with NVD (at least 20 records compared: the exploited-list records the box holds from NVD's API, with equal `lastModified`, and 20
  random older CVEs of no exploited list asked by ID; at most 2% differ). That comparison is a statistical consistency check, not
  authentication: the copy is a third party's file. What it can write is therefore limited: it fills gaps only (`retention.gapsOnly`: a
  CVE with an NVD row keeps it), it never writes a CVE an exploited list names (`missingKEVSQL`: the CISA list and VulnCheck KEV) nor a
  record whose status is "Rejected", so those records always come through NVD's API (nvd-kev, by ID). The load does not start until the CISA list has had a good pull (a fill waits for the next check; a list whose pulls fail, or a walk that finds it not loaded, leaves the load to NVD's API); a feed switched off is not waited for. Records go through
  `parseNVDRecord`, the one rule of the API's records. Any failure (GitHub, a bad file, a mismatch) leaves the load to NVD's API,
  retried after 24 hours, and never makes the feed an error; its note says why. The steps (download with Range, first read, questions
  to NVD, write from `next_index`) are split over pulls by the `mirror` row of `feeds_nvd_cursor`, which never adds a mode to the
  `recent` row; the file is kept in `feeds-nvd-mirror/` while a pass over the whole set may use it and deleted after.
- **INV-62** While CVEs wait for their NVD change history, nvd-fix-history is due again at the next 5-minute check (not an hour later),
  unless NVD answered 429 within the last 15 minutes (`historyOwed`).
- **INV-45** `GET /feeds/readiness` is ready once the data load the devices wait for is done (`DataLoadState`: one exploited list,
  nvd-kev, nvd-recent's first load and cve-org's records by ID, each loaded or given up; VulnCheck KEV is not waited for once the CISA
  list loaded), the distribution feeds some device needs are settled by a good pull (or no longer waited for: INV-22a's first-load window), and
  every other vulnerability feed that is on has finished one pull, good or not. A distribution feed no device needs is not waited for.
  The first time is stored once (`core_setting` `feeds.first_load_done_at`; `ready_at` is the later of it and `feeds_data_loaded.at`)
  and the answer stays ready after it. A source `DataLoadState` gave up on, or one turned on after the first load, is listed as a
  background load until it ends a pull; nvd-fix-history, cve-org's whole list and nvd-recent's later passes are background loads:
  listed while they load, never waited for. `TestReadiness_FirstLoad`, `TestReadiness_FollowsTheDevicesDataWait`.
- **INV-69** The CVE pack (`cvepack.go`, `cvepack_load.go`, `cvepack_older.go`): NVD's and the CVE Program's records, read once a day by
  the project with this module's readers and published in the feed repository's release as a signed manifest (`cve-pack.json`) and two
  files. No other source is in it. The job `cve-pack` (`RunPack`) uses it; no request to its address names anything of the box.
  **Trust.** The manifest is parsed only after its signature holds (`Deps.VerifyRelease` over `PackStatement`), a file only after its size
  and sha256 are the manifest's. A pack dated more than an hour ahead, older than 14 days (`packMaxAge`), than `packFloor` or than the
  one used last is refused. Only a box with the built-in addresses of nvd-recent, nvd-kev and cve-org, and with nvd-recent and cve-org on,
  asks for it. **Any refusal leaves the load without a pack exactly as it is**; what a given-up import had stored is taken back before the pulls start, also one
  that stopped half way and cannot go on, and a stop in the middle of that goes on with it (`packAbandon`). `TestPack_RefusedLeavesTheLoadAsItWas`.
  **First load.** Only while the data never loaded and no pull of those feeds has begun (`packWanted`). The heavy lane and the distribution
  feeds wait for the outcome (`packHeld`, a person's Fetch now too), at most `packHoldMax` (25 minutes; 90 seconds when the manifest
  cannot be reached); the CISA list and the light feeds do not. The recent part goes through `writeNVDRecords` and `writeRecords`,
  `packBatch` records a transaction with the line reached; a restart goes on there, and an import begun `packTries` times is given up. A newer
  or held record stays. Then the cursors of nvd-recent, NVD's copy and cve-org are done up to the pack's times (cve-org's with the pack's reader:
  another one starts INV-68's re-read; an older part of another reader is not read at all, `packReadersMatch`), nvd-kev asks from the pack's day on, and cve-org looks at every change since it (`cve_pack_records`).
  The data is **not** loaded yet: `DataLoadState` waits for the feeds' own pulls, a vulnerability source at most `packCatchUp` (3 minutes)
  after the import, then named as missing. Their events are the first load's, never news. The prune waits for the CISA list, which keeps the older
  records the pack brought for it, at most 7 days. `TestPack_NewBoxLoadsItAndCatchesUp`, `TestPack_StopInTheMiddleOfTheImport`,
  `TestPack_PruneWaitsForTheCISAList`, `TestPack_TheWaitForTheCatchUpIsBounded`, `TestPack_AWeekOldReadsTheWholeListAfterNVD`. Its cost is measured by `TestPerfPack` (build tag `perf`).
  **Never over a source** (`packStore.gaps`; a security boundary: whoever holds the feed key must not change what a box read itself). A
  pack only fills gaps: a CVE whose NVD record or CVE record the box holds keeps it whatever the pack says of its dates, and the changes
  since the pack's day come from the sources. Where one of the two is held and the other missing, the pack's line brings only the columns and
  rows that are the other source's alone, never the publication day, description, weaknesses or references (a CVE a public list names stays owed to NVD, which is asked for it by
  ID within `missingPerPull`); a CVE a finding references
  takes nothing once either is held. A record of a rejected CVE, or one dated after the pack, refuses the pack, and a load never fills
  the old tier past its ceiling. `TestPackOwn_*`. The pack's rows carry its times as `nvd_at` and `record_at` until a pull replaces them.
  **Check against NVD** (`cvepack_check.go`; bounds what a stolen feed key could make a box believe of the CVEs it holds nothing of). Each
  part of each version is checked once, after it is in use: a random sample drawn from every NVD line of the file, half of records with few
  affected entries and half with many (never from what the box stored for its devices), is asked of NVD by ID until 20 are compared
  (`mirrorNeed`; more than 2% different refuses the pack, `mirrorMismatchPercent`); the exploited lists' records nvd-kev's first pull brings are
  compared too, at no request, and never outweigh the sample. A record whose times contradict NVD's (`packTimes`) counts as different.
  **Only NVD's own answers are evidence**: a record it gave, or a plain "0 results" for an ID while it answers for others (shown by another
  record within 10 minutes, else by asking for `packKnownCVE`), which counts as different but for one, as NVD withdraws a few. A refusal (403,
  404, 429), an error or an unreadable answer is a question not asked yet. **The check always ends**, and nothing in a pack puts that
  off: at the second difference, at 20 compared, after `packCheckQuestions` (60) requests to NVD in all, none repeated by itself, or 7 days after
  it began (`packCheckEnd`) once a last question is in vain too. Over, it refuses the pack for any difference past the bound; with none
  and too little compared it is `unclear` and the pack stays (logged at WARN): a box NVD never answers learnt nothing against the pack
  and must not read 790 MB for that. A part with fewer than 20 of NVD's records is refused unread. The CVE Program's
  records are not compared; they go with a pack whose NVD records differ. No question goes out before the data is loaded and nvd-recent
  caught up, while a feed asks NVD, or before a device's older CVEs that were asked for; unanswered, one is tried again after an hour, after
  six in vain every six hours, and nvd-recent says the check is owed. A pack that differs is taken back (`packReject`): the rows that carry its times count as not read, in
  both halves, the feeds read their sources again, the version is never used again and no older part for 24 hours, nvd-recent and cve-org
  say so and it is logged at WARN. The rows stay until the reload replaces them; after it, what no source gave again goes
  (`dropUnconfirmed`: ranges, scores, references, texts, dates, and the CVE itself unless a list, a signal or a finding names it).
  A sample does not find a few changed records, nor a CVE the pack leaves out. `TestPackCheck_*`, `TestPackTimes`.
  **Older CVEs, on any box** (`OlderFor`, `ReachMoved`). A product missing from `feeds_old_scope` is read from the older part: one load at a
  time, asks joined, the file on the disk while its data is at most 3 days old, else the newest. It admits what the old tier admits
  (`oldAdmit`), stores both sources' records of each CVE, notes them in `feeds_cve_old`, asks NVD for every change since a day before the pack's time and
  applies those of the CVEs held (`cve_pack_nvd`, owed until read), then marks the products and calls `Deps.OlderLoaded`. A reading that
  names no product starts, ends and marks nothing. When the part cannot be read, `OlderFor` answers `unavailable` for an hour and the
  whole-list fill (INV-34) takes over; an ask is `loading` for at most 5 minutes. The kept CVEs a public list, signal or advisory names
  that lack a record come from the same part (`packNamed`), instead of a pass over NVD's whole set. `TestPackOlder_*`.
- **INV-15** The CISA list is asked at cisa.gov and at CISA's GitHub copy on every check; the newer plausible catalogue wins and
  `answered_by` names the copy. One failing copy is a note on a good pull.
- **INV-29** When both CISA copies fail at two consecutive checks, one critical alert goes out through notify, and one "up to date
  again" message when it recovers.
- **INV-70** The other sources that decide findings tell the admins too (`sourcewatch.go`): nvd-kev, nvd-recent, cve-org,
  windows-releases, vulncheck-kev, every distribution feed and every line source, each while it is on and needed by a device (the
  readiness panel's needs), never the CISA list (INV-29). A source is in trouble at 6 failures in a row with no good pull for 48 h, or
  with no good pull for 5 days (a source an admin has pulled less often: a day past its interval, `freshAge`), whatever its failures,
  once the box has run 6 h. One notice (high) names every such source with its
  stored error, one "up to date again" follows when each has pulled; a source that joins an open notice is named in a new one only a
  day after the last. State: the setting `feeds.source_watch`, recorded before the notice is queued; a time ahead of the clock is taken
  as now; nothing is recorded while notify is off. `TestSourceWatch_*` (`..._EveryVulnerabilitySourceIsDecided` puts each new source in
  one list or the other). The box sends no notice of its own for this or for the CISA list (INV-29): `cmd/vedette` passes only a held release (ids `HeldNoticePrefix`) from `Deps.Alert` to notify, and the system log reports the sources the two watches keep (`health.go`: `feed.failing`, `threatdata.stale`), so each is told once.

**Catalogue**
- **INV-34** The reporting window (`window.go`). A CVE is inside it while it was published within 365 days, or has an exploited-list
  entry (the CISA list, VulnCheck KEV, a custom list), or a statement of the project's signed advisory facts while that feed is on
  (INV-64, `listedFactsSQL`: one file for every box, so it is a public list and its CVEs are asked for by ID like an exploited list's;
  `TestAdvisoryLines_KeepTheirCVEsLikeAnExploitedList`), or a qualifying `exploited` signal (a vendor or a research team says it is
  exploited) of any age, or a qualifying public exploit that appeared within 365 days. Only a date that means the exploit appeared
  counts: `first_seen` of Exploit-DB (date_published) and PoC-in-GitHub (the repository's date) (`datedSignalSources`). Metasploit's
  `first_seen` is a module's last change (mod_time) and the scan templates' is the day this box first read them: for those the day the
  box first stored the entry (`stored_at`) counts, and only once the box has held entries of that source since before the window (its
  oldest `stored_at`), so a box that first read an index inside the window renews nothing from it. `TestWindow_OnlyADateThatMeansTheExploitAppearedRenews`.
  This network's own intrusion alerts naming a CVE keep it inside the window, at any age, until 12 months after the latest such alert:
  the pull job's maintenance reads the alerts of the last 30 days (`Deps.Attacked`, the ids module's through wiring) into one
  `attacked_here` signal per CVE (source `intrusion-alerts`, first and latest alert; a later read never moves a date back), so the
  window never depends on how long alerts are kept. Never a public list (never asked for by ID); left out of the AI context.
  `TestWindow_AnAlertOnThisNetworkKeepsTheCVEForTwelveMonths`. The window keeps an exploited CVE of any age; how old its evidence is
  is read apart (`EvidenceAt`): the latest date the evidence itself states, of an exploited list's date added (any list), a qualifying
  exploited signal's or a dated public exploit's `first_seen` (`datedSignalSources`) and the latest intrusion alert here (`last_seen` of
  `attacked_here`, the alert's own time); never another signal's `last_seen` (the day this box last read the feed) nor an undated
  source's days. Findings opens nothing for an exploited CVE whose latest such date is more than ten years old (findings INV-14z), and
  that never moves it outside the window. `TestEvidenceAt_TheEvidencesOwnDates`. An administrator
  may report CVEs of every age (`PUT /feeds/window`, core_setting `feeds.cve_window`, off by default, audited
  `feeds.report_window`): every CVE is then inside. The catalogue keeps the CVEs inside the window that NVD has not rejected, and the
  CVEs a finding pins (`Deps.Pins`): a pin keeps the CVE's data (its page, a finding's history, a report) and the distributions' rows
  of the devices' packages (INV-22a), never puts it inside the window. `Store.OutsideWindow` is the one reading of the window; the
  match set marks a catalogue CVE outside it, and findings reads it in full on a software line that holds a finding of it and for a sure
  finding only on every other line (findings M-15): the window never closes a finding, and an older CVE never asks a question of a line
  that has no finding of it. `Store.Kept` reads the same rule's kept set (`keptSQL`: an exploited-list entry, a qualifying exploited signal,
  an alert here, a public exploit dated inside the window) for given CVEs; findings keeps such a CVE out of its older-build group (P-10). Both read the rule per asked CVE (`unkeptWith`: the primary keys of `feeds_kev` and `feeds_signal`, and one probe per undated source the remaining rows name for whether the box has held it since before the window), never the whole kept set, since the match set asks for every CVE of a device; `TestWindow_PerCVEReadingAnswersAsTheWholeKeptSet` holds both to `keptSQL`'s answer. `Store.ExploitationSignalled` reads every exploitation signal of any age for given CVEs (an exploited-list entry, or a `feeds_signal` row that passes its quality rule, whatever its date or the window; `TestStore_ExploitationSignalledReadsEverySignalOfAnyAge`): findings never groups such a CVE under an update its line needs (P-13). `Store.UnsupportedWhenAssigned` says which given CVEs have a record tagged unsupported when assigned (the CVE Program's mark at the start of the description; `TestStore_UnsupportedWhenAssignedReadsTheRecordsMark`), which anchors findings' P-13 group. `Store.DescribedTexts` gives the description of given CVEs only when it has the words findings reads against NVD's exact lists ("and earlier", "and prior", "or earlier", "or prior", "versions that are affected are"; findings `described.go`, `TestMatchSet_CarriesDescribedStatements`). `Store.RefURLs` reads the reference URLs kept for given CVEs (`feeds_cve_ref`, every source, one query per chunk; `TestRefURLsReadsEveryAskedCVEAcrossChunks`): the external scan reads the WordPress plugin or theme folder an exploited CVE's references name (exposure INV-50); the URLs are the records' own text, parsed fail-closed by the reader. `Store.FixReferenced` says which given CVEs have a reference the CVE record's own CNA tagged patch, vendor advisory or release notes (`fixRefTags`, "Vendor Advisory" reads the same), and how strongly (`FixRef`): the record reader's mark `feeds_cve.cna_fix_ref` (migration 0020, `cnaFixLevel`, written at every read whatever NVD has, since the stored references become NVD's once NVD tags any; reader `ranges-22` fills it from the stored copies), `FixRefShipped` for a patch or release notes, `FixRefAdvisory` for a vendor advisory alone (an advisory may give a workaround only, so findings reads it only beside a release of the version's own line the version is past), or `FixRefShipped` for a `feeds_cve_ref` row of source `cna` with any of those tags (kept while NVD lists no reference, read as before). NVD's tags are its analysts' reading and are not read, nor an ADP's; one primary-key read and one range per CVE. With a row of the product's own vendor's record it is findings' statement that the vendor shipped a fix (findings INV-14y `fixKnown`; `TestFixReferenced_PatchAdvisoryOrReleaseNotes`, `TestWriteRecords_KeepsTheCNAsFixTagOnceNVDHasReferences`). Both it and `EvidenceAt` are entry data (`feeds_cve`, `feeds_cve_ref`, `feeds_kev`, `feeds_signal` are watched tables: a change names its CVE, MatchChanges). Pulls store only CVEs this rule keeps, and ask by ID only for kept ones (`Window.publicListedSQL`). Switched
  on, the next catalogue pulls read NVD's whole set (`everyAgeOwed`, `feeds_nvd_cursor` row `walk_every_age`) and the CVE Program's
  whole list (`recordsEveryAge`, row `cve_record_every_age`) once more, never within 24 hours of the last read a switch started
  (`everyAgeCooldown`; a read for another reason never holds the first switch-on back); switched off, older CVEs open no new finding or question, a finding of one stays until the match closes it, and the pull job's
  prune drops the older CVEs no finding pins at its next check.
  A change wakes findings' match pass (`feeds.ranges.updated`, `catalogue`). `TestWindow_OldCVEsStayOnlyWithEvidenceOfExploitation`,
  `TestWindow_SettingIsAdminsAuditedAndRematches`, `TestCataloguePull_EveryAgeReadsTheWholeSetOnce`.

  **The older CVEs of the devices' software (the old tier, `oldtier.go`; `Deps.Reach`).** The window drops from the catalogue a CVE no list
  keeps, which left a device's old affected version unreported; the catalogue keeps those the devices' software names. Membership =
  window ∪ kept ∪ pins ∪ (outside ∩ counted by a pass over every device in the last 7 days, published within ten years); the Linux operating systems are left out
  (the kernel and the distributions, findings `oldTierSkips`: a distribution's package is judged by the distribution's data, and a
  kernel's upstream ranges ignore the distributions' backports, so an older kernel CVE matched by version alone would mostly be noise):
  `feeds_cve_old(cve, last_reached)`, written by the prune from `Reach.CVEs` (the CVEs of the last pass's match set that counted every
  device; findings hands them over after such a pass, `ok` false until the first one after a start) and by the fill and the daily update for
  what they admit. The prune drops a row not counted within `oldReachGrace` (7 days: a deleted or re-identified device costs no refill), one
  published before `oldFloorYears` (ten) ago, and the oldest published beyond `oldTierMaxCVEs` (60,000); while `ok` is false it drops
  nothing outside the window. **Fill.** `oldTierOwed` (selector `old_tier` of `feeds_nvd_cursor`: fill, walk, done): owed once a pass has
  counted every device and the tier was never filled, or `Reach.Products` names a product `feeds_old_scope` lacks (never a package),
  or the tier is empty though the last fill kept some (an older release's prune emptied it through the foreign key); never within 24 hours
  of the last fill's start, never for a pass that names no product, and never while the CVE pack's older part can bring them (INV-69).
  A product no device has run for 7 days leaves `feeds_old_scope` with its CVEs (`pruneOldScope`, `TestOldScope_FollowsTheDevices`). A fill owed does not wait for the CVE Program's next due pull: after each match pass that handed `Deps.Reach`, the binary tells `ReachMoved`, which, when the pack cannot serve them, asks for that pull as "Fetch now" does (its schedule and back-off do not hold it, the source's floor and NVD's wait do; at most once per `oldTierAskAgain`, 6 hours), so a box updated from a release without the tier starts its fill at the heavy lane's next run (`TestOldTier_AnUpdatedBoxStartsTheFillAfterTheFirstPass`). It reads the CVE Program's whole list (`recordsOldTier`), then NVD's copy (gaps only; its API's whole set when
  the copy is unusable), and admits a record only when one of its rows names a product `Reach.Keep` holds (`oldAdmit`; Windows rows only for
  the devices' own releases), published within ten years. **Daily.** NVD's update and the CVE Program's whole list admit a changed record
  of such a product the day it changes; the CVE Program's change log never fetches an older CVE by its ID. **Gap.** NVD's data older than
  `recentMaxSpan` fills the window again, and the tier's CVEs no list or pin keeps are dropped with the mark of the fill, so it fills again; a
  pinned older CVE keeps its rows until the daily update replaces them. **By ID, never.** An older CVE kept for the devices' software is
  never chosen for a by-ID request by an automatic path (NVD's `cveId`, a CVE record's path, a reference page, the fix history, Red Hat's
  documents): `askable` and `publicListedSQL` never add the tier, except the few random older CVEs the check of NVD's copy asks NVD for once per load,
  chosen from the copy without the inventory. A person's own check may ask. `TestOldTier_HistoryAndVEXNeverTakeATierCVE`.
  The whole list's records older than the window are read only while a fill reads it (`recordKeepOf`); any other read keeps the cheap skip, and an
  older record that does not parse is never counted unreadable. With no pass that counted every device within three days of the start, or with
  findings off (`ErrNoReach`), the prune is the plain rule again and nvd-recent's note says so (`TestOldTier_PruneFallsBackWhenNoPassCounts`). The
  coverage and the walk wait for a fill only while the CVE records feed and nvd-recent are both on (`TestOldTier_LoadingOnlyWhileBothFeedsAreOn`).
  Above the ceiling the oldest published go first, a pinned one stays (`TestOldTier_CeilingDropsTheOldestFirst`). The timing of a fill tells an observer the inventory changed
  (PRIVACY.md); no new host, nothing new leaves. `Store.OldTierFilled` is the end of the last fill (findings tells the rises it brings as one
  first-run summary). `TestOldTier_PruneKeepsReachedForSevenDays`, `_NotReachedYetDefersPrune`, `_TenYearFloor`, `_FillAdmitsByProductOnly`,
  `_FillOwedOnAGainedProductNotAPackage`, `_DailyUpdateAdmitsAChangedOldRecord`, `_GapDropsAndRefills`, `_RollbackCascadeOwesAFill`,
  `_NeverAskedForByID`.
- **INV-35** Affected ranges are kept per origin (`nvd`, `cna`, `adp`), under the names their source gives. A record's row under a name
  several products of its maker share (`content/programs` "~", `productid.Shared`) is read for matching under the product the CVE's own
  words name first ("Acme Desktop App versions before 2.1 ..." filed as "Acme" "Acme"; `nameShared`, `productid.SharedName`), with its
  versions as they are, also a row that states a CPE of the shared name; NVD's rows name their product themselves
  (`TestMatchReads_ASharedNameIsReadAsTheProductTheWordsName`). When read for matching (`matchRows`, the exploited-list view
  `KevAffected`), NVD's rows lead and the CNA's rows of the CVE record are read beside them, as CVE JSON 5 states a version's status (the
  entry that names it, else the entry's `defaultStatus`, else unknown; cve-schema `versions.md`): a version either calls affected is
  affected. A CNA row whose product's list is complete (every row says what an unlisted version is) also decides "not affected"
  (`VendorList`); any other CNA row beside NVD's only says "affected" (`AffectedOnly`), and only for a version it states (findings
  INV-4a sets such a row aside where it spans release lines and NVD states the fix of the version's own line). In the
  exploited-list view a CNA row of a product the list's entry does not name ("MongoDB and MongoDB Server" beside the record's "MongoDB
  Server") is read beside NVD's too, only ever "affected" whatever its list (`otherRecordRows`): the list's wording never drops the
  record's word that a version is affected, and never lets another product's list close an exploited CVE
  (`TestKevAffected_TheRecordsOtherProductsOnlyEverSayAffected`). Such a row that calls a release another row of its product names
  as a fix affected (trains written from no start, each before its own fix or up to its last affected release) is not read there
  (`callsAFixAffected`, `TestKevAffected_ARecordsLadderOfTrainsNeverCallsAFixedReleaseAffected`); a release listed alone, a row for
  other operating systems and a version whose text differs from an equal-numbered bound ("2.0-h1", "2.0") drop no row
  (`TestOtherRecordRows_ATrainLadderIsReadAsTheVendorMeansIt`). An ADP row (a third party's container: Siemens', CISA's) beside NVD's is read only for a product neither NVD nor the
  CVE record's CNA names, under the names a device is compared by (`adpBeside`: `RecordProductKey`, `MatchName` and `productid.NameKeys`, which also drops a trailing firmware, hardware or software word, so "DIR-600" is NVD's `dir-600_firmware`; the same row from two
  containers is one, and two ADP containers that disagree on a product give the union of their affected rows), in `matchRows` and in the exploited-list view (`kevADPRows`, which sets aside a row that calls another train's fix affected, `callsAFixAffected`): it only ever says "affected" for a version it
  states (`AffectedOnly`, `AffectedRow.ADPRow`), never a complete list, its `defaultStatus: unaffected` read as unknown, and a product
  another origin names keeps that origin's fixed and not-affected statements, whatever the ADP lists. A finding only an ADP row calls
  affected stores `range_origin` `adp` (`recordDecidedBy`). Without NVD's rows the record's rows are read as before, but an ADP row that
  names no system is read on the systems every CNA row of its product is limited to (`onCNASystems`: the CNA knows where the flaw is, and an
  ADP that writes the versions anew may leave the system out; `TestMatchRows_AnADPRowIsReadOnTheCNAsSystems`).
  (`TestMatchRows_AnADPRowOfAnotherProductIsReadBesideNVD`, `TestMatchRows_AnADPRowNeverOverridesAnotherOriginsWordOnTheSameProduct`,
  `TestKevAffectedAndRanges_ADPRowsBesideNVD`). `defaultStatus: unaffected` counts only from the vendor's own CNA (`ownCNA`: assigner and vendor name
  the same company, or the assigner is the name of a catalogue product only that vendor ships, `productVendors`, or it signs with a short
  name of another form, "TV" for TeamViewer, `cnaVendors`, a list from the vendors each such CNA has written of, or the CVE Program's
  CNA list (INV-41) gives the assigner an organization whose name is the vendor's; an entry that names no vendor is no one's own, unless
  its product's name begins with the CNA's own, "PostgreSQL" and "Intel(R) PROSet/Wireless" with vendor "n/a": `saysWhose`,
  `TestCVE5Status_DefaultStatusByAssigner`). A
  CNA row stores the record's word (an ADP's and a no-vendor entry's `unaffected` is stored `unknown`), and every reader of stored ranges
  reads a third-party CNA's `unaffected` on a generic or model-limited row as `unknown` (`trustRow`: `readRanges`, `MatchReads`, `Catalogue`'s
  `RangesComplete`, `RecordStamps`; reader `ranges-18`; a range a third party states unaffected is not read either: `StatementScheme`,
  `Range.UnaffectedRow`, reader `ranges-20`). A row read for matching says whether its entry's `defaultStatus` is `unaffected` as so read (`AffectedRow.DefaultUnaffected`; never for NVD's rows or a lost row), so the closing gate reads the systems of the vendor's complete list only (findings INV-14w). The reader also stores the record's own `cveMetadata.dateUpdated` (`feeds_cve.record_updated`, `Brief.RecordUpdated`; NULL while no record was read), the freshness research shared between boxes is compared by: never NVD's `modified`, which moves for NVD-only reasons. The
  rows an older reader stored carry no assigner: migration `0003_feeds_record_trust` stores their generic `unaffected` as `unknown`
  until the whole list is read again with reader `ranges-6`, so no stale third-party list decides "not affected" in between
  (`TestCVE5Status_StoredBeforeTheReRead`). An entry whose
  `defaultStatus` is affected states every version affected: the matcher reads its row from version 0 (`recordEvery`); a version word
  ("all") without it does not. `TestCVE5Status_DefaultStatusByAssigner`, `TestCVE5Status_EndToEnd` (cmd/vedette). Beside affected
  ranges that end at a version (`endsAffected`: every listed version affected, one `lessThan`/`lessThanOrEqual` naming a version, not
  "*" or a word such as "latest"; HPE, Adobe, VulnCheck and PHP write "0" to "6.5.23" so, and NVD reads the ranges) the ends speak
  instead: the entry gives its ranges with unknown for the versions it does not list, plus one row before the lowest version the ranges
  start at, up to and including it, per set of systems (`belowStarts`: the maker's "affected" for older lines stands; an included end, so
  no reader takes it for a fix; none when a range starts at the oldest version, and none of a third party's entry (`makersOwn`), which lists the
  versions it looked at: NVD calls the releases below such a start affected for 3 of 23 of theirs, for 154 of 221 of the makers'; reader `ranges-29`,
  `TestParseCVERecord_AffectedBelowTheLowestStart`). Only when the list reads whole as bounded ranges and
  the starts can be ordered, and no version is left out (a letter-release range it cannot read); else every version, as before, except
  when every affected version is a range that ends and reads, generically or in the product's version scheme, and any other listed
  version is of unknown status (`endsStated`; none need be listed: Synology's DSM records, "7.2.1" lessThan "7.2.1-69057-12" with "0"
  to "7.2.1" unknown): the listed ranges stand with unknown for the rest, the scheme's product's rows kept in its notation
  (`statedRows`), never every version. What the entry leaves unlisted below its lowest affected range stays affected by its default:
  one more row from the end of the highest unknown range below that start (or the oldest version) to the lowest range's own end, in the maker's record
  (`unlistedBelow`: CVE-2024-10441's DSM 7.0 lines), none when an unknown range reaches that start (reader `ranges-25`,
  `TestDSMRanges_DefaultAffectedBesideStatedBuildsKeepsThem`, `TestDSMRanges_AnUnlistedGapBelowTheLinesStaysAffected`). The
  older-lines row is the product's, before the lowest start of all its entries (one entry per line does not call an older line's fix
  affected). Its excluded ends are the vendor's fixes as NVD reads them (`FixBounds`, `pastRecordFix`). A version above every listed
  line is read as the same list without `defaultStatus` reads it: past the record's fix when a range starts at the oldest version
  (`pastRecordFix`, as NVD reads "0 to 3.21.7, 3.22.0 to 3.22.3"), else stated by no row (a question) (reader `ranges-18`,
  `TestCVE5Status_DefaultAffectedBesideRangesThatEnd`, `TestRecordReader_EndToEnd` in cmd/vedette). A start written as a wildcard of
  its end's own line ("8.2.*" before "8.2.31", `wildcardLine`) is that line ("8.2"). The record's assigner is stored with
  the CVE (`feeds_cve.assigner`, at most 64 bytes, `clipAssigner`; reader `ranges-12`), and every row read for matching says whether it
  is the row's vendor (`Range.VendorCNA`, `ownCNA`; never for an ADP row): the matcher reads a list of exact releases as the vendor's
  enumeration only then. `TestRecordAssigner_RowsSayWhetherTheVendorAssigned`. A vendor row that
  no version scheme can order is shown, never matched. A record row that states no version is never read in a version scheme (it stays
  the generic comparison's); for a scheme whose vendor states its fixed releases in the description only (DSM: "before 7.2.1-69057-10,
  7.2.2-72806-7"), those releases are the record's rows (`describedRows`), each from the start of its line. A line the description
  says is not affected ("(7.2.1-69057 is not affected)") is an empty row ("7.2.1" before "7.2.1": not affected). A line older than
  every line the list names gets no row (a question, never a finding, never "not affected"): a fix the vendor ships on that line for
  another CVE does not say this one leaves it unaffected.
  NVD's rows of a product NVD writes in the vendor's notation (DSM) are read in the scheme too (`SchemeRangesOf`).
  A product kept in its vendor's notation (`statedRows`) whose record has an affected entry or version the reader leaves out (more
  models than it keeps or a model name it cannot store, also for an entry whose every release is affected but those it lists; a bound
  it cannot store; both lessThan and lessThanOrEqual; more versions than it reads; an affected version that names none, "unspecified",
  "n/a", "0" or empty; a version or a change of a status other than affected or unaffected; a git commit names no release and is not
  counted), or whose record has an entry or container naming a product the reader cannot tell in the same container (every product of that
  container then, `markUnread`, as `markLost` does for generic rows; a third party's entry, such as an ADP's written with a CPE 2.2
  name, never marks the CNA's rows, whose list a complete reading rests on), keeps its other rows without a `defaultStatus` "unaffected", beside one row that states no
  version (`UnreadNotation`, `Range.Unread`; not shown in the brief). For a product with a version scheme the unread row is written
  under the identity of the entry left out (its words or its CPE name), also when that entry keeps no row or is a generic entry
  whose versions were dropped, so a record that names the product twice (Juniper's "Junos OS" and o:juniper:junos) never leaves the
  other identity's rows read as the vendor's whole list. A record's `versionType` never names one of the reader's marks
  ("unaffected", "unread", "record-text" read as "text": `markWords`): the match reads it as an unread row of the product's scheme
  (findings `SchemedRange.Unread`), so neither the matcher nor the closing gate takes the rest as the vendor's whole word, and the gate
  holds the pair (`row_unread`). `TestParseCVERecord_StatedRowsLeftOutMakeTheListIncomplete`,
  `TestWithSchemed_ALeftOutEntryIsAnUnreadRow` (cmd/vedette). A product without a version scheme that the CNA's list names, and of
  which the reader keeps no row while it left a statement of it out (more rows than it keeps, versions it cannot read, an affected
  version that names none, models it cannot keep), gets the unread row too, one per operating system its entries are limited to
  (`leftOutSystems`; every system when an entry is limited to none or names a platform the reader cannot tell), reader `ranges-21`:
  it reaches findings among the vendor's rows the match does not compare (`MatchRead.VendorUnread`, its system as target_sw), so
  NVD's running-on condition never outranks a vendor's word the reader left out on the device's system (findings `vendorSpeaks`).
  An entry whose CPEs name its products but none the reader can key (CPE 2.2, or more than one: `cpeProducts`) gives each of those
  products the unread row on the entry's systems. It is no row of the generic comparison; it names the product (`RangeCVEs`). A third
  party's left-out entry gets none.
  `TestParseCVERecord_ALeftOutProductKeepsItsSystems`.
  Juniper's fixed release of each maintenance branch after lessThan ("22.3 before 22.3R2-S2, 22.3R3-S1") is one row per branch
  (`branchFixes`: 22.3 to 22.3R2-S2, 22.3R3 to 22.3R3-S1; each later row starts at the release after the branch the fix before it closes, so "18.4R1-S7, 18.4R3-S2" is 18.4 to 18.4R1-S7 and 18.4R2 to 18.4R3-S2, the branch between two fixes staying affected: `branchStartAfter`; a plain R fix that is the next branch starts it fixed and has no row; reader `ranges-24`), so the Junos scheme reads
  the vendor's word; a list in another form stays as written and decides nothing. Two such rows of one train are not a conflict
  (`versionscheme.Conflicts`: they name stretches that do not overlap). `TestParseCVERecord_JuniperFixPerBranch`.
  A Junos OS entry limited to a list of models too long for one name, ended by a semicolon or joined with "and", "or" or "&" keeps
  each model name as a model row (`splitModels`; the row only supports "not affected" outside its models, as any model-limited row).
  Every name must look like a model (`modelName`: words with a digit, "Series", "System" or a short capital code, an optional
  bracketed note), else the whole entry stays left out, so prose such as "all", "except" or "non-SRX" decides nothing. The read is
  bounded (64 texts, 4000 bytes a text, 64 names). Junos OS Evolved is not a scheme product and stays out.
  `TestParseCVERecord_JunosModelListsAreKeptAsModelRows`, `TestSplitModels_HostileSizesKeepNothingFast`.
  A list the reader keeps as one bound (Juniper's records with a status change beside the list, CVE-2020-1631's "18.4" lessThan
  "18.4R1-S7, 18.4R3-S2"; a list it does not split) is read per branch at the match, not at the record (`junosFixLists` in
  `schemeRows`, `versionscheme.Scheme.Branches`; nothing stored changes, so no reader revision): [18.4, 18.4R1-S7) and [18.4R2,
  18.4R3-S2), the branch between two fixes staying affected, a plain R fix ending its branch before its first release. Only the vendor's
  record rows of Junos OS, only fixes of one line in rising branch order after a start of that line (or a release of it before the
  first fix); an X-D list (no branch definition), another line's release, F and R in one list, a trailing comma, words or a
  repeated branch stay one row as written. A range read from words (`versionscheme.Span.Words`: "22.2" lessThan "22.2*", a bare
  line, the prose "N.N prior to N.NRx" and nothing else: no qualifier such as "on EX4300 Series", no second release) is read by
  `RangeScheme` with no fixed release, never by `StatementScheme`, and `schemeReads` (what the reader keeps) does not count it.
  `TestSchemeRows_JunosFixListPerBranch`, `TestRangeScheme_WordsAreAffectedOnly`, `TestParseCVERecord_JunosListWithChangesReadsPerBranch`.
  Two builds of one release are ordered by their stage, their letter or their number, as an installed version is (`cmpStaged`,
  `versionscheme.CompareStage`: "3.13.0a1" to "3.13.0rc2", "1.1.1" lessThan "1.1.1zk", "12.4.3-03245" to "12.4.3-03434"). A letter branch
  of a product whose version scheme cannot read it is left out alone, as below. `TestCompareStage`, `TestParseCVERecord_Ranges`,
  `TestEntryRows_ALetterBranchIsReadByItsLettersOrItsScheme`.
  A version a CNA writes in a notation of its own inside the version fields is read into the bounds the fields would give
  (`recordNotation`): GitHub's advisory comparators in `version` ("= 8.9.6.1", "< 8.9.6.4", ">= 2.0, < 2.3.1"; `=`, `<`, `<=`,
  `>`, `>=`, two clauses joined by a comma are both required, at most one lower and one upper bound); the entry's product name in
  front of a version ("openssl-1.1.0", "iOS 12.3", an npm package "@scope/product"), never another name and never before a range
  written with a hyphen in a bound ("lessThan": "Tika 1.0-1.23"); a range written with a hyphen in `version` (`hyphenRead`, after the
  product's name too) from the first release through the second, as CISA's ADP and NVD read it ("1.0-1.23", "14.1.0-14.1.0.5",
  "1.0.0-6.6.1", "1.1.0-1.1.0g"; "6.2.0-6.2.0" is that release), while a release with a package revision or build after the hyphen
  stays one release ("0.6.9-5", "8.0.0-8", "9.3.1-2.1", "3.1.1-190328", versionType rpm or deb, a release the product's version
  scheme reads: NetScaler's "14.1-73.37", a package's file name "dovecot22-2.2.13-3.7.1", `packageFile`) and a string that can be either ("0.154-3.1", "20-30.05.24") is left out,
  never read narrower than the record means (`TestParseCVERecord_HyphenRange`, `TestEntryRows_HyphenReleaseOfAScheme`); a list after lessThan
  (lessThanOrEqual) with one release per release line, strictly up as written ("1.20.4,2.0.2") or strictly down in a
  list of three or more ("1.46.0, 1.45.4, 1.43.9"): the fix (last affected release) of each line, which closes it (**Release lines**, below), so a line
  no item names between two listed ones stays affected; an item that is its line's
  first release ("1.46.0" after "1.45.4") gives no row after lessThan and that one release after lessThanOrEqual. A list whose items
  are not plain dotted numbers, or not one per line in that order ("10.0.111, 10.0.400": .NET writes the SDK's numbers on the
  runtime; two items newest first, "3.11.4, 3.2.0", can be two products' releases; "2.4.9, 2.4.8-p5") is left out. An operating system in brackets after a
  version ("13.2.36232 (Windows)") limits that version to it (`ofSystem`), and a start that names no release ("unspecified", "-", "any") is the
  first version (`fromFirst`). `TestParseCVERecord_RecordNotation`, `TestParseCVERecord_AVersionOfOneSystem`.
  **Versions in words** (reader `ranges-29`, `cverecord_words.go`). A text that is in none of these notations is read by a closed list
  of words and a few forms of a sentence, for any CNA and whichever field holds it: "All driver versions prior to 591.59", "2025.2.1 and
  earlier", "13.0.1 to 13.0.2", "3.2+", "6.1.x" and "4.1 series" (a line, up to the next one), a list of such parts, and an end that says its
  relation again (lessThan "4.0.0.0 or later", "< 26.2.7", "6.1.*"); the entry's product, alone or after its vendor, may lead it, and the name of a
  release channel (LTS, LTSR, CD, GA) says nothing. One word
  outside the list leaves the text unread, since it may limit or turn the rest ("except", "fixed in 4.1 only for …"), but for a note after one whole
  statement (`phraseNote`): for whom it holds, or where in the release it ends ("7.0.3 Interim Fix 18"); such a version is read and the entry's rows
  then only say "affected". A date and a bare build number are no release. In a list a part that names one end only must be the one such part and lie past
  the others (`apart`: "before 4.1 and 3.9.2" is the fix of two lines). A range written in two halves ("7.13.0" lessThan "unspecified", then
  "unspecified" lessThan "7.13.7") is one (`joinedHalves`), and one that names neither end ("unspecified" to "None") says nothing (`noRange`). A
  product with a version scheme keeps its text: the scheme reads its vendor's notation. `TestParseCVERecord_VersionsInWords`,
  `TestParseCVERecord_RangesInHalves`.
  **What does not read is left out, not its product** (reader `ranges-29`): a text in no form the reader knows, a git commit (it names no release;
  one typed "git" that writes releases is read), a bound or a change it cannot order. The entry's other versions stand as `record-lost` rows
  (`Range.Lost`, below): each only says "affected", and nothing is proved by the list; what was left out is kept beside them as the vendor states it
  (`recordGroup.leftOut`, `statedRows`: shown, never compared, `TestParseCVERecord_WhatIsLeftOutStaysAsStated`). An entry with none left gives no row and leaves its
  product's other entries' rows lost; an entry of commits alone beside one of releases takes nothing from it (`commitsOnly`). An entry
  that contradicts itself (a range that ends below its start, whose other ends may be in that notation too) and one of a product with a version
  scheme are still read whole or not at all. An entry about a package of a Linux distribution, which names the distribution as its product
  ("SUSE Linux Enterprise Server 15 SP7", package "glib2"), gives the package's versions: none is read as the distribution's
  (`distributionPackage`). `TestParseCVERecord_Ranges`, `TestParseCVERecord_CommitsBesideReleases`,
  `TestParseCVERecord_APackageOfADistributionIsNotTheDistribution`.
  An entry limited to operating systems (platforms "Windows", "macOS", "Linux", "Android", "iOS", beside processor words or not) of a
  product without a version scheme gives each row once per system, the system in `platforms` (`recordSystems`); the match reads it as
  the CPE's target_sw (`kevRecordRow`, `Range.MatchRow`), so the row speaks for that system only. NVD's running-on platforms are not
  read so: they reach the matcher with their NVD row (`AffectedRow.Platforms`, `KevAffected`, `Range.MatchRow`) as the environment
  the row's product runs on, never as an affected product (findings P-2). `TestKevAffected_CarriesNVDsRunningOnSystems`. An entry naming any other platform (a model) still leaves its product's generic rows out. `TestRecordSystems_EntryLimitedToSystems`.
  **What a record states in its fields** (reader `ranges-30`). A platform that says itself that it is no system (hardware, an appliance or
  a way of installing, a generation of a model ("Gen7"), the product's own name; a number alone says nothing, as systems are written with
  one too; never one with a system's word or a negation: `certainlyNoSystem`) drops alone beside a system the reader knows; any other
  platform it cannot place leaves the statement unread. A list of only such platforms, with a
  stated range and one statement for the product, holds for the product and only says "affected" (not for Juniper, Microsoft or a product
  with a version scheme). A change past a range's end says nothing more, and "up to X" with "X unaffected" says nothing of X. An
  unaffected source revision beside a release range is ignored. CPE names keep quoted characters. Of several CPEs of one entry the
  entry's own product is read, and each other named product the CNA's entries give no row gets an unread row (`cpeIdentity`). A code
  host's repository names its package's project. What is left out is counted by why (`LeftOut`). `TestParseCVERecord_Structure`,
  `TestParseCVERecord_APlatformThatMayBeASystem`, `TestParseCVERecord_ANumberIsNoModel`, `TestParseCVERecord_TheOtherProductsOfAnEntry`, `TestParseCVERecord_LeftOutByReason`.
  The pack build can also list the records the reader finds no usable version in (`Unread`, `BuildUnread`, `PackSources.Unread`: the
  readings step's list, INV-73); the pack is the same with or without it. `TestUnread_SaysWhyARecordGivesNoVersion`, `TestUnread_List`.
  A platform that names some releases, editions or a driver branch of a system ("Windows Server 2019", "Windows 10 Version 1809 for
  x64-based Systems", "Linux(R580)", "Ubuntu 24.04 LTS") is read as the system's family when every word of it is a family word or a
  release word, and a build of the product for one system (".NET 8.0 runtime installed on Linux", "Microsoft Teams for Android") when
  the words before "for", "installed on" or "running on" are the entry's own vendor and product words, numbers, marks or the
  runtime's ("net", "runtime", "sdk") (`systemFamilies`: printable ASCII before lower case, at most 100 bytes). A word of negation
  ("except", "not", "only", "other than", "subsystem", ...) is never read so, nor a hypervisor list, "Azure Local", "Chrome OS",
  "Cisco IOS", "Unix" or a model: the entry stays unread. Read through such a platform an entry is never complete: its
  `defaultStatus` "unaffected" is stored as unknown, so no version it does not list is stated unaffected on the family; an entry
  whose unlisted versions are affected reads as with the system's own name (its ranges and the versions below their lowest start,
  `entryVersions`). "unknown" ("the vendor does not know") limits nothing, beside a system it names too, and neither do the
  processors of `archWords` (i386, MIPS, POWER8, RISC-V, s390x, SPARC, ...): an entry of one rarer processor only widens the product's
  affected versions on purpose, never narrows them (reader `ranges-19`). `TestRecordSystems_ReleaseWordsReadAsTheFamily`,
  `TestRecordSystems_AReleaseWordNeverStatesTheRestUnaffected`.
  NVD's hardware of a configuration's "running on" condition (an AND of the vulnerable OS with non-vulnerable hardware entries:
  Junos OS on SRX300, MX204) is kept with each row it belongs to (`NVDRecord.Hardware`, `feeds_cve_range.hardware`: the vendor:product
  of each hardware CPE, at most `nvdMaxHardware`, `["*"]` past it, for a wildcard name or for a hardware name it cannot read; `[]` for none) and reaches the matcher with
  the row (`AffectedRow.Hardware`, `HardwareRead`; `KevAffected`, `Range.MatchRow`). A row written before the reader kept it reads
  `hardware` NULL: not known (`HardwareRead` false); a stored value that does not read is `["*"]`. Findings reads it only to keep NVD's
  affected answer where a name may be the device's model, never to narrow it (findings INV-16h). A record whose only change is the
  hardware NVD names is news for findings (`sameNVDRanges`); one read again with none where the row was written before is not, and a
  row's hardware stamps it only when there is some (`readChunkRanges`), so the reader's change does not make every kept match and
  research look changed. NVD's records are not kept on the box: when some NVD row was written before this reader (`nvdReader`
  "nvd-2") and no walk over NVD's whole set that it started finished (`feeds_nvd_cursor` row `walk_reader`: walk at its start, done
  at its end; `walkReaderOwed`), the next catch up walks the whole set once (`catchUp`), whatever is missing; a walk an older build
  started and this one finished marks nothing, so the next pull walks again; a box whose rows this reader wrote owes none.
  `TestParseNVD_KeepsTheHardwareOfARunningOnCondition`, `TestNVDHardware_StoredAndReadWithTheRow`,
  `TestNVDHardware_AWalkIsOwedOnceForRowsWrittenBefore`, `TestNVDHardware_AWalkAnOlderBuildStartedIsReadAgain`.
  NVD's operating systems of a configuration's "running on" condition (`NVDRecord.Platforms`, `feeds_cve_range.platforms`: the
  vendor:product of each operating-system CPE, at most `nvdMaxPlatforms`) end with `PlatformsMore` ("*") when the condition holds
  anything else: an application the product runs with, a negated node, a name the reader cannot read, more systems than it keeps, or
  hardware in the systems' own node ("on Windows or on device H"), so a list of systems is never read as the whole environment when it is not; hardware is kept apart, as above. A row this reader
  wrote has `platforms_read` 1 (`Range.PlatformsRead`, `AffectedRow.PlatformsRead`, `KevAffected`, `Range.MatchRow`); a row
  written before reads it NULL (its systems may lack the condition's applications), and a stored value that does not read is
  `["*"]` for a row read whole and none for one written before. Findings rules out a row whose condition names only systems of other
  families than the device's agent reports (findings INV-14vr). A record whose condition's systems changed is news
  (`sameNVDRanges`), and so is one read again whose row was written before with systems in its condition; neither the mark nor the
  flag stamps the row (`readChunkRanges`), so the reader's change does not make every kept match and research look changed (the
  match reads the rows themselves). The brief lists the systems without the mark. `nvdReader` is "nvd-3": a box with an NVD row
  written before (`hardware` or `platforms_read` NULL) reads NVD's whole set once (`walkReaderOwed`), as for the hardware. So that
  the vendor's word on its product's systems still ranks above NVD's condition, `MatchReads` hands findings the rows of the
  product's own CNA that the generic comparison does not read (`MatchRead.VendorUnread`, as `Range.RecordRow` names them: a vendor
  findings reads with rules of its own, a range in the vendor's notation, and beside NVD's rows the "X lessThan X" rows
  `describedAside` sets aside), for their names and systems only.
  `TestParseNVD_MarksARunningOnConditionWithMoreThanSystems`, `TestNVDPlatforms_StoredAndReadWithTheRow`,
  `TestNVDPlatforms_AWholeReadIsOwedForRowsWrittenBefore`, `TestVendorUnread_TheVendorsRowsTheMatchDoesNotRead`.
  When the reader cannot keep an entry of a product (it gives no generic row: an "unspecified", "n/a" or unknown-status version and no
  defaultStatus, or the entry does not read; or an affected version of it names no version beside its ranges, or does not read), every
  generic row of that product in the record, named by its CPE or by its own words (`lostKey`), is stored with version_type
  `record-lost` (`markLost`, `Range.Lost`, reader `ranges-14`): read for matching it only ever says "affected" (`AffectedOnly`, never
  `VendorList`, `AffectedRow.Lost`), its list is never complete (`Range.StatesUnlisted`), and the matcher proves nothing "not
  affected" while such a row names the line (findings `lostRow`). An entry is lost for what it speaks of, no more (reader `ranges-18`,
  `TestRecordRanges_ALostEntryMarksOnlyWhatItSpeaksOf`): an entry whose CPEs name the products (CPE 2.3, or 2.2 as Red Hat writes
  `cpe:/o:redhat:enterprise_linux:9`; one product or several, `cpeProducts`; a percent-encoded or packed name is none) marks those
  products' generic rows. An entry of the CNA whose product the reader cannot tell otherwise (no vendor or product it can read), or a
  CNA container with more entries than it keeps, marks every generic row of the record; a third party's (an ADP's) marks the generic
  rows of its own container only: a third party's statement does not make the CNA's list less than the vendor's word. Either kind
  still makes the rows kept in a vendor's notation of every container of its origin not the whole list (`markUnread`, by origin). An
  old placeholder entry ("n/a" for vendor and product, no CPE, versions that are all words naming none, no defaultStatus "affected",
  `placeholderEntry`) is no statement. A third party's entry of the same product that the reader refuses still marks that product's
  rows (the product is told). A
  version of status unknown makes its entry not complete. A third party's row that calls every version on one system affected
  (defaultStatus affected) does not make the list complete: it says nothing of another system (`StatesUnlisted`, also read by the
  wiring's catalogue entries). `TestRecordSystems_ADroppedEntryMakesTheProductAffectedOnly`,
  `TestRecordSystems_WhatAListStatesOfTheVersionsItDoesNotName`.
  An entry whose only unaffected statements are single versions above the end of every affected row it lists ("0 through 6.49.18",
  "7.0.0 through 7.11.2", "7.24.0 unaffected"; a fixed release per train, "7.21.5" and "7.23.1" above 7.20.8) keeps the highest of them,
  when it is on the release line (first number) the highest row ends on, as `fixed` of that row (`highestAbove`, `lineFixOf`, OSV's
  fixed): the match reads it as the fix of that line (`LineFix`, findings `pastRecordFix`): a release past every fix the entry states.
  Before that, a row that ends below the highest one takes the first such release of its own train as its fix ("10.2.0" to "10.2.6",
  10.2.7 unaffected: `trainFixes`). A row that ends at its fix ("4.19.0" lessThan "4.22.1") names it, whatever later release the entry calls unaffected.
  `TestParseCVERecord_Ranges`, `TestRecordRanges_LineFixReachesTheMatcher`,
  `TestRecordRanges_SeveralFixedReleasesGiveTheLineFix`, `TestParseCVERecord_TheFixOfEachTrain`.
  **Release lines** (reader `ranges-29`, `cverecord_lines.go`). A flaw is fixed on every line its maker keeps, and the longest range of a record
  holds every fixed release of the lines below its own, so each fix closes its own line, from the fix to the line after it (`closeLines`);
  every other version the CNA calls affected stays so, a line no fix names too. NVD reads these lists the same way. The fixes are: the
  unaffected releases an entry states inside an affected range ("0" to "11.11.7", 11.7.12 unaffected; one with later ones, ">= 8.3.3"; the
  start of an unaffected range, up to its end: `fixStop`, `closeRows`); the changes of a range (below); the ends of a product's ranges from one start
  ("before 7.8.6", "before 7.9.8", "before 8.0.2"; "9.3.0.0" to 9.3.0.41 and to 9.3.5.1: `ownLines`, within what the CNA calls one product, package and part of it
  (`modules`) on one set of systems, since the numbers of another package of the record are not this one's lines), where a range whose start is on its
  end's own line closes that line in a longer one (in one with a start only when it names the fix). What names a whole line names no fix of it and closes
  none: a range up to the line's end ("6.2.*", `Range.wholeLine`), and a last affected release that is the line's first (Arista's "4.32.0" for every 4.32
  release beside "0.0.0" to "4.33.9M"); and the releases of an entry that lists nothing but unaffected ones while everything else is affected (`fixesAlone`: no word on the
  versions past them, and beside NVD's rows passed over as a described row is). A range without an end reaches no further than the next line the entry
  gives a range of its own (`readTo`, as readers cut it: `CutCatchAll`). How many numbers name a line is read off the list itself:
  down to the first number two neighbours differ in, where it is not their last (`lineDepth`: "15.8.2", "26.7.2" one; "8.3.4", "8.4.4" two). A line a fix
  closes may be the range's last ("before 27", 26.7 unaffected): 26.8 has that fix. A fix that is a build before its release ("3.0.0-beta.3") leaves that
  release's earlier builds affected: their row starts at "3.0.0-0", the first build as semantic versions write it (`earlyBuilds`, core/versionscheme
  `FirstBuild`), as does a range from a release to a build of it before it ("2.5.0" lessThan "2.5.0b4"). An entry whose unaffected release closes no line of the
  range around it (it is where the range starts, or its last line) contradicts itself and is not read.
  A range before a line written with an x ("0" lessThan "8.117.x.x") is kept as the vendor states it: some CNAs mean the line's start, some its end
  (`lineX`). `TestParseCVERecord_TheFixOfEachReleaseLine`, `TestParseCVERecord_LinesPerSystem`, `TestParseCVERecord_LinesOfOnePackage`, `TestMatchRows_FixesAloneArePassedOverBesideNVD`,
  `TestCVEOrgRecordsThroughTheMatcher` (cmd/vedette).
  A range's `changes` (the status from a version on, cve-schema `versions.md`) are read before its end for a product with no version
  scheme (`changeRows`, reader `ranges-21`); a change to unaffected at an excluded end is the range's fix, as always. Inside a range
  whose end is excluded or "*" (a change inside an included end leaves the entry unread), changes that alternate (each change to unaffected followed by one back to affected: HashiCorp's "1.19.25"
  unaffected, "1.20.0" affected) give one row per affected stretch, each fixed at the change that ends it. Changes that are all to unaffected
  (EEF's "2.1.3.4", "2.1.9.1", "2.2.1" in "1.3.7" to "*") are the fix of each release line, as CNAs write it, where the schema's letter would
  leave every change after the first without a meaning: each closes its line (`fixedLines`, reader `ranges-29`); one past the range's end is a fixed
  release above it, as after an included end. Where one of them is a hotfix of its release (Palo Alto's "10.2.7-h24", "10.2.8-h21", "10.2.14"), each hotfix
  closes that release, the range goes on at the one after it, and past the last fix nothing is affected, whichever of them the range names as its end
  (`hotfixLines`); a lessThan that repeats such a list ends at its highest (`listedFixes`). Changes written any other way
  inside the range (a mix of both, or releases that name no line: Hitachi's "12-50-71") are read only as far as every reading agrees:
  the stretch before the first change is affected, stored `record-lost` (`Range.Lost`, it only says "affected"), and
  nothing is said of the versions from that change on; such an entry never makes the list complete and gives no line fix. After an
  included end ("0" lessThanOrEqual "6.5.5", "6.5.6" unaffected) a change to unaffected is read as an unaffected version alone
  (`highestAbove`, `lineFixOf`). A change of another status, a change to affected while the range is affected, changes that do not
  order strictly inside the range by their leading numbers (a commit), a product with a
  version scheme, or more changes than `recordMaxVersions` in the whole entry (its versions together) leave that range out (its product's rows `record-lost`). A
  WordPress add-on's entry (a CNA that writes them, Patchstack, WPScan or Wordfence, or a collection on wordpress.org, ThemeForest or
  CodeCanyon, `wordpressEntry`) whose folder is not known keeps the reading of reader `ranges-20`: its product's name can be a device's
  software's ("Brave"), and only a fix at its end is read. An entry whose folder is known (below) has its changes read as any other's.
  **Plugins and themes by folder** (reader `ranges-23`, `cverecord_wp.go`): the folder of a plugin or theme under /wp-content/plugins/ or
  /themes/ (the slug) is an identity no installed software can share. An entry of the CNA container whose slug is known is stored as a
  CPE-named row `cpe:2.3:a:wordpressplugin:<slug>:*:*:*:*:*:wordpress:*:*` (vendor `wordpressplugin` or `wordpresstheme`, product the slug
  as written, never normalised, so "bit-form" and "bitform" are two products). The slug is, in order: `packageName` with a
  `collectionURL` of wordpress.org/plugins or /themes (the kind is an explicit reference's when one names the same folder under another
  kind: Patchstack writes /plugins for themes); for a one-entry record of a WordPress CNA, the one folder its references name in an address
  that states the kind (`wpcomponents.RefSlugs`). Every slug comes from the public CVE record itself (its own fields and its references); none is fetched from or copied out of a WordPress CNA's own database, and a name is never given a folder from other records. A one-entry record whose references name another folder, a marketplace's item
  (themeforest, codecanyon, envato) and an entry the record gives no folder for give no slug: the entry keeps its words and its unread
  changes. `kevSlugView` (read by `KevAffected` and `RangesFromCVEOrg`) gives an exploited CVE its folder rows whatever the list's own
  words for the product are, as the CVE record's partial list (`VendorList` false; only "affected" beside NVD's rows); `CatalogueProducts`
  leaves the two vendors out. `TestWPSlug_*`, `TestKevAffected_AFolderRowReachesTheListedCVEWhateverTheListCallsTheProduct`. `TestParseCVERecord_RangeChanges`, `TestParseCVERecord_RangeChangesBounded`,
  `TestCVE5Matrix_ReaderAndMatcher` (cmd/vedette).
  One kind of vendor row may say "affected": a CNA's `vendor:semver` range for one release line (start and end both plain numbers, same
  major.minor, no model limit) of a product with no version scheme and no vendor findings compares itself (`Range.OpensOnly`). `matchRows` hands it
  to the match as an affected-only row that names no fix and says nothing of unlisted versions (`VendorBranch`): it never makes a record's list
  complete and never states a version outside it unaffected; findings compares it with a version written as plain numbers only
  (`VersionRange.VendorBranch`, `Contains`: anything else is Unknown). It is set aside where a range's start reads as the start of a line nobody
  lists (`unlistedLine`), so it never turns an unlisted line into "not affected". The match reads a device at or past the range's end on the range's
  own train (the leading numbers its start and end share, not a fixed major.minor; `onBranchTrain`) as carrying the fix (`fixTrainReadings`:
  not affected, no question), but the row is no statement of the vendor the closing gate reads (it names no proof), so an open finding the range
  opened is held (`held`, cause `no_proof`: "nothing states this version is not affected") for a person to confirm; nothing here closes it. The rows reach
  only CVEs read through the catalogue entry, not the exploited lists' record view (`kevRecordView` reads generic rows only), so no
  exploited-list path is touched. `TestOpensOnly_Guards`, `TestMatchRows_VendorBranchOnlyOpens`, findings `TestVendorBranch_*`.
  A record is read as CVE JSON 5 states a version's status (cve-schema `versions.md`), for every CNA, before the rules above
  (`cverecord_statements.go`, reader `ranges-20`). An entry whose unlisted versions are affected (`defaultStatus: affected`) and that
  states ranges unaffected ("0" lessThan "6.19", "6.19.4" lessThanOrEqual "6.19.*", "7.0" lessThanOrEqual "*", Jenkins's "2.568.3"
  lessThan "2.568.*") is read as the same statement written the other way (`complementEntry`): its affected versions are the stretches
  between the unaffected ranges, each from the end of one (or from the first version) to the start of the next, excluded (where the
  flaw stops on the way up: the stretch's fix), with `defaultStatus` unaffected, beside the unaffected ranges themselves. A version named
  affected alone ("2.6.12", "7.1": where the flaw came in or came back) lies inside a stretch, so the kernel's "2.6.12" affected, "6.9"
  lessThan "7.1" unaffected, "7.1" affected is affected from 2.6.12 to 6.9 and again from 7.1, never from version 0 up to a later fix. A
  wildcard of a line ("6.19.*", lessThan or lessThanOrEqual alike: the schema's arbitrarily large number at the star) ends the range
  before the next line ("6.20"); an end that meets that line's first release candidate ("7.3.*" then "7.4-rc1") touches it, and any other
  pre-release of it ("7.4-rc3", "7.4-beta1": earlier ones may lie between) leaves the bounds unordered. An entry of the maker's own record without a defaultStatus that lists
  nothing but such ranges, the last without an end ("115.47" to "115.*", "153.9" to "153.*", "162" to "*": Mozilla's records since 2025), is read the same
  way: it names the releases the product is fixed from, up to every later one, and what comes before them is what the record is about (reader `ranges-29`,
  `TestParseCVERecord_OnlyTheFixedReleases`). The
  entry stays as written (`exceptRows`, as before) when a version does not read so: an unaffected version alone (a vendor's fixed
  release by habit: `fixesAlone` and `closeRows` read it as one), an included end that names one version (the stretch after it would start after a version), a status change, a
  version of another status, an affected version inside an unaffected range, or bounds that do not order (`cmpLead`). The trust rules
  hold as for any entry: a third party's stretches only say "affected", its unaffected ranges are read as nothing (`trustRow`,
  `StatementScheme`, `Range.UnaffectedRow`). An affected range of the entry that ends where it starts ("148.0.7778.216" lessThan
  "148.0.7778.216") names no version by the schema's letter; Chrome's CNA means the versions before it ("prior to" in its description),
  Elastic and Microsoft that one release (Kibana's "9.2.0" lessThan "9.2.0" beside its ranges, which NVD reads as exactly 9.2.0;
  "Azure CycleCloud 8.9.2"). It is read as the versions before it (`degenerateRead`) only where nothing in the record says otherwise:
  every affected version of the entry is written so; the entry states no `defaultStatus` (a CNA that says what its unlisted versions
  are writes the form for that release: read as the versions before X, Elastic's single "9.2.0" lessThan "9.2.0" with `defaultStatus`
  unaffected would prove 9.2.0 itself not affected, X past the end of a partial list being its fix; Chrome's CNA writes none, so a
  described row never makes a complete list); the product has no version scheme (its scheme reads the form itself: Synology's "7.2.1"
  lessThan "7.2.1" is that line not affected); for one item, no other entry of the container states a version or range written
  otherwise and the product's name names no release (`rangesBeside`, `namesRelease`); several items are one fixed release per train,
  each before its own, in the order written (`trainEnds`, Tanium's "5.29.251", "5.37.156"; two items newest first or a list in no order
  stay unread). The systems the description names right after the product and before "prior to" ("Google Chrome on Android prior to
  …", `describedSystems`) become the entry's platforms when it names none, so its rows hold only there (`recordSystems`, the CPE's
  target_sw); where no system follows the name, the component named right before it says which builds have it (`componentSystems`:
  "WebView" is Android's, "Linux Toolkit Theming" and "Ozone" the Linux builds', "Chrome for iOS" iOS's, "Mobile" Android's and iOS's).
  A system outside the vocabulary ("on ChromeOS", a component of ChromeOS) leaves the entry unread. Such rows are `DescribedNotation`
  (`Range.Described`, lost or not): beside NVD's rows of the CVE they are set aside, with the product's other generic rows of that
  container marked lost and its generic stated ranges dropped, so NVD's analysis decides (`describedAside`, in `matchRows`,
  `MatchReads` and the exploited-list view): Node.js's "24.12.0" lessThan "24.12.0" never calls 22.x affected where NVD reads [24.0.0,
  24.12.0). Beside an affected version written otherwise in the entry the item is passed over and the entry has left out an affected
  statement: its product is lost, so its list proves nothing (Kibana's 9.2.0, `TestParseCVERecord_DescribedAndPassedOver`). Otherwise
  the entry stays as written (no rows, as before). An entry that states only
  unaffected ranges and does not read as above drops no affected statement: it makes its product's list not complete, never the product lost (`onlyUnaffected`);
  an unaffected version alone is the vendor's fixed release, so an entry with one is not of that kind. A product without a version
  scheme that is lost (an entry of it, or of a product the reader cannot tell in the same container, could not be read: "2.x", words,
  a status change inside a range) keeps none of its ranges stated unaffected for the generic comparison (`statedOfLost`): nothing would
  show that the statement left out calls a version inside one affected; a scheme's product keeps them beside its unread row. A
  record's versionType that names one of the reader's own marks ("record-lost") is no type. An entry naming a Windows release in Microsoft's words ("Windows 11 Version 26H2", "Windows Server 2025
  (Server Core installation)") is that release's NVD product (o:microsoft:windows_11_26h2, `windowsRelease` through core/winrel, the
  learned releases too), read by the generic comparison and findings' Windows rules although Microsoft is one of `recordSkipVendors`
  (`windowsReleaseRow`), and an exploited-list entry of Microsoft's Windows reads the record's rows of every Windows release
  (`KEVRecordRows`). An exploited CVE that NVD has no rows for reads the record's rows of its list entry's product although the record files
  it under another vendor or spelling (`asListed`: one product name whoever each calls the maker, a maker's longer or shorter name, "&" for
  "and"; where none has the entry's name and one of the two gives the product by its maker's name alone, the maker's rows,
  `productid.ListedName.SameProduct`, `MakersOwn`): one CVE is about one flaw, and unread rows made every version of the product, a fixed
  one too, an exploited finding no version could close. A plugin, a component and an edition stay other products
  (`TestKevAffected_ARecordNamesTheListedProductUnderAnotherVendor`). An entry that names a package of a collection in place of a vendor and product ("collectionURL":
  "https://github.com/util-linux/util-linux", "packageName": "util-linux") is the package's project when the collection is its own
  source repository (`sourceRepository`: a code host's owner/repository, github.com, gitlab.com, a GitLab of its own, bitbucket.org,
  codeberg.org, or a git repository's address ending in the name and ".git"): the catalogue's product of that source package name, by
  its NVD CPE (`packageIdentity`); a package of a distribution's or an ecosystem's collection ("https://hackage.haskell.org/package/zlib",
  whose names are the ecosystem's own) names no product the reader can tell, as before.
  The exploited-list view names a product the catalogue knows as the catalogue's view does (`MatchName`), so a line named only by NVD's
  CPE ("cpe:2.3:a:apache:http_server:2.4.62", a scanned service) reads the vendor's record as its own product's
  (`TestCVE5Golden_ExploitedListRowsReachALineNamedByItsCPE`). `TestCVE5Matrix_ReaderAndMatcher`, `TestCVE5Golden_RealRecords`,
  `TestCVE5Golden_TheVendorsUnaffectedRangeClosesAWrongFinding`, `TestCVE5Gate_TheVendorsStatedRangeCloses` (cmd/vedette),
  `TestParseCVERecord_Ranges`, `TestParseCVERecord_VendorRows`, `TestComplementEntry_Refuses`, `TestMergeUnaffected_OnlyTheFirstReleaseCandidate`,
  `TestDegenerateRead`, `TestDescribedSystems`, `TestDescribedAside`, `TestParseCVERecord_ASchemeKeepsXLessThanX`, `TestOnlyUnaffected`, `TestPackageIdentity_SourceRepositoryOnly`,
  `TestParseCVERecord_StatedRangesOfALostProduct`.
  Every product's record keeps the ranges its entries state unaffected as rows of their own (`unaffectedRows`), which no reader of
  affected ranges reads: for a product with a version scheme the scheme reads them (`StatementScheme`), for any other the generic
  comparison as the vendor's stated ranges (`Range.UnaffectedRow`, `MatchRead.Unaffected`, findings `Vuln.StatedUnaffected`), each only
  from the vendor's own CNA (`Range.VendorCNA` as `trustRow` reads it): a third party's states what it looked at. An entry whose
  unlisted versions are unaffected and that states no version of another status and names no release (`listsRelease`; Palo Alto's "Cloud NGFW", "All" unaffected; an entry that lists only single releases as unaffected names the fixed ones, and nothing is claimed of the product) keeps one
  such row of every version (from "0": no version of the product is affected).
  For a product with a version scheme, a record also keeps two kinds of rows that can only support "not affected", never "affected",
  and that no reader of affected ranges reads (`RangeScheme` refuses them; `StatementScheme` reads them): a range the vendor states
  unaffected ("0 before 24.4R1": version_type `vendor:unaffected`, `unaffectedRows`; a start written as words that name no release,
  "all version prior to" lessThan "23.4R1", is no start, as "0": `TestUnaffectedRows_ProseStartIsTheFirstRelease`), which holds for every device: kept only beside
  the product's affected rows, never when an entry of the product is kept in no form, and from an entry limited to some models only
  when every entry of the product names the same models (`TestParseCVERecord_UnaffectedOnlyBesideEveryEntry`); and the rows of
  an entry limited to some models (Juniper's "EX4000-48T", "EX Series"), stored with the models in `platforms` (`Range.ModelLimited`;
  at most 64 names of 100 bytes, else the entry is kept in no form). Such a row's `defaultStatus: unaffected` counts only from
  the vendor's own CNA (`ownCNA`); a third party lists the hardware it tested, so its rows are read `unknown` (`trustRow`): only the vendor's word says
  the product is affected on the named hardware alone (findings `otherHardware`). The brief does not list unaffected rows as affected versions.
  `TestParseCVERecord_VendorUnaffectedAndModelRows`, `TestStoreCVERecord_ModelsKept`, `TestParseCVERecord_ModelRowsKeepTheDefaultOnlyFromTheVendor`.
  A record's open-ended row ("from 1.25.0, every later version") of a product whose bounded rows above its start name fixed
  releases is read as ending where the lowest of those rows starts (`CutCatchAll`, when the match set and the exploited-list view
  read the rows; the stored rows are as the record states them): the vendor's evaluated trains keep their own fixes, versions below
  them stay affected with no fix named, and the cut row's default status is unknown (a version above the cut that no row
  names is a question, never proved unaffected). F5's NGINX records list each train with its fix next to such a row for the trains it no
  longer evaluates; read literally, no release would ever fix the flaw. `TestCount_RecordFixesCalledAffectedByACatchAllRow`.
  VMware's records that state ESXi's versions in words ("8.0 prior to ESXi80a-20842819", "7.0 before ESXi70U1c-17325551") give one
  row per clause from the line's start to the fixed build (`esxiTextRows`, version_type `vendor:record-text`); a line any clause states
  in another form (a patch bulletin with no build, "fix pending") gets no such row, and words inside ESXi's list that are no clause
  give none at all. When read (`SchemeRangesOf`), an update of the line that began after every stated fix (its first build in
  `esxi-builds.json` later than each fix, its update number higher) gets the row "line before its first release": not affected. A
  line on which a generic row (NVD's, CISA's) states a release affected that these rows call not affected, or states one that cannot
  be placed, keeps none of them: the affected side wins. NVD's exact `esxi:8.0:-` (GA) entry alone never says a later update is not
  affected.
- **INV-37** Every CVE the catalogue keeps for a reason every box shares (a public list or signal names it, or it was published within
  365 days) gets its CVE record once the whole list is read, also when it entered the catalogue after the files that would have brought
  it: the records still missing are asked by ID, the exploited lists' first and then the newest, within 460 asks by ID a pull in all
  (one hourly pull of a box whose indexes named about 29,000 older CVEs after its first read reads about 450 of them). A record the
  source does not have is remembered and not asked again at the next pulls. A CVE only a custom list, a box-built signal or a finding
  keeps is never asked by ID. When a CVE only a custom list or a box-built signal keeps has no record (and none is published inside the
  window), the whole list is read again early instead (`recordsOwn`): only once the last whole-list read is finished and its archive is
  older than the one it would read, at most once per 24 hours (the start time is kept in `feeds_nvd_cursor`, row `cve_record_own`, so a
  restart does not reset it), through the same download, rate and fetch log as any whole-list read; that read stamps the CVEs the list
  does not hold, so they start no second one.
- **INV-68** Every bump of `recordReader` makes each box read every stored CVE record again once, with the new reader; a change of the
  catalogue's products with a version scheme needs one as a change of the reader does (`TestRecordReader_ChangesWithTheNamesItReads`). This is
  intended and must stay whole: ranges an older reader stored can miss or misplace affected versions, and which stored records a new
  rule changes cannot be told in advance, so skipping the re-read, narrowing it to "changed" products or to the records a new rule
  seems to touch leaves old wrong ranges in place. Only a way that provably re-derives every stored record may replace it. It reads
  the copies the box keeps (INV-42: no download unless a record has no usable copy, then the whole list is read again): about
  130,000 records, under 2 minutes on 2 CPU threads, split across pulls
  (`recordReparseReserve`, it goes on where it stopped). What must be whole is the reading, not the writing: a record that comes out as
  it is stored is not written (`updateRecordSQL`, `replaceRecordRanges`, `replaceRecordRefs`), so only the CVEs the new reader reads
  otherwise count as changed and are matched again (93 of 127,300 on a box three revisions behind), and what matches and pages keep
  of the others stays (`TestCVERecords_AReReadChangesOnlyWhatTheNewReaderReadsOtherwise`). Each step holds the database writer only for its own rows, well under the
  second past which a hold is logged: which records the box keeps is read for the step's CVEs only and before the write
  (`recordKeepIn`, `TestRecordKeepIn_IsTheWholeKeepOfTheBatch`), and Apple's claims are read again for the CVEs written only
  (`applyAppleClaims`); both were read for the whole catalogue inside every step (about 0.9 s of a 500-record step on a 2-thread
  copy, 0.1 s after, the whole re-read about three times faster). Matching does not wait for it (findings matches with the rows stored so far,
  and each record re-read names its changed CVEs to findings), and neither does the first-load wait (`DataLoadState` reads only
  whether each source ended a pull; a pull that re-reads ends as a success). Whether the re-read is whole is judged record by record,
  by the reader each stored copy was last read with (`feeds_cve_copy.reader`), never by the cursor alone: a whole-list read that is
  not a re-read of every record keeps the records read after its archive's midnight as they are, so when one of them is an older
  reader's it is read again from its copy at the end of that read (in the same pull; when the budget stops it, the cursor carries
  `recordCopiesMark` and the records are owed a pull at the next check), and a pull whose cursor is done and carries the current
  reader re-reads any copy still left at another one (`recordsLeft`). Such a re-read, started by the current reader itself, reads
  the copies left only and never falls back to the whole list: a record whose rows have no copy and that the list cannot give again
  (read after its midnight, not in it) would otherwise start the whole list at every pull. The whole-list fallback stays for a cursor
  of another reader. A copy the re-read read is stamped with the current reader whether or not its record was written
  (`settleCopies`), so none is left to start another (`TestCVERecords_AWholeReadReadsTheNewerRecordsOfAnOlderReaderAgain`,
  `TestCVERecords_ACopiesOnlyReReadNeverReadsTheWholeList`).
- **INV-42** A new revision of the record reader (`recordReader`) costs no download when the box keeps the copies of its records:
  every record writeRecords stores keeps its exact bytes in `feeds_cve_copy` (zlib with the fixed dictionary `cverecord_copy.dict`;
  141,000 records of 2026 are about 152 MB), and after a reader change `recordsReparse` reads each copy again with the same
  `ParseCVERecord` (its size cap and checks; a copy inflates to at most `RecordMaxBytes`), writing what reading the same record from the
  whole list writes (`TestCVERecords_ReparseWritesWhatTheArchiveWrites`), each record keeping its read time, so the change log goes on
  from where the data was. The fetch log counts 0 bytes and says "Re-read N stored CVE records with the new reader, no download". A
  re-read that stops (the pull's budget, a restart) goes on with the copies not read yet (`TestCVERecords_ReparseGoesOnWhereItStopped`).
  Only a record without the copy its rows came from (stored by a release that kept none, or a damaged copy) makes the box read the
  whole list again as before (`TestCVERecords_ReaderChangeWithoutCopiesReadsTheWholeList`); that read keeps the copies.
- **INV-66** A read of the CVE Program's whole list never loses a pull to its budget. The archive downloads over as many pulls as it
  needs (the download leaves `recordReadReserve`, 4 minutes, for the read); the read of the downloaded file (`readArchive`, about 5
  minutes on 2 CPU cores for about 130,000 records (134,497 measured), about 9 on a 2-CPU VM under load) stops `recordReadMargin`, 1 minute, before the pull's
  deadline, writes what it read, keeps the archive entry it reached (`feeds_nvd_cursor` row `cve_record_read`: the file, the reader and
  the size it was read with) and ends the pull as a success that "goes on from there at the next check"; the next pull skips the
  entries before it unread and goes on, except the entries of CVEs the catalogue took in since without a record yet, which it reads
  again so the end of the read does not stamp them not in the list (`TestCVERecords_AResumedReadReadsACVEKeptSinceItsEntryWasRead`); a
  read that ends forgets the place, and a place kept for another file, feed address, reader or size is not used (`recordReadKey`;
  another file and another feed address: `TestCVERecords_ReadOfTheWholeListGoesOnWhereItStopped`). A part that meets its budget
  while it reads such late entries again keeps the place where it was. The place is also kept every 30 seconds, so a restart goes on from
  there. The count of stored records that closes a pull runs on 30 seconds of its own when the budget ran out in the pull's last
  write, so a pull that stored records is never reported failed by the count alone (`recordCountAfter`,
  `TestRecordCountAfter_ABudgetThatRanOutStillCounts`).
- **INV-67** A third party's version is written in the record's own CNA spelling when the CNA writes the same version with other letter
  case (`cnaSpelling`, reader `ranges-26`): CISA's container lower-cases Juniper's "21.2R3-S8"; one release then reads one way and
  makes one fix step on a device. A version the CNA does not write, or writes in two spellings, stays as the third party wrote it
  (`TestParseCVERecord_ThirdPartyVersionsTakeTheCNASpelling`). Letter case never makes another release anywhere a version is read:
  the generic comparison of record bounds (`cmpVersions`) takes "20.4R3-S10" and "20.4r3-s10" as one, a product's version scheme names a
  release in its vendor's spelling whoever wrote it (`versionscheme` Junos labels: "20.4R3-S10", `TestJunos_OneSpellingPerRelease`), and
  findings' comparator and fix groups fold case for every kind of fix (findings `SameVersion`, `FixKey`); only the package comparators
  themselves (`debver`, `rpmver`, `apkver`) stay exact when they order two releases of one distribution, and no stored pair of those
  differs only by case (0 on both measured box copies).
  A CNA that names its product by the words of one of the product's own NVD CPE names ("Juniper Networks" "Junos" for
  o:juniper:junos, "Oracle" "VM VirtualBox") names that catalogue product, for every maker (`core/productid` `ByRangeName`, after every
  name an entry states), so its versions are read in the product's scheme instead of being left out as an unread row, and the
  third party's copy of them takes its spelling (reader `ranges-27`); `MatchName` reads such a record row as that very CPE name, also
  for a stated record name that is one of the product's CPE names (Azul's "Zulu" reads as azul:zulu, no longer oracle:jre, the
  product's first CPE): a device resolved to the catalogue product carries every one of its CPE names, so it matches either way, and
  software known only by another of the product's CPE names may lose that record's rows, which name another build
  (`TestParseCVERecord_ACPENameInWordsIsTheProduct`, productid `TestByRangeName_CPENamesInWords`, `TestCPEWordsNameOneProduct`).
- **INV-40** Vendor statements per release line come from line sources declared in `content/catalog/line-sources.json` (the feed, its
  catalogue products, what a listed row states (`semver_range`, `last_affected`) and what a line it does not list means:
  `unaffected_if_supported`, `unaffected_if_assessed` or `unknown`; the builds whose releases it numbers and the builds it speaks for at
  all (`only_builds`); how a CSAF document names the product), never from per-product code. The Node.js security working group's index (`nodejs-security-wg`) is read into `feeds_line_cve` (the source
  speaks about the CVE for the product, with the day of its statement and the advisory link) and `feeds_line_status` (one row per
  release line its vulnerable range names: from the start it gives, up to the release its patched range gives for that line; limited to
  the platforms the entry names). An entry whose ranges do not read, name one line twice or disagree is dropped whole and counted, never
  stored in part; a CVE several entries list is read from all of them, and dropped whole when one of them is not read or two state
  one line differently. Every statement is stored, whether or not the catalogue holds its CVE, so a CVE that enters it later finds its
  statement; the match reads and the Feeds page counts only the catalogue's (`TestLineStatements_KeptForACVETheCatalogueGainsLater`), and a statement that did not change keeps
  its day, so an unchanged index changes nothing for findings. endoflife.date (`endoflife-date`) fills `feeds_line_support` (release day,
  end of security support, latest release) of the products the file names, and is never a CVE verdict on its own. From the same file
  (no request of its own) it fills `feeds_release_line`: for every product the file names by a CPE of an application or an operating
  system (2.3 name or 2.2 URI), under that CPE's vendor and product, each release line with a name and a release day, and `eol`, the day
  nobody maintains it any more (only when the source says it is not maintained: the later of its end of life and end of extended
  support; a box that stored its lines before the column asks one pull at start, and one of each line source that is on, whose older rows were kept for the catalogue's CVEs only: `TestReleaseLinesPull_StoredWithoutEndsAsksOneRead`); a CPE two
  products name (a core and its community package, a product and its fork: numbered differently) is ambiguous and gives none. Replaced
  whole with the support by each successful pull, which writes only the rows that differ (`TestApplyReleaseLines_SameResultAsReplacingEveryRow`, `TestApplySupport_SameResultAsReplacingEveryRow`), kept while the feed is off. `ReleaseLines` gives findings the lines of the products
  asked for while the feed is on (matched by normalised names, `productid.NormKey`, so what a product gets never depends on its spelling
  or on the other products asked with it, `TestWithReleases_LinesDoNotDependOnTheBatch`; a product no line dates takes those of its
  sibling name of the same CPE vendor in the catalogue or of the product it ships on, `release_lines_of`: `productid.ReleaseSiblings`,
  `TestWithReleases_SiblingNamesShareReleaseLines`), and `FixBounds`, per CVE and product, every fix its sources state and the latest update time of those
  sources (each row counts with its own source's: NVD's `modified`, or the record's `record_at`, the time the box's copy of the record
  was current; a fix NVD's change history dates is dated by that day when it is earlier, INV-43), an upper bound of when the last fix
  read was stated. A product has no bound when any of its rows (every source and
  notation, and every CNA or ADP row whose words or CPE share its vendor or product name, however spelled) states no fix, is not
  read by the generic comparison (vendor notation, lost, a scheme product, model-limited, an entry whose unlisted versions are
  affected), comes from a source other than NVD or the product's own CNA (an ADP, a third-party CNA), or has no time (no `modified`,
  no `record_at`, a record waiting for its next read). An NVD record without a last modification is rejected at the parse. The two are
  the facts of findings' release line first released after the fix (`TestReleaseLinesPull`, `TestParseEOL_ReleaseLinesOfProductsNamedByCPE`,
  `TestFixBounds_LatestSourceOfAnyFixRead`, `TestFixBounds_NoBoundWhenARowIsUnsure`). `ProductEnds` gives, per CVE and product, every
  upper bound any row of any origin states, and whether some row has none or cannot be read (`TestProductEnds_EveryOriginCounts`): an
  exact version with an update and a bound in the vendor's notation that names a release and says no more are ends of that release, and
  a record row about another product of the maker the entry names by CPE does not count (`TestProductEndsOf_WhatARowSaysOfTheProduct`). `LineData` gives findings the
  rows, covers and support of the sources that are on; a cover is `Stale` when its source's last good pull is five days old (`freshAge`: a day past the
  interval of a source pulled less often).
  Oracle's CSAF feed (`oracle-cpu-csaf`, every 6 hours) is its RSS and each document it lists, asked of the feed's own host with the
  validators the document last gave (a 304 is not read again while the box runs): of the catalogue's products (a CPE line-sources.json
  names, else the product tree branch it names; another edition such as the Performance Pack is not the product) one row per release
  line with the newest affected release, read through the product's `version_map` (`8u491` = `1.8.0_491`, a patch build kept: `8u511b33` = `1.8.0_511-b33`); a line the document assessed
  (has a release of) and does not list is a convention row (`explicit` 0, `unaffected`), a line whose every release it lists not affected
  an explicit `unaffected` row. A statement is dated by its document's first release. A CVE that names a release Vedette cannot read, a
  status it does not read, or a release not affected at or below an affected one on the same line (in one document or across several) is
  dropped whole; several documents on a CVE are combined (the newest affected release of a line wins). When a document of the feed
  cannot be read, no convention row is written until it can. A CVE whose Java SE description names only components on which Oracle
  speaks for its own build alone (line-sources.json `own_components`: installer, Java plugin, JavaFX) has its rows stated for those
  builds only (`feeds_line_cve.only_builds`, `LineCover.OnlyBuilds`), and keeps those components, every document's together, as
  `own_components` spells them (`feeds_line_cve.components`, a JSON array, beside `only_builds`, and for a source listing parts,
  INV-72, as its statement itself; part of the statement's signature, so a change of parts re-matches the CVE); one of any other component, or none named, is stated for every build with no components.
  `LineData` gives findings, for such a statement only (one with `only_builds` and components: never a statement limited to builds that
  names no parts, as every statement of the OpenJDK advisories is), how a sentence names its parts and the builds known to ship none of
  them (`LineCover.Parts`, `AbsentFrom`), from line-sources.json `csaf.parts` (per component its name, as Oracle's own where it is,
  "Oracle's installer"; the builds that do not ship it, each a build the catalogue names and none Oracle numbers, with the release line it
  holds from, "11" for Corretto and JavaFX, and the page that states it): a build every component names, from the highest line any of
  them holds from, with every page. Stored components that do not read (not a JSON array of names, empty, longer than 2 KiB) or name a
  part no build is known to lack give none, so the statement tells another build nothing, as before; a file whose parts name an unknown
  component or build, Oracle's own build, a build twice, a line that is not numbers or no https page is not read at all.
  `TestParseNodeLines_Count`, `TestParseNodeLines_FailsClosed`, `TestParseEOL_Count`, `TestLineSourcesPull`, `TestOracleLines_Count`,
  `TestOracleLines_FailsClosed`, `TestOracleLinesPull`, `TestOracleLines_OwnBuildParts`, `TestLineData_BuildsThatDoNotShipTheParts`,
  `TestLineSources_PartsFailClosed`.
  Each source has a rank in findings' source precedence (line-sources.json `rank`: `vendor`, the default, or `reviewed_database`),
  given with its covers (`LineCover.Rank`, `LineCover.Listed`). The reviewed Go databases (`osv-go`, on by default, every 24 hours, rank
  `reviewed_database`, listed `osv_ranges`, absent `unknown`) are OSV.dev's Go all.zip (`lines_osv.go`), fetched only while a device
  runs (yes or maybe) a product line-sources.json reads a module for (`osvNeeds`; an inventory that is off or cannot be read counts as
  yes; otherwise nothing is fetched, the rows stay and the Feeds page and the readiness panel say it is not needed): whether it is
  fetched follows the devices, what is fetched never does (the whole archive, the same for every box). One GET, read whole under its
  own `zipLimits` (64 MiB, 60,000 files, 1 MiB a file, 400 MiB unpacked; a cut, damaged or oversized archive, or one with no GHSA or GO
  file, fails the pull and keeps what is stored); after a good pull of the same address and modules it is conditional (the archive's
  `ETag`/`Last-Modified`) and a 304 applies the statements read then again (`osvMemory`, in memory: a CVE that entered the catalogue
  since is stored; after a restart, another address or other modules, the archive is read whole again). Only GitHub's reviewed
  advisories (`database_specific.github_reviewed` true) and the Go database's REVIEWED entries count; a withdrawn record, a
  malicious-package record (MAL, never read) and one with no CVE alias state nothing. Each catalogue product names one module
  (line-sources.json `osv`: "Go:<module path>"); a package under the module's path ("<module>/modules/caddyhttp", never another
  major's "<module>/v3") is the module. Every SEMVER range of the module is one `feeds_line_status` row (`line` is the range's first
  release, "0" from the first release; `introduced`, `fixed` or `last_affected`), in releases: without "v" or "+incompatible",
  "introduced 0" of a `/vN` module that major's first release ("2.0.0"), a pre-release bound the release it precedes ("fixed
  2.5.0-beta.1" is a fix in 2.5.0; a range of pre-releases only is left out). The ranges of one record (the module's own and its
  packages') are merged into their union. Records that state the module's ranges of a CVE alike give explicit rows (`explicit` 1);
  records that disagree (GitHub and Go) give the union of their ranges as affected-only rows (`explicit` 0: inside is affected,
  outside nothing is proved). A record whose ranges of the module do not read (another range type, an event Vedette does not read, a
  last affected pre-release, a bound of another major than the path's, a range that ends before it starts), or that does not decode
  (its CVEs read from its aliases, else from its text), drops those CVEs for the product, counted as rejected. The statement links
  GitHub's advisory page of its first GHSA record, else the Go database's page, and is dated by its earliest record's publication.
  A distribution's own build is read by it only where findings reads the package as its upstream release (Alpine's package of a CVE
  its data names no fix of, findings M-13), and its proof then speaks for the upstream build only: the closing gate holds such a
  package (`origin_other_build`), as it holds NVD's word on it. `TestParseOSVGo_Caddy`,
  `TestParseOSVGo_ReviewedAndWhole`, `TestOSVUnion`, `TestParseOSVGo_ArchiveFailsClosed`, `TestOSVGoPull`.
  Microsoft's .NET release metadata (`dotnet-releases`, on by default, every 24 hours, rank `vendor`, listed `fixed_release`, absent
  `unknown`, `convention_needs_ranges`; `lines_dotnet.go`) is `releases-index.json` and, one after another, the `releases.json` it names
  for each channel whose end of support (or latest release) is less than three years old, whatever the devices run. Every channel of
  the index must be a release channel ("8.0") whose file is on the index's own scheme, host and path, at most eight are read, and every
  file must read (each plain release of the channel with its day and the runtime and ASP.NET Core runtime versions of the channel;
  previews and release candidates are skipped), or the pull fails and keeps what is stored: a CVE's first listing read from part of the
  channels would be dated wrong. For `dotnet` (the runtime's version) and `aspnet-core` (the ASP.NET Core runtime's), each channel that
  lists a CVE in a release is a row `fixed` from the highest version of its releases that list it (`explicit` 1; `fixed_release` is one
  way: below it nothing is stated, as a release's list also holds the SDK's CVEs); a channel read that never lists the CVE but has a
  release the day it was first listed (D) is a convention row (`unaffected`, `explicit` 0) when its support ends more than 30 days after
  D (9.0.23, 9.0's last release, did not list CVE-2026-118747, which affected 9.0) and no channel not read has a release on or after D.
  A statement is dated D and links the release notes of the first release that lists the CVE. `TestDotnetStatements_RealDays`,
  `TestDotnetParse_FailsClosed`, `TestDotnetPull`.
  The OpenJDK Vulnerability Group's advisories (`openjdk-advisories`, on by default, every 6 hours, rank `vendor`, listed
  `last_affected`, absent `unknown`; `lines_openjdk.go`) are never read from openjdk.org (its terms of use allow no automated access):
  the project's aggregator reads the pages a person saved (`cmd/vedette-feed aggregate --openjdk-dir`) into `openjdk.json`
  (`core/openjdkfacts`: per advisory its day and the newest affected release of each train it names, per CVE the trains it affects; a
  CVE several advisories list, a row that marks no train and a train only the sentence or only the matrix names are left out), which
  the release key signs (statement header `vedette openjdk facts v1`, the version, the SHA-256 of the file) and the feed repository's
  latest GitHub release carries. The box fetches the file and its `.minisig` only while a device runs (yes or maybe) a product the
  source speaks for (`osvNeeds`, `deviceLineFeeds`: otherwise nothing is fetched, the rows stay, the Feeds page and the readiness panel
  say it is not needed), each read whole under its cap (4 MiB, 4 KiB; GitHub's release download may redirect to its asset host), and
  reads the file only after `Deps.VerifyRelease` (the release keys pinned in the build) accepts the signature over its statement; a
  missing or other signature, a file that does not parse whole (`openjdkfacts.Parse`: unknown fields, caps, order, a CVE twice), or a
  version older than the one applied (`feeds_source.catalog_version`) fails the pull and keeps what is stored. A latest release without the file (404 or 410) before any version was applied is an ok pull with a note that the facts are not published yet (nothing stored, no fault on the Feeds page); after a version was applied it fails like any other fault. Each CVE is one
  statement dated by its advisory and linking it, limited to line-sources.json `only_builds` (the builds of OpenJDK's source a vendor
  numbers in a known way, not Oracle's own, which Oracle's CSAF speaks for, nor a build named for OpenJDK alone, whose numbering is
  not known), with one explicit row per train the advisory names: `affected` up to the train's
  release read through the product's `version_map` ("8u512" = 1.8.0_512), or `unaffected`; a train whose release the product's
  scheme does not read, or reads as another release line, gives no row (counted). `TestOpenJDKStatements`, `TestOpenJDKLinesPull`.
  A line source may be marked `raise_only` (line-sources.json, `LineCover.RaiseOnly`): its statements can open a finding but never close or downgrade one. Findings keeps its affected rows and the fix release they name, and reads every fixed, not affected, outside-the-ranges, absent-convention or unlisted-line verdict of it as deciding nothing (findings M-13). Default false; no shipped source sets it yet.
- **INV-63** Device makers' security bulletins (`vendor-bulletins`, on by default, every 6 hours, rank `vendor`, listed `semver_range`,
  absent `unknown`, `raise_only`, line rule `major.minor`; `lines_bulletins.go`) are never read from the makers' sites by a box: the
  project's feed tool reads MikroTik's security notices and RouterOS changelogs into `bulletins.json` (`core/bulletinfacts`: per fact a
  CVE, a catalogue product, the release that fixes it, the first affected release when the page names one, the page's day and
  address), which the release key signs (statement header `vedette bulletin facts v1`) and the feed repository's latest GitHub release
  carries. The box fetches it as it fetches the OpenJDK facts (`signedFacts`: only while a device runs a product the source is read
  for, RouterOS; file and `.minisig` under their caps; `Deps.VerifyRelease` over `bulletinfacts.Statement` before
  `bulletinfacts.Parse`; an older version refused; a 404 before any applied version is an ok pull noting the facts are not published
  yet). Per (product, CVE) one statement, linking the page of its newest fact and dated by it; per fact one explicit `affected` row on
  the release line of its fixed release (`Fixed` that release; `Introduced` its first affected release only when that reads as a
  release of the same line before the fix; of two fixes on one line the lower), the line cut by the source's rule where the product has
  no trains (line-sources.json `line`, the same cut findings reads by). A fact whose fixed release does not read as a release of the
  product in this build (`bulletinfacts.Release`) gives no row (counted). No row is ever `unaffected`, and a line no fact names gets no
  row: "7.25 includes the fix" does not say 7.24 ever shipped the flaw, and a raise-only row there would open a finding nothing can
  close, so other lines are left to the other sources. It is the first shipped `raise_only` source: its rows open findings and close
  none (findings M-13). `TestBulletinStatements`, `TestBulletinStatements_WhatIsLeftOut`, `TestBulletinLinesPull`.
- **INV-64** Device makers' advisories (`vendor-advisories`, on by default, every 6 hours, rank `vendor`, listed `ranges`, absent
  `unknown`, `raise_only`, `by_name`; `lines_advisories.go`) are never read from the makers' sites by a box: the project's feed tool
  reads makers' CSAF 2.0 documents (one reader for every provider: Siemens, Schneider Electric, ABB, SICK, Palo Alto Networks, Trend
  Micro, CISA's industrial and IT advisories) and bulletin pages that list affected products with their fix (HPE's, read from the pages
  its sitemap lists, robots.txt honoured, or saved by hand); a source on hold (advisory-sources.json `hold`) is read but not published
  into `advisories.json` (`core/advisoryfacts`: per fact a CVE, the product as the maker names it in `brand|product` form, the affected
  versions from `introduced` up to `fixed` or `last_affected`, the advisory's day and address), which the release key signs
  (statement header `vedette advisory facts v1`) and the feed repository's latest GitHub release carries. The box fetches it with
  `signedFacts` whatever its devices run (the products are makers' names only findings matches; same host as the other facts files;
  `Deps.VerifyRelease` over `advisoryfacts.Statement` before `advisoryfacts.Parse`; an older version refused; a 404 before any applied
  version is an ok pull noting the facts are not published yet). Per (product, CVE) one statement, linking the advisory of its newest
  fact and dated by it; per fact one explicit `affected` row keyed by its first affected release (`0` from the first release), of two
  from the same first release the wider kept. No row is ever `unaffected`.
  The source lists no catalogue products (line-sources.json `by_name`, only with listed `ranges`, `raise_only` and absent `unknown`):
  findings reads a statement for every software line it names (findings M-13). The file holds the facts of the kept CVEs: on the CISA
  KEV catalogue, or with a public proof of concept that passes the quality rule of the PoC-in-GitHub feed (`PoCInGitHubCVEs`, the same
  reading the box makes of the same index), or named by a page saved by hand. Its statements are stored whether or not the catalogue
  holds the CVE yet (`keepsCVEs`: the by-name sources; any other line source keeps only the catalogue's CVEs), the window keeps their
  CVEs (INV-34) and the NVD and CVE record pulls ask for them by ID, so a box with only the advisory's device gets the CVE's record on
  its next pulls; the catalogue's prune leaves such statements to their own pull. `TestAdvisoryStatements`, `TestAdvisoryLinesPull`,
  `TestLineSources_ByNameRanges`, `TestAdvisoryLines_KeepTheirCVEsLikeAnExploitedList`.
- **INV-65** A release of a project feed file (`openjdk-advisories`, `vendor-bulletins`, `vendor-advisories`: `projectFeeds`, built
  and signed every day by the feed repository's workflow) that a **scheduled** pull reads is held when it would take away the stored
  `affected` rows of an abnormal share of the CVEs of the box's open findings (`Deps.OpenCVEs`; `core/feedguard.Abnormal`: at least 3
  CVEs and 20% of those with a stored affected row, or 25 or more), counted with what the releases applied in the last 7 days took
  away (`feedguard.Ledger`, core_setting `feeds.release_guard`: per source the hash of the file and signature applied, so a new build that reads the same file differently is the same release, and those closes), or that
  has the version applied but other statements, whatever it closes: the pull fails with the reason (`feedguard.Notice`), the stored
  statements and `catalog_version` stay, and `Deps.Alert` sends one notice per release. An administrator's Fetch now (a pull with an
  actor) applies it; so does any release that adds or keeps rows. The signature of every facts file is checked with the release keys
  or the feed key (`release.VerifyFeedContent`, wired as `Deps.VerifyRelease`). `TestHeldRelease`,
  `TestHeldRelease_TheSameVersionWithOtherContent`, `TestHeldRelease_ClosesSplitAcrossDays`.
- **INV-43** NVD's change history dates the fixes NVD states (`nvd-fix-history`, `fixhistory.go`): NVD keeps modifying old records
  (references, scores, SSVC), so its last modification is no bound on when a fix of an old CVE was stated. The feed asks NVD's CVE
  Change History API 2.0 (`services.nvd.nist.gov/rest/json/cvehistory/2.0`, the same host, pause and busy handling as the NVD feeds:
  `nvdPage`, no key) for one CVE per request by its ID (`cveId`, `resultsPerPage`, `startIndex` only), at most 60 CVEs a pull, every
  hour, exploited ones first; only a CVE a public list or signal names or one published inside the window (`historyDue`: never one
  only the box's devices, findings or custom feeds make interesting), whose NVD rows state an excluded end for a product with release
  lines, and only when the history could let findings prove a release line today's bound does not (`historyHelps`; a CVE it finds
  nothing for is not counted again while its record times and the release lines stay the same, in memory). A CVE is asked again only
  when the fixes NVD's rows state changed since its read, a week after a read that failed, or a day after NVD did not answer for it
  (busy or failing after every try, a timeout, an error status): it is set aside (`retry_at`) and the pull stops, so one CVE never
  holds the others back; a refusal (403, or 429 after every try) stops the pull and sets nothing aside. From the history it keeps,
  per fix NVD's configurations state as an excluded end of a vulnerable match (vendor, product, fix), the time of the NVD change that
  introduced that value and that no later change took away (`fixIntroductions`; changes of one time read as one; a value a CNA's
  change introduced, an included end and a platform match date nothing) in `feeds_fix_history`, each CVE's rows replaced by its read.
  `FixBounds` dates a fix by that time only when it is earlier than its row's own source time, whichever trusted row states the same
  value, and only while the feed is on; every other rule of the bound stands (every row of the product read, the latest time over
  its fixes, no bound for an open, included-end, unread or third-party row). A history that is not the API's format, names another CVE,
  has a change without a time or a configuration that is not text, or whose pages end before its `totalResults` or change that total,
  is refused whole: the bound stays the record's time. Data risk: the rule trusts NVD's stated fix as before, with less slack. A wrong
  end NVD states and never corrects (a placeholder such as `< 3.11` for a fix in 3.11.4) is now dated by its first statement, not by
  NVD's latest modification, so the lines first released in between can be proved on it; a value NVD corrects is a new value dated at
  the correction. Public data the box pulls again: never exported. `TestFixHistory_BoundIsTheDayNVDFirstStatedTheFix`, `TestFixHistory_UnreadHistoryKeepsTheRecordTime`,
  `TestFixHistory_ACVENVDDoesNotAnswerIsSetAside`, `TestFixHistory_RefusalKeepsTheReadsSoFar`, `TestFixHistory_Pages`,
  `TestFixHistory_RequestsAreNVDPauseApart`, `TestFixIntroductions`, `TestMatchSet_FixBoundFromNVDHistory` (cmd/vedette).
- **INV-28** A CVSS score is stored per assessor and version and chosen only by `PickCVSS`, banded only by `Severity`.
- **BRIEF-1** `Store.Brief` is the one read model of a CVE (the CVE page, the finding page, the AI context, MCP). Its product name is
  the exploited list's, else the catalogue product most of its counted rows and the rows a product's version scheme reads from the
  same assessor name (`catalogueProduct`), else the first range product. A workaround text that only says none exists ("None", "No
  workarounds known.") is no workaround (`statedWorkaround`).
- **INV-36** An exploited-list entry is written with its `exploited` signal in the same transaction. The first pull of the CISA or
  VulnCheck list into an empty table emits one `feeds.sync.baseline`, not one `feeds.vuln.new_kev` per CVE. A custom feed emits no
  KEV events.

**Indicators**
- **INV-12** An indicator's verdict, score and category are computed on read from `feeds_ioc_source` by `Judge`: `block` for two
  independent sources or one block-class source (a CC0 list, or Spamhaus DROP: `Source.DropClass`), `alert` below that. An IP a
  list names is never widened to a network. Only a list that publishes networks (Spamhaus DROP) lists one: a network is stored as an
  indicator of type `ip` whose value is the canonical network (`192.0.2.0/24`), and `IOCLookup` of an address also reads every
  stored network that holds it (`networksAround`: the address's networks of IPv4 /8 to /31 or IPv6 /16 to /127, one indexed read),
  one sighting per feed. Private, reserved, documentation and local names or addresses
  never become indicators. An indicator no feed lists for 30 days is deleted.
- **INV-12b** An indicator's confidence (the search `score`, logs' hit `confidence`) is computed on read by `IOCConfidence` over
  the switched-on feeds that list it. A built-in indicator list carries no confidence per line, so `IOCLookup` rates its listing
  by what the list is (`Source.Weight`), whatever `feeds_ioc_source.confidence` holds: abuse.ch Feodo Tracker 0.95 (confirmed
  botnet command-and-control servers, `Source.C2`), Spamhaus DROP 0.9 (hijacked or criminal-controlled networks), ET Open
  compromised IPs 0.85, IPsum by the level its address names (`levels/N.txt`: 0.9 from level 3, the default, and for an address
  that names none; level 1 0.4, level 2 0.64), hagezi TIF 0.45 (a pooled domain list with known false positives that matches every
  subdomain: medium alone, high only with an independent feed beside it), the Tor exit list 0.2 (it says what an address is, not
  that it is bad). A custom feed's listing weighs what the feed said, or 0.5.
  Independent feeds add up (1 − ∏(1 − weight)) under `Judge`'s independence rules (an aggregate with one of its upstreams adds
  nothing, and the result is never below that aggregate's own weight; all aggregates count once); the Tor exit list counts only
  when nothing else lists the address, and aggregates that list a Tor exit relay count half. Two decimals. No stored row is
  rewritten: a listing stored before is rated the same way on its next lookup. Tests:
  `TestIOCConfidenceRatesEachFeedAndRisesWithIndependentFeeds`, `TestIOCConfidenceOfIPsumFollowsTheLevelOfItsAddress`,
  `TestIOCConfidenceOfHageziTIFAloneStaysBelowHigh`, `TestIOCEveryBuiltinListIsRated`, `TestSpamhausDROPAndAnAddressListAddUp`.
- **INV-12c** A listing by a list whose terms ask for credit with a time (`Source.CreditFetch`: Spamhaus DROP) is named, wherever it
  is shown (logs' hit and incident, Feeds → Look up, the AI), by `CreditName`: "Spamhaus DROP, (c) The Spamhaus Project (list fetched 26 Nov 2026, 14:00 +07)", written by `orgtime.StampZone` in the organization's zone with the zone named,
  the time of the feed's last good pull (`feeds_source.last_success`, `IOCSighting.FetchedAt`). The credit is never stored: logs
  stores the plain name on a hit and shows the credit from `IOCCredits` when it reads or announces the hit, so one feed is one name
  across the days of a row. Every other listing is named by its feed's name.

**Other modules**
- **INV-10** Feeds works without inventory: `you_have` is `null`, `matched_assets` empty, nothing fails.
- **INV-11** `you_have` is `yes` for a device with a firm product match, `maybe` for a vendor-only match of a "multiple products"
  entry, else `no`. On the CVE page, a device the findings platform rule proves unaffected is counted in `not_affected`, and so is a
  device matched by vendor only (`maybe`) one of whose versioned lines the matcher compared with the ranges the CVE's entry states for
  that line's own product and found outside every one, or that a person said runs on another system than the rows name (a line ruled
  out only because the rows name other products is no such proof), with
  neither a finding nor a question of the CVE (`FindingsWord`, findings `CVEWords`, `DecidesClear`); such a device with an open finding is `yes`, one with a question stays
  `maybe`, one not checked stays `maybe` (`TestCVEPage_AVendorMatchReadsTheFindingsWord`).
- **INV-14** "I have this" (`answer=have`) creates exactly one manually declared device through `feeds.Inventory.AddManualDevice`,
  inside feeds' own transaction; findings matches that product on that device from `have_since` (`Store.HaveSince`).
- **INV-33** On a device merge or delete (`core/lifecycle`), a "have" answer moves to the device that stays, or keeps no device.
- **INV-71** Pulls go through the box's proxy when an administrator set one (`core/outproxy`, core INV-65): a feed's own address and
  the hosts it may redirect to are `Typed` (a private one is reached directly, under INV-17's guard); with none set the client is the
  one INV-17 describes. A box that cannot reach the Internet says so once: when sources on two unrelated sites could not connect at
  their latest pull and nothing has been pulled since, `Readiness.Internet` names since when, one cause (the proxy's own problem, no
  name lookup, or no answer) and the sources that wait, the system log reports one problem in place of one per source, and the pages
  link to Settings, Internet access. A source that answers with an error of its own is never counted, nor a site
  the proxy alone keeps out while another source was pulled. After the proxy changes, every
  source that could not connect is pulled again at once (`TryAgain`). `TestInternetDownNamesOneCause`, `TestPullsThroughTheProxy`.
- **INV-72** Microsoft's .NET security announcements (`dotnet-announcements`, on by default, every 24 hours, rank `vendor`, listed
  `parts`, absent `unknown`; `lines_announcements.go`) are the issues labelled Security of `github.com/dotnet/announcements`, read
  from GitHub's API only while a device runs .NET or ASP.NET Core (`deviceLineFeeds`, `osvNeeds`): page after page of 100 until a
  page is not full, at most 20 pages of at most 8 MiB, all pages or none (a page that fails or is not an issue list, or a list that
  yields no statement, keeps what is stored). The text is untrusted and only facts are kept. An issue counts when it carries the
  label, is no pull request and its address is its own in that repository; its CVE ids are those of its title, and only the text
  before its FAQ is read. A table row names a package, its affected releases and the fixed one. `content/catalog/dotnet-parts.json`
  (read strictly, `parseDotnetParts`) says which part each package is in: the runtime, ASP.NET Core, the Windows Desktop runtime, the
  SDK, or a package an app brings; a library outside the release lines its part has it in is such a package; a name in no list is
  kept as "" and rules nothing out, as does an announcement of the CVE with no table read. Releases are a part's own only from its runtime packs (a library's and the SDK's numbers are
  their own: the row states the line with no release), always on the row's line. Systems are taken from the listed whole sentences
  only, not when they disagree or a runtime pack is of a system outside them; a package of one system only is limited to it. Several
  announcements of a CVE are one statement, linking and dated by the newest; a CVE of an announcement too large to read is dropped
  whole. A CVE with a part named is a statement for `dotnet` (rows of the runtime, and of the Windows Desktop runtime and SDK as
  `<line>/<part>`) and, when ASP.NET Core is named, for `aspnet-core`; its parts are stored (`feeds_line_cve.components`) and given to
  findings as `LineCover.In`, each own, beside or apart to the product (stored parts that do not read: the source says nothing about
  the CVE). `TestAnnouncementStatements_Real`, `TestAnnouncementReading`, `TestParseDotnetParts`, `TestAnnouncementPull`,
  `TestApplyLines_PartsOnlyForListedParts`.
- **INV-73** **CVE records read by a model** (`readings.go`, source `cve-readings`, `core/cvereadings`, every 6 hours): the file is read
  only with the release keys' signature over its statement, a version older than the one applied is refused, a release without the file
  changes nothing before one was applied, and every refusal keeps what is stored. It is applied as differences: an unchanged file changes
  no row, so nothing is matched again. What it states is stored apart from the record's and NVD's ranges (`feeds_reading`,
  `feeds_reading_range`), for every CVE of the file, so a CVE that enters the catalogue later has its reading without a new download; a
  CVE no longer in the file loses it. A reading **counts** only while the source is on, the catalogue holds the CVE, the box has read its
  record and not as rejected (`feeds_record_rejected`, kept whether or not the reading has arrived), NVD has no row for it, and no row of the record is one a device's version is compared with (`comparableRow`,
  the rule the feed run lists unread records by): the whole CVE, decided when it is read, so a later answer takes over at once. It is
  never among a CVE's ranges (`Range`, `KevAffected`, `Catalogue`): no origin of them, no part of a complete list, nothing a "not
  affected" or a closing rests on. A reader asks for it (`MatchRead.Reading`, `Brief.Reading`, API `read_by_ai`) and labels it as read
  by AI, from the maker's page when the reading names one. The operating systems an entry is limited to are
  kept with its ranges (`ReadRow.Systems`) and named in the brief's version words. Its entries are read by the record reader and, like the record's, a product
  compared by a version scheme or by rules of its own (`recordSkipped`) gives no entry to the generic comparison. The product index
  (`RangeProducts`, `RangeCVEs`) includes it, and so does the catalogue's products a program may be tied to
  (`CatalogueProducts`: a product only a reading in use names, counted on CVEs no range names it for; `PackProducts` for the feed run's
  names step, from the readings of the release before). `TestReadingProducts`. A release a **scheduled** pull reads is held like a project feed's (INV-65: the same
  ledger, bounds, reason on the Feeds page and one notice) when it would take stored rows from an abnormal share of the CVEs with an
  open finding and a reading in use, when it no longer reads at least 25 and 20% of the readings in use (`readingInUse`; records the
  box has since read itself are not in use), or when it has the version applied and other content; Fetch now applies it.
  `MatchRead.Answered` says NVD or the record give the CVE's versions, with a stored reading or without one, and `ReadingOff` that
  the source is off (findings INV-72). `TestReadingsPull`, `TestReadingCounts`, `TestReadingsHeld`, `TestReadingAnswered`.

- **INV-74** **Microsoft's Office security update notes** (`office-updates`, a line source, on by default, every 6 hours, rank
  `vendor`, listed `ranges`, only Click-to-Run installs). The box never reads Microsoft's page: the project reads it into
  `channel-builds.json` (`core/bulletinfacts` `Channels`: per dated entry the lowest fixed build of every release line and the CVE
  ids; no text) and publishes it signed in the feed releases. A box pulls it only while a device runs Office, verifies the signature
  before reading it, reads the file whole or not at all and refuses an older version (`lines_channels.go`). Statements per CVE:
  what the page lists (`ChannelSource.Affected`: below a line's fixed build affected, a line the entry lists no build for fixed
  from its next listed one, a line newer than every listed one not affected), dated for CVEs the page leaves out by the maker's
  record when it names a build of the page (`Complete`); of a CVE of the product the page does not list, "not affected" when the
  maker's record names only editions apart (`ChannelSource.Apart`: other platforms, hosted services, MSI editions), else, when
  published before the page's first entry, "fixed" from each line's lowest listed build on and on every line newer than the first
  entry's (`Floor`), nothing below; no publication date, no statement. The statements are of the catalogue as it is at a pull: a CVE
  that arrives later gets its statement at the next one. `TestChannelAffected_ListedBuildsAreFixed`, `TestChannelStatements`,
  `TestUnlistedStatements`.
- **INV-75** **Windows releases before 10 in CVE records**: an entry that names one ("Windows Server 2012 R2", "Windows 7 Service
  Pack 1": `winrel.LegacyByName`) is NVD's product of it, and a row ending at a 6.x build with its update revision is read by the
  generic views although its maker is Microsoft (`windowsReleaseRow`, `winrel.LegacyEnd`); such rows are also in `VendorUnread`.
  `TestCVERecord_WindowsBefore10`.

`Store.LoadSample` (`sample.go`) stores records and a readings file as a pull of each would, with no download and no signature;
only the repository's reverse test calls it (`cmd/vedette` `TestReverse`: a device that reports what a record names is told,
asked, or counted as silent by reason, and the counts only go down).

## Preconditions and postconditions

- **PRE-1 / POST-1** `Fetch` needs the feed on and its URL valid; it updates the feed's last fetch, count, status and note. Feeds
  whose count is not self-describing show what they hold, counted from the stored data (`heldNotes`): at the first read, and again by
  the light lane when a read finds the sentence older than its data. That read shows the older one and asks the lane to run now: no
  request counts a second time (`TestHeldNotes_AnOlderSentenceIsShownWhileTheLaneCountsAgain`).
- **PRE-2 / POST-2** `GET /feeds/hot`: `window` is `24h` or `7d`; rows with `you_have=yes` first, then by CVE count, then EPSS.
- **PRE-3 / POST-3** `GET /feeds/cve/{id}`: 404 `not_in_data` unless the catalogue holds the CVE; returns the brief plus the
  matched devices (`null` when inventory is off or the CVE is on no exploited list).
- **PRE-4 / POST-4** `GET /feeds/search`: `q` 1–200 characters; answered from the local database only. An indicator counts as
  listed only by a feed that is on; the AI and MCP `lookup_ioc` follow the same rule.
- **PRE-5 / POST-5** Saving a custom feed checks name, URL, `blocked_host`, schedule, format, authentication, parser and
  `duplicate_url`, in that order, and writes `core_audit` without the secret.

## Forbidden

- **FORBID-1** Distributing feed data through a central server or the project's repository.
- **FORBID-2** Sending customer data (devices, logs) to a feed source.
- **FORBID-3** Pulling an undeclared source or one that is off.
- **FORBID-4** Reading or writing `inv_*` tables; matching goes through `feeds.Inventory`.

## Tables owned (`feeds_`)
`feeds_cna`, `feeds_cve`, `feeds_cve_copy`, `feeds_cve_metric`, `feeds_cve_old`, `feeds_cve_range`, `feeds_cve_ref`, `feeds_data_loaded`, `feeds_distro_fix`, `feeds_distro_listed`, `feeds_distro_triage`, `feeds_epss`, `feeds_epss_baseline`, `feeds_epss_hist`, `feeds_fetch_log`, `feeds_fix_history`, `feeds_fix_history_read`, `feeds_identity`, `feeds_ioc`, `feeds_ioc_source`, `feeds_kev`, `feeds_line_cve`, `feeds_line_status`, `feeds_line_support`, `feeds_nvd_cursor`, `feeds_old_scope`, `feeds_reading`, `feeds_reading_range`, `feeds_record_rejected`, `feeds_release_line`, `feeds_signal`, `feeds_source`, `feeds_weekly_answer`, `feeds_winrel`, `feeds_winrel_update` (main database; migrations in `modules/feeds/migrations/sqlite`, the schema of a fresh install in `docs/SCHEMA.sql`). No other module writes them; the read-only exceptions are findings' self-checks (`modules/findings/selfcheck.go`) and two queries of `feeds_signal` in the binary's wiring (`cmd/vedette/urgency.go`, `cmd/vedette/notifyfindings.go`). Everything else goes through the `feeds` service.

## Events

| Event | When | Subscribers |
|---|---|---|
| `feeds.vuln.new_kev` | a CVE newly on the CISA or VulnCheck list (not on the baseline pull) | inventory (re-match the CVE), scan (re-scan when a template exists) |
| `feeds.vuln.updated` | listed CVEs whose entry changed | inventory (re-match) |
| `feeds.ranges.updated` | affected versions, distribution fixes or Windows releases changed | inventory (findings match pass for the CVEs named; every device on the first fill) |
| `feeds.sync.baseline` | the first fill of an exploited list | inventory (re-match every device as a baseline, so notify does not alert per CVE) |

Feeds listens to inventory's device discovered/updated events only to wake the feeds fetched only while a device states their
distribution (`statedOnly`: alpine-osv; redhat-osv, alma-osv and redhat-vex) for the first such device.

## Dependencies

- **Depends on**: `core` (jobs, schedules, secrets, audit, lifecycle). Optional: `inventory` through `feeds.Inventory` (product
  matching, "I have this", the distributions and packages in use).
- **Used by** (adapters in `cmd/vedette`): inventory and findings (`wiring.go`: exploited entries, ranges, distribution fixes, CVSS,
  published dates, `HaveSince`, `Catalogue`, `MatchStamp`, `MatchChanges`: the CVEs each committed write changed in the tables a match
  entry is built from, the products whose release lines it changed (`MatchChange.Products`, normalised product names: an entry
  whose rows name one is built again), and a count of the changes of what is read anew for every match set (`MatchChange.PerSet`: the
  scores, the line sources' words and whether they are stale, the makers' identity index, the reporting window's setting),
  `matchchanges.go`), the finding page (`findingcase.go`), urgency and notices (`urgency.go`,
  `notifyfindings.go`: `UrgencyReader`), logs (`logsioc.go`: indicator lookups), ai and mcp-server (`Brief`, indicator lookups, the
  hot table), reports (`reports.go`: `KevVulns`, feed staleness), `core/winrel` (Windows releases), `scripts/release` (signal seed).

## When off

No `/feeds/*` routes and no pulls; data is kept. Matching gets no new knowledge; logs gets no new indicators.
