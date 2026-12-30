# Data pipeline: the box fetches its own feeds

Each box pulls its feeds **directly from their publishers**, parses them on the box and keeps one vulnerability catalogue plus the
signals that make a CVE urgent. One exception: the NVD's and the CVE Program's records start from the CVE pack, a signed copy the
project publishes each day ([first-data-load.md](architecture/first-data-load.md)); without a usable pack the box reads both sources
itself. The project's GitHub
publishes signed software updates ([UPDATES.md](UPDATES.md)), with the confirmed recommendation packs inside them (§4), and a few
signed data files of its own, attached to the releases of the feed repository (`github.com/KNT048/vedette-feed`): the shared research
feed `research.json` and the shared identification feed `identity.json`, built from what boxes read and identified (§5), the latter
also from the placed program names whose every word is public (§7); the facts of
the OpenJDK Vulnerability Group's advisories `openjdk.json` (§6); and the facts of device makers' bulletins and advisories
(`bulletins.json`, `advisories.json`, `channel-builds.json`, §2), read by code from the makers' public pages; the CVE records and the
program names an AI model read once for every box (`cve-readings.json`, `names.json`, §7); and the CVE pack (`cve-pack.json` and its two
data files). Every one is checked against its signature
before it is parsed (§5.1).
The rules the code holds to are in [`modules/feeds/CONTRACT.md`](../modules/feeds/CONTRACT.md); every host a pull reaches, and what it
sends, is flow 1 of [PRIVACY.md](../PRIVACY.md).

## 1. The flow

```
publishers (cisa.gov, NVD, the CVE Program, FIRST, Canonical, Debian, OSV.dev, vendor advisories, exploit indexes, indicator lists, custom feeds)
     │  a GET of each feed on its schedule (conditional on ETag / Last-Modified where the source supports it; size, row and time limits)
     ▼
parser on the box (fails closed: a bad row is dropped and counted by reason, never stored)
     ▼
catalogue: CVEs, affected ranges by origin, exploited-list entries, signals, indicators  (feeds_* tables)
     ▼
inventory and findings: match against the devices the box knows → findings → alerts (notify)
```

- A pull sends no customer data: only the request a public file needs, with `User-Agent: Vedette/<version>`.
- A pull never connects to Vedette itself, to link-local or to cloud metadata addresses; redirects stay on the same host.
- A failing pull records its error, backs off (5 minutes, doubling, never past the feed's interval) and shows the error in
  Settings → Threat data. A built-in feed cannot be deleted, only switched off or pointed at a mirror.
- A new box loads older exploitation claims from the seed shipped in the release (`content/signals/seed.json`) without a request.

## 2. Built-in sources

The list is `builtinSources` in [`modules/feeds/sources.go`](../modules/feeds/sources.go); this table follows it.

### Vulnerabilities and fixed versions

| Feed | Source | Interval | What the box keeps |
|---|---|---|---|
| CISA KEV | `www.cisa.gov`, and CISA's GitHub copy of the same file (the newer plausible list wins) | 1 hour | the exploited list: CVE, product, date added, ransomware use, required action |
| EPSS, every CVE | FIRST's daily file on `epss.empiricalsecurity.com` | daily | the score and percentile of every CVE (an EPSS of 10 % or more marks a recommended update as likely to be exploited) |
| NVD affected versions | NVD CVE API 2.0, `?hasKev` | daily | affected CPE entries and version ranges of the exploited CVEs |
| NVD, CVEs of the last 12 months | NVD CVE API 2.0, by publication and change date | daily | date, status, CVSS and affected ranges of recent CVEs |
| CVE records | the CVE Program's `CVEProject/cvelistV5` on GitHub: the whole list once, then the daily change files | 1 hour | vendor (CNA and ADP) affected ranges, descriptions, references (see the note below on the reader) |
| VulnCheck KEV | `api.vulncheck.com`, only with the customer's own free key (off until then) | 6 hours | a second exploited list, shown as "VulnCheck KEV" |
| Ubuntu fixed versions, Ubuntu not affected | Canonical's OSV and VEX files | daily | fixed package versions per Ubuntu release (backports) |
| Debian security tracker | `security-tracker.debian.org` | daily | fixed package versions per Debian release |
| Alpine fixed versions | OSV.dev's Alpine file, only while a device states Alpine Linux | daily | fixed package releases per Alpine release |
| Red Hat fixed versions | OSV.dev's Red Hat file, only while a device states Red Hat Enterprise Linux, Rocky Linux or AlmaLinux | daily | fixed rpm builds per binary package of RHEL 8 and 9 |
| AlmaLinux fixed versions | OSV.dev's AlmaLinux file, under the same condition | daily | fixed rpm builds per binary package of AlmaLinux 8 and 9 |
| Windows releases | Microsoft's Windows release information pages | daily | builds, dates and monthly security updates of Windows 10, 11 and Server |
| Oracle release lines | Oracle's CSAF feed of its Critical Patch Update and Security Alert documents, and each document it lists | 6 hours | which Java release lines each CVE affects |
| OpenJDK release lines | the project's signed facts of the OpenJDK advisories (§6), from the feed repository's GitHub releases, only while a device runs Java | 6 hours | which Java release lines each CVE affects, for the builds of OpenJDK other than Oracle's |
| Device makers' bulletins | the project's signed facts of device makers' security notices and release changelogs (MikroTik's for RouterOS), from the feed repository's GitHub releases, only while a device runs RouterOS | 6 hours | which release of a line fixes each CVE, read only to flag a device below that release on the same line (never to clear one); a line without its own fix is left to the other sources |
| Device makers' advisories | the project's signed facts of device makers' security advisories (CSAF documents of Siemens, Schneider Electric, ABB, SICK, Palo Alto Networks, Trend Micro and CISA's industrial and IT advisories; HPE's security bulletins), from the feed repository's GitHub releases | 6 hours | which versions of a maker's product each exploited CVE affects, read only to flag a device inside them (never to clear one), for every software line whose maker and product name the advisory's |
| Node.js release lines | the Node.js security working group's vulnerability index on GitHub | daily | which Node.js release lines each CVE affects and which release fixes it |
| .NET releases | Microsoft's .NET release metadata on `builds.dotnet.microsoft.com` | daily | the release of each .NET release line that lists the fix of a CVE |
| .NET security announcements | Microsoft's announcements in the `dotnet/announcements` repository, through the GitHub API (`api.github.com`), only while a device runs .NET or ASP.NET Core | daily | for each .NET CVE the part it is in (the runtime, ASP.NET Core, the Windows Desktop runtime, the SDK or a NuGet package), the systems it is limited to and the affected releases of each release line; the CVE lists file all of them under the one name ".NET" |
| Microsoft Office security update notes | the project's signed facts of Microsoft's update notes for Microsoft 365 Apps and Office (`channel-builds.json`), from the feed repository's GitHub releases, only while a device runs Office | 6 hours | per CVE the lowest build of each release line that holds its fix; read for Click-to-Run installs only (an Office installed by MSI is updated another way) |
| CVE texts read by AI | the project's signed file `cve-readings.json` (§7), from the feed repository's GitHub releases | 6 hours | per CVE the products, affected versions and operating systems an AI model read from the record's own words, or from the maker's page the record names; used only while neither NVD nor the record gives versions the box can compare, and only to flag a device or to ask, never to clear one |
| endoflife.date release support | `endoflife.date/api/v1/products/full` | daily | which release lines a vendor still assesses, and the day each release line was first released (one fact of a "not affected" proof) |
| NVD fix dates | NVD CVE Change History API 2.0, one CVE at a time (at most 60 an hour) | 1 hour | the day NVD first stated each fix of a CVE |
| CVE Program CNA list | the CVE Program's list of CNAs on GitHub | weekly | each CNA's short name, organization, whether it may be a vendor and the registrable domains of its addresses: tells whether a record was written by the product's vendor |

**CVE record reader updates.** When a release changes how CVE records are turned into affected ranges (the reader revision,
`recordReader` in `modules/feeds/cverecord_pull.go`), every box reads every stored record again once with the new reader. It reads
the copies of the records it keeps, so usually nothing is downloaded (only records stored without a copy, by an old release or with
a damaged copy, make it read the CVE Program's whole list again): about 130,000 records, under 2 minutes on 2 CPU threads, spread
over several pulls. Only the records the new reader reads otherwise are written. Matching and the first-load wait do not stop for it. The full re-read is on purpose: ranges an older reader stored
can miss or misplace affected versions, and there is no safe way to guess which records a new rule changes. Do not skip it or limit it
to some products (feeds INV-68).

After its first fill, a distribution feed is pulled only while a device runs that distribution.

### Signals: public exploits and vendors' word on exploitation (facts only, never exploit code)

| Feed | Source | Interval |
|---|---|---|
| nuclei-templates | ProjectDiscovery's CVE list on GitHub (a check exists) | daily |
| Metasploit modules, Exploit-DB, PoC-in-GitHub | the public indexes of each (date, link, and for GitHub proofs of concept star and author counts) | daily |
| Microsoft exploited CVEs | MSRC Security Update Guide, "Exploited: Yes" | 6 hours |
| Cisco and Fortinet PSIRT advisories | the vendors' advisory feeds and CSAF documents | 6 hours |
| Chrome Releases, Android Security Bulletins, Rapid7 blog, Google Threat Intelligence blog | the publishers' feeds and bulletin pages (date and link of the claim, never the text) | 6 hours |

Apple's word on exploitation is read from the descriptions of Apple's CVE records the box already holds, with no request of its own.

### Indicators (known-bad addresses and domains)

| Feed | Source | Interval |
|---|---|---|
| IPsum (level 3) | `stamparm/ipsum` on GitHub | 6 hours |
| ET Open compromised IPs | `rules.emergingthreats.net` | 6 hours |
| abuse.ch Feodo Tracker | `feodotracker.abuse.ch` | 6 hours |
| Tor exit list | `check.torproject.org` (informational) | 6 hours |
| hagezi TIF (mini) | `hagezi/dns-blocklists` on GitHub, unmodified | 6 hours |
| Spamhaus DROP (networks; on by default) | `www.spamhaus.org` (`drop_v4.json`) | 24 hours |

Indicators are matched against what the logs and the mirror port see; Vedette alerts and never blocks traffic. Every list names
addresses or domains exactly, except Spamhaus DROP, which lists networks: an address inside a listed network is listed by it.

### Custom feeds

An administrator can add a feed of their own in Settings → Threat data: JSON, CSV, RSS, STIX or one entry per line, with a field mapping
tested on a sample before saving (`POST /feeds/parse-test` writes nothing and calls nothing). The same limits apply: `https` (plain
`http` only to an internal host), 5,000,000 bytes, 50,000 rows and 60 seconds a pull.

## 3. What the catalogue keeps

- A CVE stays while it was published in the last 365 days, has an exploited-list entry or a qualifying signal, or an open finding
  pins it. Pulls store only what this rule keeps.
- Affected ranges are kept per origin (NVD, the CNA, ADP); NVD's rows win when read, and a vendor row that no version scheme can order
  is shown, never matched.
- A distribution's own fixed version (Ubuntu, Debian, Alpine) decides a package on that distribution; without it the upstream ranges
  apply. On Red Hat Enterprise Linux and its rebuilds, an rpm package is decided by Red Hat's or AlmaLinux's fixed build only: the
  upstream ranges never judge a backported build, so a package their data does not list stays a question.
- Urgency comes from these facts: under attack (an IDS hit on the device), exploited (on an exploited list or a vendor's claim),
  public exploit, critical on an edge device, then update recommended. See `modules/findings/CONTRACT.md`.
- **Display names**: a vendor and product pair of the exploited list is shown by the name a person recognises ("Synology NAS (DSM)"),
  from `displaySlugs` in `modules/feeds/display.go`; a pair not listed reads "Vendor Product".
- **Indicator verdict** (`Judge` in `modules/feeds/verdict.go`, computed on read): a whitelisted domain, or a value that is not a public
  IP address or domain, gets no verdict; otherwise `block` for two independent sources or one block-class source, `alert` below that.
  An informational source (the Tor exit list) never counts toward `block`, and an aggregate list (IPsum) never blocks alone; a CC0
  list (Feodo Tracker) or a list meant to be dropped outright (Spamhaus DROP) is block-class. `block`
  is a confidence level for alerts and for the firewall block list a person chooses to publish; Vedette itself blocks nothing.

## 4. Confirmed recommendation packs

A recommendation pack is the "What to do" of a CVE: the fix, a workaround and vendor-specific mitigation steps. Packs live in
[`content/mitigation/packs/`](../content/mitigation/packs/) as one JSON file per CVE.

1. A pack starts as a draft: research from public sources (the exploited-list entry, the CVE record, vendor advisories), every step
   cited in `sources`; how it was drafted is recorded in `drafted_with`.
2. A maintainer checks every step, sets `status: confirmed`, `confirmed_by` and `confirmed_at`, and merges it through a reviewed pull
   request.
3. The release accepts only confirmed packs; they ship inside the signed software update.

On the box, a CVE with a confirmed pack shows it as "Confirmed by Vedette". A CVE without one shows "No confirmed recommendation yet",
the original information, and, when the `ai` module is on, "Ask my AI" (the `mitigation-config` job with the customer's own key,
labelled AI-generated). No customer data is in this flow.

## 5. The shared research feed

When the box's own data cannot decide whether a version is affected, the customer's AI may research the CVE (`AI_ASSISTANT.md`);
its answer counts only with a quote the box finds on the public page it cites. Boxes share those page facts so that one box's checked
reading of a product serves the others (`core/communityfeed`, `modules/core/community.go`, PRIVACY.md flow 17):

1. **Sending** (switch on by default, Settings → Privacy): at most once a day the box sends one submission (`vedette.research.v2`,
   at most 256 KiB and 500 claims) to the project's relay, or to the relay an administrator sets. Each claim is what one public page
   states about a CVE and a product (a CPE vendor:product), never about the box: affected or unaffected, the version bounds the quote
   names (or the page's default for the versions it lists no range for), the page's address and a quote of 12 to 300 characters the
   box found, the model family and dates, under a random contributor ID that changes every month. The installed version, the box's
   verdict, a quote that is a row of the CVE record and the CVEs the box could not settle are never sent.
2. **Building the feed**: the relay validates each claim with the same rules and writes the accepted ones to the public feed
   repository (`github.com/KNT048/vedette-feed`). `cmd/vedette-feed aggregate`, run by that repository's workflow, reads every cited
   page again with the box's own page reader and quote check, groups the claims that state the same fact and counts the distinct
   boxes; an affected range needs one checked quote, an unaffected range two boxes that agree or a checked quote on the vendor's own
   site, a default the vendor's own site; contradicting claims are held back. The result goes through the review step (deterministic
   checks, then a model review that can only quarantine an item), a maintainer can withdraw a published fact, and `research.json` is
   signed with the feed key (§5.1).
3. **Receiving** (switch on by default): every 6 hours the box downloads `research.json` and its signature from the feed
   repository's latest release and reads it only after the signature verifies. A shared affected range opens a finding (marked as
   coming from the shared research) only with a quote the box can check; a version inside a shared "not affected" range or past a
   shared fix is a proposal for a person in Review AI answers, and the box's own research still runs beside it. A fact the maintainer
   withdraws leaves the feed, and a finding only that fact opened closes.
4. **Shared identifications** (`identity.json`, schema `vedette.identity.v1`, `core/communityfeed/identity.go`): when the box's AI
   identified an installed program (its cleaned publisher and name) as a product the public CVE data names, the box shares that
   identification on its own daily timer (relay route `/v1/submit-identity`), only when every word of the publisher and name is a
   word of the chosen product or a closed set of generic words; anything else stays on the box. Other boxes use a shared
   identification without an AI call of their own; the box's own AI answer and a person's "Not this product" always win over it.

### 5.1 Signing and the hold on a release that closes many findings

The feed repository's scheduled workflow builds, reviews, signs and publishes the feed files once a day (`cmd/vedette-feed`). A feed
file is signed by a feed-only key or by the release keys (`cmd/vedette-feed/sign.go`, `releaseVerifier` in `cmd/vedette/feeds.go`);
the feed key is never accepted for the update index, a manifest or a recommendation pack. A box does not apply on its own a release
that would close an abnormal number of its open findings (`core/feedguard`: at least 3 CVEs, or program names for the identity feed
and the placed names, and either 20 % of those that stand on the applied release or 25 or more, counted over the releases applied in the last 7 days), nor
one that keeps the applied version but changes the file: it keeps the applied data, records why and tells the administrator once.
An administrator accepts a held release: for the shared research feed, the identity feed and the placed program names (`names.json`) by
switching "Use the shared feed" off and on under Settings → Privacy (the next download, within 6 hours, applies it once), for the other
feed files with Fetch now on the Feeds page. Opening a finding is never held.

## 6. The OpenJDK advisories' facts

The OpenJDK Vulnerability Group's advisories (`openjdk.org/groups/vulnerability/advisories/`) state, per advisory, the newest
affected release of every release train ("The affected versions are 27, 25.0.4.1, …, 8u504, and earlier") and, per CVE, the trains
it affects. They speak for the builds of OpenJDK's source (Temurin, Zulu, Microsoft's, Red Hat's, Liberica, Semeru, Corretto), where
Oracle's CSAF speaks for Oracle's own builds only. The site's terms of use allow no automated access, so no box and no scheduled job
reads it:

1. **Saving** (by hand): a person of the project saves the new advisory pages and the index into a directory outside the repository,
   with the page's address and SHA-256 next to each.
2. **Reading**: `cmd/vedette-feed aggregate --openjdk-dir <dir>` reads only that directory (no network): each page with an HTML
   tokenizer under caps, checked strictly (its title names its day, one "affected versions" sentence, one OpenJDK risk matrix whose
   cells are bullets or empty; the OpenJFX matrix is not read), and the index must link exactly the saved advisories. One page that
   does not read writes nothing (the current facts stay) and every error is printed. A row that marks no train, a CVE more than one
   advisory lists, and a train only the sentence or only the matrix names state nothing. The result is `openjdk.json`
   (`core/openjdkfacts`: dates, trains, releases and CVE ids only, no text), rewritten with a newer version only when the facts change.
3. **Publishing**: the release tool signs the file's statement (`vedette openjdk facts v1`, the version, the SHA-256 of `openjdk.json`)
   with the release key and attaches `openjdk.json` and `openjdk.json.minisig` to the feed repository's release, next to the research
   feed.
4. **Receiving**: every 6 hours, only while a device runs Java, the box downloads both files, verifies the signature with the release
   keys built into Vedette before it reads the file, refuses a version older than the one it applied, and states each CVE's trains as
   release-line rows (built-in feed "OpenJDK release lines", `modules/feeds/lines_openjdk.go`). Findings read them for the builds of
   OpenJDK other than Oracle's: a version up to a train's release is affected, one past it is fixed only for the builds numbered as
   OpenJDK numbers (not Corretto), a train the advisory names and the CVE leaves empty is not affected, a train it does not name says
   nothing. A distribution's own OpenJDK package stays with the distribution's data, and a build named for OpenJDK alone (its
   numbering not known: ojdkbuild writes the build as a fourth number, the Red Hat family's packages as a fifth) is not decided by them.

## 7. What an AI model reads once for every box

Some CVE records state their affected versions only in words, or name their maker's page in place of them, and many programs report a
name no public list uses. No code reads these, and asking every customer's own AI model the same question would be paid for by each. The
feed repository's daily run asks once, with a small model, and signs the answers (§5.1). Every answer stays in a ledger released beside
the file, so a record or a name is asked about again only when its text changes.

1. **CVE records** (`cmd/vedette-feed readings`, `core/cvereadings`): the pack build lists the records the box's own reader finds no usable
   version in (`feeds.Unread`). The model states the products, versions and systems; code then drops whatever the record does not write, what
   is no release a device reports, and what the box's reader would not take. A maker's page is read only where the record names it, over
   HTTPS, as its `robots.txt` allows, and never on a site whose terms forbid automated reading. At most 150 records and US$1 a day.
2. **Program names** (`cmd/vedette-feed names`, `core/namemap`): the package names of the Windows Package Manager's public index, and the
   names boxes send because they can place them on no product (PRIVACY.md flow 17: sealed, so that only this run can open them, at most once
   a day and once each). The model picks from the products of the CVE data a box would offer its own AI, and a second question checks the
   pick. `names.json` holds a salted hash of each placed name and its product, never the name. At most 150 names and US$0.10 a day.
3. **On the box**: a reading only opens a finding, marked "Read by AI", or asks; a placed name is used before the customer's AI is asked, a
   person's "Not this product" and the box's own reviewed names win over it, and what it opened ends when the entry is taken back.
