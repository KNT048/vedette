# The first data load and the older-CVE fill

A new box has no vulnerability data. If it matched devices while the data was still arriving, an exploited-list entry could match a
device on its product name before NVD's affected versions for it are in, and the finding would then stay open: the closing gate
does not close an exploited finding on data weaker than a statement. So **no device is matched before the first full data load
ends**. This page explains the flow. The rules are in feeds [`CONTRACT.md`](../../modules/feeds/CONTRACT.md) (older tier, INV-34)
and findings [`CONTRACT.md`](../../modules/findings/CONTRACT.md) (INV-64).

## The CVE pack: how a new box starts

The slow part of a first load is NVD's records. The project therefore reads NVD's copy and the CVE Program's whole list once a day,
with the box's own readers, and publishes the result signed in the feed repository's release: `cve-pack.json` (the manifest) and two
xz files. `recent` (about 50 MB) holds every record of the last 12 months and of every CVE on CISA's list; `older` (about 63 MB) the rest of
the last ten years. No other source is in it: the small feeds take seconds and each box pulls them itself. The rules are feeds
INV-69.

The job `cve-pack` starts with the box, beside the pull lanes. On a box that never loaded any data it:

1. fetches the manifest, checks its signature, then its age (at most 14 days, never from the future, never older than the build accepts);
2. downloads `recent` (it goes on after a broken connection) and checks its sha256;
3. stores the records in small transactions through the writers every pull uses (about two minutes on two CPUs). A restart goes on
   from the line reached;
4. sets the feeds' cursors to the pack's times and wakes the lanes, then downloads `older` ahead of the first device.

Meanwhile the heavy lane and the distribution feeds wait, and the CISA list and the light feeds load. The wait has limits: 90 seconds
for a manifest that cannot be reached, 15 minutes for the download, 25 minutes in all. Without a usable pack everything below runs as if
there were none.

The import is not the end of the first load. The feeds' own pulls run next, and ask only for what changed since the pack: a few
requests. `DataLoadState` waits for them, so the devices are matched with today's data. A source that has not caught up 3 minutes after the
import stops holding the devices and is named as missing. When the pack is more than 3 days old, the CVE Program's daily files no
longer reach back to it, and its whole list is read in the background after NVD's update.

A pack only fills gaps. A record the box read from NVD or the CVE Program itself is never replaced by the pack's, whatever its dates.

Once the devices have their data, the box checks the pack: it asks NVD, one request at a time, for records drawn at random from the
file until 20 are compared (`modules/feeds/cvepack_check.go`). It waits behind every feed that asks NVD and behind any device's older
CVEs. A pack that does not agree is dropped: its records count as not read, the feeds load them from their sources as if there had been
no pack, what no source confirms is removed at the end, and the Feeds page says why. The `older` part gets a check of its own when it is
first read.

Only NVD's own answers count: a record, or "no such ID" while NVD answers for others. While NVD refuses or fails, the pack stays in use.
The check always ends: at the second record that differs, at 20 compared, after 60 requests, or after 7 days without an answer. A check
that ends with nothing against the pack keeps it.

## When the data counts as loaded

`feeds.Store.DataLoadState` (`modules/feeds/store_kev.go`) decides it. The data is loaded when both of these hold:

- **at least one exploited list** that is switched on (`cisa-kev`, `vulncheck-kev`) has ended a successful pull, and
- **every vulnerability source** that is switched on (`nvd-kev`, `nvd-recent`, `cve-org`) has ended its first successful pull.

A paused pull does not count. The paged NVD pulls write nothing while paused, so their first success means NVD's affected versions
are loaded whole. For `cve-org`, the first success is the pull of the records the box asks for by ID (the newest exploited-list
entries first). The CVE Program's whole list, which brings every other record and the older CVEs, loads in the background and adds
findings later. Nothing waits for it.

The box stops waiting for a source that failed 5 pulls in a row, or that gave nothing 6 hours after the box first knew it. Such a
source is named in the device's check (`missing_data`) until it ends a pull or a person turns it off: the list is read live on every
check, while the fact that the data loaded once stays.

A release that changes the CVE record reader (`recordReader`) makes the box read every stored record again once, from the copies it
keeps (usually no download: only records without a usable copy make it read the whole list again; about 130,000 records, under 2 minutes on 2 CPU threads, split across
pulls; only the records that come out otherwise are written). It is not a first load:
nothing waits for it, and matching goes on with the rows stored so far. Keep it whole (feeds INV-68): ranges an older reader stored
can be wrong, and guessing which records a new rule changes leaves some of them wrong.

The heavy pull lane (`modules/feeds/lanes.go`) pulls a source the load waits for before nvd-fix-history and the CVE Program's whole
list, and when its pull pauses on its 10-minute budget it goes on at once, not after those feeds. On a new box the copy of NVD's
data (below) takes about the whole first pull of `nvd-recent`; its catch-up with NVD's API runs right after it. The same holds for
the older-CVE fill: while it is owed, the CVE Program's pull that reads it goes before nvd-fix-history. The other heavy feeds wait at
most about an hour in one run of the lane before they get their turn (feeds INV-44).

A whole-list read that is not a re-read of every record keeps the records the box read after the list's midnight as they are. When
an older reader read one of them (an update), it is read again from its copy at the end of that read: each stored record counts by
its own reader, not by the cursor (feeds INV-68).

A box updated from an earlier release counts as loaded at once when it has held the CISA list and the `nvd-kev` records for more
than a day. Once the data has loaded, a row in `feeds_data_loaded` records it for good. A source switched on later, a reset pull
state or a failing pull never sends the box back to waiting.

The Feeds page, Home and the first-run "Load data" step read `GET /feeds/readiness` (`modules/feeds/readiness.go`). Its exploited
lists and vulnerability sources settle exactly as `DataLoadState` says, so the panel says "ready" at the same moment the devices
leave `waiting_data`. While the devices wait for `nvd-recent`, the panel lists it under "Waiting for" with its progress line. A
source the box gave up on, or one turned on after the first load, is listed under the background loads until it ends a pull.

## Where NVD's records come from

`nvd-recent` holds most of the records the first load waits for (NVD's CVEs of the last 12 months). A new box that has no CVE pack reads them from the
copy of NVD's data that fkie-cad/nvd-json-data-feeds publishes on GitHub (`modules/feeds/nvd_mirror.go`): one 120 MB download
(`CVE-all.json.xz`, about 450,000 records) instead of about 330 requests of NVD's API. On the test installs the copy was loaded
about 13 minutes after the start of a fresh box; the catch-up with NVD's API after it took about 5 more minutes.

The copy is a third party's file, so the box checks it before it writes anything:

- The sha256 of the decompressed file must equal the one in `CVE-all.meta`. This ties the file to its meta file.
- The meta file's `lastModifiedDate` is the newest `lastModified` of a record in the file. It must be at most 7 days old, and the
  first read checks it against the newest record it reads (within a minute): the update from NVD's API starts a day before that
  time, so a meta file newer than its records would leave NVD's changes in between out.
- The file's own `timestamp` is when the release was built (once a day, about 01:00 UTC). It is never before the newest record:
  a timestamp more than 1 hour before the meta file's time is refused. It is also refused when it is more than 7 days after it, or
  more than a day after the box's clock.
  The gap between the two is however long NVD changed nothing before the build. On the release of 20 December 2026 it was 16 h 22 min:
  built at 01:00:15 UTC, newest record 08:38:36 UTC the day before (a Saturday). A gap of a day or more is normal after a weekend or
  an NVD outage.
- At least 20 records are compared with NVD's API (the exploited lists' records the box holds, and random older CVEs asked by ID).
  At most 2% may differ.

A copy that fails a check is not used. The feed's note and the log say why, and the box reads NVD's API instead; it tries the copy
again after a day. The API path keeps NVD's rate rules: without an API key NVD allows 5 requests in a rolling 30-second window, so
every NVD request of the box (nvd-kev, nvd-recent, nvd-fix-history, the copy's checks) waits for one shared slot 6 seconds after the
last. An answer of HTTP 429 or 503 is tried again after 6 s, 30 s and 2 min (or NVD's `Retry-After`, up to 15 min), then the pull
pauses and goes on from the same page at the next check. That path is slow: on the test installs, where the copy was refused by an
earlier, stricter timestamp rule and two boxes shared one public address, the devices were checked 77 and 107 minutes after start.

## While the data loads

`modules/findings/datawait.go` holds every path that matches a device: the hourly pass (`Reconcile`), the `findings.match` event
reader and a person's write (`matchDevice`).

- Each device shows the check state `waiting_data`, with the sources still awaited.
- The pass still tells feeds which products the devices run (`Deps.Reach`), so the load keeps their older CVEs as it stores them.
- A person's change is saved, and its outcome says the device is matched when the load ends.
- **Rematch now** is accepted and kept for later (`waiting_data: true` in the answer). It runs when the load ends.

## When the load ends

A watcher asks every 30 seconds whether the load has ended, for at most 7 hours. When it has, the watcher asks for the match pass at
once. The pass matches every device under the first-load baseline mark: what the first load finds is told as **one first-run
summary**, not one alert per finding (`firstLoadMark`, the binary's backlog mark `events.WithBaseline`). After that, matching follows the normal triggers: the inventory and feed
events read by `findings.match` and `inventory.rematch` (`cmd/vedette/wiring.go`), and the hourly pass.

```mermaid
sequenceDiagram
    participant F as feeds
    participant D as findings (datawait)
    participant N as notify
    Note over F: the CVE pack is stored, while the CISA list loads
    Note over F: first pulls run (exploited lists, NVD, CVE records by ID)
    D->>F: DataLoadState? (each match path, then every 30 s)
    F-->>D: waiting [nvd-kev, ...]
    Note over D: devices show waiting_data, no match runs
    F-->>D: loaded (row in feeds_data_loaded)
    D->>D: match pass over every device (first-load baseline mark)
    D->>N: findings.finding.created (baseline)
    N-->>N: one first-run summary
    D->>F: Reached, passed on as ReachMoved (products the devices run)
    F->>F: older CVEs still missing: the CVE pack's older part (else the whole lists)
    F->>D: OlderLoaded: match every device again
```

## The older-CVE fill

The reporting window drops a CVE published more than 12 months ago unless an exploited list, a signal or a recent public exploit
keeps it. The older tier (`modules/feeds/oldtier.go`) keeps those older CVEs, but only for the products the devices run. They come from the
CVE pack's `older` part, or, when it cannot be read, from a fill of the whole lists.

**From the pack** (`modules/feeds/cvepack_older.go`), on any box, new or old. `Service.OlderFor` says whether the older CVEs of a device's
products are in the catalogue, and starts their load when they are not; `ReachMoved` does the same for every device after a pass. The load
reads the file on the disk while its data is at most 3 days old, else the newest pack (half a minute), keeps the records that name one of
the products and are missing, and asks NVD for what it changed since the pack's day: the daily update passed those changes by while the box did not
hold the CVEs. Then `Deps.OlderLoaded` runs a match pass. The CVE Program's changes since that day follow with cve-org's next pull. Older
CVEs that Exploit-DB, a vendor or a signed advisory names and that have no NVD record come from the same file.

**From the whole lists.** The fill reads the CVE Program's whole list and NVD's copy once for those products, and keeps a record only when one of its rows names one
of them.

After each match pass that counted every device, findings reports what the devices run (`Reached`), and the binary tells feeds
(`ReachMoved`, `cmd/vedette/wiring.go`). When a fill is owed (never done, a product the
devices gained, or a rule a release added), feeds asks for the CVE Program pull at once, as **Fetch now** does. It still keeps the
source's rate rules and NVD's waits, and asks at most once every 6 hours. A box updated from a release without the tier therefore
gets its older CVEs soon after its first full pass, not at the feed's next scheduled pull.
