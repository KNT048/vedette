# Exposure contract

> Tier: optional · Stories: S-EXP-1, S-EXP-2 · Tables: `exp_*` ([`docs/DATA_MODEL.md`](../../docs/DATA_MODEL.md) 4.5)

Exposure shows what the Internet can reach of the customer: the box's own public IP, public IPs and domains the customer proves
they own, and what scans find there. Scanning someone else's address is the harm this module must never cause, so most invariants
are gates.

## Endpoints

| Route | Minimum role |
|---|---|
| `/exposure/tree`, `/exposure/tree/{id}`, `/exposure/tree/{id}/hosts`, `…/addresses`, `…/services`, `…/issues`, `…/scans`, `/exposure/greenbone` | viewer |
| `POST /exposure/tree/{id}/verify`, `…/scan`, `POST /exposure/issues/handle`, `…/reopen` | operator |
| `POST /exposure/tree`, `PATCH`/`DELETE /exposure/tree/{id}`, `PUT /exposure/tree/{id}/deep-settings`, `PUT`/`DELETE /exposure/tree/{id}/auto-scan`, `POST /exposure/box-ip/verify`, `PUT /exposure/box-ip/settings`, `DELETE /exposure/box-ip/ignored/{ip}`, `PUT /exposure/greenbone` | admin |

Shapes: `web/src/features/exposure/contract.ts`.

## Invariants

IDs are stable (code comments cite them); a retired ID is not reused.

**What may be scanned**
- **INV-1** Ownership is checked in one place, once per scan: the gate when a scan is queued and again when its run starts (Scan now
  and an automatic scan alike: a due time is queued only after `scheduledBlock`, which reads the gate's own refusal; the scan module asks it through `CheckScannable` and `ScannableIP`). It reads what is stored and looks
  nothing up: the target is switched on, its ownership proof passed within the last 90 days (INV-4) and was not withdrawn, and the
  commitment of the current version is recorded (INV-7). Nothing else asks again: no step of a scan, no executor (the scan worker,
  vedette-host's ZAP and OpenVAS), no live look at a TXT record, a proof file, the box's egress or an address's name. The proof is
  renewed only by a person's check (Verify), the box's own re-check before it runs out (INV-4) and the public-IP detection; a check
  that does not find it is recorded as the target's last check and shown as a warning, never a refusal while the proof is inside its
  90 days. Removing the target whose record proved another one withdraws that proof at once (the other is unproved); a public suffix
  is never proved. A missing condition is a 409 or 400 with the reason, never a scan
  (`TestContract_INV1_GateReadsTheStoredStateOnly`, `TestContract_INV1_NoScanWithoutProof`).
- **INV-2** A public IP the box finds itself is only the address it uses to reach the Internet, read from three fixed "my IP"
  services run by three different operators, with no proxy and no redirects.
- **INV-3** Only global unicast IPv4 is accepted; private, reserved, CGNAT and documentation ranges never enter the store.
- **INV-4** A proof holds 90 days from its last pass (`ValidDays`), renewed by every pass: a domain's record found, a typed IP's
  file or name found, the box seeing its IP. The box checks a domain's record and a typed IP's proof again by itself from 7 days
  before they run out (every 6 hours while not found; an expired domain too, since a record found is a new proof).
- **INV-13** The box's own IP stays proven for 90 days from the box's last sighting of it, wherever the box goes out now. An IP it
  does not go out through now (a second Internet line, a router that balances two lines, a failover, an address the provider took
  back) is still proven and scannable by every step until its days run out: there is no "not current" state, no overlap rule and no
  own-IP proof handed to an executor. A sighting only renews it (INV-4), made by the detection and a person's check, never by a scan;
  reading the proof asks the network nothing
  (`TestContract_INV13_AnIPTheBoxNoLongerGoesOutThroughIsStillProvenAndScannable`).
- **INV-32** A domain is proved by its own TXT token (`vedette-verify=<token>`) on the name, on `_vedette-verify.<name>`, on a
  parent name up to the registered domain, or by a verified ancestor target (`core/domainfence`). Proof is checked with
  `proof.go` only. The record is read through the box's resolver; when that answer (records or no such name, never a failed lookup)
  proves nothing, from the zone's own name servers (every NS of the registered domain, at most 8, asked without recursion; every
  server that answers with authority from the registered domain's own zone must serve it, never through a CNAME or a wildcard:
  `domainfence.Owned`, `TestOwnedAsksTheZonesOwnServers`). The token is random; no executor derives or checks it, and a scan does
  not read the record: only a check (a person's, or the box's own re-check, INV-4) does.
- **INV-35** A public IP the customer types is listed at once but never scanned before its proof is found: its token file
  `/.well-known/vedette-verify.txt` served on the IP, or forward-confirmed reverse DNS to a name under a domain the box proves. Then
  it holds 90 days from its last pass (INV-4); a scan reads that stored proof (INV-1).
- **INV-6** A domain target is a bare domain name and never a public suffix.
- **INV-12** `CheckScannable` and `ScannableIP` are the only way the scan module asks whether an external target may be scanned; both
  read the stored state (INV-1). `ScannableIP` says an address is a proven IP target: a public IPv4, not on the exclusion list (INV-31),
  of an IP target whose gate passes.
- **INV-31** Scan speed and exclusions come from the shared safety block (`ScanSafety` port), the same one LAN scans use.
- **INV-39** Domain targets form a tree (a subdomain under its nearest domain target, never across a public suffix); every name
  under a domain is scanned by exactly one target. `settleTree` is the one writer of `parent_id` and `child_target_id`.

**Consent**
- **INV-7** The commitment is recorded by the first Scan now of an admin with two-step sign-in, with exactly the sentence shown and
  its version (`exp_consent`, kind `commitment`, plus an audit row in the same transaction). An older version counts as none.
  Setting up automatic scans never records it (its sentence is about a scan a person chooses): automatic scans set up before it
  wait, and their status says so ("Waits for an administrator's first Deep scan now.").
- **INV-17** Without a commitment: an operator gets `commitment_required`; an admin without two-step is asked to set it up first;
  nothing is written either way.
- **INV-26** The testing terms are accepted by default: adding a target is the confirmation that it is the company's and that the
  person is authorized to test it in depth, so every scan of a proven target is a deep scan and a scan a person starts runs the
  disruptive checks too (`Target.mode`, always full with every group). There is no acceptance step, no stored acceptance that changes
  a scan, and no refusal for carrier-grade NAT; withdrawing the terms is deleting the target. The text (`TermsVersion` 2026-12-11,
  pinned by `TestTermsTextIsPinnedToItsVersion`) is shown with the target (`TermsNotice`); an acceptance an earlier release stored
  stays as history and changes nothing. What a run may send is decided by the settings of its set (INV-52) and by nothing else:
  `runMode` narrows what the terms allow by them, and `ModeNow` is `runMode` of the stored target for the run's set (no step asks
  who started the run). The disruptive checks have no address restriction: on a domain's run every public address of its names
  gets the run's mode (`deepGate`), an address that is also an IP target of this box taking that target's settings of the same set
  too (`settingsAs`). TermsVersion 2026-12-11 says the box scans a target by itself only when an administrator set up its automatic
  scans, with the checks chosen there, and that a target added before keeps the weekly schedule it was given. A shared address
  (carrier-grade NAT gateway, a typed IP) is a warning on the page (`sharedAddress`, `typedWarning`) and changes no scan
  (`TestContract_Terms_AcceptedByDefault`, `TestContract_INV28_DeepGate_KeepsTheRunsModeForAnyPublicAddress`,
  `TestContract_INV28_Deep_EveryAddressOnce`).

**Rate limits and outbound data**
- **INV-5** Verification by a person is rate limited (429): a domain check every 30 seconds per target; Detect now and IP checks,
  which ask public services, share 10 attempts per hour per box.
- **INV-9** What leaves the box: a proved domain to the CT log (`crt.sh`), the scans themselves to proved targets, and the "my IP"
  checks (INV-2). Each flow is in `PRIVACY.md`. Only the CT log search goes through the box's proxy when one is set (core INV-65);
  scans, DNS and the "my IP" checks go directly, so a network that lets machines out only through a proxy cannot run them.
- **INV-10** Banners, page titles and service answers are untrusted: size-limited, stored as text, parsed fail-closed.
- **INV-11** Public-IP detection runs on the shared schedule `exposure.public_ip` (every 5 to 1,440 minutes, default 60); only an
  admin changes it, and changing it never deletes the IP list.

**Scans and results**
- **INV-38** A scan is a `core/run` run (kind `exposure_scan`, lane `exposure`): queued in the database, one at a time, the queue
  survives a restart. OpenVAS's weekly feed update is no refusal: a scan asked while it runs is queued at once and its run waits for
  the update to end (`waitFeedSync`, the check step says so), then scans (`TestFeedSyncMakesTheScanWaitNotRefuse`).
- **INV-29a** An engine call that did not run says why in one of two ways, never as a failure and never as an intentional skip when
  it should have run: `*NotNeeded` (nothing for it to do in this scan: its module or feature off, the terms or the settings leave
  it out, nothing to scan, no engine of that kind on this install) skips its step with the cause `not_needed`, and the run can still
  end done; `*NotRun` (it should have run: the scan worker away or older than Vedette, the engine's image still downloading, ZAP busy
  or cleaning up, OpenVAS still stopping an earlier scan after the wait for it, no time left) skips or ends its step with its cause
  (`engine_unavailable`, `no_time`; core/run `SkipStepFor`, `EndStepFor`), records the problem, and the run ends partly done, never
  done. A step that needs the results of one that did not run (the templates after service identification, ZAP's active scan
  after its passive one) is skipped with `upstream_not_run`; the steps after one that failed too. A step a stopped or failed run never
  reached is skipped `not_reached`. `TestAnExternalScanWhoseServicesCouldNotRunEndsPartlyDone`, `TestNotNeededStepsKeepTheScanDone`,
  `cmd/vedette` `TestExposureServiceScanReasons`, `TestExposureTemplatesUnavailableReasons`, `TestExposureWeb_HowARunThatDidNotScanReachesThePage`.
- **INV-29b** Exposure's step bounds (service identification `ServicesTimeout`/`FullServicesTimeout`, the templates, nmap's
  disruptive scripts `DisruptiveTimeout`) never count the wait in an engine's queue: the bound goes with the call (`StepBound` of
  its context) and the scanner counts it from when its engine is granted to the call; a call its bound ended is
  `context.DeadlineExceeded` ("did not finish within ..."). While the call waits for its engine, the step that makes it shows the
  queued job's line as its note ("Queued behind … (2nd in line)", `EngineWait`), cleared once the engine is granted. OpenVAS's 90-minute cap starts once an earlier task of Vedette's has
  let go (`runGreenbone`). `TestExposureDeadlinesStartWhenTheScannerIsGranted`.
- **INV-18** Scan now returns 202 after the gate; the gate's errors stay synchronous.
- **INV-37** Results are rows (`exp_host`, `exp_address`, `exp_service`, `exp_issue`), never a document per scan. What changed is
  read from `first_seen`, `last_seen` and `state`.
- **INV-53** An issue goes "gone" only where the engine that reported it read its place (a page, a port, a certificate, a template or
  a script on a port, an address) again in this run, to the end, and did not report it. A step that did not really read a place (no
  page, no answer, cut short, an error, output it could not read, a port it was not given, skipped or lost) closes nothing there,
  never as "scanned, nothing found", and the run says what it did not check (a "Not checked" line or its step's note). Per engine
  (`scanCoverage`, `openVASCoverage`, `writeDisruptive`): ZAP's passive and active alerts only on a page whose report has the page
  (`WebPages`, `WebActivePages`); a report with no page at the address is a "Not checked" line (`notWebNoPage`, `notActiveNoPage`)
  and the active step does not count the page as attacked. A nuclei template only on a port where it ran to the end and found
  nothing, never in a run in which nuclei gave the port up as unresponsive (`TemplateResult.GaveUp`: its no-match lines may come from
  requests that got no answer; one "Not checked" line per port of the step's jobs). nmap's scripts on a port whose service run
  finished, and a finding about the address as a whole only when every port the run was meant to read finished (`ScriptsRan`: the
  address, or `scriptPortKey` "ip|port", a shape no address takes); the disruptive scripts the same way on the ports they were given
  and finished on. A certificate's expiry only when this run read that certificate (`Certs`). An admin page only where the surface
  scan read that very URL at its address (`Result.Read`, `PagesRead`: another name answering on the address says nothing of it) and
  no request of that name on the port got a firewall's block page (INV-48); a page by the address itself also where the deep scan's
  scripts ran to the end on the port and read its page or certificate. Such a certificate or admin page kept on a port seen open is
  named in a "Not checked" line (`heldPageLines`). The comparison with exploited CVEs only where it had what the CVE rests on
  (`matchSource`, `IssueMatch.Web`; an issue stored before it reads its basis from its evidence line, its header from the sentence
  ZAP's comparison added to its description wherever it stands (a distribution's backport note may follow it), and its product from
  the summary's "runs <product> <version>" sentence): a version nmap read only on a service nmap printed a CPE for, and not for a CVE
  its version gap names (`VersionGaps`, by CVE), and only for a CVE the comparison decided on that port: one it looked the port up
  for and could neither match nor prove not to apply (`Matches.Held`: about what the port runs, by the list's key (a vendor's
  "Multiple Products" entry for each product of the vendor) or a row of NVD or of the CVE record naming its vendor and product, and
  undecided whatever the kind: only the product name matched, NVD lists exact releases only, the platform
  is not known…) stays open, named in a "Not checked" line that says what was read and why it is undecided (`heldMatchLines`), until
  a scan can decide it or a person who knows the port runs a fixed release marks it patched (one issue per CVE and port: a CVE held
  by one reading of the port, nmap's or a header's, stays open although the other decided it; while it is held, a domain on that
  address does not reuse the IP target's run there); a port the comparison did not look up (`ComparedPorts`: no
  exploited CVE listed under its name today) closes an issue only once another product than the issue's runs there
  (`productChanged`) (`TestUnread_AnUndecidedCVEStaysOpenAndSaysWhy`, `cmd/vedette` `TestExposureMatcher_HeldPairs`); a version ZAP read in a Server or X-Powered-By header only where that header showed
  a version of the same product that the comparison decided (`webCompared`), or nmap read that product's version on a port the
  comparison looked up, and not for a CVE
  the comparison held there (`webHeld`, `TestUnread_AnUndecidedHeaderCVEStaysOpen`, `TestUnread_AHeaderCVEStaysOpenWhenThePortWasNotCompared`; a WordPress
  component still installed: only where the comparison looked it up, `wpLooked`, and not for a CVE held there, `wpHeld`,
  `TestUnread_AnUndecidedWordPressCVEStaysOpen`), never because nmap
  read another product on the port or the header showed another product (one whose product cannot be told stays open until its port
  closes); a JavaScript library's CVE (basis `js_library`) only where the alert of rule 10003 that showed it would go (its site's
  page read, the path it was seen under not left out, the AJAX spider run again if it found it), with the versions ZAP read compared
  (`webVersionsCompared`). OpenVAS only on an address it scanned to the end, on the ports its task was given (`gbOutcome.given`:
  never a port that stopped answering earlier in the run or that the settings skip), its configuration facts only where they were
  read (`notGBFactsUnread`), and never a result the cap of rows kept out of the scan (`gbCut`: a test the cap left out on one port,
  though kept on another). `unread_test.go` (`TestUnread_*`), `cmd/vedette` `TestExposureTemplatesAPortNucleiGaveUpCoversNothing`,
  `modules/scan/surface` `TestIPScanListsThePagesItRead`.
- **INV-8** (retired) The per-day snapshot and diff endpoints are gone; see INV-37.
- **INV-22** A stored port is opened, kept, closed or retired only from the verdict this scan gave it (INV-45), never from one
  probe: "No longer seen" keeps first and last seen. `open` opens or keeps it. `closed` (missed while the address answered, no sign
  of the network) closes it at once when two probes of this run missed it (the runner's connect and a trusted sweep of every TCP
  port, `sweepTrusted`, on a port of the fixed list; or one of them and a reset to the re-check), else only when the newest scan
  before that gave the port a verdict found it closed too (a scan that did not probe the port gives it none: a failed or untrusted
  sweep checks only the fixed list, a default scan only the ports its service step probed, `Content.Probed`). `filtered` (no answer
  at all to the re-check while the address answered on other ports: a firewall or WAF dropping the box) closes it only as the third
  filtered scan in a row since it was last seen, at least 24 hours after the first. `unreached`, `lost` and `unknown` never close
  it: it stays as it was, and once it was last seen more than 30 days ago it is no longer listed ("not reached for 30 days": not
  counted as closed by the target, no alert, said in the save step and in a line of its address). Until then the services list
  gives it `not_reached_since`: the start of the first scan of the newest unbroken streak of those verdicts of the port (at most
  the bounded read of INV-45's verdict items), null when its newest verdict is any other or it has none (`TestServices_NotReachedSince`). `network` with a syn-ack (the network accepts the port for
  every address) retires it (no longer listed, its issues gone, not counted as closed) only when this scan read the target's own
  answer on that port and found it the network's (INV-44), and no scan ever saw it open over a path the network-path check found
  clean; otherwise it is kept (a port this scan did not probe, or whose comparison failed, says nothing about the target). A row
  with open issues needs a second scan that agrees: it is retired only when the newest verdict before this scan was `network` with a
  syn-ack too; until then it is kept and a line of its address says so. Every row a scan no longer lists without the target having
  closed it (the network's, not reached for 30 days) is named in a `network_path` line of its address, the first of the target's
  lines, so a wrong retire is never silent. `network` with a reset (the network refuses the port for
  every address) never closes or retires it: such a network cannot have made the row. Right before the results are written, the
  ports open before that this scan did not see, on the addresses it probed (an IP target, a domain's swept, own-box or by-name
  addresses; not an address that stopped answering, nor a name whose lookup got no answer) and among the ports it may probe there
  (on an address checked by name only, 80 and 443: never more than PRIVACY flow 9 allows without the deep scan of that address),
  get one more TCP connect (`recheckMissed`, `PortProber`: cmd/vedette's liveness check, at most 8 addresses and 32 ports
  each): what each got is a probe of the run. The scans before are read from the run items of kind `verdict` only; items of runs
  older than the model are ignored, which only delays a close. `TestSilentPorts_AWAFThatBlocksTheBoxClosesNothing`,
  `TestSilentPorts_ThreeSilentScansWithinADayCloseNothing`, `TestSilentPorts_AResetClosesAndAnAnswerKeeps`,
  `TestSilentPorts_AnAnswerInBetweenStartsTheSilentCountAgain`, `TestSilentPorts_AnAnsweredOrSilentScanIsNotTheMissBefore`,
  `TestSilentPorts_ASweepMissAndAResetOfTheRecheckCloseAtOnce`, `TestSilentPorts_ManySilentPortsKeepTheirLine`,
  `TestLiveness_ATargetThatStopsAnsweringIsSaidAndIsNotAMiss`, `TestCoverage_AFullPortScanThatDidNotSeeAPortClosesIt`,
  `TestCoverage_AnEmptySweepWithClosedRepliesCounts`, `TestCoverage_AnUntrustworthyFullPortScanNeverClosesAPort`,
  `TestCoverage_AListPortTheRunnerDidNotProbeNeedsTwoSweeps`, `TestCoverage_AScanThatReachedNothingIsNotAMiss`,
  `TestCoverage_EmptyScansWithNoReplyNeverCloseAndRetireAfterThirtyDays`,
  `TestCoverage_EmptyDeepScansWithNoReplyKeepAPortOutsideTheList`, `TestVerdicts_FilteredStreakAndCleanSighting`.
- **INV-44** A port answered by the box's own network is not the target's. Some networks answer a TCP connect on a few ports for any
  destination: a firewall's SIP or SCCP helper on 5060 or 2000 or a transparent or SYN proxy accepts it, an egress filter (an ISP
  blocking 25) refuses it. The vantage of each run is calibrated (`Config.Path`, `PathChecker`; cmd/vedette `exposurePath`: a plain
  TCP connect, closed at once, to 192.0.2.1, 198.51.100.1 and 203.0.113.1, the never-routed RFC 5737 ranges; what two of the three
  get is the network's answer: accepted, refused or nothing): at the start of the run for the fixed list and the ports open before,
  then for each port a scan step finds open, each port once a run. A port the network accepts for every address is the target's
  only when the target's own answer differs from what a never-routed address gets through the same network (`SameAsPath`: for a web
  or TLS port of the fixed list, the TLS certificate, else the status, Server header and title of GET /; for any other port, the
  banner a server that speaks first sends by itself, at most 512 bytes within 2 seconds, nothing sent, its digits folded; a target
  that sends nothing of its own, a client-speaks-first service such as SIP, cannot be told apart from a network that sends nothing
  either and stays the network's; when the network sends a banner of its own there, the target's silence is its own; on a web or
  TLS port, a read of the target that got no certificate and no HTTP answer, a slow page or a failed handshake, compares nothing and
  the check returns an error, however the never-routed addresses ended): a real
  web, SSH or SMTP service behind a transparent proxy is still found, and its row stored before the check is kept. Otherwise the port is left out of the results before any
  engine step (no service, admin page, certificate or script result, no template, ZAP or OpenVAS job) and its verdict is `network`.
  A reset the network gives for every address is not the target's either: the port's verdict is `network`, and the runner's and the
  sweep's resets no longer show the address answered. The run's log says which ports, once each, and the target's "Not checked"
  lines get one line per address of kind `network_path` ("Ports 2000 and 5060 are answered by your own network …, so they were left
  out of the results."; "Port 25 is refused by your own network for every address …"). No check wired: the ports stay as found, seen
  over a path that was not checked (`open_unchecked`). A check that fails: the ports stay as found, their verdict is `unknown`, the
  run is partly done and a `network_path` line says the box could not tell. A row stored open for a port the network accepts is retired
  only when this scan compared the target's answer there with the network's and found them the same, and no scan saw it open over a
  checked clean path (a row stored before the check existed, or the network's own port), and, when it holds open issues, the scan
  before found it the network's too; a row a
  clean scan saw is kept, so a proxy or a SIP helper added later never makes real services and their issues disappear. The save step
  and the run's log say "Ports 2000 and 5060 of <ip> are no longer listed: they are answered by your own network, not by <ip>.", and
  so does the first `network_path` line of that address.
  `TestNetworkPath_APortAnsweredForANeverRoutedAddressIsLeftOut`, `TestNetworkPath_EarlierRowsOfAPortTheNetworkAnswersAreRetired`,
  `TestNetworkPath_NoCheckKeepsTheOpenPorts`, `TestNetworkPath_ManyPortsKeepTheirLine`, `TestVerdicts_ATargetsOwnAnswerThroughAProxyIsOpen`;
  `TestObservationMatrix_EveryRetireIsNamed`; cmd/vedette `TestExposurePathConnectsOnlyToNeverRoutedAddresses`,
  `TestExposurePathComparesTheTargetsAnswerWithTheNetworks`, `TestExposurePathDoesNotCompareATargetsWebAnswerThatFailed`.
- **INV-45** One observation model for an external scan (`observe.go`): every probe source records what it got in the run's probe
  log (the runner, nmap's sweep, the liveness checks of INV-42, the re-check of INV-22, the calibration of INV-44), and one pure
  function, `verdicts`, gives each address and port of the run (a port open before, or open now) one verdict: `open`, `closed`,
  `filtered`, `unreached` (nothing of the address answered, or the box's own IP reached through NAT loopback flipped to resets on
  every port with nothing open: the router answers for itself), `lost` (answered earlier in the run, then stopped), `network` or
  `unknown` (the calibration failed, or a probe step failed or was cut), and each address a rollup (reachable, unreached, lost) with
  a reason: the loopback vantage (the box's own public IP, while it is the box's current egress address) or a block in front of the
  target. Every consumer reads the verdict only: the rows (INV-22), the engines (the open ports; a lost port gets no engine), the
  run's outcome (partly done when a port open before is `filtered`, or any port is `lost`, `unreached` or `unknown`, or a step
  failed or was cut, such as a deep sweep that missed ports the runner saw moments before; failed `unreachable` when the box is
  offline, INV-41; every step of the run that ends partly done or failed, a domain's address step included, is a problem of the
  run, "<step>: <note>" unless a problem said before already covers it (`runsteps.go` `stepProblemLocked`), so a run is never done
  with a step that is not; the deep scan's cap, "Addresses left for the next scans", is a skip by design, said in its own lines,
  and makes no run partly done: `TestRunOutcome_ADomainAddressStepPartlyDoneMakesTheRunPartlyDone`,
  `TestRunOutcome_AddressesLeftForTheNextScansKeepTheRunDone`) and the customer's words: one function (`vantageLines`) writes one line per address and fact from the reason,
  the NAT-loopback hint only for the loopback vantage, "allow this box's public IP <ip> during [deep] scans" otherwise, and the
  run's log and its reason use the same text. The verdicts are the run's items of kind `verdict` (subject `ip:port`, outcome the
  verdict, `open_unchecked` for an open port whose path was not checked). The rows of `TestObservationMatrix` (and its guards:
  every done step has a note, `TestObservationMatrix_ARunIsNeverDoneWithAStepThatIsNot`) are the cases: a new vantage case is a new row first. `TestVerdicts_OneVerdictPerAddressAndPort`,
  `TestVerdicts_ProbesThatMissedAClosedPort`, `TestVerdicts_TheLinesSayTheReason`.
- **INV-41** A scan to which nothing of the target answered while the box could not reach the public IP services either (INV-2,
  one round asked only then) is incomplete: it ends failed with 502 `unreachable` saying the box could not reach the target, and
  nothing is written, so the target keeps the rows of its last complete scan. When the services answer, "nothing open" is a result.
- **INV-42** A target can stop answering in the middle of a scan (the router in front of the box's own IP loses its NAT loopback, a
  firewall or ban list drops the box, a link goes down). Before each engine step (templates, ZAP passive, ZAP active, OpenVAS, nmap's
  disruptive scripts) and before the results are written, the scan checks that the ports seen open earlier in the run still accept
  a TCP connection (`Config.Liveness`: a connect, closed at once, nothing sent; at most 4 addresses and 16 ports each; every check
  is a line of the run's log). A port that no longer answers is lost for the rest of the run: the later engines skip it and the
  step that lost it ends partly done with "Results incomplete: <ip>:<port> stopped answering during the scan."; when it is the
  box's own public IP the note adds the likely cause (the box could not reach its own public address from inside the network: the
  router may not support NAT loopback, or something blocked it), never an IPS without evidence, and never for a typed IP among a
  domain's addresses (scannable, but not the box's). When no port of the target answers
  any more, the later engine steps are skipped with that note. nuclei's own sign counts too: a port where at least half of 20 or
  more templates got no answer (only connection errors, skipped after nuclei gave the address up, or lines about another address)
  makes the template step partly done (inside a domain's address step, that step). Such a run, and a run whose engine image
  is not on the box yet (INV-24, INV-25), ends partly done (`core/run` `Partial`, its first problem as the reason), never done.
  `TestLiveness_ATargetThatStopsAnsweringIsSaidAndIsNotAMiss`, `TestLiveness_APortThatStopsAnsweringMakesTheStepIncomplete`, `TestLiveness_NucleiErrorsOnAPortThatStoppedAnsweringMakeItIncomplete`,
  `TestLiveness_TheNATLoopbackHintIsOnlyForTheBoxsOwnIP`, `cmd/vedette` `TestExposureLivenessConnectsAndSendsNothing`. The
  disruptive step of a domain one of whose addresses stopped answering skips that address and says so ("Not run on <ip>. Results
  incomplete: … stopped answering during the scan."), never "No open port was found"
  (`TestDisruptive_ADomainAddressThatStoppedAnsweringGetsNoDisruptiveScripts`).
  A scan to which no port of an address with open ports answered at all (its verdict `unreached`, INV-45) ends partly done the same
  way, with one "Not checked" line of kind `unanswered` per address: "No port of <ip> (<names>) answered this box. If the site has a
  WAF or firewall, allow this box's public IP <ip> during deep scans." (the box's own public IP gets the NAT-loopback hint instead).
  Its results are written and it is not a miss of any port (INV-22). It is said only of an address this run resolved and probed on a
  port stored open there, while the box reached the Internet: the rows of a name whose lookup got no answer this time are kept
  (INV-27) and say nothing, whatever flags its carried row has, and a light scan that probes a hosting address on 80 and 443 says
  nothing of its other ports (`TestUnanswered_PortsOfANameNotLookedUpSayNothing`). `TestUnanswered_NoPortOfTheBoxsOwnIPAnsweredEndsPartlyDone`,
  `TestUnanswered_NoPortOfADomainAnsweredNamesTheBoxsIP`, `TestUnanswered_ResetsAreAnAnswer`, `TestUnanswered_OnlyRowsOfTheNetworkSayNothing`.
- **INV-43** The deep scan runs its light checks before its heavy ones, so a ban or an overloaded firewall costs only the last
  steps (`scanPlan`, the one source of the order the run page shows): the runner, nmap's sweep of every TCP port with service
  identification and the reviewed safe scripts (`external_full`; the later steps need the ports and the services; with a scan
  container that runs it in two runs, `PortsFirstScanner`, the "Find open ports" step is the port scan of every TCP port alone and
  the service step runs -sV and the scripts only on the open ports it found, without the ports the target's settings skip and those
  the box's own network answers (INV-44); when none is left the service step is skipped ("Not needed: the port scan found no open
  TCP port of this address…") and no second run is sent; a port that opens between the two runs is seen by the next scan; a port the port scan found open that the service run then does not
  see open is neither open nor missed on that scan (no verdict but unknown, never closed on it; the service step is partly done and
  says so, `TestDeepScanNeverClosesAPortItsPortScanFoundOpen`); an
  older scan container (`ErrPortsFirstUnsupported`) gets the one run on every port as before; `TestDeepScanWithNoOpenPortSkipsTheServiceStep`,
  `TestDeepScanReadsOnlyTheTargetsOwnOpenPorts`, `TestDeepScanFallsBackToOneRunOnAnOlderWorker`), the templates,
  ZAP passive, ZAP active, the comparison and the save, OpenVAS, and last nmap's disruptive scripts (`nmap_disruptive`: the dos,
  brute and the login and crash checks, `external_disruptive`) on the open ports the scan found, only when the run allows the
  disruptive checks (the settings of the run's set leave a disruptive group on, `runMode`; an automatic scan only with its
  confirmation, INV-52), on every deep-scanned address of a
  domain too, then the liveness check; skipped with why otherwise. What they confirm is an
  issue of the surface engine in its own key space (`nse-disruptive:`), closed only by a later run of these scripts that finished on
  its port (a finding about the address as a whole: on every port open there, INV-53), never by the first nmap run. `TestScanPlan_TheDisruptiveScriptsRunLast`,
  `TestDisruptive_TheScriptsRunLastOnTheOpenPorts`, `TestDisruptive_SkippedWhenTheRunMayNotRunThem`, `cmd/vedette`
  `TestExposureDisruptiveScriptsRunOnTheOpenPorts`, sensor-active `TestScanDisruptiveRunsOnTheOpenPortsOnly`.
- **INV-46** Each target has deep-scan settings (`exp_deep_setting`, one row per target, removed with it; no row is the defaults),
  the settings of a scan a person starts; its speed and the ports and web paths to skip apply to every scan of the target, its
  automatic scans too (their groups are INV-52's):
  the groups `dos` (off by default), `logins`, `web_active`, `data_change` and `openvas`, a speed (`normal`, `gentle`), the ports to
  skip and the URL path prefixes to skip (two separate lists; one is never turned into the other). They only narrow: `narrow` is the
  last step of `runMode`, so every `ModeNow` re-read takes them, and
  it only clears bits (`ScanMode.DoS`, `Logins`, `Change`, `WebActive`, `OpenVAS`; `Disruptive` is `DoS || Logins || Change`). The
  adapters AND the re-read with the run's mode bit by bit (`ScanMode.And`), so a group turned off during a run is left out from its next step and a group turned on never reaches it; the ports and web
  paths to skip and the speed are read once at the check step and apply from the next scan. Nothing is stopped. A domain's address that is also an IP target of the box takes both targets' settings
  (`deepGate`, `withSettings`; the active web scan of its pages too). Each engine core feeds honours them: nuclei leaves out the
  templates of a group that is off (classified in core, `cmd/vedette` `templateGroup`: a check that can exhaust or crash a service is
  in the denial-of-service group whatever its tags) and every template that can send a request under a path to skip: it runs only
  when every request it can send is known and outside every prefix (`pack.Template.Requests` lists them: every `path:` entry and
  raw request line, inline payload and plain variable values put in), so a later request under a prefix, a path built while it runs
  (an extracted value, a helper function, a variable with no value in the pack, the cut end of a long line; only the target's host,
  port and domain parts and random strings or numbers keep a path judged, as they cannot hold "/" or "..") or an index without the
  list leaves it out. A path is held against a prefix as written and as each web server may resolve it (dot segments and repeated
  slashes resolved with the path not decoded, decoded once or fully, `\` and tabs kept or read, `;` parameters kept or dropped), in
  any letter case like the ZAP exclude, so `/res/../admin/x`, `/q/../admin%2f..` and `/Admin/x` are under `/admin`; a value put in
  right after an open percent escape (`%2{{SD}}`) makes the path unknown. The step says how many were left out per port
  and why (`cmd/vedette` `templatePathOf`, `pathsLine`). Redirects: nuclei runs with `-dr`, which overrides a
  template's `redirects: true` / `host-redirects: true` for its http client, so no redirect reaches a skipped path that way; the one
  exception in nuclei 3.11.1 is an `unsafe: true` raw request with `redirects: true` (its raw client follows them), which the pack
  builder lists as unknown, so such a template is left out too (none in pack 2026.12.1). A server can still answer a request outside
  the prefixes with a page that names a skipped path: nuclei does not follow it; nmap's full sweep runs the script groups the settings of the run's set allow
  (`ScanTarget.Groups`: an automatic scan's own, never the deep-scan settings') and its disruptive scripts those of the groups the run allows, decided from the run's
  mode when it starts (`cmd/vedette` `modeGroups`; sensor-active INV-19a), and the ports to skip go to nmap as `--exclude-ports`
  or are left out of its port lists; ZAP's active pass is skipped with `web_active` off, its disruptive rules run with `dos` or
  `data_change` and the host leaves out the class that is off (`no_dos`, `no_change`), the web paths to skip are excluded by the
  host in both passes (host INV-31d; a web scanner that cannot leave them out, `PathExcluder`, gets no ZAP run), an issue of a rule
  the settings left out of a page is never closed by that page (`WebSkippedRules`), and gentle runs ZAP on one thread with 500 ms
  between requests; the surface runner never dials a port to skip and connects more slowly when gentle; nuclei's full jobs run at
  its gentle rate when gentle (the step's bound stretches by `GentleTemplateScale`, within its cap); OpenVAS is skipped with `openvas` off, and its scan config follows the mask of the disruptive
  groups (`levelFor`: the Brute force and Default Accounts families and their two checkboxes with `logins`, the Denial of Service
  family with `dos`, each family read back by itself; `safe_checks` off only when `dos` and `data_change` are both allowed, since it
  gates both: with one of them off the run says both are narrowed for OpenVAS); the gentle speed runs its task with `max_checks` 2 and
  `max_hosts` 1, and its port list leaves out the ports to skip. A skipped port is not observed (INV-45): it is dropped
  from what the runner and the sweep report, gets no engine, liveness check or re-check, and its stored row keeps its state and
  issues (`dropSkipped`, `observation`). The check step names the settings a run used (an automatic run says "This target's automatic scan settings") and
  `exp_scan.summary` (`settings`) keeps them, with the set (`manual`, `automatic`) and the groups the run allowed; every group or step the settings removed says which settings did (`NotBySettings(set)`, the one source): "Turned off in this target's automatic scan settings." on the automatic set, "Turned off for this scan." on the manual set (`TestDeepSettings_LeftOutStepNamesTheSet`). A step the settings left out, from the start or while the run goes, is `not_needed` and never makes the run partly done; settings turned off while the active web scan goes end its step done with "Turned off while this scan ran: N of M pages done." (`TestZapActive_TurnedOffWhileTheScanRanKeepsTheRunDone`). The set a run used is `set` (`automatic`, `manual`) on the scan (`ScanView`) and its report (`ScanReport`), from `exp_scan.auto`, and from the run's trigger when that is NULL (runs before the two sets: a schedule's run is automatic, any other manual; `TestScanSetOf`). A value the box cannot read narrows: a
  toggle counts as off, the speed as gentle, and an exclusion list it cannot parse makes the scan refuse at its check step
  (`settings_unreadable`), so nothing is sent without the person's exclusions. `PUT /exposure/tree/{id}/deep-settings` is an
  administrator's, needs two-step sign-in to turn `dos` on (the one change that adds risk), refuses ports outside 1-65535, more than
  64 ports, a path that does not start with "/" or holds anything but the characters of a URL path, and more than 20 paths, and is
  audited (`exposure.deep_settings`, before and after). `TestDeepSettings_*`, the `settings/` rows of `TestObservationMatrix`,
  `cmd/vedette` `TestExposureGroups_*`.
- **INV-52** A run uses one set of settings, chosen per run when it is queued and never by who started it: a run its schedule
  queued (a due time, or Run once now of the schedule, whoever pressed) uses the target's automatic checks (`exp_schedule_setting`,
  one row per target, removed with it), any other run its deep-scan settings (INV-46). `createScanRun` keeps it with the run
  (`exp_scan.auto`: 1 automatic, 0 manual; anything else is read as automatic), since the schedule can go before the run starts
  (`core_run.schedule_id` is then cleared); `runScan` reads it (`scanExec.set`, `ScanTarget.Set`), and `runMode`/`ModeNow` take it;
  no step asks for the actor. The
  automatic set is the groups of that row (`dos`, `logins`, `web_active`, `data_change`, `openvas`) with the target's speed,
  exclusions and settings problem; no row, or a value that cannot be read, is every group off, OpenVAS too. `dos`, `logins` and
  `data_change` run in an automatic scan only when the row holds a confirmation of the current `RiskAckVersion` (2026-12-11:
  version, the sentence as shown, who, when; all four or none), checked when the run starts and at every `ModeNow`
  (`autoEffective`); without it they are dropped, the check step and the disruptive step say "Risky checks were not confirmed for
  automatic scans, so they did not run.", and they are not listed as turned off. A domain's automatic run that reaches an address
  that is also an IP target takes that target's automatic checks when it has a row, else its deep-scan settings without `dos`,
  `logins` and `data_change` (`settingsAs`). `PUT /exposure/tree/{id}/auto-scan` (admin) saves the schedule (`schedule.SaveTx`; a
  rule it refuses is 400 with its field) and the row in one write with an `exposure.auto_scan` audit row (before and after, and the
  sentence with the two-step method when confirmed); turning `dos`, `logins` or `data_change` on, or keeping one on without a
  current confirmation, needs `risk_ack_version` = `RiskAckVersion` (else 400 `risk_ack_required`) and two-step sign-in (else 403
  `twofa_required`), unless the save turns the automatic scans off (a group newly on is then stored without a confirmation, and
  turning them on again asks for it); with all three off the confirmation is cleared. `DELETE` removes the schedule and the row and
  stops the automatic runs still queued for the target (audited, with how many; the runs that ended stay).
  The node carries `risk_ack_notice` (the sentence with the target in it; a domain's adds its provider's testing policy). The
  migration's rows keep what scheduled scans did before (no risky group, OpenVAS as the deep-scan settings said), so an existing
  target's automatic scan never sends more than before (nmap's full sweep sends fewer scripts: none of the login and data-changing
  groups). `TestAutoScan_RunModeBySet`, `TestAutoScan_RiskyChecksRunOnlyWithACurrentConfirmation`,
  `TestAutoScan_WithoutChecksAnAutomaticScanRunsTheSafeChecksOnly`, `TestAutoScan_AnUpgradedTargetSendsNoMoreThanBefore`,
  `TestAutoScan_AnotherTargetsAddressTakesItsSetOfTheSameKind`, `TestContract_AutoScan_RiskyChecksNeedTheConfirmation`,
  `TestHandlers_AutoScan`, `TestMigrations_ScheduleSettingsKeepWhatScheduledScansDid`,
  `TestAutoScan_AQueuedAutomaticRunNeverTakesThePersonsChecks`, `TestAutoScan_AnIPTheBoxStillUsesKeepsItsRiskyChecks`.
- **INV-47** A domain's deep scan reuses the address-level layer of a fresh deep scan of the same address (`reuse.go`), so a name
  that points at an address scanned a moment ago as its own target (203.0.113.5 as an IP target, then example.com on it) does not
  send the same port sweep, nmap -sV and scripts, OpenVAS and disruptive scripts again. Per address, after `deepGate` passed: the
  source is the newest finished run of the IP target whose value is the address, and it is reused only when it is a deep run that
  ended done (never a partly done, failed or stopped one), started within 24 hours (`ReuseWindow`) and not after now, it recorded
  its set and the groups it allowed (`exp_scan.summary.settings.set` and `.groups`: a run stored before the sets is never a source),
  the IP target's settings of that set were last changed before it started (`settingsChangedAt`: the deep-scan settings, and for an
  automatic source its automatic checks too), its port and service steps ran, its recorded settings allowed at
  least what the step allows now (`scopeCovers`: no group turned off that the step has on, no group the step has on that the source
  did not allow, the normal speed unless the step is gentle, every port and web path it skipped skipped by the step too), and its OpenVAS and disruptive steps ran when the step would
  run them now on an address with open ports. Every open port this run itself found at the address was seen by the source (else the
  address changed since). A reuse never reports what the domain's own terms and settings would not have found (`reuseNarrower`):
  when it would take a script finding and the source's full sweep ran the scripts of a group the step's settings turn off, or an
  OpenVAS or disruptive-script finding and the source's run allowed a disruptive group the step does not have (its full sweep,
  OpenVAS config and disruptive scripts follow the groups it recorded, whichever set it ran with), or a script finding when the
  step skips a port and the source skipped none (the full sweep leaves out the scripts that follow ports another service names once
  a port is skipped), the address is scanned; so is it when the step skips every open port the source saw and a finding would be
  taken (the step would send nothing there).
  A reuse never closes or reopens anything by itself (`reuseKeepsRows`): when the domain
  holds an open port there the source did not see, an open address-level issue (nmap's scripts, OpenVAS, the comparison with
  exploited CVEs) it did not report, or one gone or marked patched or mitigated that it did report, the address is scanned as
  before; the reused findings are written as the domain's (`issueIn.reused`: added and kept, never opened again), and the comparison
  closes nothing on reused services. Every doubt (a row that cannot be read, a run of an older release without its settings) scans.
  The web layer always runs for the domain: the templates again with the domain's step (a template job's host is the address
  itself, as in every deep step), ZAP by name, the certificates by name.
  OpenVAS is not split: its task scans the address with one config, with no host name, so its network and service checks cannot
  be taken apart from its web checks; the whole OpenVAS result of the address is reused, and ZAP and the templates are the
  domain's web checks. Nothing is sent to the address for the reused layer but the liveness checks before the web layer (INV-42).
  The address's step says "Reused from the deep scan of <ip> at <time>" with what was reused, the OpenVAS and disruptive steps say
  it for that address, and a run item (subject `run`, outcome `reused`) links the source run's page; the address counts as
  deep-scanned, with its last deep scan the source's start. Only an IP target's run is a source (another domain's run of the same address
  is not). `TestDomainReuse_*`.
- **INV-48** A web application firewall or bot protection can answer the box itself with a block or challenge page (HTTP 403, 406,
  429, 503, F5's even 200) instead of dropping it; a web engine would then test that page, not the site. The runner's check by name
  already read GET / of each page: `modules/scan/surface` (`wafOf`) tells such a page by what only the firewall writes, from
  wafw00f's plugins and nuclei's waf-detect template (the text of its block or challenge page; a header it sets only on what it
  blocks, such as Cloudflare's `cf-mitigated: challenge` or AWS WAF's `x-amzn-waf-action`; the Server header or cookies of its
  own edge only with 403, 406 or 429), and names the firewall (`Content.Blocked`); a plain 403 is never claimed, and nothing more
  is sent to find out. The scan then says it once (`noteBlocked`, a "Not checked" line of kind `web`: which pages, which firewall,
  the status, "Allow this box's public IP <ip> in <firewall> during [deep] scans."); ZAP is not sent to those pages (their place
  in the four goes to the next page) and the passive and active web steps end partly done with the line, skipped or not
  (`shortOn`); templates that ran on such a port count as having looked at nothing there (`TemplatesRan` without it), so no
  template issue there is closed, and their step (a domain's address step) ends partly done; the run ends partly done with the
  line. A block page served only to some paths, or only after the attacks began, is not seen by this check.
  `TestObservationMatrix` `external_waf_l7/*`, `TestWAF_*`, `modules/scan/surface` `TestWAFBlockPages`,
  `TestDomainScanSaysWhichPagesAFirewallBlocked`, `cmd/vedette` `TestExposureRunnerPassesTheBlockedPages`.
- **INV-19** Service identification runs before results are stored.
- **INV-20** Exploited CVEs of a service are matched at scan time through findings' matcher (`Config.Matcher`). So are the versions
  of the WordPress components the surface scan read (INV-50): a new exploited CVE shows on them at the next scan. A CVE that stands
  on several ports of one address (two Apache versions on two ports) is a row on each port, with that port's version and evidence,
  so each port's issue is decided by its own service (`cmd/vedette` `TestExposureMatcher_EveryPortOfAnAddress`): each port is its
  own asset to findings' matcher, so every outcome, and every proof that a CVE does not apply, is that port's own.
- **INV-23** nuclei templates run only for exploited CVEs matched on a service identified in this run.
  A deep scan's templates speak HTTP to a port whose name nmap gives as a web service (`schemeOf`) and also to a port nmap could not
  name a web service ("ssl/unknown") when the same scan's page request on it got an HTTP answer, https with TLS or a certificate
  (`schemeFor`, `TestSchemeForAWebPortNmapCouldNotName`): ZAP reads the same answer, so the two engines agree on which ports are web.
  On a web port a deep scan sends, after the technologies templates: the KEV templates of the port's exploited CVEs, the templates
  with a product tag found there, and the checks of every web port that
  core chooses from the index (`cmd/vedette` `everyWebPort`), each only when every request it can send is a known GET or HEAD
  (`pack.Template.Requests`) and never of the login or denial-of-service groups: the exposure checks of the database web consoles
  that the active web scan never enters (host-api §6.15a; tags `phpmyadmin`, `adminer`, `phppgadmin`, `pgadmin`, `webmin`, `mongo` on
  a panel or misconfiguration check, at their own set: the deep ones on every deep scan, the disruptive ones with the disruptive
  checks and the data-change group), so an exposed console is reported though ZAP leaves it alone (phpMyAdmin's checks are all of the disruptive set: such a console is
  reported only with the disruptive checks and the data-change group on); and nuclei's generic attack
  checks (`http/vulnerabilities/generic/` of the disruptive set, no product tag, data-change group: reflected XSS, local file
  inclusion, CRLF, error-based SQL injection, host header injection, an exposed `.env`), which leave core only when the run's mode allows the disruptive
  checks with the data-change group (`tplFilter`; a run the box starts by itself has none), whoever started the run. Pack
  2026.12.1: 9 generic attack checks of 114 request lines, 5 console checks of 49 lines beyond the generic ones (1 of 2 lines in the
  deep set) (`TestExposureEveryPort_TheChecksArePinned`, `TestExposureEveryPort_Budget`,
  `TestExposureEveryPort_OnlyWithDisruptiveAndChange`); then, on https, the TLS checks. Once every port ran that, a second pass
  sends each web port the checks every web port gets (`laterPlan`): the pack's generic templates (the exposure, misconfiguration,
  panel and miscellaneous folders, no product tag: no detection can choose them), and only with the disruptive checks and the
  data-change group the deep checks of a product's flaw that nothing on the port can name (`undetectedCheck`: not generic, no product
  tag, every request a GET or a HEAD), within the port's cap. The first pass of every port (its exploited CVEs' and found products'
  templates) runs before any second pass; when the step's time runs out or a run fails in a first pass, a line names the ports whose
  second pass was not sent. Every deep http check of the pack has one of these ways, and the counts sent blind are pinned (`cmd/vedette`
  `TestExposureFull_EveryDeepCheckHasAWay`, `TestExposureFull_TheChecksOfEveryWebPortComeInASecondPass`,
  `TestExposureFull_ASecondPassNotSentIsSaid`). Of a port's results the 128 kept are the matches of its exploited CVEs first, then the
  other matches by severity (`sanitizeTemplateResults`, `TestSanitizeTemplateResults_TheCapKeepsTheStrongestMatches`).
- **INV-24** ZAP runs passive (baseline, GET only) on services that answered HTTP on a target that passed this run's gate (INV-1). Its
  image is fetched when the module is switched on and at the box's start with the module on (`PrepareEngines`, the host's
  `zap.prepare`), so the first scan does not find it missing; a scan whose ZAP image is still downloading (`*NotRun`, `engine_unavailable`)
  skips its web steps with "the ZAP image (about 1.2 GB) is still downloading to this box; it will run in the next scan." and that
  cause, and ends partly done (INV-29a). `TestEngineImage_AStepWhoseImageIsDownloadingIsSkippedAndTheRunSaysSo`, `TestEngineImage_TheModuleOnFetchesTheImages`.
- **INV-24a** ZAP's **active** scan (`ActiveWebScanner`, host `zap.active`) runs after the passive baseline, only on the pages that
  baseline read in this run, of a proven target, when the settings of the run's set leave `web_active` on (a person's scan its
  deep-scan settings; an automatic scan its automatic checks, off unless an administrator turned it on there, INV-52), with the mode
  and settings read again right before each page (`ModeNow`). A run whose settings turn it off keeps the passive baseline only and
  says so in one line ("Active web scan (ZAP): " and the set's sentence, INV-52's settings above) on the scan and as the note of its run step
  "Active web scan (ZAP)", skipped. The disruptive rules of the host's rule split (denial of service, data-changing checks, SQL injection's boolean
  and UNION payloads, the hosting provider's metadata service, remote file inclusion's third-party URLs) and form posting run on
  every page of the scan when the run's mode allows the disruptive checks (`runMode`: a disruptive group left on in the settings of the
  run's set; in an automatic scan only with its confirmation, INV-52), the pages of a domain on hosting or a CDN included. The host
  keeps its own bounds (below) and asks for no grant: the settings of the run are the decision. When the host runs a page without them (`WebScan.DisruptiveRefused`), the page
  counts as a page of a pass without them (its alerts are not disruptive and close no issue of a disruptive rule) and the scan's
  line and the step's note say why in the host's words. ZAP's context includes the page's origin (anchored to scheme,
  host and port; ZAP adds its own unescaped "<url>.*", which a look-alike name matches); the boundary is the host's network fence
  (that address and port only, no DNS, the one name pinned). Bounds: 21 minutes a page (the host's own 20: spider 2 minutes, depth 5, 20
  children a node; the AJAX spider 3 minutes when it runs; active rules 12 minutes, 9 after the AJAX spider, 2 a rule, 2 threads, 100 ms
  between requests; a 2 GiB container, 3 GiB with the AJAX spider), 60 minutes for the
  active pass of a scan (a page starts only while a whole page still fits; the rest are named as not attacked). Every page is in
  the probe log before ZAP attacks it, its tool naming the AJAX spider and what it may click (`webActiveToolOf`). A page that reached
  its cap keeps what it found and says it was cut short. A
  stopped scan stops ZAP on the host (`zap.stop`: the container removed and proven gone before it answers). Active alerts are
  issues of the `zap` engine apart from the exploited CVEs (except the active rules that test one named CVE, `zapActiveCVEs` in `zaprules.go`, the
  one table: an alert of 10048, 20017, 20018, 40045, 40048 or 20015 carries its CVE, so the exploited check and the alert see it, but only at medium, high or confirmed confidence: a low-confidence alert stays an issue without the CVE; `TestZapActive_ACVERuleCarriesItsCVEAndAlerts`), one per alert and site (an alert both passes report is one issue), with
  ZAP's risk, confidence and pass in `detail.zap`; an active alert goes "gone" only when the active scan finished on its page again
  (a page cut short, or whose report has no page, does not close one, INV-53), never because a scan without the active pass read the page; an alert of a rule the host runs only
  with the disruptive rules (`ZapActiveResult.disruptive_rules`), found by a pass that ran them, carries `detail.zap.disruptive`
  and goes "gone" only after a later active scan that ran them again (a pass without them keeps it open); an issue of a rule of the
  host's disruptive class (`ZapActiveResult.rough_rules`, `WebScan.RoughRules`) waits for such a scan whatever it was stored with, so
  the time-based SQL injection rules that joined the denial-of-service class (their sleep runs once per row a query reads) never close
  their older issues in a scan that did not run them (`TestZapActive_ARuleThatJoinedTheDisruptiveClassKeepsItsIssueOpen`). An active page asks the host
  for ZAP's AJAX spider (`ZapActiveArgs.ajax`; a headless browser after the spider, so the links and requests a page's scripts
  build are attacked too) only when its spider posts forms (the disruptive rules with the data-change group) and the target is not
  gentle (`ScanTarget.WebAjax`): it clicks links, buttons and form fields, never an element whose label, link, class or icon names
  a destructive word; the host runs it only on a box with the memory for it, read right before the run (host INV-31a), and says
  what became of it (`WebScan.Ajax`); the probe log's tool says whether it may run before anything is sent. Every pass, passive
  and active, runs the host's link guard (host spec §6.15): no spider, AJAX spider or active rule requests a link or form whose
  label or address says it deletes, resets or signs out, nor any URL with an address word (`GuardURLWords`, the host's own)
  (measured: the passive pass alone followed a test app's "Reset DB" link and dropped its database), and a guard that did not keep
  working stops the run's requests. Core keeps open an issue seen at a URL the guard left out (`WebScan.GuardSkipped`,
  `Content.WebGuardSkips`: the issue's path is the skip's path in any case; the host keeps a skip with a query only when ZAP never
  requested its path; a partial skip, the root or the page whose destructive form's submission was blocked, keeps only an active
  rule's issue) or, on a site whose pass ran the guard (`WebGuardSites`), at a path with an address word; closes no web issue
  of a page whose guard is not `armed` (`WebGuardFailed`, with the page's line: it did not start, failed, stopped, or left out more
  than it can list); and says in one line of the run how many links were left out with at most three of their paths, never a query
  or a segment that may be a token (`TestWebGuard_ALinkTheGuardLeftOutKeepsItsIssueOpen`,
  `TestWebGuard_APathWithAnAddressWordKeepsItsIssueOpen`, `TestWebGuard_OneLineSaysWhatWasLeftOut`). A page attacked
  without it says why in one line, with the memory the host read and the least it runs it with (its own numbers), or that its
  browser loaded nothing. Every active alert of a pass that ran it, and every passive alert of a one-run page that the passive
  report written before the browser started does not have (`markAjax`: all of them when that report is missing), carries
  `detail.zap.ajax` and goes "gone" only after a later scan whose same pass ran the AJAX spider again (`WebAjaxPages`,
  `WebActiveAjaxPages`), AND the disruptive rule above; a passive one also when the AJAX spider never runs on the page under the
  run's settings (the active scan off, no form posted, gentle) or the active scan never attacks it (`WebNoAjaxPages`), else it
  would never close. An issue keeps the mark when a scan reports it without unless that scan's sample pages cover every stored one
  (`keepAjaxMark`: no close and re-open between runs with and without it). The active scan never attacks, and never runs in one
  run with its passive scan, a page that is an admin console at the root of its site (`webConsole`: the surface scan's admin row
  of risk danger of the page's own site, or for a page by address of its address and port; what the deep scan read on the port
  matched in `content/adminpages` as admin and danger, only when the address and port serve that one name: database and server
  consoles, firewalls, routers, NAS, CI and container consoles), nor a page whose root this scan did not read (no page request
  answered there and no title, Server header or redirect read): its passive scan runs, and one line names the page and why.
  `TestZapAjax_*` (`zapajax_test.go`). The active pass is one step of the run (`zap_active` in `scanPlan`, right after the passive
  ZAP step, in a deep scan's plan only): while it runs its note is the page it attacks; it ends with the pages attacked of those it
  takes, with or without the disruptive rules, the alerts and the pages cut short at their limit, or is skipped with why. Tests:
  `zapactive_test.go` (`TestZapActive_*`), `cmd/vedette/exposureweb_test.go` (`TestExposureWeb_Active*`,
  `TestExposureWeb_AStoppedScanStopsZAPOnTheHost`).
- **INV-24b** One ZAP run per page for both scans: a page whose active scan the run takes anyway (`aheadCall`: the checks of
  INV-24a and `activeTarget`, made right before the run: the settings of the run's set read now, the port not
  skipped, the whole run (`CombinedScanTimeout`, 25 minutes) fitting in the active pass's 60 minutes counted from the first such
  page, the passive and active web paths to skip the same) runs
  its passive and active scans in one ZAP run (`CombinedWebScanner`, host `zap.active` with `passive`): one probe-log row for both
  before it starts, one ZAP start and one spider. The passive step reads its passive report as it reads the baseline's; the active
  pass takes the active outcome (`Content.webAhead`) instead of running the page again, keeps only the alerts of the rules the host
  ran (`WebScan.Rules`; the rest of that report are the passive alerts of the same run), and ends its step as before. The passive
  results stand when the active part ends without its report (`ErrActiveTimedOut`, or another error: the active step's line says
  the page's active results are not known). A surface scan, a run whose settings turn the active scan off (an automatic scan unless its checks turn it on) and a scanner
  without it run the baseline alone; a host that refuses the run before starting (`ErrNoCombined`, older than `passive`) makes
  the rest of the pass run the baseline then the active scan as before. A one-run page whose passive report gives no page or cannot
  be read is not taken by the active pass and says so (`notActiveNotRead`); nothing of it closes. The passive check line says
  which pages were read by the active scan's spider (which sends forms) instead of "no form sent". The passive report of a one-run
  page is written after its AJAX spider; the alerts it has that the report written before the browser does not are marked as
  found with the AJAX spider (INV-24a). `TestWebCombined_*`,
  `TestExposureWeb_Combined*`.
- **INV-25** Greenbone (OpenVAS) is optional and on by default: until an administrator turns it on or off (`exp_setting.greenbone_by`
  stays NULL), it counts as on, and it starts only once it has something to scan (`gbWanted`): a proven target (a verification that passed, or a
  box IP the detection saw) and
  the box at or above the preflight floors (`GreenboneMinMemory` 6 GB, swap 2 GB below 8 GB, `GreenboneMinDisk` 30 GB free: about 7 GB of images, a
  second image set kept while an update runs, and the feed; first start measured at about 10 minutes to load the feed). Before that the setting reads `waiting` (or `off` with the preflight's
  reason on a box below a floor), nothing is downloaded and no memory is taken; reading the setting never starts it; the first proof of a target
  starts it; an administrator's choice wins either way (turning it on starts it at once, turning it off keeps it off)
  (`TestGreenboneIsOnByDefaultAndWaitsForTerms`, `TestGreenboneOnByDefaultStaysOffOnASmallBox`). It runs as its own unmodified project beside Vedette and is
  driven over GMP. Each address has a time cap (INV-25a). Its probe log row, written before the task starts, is completed once the
  scan ended: `matched` (results), `not_matched` (it scanned, no result), `not_run` (it never started scanning); a failure, a stop
  keeps `no_response` (`TestGreenboneProbeRowSaysHowTheScanEnded`). An OpenVAS issue's
  description is Greenbone's own text of the result: the test's summary, the detection result on the host, insight, affected
  software and impact, plain text with its lines kept, at most 1,500 characters (`TestOpenVASDescriptionKeepsItsLines`); a result with none names the test
  (`TestContract_INV25_IssueDetailHasGreenbonesDescription`). Vedette's scan configs (one per level, defined as data in `gbLevel`) are
  copies of "Full and fast" whose family selection is the base config's own, growing flags and the NVTs it selects in part included;
  a level takes away only the disruptive families (`TestOpenVASTuning_FamiliesAreTheBaseConfigs`). Generic web fuzzing is off at every
  level: its checkbox is off and the three generic directory-traversal NVTs are out of the web family
  (`TestOpenVASTuning_WebFuzzingIsOffInEveryLevel`); the web scan (ZAP) is the web attack engine. The report is read with every
  level and QoD; QoD 70 and a severity above 0 stay the cut for every result except a short allowlist of configuration facts
  (`gmpFacts`: SSH password logins, DHE key exchange, BREACH, TRACE, certificate problems; TRACE only from the NVT that confirms the echo, never from the HTTP methods enumeration; read with a second get_reports request for those OIDs only, best effort: the main read keeps its QoD 70 filter and caps), each a Low issue with a plain
  title and a fix line, no CVE, one per port (`TestOpenVASFactsHaveTitleAndFix`, `TestOpenVASTuning_ConfigurationFactBecomesALowIssue`).
  Each Greenbone service has a memory limit (`deploy/greenbone`).
  OpenVAS enabled but still starting (its images pull when it is turned on) or loading its feed: the step is skipped with why and
  that it will run in the next scan, with the cause `engine_unavailable`, and the run ends partly done (INV-42, INV-29a). An earlier
  task of Vedette's that is still stopping is waited for, asked again every poll, at most 5 minutes (`gbStopBudget`): the scan then
  runs; still there after that, nothing is started and the step fails with the cause `engine_unavailable`
  (`TestOpenVASStillStoppingWaitsThenRuns`). OpenVAS that had nothing to scan in a run (no open port
  on any address, or an address that answers on every port: state `not_run`) has its step skipped with its "Not checked" lines as
  the reason, never done with an empty note (`TestContract_INV28_Deep_OpenVASWithNoOpenPortIsSkippedWithWhy`). OpenVAS that was due
  and never got going (the task stayed queued for 90 minutes, OpenVAS ended it before it scanned, OpenVAS not available, no probe
  log) has its step failed with those lines, and the run ends partly done with them; on a domain, one address that never got going
  does so too, whatever the others did (`TestContract_INV25_OpenVASThatNeverStartedEndsTheRunPartlyDone`). OpenVAS asks no ownership question of its own: the gate decided when the scan started
  (`TestContract_INV28_Deep_OpenVASOnTheDeepAddresses`, `TestContract_INV25_OpenVASScansAProvenIPTheBoxDoesNotGoOutThroughNow`).
- **INV-27** A proved domain's surface: names from the CT log, the domain itself, its MX and NS hosts under it, and a short common
  wordlist. A CT search that gives no answer (asked twice) never stops the scan: the names earlier scans of the target listed
  (`ScanTarget.Known`, its stored names newest first; the runner keeps at most 299 it may scan) stand in for the CT names and are
  looked up and checked like them, so a known name is never taken as gone because the search was silent; the scan says so once,
  a "Not checked" line of kind `ct` (`NotCTDown`: crt.sh did not answer, which names were scanned instead, a name that got its first
  certificate since may be missing, the next scan asks again), and its names step and the run end partly done with it.
  `TestObservationMatrix` `ct_down/*`, `modules/scan/surface` `TestCTFailuresKeepScanningTheKnownNames`, `cmd/vedette`
  `TestExposureRunnerScansTheKnownNamesWhenCTIsDown`. More names than one scan reads stays a refusal (`TooManyNames`); a resolver
  that gives no answer for the domain itself stops the scan (`ErrDNSDown`).
- **INV-28** Deep scanning of addresses of names under a domain happens in every scan of a proven domain (the terms are accepted by
  default, INV-26): each public IPv4 address its names resolve to is scanned once at the run's mode, with no name lookup, CNAME rule
  or ownership check of its own; a private address or IPv6 is never sent anything.
- **INV-29**, **INV-30**, **INV-34** A running scan shows its step's progress; each engine step keeps its outcome and one sentence;
  a scan is named by its start and shows its end. Its run lists every step of its plan (`runsteps.go` `scanPlan`: the check, the
  surface step, nmap's port discovery and service step for an IP, a step per deep-scanned address of a domain, nuclei, ZAP passive,
  ZAP active (deep), the comparison and save, OpenVAS, nmap's disruptive scripts (deep, last: INV-43)) from the moment the plan is known, each one queued, running, ended or skipped with why; a step counts
  as one ("3 of 8 steps"), a running step's note is where it is (the engines' progress reports, at most every 3 s), each start and end
  is a log line, and the steps the run ends before are skipped as not reached. Every probe of the scan names its run
  (`RunIDOf` of the scan's context, set with `WithRunID`; `scan_probe.run_id`), the safe templates' rows too.
- **INV-33** Admin and VPN pages are named from one fingerprint table (`content/adminpages/adminpages.json`), shared with the scan
  module.
- **INV-36** A target is scanned by itself only through its schedule `exposure.target:<id>` (at most every 6 hours; admin only),
  which an administrator sets up with its checks (`PUT /exposure/tree/{id}/auto-scan`, INV-52). Nothing saves one by itself: not
  adding a target, not the start of the box (the owner's default, weekly on Monday 02:30 in the scan window, is only what the editor
  proposes). Targets added before 2026-12-11 keep the schedule they were given. When the detection adds a new IP of the box and an
  earlier IP target of the box has a saved schedule, the new target takes over that rule (on or off, paused, as it was) with its
  safe checks only (OpenVAS as that target had it, no risky group, no confirmation), in the detection's write, audited
  `exposure.auto_scan` "carried over from <ip>" (`carryAutoScan`); when the box no longer goes out through that earlier IP, its
  risky checks (`dos`, `logins`, `data_change`, `web_active`) are turned off and its confirmation cleared in the same write, audited
  "risky checks turned off: the box no longer goes out through <ip>" (the address may go to someone else while its proof holds). The schedule goes with its target. Run once now of a schedule
  nobody saved is skipped. A due time is queued only when `scheduledBlock` passes (scanning set up, the module on, then
  `targetBlock`: the target switched on, proved, confirmed, not on the exclusion list, readable settings); else it is skipped with
  that reason. What a scan finds new is announced once. `ScheduledTargets` lists the targets that schedule would scan now
  (`targetBlock`) and whether their automatic scan keeps OpenVAS (`runMode` of the automatic set); Settings › Scanning reads it
  for the next run of the zap and openvas cards (core INV-40). The node's `auto_scan` is one status decided by `autoStatus` from
  the schedule, the newest run it started and `scheduledBlock`: none (no saved schedule), off, failed (that run failed after the
  last skip; its error), warn (the reason a due time would be skipped, "Waits for an administrator's first Deep scan now." without
  the commitment, a pause, no next start, the proof running out before the next start with its last check failed, a risky group
  whose confirmation is not current: "Confirm the risky checks again: the confirmation changed."), else ok; `risky` is a risky group
  that will run. `TestAutoScan_StatusEveryBranch`, `TestAutoScan_StatusAndTheDueTimeShareTheirChecks`,
  `TestSchedule_NoTargetGetsOneByItself`, `TestAutoScan_ANewBoxIPKeepsTheAutomaticScansOfTheEarlierOne`.

**Targets and issues**
- **INV-14** Removing an IP can put it on the ignore list (at most 200), in the same transaction.
- **INV-15** A target's open-ports preview holds at most 20 services.
- **INV-16** The gateway line says which device probably answers the open ports of the box's own public IP.
- **INV-40** Issues are handled in the findings vocabulary (`patched`, `mitigated`, `accepted` with a last day from tomorrow to
  365 days ahead, `not_relevant`, `false_positive`); an accepted issue reopens after its last day.

- **INV-48** (#1516) **A scan's report** (`scanreport.go`). When a scan that wrote its rows ends (done, partial or stopped), the
  box reads what it left and keeps it in `exp_scan.summary.report`: the services opened during the run and the ones it closed, the issues
  opened during the run (an exploited CVE marked, `Config.Exploited`), the risky services open to the Internet (remote desktop and shells,
  Windows file sharing and RPC, databases and caches, Docker API, Telnet, FTP, SNMP: by the probe's service name, else by the port when no
  probe named it; a report line, never an alert of its own), and the open issues by severity with the 50 most severe. Rows of every target
  the run saw last (`last_run_id`) count, so a domain's report holds its children's names. The first scan of a target is its baseline:
  nothing is new or closed. The report is not read again later: the run page shows it as it was (`GET /exposure/scans/{run_id}/report`,
  404 `no_report` while the scan runs or when it wrote nothing). When the target's deep-scan settings turn `report_email` on (off by
  default; migration 0004), the report is mailed after each scan, scheduled or Scan now, through `Config.ReportMail` (cmd/vedette:
  notify's report mail to the email channel's own recipients, PRIVACY flow 5), and how it went is kept with it (`emailed`). A failure
  to build, store or mail it never fails the scan. `TestScanReport_KeptWithEachScanAndEmailedWhenAsked`, `TestScanReport_RiskOf`.

- **INV-49** (S-SCAN-4; `forecast.go`, `scan.go` `scanBlock`, `scanrun.go` `scanQueueable`/`scanRepeat`; core INV-41): **a person is told what Scan now would do before pressing it, and a forecast writes nothing.** `ForecastScan` (core's `GET /runs/forecast`, action `external_scan`, operator's) is `StartScan` up to its first write: the gate, the shared safety block (`scanBlock`), the module being on and not switched off (`scanQueueable`) and the repeat rules (`scanRepeat`: 409 `busy` while a scan of the target is queued or going, with that run as the run in the way, and 429 `rate_limited` within `ScanEvery`, forecast as `rate_limited` with the seconds until it may be asked again), all read by the functions the press calls, then `core/run` `Forecast` places the run (one scan at a time: another target's scan holds the lane) and words it with the summary a queued run shows. The refusals come back as the same errors the press returns, so the words are the press's; an administrator's first scan of a target with no commitment is not refused (that press is the confirmation) and the forecast records none. No run, audit row, consent or `exp_scan` row is written (`TestForecastScanNowAfterAndBusyWithTheSentenceOfThePress`, `TestForecastScanRefusesWhatThePressRefuses`).
- **INV-50** (S-EXP-2; `wordpress.go`, `writer.go`, `reuse.go`; `cmd/vedette` `wpcomponents.go`) **The versions of WordPress and of the
  exploited plugins and themes on a target's WordPress sites are compared with the exploited CVEs, and their issues close only where a
  later scan read them again.** cmd/vedette asks the surface scan about the plugin and theme folders of the exploited list's entries
  that target WordPress (CPE target_sw `wordpress`: `content/wpcomponents` first, then the folder the CVE's references name; one folder
  can carry several CPE names; a folder only a CVE record names (feeds' rows `wordpressplugin:<slug>`, `wordpresstheme:<slug>`) needs neither and is asked about only when the site's pages link to it (`WPComponent.OnlyIfLinked`: the request cap of a site is never spent on the folders records name; `TestWordPressFoldersOnlyARecordNamesAreAskedWhenLinked`); a product neither names is a "Not checked" line naming it, and the log line `exposure_wp_missing` with
  the count), with the target's skipped web paths and, on a domain's scan, for a site at an address that is also an IP target of this
  box, that target's skipped ports and web paths and speed too (`IPTargetWebSettings`, read like `deepGate` reads them; a site on a
  port it skips is not read, `Stopped` `port`, the "Not checked" line "WordPress at <site> was not read: its address is also an IP
  target of this box, and that target's settings skip port <port>."; settings that cannot be
  read → the site is not read, `Stopped` `settings`, the "Not checked" line "WordPress at <site> was not read: its address is also an IP
  target of this box, and that target's stored deep-scan settings cannot be read. …"); a plan that cannot be built leaves the components
  out and the scan says so. What
  the reads found (`Content.WebComponents`, `Content.WordPressSites`) is untrusted and only in memory: `sanitize` keeps the rows of a
  site the reads covered, slugs `^[a-z0-9][a-z0-9_-]{0,99}$`, versions `^[0-9][0-9A-Za-z.\-]{0,39}$` (another form: installed, no
  version), the file read on the row's own site; a row it drops leaves its site not finished (every site, when the row names no site
  of their form), so nothing closes on a reading that was not kept. When the scan is saved (`withVulns`, after `withWebVersions`), each component with a
  version is compared once per CPE name, one Matcher call per component (`cpe:2.3:a:<vendor>:<product>:<version>:*:*:*:<sw_edition>:wordpress:*:*`,
  the adapter `cpe23` takes a full CPE 2.3 string), a plugin's version being the higher of its readme's Stable tag and first changelog
  version. A CVE matched is a row ("Version in range", never confirmed) whose summary names the file read; a CVE already listed for the
  same address, port and CVE is not listed twice. A component installed without a readable version (one the site's page links to is
  never absent: when its file is not there it is installed, version unread), and one the site refused (401, 403) or answered in
  another form, are "Checked" lines, never rows. A component found only because the home page links to it (its file missing) is
  found while the page links to it: its `info` issue may close when the page stops linking it (a finished read then takes it as
  absent) and open again when the page links it again; its exploited-CVE issue is not affected (a CVE is matched only on a version
  read from the file, which such a component does not have); a matcher missing or failing is a "Not checked" line. Each site
  has a line of components asked, found and CVEs matched, and a "Not checked" line when its reads stopped (a firewall's block page,
  429, 503, failed connections, the request cap, the time) or the target's settings skipped paths. A site whose WordPress is under a
  path (`Stopped` `subpath:<path>`, the surface scan sends it nothing) has only the "Not checked" line "WordPress under <path> on
  <site> was not read: only a WordPress site at / is read." ("under another path" when the path is of no form a line shows). Issues: a component found is an
  `info` issue of engine `surface`, key `wp:<kind>:<slug>@<site key>` (`wp:core@<site key>`), with only a description and evidence
  (the file, the `?ver=` of its assets); a CVE is a `match` issue keyed `<CVE>@wp:<kind>:<slug>@<site key>` (two sites never share
  one), severity as any version in range. The site key is the host (name or IPv4) for http on 80 and https on 443, so the two are one
  site whichever a scan read, and `host:port` on any other port (`wpSiteKey`; `sanitize` keeps one site a key, the sites read
  first: a site whose reads never started, `subpath`, `settings` or `port` (`wpNotStarted`), takes only a place the sites read left
  of the 10 a scan, never one of a site read under the same key). Both are bound to no
  service: the same issue whichever port the site was read on, and a port that closes never closes them. Both go "gone" only when this scan's reads of that site finished, asked about the component, and read it as
  absent or (a CVE) at a version the comparison ran on (`wpCovered`); WordPress itself is no exception: it is asked (`core:`) only
  when the page named its version or `/wp-links-opml.php` answered. A site stopped, under a path or not read, a component left out by
  the settings, not answered, refused, read in another form or without a version keep their issues as they are. So do, until a person
  handles them, the issues of a component that has left the exploited list (it is no longer asked), of a site that is no longer
  WordPress (it is no longer read), of a site whose reads stop at the request cap (70 components a site, `Stopped` `cap`: its reads
  never finish while the list asked is longer) and of a site a scan does not reach because of the cap on the sites read (3 a scan). They are of the site, not the address: a domain's reuse
  (INV-47) never copies them. No new issue field or engine (the API's issue schema is closed).
  `TestContract_INV50_*` (`TestContract_INV50_WordPressCoreGoesOnlyWhenItWasRead`, `TestContract_INV50_WordPressUnderAPathSaysSo`,
  `TestContract_INV50_WordPressHTTPAndHTTPSAreOneSite`), `TestDeepSettings_WordPressReadsTakeTheIPTargetsWebSettings`,
  `cmd/vedette` `TestWordPressPlan_*`, `TestExposureRunnerAsksWordPressComponents`, `TestExposureRunnerHandsTheAddressSettingsToTheWordPressReads`,
  `TestExposureMatcher_CPE23Strings`, `TestExposureMatcher_WordPressComponents`.
- **INV-51** (S-EXP-2; `exploited.go`, `writer.go`, `reuse.go`; `publicissues.go`; `cmd/vedette` `exposurepublic.go`, `exposurematch.go`) **The issues that
  name a CVE of a public target are read by findings, each with how it was found.** An issue states its
  basis: a match issue's own (`version`, `product`, `js_library`, `template`), `template` for nuclei, an nmap script or a ZAP active rule that
  confirmed the finding, `openvas` with the result's QoD (`issueBasis`). Strong (`strongBasis`): a version without a distribution's possible backport, a template, or
  OpenVAS at QoD 95 or more (an active check; a banner's version is 80). A match issue stores how it was matched and an OpenVAS one its QoD in its detail
  (`storedDetail`: `match` with the product, version and first fixed release the matcher read, `openvas`), written at every scan and
  kept by a reuse; `match` also keeps `cpe` (the CPE base the matcher compared, "a:php:php") and `fix` (`IssueFix`: findings' `FixOf` kind, version, channel), which an issue written before has only after its next scan (no migration); the issue lists do not show them (their contract has no such field). An issue stored before reads its basis from
  its evidence line and its backport from its severity (high on a version basis), with no product, version, fix or QoD. A WordPress
  component's issue, bound to no service, takes its site's address and port from its key (`wpSiteOf`)
  (`TestIssues_MatchAndOpenVASKeepHowTheyFound`). **Public issues reach findings:** `PublicIssues`
  returns every issue with a CVE of every target, in every state (open, handled, gone), with no cap and no exploited filter, with the
  fields above plus the target (and its parent), service, host and port, the CPE, product, version, fix, and how it was handled; the
  binary hands it to findings through `findings.PublicSource` (`cmd/vedette/exposurepublic.go`), and findings counts them in its open
  findings, applies its own exploited rule to their CVEs and hands a person's handling back through `HandleIssues` and `ReopenIssues`
  (`TestPublicIssues_EveryStateWithItsFields`, `TestPublicIssues_NoCap`).
## Preconditions and postconditions

- **PRE-1 / POST-1** `StartScan`: operator and INV-1 (first scan of a target: INV-17); when the run ends, its rows are written and
  `exposure.scan.written` is published.
- **PRE-2 / POST-2** `Verify`: operator; a domain by TXT lookup, an IP by one full probe.
- **PRE-3 / POST-3** `CheckScannable` (scan module): whether a target may be scanned now and why not; the TXT recheck is audited
  when its result changes. **PRE-7 / POST-7** `ScannableIP`: true only for an IP target that passes the gate now.
- **PRE-4** Adding, removing targets and the box-IP settings: admin.
- **PRE-5 / POST-5** Detect now: admin, counts as one attempt; 400 `not_public` when every address is refused.
- **PRE-6 / POST-6** `Remove` deletes the target, its rows and its consent (and may ignore the IP); `Restore` removes an IP from the
  ignore list.

## Forbidden

- **FORBID-1** Scanning a target whose ownership is not proved, was withdrawn, or has not passed for 90 days.
- **FORBID-3** A consent tick box or text separate from the first Scan now.
- **FORBID-4** Relying on inventory's LAN scope confirmation for an external target.
- **FORBID-5** Sending internal data (devices, logs) to the CT log or the "my IP" services.
- **FORBID-6** Recording a commitment with a sentence the person did not see, or by anyone but an admin with two-step.
- **FORBID-8** Running a nuclei template on anything but an identified port of a proved target with a matching exploited CVE, or
  sending a probe before its probe log row is written.
- **FORBID-9** Sending ZAP anything but GET requests to the web pages of a target that passed this run's gate.
- **FORBID-10** Starting a Greenbone task before its probe log row is written, or for a target that did not pass the gate.
- **FORBID-11** Sending a deep step to a private address or to IPv6.

FORBID-2 (no typed-in IPs) is retired: typed-in IPs are allowed with proof (INV-35).

## Tables owned (`exp_`)
`exp_address`, `exp_attempt`, `exp_consent`, `exp_deep_setting`, `exp_host`, `exp_ignored`, `exp_issue`, `exp_scan`, `exp_schedule_setting`, `exp_service`, `exp_setting`, `exp_target` (main database; migrations in `modules/exposure/migrations/sqlite`, the schema of a fresh install in `docs/SCHEMA.sql`). No other module reads or writes them: everything goes through the `exposure` service.

## Events

| Event | Subscribers |
|---|---|
| `exposure.scan.written` | response (new open port trigger) |
| `exposure.issues.changed` | findings (counts the public issues again) |
| `exposure.target.verified` | none today |

`exposure.issues.changed` (`{reason, count}`) says issues changed outside a scan: a person handled or reopened some, an accepted risk ran out, a target was deleted, or a target added or edited moved names (with their issues) or targets in the tree (`tree_moved`) (`TestIssuesChanged_EventOutsideAScan`, `TestIssuesChanged_WhenTheTreeMoves`).

New findings of a scan are announced through `Config.Alert`, which `cmd/vedette` sends through notify, only when a new issue carries a CVE exploited in the wild (`Config.Exploited`, wired to `exploitedCVEs` in `cmd/vedette/urgency.go`: findings' `Urgency` over feeds' facts, the rule a finding's alert follows); such an alert is critical and counts the other new rows in a line. A new open port, and an issue whose CVEs nobody is known to exploit, send no alert: `NewSince(ctx, from, to)` counts them (issues and services first seen in the span, still open) for notify's daily summary (notify INV-32). An issue whose CVE becomes exploited after the scan alerts at that moment, once: `exp_issue.exploited` is 0 for an issue checked and not exploited, 1 once told; the `exploited-check` job (every 15 minutes, `RunExploitedCheck`) alerts the 0s that are exploited now, one critical alert per target, and marks them 1 (a row written before the column, NULL, has its state read once silently; the baseline marks its already-exploited issues told silently). An issue that opens again (found again after a scan closed it, a fix that did not take, an ended risk acceptance) starts at 0 again: told again if exploited, once per re-open. `opened_at` (service and issue) is when the row last became open, so `NewSince` counts what opened again in the span too. Tests: `TestAlerts_OnlyAnIssueWithAnExploitedCVEAlerts`, `TestAlerts_AnExploitedIssueAlertsOnce`, `TestAlerts_AnIssueWhoseCVEBecomesExploitedLaterAlertsOnce`, `TestAlerts_FoundAgainIsNewsOncePerReopen`.

## Dependencies

- **Depends on**: `core` (runs, schedules, audit, progress), `inventory` (the gateway device). Wired ports
  (`cmd/vedette/exposure*.go`): the scan module's runner and probe log, findings' matcher, nuclei templates, ZAP, Greenbone through
  `vedette-host`, notify for alerts.
- **Used by**: the scan module (`CheckScannable`, `ScannableIP`), response (`exposure.scan.written`), reports (the exposure
  section), Settings › Scanning (`EngineRuns`, `ScheduledTargets`).

## When off

No routes, no detection and no scans; data is kept. The home page shows exposure as off.
