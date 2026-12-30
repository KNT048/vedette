# Findings contract

> Tier: standard · Stories: S-MIT-1, S-INV-2, S-SCAN-3, S-ALERT-1, S-UI-1, S-TIER-1, S-TIER-4 · Tables: `fnd_*`
> ([`docs/DATA_MODEL.md`](../../docs/DATA_MODEL.md) 4.3, 5.2)

A finding is one CVE on one software line of one device, with how Vedette knows, what was done about it and how urgent it is.
Findings matches inventory's software lines against feeds' catalogue, keeps the state machine, and is the one place the rest of
the product reads findings from.

## Endpoints

| Route | Minimum role |
|---|---|
| `GET /findings/devices`, `/findings/fixes`, `/findings/answered`, `/findings/handled`, `/findings/overview`, `/findings/{id}/view` | viewer |
| `GET /findings?asset=` (one device), `GET /findings/{id}` (the finding page's evidence and "What to do", filled by mitigation) | viewer |
| `GET /findings/outcome?device=&since=&after=` (what came of a person's write, read later: see "The outcome of a person's write") | viewer |
| `POST /findings/{id}/identity/reject` (Not this product, P-9) | operator |
| `POST /findings/{id}/identity/confirm`, `POST /findings/{id}/identity/unconfirm` (Confirm product and its Undo, P-9m) | operator |
| `GET /findings/review` (Review AI answers, P-12) | viewer |
| `POST /findings/review/confirm` (bulk confirm of AI "not affected" answers) | operator |
| `POST /findings/handle`, `POST /findings/mitigation-ports` (the open ports a Mitigated mark offers), `POST /findings/{id}/reopen`, `POST /findings/questions/{id}/answer`, `POST /findings/questions/{id}/unanswer`, `POST /findings/questions/ignore`, `POST /findings/questions/accept-risk` | operator |
| `POST /findings/devices/{id}/check-mute` (hide or show again a device's "can't check yet" marker and its count on Home; a light mute that changes no matching, 409 `not_applicable` when the device is not in that state, INV-64) | operator |
| `POST /findings/{id}/verify`, `POST /findings/{id}/unverify`, `GET /findings/coverage`, `POST /findings/questions/mitigate` (it records affected on a person's word) | admin |

The queue of items waiting for an answer (no endpoint of its own since the Needs your input tab was removed: the number is `GET /findings/overview` `input`, and the questions are listed by `GET /findings/possible`) is one card per added device (`device_needs`), collapsed by default: its entries are what runs
there (`device_unchecked`), urgent findings not confirmed yet (`unconfirmed`) and its questions grouped by software line (`software_group`,
one entry per line with the CVEs counted once, the line's `fnd_question` rows inside, the one whose action fixes the most first). A device
nobody added keeps its own `device_not_added` card and is that one item (its urgent findings and questions are not listed again
under a second card: Add device first); `total` counts cards. A question stays one row per (line, CVE, kind), since Affected
or Not affected is a per-CVE judgement; the version or edition a person enters lives on the software line, so one entry fixes every CVE of
it at the next match. `POST /findings/questions/ignore` (a device, or one line of it) answers Not affected to every open question there
in one transaction with one audit row (`findings.questions_ignored`); each answer is listed under Answered and can be asked again.
`POST /findings/questions/accept-risk` (admin, as answering affected; a device, one line of it, or one question) is the other bypass, for a person who knows the
software may be affected and lives with it: each open question there is answered affected, the finding of each CVE it asks about is
recorded on the person's word and handled as accepted until a required day (one required note), and so is every open finding, confirmed or suspected, of
a device or line scope, all in one transaction with one summary audit row (`findings.risk_accepted_in_bulk`) next to each finding's own
history row. The findings open again after the day; a CVE that matches later is a new question.
`POST /findings/questions/mitigate` (admin, as answering affected; one software line or one question, never a whole device: 400
`invalid`, a measure blocks one service) is the answer "the attack
path is blocked" (M-3c): each open question there is answered affected, the finding of each CVE it asks about is recorded on the
person's word and handled as mitigated with the measure (the note, required: `measure_required`) and a review day (`review`, tomorrow
to 365 days ahead, `bad_review`; 90 days ahead when left out), and so is every open finding of a line scope, in one
transaction with one summary audit row (`findings.mitigated_in_bulk`) next to each finding's own history row.

`POST /findings/{id}/applied` and `POST /findings/{id}/ai` are served by mitigation under the same prefix. Shapes:
`web/src/features/findings/contract.ts`.

### The outcome of a person's write

A person's write that changes what the match reads of a device answers what came of it (`outcome`, `core/outcome`; zod
`web/src/lib/outcome.ts`), so the page says "closed 2 · now asks 1 because …", "nothing changed because …", or that the result is
still coming and where, never a fixed "saved, checks again". `Settle(ctx, devices, actor, write)` (`outcome.go`) takes the devices'
findings and questions (`snapshot`), runs the write, matches in the request the devices the write named (inventory's events, through
`inventory.Config.MatchOutcome` wired in `cmd/vedette`; findings' own changes through `rematch`), each under the device's lock and in a
goroutine cut loose from the request, at most `PersonMatchSlots` (2) people's matches at once on the box (a match takes the device's
lock first, then a slot, so saves queued on one device never hold up another device's), waits at most `MatchWait` (1.5 s; not at all
for a device whose last match ran longer), and answers the difference; a result that comes later is read by the web's shell on any page (`OutcomeFollower`), which refreshes the
lists and says it. No match runs inside the write: a device that changed while it was matched (read again inside the write, before
anything is written) is read and matched again outside it, three tries in all (two in the hourly pass), and only the last one matches inside the write
(`rereadMode`, `matchTries`); findings that changed meanwhile only assemble the result again from the same readings. The products
chosen for its lines (by the identification, the first-match check or the shared feed) moving meanwhile are no such change
(`sameReading`): a run stores a few names every few seconds, and a device with hundreds of programs takes longer than that to match. The
match stands for what it read, and the device is matched again once no run is under way (`passOver`, `matchPassedOver`). Two things have it
matched again at once: a product a person said the software is not ("Not this product" counts for the match under way too), and a product
chosen for a line with a finding that rests on a chosen one, so that finding never closes and opens. A pass, which reads every device
first, reads one again that was matched by itself since (`matchLedger.endedSince`), so its older reading never undoes a newer match.
`TestMatch_ANameIdentifiedMeanwhileIsNoChangeOfTheDevice`, `TestMatch_ADevicePassedOverIsMatchedAgain`,
`TestMatch_APersonsNotThisProductIsAChangeOfTheDeviceBeingMatched`, `TestReconcile_APassNeverPutsAnOlderReadingOverANewerMatch`. Once the write is saved Settle never fails: a result it cannot read is `failed` with "The change is
saved; its result could not be read"; a match that panics is that device's failure, logged, never the end of the process. Every match
ends with the service (`ServiceConfig.Life`, the server's context): a stop waits neither for a slot nor for a match a write left
running. A device the reader still has an event under the old-news mark for (`BaselineFor`: a first catalogue load's baseline) is
not matched in the request, so its backlog stays old news and alerts nobody: the outcome is pending past the event log's head, with
`other_changes` (the backlog will be in what is read later), and the reader matches it under the mark. When `BaselineFor` cannot be
read, every device is treated so (pending): a backlog is never risked as news.
- `state` `settled` (every match ended: the counts are the result), `pending` (a match still runs or waits for a slot past the wait:
  it goes on, the counts are what changed so far, `follow.after` is the event log's place after the write, 0 for findings' own change
  which has no event, `follow.other_changes` what the answer already knew of other changes, for the later read), `failed` (a match failed, also while another still runs: `follow` stays; `failed_why` in words; the write stands
  and the hourly pass matches the device), `findings_off` (the module is off: `cmd/vedette`'s `matchOutcome` saves the write and
  matches nothing), `unknown` (read later only: nothing shows the device was matched since the write).
- `opened`, `closed` (patched, not relevant, false positive), `handled` (accepted risk or mitigated: still affected, never told as
  closed), `reopened`: counts of (device, CVE) pairs, not rows, and the first five CVE ids, each once, in CVE order. A (device, CVE)
  closed only when no open finding of the CVE is left on that device: a finding folded into another row of its CVE there (a line's or
  a source's parts joined) is no change, folded into a row a person accepted or mitigated it is handled, never closed; opened only
  when none of it was open there before. A row that kept its id is judged on the device it is on after (a split moved it). A device
  merged into another (gone after the write) is judged on the CVE across the devices left: closed only when none has it open,
  handled when one has it accepted or mitigated, counted once. A CVE that closes on one named device and stays open on another
  closed there (`TestDiffSnapshots_AFoldedFindingIsNoChangeOfItsCVE`, `TestWiringAMergeClosesNoCVEThatStaysOpen`); `questions`: open now, added, removed, asked again and the main
  thing asked in words (`questionWords`); `unchanged_why` when nothing changed (matched and unchanged, nothing the match reads
  changed, or the device is ignored); `other_changes` when someone else changed the devices' software since the write started
  (inventory's software history, `OthersChanged`: the rows the request's own transactions wrote are its own, any other row is
  someone else's; a sensor's change of the OS or model during the request is not counted), or when a match of a device ran or waited
  as the write started (its lock held, a match findings' own change queued, `rematch`, or the reader has events of it still to handle:
  `PendingFor`, `Bus.Waiting`). Known gap: findings' own change that dropped a device's stamp outside `rematch` and has not asked
  for its match yet is not seen.
- A device the write matched that the person did not name (Not this product applies to every device of the name) is counted from the
  history since the write started (`countSince`, `questionsSince`).

Routes that answer it: the inventory writes of match input (PATCH device, software POST/PATCH/DELETE, sources, box check, use the
detected value, ignore, merge, split, add device), and here Not this product, Confirm product and its Undo, reject a reading or
proposal, confirm a proposal, confirm AI answers, and every question answer (answer, take back, ignore, accept risk: no match, the
difference of the answer itself). The census `TestOutcome_EveryMatchWriteSaysWhatCameOfIt` (`core/outcome`) holds it: a route of
inventory or findings whose handler reaches a match declares `outcome` in its contract response, or is listed with its reason (CSV
import: bulk, matched by the reader).

`GET /findings/outcome` (viewer: whoever reads the device) reads it later: pending while a match a person's write asked for runs; then
settled (failed when it failed) when a match of the device started since then or read the log past `after`; for a write with events
(`after` > 0) settled once the `findings.match` reader is past `after`, pending before; else (findings' own change whose match a restart
lost) unknown, never settled. Its counts come from `fnd_finding_event` since `since`, per (device, CVE) with the same rules (a new
row of a CVE open on its device then is not opened; a row closed while its CVE stays open there is no change), and the questions as
they are (`removed` is null: a question that went leaves no row); `other_changes` is relative to the reader (rows of the software
history stamped at the instant of one of theirs are theirs), or true when the query's `others` (the write's `follow.other_changes`)
says the answer already included other changes (a baseline the reader matched, a match running then). No table keeps outcomes. `since` is written to the millisecond
(`outcome.Millis`) so a page sends it back as it is. `Outcome` is one shared schema (`components.schemas.Outcome`, zod
`.meta({ id: 'Outcome' })`). A match a person's write left running is lost with a restart; read after that a write with events
follows the reader, and findings' own change is unknown.

## The model

IDs are stable (code and tests cite them); a retired ID is not reused.

- **M-1 Identity.** One `fnd_finding` row per (device, CVE, software line) that was affected at some time, unique on
  `(asset_id, cve, ifnull(software_id, ''))`. `software_id` is NULL only for a finding on no line (a safe check's hit, an OS a
  device states without a line); it takes the line it is later found on. A CVE on two lines of one device is two findings. A pair
  checked and not affected has no row; a pair Vedette cannot decide is a `fnd_question`, never a finding. The binaries of one source
  package at one package release that the device's distribution built and the catalogue does not name are one software
  (`sourceparts.go`: the binary named as the source, else the first by name, stands for the others; the distribution's data lists a
  fix under the source, so one flaw is one finding, not one per binary: ppp, ppp-chat and ppp-openrc). Its parts are never matched;
  a finding on a part goes to that line, folded with its own, before the device's findings are read (`foldSourceParts`), so no exit
  or gate ever reads it on the part; and when the binary that holds a finding is updated alone, the binary that still has the flaw
  takes it (`applyMatch`, `sourceLines`) rather than one closing and another opening. A vendor's or another party's package (read as
  its upstream product), a row whose product was chosen (`AIProduct`), a catalogue product's row and a kernel's parts are never
  grouped; the Red Hat family, whose data names a fix by binary package, groups the binaries of one source rpm (INV-61). Known limit:
  when the binary that stands for the others is uninstalled alone, its finding closes as `software_removed` and the next binary's opens. `TestSourceParts_*`.
- **M-2 Three facts, one writer each.** Detection (`detected` … `evidence`) is written by the match pass and safe checks; handling
  (`state` … `to_version`) only through `Transition`; urgency (`urgency`, `urgency_at`) only by the urgency pass. `evidence` and
  event `detail` are for display; no logic reads them, except the closing gate's two stored-only marks in `evidence` (`held`, `recheck`,
  M-3a), which the API never sends as evidence.
- **M-3 One state machine.** `Transition(finding, trigger)` is total over every state and trigger and returns the row and the
  events to append; `TestTransition_EveryStateAndTrigger` covers the whole table. In short: a detection creates or detects again; a finding
  Vedette closed opens when detected again; a person's `patched` opens on a reading newer than their mark (`still_detected`);
  mitigated, accepted, false positive and not relevant hold while detected; an accepted risk reopens after its last day; a mitigation
  is checked and reminded, never reopened or closed by time or a sighting (M-3c). Open means
  detected: a person's reopen of a finding the latest match no longer detects is recorded, and Vedette closes it again at once the way
  the data last said it went away (its own close, else the newest `no_longer_detected` event; `version_moved` names the release the
  device runs now), with that reason as the note; "gone" also closes an open finding that is not detected, also when the pass no
  longer reads its CVE. "Gone"
  closes an open finding as `patched` when something changed on the device (`version_moved`, `software_removed`, `distro_fixed`,
  `scan_clear`) and as `not_relevant` when only data changed (`data_corrected`), a person said the software is not installed
  (`not_installed`), an earlier release's close when the CVE left the reporting window (`outside_window`, M-15: no longer made) or the shared feed withdrew the only reading that
  opened it, or the shared identification it rested on no longer applies (`shared_research_withdrawn`, P-14, INV-63). The Handled list leaves out what Vedette closed by correcting its own match (`data_corrected` or `shared_research_withdrawn` by Vedette: never
  a flaw someone handled) unless asked (`corrections=true`), and counts it under the same filters (`HandledList.corrections`;
  `TestHandled_LeavesOutVedettesMatchCorrections`). When the match's proof explains Vedette's close (the distribution's fixed package release, its word on the package),
  the proof's sentence is the closing note, so the handled line says the real reason; the proof is that of the finding's own CVE and
  software line, so of two lines of one product each closes with its own sentence. A safe check's or a person's confirmation is undone only by a newer reading of the device, never by range data.
  A version match on a version a person typed or corrected is that person's word, and so is a match on the distribution package
  release a person gave (basis `package`) when the distribution's data decides on it: it is confirmed by them when it is made (verified
  `person`, the history names them and the version; `entryConfirms`, which needs the author inventory keeps for every entry), never queued for their confirmation, and its confirmation is no
  Undo's (409); resting on the ranges, it is judged again at every match like the device's own report (`proofHolds`: a range
  correction closes it as `data_corrected`). A person's own Confirm stays as on any other basis: it holds at every match and Undo takes
  it back, also on a finding that rests on an entered version; the two are told apart by the newest `confirmed` event (Vedette's for
  the entry, `Finding.byEntry`), no column of their own. `TestMatch_EnteredVersionIsThePersonsWord`,
  `TestMatch_OwnConfirmOnEnteredVersionHolds`.
- **M-3b A decision a reading stored is decided again when the current data positively says it does not apply** (`storedDecisionGone`,
  `staledecision.go`). A finding whose range origin is `advisory` (the box's reading of the CVE's advisories) or `ai_read` (the AI's
  reading of the vendor's statement) rests on a decision that is stored, not on the live catalogue: a reader that changed (migration
  0014 drops the checks an older reader made) or a reading that no longer exists leaves it with nothing under it, and the closing gate
  would hold it for ever. It closes as `data_corrected` (no new via), Vedette's close, with the note "The advisory reading it rested on
  was made by an older reader and no longer says this version is affected. Nothing else here lists ...", on positive evidence only,
  never on a nothing that may be transient (a feed that dropped the CVE for a pass, an AI reading in flight, an empty queue of checks):
  the pass reads the CVE (`judged`, in the catalogue) and the line (`prodGoneNoLine` refuses), and either the distribution's fresh data
  lists the CVE for no build of the device's release (gate cause `distro_unlisted`, so no question is asked) or the box's own reading of
  the advisories settles the pair "not affected" now (`lineWords.settledNot`). A bare `no_proof`, a blocker, `community_only`,
  `others_named`, and the rules that wait for a person (`line_after_fix`, `evidence_aged`) keep it held, as does a question still waiting
  for a reading. It never closes `ai_confirmed`, `verified` `person` (a person's confirmation, their entry of the version, "I have
  this"), a safe check's proof, a person's answer, or a finding that went away through an update, a removal or a person's correction.
  A finding the live catalogue detects again takes its origin from the catalogue (the match). `TestStoredDecision_*`.
- **M-3a Only the closing gate closes on data.** A finding the match no longer detects closes on data only when the closing gate,
  asked with what the steps of its pair state (`gateGoneOf`, `gateStepsOf`), proves the pair not affected (`version_moved` with the
  gate's proof of the new version is the credited close), or for an exit that is not data: the software removed, a person's "not
  installed", a person's "Not this product", a person's answer to or rejection of the AI's reading a finding of the AI's rests on
  (`checkedDetections` personSaid; such an exit is that person's close, `resolved_by` names them), the shared feed's withdrawal of
  the only reading that opened it, or of the shared identification it rested on (`shared_research_withdrawn`, P-14, INV-63; Vedette's
  close), Vedette's own wrong match (`misnamedNote`: the reviewed table, `content/programs`, names a product the entry gives as another one
  than the program, or one whose versions it counts another way, and no row of the entry nor its exploited-list key names the line by any
  name it has now; `data_corrected`, the closing note names the product. A device's pass reads the entries of such a product for this alone
  (`matchSet.misnamed`; `TestMatch_AnEntryOfAnotherProductIsReadToTakeItBack`). Only the table's word is such an exit: that a rule of names
  no longer reaches the line proves nothing, and the finding is held; `TestHeld_AWrongMatchTheReviewedTableNamesEndsByItself`; or the line is
  a web site a browser installed as an app, INV-6e), and a person's own "not affected" answer to
  the question of exactly the finding's pair (device, line, CVE) that the match still asks, for the version the line has now, when the
  gate proves nothing (it would hold the finding): any open finding, and an earlier release's `outside_window` close the answer now
  speaks for, closes as that person's handling (`Trigger.Answered`: state handled, `not_relevant`, via `person`, `resolved_by` the
  person who answered, not detected; no via of its own, so an older release reads the row). The closing note, the handled event and
  the audit row name the answer ("closed: <person> answered not affected to the question about <CVE> on <line> (<day>)":
  `personAnswers`, `answeredNote`). Only the person's own answer to that question counts (`fnd_question.answered_how` `person`,
  migration 0017): an answer Ignore questions wrote (`ignored`: that question is no longer open, but no one said the version is not
  affected), one taken from the AI's proposal (`proposal`), an answer to another pair's question or to a question of several CVEs, an
  answer given for another version (the question is asked again when the line's version changes, `replaceQuestions`), and no answer
  keep it held. Such a close is told from a person's own mark by its stored answer (`Finding.answerClosedBy`: their answer to the
  pair, given before the close), and undone like no mark of theirs is: a reading that detects the flaw opens it again; their reopen
  opens it held and takes the answer back (the question is asked again, `takeBackAnswer`, one audit row); taking the answer back opens
  it held (`reopenAnswered`); and when the line moves to another version, the question is asked again and the close opens held in the
  same write (`replaceQuestions` returns the cleared answers; `TrHeld` with `Answered`, a reopened event and audit row "reopened: the
  version changed after <person> answered not affected; the question is asked again", no status change), so it never stays "not
  relevant" beside the open question (`TestHeld_APersonsNotAffectedAnswerClosesIt`, `TestHeld_AnAnswersCloseOpensAgain`,
  `TestHeld_AnAnswerForAnotherVersionClosesNothing`, `TestHeld_AnAnswersCloseReopensWhenTheVersionChanges`). The answer decides at
  once: a "not affected" answer to a question whose pair has an open (held) finding or an earlier release's window close asks a match
  of the device (`AnswerQuestion` through `rematch`; under Settle within its wait), not the next hourly pass. For a CVE outside the
  reporting window the line a person's answer closed keeps reading it (`windowHolds`), so the question stays with its answer and the
  close stays reversible (`TestHeld_AnAnswerThroughThePageDecidesTheHeldFindingAtOnce`, on the shape of a real case: the distribution's
  build of HTTP Server 2.4.62 the agent reports, NVD's range holding it, the distribution silent). The gate reads the line as the
  build the match read it as (`swInfo.build`): an agent's package row is its distribution's build of the device's release, a package
  release a person gave is the build of the distribution the device's stated OS names (`platformOS`) at its release there, any other
  row the upstream build, so a distribution's statement never closes an upstream install and the statement the match decided on
  speaks for the build it decided. A person's correction of a source's version is a fact about the version, decided by the gate like a
  source's newer reading; a finding the AI's reading opened that went any other way (the version moved past the AI's bounds, the check
  settled, the matcher decides the pair) is asked of the gate too: the AI never closes. Otherwise the finding is held: it stays open
  and detected with the gate's cause (`Evidence.Held`, `TrHeld`, one `held` event per new cause; a detection clears it; the rules of
  what the match no longer opens, INV-14, INV-14e, INV-14y and INV-14z, state no proof and hold such a finding with their own cause; the words of
  INV-14y and INV-14z wait for a person, never for the data, while INV-14's say a later statement of the distribution, which the gate
  reads, may still close it: `HeldWords`, `movedWhy`; a line read twice is held so while one reading of it was ruled out after it matched,
  whatever another reading proves, `gateStepsOf`, `TestSilence_AnotherReadingsProofDoesNotCloseARuledOutLine`), and a held
  finding whose CVE the pass no longer reads still ends when its software goes. An accepted risk whose last day is over and that
  nothing detects opens held (`no_proof`) for the next match to ask the gate. Research other boxes shared (P-14) is asked beside the
  steps (`communityShadow`: the line's reading of the shared feed that applies now, and an older one it holds open) and never closes:
  when only it says the version is not affected the finding is held by `community_only` (a person decides;
  `TestCommunity_AFindingOnlySharedResearchCallsNotAffectedStaysHeld`), and the vendor's own page saying the version is affected, its
  quote found there by this box (`detail.community.verified`, never the feed's own check) and stated for the product (an unpaired
  reading names a cause, never blocks), holds a close the data would make
  (`record_conflict`, `communityClash`; `TestCommunity_TheVendorsOwnAffectedQuoteHoldsAClose`). The line and version the shared reading
  reads are the installation's only when no step states a proof, so it never changes how a step's proof reads the installation
  (`TestGateAsk_SharedResearchNeverMovesTheSteps`). Closes Vedette made as `data_corrected` before this rule
  (migration 0009 marks them, `Evidence.Recheck`) are asked of the gate once by the next pass that reads their CVE (`TrRecheck`): held
  open again unless the gate proves them gone or their line is gone; a person's reopen of one before that opens it held. "Mark
  patched" on a held finding needs no "anyway" (the data no longer shows the version). The cause is `View.held` and `CveRow.held`
  (`HeldCause`; the finding page's and list rows' held line, `HeldLine`), and Home counts held findings by cause (`Overview.held`).
  A hold after an update (the version moved, `goneVia` `version_moved`) says what the device runs now and why it stays open
  (`movedWhy`: at or past the fix the CVE record states for one release line, `branchFixPast` (none when a range of the line starts
  above the version or a release at or after the fix is listed affected, as `fixTrainReadings`), and that such a record lists one range
  per line, not every affected release, so it is no proof, with any cause other than `no_proof`; or nothing proving the new version not
  affected, and why). It is kept in `Evidence.HeldWhy` (stored only: a newer move whose note changed says it again, the same one never
  twice; a note of the same cause without a move is no new event) and in the held event (`note`, `from_version`, `to_version`; its
  history line is the note alone, the reason in it). `View.held` carries the newest held event's `note` and its `to_version` (`version`); the
  finding's page and drawer say it (`HeldNotice`; every hold says its cause there), with Confirm patched… when the version moved: a
  person's handling, never a proof (`TestHeld_AnUpdateSaysWhatTheDeviceRunsNowAndWhy`, `TestHeld_AHoldWithoutAnUpdateAddsNothing`,
  `TestHeld_MovedWordsSayAnotherCauseToo`).
  `TestReconcile_AFindingNothingProvesGoneIsHeld`, `TestHeld_*`, `TestCredit_APersonsCorrectionIsNoUpdate`,
  `TestGateShadow_ARowIsTheBuildTheMatchReadItAs`, `TestLineReading_ARejectionOfTheReadingIsThePersonsClose`.
- **M-3b One closing gate.** One file decides "not affected" and closes on data: `gate.go`. `Gate` builds every `Decision` and is the
  only code that gives one the state not affected; `gateGoneOf` reads a finding's close from that decision or from an exit that is not
  data (the software removed, a person's "not installed" or word on the pair, a person's own "not affected" answer to the pair's
  question (closed as their handling), the shared feed's withdrawal of the only reading that opened it, a version moved to one the gate proves not affected);
  `goneTrigger` and `recheckTrigger` build the only triggers that close a finding the match no longer detects (`TrGone`) or keep a
  close made before the gate (`TrRecheck`), and they close only on that answer (anything else is held, M-3a); `checkVerdictOf` is the
  only way a check of the box's own is settled "not affected" (a vendor's CSAF or OpenVEX statuses through the gate); the reporting
  window closes nothing (M-15), and the state machine (`transition.go`) only lists
  and applies triggers (`TriggerKinds`, its `case`s). Every other step only states evidence (`Proof`, `Blocker`): a matcher step that returns "not
  affected" (`outNotAffected`) carries what the gate reads (`Match.gate`). Research other boxes shared is a proof of its own format
  (`FormatCommunity`, `ProofSource.Community`: the feed's item) that no kind may come from (`kindFormats`): `Gate` takes its "not
  affected" only as the cause `community_only` (ranked first among the causes a proof leaves) and its "affected" as no statement at all
  (no affected decision, no conflict, no point where the flaw came in), so alone or beside anything else it never changes the state,
  only the cause and what was considered (`gate_matrix_test.go` I2b, I7, I8 on every generated case;
  `TestGate_CommunityNeverMovesTheIntroduction`). Only `community.go` builds such a proof, only `goneVia` ends a finding as
  `shared_research_withdrawn`, and nothing builds a person's proof (`FormatPerson`) from a reading
  (`TestCensus_SharedResearchMarksHaveOneWriter`). `TestClosingGate_OneCloser` (package `closinggate`, run on every pull request) type-checks every source file of the
  module and of every module that imports it and fails on a closer anywhere else (a new one belongs in `gate.go`, never on an allow
  list). It finds a closer by its type and constant value, however it is written (a literal, a conversion, arithmetic, an alias, an
  unkeyed literal, a field set alone or through a pointer); `TestClosingGate_TheCensusFindsEachCloser` feeds it one probe of each.
- **M-3c A mitigation is a checked state, not a close.** `mitigated` is a person's word that a measure blocks the attack while the flaw
  stays (an old switch whose SSH is turned off and managed from the console): it needs the measure (`TrHandle` mitigated, the note,
  `ErrMeasureRequired`) and has a review day (`review_at`, `Trigger.Until` on mitigated: tomorrow to 365 days ahead, `ErrBadReview`;
  `MitigationReviewDays` (90) ahead when not given), set exactly while the finding is mitigated. It is answered from the Close dialog
  (`POST /findings/handle` `review`) or on a question (`POST /findings/questions/mitigate`), and stays detected. Vedette checks it
  on the services it is about. At the mark (`Handle`, `MitigateQuestions`) it takes the open TCP ports the finding's line was read on
  over the network (`Software.LinePorts`, from inventory: every `nmap`/`scan` reading of the line, never a guess, also the ones the
  resolver folds into another row) into `mitigation_ports` ("22,443") and `mitigation_ports_at` (the mark's time; marked again, taken
  again). From the Close dialog the person picks the ports the measure closes: the dialog lists the lines' open ports
  (`POST /findings/mitigation-ports`, `MitigationPorts`: each with the software read on it, how many of the findings answer on it, its
  newest reading), all ticked; marking findings again that are all mitigated with a mark that names its ports (`remark`), the ports
  their marks watch (`marked`) are ticked and one opened since is offered unticked as new. The dialog sends `ports` only when the
  person leaves a listed port out (all ticked: not given, the same ports). `POST /findings/handle` `ports` (at most 256, the list's own
  limit) keeps, for each finding, the chosen ones its line answers on; a port
  none of the lines answers on is refused (`bad_ports`, nothing written: the check would never see it), and so are ports with another
  resolution; none chosen (`[]`) keeps no port (the rule below for a mark that knows none); not given, every open port of the line.
  The answer names the ports the handled findings are checked on (`ports`; `[]` when none), and the dialog says so ("Vedette will tell
  you if port 22 answers again"); the finding's `handled.watched_ports` keeps saying it ("Watching port 443"). Chosen ports other than
  the mark's are a new mark even on the same day with the same measure (`Trigger.PortsChosen`); a request that names none never is
  (a scan may have changed the line's ports since). A device that cannot be read takes no port whatever was chosen. When the mark knows ports, the measure is not seen when none of them went quiet and at least one answered a network scan
  again after the mark (`checkMitigations` → `TrReached` with the ports; words "port 22 still answers with OpenSSH 9.6p1", "ports 21,
  22 and 3 more still answer with …"): a port of the mark quiet is one no longer among the line's open ports (a scan that finds it
  closed removes it with its reading) and is the measure's own effect (SSH turned off while the web admin still answers on the same
  line); a port still open that no scan read since the mark (the weekly follow-up reads ports outside the normal scan) is not looked at
  yet, never quiet; a banner the match compares, one reading of one port, decides nothing then. When the mark knows no port (the line
  was read on no port, only the device's own list read it, an older build's mark, a mark whose `mitigation_ports_at` is not its
  `resolved_at`, a device that could not be read), a reading over the network newer than the mark counts (a scan's banner of the line,
  `TrDetected` basis `banner_version`, or `TrReached` on the line's newest network reading, `LineReadAt`, also one folded behind an
  SNMP row): noisier, never silent. A safe check that still finds the flaw counts on any port (`TrDetected` basis `scan`). Sources
  `nmap` and `scan` only, a sensor's guess never: what the device announces by itself, LLDP, SSDP and mDNS read as `passive`, states
  its system whatever service is off, so it is no sighting. Such a reading marks it "mitigation not seen" (`mitigation_seen_at`, `mitigation_seen`,
  event `mitigation_not_seen`, audit `findings.mitigation_not_seen`, bus `findings.finding.mitigation_check` kind `not_seen`): said
  once, a later sighting only moves the time. The device's own list (its agent, SNMP, a package release, a person's entry) is no such
  sign: a mitigation leaves the software installed. The review day reminds once (`TrTick`, `review_told`, event `review_due`, audit
  `findings.mitigation_review_due`, bus kind `review_due`; `Reconcile` ticks it with the accepted risks). Neither reopens or closes it:
  a person marks it mitigated again (another measure or day, or after a reminder or a sighting: a new `handled` event, the marks clear)
  or reopens it. Silence on the network is what a mitigation makes (a clear safe check, a banner line gone: `scan_clear`, and
  `software_removed` of a finding whose basis is `banner_version` or `scan`): it gives no patch credit, the finding stays mitigated
  (`no_longer_detected` with why `mitigation_silence` and no way, which `lastGone` never reads as how the flaw went away), and a person's
  reopen of a mitigation the data no longer detects opens it held (`no_proof`) for the closing gate to decide at the next match. The silence stays marked (`Evidence.MitigationSilence`, set where `silenceVia` holds) until the data detects the finding again or the closing gate closes it on proof (a version read past the fix; the close takes the mark off, so a later reopen reads that word): a reopen, the end of a handling marked since (an acceptance) and every later match hold such a finding, whatever its handling now (a handling stands, not detected), and its line's absence or a clear safe check never closes it, in the gate (`gateGoneOf`) nor in `Transition` (`TestMitigation_TheSilenceOfAMitigationNeverClosesItLater`, `TestMitigation_TheDataStillClosesASilentFinding`, the table's `open, held, network silent`); a reading of the version (`version_moved`, `distro_fixed`) or the device's own list losing the software still
  credits the patch. Home counts mitigations apart from closes (`Overview.mitigations`: total, not seen, review due, to check), and the
  lists say both marks under the handled line (`Handled.review_at`, `review_due`, `mitigation_seen`).
  A row an older build wrote after a rollback (a mitigation with no review day, or a review day, sighting or ports before its mark: marked again over the last mark; another handling that kept a mitigation's marks or ports) reads
  as this build writes it (`healMitigation` in `scanFinding`), and `Reconcile` writes it so (`healMitigations`; a missing review day is
  90 days after the mark and at least a week ahead, as migration 0015's backfill).
  `TestTransition_EveryStateAndTrigger` (states `mitigated`, `mitigated, review due`, `mitigated, not seen`, `mitigated, network
  silent`; triggers `handle mitigated, no measure`, `reached, new reading`, `detected, the device's own announcement`),
  `TestTransition_ASilentMitigationReopensHeld`, `TestMigrationMitigationReviewBackfill`, `TestMitigation_RowsAnOlderBuildWroteHeal`, `TestMitigation_*`, `TestMitigateQuestions`, `TestHandle_MitigatedTakesAMeasureAndAReviewDay`;
  the ports: `TestMitigation_ThePortsOfTheMarkAreChecked`, `TestMitigation_AMarkWithoutItsPortsKeepsTheOlderRule`, `TestTransition_AMitigationIsReachedOnItsPorts`,
  `TestMitigation_AMarkTakesTheLinesPorts`, `TestWiringAMitigationIsCheckedOnThePortsItsLineAnsweredOn` (cmd/vedette); the chosen ports:
  `TestMitigationPorts_ThePersonPicksThePortsTheMeasureCloses`, `TestMitigationPorts_TheCheckReadsTheChosenPortsOnly`,
  `TestMitigationPorts_MarkingAgainKeepsOrReplacesTheChoice`, `TestContract_HandleMitigationPorts`,
  `TestContract_HandleManyPortsAndTheWatchedOnes`.
- **M-4 Invariants.** Held by database CHECKs, `Finding.Validate` and `vedette selfcheck`: open exactly when there is no
  resolution, `via`, `resolved_by` or `resolved_at`; accepted exactly with a last day; mitigated exactly with a review day, and only a
  mitigation has the review's reminder, a sighting or the ports of its mark, `mitigation_ports` and `mitigation_ports_at` both or neither (`findings.mitigation_marks`); `version_moved` exactly with two different
  versions; every open vocabulary value is one the Go type lists; every open finding's `fix_key` names its stored fix (`findings.fix_key_names_stored_fix`);
  an open finding is detected (`findings.open_is_detected`).
  Open total = sum by device = sum by `fix_key`: every open row is in exactly one group of each, so the API test
  `TestModelAPI_OpenEqualsSumByDeviceEqualsSumByFix` proves it, not a selfcheck query.
- **M-5 Patch credit by structure.** How a finding went away depends on what changed on the device, never on which source read the
  version. A person's correction of what a source reads is not an update (`data_corrected`, no credit). A person who changes the
  version they entered themselves (a line that is only their entry) updated the device and said so: `version_moved` with credit,
  handled by that person (`resolved_by`), never by Vedette; setting it back opens the finding again with the person named in the
  reopen event (`detail.by`, View `reopened.by`) and in its audit row (that person's row, detail "the version was set back by
  <person>"). The person is inventory's `MatchSoftware.SetBy` of the line, read with the rest of the match input
  (`Software.SetBy`).
- **M-6 Device lifecycle.** Findings take part in inventory's merge, split and delete inside inventory's transaction (`lifecycle.go`,
  `followline.go`): a merge moves findings to the kept device and line and folds two findings of one (CVE, line) into one, keeping
  events; a delete removes findings, events and questions. Lines inventory deletes for good are settled first (`LinesDeleted`). A
  split (`DeviceSplit`) moves the findings and questions of every line the device that stays no longer has (`lifecycle.SplitLine.Gone`)
  to the line of the device split off that holds its readings now: the line itself when it went whole, or a line of a new id when its
  readings went back as one. The same finding id, handling, notes, events and the rows other modules keep by its id go with it, never
  a handled copy left behind and a new finding opened; two findings of one (CVE, line) fold as in a merge (audit
  `findings.moved_with_line`). A line both devices have after the split keeps its findings on the device that stays; the device split
  off gets its own at its match. So no finding or question names a line of another device once the split commits (selfcheck
  `findings.line_on_its_device`). A row that still does (stored by a match write that read its device before the split committed, or
  left by an older split) moves at the next match write of either device (`followLines`, when inventory's word on both devices
  agrees). Before a finding moves, the modules that keep a device id next to its id are told (lifecycle `FindingMoved`, in the same
  write; a split also passes the device split off as Devices names it and its address, `IntoName`/`IntoIP` from `lifecycle.Split`).
  When inventory gives a second build of a line (another installation of the product and train) its own line (`LineSplit`,
  `linesplit.go`), every finding on the old line found on the build that moved goes to the new line, keeping its id, handling, notes
  and events (the device does not change, so no `FindingMoved`); one already there for the CVE folds with it. The build is told by the
  finding's matched version when only the moved readings read it, else by the reading its evidence names (`Evidence.Read`: source,
  release, package release; the distribution's own package is compared with its package release); a finding that cannot be told
  apart stays, and the match pass opens the other build's own finding when it is exposed too. Nothing is resolved by a split;
  questions stay (the match pass asks again per line); one audit row `findings.moved_with_line`.
  `TestLineSplit_FindingsFollowTheBuildTheyWereFoundOn`, `TestLineSplit_TheEvidenceTellsBuildsOfOneReleaseApart`. Ignoring a device changes no finding;
  lists, Home, the AI context and reports leave its findings out.
- **M-7 One match pass.** Reconcile reads every device and asks feeds once for the match set (`Feeds.MatchSet`). A CVE that matches
  with version evidence is a finding whatever its urgency. Every finding whose CVE is in the set and that the pass no longer detects
  goes away the way the data says. A pass that changes nothing writes nothing; a device whose inputs did not move is not matched
  again (`matchstamp.go`): what a distribution's data says is an input of the devices that run its packages or name it as their system (for a CVE limited
  to some platforms, of every device), and an EPSS score of
  those with a finding or question of the CVE (`TestMatchStamp_ADistributionsDataMatchesItsOwnDevicesAgain`). Findings tells feeds
  which CVEs to keep (`PinnedCVEs`).
  The match after one device's change (`OnMatchChanged`) and the pass decide a (device, CVE) the same way: one matcher on the same
  inputs. Feeds hands every CVE with every row of it, whichever devices or findings reached it (an entry never depends on the scope a
  match asks with; a CVE record's list is complete by its author's rows, not another publisher's, and another publisher's row that does not state
  the rest only ever says "affected"), and the Windows releases feeds
  stored are known before findings is built (`learnWindowsReleases` in `buildServices`), so no match reads a build with the hand
  table alone. `TestWiringMatchSetEntryIsTheSameForEveryScope`, `TestWiringStoredWindowsReleaseOneDecisionOnEveryPath`.
  The matcher reads a (software row, entry) pair only when something of the entry can name the row (`speakRows`: an entry CPE of the
  row's product, Windows for a Windows release row, the distribution data of its source package in any release, a vendor's own rows,
  a line source, a description statement, Java SE) or CISA's key reaches it: most rows an entry's vendor names are that vendor's other
  products, and such a pair decides nothing. The package's tests read every skipped pair the full way too and fail if one would have
  said anything (`main_test.go`); the `matchshadow` build tag does the same on a copy of a real database.
  Because an entry depends on the feeds' data alone, the adapter keeps each one built and puts every device's set together from them.
  After each committed write feeds says which CVEs' rows it changed (feeds `MatchChanges`, from the database's row hook
  `store.WatchRows`): only those entries are built again and the exploited lists' part takes their new entries; a change of what every
  entry reads (the CNA list, release lines, a feed switched, the CNA list's freshness, or a write the hook could not name) builds every
  entry again. What the clock changes (the distributions' state, the reporting window, the line sources' freshness) and EPSS (its
  daily pull writes every row) are read again for every set, so a kept entry is never older than the data. A page of a pull does not
  stop an entry that is being built of another CVE: the next state takes it. The entries of pinned CVEs and the CVEs' records, which the
  pages read, follow the same journal, per CVE (`cveKept` in `cmd/vedette`; `TestWiringKeptAnswersFollowEveryWrite`). What a scope reaches (the
  CVEs its products' ranges, a vendor's own rows of them and its packages' distribution rows name) is kept the same way, per the
  products and packages it reads: a newer state reads again only whether the changed CVEs are reached (feeds `RangeCVEsOf`,
  `DistroCVEsOf`); the line sources' CVEs are read for every set. `TestWiringKeptMatchSetIsTheCataloguesSet`,
  `TestWiringKeptMatchEntriesFollowEveryWrite`, `TestWiringKeptMatchListSpliceIsTheListReadWhole`,
  `TestWiringKeptMatchEntriesAreBuiltOnceForMatchesAtOnce`, `TestWiringKeptReachFollowsEveryWrite`; on a copy of a real database
  `TestPerfKeptFollowsWrites` (`-tags perf`).
  An administrator can ask for the pass now (`POST /findings/rematch`, `RequestRematch`, audit `findings.rematch_requested`): it wakes the
  same job, and that run (`runPass`) first has the inventory identify every device's software again (`ServiceConfig.Identify`, wired to
  inventory's `ReidentifyAll`, INV-58; findings never imports inventory), then drops every match stamp, so the same pass with the same
  rules and gate matches every device in full; an identification that fails is logged and the match still runs. One pass runs at a time:
  a request while one runs (identification included) is queued and runs right after it (`queued` true, `estimate_seconds` the last pass's
  length), one request waits at most and a repeat is that request; `GET /core/status` says `match.running` while a pass runs or a request
  waits to start, and `match.queued` while a request waits for the running pass (`MatchQueued`); a panic or an error anywhere in the run
  still ends it. `TestRematch_OneRequestWaitsAtMost`, `TestRematch_TheHourlyJobMarksThePassRunning`,
  `TestRematch_APersonsPassIdentifiesThenMatchesEveryDevice`, `TestRematch_ARequestWhileIdentifyingRunsRightAfter`,
  `TestRematch_AFailingIdentifyClearsThePass`, `TestWiringRematchNowIdentifiesEveryDeviceFirst`.
- **M-8 One fix resolver.** `FixOf(device, line, CVE)` is the only reading of what fixes a finding; the match write stores it with
  `fix_key` and `range_origin`. The fix carries its channel (`fix_channel`): `ubuntu_pro` when only Ubuntu Pro's archive has the
  distribution's fixed package (a public fix of the same package wins), `esu` when the Windows build comes only with Extended Security
  Updates, else `public`. A non-public channel ends the `fix_key` (`|ubuntu_pro`), so it is its own By fix group and never combines with
  a public fix, and every place that says the fix (`FixWords`, the web fix line, the report and its mail) says the subscription and
  what a person without it can do.
- **M-8a Letter case never makes another release.** "20.4R3-S10" and CISA's "20.4r3-s10", a maker's "V7.2.8.5" and "v7.2.8.5" are one
  release everywhere a version is ordered, compared or grouped: the comparator reads letters lower-cased (`parseVersion`, under
  `CompareVersions`, `compareBound`, `VersionRange.Contains`), and every equality of versions folds case (`SameVersion`): the version
  in `fix_key` (`FixKey`; migration 0020 folded the stored keys), `compareFix` and the block combination, the reading a match compared
  (`readRow`, the device's own word in `detectionOf`), and the reopen of a finding a person's version change closed (`transition`:
  a spelling of the version they set names nobody). So two spellings never split a fix group, open or close a finding differently,
  read as a contradiction, raise a fix or log a fix change. What is shown is the vendor's spelling: a fix group's version is the one
  the CNA's rows gave, then the most common, then the first seen (`vendorSpelling`), and a fix_changed event keeps the release as
  written (`EventDetail.ToFix`). Only the package comparators themselves (`debver`, `rpmver`, `apkver`) stay exact when they order two
  releases of one distribution; no stored pair of those differs only by case. `TestFixCase_TwoSpellingsAreOneRelease`,
  `TestFixCase_OneGroupOnADevice`, `TestFixCase_TheVendorsSpellingWins`, `TestFixCase_HistoryNamesTheFixAsWritten`,
  `TestFixCase_ASpellingIsNoChange`, `TestMigrationFixKeyCaseFoldsTheStoredKeys`.
- **M-9 One urgency.** `Urgency(cve, facts, target, attacks, now)` is the only rule of a finding's layer: 1 an intrusion alert in
  the last 14 days named the CVE of a flaw exploitable over the network (an AV:L or AV:P flaw is never under attack from network
  traffic); 2 a qualifying exploited signal; 3 a qualifying public-exploit signal; 4 CVSS ≥ 9, network, no
  privileges, automatable, on an edge product class, except for a finding first seen more than a year (`OlderAfter`, the reporting
  window) after its CVE's publication with no reason of layers 1–3 (`foundOlder`: an older CVE's finding, M-15; evidence first, age
  second, so an older CVE with no evidence of exploitation is layer 5; a finding first seen inside that year keeps layer 4, and the
  selfcheck `findings.urgency_recomputed` reads `first_seen` for it: `TestUrgency_NoCriticalEdgeForAFindingFirstSeenOutsideTheWindow`);
  5 the rest. Only the urgency pass stores it. Each rise of an open finding into
  layers 1–4 is one `findings.finding.urgency_raised`, told once by `Tell` (news, a first-run summary line, or backlog); the rise's
  `urgency_changed` event keeps how it is told (`detail.tell`: `news` only when it is not under the Backlog mark), and the selfcheck
  `notify.rises_told` counts a rise told as news that has no notice. A load of the older CVEs of the devices' software
  (`Loads.OldTier`, its end) is told as one first-run summary (key `older-<day>`), never a notice per finding, and only what it
  brought (`olderLoadBrought`): the first rating of a finding the load's own matches made, of a CVE first seen outside its reporting
  window, with no reason dated in the week before the load's day or since. A fresh exploit or listing, a CVE of the last year, a finding
  that was there already or that a later match makes is told as without a load
  (`TestTell_AnOlderCVEsLoadSummarisesOnlyWhatItBrought`). The findings it makes start at layer 5 under the Backlog mark. The lists mark
  an older CVE with no evidence of exploitation (`listFacts`: published more than `OlderAfter` ago, rated 4 or 5): the row's tag
  (`CveRow.older`, "Older CVE": its age and no evidence, never a claim about how the finding was found) and the count of its fix block and card (`FixBlock.older`, `FixCard.older`), read
  from the urgency's inputs once per list (`listFacts`; `TestLists_OlderCVEsAreMarked`). The same inputs order every finding of the
  lists, evidence first and age second: inside a fix block and on the device page by urgency, then EPSS (the highest first, none
  last; `CVEFacts.EPSS`, feeds' `feeds_epss`), then the newer CVE first, severity only breaking a tie (`rowOrder`, `rowRank`; the
  block's cause is its first row); the device cards, a device's blocks and the By fix cards by the same key of their top row, inside
  the order's earlier keys (urgency, reachable from the Internet) and before their counts (`topRanks`). The row carries its `epss` and
  `published`, so the page orders rows of several blocks the same way (`TestLists_RowsOrderByUrgencyThenEPSSThenAge`,
  `TestLists_CardsOrderByTheirTopRow`). A device a person ignored is not rated. A finding above layer 2 is never called exploited.
- **M-10 Vendor rows and distribution fixes.** A vendor's own version notation is read through the product's version scheme
  (`core/versionscheme`); when it places the line's version, the vendor's verdict decides before NVD's ranges. The vendor's
  statements that only support "not affected" (`SchemedRange.Unaffected`: a range it states unaffected for every device, feeds INV-35;
  `ModelOnly`: an affected range limited to some models) decide "not affected" when the version is inside an unaffected range and
  inside no affected one, or outside every affected range in a train one of them ends in; they never decide "affected", and a version
  inside a model-limited range is left to NVD. On a disagreement the affected side wins: when an NVD row (a range or an exact release)
  covers the version, the statements decide nothing and NVD's rows decide (`nvdCovers`). A model-limited row of the vendor's own
  record (`SchemedRange.Complete`: its `defaultStatus` unaffected, feeds keeps it only from the product's own CNA) whose hardware
  (`Platforms`) the device's stated model cannot be is not about the device (`otherHardware`, read by the names' shape only: "<letters>
  Series", "<letters><number>", a numbered series; a model or a platform of another shape is never ruled out, nor is a device by a model
  word without "Series" of other letters, which may name a part it carries ("MPC10E"), and only an operating
  system's or firmware's rows are read so, `deviceFirmware`); when every row of the product is such a row, the device is not affected
  ("lists the OS as affected only on QRX Series, and the switch is a ZX4200-48T"); a version of the vendor's rows for every device, an NVD
  row covering it or an unread row still decide as before. With no row for every device, the starts of the vendor's own model-limited
  rows say where the flaw came in (`olderThanEveryStart`, below). `TestOtherHardware`, `TestMatchAsset_ModelRowsOfOtherHardware`. (`notAffectedByStatements`,
  `TestMatchAsset_VendorStatementsSayOnlyNotAffected`, `TestJuniperRecord_UnaffectedStatementDecidesTheSwitch`,
  `TestJuniperRecord_NVDAffectedRowBeatsUnaffectedStatement`). Only the product's own CNA's unaffected ranges are such statements (feeds
  `StatementScheme`): a third party's states what it looked at. The vendor's rows speak for a release line they start or end in, or that
  lies inside one of them (a range from an earlier line to a later one: the kernel's "2.6.12" lessThan "6.1.191" holds 5.0; `namesLine`),
  and a range that ends at the first release of the version's own train says nothing of that train (`versionscheme.Judge`,
  `trainFirst`: beside a stable branch's "7.1.5" lessThan "7.2", the kernel's "7.2" lessThan "7.3.4" holds 7.2.1 by release order), while
  a train's own fix still decides it alone ("6.18" lessThan "6.18.1" beside "6.18" lessThan "6.19" leaves 6.18.63 not affected). For a
  product without a version scheme the
  ranges the product's own CNA states unaffected (`Vuln.StatedUnaffected`, feeds INV-35) are read by the generic comparison the same
  way (`statedUnaffected`): after every other reading left the line undecided or decided it without a proof, a version inside one is not
  affected, unless a row that names the line (NVD's, the record's, by the line's names or the exploited list's key) may hold it (its
  comparison is not "no": a range it is inside, an edition the device does not state) or names a product it cannot tell, and unless a
  row of the product was lost (`lostRow`); a row of the other Mozilla edition that says nothing of the line's own (`unspoken`) is about
  another build. Such a range reaches the line as a row naming it does (`nvdReaches`, `speakRows`, `entryVendors`), so a record that
  states only unaffected versions decides the versions it names; the note names the vendor and the range ("Not affected: mozilla's own
  CVE record states versions from 140.12 on of Firefox not affected"). The closing gate reads the same ranges as the vendor's proofs
  (`rangeProofs`, `ProofStatedUnaffected`): only the product's own CNA's close a finding; a third party's or an ADP's leave it held.
  `TestCVE5Matrix_ReaderAndMatcher`, `TestCVE5Golden_RealRecords`, `TestCVE5Gate_TheVendorsStatedRangeCloses` (cmd/vedette). Where the vendor's affected ranges start also decides "not affected" (Junos OS only: the one scheme whose
  first release of a branch is read, `branchStart`; the proof says "NVD lists" when NVD's rows are the ones read):
  when every one of them has a start and the version is older than the first, and that first start is a release inside its branch
  (Juniper's "23.2 versions from 23.2R2-S1 before 23.2R2-S5"), the flaw came in with it and the older release is not affected
  (`olderThanEveryStart`; the proof and closing note say "older than the first affected release the vendor lists (23.2R2-S1)"). A range
  with no start ("all versions before 23.2R2-S7") reaches every older release; ranges that all start at a branch's start or first
  release ("24.2 before 24.2R2-S3") say nothing about an older branch, which stays a question (`older_line`); an NVD row covering the
  version still wins (`nvdCovers`). Nor when one of the product's affected rows did not read in the scheme (Juniper's "22.2" lessThan
  "22.2*", kept as `SchemedRange.Unread`), or a row is one exact release (Oracle's "8u503", the newest affected update of a train):
  the starts are then not the vendor's whole word on where the flaw came in. `TestVendorRangeStartMatrix`,
  `TestVendorRangeStartNeedsEveryRowRead` (cmd/vedette). A row that is one release ("21.0.12") is read two ways by vendors and the
  record does not say which: the exact releases affected, or the newest affected release of each train. Every reader of the vendor's
  rows in a scheme (the match, the vendor's statements, the block's release, an advisory's exact list) closes a release of the train
  only where both readings say "not affected" (`trainCleared`): below a listed release only when the record states every unlisted
  version unaffected (`SchemedRange.Complete`) and lists two releases or a range of the train; past every listed release when a range
  of the train ends at or before it or the record states every unlisted version unaffected. NVD's exact releases read as trains
  (`oracleTrains`) only say "affected". Otherwise the vendor's rows decide nothing and the CVE stays undecided (`exact_releases_only`
  when its rows give no other reason). `TestTrainCleared_ExactReleases`, `TestSchemeJudge_ExactReleasesDoNotClose`. A distribution's
  fix for a package the device runs is compared before NVD's product ranges.
- **Junos notations beyond a plain range.** A fix list per branch ("18.4" lessThan "18.4R1-S7, 18.4R3-S2") reaches the match as one exact row
  per branch (feeds `junosFixLists`): the vendor's rows close what is past a fix of its own branch and keep the branch between two fixes
  affected (`TestFixListPerBranch_DecidesBothWays`). A row a scheme read from words (`versionscheme.Span.Words`: Junos's "22.2*", a
  bare line, "12.3 prior to 12.3R11") only ever raises: a release inside it is affected, with no fixed release named (the finding's fix is
  empty, so By fix keeps it in the rest), and the affected side wins over the product's exact rows. It is no span of `vendorRowsOf`
  (`statements.raise`), so no closing reader (`trainCleared`, `pastEverySpan`, the gate's proofs) sees it, and it stays an unread row
  (`SchemedRange.Unread`, kept so by `schemedRange` in `cmd/vedette`, with the span): the product's other rows decide what they decided
  while the row did not read. `TestWordsRow_*`, `TestSchemedRange_RowsReadFromWordsStayUnread` (cmd/vedette).
- **A list of exact releases only.** NVD's generic comparison reads a row that is one release (an exact CPE, or a record row from a
  release to the same release) as `trainCleared` reads a vendor's: it never says what an unlisted release is, so a "not affected"
  that rests on it proves nothing (`exactListProves`) unless a range of the version's own train ends at or before it, the record
  states a fix above its rows (`LineFix`), or the vendor's own complete record (`VendorList` and `VendorCNA`; NVD's copy of a release
  it lists is read with it) states every unlisted version unaffected; a release of the train listed above the version (or one whose
  place is not told: another notation, an update) needs that record and an exact list (two releases, or a range of the train). A row
  that is one early build ("11.0.0" with "preview1", "7.0" with "rc6", "3.15.0a1": `earlyRow`) names that build alone: beside a release at or past
  the one it came before it is no row of the train, so the ranges beside it decide 11.0.1 and the kernel's 7.0; early builds alone say nothing of
  the release (`TestMatch_AReleaseBesideItsListedEarlyBuilds`). A vendor listed in `content/catalog/release-lists.json` is read otherwise (M-13b). The CVE a list leaves open stays could-not-be-checked, never silent: undecided `exact_releases_only` (`third_party_tested_build` for a third party's
  list past its rows, `eol_line_unlisted` for an older line, `listed_release_no_fix` when a row lists the installed release itself
  and no fix of its train is known: `listedNoFix`, `TestQuestion_AListedReleaseWithNoFixSaysSo`). A release later than every listed release is ruled out when a fix of the
  product is known (INV-14y: the vendor's complete record is one such statement). `TestMatch_ExactOnlyListClosesNothing`, `TestExactList_AThirdPartysTestedBuildDecidesNothingPastIt`,
  `TestCVE5Status_StoredBeforeTheReRead`. On the affected side one exact list opens a finding where NVD's alone reaches the line
  (`viaNVD`, `bounded`): a release a row of the CVE record's CNA container lists (`CNARow`, set only for the catalogue's entries: the
  vendor's own CNA or a third party's, such as a researcher's, whose tested release is affected by its own word; never NVD's row, an
  ADP's row, a lost row or a row whose source the caller does not say), for an upstream build at exactly that release (`compareBound`,
  its build included: "1.37.0 build 5" is not "1.37.0"; never a distribution's package build) of a product with no version scheme of its
  own, when the CNA's or NVD's rows of the line state a numbered fix above it on its own major.minor train (the record's fix above its
  rows, `LineFix`, or a range's excluded end) (`cnaExactDecided`). A product patched without a new version states no such fix, and the
  device closes the finding by running the fix (`exactListProves`, `pastRecordFix`, the closing gate). With no fix known, or one only on
  another train or below the release, the pair stays a question as above; the rule never says "not affected". Such a finding names
  as its update the lowest fix the rows state above the release on its train that no applicable row calls affected (`FixOf` through
  `cnaExactFixOf`, `fixedParts`' outside), and only when no range of the line answers for the fix itself (`fixedInSoftware` gives
  none: an end listed affected, an included end or no end keep their own answer). `TestFixOf_ACNAsListedReleaseNamesItsFix`.
  NVD's own exact row opens one only when it pins the very build the version's text, or the program's name (`readAt`), carries: a patch level
  ("1.9.17:p2") or an early build of an application ("11.0.0:preview7") (`patchLevelDecided`; `TestPatchLevel_AListedReleaseIsAFinding`,
  `TestMatch_AReleaseBesideItsListedEarlyBuilds`); an early build's update is the release it came before, unless that is listed too (`earlyFixOf`).
  `TestBusyBoxExactLists`, `TestBusyBox_TheCNAsListedReleaseWithAFixOnItsTrainOpens`, `TestBusyBox_AProductWithAVersionSchemeIsNotRead`,
  `TestBusyBox_TheFindingClosesOnTheFix`.
- **NVD's description past an exact list** (`described.go`). For a line past the last release the exact rows of its train list (Java
  by NVD's Oracle rows in the Java scheme; another product by its exact rows of the same major.minor, every one a release the generic
  order reads), the CVE's NVD description is read with fixed patterns (`DescribedStatements`, from `Vuln.Described`): "<product>
  <release> and earlier" (also "and prior", "or earlier", "or prior"), the release bound to the product named right before it or before
  the list of such items it continues, and Oracle's "Supported versions that are affected are <product>: <releases>". The product must
  be the line's as a catalogue name ("<vendor> <product>", or a product name that starts with its vendor's), and name the line's build
  when its product has several (`Distribution`: "Oracle Java SE" is not Temurin). A statement of the train at or past the last listed
  release says a version up to it is affected (a finding, also past the list: CVE-2013-2423's "7 Update 17 and earlier" beside CPEs up to
  update 15). "N and earlier" is the last affected release, not a fix (as NVD's included end is not): a later version is not affected only
  for Oracle's Java SE, whose advisory states the fix (the next release of the train: the Critical Patch Update ships it, the next
  update's release notes carry its security baseline), and only on a record Oracle assigned (`VendorCNA` of its rows: a description
  MITRE or VulnCheck wrote states no fix); the closing gate reads a fix Oracle states, carried by NVD's description
  (`FormatNVDText`, publisher Oracle, `ProofFixedAt` from after that release in the Java scheme). For every other product a version past
  N stays undecided, exploited or not. "N and prior to M" and "or earlier than" are ranges, never read; a release of two numbers
  ("3.0 and earlier", "9.16 or earlier") may be the whole train and is never read (Java's "11.0" neither). An affected list names only
  its own releases. No statement, another product's, one limited to a
  platform ("and earlier on Linux"), two that disagree, one below the list, one whose release does not read, a range or a whole-train row
  of the train, or a distribution's build: undecided as before. `TestDescribedJudge_Matrix`, `TestDescribedJudge_GateProof`,
  `TestDescribedStatements_Read`, `TestMatchSet_CarriesDescribedStatements` (cmd/vedette).
- **M-11 One read model.** `View` is a finding as every place shows it (row, device, line, CVSS; `Service.View` adds history and
  urgency reasons). `StatusOf` is the one status; `DeviceStatusOf` the one device badge. A list row (By device, the device's Findings
  tab, Home's Fix first) carries the same urgency reasons and verification as the finding's own view (`listViews`), so every screen
  draws one status the same way; `View.ReasonsLine` and `View.VerificationLine` are those lines as text for notices, mails and reports.
  By device and By fix group the same open rows in SQL, so their totals always agree. The fixes of one family (a distribution's
  package release: Debian's, Alpine's or RPM's order, one release with or without its zero epoch; or a release of the product: update,
  OS update, feature update) of one product on one line combine into one block (`combine`), which says what fixes its findings: the
  report (`ListedFixes`), a finding's page and the handling of a block read it. An update block names the lowest release the CVEs'
  ranges name that clears every CVE it lists on that line, and splits when no such release clears them all (`blocktarget.go`,
  `TestBlockTarget_Count_TargetsThatLeaveAListedCVEOpen`). In a vendor's notation a release also clears a CVE the matcher would not match on it for being past every release its rows list, even on a train they never name (`pastEverySpan`, with the guards the matcher keeps for it, `pastGuards`, asked for the step's release; every row must read and state a fix), so a line fixed in several trains gets the one release that clears the most (`TestOneStep_ALineFixedInSeveralTrainsGetsTheReleaseThatClearsThemAll`, `TestOneStep_AReleaseInsideACVEsRowsDoesNotClearIt`). Every (device, software line) is listed in exactly one step, its main block
  (`assignSteps`: a versioned package fix, else a versioned release, else no fix; then the most findings with every status), in By
  device, By fix and Home alike (`TestOneStep_Count_LinesInSeveralSteps`), and the report's "Do these first" is Home's list (`FirstSteps`,
  `firstBlocks` with the devices and open findings the report covers, filtered before the count, `TestFirstSteps_HomesFixFirstForTheDevicesKept`); the line's other blocks are the step's rest, said on its row
  (`FixDevice.rest`, `FixBlock.rest`, `CveRow.rest_fix`) and never closed by the step's handle, which closes its own block only. A release in a vendor's
  notation (ESXi's "8.0 U3d (build 24585383)", DSM's "7.2.1-69057 Update 6") is ordered by the product's version scheme and judged
  with the vendor's rows, so one line names one release (`TestCumulativeTarget_Count_LinesWithSeveralUpdatesOfOneProduct`). A block is
  keyed by the catalogue's product, so one product read under two names (Oracle Java SE, Eclipse Temurin) is one By fix row
  (`TestBlockKey_Count_ByFixCardsWithARepeatedTitle`). A fix version no order reads stays its own block without keeping the line's
  other fixes from combining (`orderable`), and every release name a scheme writes reads back (`TestRelease_Count_WrittenNamesThatDoNotReadBack`),
  so a step's release clears all of a line's CVEs whenever one release does. A step whose release is on another release line of the
  product's scheme than the device runs says so (`line_change`). Inside one urgency layer By fix lists the worst severity first. `ListedFix` is one finding's listed fix, for its own page. The Needs your input queue is computed from
  rows, never stored, and searched like the other lists (`q`: the device's name or address, the software, the CVE id); a device not
  added yet is also found by the CVE ids and software names of its open findings, which its item does not show (read only when `q`
  is set); a question answered "not affected" is listed (`/findings/answered`) and can be asked again (`unanswer`).
- **M-12 Audit lines in words.** The audit page and its CSV export show a detail as written, so every audit line of this module
  says each stored code in words (resolution, way, reason to reopen, detection basis, question kind; an unknown code of an open
  vocabulary with its underscores as spaces), never the code: `auditAction`, `questionAuditDetail`, `TestAuditDetailsSayEveryCodeInWords`.
  Lines written before keep their text (the log is append-only).
- **M-13 Release-line verdicts.** A vendor's statement per release line (feeds INV-40) is read in one place, `lineJudge`, inside `judge`
  after the distribution, platform and Edge steps and before the vendor's scheme rows and NVD's ranges. The line of the version is the
  product's trains after its `version_map` (catalogue data). Only the vendor's explicit rows and its fresh convention change a decision:
  a row whose affected releases hold the version is a finding (range origin `vendor_line`, the vendor's fix of the line as `FixOf`'s
  release, the evidence naming the vendor and its advisory); a row whose fix the version is at or past, or one stating the line
  unaffected, is "not affected" unless an NVD row covering the version names the line itself (starts or ends on it, or lists one
  of its releases); a line the source does not list is "not affected" by the convention `unaffected_if_supported` only when the vendor supported
  the line on the day the CVE was published (line support) and still supports it when the match runs (a line out of support now is
  never closed this way: support data is no statement about a CVE, so the vendor's row for the line or the record's own ranges decide),
  the source is fresh and its statement not older than the CVE, and no NVD row covers the version; a convention row of the source (`explicit` false: Oracle's "a line the document assessed and does not list") holds
  under the same freshness, date and NVD conditions. A version past the vendor's affected releases of the line is fixed only for the builds
  the source numbers (`LineCover.Builds`: Oracle's own Java, not Temurin's 8u492); for another build it decides nothing. A statement
  limited to some builds (`LineCover.OnlyBuilds`: a CVE in Oracle's installer or JavaFX in Java 8; every statement of the OpenJDK
  advisories, which speak for the builds of OpenJDK's source a vendor numbers as OpenJDK does or as Corretto does, not Oracle's own, nor
  a build named for OpenJDK alone: a program "OpenJDK …" (ojdkbuild writes its build as a fourth number, 11.0.15.9) or a distribution's
  package, `openjdk-17-*` or the Red Hat family's `java-17-openjdk` (whose fifth number is its build, 17.0.13.0.11)) is read by its
  rows for those builds only: its rows say nothing about another build, nor about a build no name tells. A statement that places the CVE
  in parts of the product (`LineCover.Parts`: Oracle's CSAF component, JavaFX, Oracle's installer, Java plugin, Java Web Start) decides
  a named build known to ship none of them not affected (`LineCover.AbsentFrom`, feeds line-sources.json `csaf.parts`, a page per fact:
  JavaFX is in no Temurin build and in no Corretto build from line 11 on; Oracle's closed parts are in no build of OpenJDK's source), at
  every version, from the release line the fact holds from (`notShipped`: a `lineUnaffected` read with `lineRead.parts`, no verdict of
  its own; no row of the source read, no freshness needed: the parts are stated in its document). Its sentence names where the source
  places the CVE (the part as the source's own, "Oracle's installer", and its page) and that the build includes none of them (the
  fact's page), never that the source states the build or the version not affected (`notShippedSaid`). Another line source's affected
  read for the version wins (its evidence names both); one that decides, is held or is not public yet decides as before; NVD's or the
  record's rows that state the version affected by any reading the matcher gives them hold it (`rowsAffected`: their ranges cover it,
  or they read so in the product's scheme, `schemeJudge`: NVD's one exact Java release is its train up to that release, so Temurin's
  8u482 under NVD's 8u491 is held while its 8u495 is closed), as they hold a convention (it decides nothing, the answer is the one
  without the line source; a finding they make names both, `notShippedClash`). Zulu and Liberica (their FX and Full builds ship JavaFX), Corretto 8, and Microsoft, Semeru and Red Hat for JavaFX
  (no source states it) stay as before, and so does a statement that names no parts (the OpenJDK advisories' on Oracle's own Java).
  `TestLineJudge_PartsTheBuildDoesNotShip`, `TestLineJudge_PartsTexts`, `TestLineJudge_PartsHeldByAnotherSource`,
  `TestLineJudge_PartsHeldByTheRowsInTheScheme`. The build is the one the row's display names by the catalogue's patterns, else the one its package's name names
  (`lineProduct`, `productid.BuildOf`: an agent's package row keeps the product's name as its display, Temurin's `temurin-17-jre` reads
  "Java SE"). The OpenJDK advisories' fix holds only for the builds that number their releases as OpenJDK does (line-sources.json
  `builds`: Temurin, Zulu, Microsoft, Liberica, Semeru, Red Hat; Corretto writes its build in the fourth number, 1:17.0.20.8-1, so it
  is fixed when the three before it are past the train's release, `withoutOwnBuild`: 17.0.21.10 past 17.0.20.1, never 17.0.20.8). The catalogue's names of those builds keep the release with up to five
  numbers before its "+" ("Eclipse Temurin JDK with Hotspot 17.0.20.1+1" is 17.0.20.1: three numbers would be 17.0.20, the newest
  affected release of the out-of-band advisory of 2026-08-18, a finding the patch release does not have), Red Hat's up to four (its
  fifth is its build), Corretto's, Oracle's and a name of OpenJDK alone three; the agent's intake and inventory read the release from the
  name when they store a reading, and a new catalogue identifies the stored readings again (inventory INV-58). A version the product's version scheme does not
  read after its `version_map` decides nothing (Java reads up to five numbers, JEP 322: OpenJDK's out-of-band 17.0.21.0.3, Temurin's
  17.0.21.1.0). Where the scheme reads the version and a row's bound, they are compared in it, and a patch build the bound states counts
  (`versionscheme.ComparePatch`: Oracle's 8u511b33 is after 8u511 with no or an earlier build, before 8u521; a bound with no build is
  the whole release). A version written with fewer numbers than a bound and equal to it on every number it has (`shortOf`: 17.0.20
  against 17.0.20.1, as Temurin's Windows name "… 17.0.20.1+1" reads through the catalogue's three-number pattern) is not placed
  against that bound: outside the row's other bounds it is outside, otherwise nothing is decided, for every line source. A line the vendor no longer assessed, a status that is
  not public yet, and a row limited to some platforms decide nothing: the CVE record's own statement decides as before. A distribution's
  package is read here only where the matcher reads it as its upstream release (`judgedUpstream`: Alpine's package of a CVE its data
  names no fix of, compared by its upstream version as NVD's ranges compare it): the match reads the line source for it as for NVD's
  ranges (a finding, or no question), but the line source's proof speaks for the upstream build only, so the closing gate holds the
  package's pair (`origin_other_build`), as it holds NVD's; the fix named is the distribution's update of the package
  (`distro_update`, never the upstream release) and the evidence says so. Any other distribution's build is never read here. `TestLineJudge_EveryVerdict`, `TestLineJudge_EvidenceFixAndOrigin`, `TestLineJudge_OracleJava`,
  `TestLineJudge_OracleTexts`, `TestLineJudge_OracleOwnBuildPart`, `TestConventionClears_NeverALineOutOfSupport`,
  `TestLineJudge_OpenJDKAdvisories`, `TestLineJudge_OpenJDKBesideOracle`, `TestLineContains_ShortVersion`.
  The line sources are read by rank (M-13a): the sources of the highest rank that state something about the version decide, the
  rules above applying within a rank. A source listing `osv_ranges` (a reviewed ecosystem database: GitHub's reviewed advisories and the
  Go vulnerability database, feeds `osv-go`) states the affected ranges of the product's module, not release lines (`rangeVerdict`): a
  plain release inside a range is a finding (the evidence naming the databases, `FixOf` the range's fix, range origin
  `reviewed_database`, never `vendor_line`); one outside every range is "not affected" by OSV's own semantics only at or past a range's
  fix (up to the next range's start) or before the first range's start, a proof in OSV's format (`ProofFixedAt`, or
  `ProofBeforeIntroduced`, which closes no exploited CVE), from a fresh source (`LineCover.Stale` false) whose databases agree (rows of
  databases that disagree, `explicit` false, make a version inside either's ranges affected and prove nothing outside them), and
  unless an NVD row (or the record's, where NVD has none) covers the version. Past a range's last affected release nothing names a fix
  (GitHub writes "<= X" while no fix exists): not stated, so the next rank, the record or INV-14y decides, and INV-14y never closes. A
  version of another major version than the ranges span (a `/v2` module's ranges say nothing of Caddy 1; a range with no end says
  nothing past its own major), a pre-release, or one the ranges cannot be compared with is not stated either. An affected range with no
  end, for a CVE on no exploited list, opens no finding (as NVD's open ranges, `viaNVD`'s bounded rule).
  `TestLineJudge_ReviewedDatabaseGolden`, `TestLineJudge_ReviewedDatabaseSilence`, `TestLineJudge_ReviewedDatabaseAlpinePackage`,
  `TestLineJudge_ReviewedDatabaseLastAffectedIsNoFix`, `TestLineJudge_ReviewedDatabaseUnproved`, `TestLineJudge_ReviewedDatabaseOrigin`.
  A source listing `fixed_release` (Microsoft's .NET release data, feeds `dotnet-releases`, rank `vendor`) states one way that a release
  line is fixed from a release on: a plain release of the line at or past the row's fix is fixed (a vendor's proof, `ProofFixedAt` from
  the fix on the line), one below it is not stated (never affected: Microsoft's list of a release's fixes also holds the SDK's CVEs,
  CVE-2026-58649 in 8.0.31), and the line counts as listed. Its fix holds only when no NVD row (or the record's, where NVD has none)
  covers the version, as a reviewed database's. Its convention rows (`explicit` false) hold as every convention does (fresh, not older
  than the CVE, no NVD row covering the version, never a proof) and, with line-sources.json `convention_needs_ranges`
  (`LineCover.NeedsRanges`), only where an NVD or record row names the product (`productRows`): a CVE no one else assessed is not decided
  by the convention alone. `TestLineJudge_DotnetFixedRelease`, `TestLineJudge_DotnetConvention`. The release it names is also the fix
  of a finding something else opened on the line when no range names one, the AI's reading included (`listedFix`; never an upstream
  release for a distribution's package). `TestFixOf_DotnetListedRelease`, `TestLineReading_TheListedReleaseIsTheFix`.
  A source listing `parts` (Microsoft's .NET security announcements, feeds `dotnet-announcements`, rank `vendor`) says in which parts of
  a product's family a flaw is, and on which systems, where NVD and the CVE records have one name and one version for all of them
  (".NET": the runtime, ASP.NET Core, the Windows Desktop runtime, the SDK and the packages apps bring, on Windows, Linux and macOS).
  `partsVerdict` (`lineparts.go`) reads it with the parts the device's own list shows beside the version (`Software.Meta.Parts`, the
  agent's). Each part the statement names (`LineCover.In`) that is the product (`PartOwn`), or that is installed beside it on this
  device (`PartBeside`), is read by its own row of the version's release line (`partRow`: "8.0", "8.0/desktop"). One of them affected is
  a finding, with or without a row of NVD's; else one that says nothing (no row for the line, a name feeds could not place, a part the
  list does not tell of) leaves the pair to the other sources; else at or past the fix is fixed, held while an NVD or record row covers
  the version, as every one-way fix is; else the flaw is on other systems than the one the device's agent reports (`osReported`), or in
  no part the device has, and the pair is not affected. NVD's row that covers the version does not hold that answer: it names the
  family, and has no word for the part. Such an answer never decides an exploited CVE, nor comes from a source not read lately. A row
  with no release (the vendor names a library's version, or the SDK's own) takes the release the vendor's one-way list names for the
  line (`oneWayRow`). Its proofs are `ProofNotShipped` on the one installation (`elsewhereSaid`) and `ProofOtherPlatform` with the
  systems the vendor names left out (`systemsSaid`), both in the line source's format. Another line source's affected read wins, its
  evidence naming both. `TestPartsVerdict`, `TestPartsVerdict_TheSystemIsTheAgents`, `TestPartsVerdict_ASPNETCoreGetsItsOwn`,
  `TestPartsVerdict_AnotherSourcesAffectedWins`.
  A raise-only source (line-sources.json `raise_only`, `LineCover.RaiseOnly`) opens findings and never closes or downgrades one: its
  affected rows are read as any affected row, with the fix release they name (the brief and the fix step use it), and every fixed,
  not affected, outside-the-ranges (`osv_ranges`), absent-convention or unlisted-line verdict of it decides nothing, so the CVE
  record's own rows (CNA, NVD, the vendor scheme) decide as without the source. The source's fix closes nothing either (`lineFixStated` skips it), and a raise-only affected row overrides the record's fixed or not affected rows: v1 opens only. No new status or verdict exists for it.
  `TestLineJudge_RaiseOnly`, `TestLineJudge_RaiseOnlyKeepsFix`.
  A product with no trains is read by a line source's own rule (line-sources.json `line`, `LineCover.Line`: the version cut to major
  or major.minor), only for a raise-only source, and by no source without one; a product with trains keeps its own rule
  (`sourceLine`). `TestLineJudge_SourceLineRaisesBelowTheFix`, `TestLineJudge_SourceLineNeverClosesAtOrPastTheFix`,
  `TestLineJudge_SourceLineFactOfAnotherLineSaysNothing`, `TestLineJudge_NoTrainsNoSourceLineJudgesNothing`,
  `TestLineJudge_SourceLineDoesNotOverrideTrains`.
  A by-name source (line-sources.json `by_name`, `LineCover.ByName`: the makers' advisories, feeds INV-64) names products as their
  makers do ("hp|integrated lights-out 4"), not as catalogue keys, lists `ranges` (read as `osv_ranges` are: a version inside a range
  is affected) and is raise-only. Its statement is read for a software line whose maker is the statement's (`productid.SameMaker` by
  the line's vendor, the resolved product's or its CPE's) and whose name shares a name key with the statement's product
  (`productid.NameKeys`: normalised, a trailing firmware, hardware or software word dropped, the catalogue's names; the maker's part
  left aside) (`namedBy`); every statement of the source that names the line is read together. The candidate index reaches a row of
  the statement's maker however its vendor spells it (`withNamedCandidates`). A loose name match only ever opens a finding.
  `TestLineJudge_ByNameAdvisoryRaises`, `TestLineJudge_ByNameAdvisoryNeverClosesNorReachesOthers`,
  `TestLineJudge_ByNameAdvisoryReadsEveryNamingStatement`, `TestWithNamedCandidates`.
- **M-13b A vendor's list of the last affected release per line** (`releaselists.go`, `content/catalog/release-lists.json`: the
  vendor, the page that states the practice, what a listed release means; Oracle today). In a record that vendor assigned
  (`VendorCNA`), an exact release "L.n" (at least three numbers) whose line L is a release line of the product (`Vuln.Releases`)
  reads as every release of L up to n: at or below it a finding, past it not affected (the gate reads it as the record's included
  end). A build appended to the release compares by the listed numbers only. An older line of the same major that the list does not
  name is a finding only when its support ended before the CVE was published, in words of its own, with no fix proof. Read as before:
  no line data, a value that is only a line, a product with a version scheme, a lost, open or ranged row, another party's row, a
  record that states unlisted versions unaffected, two copies of the list naming different newest releases of the line, a line
  supported at publication, an older major, and a distribution's package. After a line source's verdict (M-13), before the vendor's
  scheme rows and NVD's ranges. `TestReleaseList_*`, `TestLoadReleaseLists`.
- **M-13a Source precedence.** For an upstream installation (a distribution's own build is decided by the distribution's data alone,
  INV-14; a package read as its upstream release, `judgedUpstream`, is compared like one, while no upstream source's proof closes it),
  the sources rank, highest first (`precedence.go`): (1) the vendor's own statements (a vendor's line source, line-sources.json
  rank `vendor`, the default; the record of the product's own CNA; the vendor's release data), (2) a reviewed ecosystem database (rank
  `reviewed_database`: GitHub's reviewed advisories, the Go vulnerability database's REVIEWED entries), (3) NVD's configurations, (4) a
  third party's CVE record (another CNA, an ADP), (5) research and community feeds (never a closer, M-3b). A source decides a (product,
  CVE, version) only when it states something about that version; a source silent about it leaves it to the next rank. Exception: when a
  higher source states the version not affected and a lower authoritative source (ranks 1 to 4) states the same version affected, nothing
  closes: the lower source's affected reading decides (a finding, or the finding stays open), and its evidence names both sources
  (`lineRead.clash`, `clashNote`: "Vedette does not close a finding on its own data when a lower-ranked source disagrees"). Read by the
  table now: `lineJudge` (the line sources against each other, then against NVD's and the record's ranges: a reviewed database's range
  and every convention against any NVD or record row covering the version). One limit is kept from before and departs from the rule:
  a vendor's explicit row for a release line yields only to an NVD row that names that line (starts or ends on it, or lists one of its
  releases, `nvdNamesLine`); a wider NVD row that only passes through the line ("before 30.0.0" over Node.js 22) is not taken as
  stating its releases affected, so such a vendor row still closes. The other steps keep
  their own order for now, which the table also states (a distribution's data before NVD, INV-14; the product's own CNA above a third
  party's record, `trustRow`; a vendor's rows in its notation before NVD, `schemeJudge`) and move onto it later.
  `TestLineJudge_SourcePrecedence`.
- **M-14 Decision coverage.** Each match pass counts, for every (software line, CVE) the catalogue relates on the devices it matched
  (`relatedPair`, the one relation, whatever the match made of the pair: a row of the line that is no guess, reached by the entry's
  exploited-list key, or one NVD's list may name whose entry's rows name it as the matcher reads the rows that name a line,
  `rowEntries`, so an entry about another line of the product, such as Edge Legacy's on a Chromium Edge, relates nothing, or whose
  distribution's data speaks for it, or that the matcher's own readers reach, `nvdReaches`, `schemeDecides`; and an identity rule that
  places the row on another product takes it out; or a finding or question of the pair), what decided it: the source (the
  `range_origin` vocabulary (`platform_list`, the hand list of platform limits, only in rows stored before it stopped deciding,
  INV-16), `person` for an answered question, `advisory` for a
  check the box settled, `ai_read` for a finding the AI's reading opened; an AI "not affected" decides only once a person confirms it,
  `person`) as affected or not affected; else why it is undecided: its
  cause (`PossibleCause`, as the lists show it) with the matcher's own reason under it (`CoverageCause.details`: the question's
  `Undecided.reason`, else its kind, so the record shapes behind a cause stay visible; a row stored before details were kept reads with
  its undecided reason as the cause and no details), for a distribution's package its distribution's data has no word on and no
  question asks about (the matcher asks about each, `askRow`, so the target is none), why (`DistroSilences`:
  `distro_other_packages`, `distro_other_releases`, `distro_other_build`, `distro_not_listed`, `distro_triage`, `distro_no_data`,
  `version_needed` for an agent's package row without its release; `TestCoverage_EveryDistributionPackagePairIsDecidedOrNamed`), or an
  unnamed class (`other_distro_silent`, `other_record_unread`, `other_dropped`: the matcher reached the pair and neither decided nor
  asked, so nobody is told why; the target is none), or `identity_unproven` for a pair only a chosen product reached (P-9, P-9m) whose
  reading the guard set aside; a pair only the matcher's readers relate and the match leaves with nothing takes the cause the matcher
  gives where it drops the pair (`whySilent`, `Match.silent`; `silent.go`: `reading_untrusted`, `list_incomplete`,
  `rows_name_other_release`, `rows_name_other_hardware`, `rows_name_other_product`, `every_version_row`, `exact_version_row` (the data
  lists exactly the line's version and no fixed release), `vendor_rows_elsewhere`,
  `version_missing`, `windows_revision_missing`, `version_not_comparable`, `platform_unknown`, `no_proof`, `guess`; the
  distribution's "affected, no fix yet" stays decided, a dropped question takes its own cause, `platform_unknown` for the system and
  `version_needed` for a package release, and a person's answer about the line's system decides as `person`; such a pair ties no line
  to a product: identity and the AI's identification queue read as before). Every
  undecided pair's cause is on one of these closed lists (`storedCauseKnown`); and every related pair has a state at the end of the
  pass, counted apart from the way the pass builds the states (`unansweredPairs`; `checkVerdicts` runs both at the end of every test of
  the module, `TestSilent_EveryStoredCauseIsInTheClosedList`, `TestPairStates_APairOnlyNVDsRowsNameIsStored`,
  `TestSilent_APairOnlyTheReadersRelateTakesTheMatchersCause`, `TestSilent_ThirdPartyListThatStopsBelowTheVersion`). Beside it, the software lines by identity method (`stated`, `catalogue`, `record`, `metadata`, `ai`,
  `ai_family`, `none`). Only the closing gate's decisions count as "not affected": a pair the matcher decided not affected or ruled
  out that the gate, asked with what the pass's steps state (every pass's match records them, `shadowGate`; `ShadowGate` only turns the
  in-memory report on), does not prove not affected is undecided under `unproved`, its detail the gate's cause (`no_proof`,
  `line_not_stated`, `origin_other_build`, ..., `distro_unlisted`, `line_after_fix` and `evidence_aged` for a pair a rule of what the
  match no longer opens ruled out (INV-14, INV-14e, INV-14y, INV-14z; `TestSilence_TheCoverageNamesTheRule`), `identity_rule` for a naming rule, `affected_stated` when the gate reads a statement
  that it is affected, `vendor_advisory` for a check the box settled from an advisory's text, `others_named` when the rows of a
  vendor-wide entry name only other products, INV-4i); a person's answer stays decided
  (`TestCoverage_SyntheticProductsAreIdentifiedAndDecidedWithoutCatalogue`). Two measures say what the pairs cannot show
  (`coverjudge.go`): `Coverage.unjudged`, the installations (a line's readings `sameInstallation` puts together, judged when any of
  them is) with no source of pairs whose word decides them (neither an Ubuntu or Debian own build, `ownPackage`, with that
  distribution's data loaded, nor a product identity of any method with a version; Alpine's data lists fixed CVEs only and leaves the
  rest to the upstream ranges, so an Alpine own build needs a product identity too, and an entry only a distribution's data brings
  ties no row to a product), by cause (`origin_unknown`, `distro_no_data`, `distro_native` for a Debian or Ubuntu package with no
  package revision that the distribution's archive lists or whose source the distribution fixed in a native release, read as an
  upstream product, `identity_pending` while the customer's AI has not answered for the name, `identity_none`, `version_missing`),
  with how many carry an exploited-list entry's vendor and product names (a word-match hint for ordering, never a match; a product
  that is only a one-word vendor's name must be the first word of the name) and those causes first, and up to 20 of those names with
  the entry (`TestCoverage_InstallationsNothingCanJudgeByCause`, `TestCoverage_JudgeOfWaitsForDataAndTheAI`,
  `TestCoverage_ExploitedNamesAreAHint`); and `Coverage.distro_missed`, the (line, CVE) pairs a loaded Ubuntu or Debian
  row of any status states for an own build's release and source package, read from the pass's whole set (not the device's part),
  that the pass never paired, by package: zero by construction, so a source of pairs that skips the distribution's rows makes it more
  (`TestCoverage_EveryLoadedDistributionRowIsAPair`, on a synthetic source package). Both are null in a row stored before they were
  kept. A device the
  pass finds unchanged keeps the counts of its last full match (a device is stamped unchanged only once its match was counted); the sum
  of each pass is one row of `fnd_coverage_run` (the newest 30 kept, in the data export) and `GET /findings/coverage` (admin, counts
  only, Settings → Diagnostics and Home) serves the last one. The sum is recorded only when it is of the whole
  inventory: every watched device the pass did not see deleted or ignored has counts (`covers.pass`). A device whose reading moved
  during its write (the first pass after a start matches every device in full while the box reads its own packages and agents report
  back) is read and matched once more at the end of the pass; a device still without counts, or one the pass could not read and that
  has none yet, makes the pass partial: it records nothing, the last complete coverage stands, and a warning names the devices. Its
  writes are those of any pass: a device it did not match is not judged, so nothing closes or reopens for it.
  `TestCoverage_TheFirstPassAfterAStartCountsADeviceThatReadsAgainDuringIt`, `TestCoverage_APassThatMissesADeviceKeepsTheLastCompleteCoverage`,
  `TestCoverage_ADeviceThePassCannotReadMakesItPartial`. Counting reads the pass's readings and the rows its write left and
  changes no finding or question. The test-only build tag `holdout` runs the matcher without the catalogue's CPE aliases, so the same pass
  shows what rests on catalogue rows. `TestCoverage_SyntheticProductsAreIdentifiedAndDecidedWithoutCatalogue` (made-up products in every
  standard record shape; shapes not decided yet are skipped with the rule that will decide them). The CVEs of the pass's match set
  outside the reporting window that no finding holds, read for a sure finding only (M-15), are counted apart (`Coverage.outside_window`);
  a pair of one the data relates to a line that holds no finding of it is stored with the cause `outside_window` and counted apart too
  (`Coverage.outside_window_pairs`), never in `pairs`, as decided or as undecided; it ties no line to a product (identity, the
  installations nothing can judge) and is no distribution's miss (`TestPairStates_AnOldCVEOnALineWithoutAFindingIsStored`).
- **M-14s Stored pair states.** `fnd_verdict` holds, for every device the match pass counted, one row per pair it counted (device,
  stored software line, '' for the network OS a device states without one, CVE), with the pass's state of the pair as it is
  (`pairState`: the deciding source and affected, or the undecided cause and detail; the closing gate's answer, cause and producer;
  exploited; the distribution's no-fix reason and running kernel), never anything read from it (`unproved`, the lists). Only the pass
  writes it, right after it counts a device (`upsertSplit`, `storeVerdicts`), under the device's match lock: the rows become the
  pairs it counted, written as a difference (no write when nothing changed; `updated_at` is when a row last changed). A device the
  pass did not count keeps its rows, as it keeps its counts; a device the pass no longer covers (deleted, ignored, merged away) loses
  them at the end of the pass (`pruneVerdicts`). A line the device no longer has loses its rows at its next match. After every pass,
  the rows of each device the pass counted are the pairs of its last counted match, one for every pair the data relates (M-14), and
  sum to its counts (decided by source, possible by cause and detail, no fix, the gate's answers, the pairs outside the reporting
  window). Between passes they can differ in two cases: a merge or a delete removes the
  device's rows at once (`deleteAssetTx`, `DeviceMerged`, the foreign key to `inv_asset`) while its counts, kept in memory, go at the
  next pass; and a device whose rows could not be written keeps its old rows (none on its first pass) beside its new counts, is not
  stamped, and the next pass matches it in full and writes them. Every test on the module's test environment checks the sums at its
  end, leaving out a device a merge or a delete removed (`checkVerdicts`; `TestVerdict_AFailedWriteLeavesTheDeviceToTheNextPass`). An event's match of one device (`OnMatchChanged`) counts nothing and writes no row; the stamps
  live in memory, so the first pass after a start (an upgrade too) matches and writes every device. Nothing reads the table yet; it is
  derived and left out of the data export. `TestVerdict_TheRowsAreThePairStatesOfThePass`.
- **M-15 The reporting window.** Feeds marks a catalogue CVE of the match set that is outside its reporting window (feeds INV-34:
  published before the last 12 months, no exploited-list entry, no exploited signal, no public exploit dated in the last 12 months, no
  intrusion alert of this network naming it in the last 12 months, and
  CVEs of every age not reported): `Vuln.OutsideWindow`. The window decides which CVEs may raise a question, never that a finding goes. Every device reads
  such an entry, line by line (`windowMode`; in the pass, the match of one device and `matchOne`, through `Asset.windowLines` per row
  in `devMatch.read`). A software line that holds a finding of it reads it in full (`windowHolds`: open, still detected, closed as
  `outside_window` by an earlier release, or a person's mark that earlier close left no longer detected, its `no_longer_detected` event
  via `outside_window`; the line-less network OS finding holds the stated OS row): the finding is judged as any other, its pair may be
  asked about, and it leaves only through the match and the closing gate (`version_moved` or `software_removed` with credit, held while
  nothing proves it gone, M-3a); nothing closes because a CVE grew old, and a proved or confirmed flaw stays reported whatever its age.
  An older CVE never raises a question on a software line that has no finding of it: every other line, of the same device too, reads
  it for a sure finding only (`sureRow`, `sureOld`), by the evidence any finding needs and nothing weaker: the line's version compared
  inside a range of the product (basis version or scan: the device's agent, its SNMP answer, a version a person entered; never a
  banner's, which no CVE on no exploited list is compared with), or a Windows revision below the fix build NVD names; never the
  product's name alone, never a row of every version (NVD's version-less row, the CVE record's "every version is affected"), on a
  distribution's package only the distribution's own word on it, never through a product chosen for the line that no person confirmed,
  and only for a CVE published less than ten years ago (INV-14z's floor, `EvidenceAge`). Such a line gets that finding and nothing
  else: no question, version item, product-only finding, proof, ruled-out pair or listing apart, and its other matches do not become
  the finding's other lines (`otherLines`, `nameOnlyBeside` read the sure matches only). A finding it opens makes the line hold the CVE,
  so from the next match the line reads it in full. Another device on the same affected version, or a second line of the product on the
  device (a second install, a new line, a merged device), gets its own finding; on a version that is not affected, or without one, it
  gets nothing (not "undecided": out of scope; the pair is stored with the cause `outside_window` and counted apart, M-14). A person's "patched" a newer reading contradicts opens again (`still_detected`). A finding an earlier release closed as `outside_window` while the device
  was still affected opens again at the next match (`detected_again`, with the note that it was closed only because the CVE grew older
  than the reporting window, in its event, history and audit row). One the match no longer detects but asks a question about (the
  same device, line and CVE, a question not answered as stored, whoever or whatever answered it: `openQuestions`, which reads the
  stored rows, so a group question Ignore questions answered is not open) is undecided, never "not relevant" beside an open question:
  it is asked of the closing gate like a finding that went away and, unless the gate proves it gone, opens again held by the gate's
  cause (`TrHeld` on `Finding.windowClosed`). The reopen is recorded, not announced: a `reopened` event (`WhyUndecided`, its note
  `windowUndecidedNote` saying it was closed only because of the CVE's age and a question waits) in its history and the audit log, and
  no status change goes out (`legacyEvent`), so no notice or response rule runs on it
  (`TestWindow_TheUndecidedReopenIsRecordedNotAnnounced`). A person's own "not affected" answer to that question closes it as their
  answer (M-3a), whether given before this build's first match or after the reopen. A person's reopen of such a close, or of a mark that
  close left no longer detected, opens it held (`no_proof`) for the next match, never closed as `outside_window` again. Without a
  question it stays as it is; a person's close is not touched (`TestWindow_AWindowCloseBesideAnOpenQuestionIsUndecided`,
  `TestWindow_APersonsReopenOfAWindowCloseIsHeld`, `TestOpenQuestions_AnsweredAsStored`). Its pin keeps the CVE's data in the catalogue and the
  distributions' rows of the devices' packages (feeds INV-22a, INV-34), never puts it inside the window for other lines. An
  exploited CVE whose evidence is more than ten years old is inside the window: the matcher opens nothing for it and holds what is
  open (INV-14z). The automatic research never takes a CVE outside the window (P-12). After a pass that counted every device, findings hands feeds the CVEs of its match set and the products the devices run (`ServiceConfig.Reached`,
  `Reach`; `MatchScope.KeepOld` keeps Windows rows only for the devices' own releases and leaves out the Linux operating systems, the kernel
  and the distributions, `oldTierSkips`), from which feeds keeps the older CVEs of that software (feeds INV-34); an
  entry outside the window never widens what the entries inside it are judged by on Windows (`winNamed`, `winBuildMonth`). The coverage says while
  the first fill of those CVEs is owed (`Coverage.OlderLoading`). `TestMatchPass_ACompletePassHandsFeedsWhatItReached`,
  `TestMatchAsset_OlderEntriesDoNotChangeAnInWindowWindowsVerdict`, `TestCoverage_SaysWhenTheOlderCVEsAreStillLoading`. `TestWindow_AFindingLeavesOnlyByTheMatch`,
  `TestWindow_AFindingTheWindowClosedOpensAgain`, `TestWindow_AnOldCVEOpensOnlyASureFinding`, `TestWindow_AnOldCVEOpensASureFindingOnEveryPath`,
  `TestWindow_AnOldCVEOnAnotherLine`, `TestWindow_OtherLinesTakeOnlySureLines`, `TestWindow_AHeldLineKeepsItsQuestion`,
  `TestWindow_APersonsMarkTheWindowTouchedIsJudgedAgain`, `TestWindow_AConfirmedFindingStaysOpen`, `TestWindow_NoQuestionAndCountedApart`.

## Possible findings and the check of their advisories

- **P-1 Possible.** A CVE Vedette cannot decide for a line of a device is a possible finding: an open `fnd_question` about that CVE
  (`older_line` is one question per CVE), never a `fnd_finding` row, so never in the open totals, an alert, a report or Home's trend. It
  is counted apart (`GET /findings/possible` counts, `Overview.possible`) and a finding of the same (device, CVE, line) always wins
  (`possibleItems`). The device badge `possible` counts a device's possible CVEs when nothing open is more urgent; a device with nothing
  to check gets no badge. **A line with no version is one item, never one possible CVE per CVE its version decides**: the CVEs of its
  `version_needed` question, the every-version CVEs asked about on it (INV-4f) and the CVEs asked about on it only for want of its version
  (undecided `no_version`: a CVE that reaches the line through NVD's rows, not through an exploited list's key) are marked when read (`PossibleItem.VersionWaiting`,
  `versionWaitingQuestion`, nothing stored), left out of the possible rows, every count and the audit, and listed once per line
  in `counts.version_waiting` (device, line, how many CVEs its version decides, the exploited every-version CVEs named, CISA KEV first).
  While a line waits for its version its device is never clean: its badge counts the line as one item to review (`possible`, INV-64)
  when its other lines were matched, and the device is `cannot_check` (`version_unknown`) when none was (`TestVersionWaiting_OneItemPerLineNeverAPossibleCVE`, `TestVersionWaiting_ADeviceWithAWaitingLineIsNeverClean`,
  `TestVersionWaiting_ACatalogueCVEThatWaitsForTheVersionJoinsTheItem`). A CVE whose ranges of the line's product the vendor states only
  in its own notation (`Vuln.Schemed`, read in the product's version scheme: Synology's DSM builds) waits for the version the same way
  (`schemeDecides`), exploited or only in the catalogue (`TestVersionWaiting_RangesInTheProductsNotationWaitForTheVersion`). The decision
  coverage still counts each of its pairs, under cause `version_needed` (a pair count, not a list of maybes). A Windows line with its
  build and no update revision waits the same way for the revision (INV-15w): its entry has reason `windows_revision`, the build and
  the release(s), and names every exploited CVE of its count (`every_version`); a line with no version has reason `version`.
  **A person may skip a waiting line** (`POST /findings/version-skip`, operator, audited; table `fnd_version_skip`): the entry
  stays in `counts.version_waiting` with `skipped: true` and counts nowhere else (chips, device badge, Home) until an exploited
  CVE that was not on the line at the skip reaches it (`TestSkipVersion`). Matching is untouched. Home also asks nothing about a
  device whose "can't check" marker is hidden (`TestMutedDeviceAsksNothingOnHome`).
- **P-2 Why undecided.** Every possible CVE carries a machine-readable `detail.undecided` (`UndecidedReasons`: the reason, the range rows
  read, the advisory text that blocked a decision with its address), also in the export (`fnd_question.detail`,
  `fnd_possible_check.detail`) and grouped by `GET /findings/possible/audit`. `TestPossible_Count_EveryPossibleCVEHasAReason`.
  An operating-system row a CVE's rows do not name, when every row is an application and NVD's running-on condition of one names an
  operating system of the row's vendor (cpeMatch vulnerable false: the environment, not the affected product), is `named_as_platform_only`
  (`platformOnly`), its evidence the rows that name the system: not affected as a product. Only an exploited list ties such a CVE to the
  system's row, so the row stays possible with cause `needs_person`; an application row is matched by the same rows as always.
  `TestPlatformOnly_OperatingSystemNamedOnlyAsTheEnvironment`.
- **P-3 Check identity.** The match pass gives each checkable question (one CVE, a line with a version, no_range_data, older_line, a
  not_comparable no build attribute decides or one whose edition is known and whose release line the rows do not list, `unlisted_line`, NVD answered) `check_key`: the CVE, product, release line, exact version and the CVE record's
  stamp (`feeds.RecordStamps`). A changed version or record gives a new key. `TestPossibleCheck_KeyFollowsTheEvidence`. Both writes of
  the hourly pass (backlog, then recent entries) key every question with its CVE's record stamp, a CVE of the other write's part read
  from the device's whole list: the question names the record the research keys its reading by, so a line read once is due again
  only on a new record, and a device's rematch keys it the same (`TestCheckKey_SplitPassKeysEveryQuestionWithItsRecord`,
  `TestCheckKey_AnsweredLineIsDueOnlyOnANewRecord`). A changed
  record alone never drops a verdict: the last check of the same CVE, product, release line and release (version and stated build) keeps
  applying, either way, until a check of the new key replaces it, and the CVE is checkable again (`checksFor`).
  `TestPossibleCheck_ARecordChangeKeepsTheLastVerdict`. One exception, once: migration 14 drops every `decided_by advisory` check
  that says affected from a page's text (stored while the reading of a page of several CVEs read other CVEs' ranges, P-4; a CSAF
  document's reading and every "not affected" stay), so the box reads those CVEs again itself, with no AI call
  (`TestMigration14_DropsTheAdvisoryReadingsToReadThemAgain`). A finding such a check alone opened is held by the closing gate
  (`no_proof`) when the new reading does not detect it, like any correction of the match (M-3a).
- **P-4 The app first.** A check (`POST /findings/possible/check`, operator, one at a time, at most 40 keys, in the background) reads each
  key once (`fnd_possible_check`): the box fetches the CVE's reference pages (https, by the catalogue's tags, never an exploit page;
  through the ai module's guarded fetcher) and reads it itself (`readAdvisory`). A CSAF advisory's product_status or an OpenVEX
  document's statement is a proof read through the closing gate (`documentVerdict`, formats `csaf`/`openvex`): only for a product its
  identification helper or product id names by a CPE of this product's catalogue names (NVD's, or its own), at a version the
  installation compares with, pinning no platform, edition or update (a purl, a name alone, another product: nothing, fail closed); the
  vendor's own build; for a stated build, nothing. `fixed`/`first_fixed` state the versions they name fixed (each one, never the releases
  after a first fix), `known_not_affected`/`not_affected` the versions not affected (never "every version"), read strictly from a `vers`
  range (`strictVers`: exact versions and ranges with an included start and an end, in order, in `generic` or `semver` for a product of
  plain dotted versions; any other constraint refuses the whole range). They settle "not affected" only from the product vendor's own
  document (`ownDocument`: the CSAF publisher's namespace, of category vendor, or the OpenVEX document's `@id`, and the page, both on a
  registrable domain (Public Suffix List) that the CVE Program's CNA list gives for the product's own vendor's CNA
  (`PossibleChecker.VendorDomains` of the product key's and the catalogue's vendor; a subdomain counts, the vendor's name under
  another top-level domain or as a label of another domain never does, nor any host of a vendor the list does not hold; the page one
  only the vendor writes, `vendorPage`: never a forum, question site, wiki or bug tracker attachment there, `communityfeed.OpenToAnyone`,
  nor a project of a code forge or registry, `communityfeed.Tenant`); never a
  vendor only the document's CPE names, and for a product the catalogue knows in several builds (`productid.Product.Builds`: Java's
  Oracle JDK, Zulu, Temurin...) no document at all, since the check does not say whose build the device runs; a vendor-advisory tag
  is not enough, and another vendor's statement about the copy it bundles never closes) and only when the gate proves it beside the document's affected statuses
  (`known_affected`, `first_affected`, `last_affected`, `affected`), which open from any page. A relationship's product (installed on a
  platform, a component of another) speaks for the products it refers to: its affected status is theirs, and one that is affected or
  has no status keeps their not-affected status from closing; an affected status of a product the document names as this one without a
  CPE (or an OpenVEX id that names it) blocks every not-affected verdict of the document; a product id defined twice identifies nothing;
  a CSAF document's affected versions under a product name are read first and win (`TestReadAdvisory_CSAFStatus`,
  `TestReadAdvisory_OnlyTheProductVendorsDocumentCloses`, `TestReadAdvisory_OnlyTheVendorsRegistrableDomainsClose`,
  `TestReadAdvisory_ProductOfSeveralBuildsTakesNoBuildsWord`, `TestPossibleCheck_VendorDocumentOnlyFromTheVendorsDomain`,
  `TestReadAdvisory_StrictVersForProofs`,
  `TestReadAdvisory_CSAFRelationshipsAndNamedProducts`, `TestReadAdvisory_OpenVEXStatement`). Ranges read from text (a vendor's phrasing, a CSAF document's
  known_affected versions under a product name) only open: "affected" from any page, never "not affected", whatever page
  (`TestReadAdvisory_TextRangesOnlyFromAPageAboutThisCVE`, `TestPossibleCheck_TextNeverSettlesNotAffected`), and only from what the page
  says of this CVE (`cveTextOf`): a page that names no other CVE, whole; on a page that names others too each block belongs to the CVEs
  it is written under (`blockOwners`): a heading naming CVEs owns its section; a row is the CVEs it names; a paragraph naming CVEs as
  its subject (`labelIDs`: ids that start it, an id followed by a colon, ids in parentheses that end it, the id ending a short label)
  is theirs, inside another CVE's section too, and carries the blocks after it up to the next such block, a heading or a section's
  title (at most 40 blocks or 20,000 characters; past that the blocks are no CVE's and not shared); a CVE mentioned inside a sentence
  ("the fix for CVE-X was incomplete") leaves the block to the entry or section it stands in; a block under no CVE is the page's shared
  text. The box reads this CVE's own
  blocks, and the shared text only when no block under a CVE states a range (a bulletin stating its affected versions once speaks for
  every CVE it names; a page stating them per CVE speaks per CVE). A range or sentence written under another CVE (a project's list of
  every flaw, a quarterly patch table, a browser's release notes, a distribution's notice, "the fix for CVE-X was incomplete" in CVE-Y's
  entry) is never read for this one, and when every range of the page stands under other CVEs the CVE stays undecided with
  `ranges_of_other_cves` (`TestReadAdvisory_RangesOfAnotherCVEOnTheSamePageAreNeverRead`, which runs
  the box's reading, the AI's reading and a shared claim over every range sentence of each page shape;
  `TestReadAdvisory_OtherCVEsRangesAreTheReason`, `TestReadAdvisory_ASentenceNamingSeveralCVEsSpeaksForEach`,
  `TestReadAdvisory_SharedTextAndOtherEntries`). A decision there is the box's own
  (`decided_by advisory`, quoted) and the next match applies it like range data (affected: a finding, range origin `advisory`, its basis
  and confirmation from who stated the version; not affected: the question stays, listed as settled). Only the rest goes to the AI
  (P-6: a reading of the release line, researched by the customer's AI, P-12; checks `decided_by ai` stored before P-6 stay proposals, `confident` or `likely`); unsure keeps the
  CVE possible with the reason. A failed or budget-stopped call stores nothing. The AI reads the whole CVE record beside the pages (its
  description, the CNA's solution and the affected rows of every product it names, the line's own first, at most 40), and the record
  alone when no page could be read (none referenced, every page failed, or a script-rendered shell): a person reads the record too
  (`TestPossibleCheck_NoPageReadTheAIReadsTheRecord`, `TestLineReading_TheRecordAloneIsReadWhenNoPageIs`); a record with no text and no
  page read is not sent and nothing is stored. A check stored before this that says only that no page could be read (`no_reference_page`,
  `fetch_failed`, `decided_by structured`) is checkable again (`TestLineReading_ACheckThatReadNoPageIsReadAgainFromTheRecord`). A page
  whose text has no CVE id and no version number, or names neither the CVE nor the product (a script-rendered portal's shell), is not
  read and its text is not sent (`TestPossibleCheck_AScriptShellIsNotARead`). The AI request carries no device data. `TestPossibleCheck_AppFirstThenAIProposalsOnce`, `TestPossibleCheck_SendsNoDeviceData`, `TestPossibleCheck_AStopKeepsWhatWasDecided`.
- **P-4h The check's state tells failed AI calls.** `GET /findings/possible/check` also carries `last_failure` (the last AI call of a check that failed since the box started and since the AI last answered: when, and the box's own sentence for it, which names the profile, the kind and the HTTP status and may quote the provider's error message scrubbed of keys, as `run.stopped` and the hold reasons already do) and `paused_until` (the research worker rests until then after a stop: `aiFailStreak` failed calls in a row, a budget). Shown only: they decide nothing, the items keep their state and wait for their retry (`retryBackoff`). Needs review shows the pause with its reason, how many wait for a retry, and a link to the AI model, instead of a check that reads as running. Test: `TestCheckStateTellsTheLastFailedCallAndThePause`.
- **P-5 A person decides proposals.** Confirm one (`POST /findings/possible/{id}/confirm`; affected needs an admin) records the finding
  (range origin `ai_confirmed`, kept by the match while the answer applies; its confirmation from the version's source, never from the AI;
  its view carries the AI's check as `ai_check`: pages, quote, model) or answers not affected (the Answered list carries the check as
  `check`, `TestAIChecked_ViewAndAnsweredCarryTheCheck`); an exploited CVE proposed not affected is confirmed one by one only (the bulk confirm of Review AI answers refuses it, and an
  exploited list that cannot be read confirms nothing). A **held answer** (`heldanswer.go`) is a proposal too: the AI answered
  "affected" or "not affected", the box found its quote in the CVE record (as digested) or on the vendor's own page, and no rule let it
  decide the version (`verdictFor` is ""); it says that Vedette could not check it and gives the AI's reason (never what the
  quote lacks: `TestHeld_TheReasonHoldsBesideEveryQuote`), is read from the stored reading (no AI
  call), opens, holds and closes nothing, never speaks for another line and is never deferred (P-13), nor researched because it is one
  (`researchItems`). It stays unsure when the quote was not found, the page is a third party's or the page or passage is about another
  CVE, the later-line check refused it, the record has its own row of the product on the line, the quote places the version the other
  way, or an older reading's finding already says affected; an unsure reading of a page stored before these guards were kept stays
  unsure. A rejection covers the same answer as `coverable` does (`TestHeld_*`); reject
  (`POST /findings/possible/checks/{key}/reject`) makes it possible again and is not checked again for the same evidence. An exploited CVE
  never vanishes: `TestPossibleCheck_Count_ExploitedNeverVanish`.
- **P-6 The AI reads the vendor's statement for the release line.** What the box's own reading leaves goes to the AI once per release
  line (product and line; the versions on it named together), not per version: it answers by schema the vendor's statement for the line
  (`affected`, `fixed` with `fixed_in`, `not_affected`, `unsure`; `introduced`, `fixed_in`, `last_affected`, `line`, a verbatim `quote`, the
  page's number). The box keeps it in `fnd_line_statement` (`LineStatement`), keyed by the CVE, product, line, the CVE record's stamp
  (`CheckID.Record`) and the cited page's text hash: `quote_found` when the quote is in the text the box fetched itself, word for word;
  a bound only when the quote or the cited page names it (a tracker's "present-in" and "fixed-in" lines), of which only a bound the
  quote names places a version past it or becomes the fix (`TestLineReading_ABoundOnTheCitedPageOpensButNeverSettles`); `fixed`
  with no named bound is `unsure`; an answer inferred from another product's release line of the same record (`inferred_from`: the record
  states line N of that product fixed or affected in a release N.x and nothing for this product's line N) is stored with `basis inferred`
  (`fnd_line_statement.basis`, else `stated`; an answer whose quote is only in another product's row of the record, or in a row of this
  product about another build than the item's known edition (a pinned other edition, or a CPE "-" edition beside rows that pin the
  item's: `RecordRow.NotEditions`, rendered "edition not esr"), is inferred whatever it says, `otherProductsRow`,
  `TestLineReading_AQuoteOfAnotherProductsRowIsAnInference`, `TestOtherProductsRow_ARowOfAnotherBuildOfThisProduct`; so is one whose quote names another product of
  the record and pairs a release of the answer (a bound, the "before X" fix on the version's train, or the version or line itself, at
  any place the quote names it) with the other product, the nearest product name before it, a name inside a longer one being the longer
  one's ("Mail" in "Mail Server") and this product's edition ("Browser ESR") being this product: `unpairedBound`,
  `TestLineReading_ABoundPairedWithAnotherProductIsAnInference`, `TestLineReading_AReleaseTheQuotePairsWithAnotherProductIsAnInference`),
  keeps no bound and stands only
  as `affected`, with a quote naming that release, and only while no row of this product names a release of line N
  (`ownRowOnLine`), or as `not_affected` (a proposal for a person like every AI "not affected"), never as `fixed`; a cited page that names neither the CVE nor an advisory
  the CVE record references (the id in a reference's address, `aboutCVE`) makes the reading `unsure`, so it decides nothing either way (a held answer, P-5, is only shown to a person);
  so does, on a cited page that names other CVEs too, a quote that lies only under other CVEs, neither in this CVE's own blocks nor in
  the page's shared text (`cveText.holds`, P-4's `cveTextOf`). Only the newest reading of a (CVE, product, line) is kept, and an older one that opened a finding while the newer one does not (P-12);
  one a person rejected stays, so the same page is never applied again. The match applies it to every device and version on the line, and
  to another line of the product when the quote names a line containing the version (`readingFor`, `coversLine`), by the product's
  scheme or the generic order (`verdictFor`). An inferred reading is decided from its basis, not its quote: it never gives a fix, and when its quote names its stated line only through releases of it ("115.42" for line 115) it speaks for a
  version on that line before every such release, a release that starts a range ("from 115.1.0", "after 115.1.0") being a lower bound
  the version is at or past (`namedByRelease`), with evidence that says the AI inferred it. When the
  line the AI wrote does not place the version (it named the product or the start of the range), the line is the train of the quote's own
  "before X" that the version is on (`onQuotedTrain`, at least two numbers), so the same quote gives the same answer whatever words the AI
  put in the line; it also speaks for the other releases of that train before X, with no new research. Both only when every
  release of the train in the quote is written as the end or the start of a range (`boundsOnly`): "7.2.3 and later before 7.2.9" says
  nothing for 7.2.1. A reading of the CVE record stored as unsure for that reason alone is read this way too (`heal`), with no AI call,
  unless the question holds a row of the product's own on that train (`ownRowsOnLine`); it never stands as the older answer of a finding
  (`TestInferredReading_TheTrainComesFromTheQuote`, `TestHeal_OnlyWhatTheLineWordsHeldBack`)
  (`TestLineReading_AnInferenceFromAnotherProductsLineOnlyOpens`, `TestLineStatement_AnInferredReadingIsNeverAFix`,
  `TestLineReading_AnInferenceFromARangeOfTheOtherProductsLine`).
  Asymmetry: inside the stated affected releases is a finding by itself (range origin
  `ai_read`, evidence "Read by AI from <host>", fix only the release the quote names, its `fixed_in` or a "before X" on the version's
  own train: `LineStatement.fix`; What to do cites the page and the sentence), rejected in one click
  (`POST /findings/possible/checks/{key}/reject` with the reading's key, audit `findings.ai_reading_rejected`: every device of the CVE is
  matched again at once, the finding closes `data_corrected` and the CVE is possible again, `findingKeys`). **An AI reading never settles
  "not affected" by itself:** past the stated fix on the same line, or the line named not affected, on any page and with any basis, is an
  AI proposal a person confirms or rejects (P-5: `needs_person`, an exploited CVE's never in bulk;
  `TestLineReading_AnAIReadingNeverSettlesNotAffected`, `TestLineReading_NotAffectedOnlyFromTheVendorAndNeverAloneForAnExploitedCVE`).
  The vendor's own page (`FetchedPage.Vendor`: tagged vendor-advisory or on the vendor's host, never by what a path reads,
  `TestMarkVendorPages_OnlyTheVendorsTagOrHost`) is shown with the proposal. The fix of a finding a reading opened comes only from a
  `basis stated` reading: every version-like token of the quote follows this product's own name as the record or the catalogue writes it,
  with only spaces or its own edition word between, and the word before that name is the vendor's name, the start, punctuation or a
  lower-case word (`namedWithThisProduct`: "Mail 115.42", "Mail ESR 115.42"; never "Mail Server 115.42", "Thunder Mail 115.42", "fixed in
  115.42" or a quote with a second version not so named, which are `basis unpaired`;
  `TestLineReading_OnlyAVersionNamedWithThisProductIsStated`, `TestLineStatement_AFixOnlyFromAReleaseNamedWithThisProduct`,
  `TestNamedWithThisProduct_EveryVersionLikeToken`, `TestNamedWithThisProduct_TheWordBeforeTheName`); readings stored before the basis
  existed are `unpaired` until read again. **The basis is the box's, never the model's** (`LineStatement.boxStated`): a research answer is
  `stated` only when the box found its quote, every release the quote names follows this product's own name (with, between them, only
  the installed build's own edition: an edition the record pins for another build, a server or extended-support one, makes it another
  build's sentence; `TestResearch_AnotherEditionOfTheRecordIsNotStated`), and a release or line it so names covers every installed
  version the line serves (`statedForAll`, `TestLineStatement_StatedForEveryVersionOfTheLine`) (the version or its line, the stated line containing it, a quoted fix it is at or past, quoted
  bounds it is inside); anything else is `unpaired` (an inference from another product's line stays `inferred`), and the research detail
  shows `inferred` for every basis that is not `stated`, whatever the model wrote (`TestResearch_TheBoxDecidesTheBasis`). A reading made
  before research, from the vendor's own page, of a CVE no list has, saying not affected, is a proposal too and closes no finding
  (`TestAIRead_NotAffectedFromTheVendorsPageNeverCloses`). Anything else decides nothing (a held answer, P-5, is a proposal). A line is researched again by the automatic research only for a new input: what the research reads of the record changed
  (`researchPrint`: description, solution, workaround, the line's product's own rows, the set of reference addresses; NVD's change time
  and status, a reference's tags and other products' rows are not), or a decided reading's quote left the page it cites (once per
  vanished quote); and once for a reading made to be researched once (an older research version, the old-CVE rule, `unsureAgain`, a
  research a stop cut, a newest shared reading). Its page is fetched again after 30 days with no AI call: a page whose other words
  changed, and any page of an answer that decides nothing, keeps the reading (`seen_at`). The automatic research asks through the ai
  module's ledger (ai INV-4c); at each start the box's own research of every line the ledger does not know yet whose record has not
  moved since it was made is adopted (`adoptStanding`), and a line whose record moved is researched once
  (`TestResearch_AnUnsureReadingIsNotAskedAgainWhenItsPageChanges`, `TestResearch_ARecordStampAloneAsksNothingAndARealChangeAsksOnce`,
  `TestCheckCVE_AReadingFromBeforeTheLedgerIsAdoptedOrResearchedOnce`, `TestCheckCVE_ARealRecordChangeAfterTheUpgradeIsResearchedOnce`). A finding the reading opened has no question, so the match notes its line when due (`noteReadingDue`) for the next check.
  `TestLineReading_*`, `TestLineStatement_VerdictFor`.
- **P-7 The reading runs by itself.** What it reads never closes a CVE by itself: its "affected" opens a suspected finding, its "not
  affected" is a proposal a person confirms (P-6). After each reconcile pass the box starts the automatic reading (`AutoRead`, actor `system`, at most
  200 evidence identities, exploited CVEs first, then the highest CVSS score) while a check can run, the AI settings have it on and its
  reads for today are not used up (`PossibleChecker.Budget`); a person's check still runs as before. It runs only after the hourly
  reconcile pass, not on its own timer. Only a real stop ends a run (`CheckStop`: the AI unavailable, the reading switched off, a budget
  or the runaway fuse, the provider unreachable). A call refused for its own text or answer (`ItemRefused`: a hook, an answer outside the
  schema or cut off) is that call's items alone: the run goes on with the next item, and the automatic reading leaves those items until
  their retry time (a day), so one item that cannot be read is never first again at every run. Any other failed call (the provider
  answered an error, the hooks could not finish in time: they decided nothing) does the same with an hour's wait; `aiFailStreak` (3)
  such calls in a row, or unusable answers (`ItemRefused.Systemic`: outside the schema, cut off), with no answer between, stop the run,
  also within one CVE; a hook's refusal neither counts nor resets. The run ending its own time stops it (`CheckStop`). The ai module paces
  the automatic calls below the runaway fuse (ai INV-4), so a person's Explain in the same minute is not refused. A held item's row says
  until when and why (`PossibleRow.held`: `until` and a `reason` of the closed list `HeldReasons`: `hook_refused`, `request_refused` (the AI provider refused the request the box sent; the page says so and that it is read again after the wait, or after the next update once the tries are used up; `TestAskHeldOf_ARequestRefusalIsNotAHookRefusal`), `answer_unusable`,
  `ai_failed`; never the provider's words; its cause stays as P-8 names it); `held` is null while the automatic reading cannot run
  (switched off, today's reads used up, no AI profile), so the row never promises a reading that does not come. A person's check reads held and final items at once. The hold is the ai module's
  ledger (ai INV-4c): kept in the database, so a restart asks nothing again; `held.until` is null when the automatic reading does not
  ask the line again by itself (its tries are used up), until what the research reads of the record changes (a stamp-only change keeps
  it final) or another AI model is routed to research (`TestResearch_AFailedLineWaitsAfterARestart`,
  `TestPossibleCheck_APersonsCheckOfAFinalLineAsks`). `TestAutoRead_RunsOnlyWhenSwitchedOn`,
  `TestAutoRead_ARefusedItemDoesNotStopTheNext`, `TestPossibleCheck_TheAIFailingInARowStopsTheRun`,
  `TestPossibleCheck_TheAIFailingInARowStopsWithinOneCVE`, `TestPossibleCheck_UnusableAnswersInARowStopTheRun`,
  `TestPossible_AHeldItemSaysUntilWhenAndWhy`.
- **P-8 Every possible CVE names its cause.** `PossibleCause` (one exported function, also for the coverage of a match pass) gives each
  possible CVE one cause of the closed list `PossibleCauses`: `vendor_silent`, `page_unreadable`, `needs_reading` (no AI, or the reading to
  come), `ai_unsure`, `ai_budget`, `identity_unproven`, `version_needed`, `pending_nvd`, `needs_person`, `distro_silent` (a distribution's package
  its distribution's data has no word on, INV-14); `null` only for a settled row. The
  list row carries it (`PossibleRow.cause`) and the counts group by it (`PossibleCounts.causes`); an unlisted release line the reading can
  decide (checkable) has the reading's cause, not `version_needed` (`TestCheckable_AnUnlistedLineIsRead`).
  `TestPossibleCause_EveryPossibleRowHasOne`, `TestLineReading_CauseWithoutAIAndWithTheBudgetUsedUp`.
- **P-9 The customer's AI identifies what no standard data names.** A software line with no CPE, no distribution package, no catalogue
  alias and no CVE record that writes its names (coverage identity `none`), whose version the agent, SNMP or a person stated, and that is
  no distribution's package (`aiPackage`: a package is asked about only when its package manager names another archive, origin `vendor`,
  or its metadata points at vendors, P-9m; a distribution's native package such as a metapackage is not, nor does a stored answer for
  it apply), is asked
  about after a match pass (`AutoIdentify`, the same switch, readiness and daily reads as P-7, before the reading). The box generates up to
  20 candidates itself (`identitycand.go`), only from products its own catalogue names (`Identifier.Products`: a range's CPE
  vendor:product, a CVE record's product key, an exploited-list entry; nothing is fetched): the publisher and display name are cleaned
  (legal-entity words, the line's version, version numbers, architecture, language and text in parentheses dropped, `IdentityKey`) and
  ranked by the words they share with each product's vendor and name; the same cleaned name is only the first candidate, never a link.
  A name no product shares a word with is not asked (it stays `none`). The AI answers by schema a candidate's id, `none` or `unsure`,
  whether the program is that product itself (`exact`) or only a part of its family (`family`: an agent, a client, a plugin of it), with
  a reason (at most 5 names a call, exploited-list candidates first); the box keeps a product only when it is one it offered and shares
  a non-stopword with the name (`verifyChoices`; anything else is stored `unsure`; a product not said to be `exact` is `family`). A
  `family` match is stored and counted (coverage identity `ai_family`) and opens nothing yet. One row per cleaned (publisher, name) in
  `fnd_identity` serves every device. A line a first-match check linked (P-9f, `Linked`) is not asked (`unlinkedOf`): the link is the
  AI's answer for the line. The two jobs start side by side after a pass, so each takes a line's name before its call and leaves a name
  the other holds or answered since its run began (`aiLines`, `identityTake`, `firstTake`): one AI answer per line, whichever job asks
  first (`TestFirstOnce_*`). A line that has both a first-match link of its product and this name's answer (another line of the name,
  such as an agent's program list, was asked; or a box stored both) is matched under the older of the two (`linkFirst`; the identity
  feed's product never wins over a link), so a later answer never takes a line's product away and the match and the device page agree
  (`TestFirstOnce_ALaterIdentificationOfTheSameNameKeepsTheLink`, `TestFirstOnce_ABoxWithBothAnswersKeepsTheOlder`). It is asked once per input (`identityPrint`: the products a person rejected for the name, and whether the
  catalogue still offers the product an answer named); the catalogue's candidates moving and the answer's age ask nothing (a
  candidate-set print moved for 12.6 % of a test box's names in 30 days of catalogue change, over the 5 % gate). A call that fails
  after it was sent leaves its names to the ledger's wait (an answer out of format: each name alone once more a day later; a call a
  hook refused: each name alone at once); an answer from before the ledger is adopted at the first pass and tagged with its input
  (`fnd_identity.candidates`), so no later pass asks it again (`TestIdentify_AnAnswerFromBeforeTheLedgerIsNotAskedAgain`); the run goes on with the next names, and `aiFailStreak` failed calls in a row (a hook's
  refusal aside) stop it, as in P-7 (`TestAIIdentity_FailingInARowStopsThePass`); a budget, the runaway fuse, a missing profile or an
  unreachable provider stops the run (the binary's `aiCallError`, the same rule as P-7). Every call that reached the
  provider counts toward the daily number, and the identification may use at most half of it (ai INV-6d). Each run reports the calls
  its names due need (`Identifier.ReportPending`, at most 5 names a call, at most one run's calls) once it knows them, and again when
  it ends, the calls of the names no call took (a stop because today's reads ran out, `CheckStop.DailyReads`, leaves them pending;
  any other stop, such as an AI that is unavailable or unreachable, and nothing due report 0), so the reading and the research leave those
  reads of the day to it (ai INV-6d); a run the budget holds before it starts leaves the last report as it was
  (`TestAIIdentity_ReportsPendingCalls`, `TestAIIdentity_ABigBacklogReportsOneRunsCalls`). `AutoIdentify` is held by the identification's own share (`ReadBudget.IdentifyReached`),
  not by what the reading may use (`Reached`) (`TestAIIdentity_RunsWhileOnlyTheOtherJobsReadsAreUsedUp`). The names sent
  have the box's device and account names, email addresses and user folders replaced (`scrubber`, `Identifier.PrivateNames`; a name that is
  one word of four letters or more that ten or more distinct catalogue products share, such as "linux" or "server", is left: it names products, not the customer,
  `commonProductWords`, `TestIdentityScrubberLeavesCommonProductWords`). Effect
  (`Software.AIProduct`, set by every `MatchInput` this service reads, `aiInventory`; `devMatch.aiGuard`): the chosen product only
  opens. A version inside its ranges is a finding unless the line's own names decide the CVE, or the version is not of the product's
  numbering (`aiNumbering`: its first number is below the lowest first number any release the product's rows on the list name, so
  the identity proves the product but not the release; the CVE is then possible, undecided `version_scheme_mismatch`, with the
  product's rows, and nothing opens); the finding's evidence carries the
  identity (`Evidence.Identity`), it is never confirmed by the version alone (suspected: the device states its version, not that the
  CVE is about this software), and the view says "Identified by AI as <title>" (`View.identity`, with the AI's reason and model). What
  its ranges say otherwise (outside, a version needed, a question) decides nothing: the pair reads as the line's own names read it, so
  nothing is closed, proved or asked on the AI's word. "Not this product" (`POST /findings/{id}/identity/reject`, operator, audit
  `findings.ai_identity_rejected`) stores a `rejected` row for the name that wins over the AI (the product is never offered for it
  again), drops the AI's choice and matches again at once the finding's device and every device whose last match had a line of that
  name (the findings close `data_corrected`, resolved by that person: `goneVia`, `identityRejectedBy`). No AI: nothing runs, and the lines stay `none` in the coverage unless the identity feed names their product (INV-63). `TestAIIdentity_*`,
  `TestIdentityCandidates`, `TestIdentityScrubber`, `TestAIIdentity_ADistributionsNativePackageIsNotTheAIs`.
- **P-9m A vendor's package gets its product from its package metadata** (`metaidentity.go`), before the AI is asked. A packaged line
  the device's distribution did not build (not `swInfo.pkgBuilt`, its origin not `distribution`), with no CPE and no catalogue name, whose
  reading keeps package metadata (inventory INV-28: maintainer domain, homepage and repository hosts, archive or rpm vendor label;
  `Software.Meta`), is offered to feeds' identity index (`ServiceConfig.Makers`, feeds INV-42; the binary keeps the answers per index
  stamp, so every read of a device follows the index as it changes). The line takes a product only when the metadata points at exactly one
  CNA and exactly one of that CNA's own products, at the largest fit, is spelled by the package name with no word left that is not a
  label of a domain that pointed at the vendor, a word of the vendor's name or an edition word (`editionWords`: `enterprise`); a word
  such as `doc`, `dev`, `client` or `agent` names another package and blocks it. A tie or no fit goes to P-9 with the vendors' products
  as the first candidates (`withIndex`; the AI is told the vendors as the publisher, `makerText`; its choice of one passes the box's
  check when the product's title shares a word with the name); no AI: the line stays `none`. The identity is weak, exactly as the AI's:
  it only opens through `devMatch.aiGuard` (suspected, `Evidence.Identity` method `metadata` with what it rests on, `Basis`; the view
  says "Identified from package metadata as <title>"), it never proves, closes or asks, the coverage counts a pair it alone reached and
  that did not open as undecided `identity_unproven`, and the closing gate never reads it as the line's product (`identity.weak`). "Not
  this product" holds per package name and CNA on every device (a `rejected` row of publisher `cna:<short name>`; audit
  `findings.metadata_identity_rejected`). A finding it opened is no anchor of the deferred group. **Confirm product**
  (`confirmidentity.go`; `POST /findings/{id}/identity/confirm`, operator, audit `findings.metadata_identity_confirmed`; Undo `POST
  /findings/{id}/identity/unconfirm`, audit `findings.metadata_identity_unconfirmed`): a person says the finding's software line is the
  product its metadata names. Stored per line (`fnd_identity_confirmed`, migration 0012, a new table so a rollback ignores it), pinned
  to `metaHash` (package, source package, maintainer domain, homepage and repository hosts, label, CNA, vendor and product): it applies
  only while the line's metadata gives the same hash and the same product, otherwise the identity is weak again (fail closed). While
  it applies (`AIProduct.Confirmed`) the product's names are the line's own (`identity.weak` false, no `aiGuard`), so the vendor's data
  decides the line's CVEs both ways and the closing gate reads it as the line's product; the coverage counts the line `confirmed`, the
  finding's evidence carries who and when (`Evidence.Identity.ConfirmedBy/At`, `View.identity.confirmed`), and its findings are
  anchors of the deferred group. It confirms the product, never a CVE: an exploited CVE below the first affected release stays
  undecided (`Gate`'s `belowIntroduced`). Only a metadata identity is confirmed (the AI's choice is 404 `not_found`); a product the
  line no longer gives is 409 `identity_changed`; a second click changes nothing. "Not this product" deletes every confirmation of the
  package name and product and wins. `TestConfirmIdentity_*`. `TestMetadataIdentity_*` (synthetic vendor Acme). A package's names (INV-4l) are read
  before it: the identity speaks where they say nothing of an entry.
- **P-9f A stated line whose first match found no CVE gets one AI check** (`firstmatch.go`). After a match pass, every line a device
  or a person states (not an agent's program list, not a distribution's package, not a guess, not a Windows release; a version the
  device or a person gave; no product a package's metadata, a person's confirmation, another box's AI or a `family` answer chose) with no open finding and no unanswered question on it
  (`silentLines`, at most 3 a device) is asked about (`AutoFirstMatch`, the same switch, readiness and identification share of the daily
  reads as P-9) once per product and release line (`firstKey`: `productKey` and `releaseLine`, shared by every device with the pair;
  ai ledger kind `first-match`, one print, so a pass, a restart or a feed update never asks again and a new version is one more
  question; at most 25 lines a run, 5 a call, a line the ledger asks alone (`AskState.Alone`: the last try of a batch the provider refused) in a call of its own, `firstBatches`, `TestFirstBatches_ALineAskedAloneHasACallOfItsOwn`; a line the identification of software placed, with a product no person rejected, is never asked, also by a run that started before the placement: its product is the line's answer, P-9). Sent: the line's maker,
  product and version (device and account names, email addresses and user folders replaced, `scrubber`), its kind and the NVD names
  it was compared under; the AI answers an NVD product name and the CVEs it believes affect the version (ai INV-4d). The box keeps the
  name only when NVD's CPE dictionary has it (`content/cpenames`, every product name of the dictionary, embedded; exact or the one
  loose spelling of the vendor's), stored per product and line in `fnd_first_check` (migration 0019, a new table so a rollback ignores
  it): `linked`, or `compared` when it is a name the line was already compared under, `unknown`, `not_in_dictionary`. A linked name is
  given to every line of the product (`identities.linkOf`): the product's first link stays for good (`readFirstLinks` keeps the oldest, `storeFirst` never overwrites a linked row), so a later check of another version that names another product never replaces it and never closes what the first link opened; the device page shows that answer as `already_linked` with the kept name (`TestFirstMatch_TheFirstLinkStaysTheProducts`) as its chosen product (`Software.AIProduct`
  `Linked`, method `ai`, weak): it only opens through `devMatch.aiGuard` exactly as P-9 (suspected, labelled, the summary says the AI
  linked the product to the NVD name), it puts the name in the match scope so the older CVEs of it are read (feeds' old tier) and later
  CVEs come through the normal match, and "Not this product" drops it for the line's name for good. Each named CVE is kept with what
  the catalogue says (`listed`: its record names the product or the kept name, either spelling of a kind word, one maker whatever
  its spelling; `not_held`; `other_product`, dropped): the AI never opens a finding itself, the normal match decides and what it cannot
  goes to the research. `GET /findings/devices/{id}/first-match` (viewer) says per silent line: `waiting` (only while an AI can run),
  `failed`, or the outcome with the name and the CVEs; a silent line the identification of software placed (up to 3 a device besides
  the 3 asked about) says `linked` with the product it chose and when, once, whichever job answered, only when NVD's CPE dictionary has
  that product (`placedName`: a CVE record's product key or an exploited-list name is never called NVD's; such a line is not shown)
  (`TestFirstOnce_AnIdentificationIsTheFirstMatchAnswer`, `TestFirstOnce_TheLinkStaysOnThePageAndANewVersionIsOneCall`). A line with no answer says from the ai ledger and the read budget
  (`firstPending`, `firstGateOf`) `asking` while a call runs, else why its last call failed (`why`: the provider refused the request,
  out of format, unusable, a hook, hooks late, the box's repeat limit (nothing sent), the provider failed: `firstWhyOf`,
  `TestFirstWhyOf_EveryLedgerFailure`), what holds the next call (`wait`: the provider's hold, today's reads, the identifications'
  share of them, this month's budget; the hold that ends last, and this month's budget, which has no end, over any other) and when the
  box asks again (`next_at`: the later of the ledger's wait and the hold's end, none under this month's budget; or `final`: after an
  update or an administrator's change of the task's profile); the state is the question's, shared by every device
  with the product and release line, and the page speaks of the product, never of a call for that device
  (`TestFirstMatch_AFailedLineSaysWhyAndWhenItIsAskedAgain`). No AI, or the automatic reading off: nothing is asked and nothing is
  said of a line with no answer. Tests: `TestFirstMatch_*`.
- **P-10 Reported only for an older build.** A possible CVE whose rows are only the exact builds a third party tested
  (`third_party_tested_build`), every one older than the release the line runs (`testedBuilds`: `laterThan`, or an older release line by
  `lineOrder`; a range, a row that does not read or a list `undecidedRows` may have cut reads none), on no exploited list and with no exploitation signal the reporting window keeps it for (`CVERecordText.Kept`, feeds `Store.Kept`: an
  exploited signal of a vendor or researcher, an intrusion alert here, a public exploit dated inside the window), not a proposal,
  with no fix the question names, whose cause the record or a reading of it leaves (`vendor_silent`, `ai_unsure`, `needs_reading`,
  `ai_budget`), with no stored reading of the vendor's own page, and whose CVE record was read and gives no solution, no workaround, no
  reference tagged as the vendor's (vendor advisory, release notes, patch, mitigation) and no dispute or unsupported-when-assigned tag
  (`recordSilent`, read through `PossibleChecker.Record`) is listed apart (`PossibleRow.older_build`: the builds
  tested and the year of the CVE id) and counted apart: `PossibleCounts.older_build`, not in `possible` or its `causes`;
  Home and the lists show both numbers. Never hidden: the device badge `possible` counts both and says how many are of the group
  (`DeviceStatus.older_build`, `possibleByDevice`), so a device whose only possible CVEs are of the group keeps a badge. Without the record (no checker, a read error, a record not read yet) the CVE stays in the main list.
  It changes no decision: the question, its check key, the automatic reading and every answer stay as they are, and nothing closes
  (`markOlderBuilds`, run by the list, Home and the device counts only). `TestOlderBuild_AThirdPartysOldTestedBuildIsCountedApart`,
  `TestOlderBuild_NoRecordNoGroup`, `TestOlderBuild_RecordNotReadNoGroup`, `TestOlderBuild_VendorPageReadingKeepsMainList`,
  `TestOlderBuild_RecordSilent`, `TestOlderBuild_TestedBuilds`.
- **P-11 Waiting for the distribution.** A possible CVE whose cause is `distro_silent` (a distribution's package its distribution's data
  has no word on, INV-14; `PossibleItem.DistroPending`) is listed apart, closed until opened, like the older-build group: counted in
  `PossibleCounts.distro_pending` (and `distro_pending_exploited`, so the header says how many are exploited and nothing is hidden), not
  in `possible` or its `causes`; Home, the lists and the API carry both numbers. The device badge leaves it out (`possibleByDevice`: the
  main list and the older-build group only), and so does Needs your input and Home's `input` (`distroPendingQuestion`, the one
  definition of the group; the row carries it as `PossibleRow.distro_pending`, which the web groups by). It never alerts (P-1) and is
  never read by the AI (`checkable`). Each row keeps the distribution's reason. It changes no decision. Of the group, the questions
  whose distribution states it is still triaging the CVE (reason `distro_triage`) are also counted per distribution and release
  (`PossibleCounts.distro_waiting`, `distroWaiting`): the CVEs once each, those on an exploited list, the devices, the software with
  the most of them (at most 10, the most first, each with how many of its CVEs are exploited), each named as the device pages name its lines (the name most questions of its source
  package give: "Linux kernel", never the source package "linux"; source packages whose lines go by one name are one) and how many
  there are, read from the distribution's build the question records (`QuestionDetail.Distro`; a question stored before it was kept
  counts from the next match), the most CVEs first: the page says "Ubuntu has not assessed 603 CVEs for 26.04 yet" in one line. Each
  row of the group names the distribution and the device's release it waits for (`PossibleRow.distro`), so an exploited one can say
  "Ubuntu is still assessing this exploited CVE for 26.04". A pair the distribution's data never lists for the release is no question
  at all (INV-14). `TestPossible_DistributionSilenceIsCountedApart`, `TestInput_DistributionSilenceIsNotAnInputItem`,
  `TestSilence_TriageWaitsByDistributionAndRelease`.
- **P-12 The customer's AI researches what the box cannot decide.** What the box's own readers leave (P-4) goes to the research job
  once per (CVE, product, release line), every device and version on the line sharing it (`PossibleChecker.Research`, one call per
  line; `TestResearch_OneResearchPerLineSharedByDevices`), never per device. The request carries the CVE, a digest of what the box read
  for free (`researchDigest`: whether the record's writer is the vendor's own CNA or a third party, the description, solution and
  workaround, every product's rows, each row's default status, the references with their tags), the dates Vedette's own data holds
  beside the record (`researchFacts`, from the CVE's entry as the match reads it, `researchEntry`, read once per CVE and only when a
  line is asked: the day the CVE was published, said to be the record's day and not the fix's; for each product the line's own rows
  name (`keyProduct`: the catalogue product's NVD names, else the key's own, compared as `productid.NormKey`), the first release day
  of the release line holding an installed release, from endoflife.date (`releaseLineOf`; none for a pre-release build,
  `notPlainRelease`, as `lineAfterFix`), and the fixed releases NVD or the product's own CNA states (`FixBounds`), at most 8, those
  nearest the installed release first and the rest counted with where they are, below the first listed or above the last
  (`nearestFixes`), a release longer than 40 characters counted, never cut, **with no day**: a bound's day is only the latest a
  source may have stated them (NVD's last change of the CVE, or the day the box read the record), on a test box's data later than
  CISA's date added for 1,819 of 1,821 listed CVEs and over a year after publication for 1,501, and read as the fix's day it would put
  a later line before the fix; CISA's exploited-list entry, its date added and required action, never anything of VulnCheck's list,
  whose data stays on the box; feed text as one clean line (`oneLine`: names at most 60 characters, the action 300); a fact not held
  is left out; whole facts within 1,500 bytes (`factsBudget`, `wholeFacts`): past it a whole fact is left out, never cut, the fixes
  before the release lines, as the digest's rows state the fixes too and only the facts give a line's first release day), the pages
  the box read, the product's vendor and catalogue name, its versions, line and edition, and the kinds of devices it runs on
  (`platformsOf`: an inventory kind and a system that names no device), never a device's name, host name or address. The facts travel
  apart from the digest
  (`ResearchRequest.Facts`, a data block of their own): the ai module never looks a quote up in them, so a quote copied from them is
  not found and no reading rests on Vedette's own dates as the record's word (`TestResearch_TheFactsGiveTheDatesVedetteHolds`,
  `TestResearch_AFixBoundsLateDayIsNeverSent`, `TestResearch_AFactVedetteDoesNotHoldIsLeftOut`,
  `TestResearch_ALongFixListKeepsTheFixesNearestTheLine`, `TestResearch_TheFactsDropAWholeFactPastTheBudget`,
  `TestResearch_PastTheBudgetTheLinesDayStaysAndTheFixesGo`,
  `TestResearch_TheFactsAreCleanAndOnlyTheLinesOwn`, `TestResearch_AVulnCheckEntrySendsNothingOfVulnCheck`,
  `TestResearch_TheFactsTravelApartFromTheDigest`, ai `TestResearch_AQuoteFromTheFactsIsNeverFound`, cmd/vedette
  `TestPossibleChecker_TheResearchFactsReachTheProviderCleaned`). The answer (`ResearchAnswer`: verdict, the AI's
  confidence and basis, bounds, line, quote, its page, where the box found the quote, every layer's model, tokens, searches and pages)
  becomes the line's reading (P-6, `researchVerdict`: the cited page among the pages the box read, else the record, else the research's
  own page, marked the vendor's by the record's tags or the vendor's host; a "not affected" whose fix the quote or its text names is a
  fixed line) and keeps P-6's every rule, with one change: the quote counts where the research found it (in text the AI's tools
  returned, the digest, or the box's live fetch of the cited page; `quote_found`). Its research is stored beside it
  (`fnd_line_research`: layer, quote check, tokens, the steps), deleted with it, and served with the reading
  (`AiReading.research`). Outcomes: "affected" with a checked quote opens a finding (range origin `ai_read`), with no checked quote it
  decides nothing (`TestResearch_AffectedOpensOnlyWithACheckedQuote`); "not affected" never closes anything: the question stays open
  as a proposal for a person (`TestResearch_NotAffectedNeverClosesARow`); "unsure" stays possible with the AI's reason. **A line first
  released after every fix** (`laterline.go`): a "not affected" whose quote does not name the installed line decides nothing, unless
  the answer's ground is `released_after_fix` and the box's own checks hold (`releasedAfterFix`): the research answered "not
  affected"; the vendor's quote was found, is this product's (not inferred from another product's row), names a fixed or last affected
  release and every installed release is past each release it names, the fixed or last affected release itself on a line the box
  orders before the installed line (`lineAfter`: the product's version scheme across lines, else the generic order; one it cannot
  order proves nothing); the record has no row of this product on the line (`ownRowOnLine`); the answer's release sentence was
  found word for word (`ReleaseCheck` tool, digest or live), names this product's train of the installed releases (`pairedInQuote`
  with `trainNames`: a scheme's line, with or without its ".0" parts; else the major release, or the minor one where the catalogue
  installs one train per minor release; never a release inside the train, whose date says nothing of when a parallel line branched
  off), and the earliest day its date allows (a full date
  or a month; a year alone or a numeric day and month is none) is after the CVE's publication day (`CVERecordText.Published`, the
  box's own date) and after every date the vendor's quote gives, and not in the future. **An exploited CVE** (on an exploited list or
  named by any exploitation signal, `Feeds.Exploited`; a list that cannot be read counts as exploited), often published before its fix
  ships, needs one more sentence: the answer's `FixQuote` found word for word (`FixCheck`), naming the fixed or last affected release
  or the CVE, with a date, and the line first released after the latest day that date allows; without it the reading is `unsure`
  (`TestLaterLine_AnExploitedCVENeedsTheFixDated`). Then the reading is `not_affected`, basis
  `inferred`, its reason the box's sentence ("Line 9 was first released on 18 Mar 2014, as the release sentence below says: after this CVE was published on …", with
  "and after the fix shipped on …" for an exploited CVE, else saying that the day the fix shipped was not checked), its
  check `likely`, and the research detail keeps the check (`ResearchDetail.ReleasedAfterFix`, `AiResearch.detail.released_after_fix`:
  the release sentence, its page and host, the dates and the fix, and for an exploited CVE the sentence dating the fix with its page) for Review AI answers, which shows the reason, every quote and its
  pages; `verdictFor` applies it to the reading's own line only, to a version on a line after the fix (`lineAfter`). It is a proposal like every AI "not
  affected" (an exploited CVE confirmed only by name). Short of any check the reading is `unsure`, its reason saying which check
  failed: an older line the list leaves out and a parallel line released before the fix stay unsure
  (`TestLaterLine_ACheckedReleaseDateIsAProposal`, `TestLaterLine_WhatTheBoxCannotCheckStaysUnsure`,
  `TestLaterLine_AnExploitedProposalNeedsItsName`, `TestLaterLine_DatesInASentence`). A research of reader 3 (before this check) that
  opened nothing (unsure, not affected, or its quote not found) is researched once more; one that opened a finding stays
  (`TestLaterLine_AnOlderResearchThatOpenedNothingIsAskedOnce`). **The AI never
  closes its own finding either:** a newer reading that no longer calls the version affected (not affected, unsure, past a fix, or
  "affected" with bounds that leave the version out) keeps the older readings that did (`storeStatement`: an older affected or fixed
  reading whose quote was found stays unless the newer one states the same status and bounds;
  `TestResearch_ANewerAffectedAnswerDoesNotCloseTheAIFinding`), and the match keeps the finding detected on the newest of them (`lineReading.held`) while
  its question is stored with `Detail.Review` (never in Needs your input or the possible list): it waits in Review AI answers with
  `PossibleRow.finding` naming the open finding, and only a person's confirmation closes it (`ConfirmReview` answers the question not
  affected and matches the device again; an exploited CVE only when named; rejecting the older reading does too). A newer "affected"
  with a checked quote opens at once (`TestResearch_AnAIFindingStaysOpenWhenTheAINowSaysNotAffected`). Questions the distribution's
  data or the device's own version decides (`distro_silent` reasons, `version_from_network`, `package_unknown`) are never researched,
  whatever key they kept (`checkable` in `checkUnits`; `TestResearch_DistroPendingQuestionsAreNeverResearched`).
  **One rejection is enough, decided per version in the resolution:** a person's rejection of a reading covers every reading of the
  line that says the same for the version (`coveredBy` in `readingFor`; `refusal` reads it alike for a record re-read and for sharing, P-14): the older ones, and newer ones read from the same record and
  cited page (its text; a page only the AI's tools read: its address); never one that says the opposite (a "fixed" reading calls one
  version affected and another not: `TestResearch_RejectingANotAffectedNeverHidesALaterAffected`), and a newer reading from a changed
  record or page is a new statement (`TestResearch_OneRejectCoversTheSameVerdict`). A reading's key is what it states
  (`LineStatement.identity`: line, record, page, status, bounds, basis, whether its quote was found), so a newer answer from the same
  record and page never overwrites an older one (findings 0008 replaced the unique identity index with a plain one). **The life cycle
  is one set of pure decisions** (`lineStore`, `readingFor` with `coveredBy`, `lineOutcome`), driven by `TestReadingLifeCycle_Matrix`
  through every sequence of up to four events on one line (AI readings affected / not affected / fixed before or past the version /
  unsure, quote checked or not; a person's reject, confirm with or without the exploited tick, reopen; record re-read with the quote
  kept or gone, cited page changed, exploited flag), checking after each step that a finding closes only by a person, an affected
  reading with a checked quote is never hidden, no AI output answers the line, and no rejection covers another verdict. **A previous reading is researched once:** a reading the previous reader made from the record's first references (no research
  behind it) that decides nothing (unsure, or its quote was not found) makes its line due once, by itself, within the research share
  (`LineStatement.toResearch`); a previous reading that decides stays; a line with a research reading is researched again only when the
  record changes or a quote it found leaves its page, never by age alone (`TestResearch_APreviousReadersUnsureReadingIsResearchedOnce`).
  **Where a quote was found is where it is credited:** a quote found in the box's digest is the CVE
  record's (no host, "found in the CVE record") or the reference page the box fetched, never the page the AI cited
  (`TestResearch_ADigestQuoteIsTheRecordsNotTheCitedPage`). **What the AI reads** (`researchExcerpts`, `core/pagetext`): the box reads up to 8 of the record's references (16
  candidates, vendor's first, at most 2 per site, an http one as its https form, none tagged broken link or not applicable;
  `TestChooseRefs_ReadsHTTPReferencesOverHTTPS`), and names the software as the devices show it when that name names its vendor or
  product and carries no path, address or name of one of its devices (`shownNames`, `TestResearch_TheShownNameGoesWithTheVersion`, `TestResearch_AShownNameWithAPathOrADeviceStaysHome`) and cuts from their full text the passages naming the CVE or an advisory the record
  cites (a table row with its header rows and section, a heading's section, a paragraph with its heading, a short page whole, the head of
  a page about the CVE and its rows naming the product), each once, at most 24,000 characters, each with its page's number; the request
  says whether the record has rows its vendor wrote (`VendorRows`) and whether a vendor page was read (`VendorPage`). **The lines of a CVE share
  its research** (`checkCVE`, `sharePages`): the pages a line's research read (`ResearchAnswer.Read`, at most 8 per vendor) join the pages of the
  CVE's next lines of that vendor's products (excerpts cut from them, a vendor's page marked, the quote checked against them), and once a
  line's research went to the web the next ones are `Researched` and do not search and fetch the same sources again (
  `TestResearch_TheLinesOfOneCVEShareItsWebResearch`). **Old CVEs** (research version 5): the request carries the
  CVE's publication day (`ResearchRequest.Published`), and a CVE published before `ReadBudget.OldBefore` (the AI setting, 24 months) is
  researched from the box's own data only (ai INV-6e). A line whose standing reading rests on a version-4 research that went to the web
  is due once more (`webBeforeOldRule`): researched again from the box's data when its CVE is that old and the reading decides nothing
  (unsure, or its quote not found); a decided reading is kept and only its research version moves on, with no call, as does every
  such line of a recent CVE or with the setting off (`TestResearch_AnOldCVEsWebResearchIsRedoneOnceFromTheBoxsData`,
  `TestResearch_AnOldCVEsDecidedWebAnswerSurvivesVersion5`). A CVE with no known publication day counts by the year in its id
  (`publishedOrIDYear`, as ai INV-6e). The research detail
  records `reader` (3), `fallback` and `fetch` (pages, bytes, excerpt characters); a line read by an older research version is researched
  once again (`toResearch`; `TestResearch_TheBoxCutsExcerptsFromTheFullPages`, `TestResearch_AnOlderResearchIsRedoneOnce`). **The research worker** (`ResearchWorker`, the module's `research` job, runs while the module is
  on): it works through the possible CVEs as soon as they are due, not once an hour: `researchParallel` (2) CVEs at once, each CVE's
  lines in turn, a CVE an exploited list added in the last 7 days first, the newest addition first, one day's additions by CVE id (`freshFirst`, `TestResearch_AFreshlyExploitedCVEGoesFirst`: the ai module releases the research's reads in four parts of the day, ai INV-6e), then the longest-waiting line first (no standing answer, then the oldest look; `byLineAge`), every CVE stored as soon as it ends,
  and its devices matched again when it stored a check or a reading, for several CVEs at once (`laterMatch`: the first CVE of a run and an
  exploited one called affected at once, the others at most once per four times the last match's length, 15 seconds to 5 minutes, and
  before the run ends): a look that found every reading still standing (the same page,
  or a new record that still holds the quote) matches no device. A finding's line a match noted due (`noteReadingDue`) leaves that note only once a check read it: a pass
  that leaves it (waiting, past `possibleAutoMax`, stopped before it, a person's check cut or dropped) or could not read it keeps it due
  with no match, and one whose pages could not be read waits a day like a possible CVE's (`TestResearchWorker_AnUnreadDueLineWaitsADay`; `TestResearchWorker_ALookThatChangesNothingMatchesNoDevice`, `TestResearchWorker_AFindingsDueLineStaysDueAfterAFailedRead`,
  `TestResearchWorker_AStoppedPassKeepsTheDueLinesItNeverReached`, `TestResearch_APersonsCheckCutKeepsTheDueLinesItLeaves`). Its queue is the database's state, read again after each pass, so a restart loses nothing.
  It never takes a CVE outside the reporting window (M-15; `windowOut`: those of the last full pass's match set, with those a match of
  one device read since), a held line's question of one included: the research fetches a CVE's reference pages by its id, and an older
  CVE asked for by id would tell which software the network runs. After a start it takes nothing until the first full pass says which
  those are. A person's own check (`StartPossibleCheck`) still reads them (`TestResearch_NeverTakesAnOutsideCVE`).
  A match (`OnMatchChanged`, the hourly pass through `AutoRead`) wakes it, so a new possible CVE or a changed record is researched at
  once; a person's check goes in front of the queue (`push`), never queued twice for one key nor while that key is
  being checked, and no two calls of one CVE run together (`drain`). It rests (nothing taken) while the AI is not ready (module off, no
  profile routed), the automatic reading is off, today's reads or the research share of the month are used up (the possible CVEs show
  `ai_budget`), and for `researchPause` (1 h) after a pass that stopped, or until the stop's `CheckStop.RetryAfter` when that is sooner (the automatic research's share of the hour: `TestResearchWorker_AStopWithARetryTimeRestsOnlyThatLong`; the lines stay due; such a
  stop keeps a person's queue, which runs while the automatic research rests, `TestResearchWorker_TheHoursShareKeepsAPersonsQueue`) (a stop also ends a person's queue at once, said once in the
  check's state: `TestResearchWorker_APersonsQueueStopsAtTheBudget`), unless a person's request arrives or the AI settings change
  (a budget raised, the research share, the automatic reading turned on, a profile or routing: `ResumeResearch`, run by the ai
  module's `OnSettingsChanged`; the next pass rests again only if it would still stop, `TestResearchWorker_ARaisedBudgetResumesAtOnce`); a key it took is left for `researchSettle` (15 min), so nothing
  loops. A line whose call failed stores nothing and waits as the ledger says (paid transient: 1 h, 6 h, final at the third; a
  one-line call's unusable answer: final; a hook's refusal: a day); a line the ledger does not let the automatic research ask for its
  record (answered, final) is not taken again until the record moves on (`researchMark`). On shutdown no new call starts, every answer
  received is stored, and a call cut short after its request was sent counts as a failed try (it waits; the next start does not ask it
  at once). A stop after a paid answer keeps the answer (`ResearchAnswer.Partial`) and the line is researched once more for the layer
  it left (`TestResearchWorker_ShutdownKeepsTheQueue`, `TestResearchWorker_AFinalLineIsNotTakenAgainAfterAStampOnlyEdit`,
  `TestCheckCVE_StoresThePaidAnswerThenStops`).
  `PossibleCheckRun` (one pass) has `lines_total` (the release lines of the possible CVEs the AI may research) and `lines_done` (those
  with an answer). Tests: `TestResearchWorker_DrainsTheQueueWithoutTicks`, `TestResearchWorker_StopsAtTheBudget`,
  `TestResearchWorker_ShutdownKeepsTheQueue`, `TestResearchWorker_OneCallPerLineUnderConcurrency`,
  `TestResearchWorker_ATimedOutLineBacksOff`. **Bulk confirm** reads the exploited lists again inside its write
  transaction (`TestReview_ExploitedIsReadInsideTheConfirmation`). A reading
  survives a re-read of the CVE record (a new stamp) while its quote is still in the new record text or on its cited page as the box
  fetches it then: only its record identity moves on (`rehashStatement`), no tokens, and the readings of the same line, record and page that a person
  rejected or that a rejection covers (`coveredBy`) for any version a device has on the line (the check's, and every question's and
  finding's of the CVE on it: `lineVersions`) move with it, so every cover holds (any other reading stays on the record its quote was
  checked against: `TestResearch_ARecordReReadKeepsAPersonsRejection`, `TestResearch_ARecordReReadKeepsTheRejectionForEveryReadingItCovers`,
  `TestResearch_ARecordReReadKeepsTheCoverForVersionsOutsideTheCheck`;
  `TestResearch_SurvivesARecordReReadOnlyWithItsQuote`,
  `TestLineReading_ReadAgainWhenTheRecordOrThePageChanges`); a page only the AI's tools read is fetched by the box after 30 days and the
  line researched again when the quote is no longer on it. **Review AI answers** (`GET /findings/review`, viewer): the AI's "affected"
  and "not affected" proposals (`reviewable`), exploited first, filtered by device, software line, the AI's confidence and whether the box found
  the quote, with `exploited` counting the exploited rows. **Bulk confirm** (`POST /findings/review/confirm`, operator, 1 to 500 question
  ids, one transaction, `confirmOne` like P-5): a row whose CVE is exploited is confirmed only when `include_exploited` names its CVE,
  else it is skipped as `exploited`; an "affected" row an operator sends is skipped as `needs_admin`; a row that no longer waits is skipped as `not_waiting`; an exploited list that cannot be read
  confirms nothing (`TestReview_BulkConfirmExcludesExploitedUnlessNamed`). There is no "Research deeper": a CVE the box cannot decide stays
  Not decided for a person (no route asks the AI to research one line again; a stored research of mode `deeper` from an earlier
  release still reads and shows as it was).
- **P-13 CVEs a needed update already covers are grouped, not researched one by one** (`deferred.go`). When a software line of a device
  already needs an action, an undecided CVE of the line that is not exploited cannot change it, so it is not worth the customer's AI
  tokens or attention one by one. An anchor of a line is an open finding of the same device and line whose range origin is not the
  AI's reading and that was not opened through the product the AI chose (`anchorsOf`; of several, the fix that names most, then the
  newest release); an accepted or handled finding is not open, so no anchor. A line with no anchor finding has one when the CVE record
  of another of its possible CVEs is tagged unsupported when assigned (`Feeds.Unsupported`, feeds' reading of the CVE Program's mark)
  and one of its rows matches the installed product, edition and line strictly (`lineCovered`: the row holds the installed release, or
  names a release of its line where the catalogue names the product's lines; never on "might", an edition or platform the box does not
  know); the action is then to move to a supported release, and the tagged CVE stays an ordinary row. A possible CVE of a line with an
  anchor is **deferred** (`PossibleItem.Deferred`, `PossibleRow.deferred`) when it is undecided (not a proposal, not settled, not
  waiting for its distribution), on no exploited list, no exploitation signal of any age names it (`Feeds.Exploited`: an exploited
  statement, a public exploit or scan template, an intrusion alert here, whatever its date; a signal that cannot be read defers
  nothing), and the line's action covers it: when the action is a release to install, no range the CVE states for the line still holds
  the target and, when the CVE states releases at all, the target is at or past the end of one of them or past a release it
  lists (a release older than everything a CVE lists says nothing of it; the end of a range on a later release line is never
  the target) (`updateTarget`, `past`, `holds`: an inclusive end at or past it, a range with no end, every version, an edition the box does not
  know, an exact release of the line at or above it). A CVE the target does not leave stays an ordinary undecided row and is researched; a CVE with no
  stated range for the line is grouped (the group says "not checked one by one", never that the update fixes it). It is
  derived when the possible CVEs are read, never stored: it stays an open question with its cause, is never closed, never not
  affected and never goes through the closing gate. It is counted apart (`PossibleCounts.deferred`, not in `possible`, its causes,
  `unchecked` or the device badge, whose device has the anchor open). The research worker and a person's "Check possible with AI" leave
  a line only when every device's row of it is deferred (`checkUnits`, `lineCount`).
  When the anchor closes (the version moved, a person handled it: `handle` wakes the worker) the rows are ordinary possible CVEs again
  and are researched by themselves. The row names its anchor (finding, or the tagged CVE's question), the anchor's fix key and the
  action. The target of an update group is the lowest release at or above the anchor's fix, among the fix and the exclusive ends of
  the candidates' ranges, that leaves every stated range of every candidate (the rule `planReleases` applies to a block), else the one
  that leaves the most (`updateTarget`; `raised` when it is not the anchor's fix). It is judged on every read, so the lists, the counts
  and the worker agree; a scope of pinned CVEs alone reads their catalogue entries only (`MatchScope.PinnedOnly`). Tests:
  `TestDeferred_AnUpdateTheLineNeedsCoversItsOtherUndecidedCVEs`, `TestDeferred_OnlyAnOpenFindingDecidedByDataOrAPersonIsAnAnchor`,
  `TestDeferred_ALaterFixTheDataStatesRaisesTheTarget`, `TestResearchWorker_SkipsALineOnlyWhenEveryDeviceRowIsDeferred`,
  `TestDeferred_ResearchResumesWhenTheAnchorCloses`,
  `TestDeferred_ARecordTaggedUnsupportedAnchorsOnlyALineItMatchesStrictly`, `TestDeferred_ACVETheTargetDoesNotLeaveIsNotGrouped`. `TestUpdateTarget_CoversOnlyWhatTheCVEStates`.
  **Out of support** (`supportended.go`): a line is out of support when the release dates of the installed product give its
  release line an end that has come (`ReleaseLine.EOL`) and the installed build is the maker's own (`makersBuild`: never a
  distribution's package, an operating system or another maker's build; `supportLineOf`: a name that says the line is supported
  wins) or a rebuild the catalogue knows ("Eclipse Temurin JDK 20"), whose line is over once every maker who dates the product has ended it
  (`TestSupportLineOf_ARebuild`), or, with no finding anchor, when a record tags it unsupported as above. Its undecided CVEs that are on no exploited
  list, named by no signal and with no rejected answer are not deferred but marked `PossibleItem.SupportEnded`: counted in no
  possible count and no group, never researched, one entry per program name and release line over all devices that names them
  (`PossibleCounts.support_ended`, `cves`), one item each on the device badge, skipped like a version prompt. Their rows are read
  by a search for the whole CVE ID alone (the CVE's page shows what the AI found of it). An open finding whose fix
  is a release on another line still supported keeps the update as the action (`fixLeaves`). `TestSupportEnded_*`,
  `TestMakersBuild`, `TestSupportLineOf_NamesThatDisagree`.
  **Groups** (`reviewgroup.go`): every possible CVE not settled is in one of you, confirm, checking, waiting, undecided and
  update (`reviewGroup`), and `PossibleCounts.groups` counts them as Needs review lists them. `TestReviewGroup`,
  `TestReviewGroups_EveryKindOfRowAddsUp`.

- **P-14 The shared research feed: product facts in, product facts out** (`community.go`; core INV-44 sends and receives; wire format `vedette.research.v2`, `core/communityfeed`). **Out**: `SharedReadings(since, limit)` gives the claims the readings of this box's own research (P-12) state, after the mark `since` (`communityfeed.Mark`: asked time, then statement key, so readings of one time are never passed over), in mark order with the mark of each and the mark of the last reading looked at (at most `limit`; a reading whose record cannot be read now ends the look before it; a reading's claims share its mark, and core sends a reading cut in the middle of its claims again whole). **A reading waits before it leaves**: only a reading the box made at least 72 hours before the call is read (`shareHold`, one constant, no setting; `asked_at <= now − shareHold` in the same query, so the mark never passes a reading still waiting, readings being read in the order of their asked time), its product claims with it (they share its row and asked time), and whether a person's "no" stands is read at that call: a person has three days to reject what the box's research found before it may leave the box. A look at the line that keeps the reading (a record change its quote still stands on: `rehashStatement`) keeps its asked time, so the wait counts from when the box made it; the same record and page are asked again only after `statementRecheck`, which stays longer than the hold (`TestCommunity_AResearchReadingIsSharedOnlyOnceTheHoldHasPassed`, `TestCommunity_ANoSaidWhileAReadingWaitsKeepsItOffTheFeed`, `TestCommunity_ProductClaimsWaitWithTheirReading`, `TestCommunity_TheSharePositionNeverPassesAWaitingReading`, `TestCommunity_AReadingLookedAtAgainDailyKeepsItsAskedTimeAndGoesAfterTheHold`). A reading gives its own claim only when: quote found and checked (`tool`, `digest`, `live`), status affected or fixed with a stated end (fixed in, or last affected), basis stated (never inferred or unpaired), research mode not `community` (a shared reading is never shared again), the record as it is now (`recordHash(rec.Stamp)`, and its dateUpdated known), and its quote no row of the CVE record (`recordRow`: every box reads those already) and, when it cites the record itself, in the record's own words (`mayLeave`: its description, solution or workaround, as the feed's aggregator checks). The labels the box's digest writes before each line are never part of a quote (`pagetext.DropLabels`, also when a stored reading is read; `TestDigestLines_OnlyTheRecordsOwnWordsLeaveAsAQuote`, `TestStoredLabels_AreDroppedWhenAReadingIsRead`). **A person's "no" never leaves the box**: no claim of a reading a person's "no" stands for is sent, neither its own nor its product's claims (`refusal`, the one rule the match, a record re-read and sharing read: their rejection of it, or a rejection that covers it, `coveredBy`, for a version a device has on its line, `lineVersionsOf`, read in one query for every CVE of the look, the same as the match reads for that device; also after a record re-read moved it with the rejected reading to the new record; on a line no version is left on, a rejection that covers it wherever the two say the same, `mayBeCovered`: what leaves the box errs on the side of the "no"). Nor does the fact they said no to leave in another reading's claims (`refusedFacts`): no claim states the fact (`communityfeed.GroupKey`) of a reading a "no" stands for (its own claim or its product claims, wherever it is in the order), and no product claim states, as a box reads it (`claimSays`: inside the range, or past its fix on the version's train), the verdict the person said no to for a version a device has, however its bounds are written; a page's default goes with a range of its page that goes, or when it applies there with that verdict. A reading held back is looked at all the same: the mark moves past it, and it is never sent later, also when the "no" no longer stands then (a new research of the line is a new reading) (`TestCommunity_ARejectionKeepsEveryReadingItCoversOffTheFeed`, `TestCommunity_ARecordReReadNeverSharesAReadingARejectionCovers`, `TestCommunity_ARejectedFactNeverLeavesInAnotherResearchsProductClaims`, `TestCommunity_AProductClaimSayingWhatAPersonRejectedForTheirVersionIsNotSent`, `TestCommunity_ALineNoDeviceIsLeftOnStillHoldsBackTheCoveredReading`, `TestCommunity_AReadingHeldBackStillMovesTheSharePosition`, `TestCommunity_AHeldBackReadingIsNotSentLater`). The strict builder `shareClaim` writes one affected range from an allowlist: the product's standard id (`productCPE`: the catalogue's NVD name, else a row of the CVE's own record naming the same vendor and product, never the box's own name), the scheme and bounds in the scheme's canonical form (`wireBounds`, the one place the scheme is chosen: the product's version scheme as the wire format names it, `vmware-esxi/1`, else `dotted/1`; every bound through `communityfeed.CanonicalVersion`, and a bound with no canonical form means nothing is shared, never a guessed form: `TestCommunity_BoundsAreWrittenInTheProductsSchemeOrNotAtAll`), the end the reading's fix (else its last affected release), the start the reading's introduced release when the quote names it, else the end's line start when the quote names that line, else `"0"` only when the quote names no release of another train (`NamesBound`), else the end's line start (`communityfeed.LineStart`): a quote that lists the fixes of several trains never becomes "every release before" one of them (`TestCommunity_AReadingGivesOneRangeItsQuoteNames`: Java's "6u113, 7u99, and 8u77", Git's seven fix trains, a model list, a record row), every bound named by the quote (`communityfeed.NamesBound`), `ModelFamily` of the model; never the reading's verdict, reason, profile, asker, steps or pages, nor any version installed here (no field names the reading's line, though a range's start may show the train it researched). Introduced `"0"` passes `NamesBound` only when the quote names no release of another train; a claim dated after the next day is never read (`TestCommunity_AClaimFromTheFutureIsNotRead`); one box's past-fix with its quote read here on the vendor's own domain is a proposal (`TestCommunity_OneBoxsFixReadOnTheVendorsSiteIsAProposal`). A "not affected" reading (the later-line rule's included) sends no claim of its own (`TestCommunity_ANotAffectedReadingIsNotShared`). **The product's claims** (`productclaims.go`): while the box shares (core `CommunitySharing`: the switch on and a relay address; cmd/vedette's research door sets `ai.ResearchRequest.ProductClaims`), a research also answers what its sources state for the product on every release train (`ResearchAnswer.Claims`, at most 16, affected or unaffected ranges with their own sentence and page) and what a page says of the versions it does not list (`Default`, unknown unless a source says it), each quote looked up by the ai module only in what the research read (tool text, the digest, the reference pages: never a new fetch). `researchClaims` keeps, in `detail.claims` of the research (stored detail only, no migration, never in the API), each claim whose quote was found there (`tool` or `digest`), whose page is a public address (the record's page for the digest; an address with a query only when it is itself a reference of the CVE record, `claimURL`: a page the model opened by a search address could carry this box's version), with at least one bound, every bound canonical in the product's wire scheme (`wireBounds`), its start chosen as `shareClaim`'s (`rangeStart`) and the whole claim `Sendable` (`Validate`, `NamesBound`); a failing claim is dropped alone; a page's default only with a kept range of its page and none of its page dropped (`withPageDefaults`: a default is what the page's list leaves out). The share run sends them with the reading's own claim, whatever the reading's verdict (`productClaims`: never a community reading, a product with no standard id or another scheme, a quote `mayLeave` refuses; the page rule again), each fact once (`TestProductClaims_EveryTrainItsOwnClaimAFailingOneDroppedAlone`: Git's seven trains are seven claims, Java's "6u113, 7u99, and 8u77" three from their line starts; `TestProductClaims_SharedWithTheReadingsOwnRange`). The box's own verdict is never read from them. `TestCommunity_TheSharedPayloadCarriesNoBoxData` plants device names, addresses, host names, users, paths, the installed version, tokens, prompts, profile and model names and finds none in the payload, and exactly the 14 fields of a claim. A submission carries claims only (each fact once, sorted: `communityfeed.Encode`): a CVE the box could not settle is never sent. **In**: `SetCommunityFeed` holds the verified feed's claims in memory by CVE (most contributors first; a claim that fails `Validate` or `NamesBound` is dropped). A line due for research is read from it (`communityReading`, in `checkCVE` before the research call; and `ApplyCommunity`, the pass for a box whose AI does not run). Affected ranges with an end, unaffected ranges and pages' defaults are read; an affected range with no end decides nothing, nor a default whose page has no range in the feed (`TestCommunity_AnOpenRangeOrALoneDefaultIsNotRead`). A claim counts only for the same CVE and product (`cpeNames`), when its `record_modified` is not older than this box's record (`CVERecordText.Modified`, the record's own `dateUpdated`, never NVD's lastModified), written in the scheme this box writes the product in (`wireBounds`; another scheme is never compared: `TestCommunity_AnItemInAnotherSchemeIsNotRead`), only for an installed version the box's own comparison reads as the device states it (`readsVersion`: the product's scheme with the build, else the generic order), and when its quote stands here (`sharedClaimOf`): checked again in the record, or on its page only when the page is on a site the CVE record references (`referenceHost`; a page on any other site is never fetched, so a signed feed cannot make the box contact a host its sender chose) and the box can read it (not found there, a page that names neither the CVE nor an advisory of the record, or on a page of several CVEs a quote in what it says of another one, `quoteAboutCVE`: the claim is not used; not read: the claim's own `quote_check` stands; `TestCommunity_OnlyAReferenceHostIsFetched`). The claims that count are judged together for each version of the line (`jointVerdict`, never one range alone): in a version scheme, `versionscheme.Judge` over every span (a range ending on the version's own train decides alone); in the generic order, the ranges whose end is on the version's fix train (`onFixTrain`) decide alone, else every range. Inside one: affected, read from that claim (no AI call). Then (`communityVerdict`): a page's affected default that applies to the version is affected too; a page's default applies only with the ranges of its own page (at least one in the feed, the version inside none of them: they decide it) and only when no range of the product, of any page, ends on the version's train (`defaultApplies`, `endsOnTrain`). Inside an unaffected range (its own bounds, `inClaimRange`), past the end of a range of the version's own train and inside none, or under a page's unaffected default: a "not affected" proposal; past a fix only when that claim has two contributors or more, or this box read its quote on the product vendor's own domain itself (`Verified` and `VendorDomain`); one box's range only ever opens (`TestCommunity_ASingleBoxsFixIsNoProposal`); an unaffected range or a default needs no more, as the feed accepts them only on agreement or the vendor's own site. Affected wins over not affected for the same version (`TestCommunity_AnUnaffectedRangeIsAProposalForItsOwnVersions`, `TestCommunity_APagesDefaultAppliesWithItsRangesOffTheirTrains`). An unaffected range's reading speaks only inside its bounds (`communitySays`), its proof the range's own span (`stated_unaffected`, never every version of the line); an open unaffected range's proof is its span from its start; a default's reading speaks only for the versions it was read for (`detail.community` `default`, `versions`) and stands on every range of the product too (its item key, `defaultItem`, folds in the keys of the feed's ranges of the same CVE, product and scheme, so a feed that adds, corrects or drops one withdraws it and the line is read again: `TestCommunity_ADefaultsReadingIsWithdrawnWhenTheRangesChange`), its proof the line (`stated_unaffected` or affected, every version): format community, so it holds and never closes. Anything else is unknown: the line is researched here. A wrong range ending on another train never calls a version past its own train's fix affected (`TestCommunity_RangesAreJudgedTogetherByTrain`), and a deciding claim whose own reading of another version of the line says otherwise than the joint verdict is not used. A shared "not affected" never replaces the box's own research: in `checkCVE` it is stored first and the research runs (its reading, stored after it, is the line's own answer), and the line stays due while the community proposal is its newest reading (`toResearch`; `TestCommunity_PastTheFixIsAProposalForAPerson`). A claim that cites a vendor's CSAF or OpenVEX document is only a pointer: the box reads the document only when its address is itself a reference of the CVE record (`recordReference`; after a redirect, the address it was read from too): a referenced host can serve other paths anyone writes (a code host's raw files, a forum's attachments), so a path the feed chose is never a vendor's document here, either way, and the claim is read as before (`TestCommunity_APathTheFeedChoseIsNoVendorDocument`). The box reads such a document and decides each version of the line from it exactly as a document it found (`communityDocuments` through `readAdvisory`: the vendor's "affected" from any page, its "not affected" only from the product vendor's own domain, where both the address asked for and the one the page was read from after redirects are, `FetchedPage.Final`, through the closing gate), every page beside the others and beside the CVE record's own reference pages (read in the feed's pass too): "affected" from any wins whatever the order, "not affected" settles only when none says affected, a check settled by the vendor's word (`advisory`), never by the claim's; a document it cannot read, or one that decides nothing, leaves the claim read as before, and a version settled so is not read from the feed again (`TestCommunity_ItemCitingVendorCSAFSettlesThroughTheDocument`, `TestCommunity_APointedDocumentIsReadOnlyOnTheRecordsSites`, `TestDocument_TheVendorsOwnOnlyWhereItWasReadFrom`, `TestCommunity_PointedDocumentsDecideTogether`, `TestCommunity_TheDocumentNotTheItemDecides`, `TestCommunity_APersonsAnswerIsNotAskedAgainByAPointedDocument`). A claim is read only for its own product: of one CVE's claims for several products, a line reads the one whose product id names it (`TestCommunity_AnItemIsReadOnlyForItsOwnProduct`). A CVE whose readings cannot be stored is logged and the pass goes on with the others (`TestCommunity_AStoreErrorHoldsNothingBack`). The basis is decided here (`statedForAll`). The reading is stored as the line's reading (research mode `community`, profile `community`, no tokens, `detail.verdict` the verdict it was read with) and every rule of P-6 and P-12 applies unchanged: affected with a checked quote opens a finding (range origin `ai_read`, evidence "From the community, read from …"), marked as the feed's (`Evidence.Community`, set in `checkedDetections` from the reading it stands on and written again with the evidence at every match, so it follows that reading): every list says "From the community" for it, never "Found by your AI" (`CveRow.community`, `ai` true too; the fix block and the fix card count them as `community_found` within `ai_found`; `TestCommunity_FindingCarriesCommunityEvidence`, `TestCommunity_OwnAIFindingIsNotCommunity`, `TestLists_CommunityCountedApart`), and the reading's research keeps who shared it (`detail.community`: the feed's contributors at the time this box read it, and whether its quote is on the vendor's own site: a registrable domain the product vendor's CNA gives in the CVE Program's list, on a page only the vendor writes (`VendorDomains` and `vendorPage` as for a vendor's CSAF document: never a page anyone can write on there, `communityfeed.OpenToAnyone`, nor a project of a code host or registry, `communityfeed.Tenant`), computed here and never the feed's word, false for a quote from the record or when the list cannot be read: `TestCommunity_VendorDomainIsComputedNotTrusted`); not affected is a proposal in Review AI answers labelled "From the community", nothing closes by itself. `TestCommunity_AnAffectedItemOpensAFindingWithNoAICall`, `TestCommunity_AStaleOrUnquotedItemIsResearchedHere`. **Withdrawal**: a reading stands only while the feed carries its claim. The reading keeps the feed version and the key of the claim that decided it (`detail.community` `feed`, `item`: `communityfeed.ClaimKey`, a hash of the claim's fact, `GroupKey`: CVE, product, scheme, status, scope and bounds, with its page, quote and `record_modified`; never the dates, model, quote check or contributors), kept in the stored detail only (the API shows `contributors` and `vendor_domain`). A feed that no longer carries the key (the claim corrected or removed), or the feed switched off (`SetCommunityFeed` with no claim), marks the reading withdrawn (`markShared`, `detail.community.withdrawn`; the claim back clears it). A withdrawn reading is read as if never stored (`readingFor`): no opener, no proposal (its Review row leaves, with no warning row), its line due for research; a person's rejection of it stays theirs. A finding only it opened, that it still calls affected, ends by Vedette as `shared_research_withdrawn` (`goneVia`, an exit of the closing gate: no proof, answer or "not affected" is written; the CVE is possible again on the line, `findingKeys`); a person's or a safe check's confirmation holds against it, and a finding other data still detects stays open on that data. The order never closes a finding a corrected claim still opens (`applyCommunity`): the due lines (the possible CVEs and the lines whose finding stands on a reading to withdraw, which the match notes: `noteShared`; a device no match noted since the start is matched first) are read from the new feed as if the old readings were gone, the new readings stored, then the marks written by claim in one write, then each device concerned matched once. A CVE whose record could not be read or whose readings could not be stored keeps its readings that pass while the feed still has a claim of it (`TestCommunity_AFailedReadHoldsTheWithdrawalOfItsCVE`). A reading made from a feed replaced before it is written is not stored when the current feed no longer carries its claim (`storeChecks`, `communityIndex.carries`, in the write itself: `TestCommunity_AReadingOfAReplacedFeedIsNotStored`). A reading stored before readings kept their claim stands while the feed has a claim of the same CVE and product. A shared reading has its own key and never drops or overwrites a reading the box made itself (`identity`, `lineStore`: `TestCommunity_ASharedReadingNeverReplacesTheBoxsOwn`). A record change is not a withdrawal: a claim older than the record is not read, and a reading of the older record stays until a new reading replaces it (a person's answer stays as given). `TestCommunity_RemovedItemClosesTheFindingItAloneOpened`, `TestCommunity_CorrectedItemThatStillCoversKeepsTheFinding`, `TestCommunity_CorrectedItemThatNoLongerCoversClosesIt`, `TestCommunity_WithdrawalKeepsAFindingOtherDataDetects`, `TestCommunity_WithdrawnProposalLeavesReview`, `TestCommunity_FeedOffWithdrawsEveryReadingAndTheItemBackClearsTheMark`, `TestConfirm_PersonAnswerStaysAfterWithdrawalAndRecordChange`, `TestCommunity_StaleItemIsNotUsedAndChangesNothingElse`. A shared not-affected beside the box's own research of the line (applied, rejected or held) does not make the line due again (`TestLineReading_ASharedNotAffectedBesideARejectedOwnReadingIsNotDue`).

## Invariants

**Matching**
- **INV-1** One finding per (device, CVE, line) (M-1).
- **INV-4** Exploited-list entries are keyed `vendor|product`; a "multiple products" entry yields a finding only through an NVD row
  that names the software itself. A line's key matches an entry's key as written or as one product of one maker however each spells it
  (`productid.LooseKey`: "Fortinet Technologies Inc|FortiOS" is CISA's "Fortinet|FortiOS"; for "Multiple Products" the maker alone,
  `productid.MakerKey`; `keyedTo`, `keyedBy`, `rowKeys`). `TestKeyedTo_TheListsKeyUnderEverySpellingOfTheMaker`.
- **INV-4a** Version ranges come from feeds' match set (NVD's with the CVE record's CNA rows beside them, else the record's). A record
  row beside NVD's that is not its vendor's complete list (`Affected.AffectedOnly`) only ever makes a version affected, and only a version
  it states: outside it, it neither applies nor proves "not affected" (`decide`, and `viaNVD` never closes on a reach only such a row
  gives). Where every row NVD has of the product is pinned to operating systems, a record row that names none is read on those
  (`onNVDSystems`, `rowstogether.go`: the record of CVE-2026-3845 says "Firefox", its description and NVD's row Firefox for Android), whoever
  the maker is (`TestReadTogether`). Inside its range, a record row does not call the version affected when it spans release lines and a row that decides states the fix of the
  version's own line, which the version is at or past (`asideReader`: one record range for every line, "before 7.1.2", beside NVD's
  range per line, "5.5.0" before "5.5.22", on 5.5.25). The line is read from the rows' own ranges (`rowsLine`, `onRowLine`,
  `onEndLine`, as `unlistedLine` reads it: a major line, a line of three numbers); the fix must come from a row of the line's own
  product and build (`entryFor` own, `install.judge`, its pins, not another system's), must not be where the version's line starts
  ("before 6.0.0" of 6.0.3, `opensLine`), no row of the line may list a release at or after it affected (the fix did not hold), and NVD
  must state lines (the fix's row starts on the line, or the rows that decide fix two lines or more). The record row stands whenever it
  speaks for the version's line itself: its end on that line or that one release, its start on that line at or past the fix (the flaw
  came back), or its end the first release of a line above with no line NVD names between ("before 7.2.0"); a row of the vendor's own
  complete list (`VendorCNA` with `DefaultUnaffected`) and a row with no version (`versionEvidence`) always stand. `decide`,
  `pinnedInside` and the closing gate's `rangeProofs` (INV-14v) read a row set aside alike (the gate draws no "affected" from it and
  widens no fix with it), so whether a finding such a row alone opened closes is the gate's own reading of the rows that decide; a lost
  row keeps it open where NVD has no rows of the line (`lostRow`, INV-4f). The "not affected" note names the range set aside and the fix of the line (`asideClause`)
  (`TestDecide_ARecordRowAcrossTrainsYieldsToAFixOnTheVersionsTrain`, `TestDecide_ARecordRowStillSpeaksForItsOwnBranch`,
  `TestDecide_AFixOfAnotherSystemsBuildLeavesTheRecordRow`, `TestGate_ARecordRowAcrossLinesSetAsideLetsTheLinesFixClose`,
  `TestGate_ARecordRowWithNoVersionIsNotSetAside`, `TestAside_TheRowsThatStand`,
  `TestMatch_AFindingTheRecordAloneOpenedClosesOnTheBranchFix`; cost: `BenchmarkMatchAsset_RecordRowsAcrossLines`). A row of a complete record list (`VendorList`) decides both ways, an exact release it lists too (`nvdNames`). A finding the
  record's rows alone call affected stores `range_origin` `cna`, or `adp` when only a third party's ADP row of a product no other origin names calls it affected (`recordDecidedBy`, `Affected.ADPRow`). A line with no usable version that cannot be decided is
  a question, not a finding. A row inside one release branch that is not the version's and does not compare with it (VLC's `0.4.3-ac3`
  against 3.0.20, `otherBranch`) is set aside: the rows that compare decide, and rows set aside alone decide nothing
  (`TestDecide_RowOfAnotherBranchDoesNotBlockTheDecision`). So is a range in the other of the two numberings a maker uses at once, years beside
  small numbers ("11.0" to "11.2.8" against 2026.2.2: `secondNumbering`), while one range from small numbers into years ("6" to "2025.11.2") holds
  every small release from its start and every year up to its end (`schemeClash`; `TestDecide_EachReleaseByItsOwnNumbering`). Beside rows set aside, a
  row of another build (macOS on a Windows device, another edition) decides nothing either: the version stays asked about
  (`TestMatch_ARowOfAnotherSystemDecidesNothingBesideOneSetAside`). OpenSSL's letter releases past `z` (`0.9.8za`, `1.0.2zd`, `1.1.1zk`) order
  after `z` and compare like any other (`TestDecide_OpenSSLLetterBranches`).
- **INV-4j** Evidence per installation. A software line can hold several readings. Readings with the same upstream version (or one
  without a version; a version given that does not read matches only the same text) and the same source package or the same package release (one upload builds the product and its extras) are one
  installation and share their evidence, and so are two readings of the device's package database where one version is a less precise
  prefix of the other ("8.3" of a package naming only the train beside "8.3.6" of the package installing it). Other readings (a distribution's package beside a third-party build of another release, two
  releases installed side by side) are other installations. Each is decided on its own evidence: a distribution's word, a range or a
  vendor statement decides only the installation it is about. An installation with no evidence of its own is asked about (one question
  per line) and blocks the line's proof from closing a finding (`unspoken`, `sameInstallation`). Affected evidence on any installation
  still opens the line. `TestInstallations_EachDecidedOnItsOwnEvidence`.
- **INV-4f** Record shapes (`recordshape.go`), read from the rows' shape, never from the product they name: an application row whose
  version is NA (`-`) beside a row that versions the same product is about no version and does not apply to a line with a version (CPE
  name matching: NA and a value are disjoint; alone, or on an operating system or firmware, it stays undecided; an NA row that names a
  build, an edition, system or architecture, is apart only beside a versioned row of that same build); a bare row of every version
  beside a row of the same product and build that ends and has no start is NVD's legacy "and earlier" marker, and the bounded row decides; an exact
  row named by a word ("preview_release") is set aside, and decides nothing unless the version is past the end of a row that says No. A
  partial CVE record proves "not affected" for a version past a fix it states (an excluded end; an included end, "through", is the last
  version known affected, not a fix) on a train it covers (OSV's introduced/fixed): past a row from
  0 with no listed row above the version, or past a row that starts on the version's own major.minor (its excluded end, or the fix the record states
  for it: feeds `LineFix`, a lone unaffected version), or that is about the version's longer line from its first release ("44.0.0-alpha.1" before
  "44.9.1" on 44.13.3: `onLineOf`), or at or past such a fix on that fix's own first number with no listed row above the
  version; a version between listed trains, or between the last one listed affected and such a fix, stays a question (`pastRecordFix`,
  `TestRecordShape_PartialRecordPastItsFix`).
  A pre-release is proved "not affected" by its place only when its numbers are apart from every bound of the rows and one of them is on its
  own first number ("1.150.0-insider" past "before 1.141.3": its maker went on from that fix to its release). One of the release a bound names may be
  built before its fix, and one of a new major line is built beside the fixes of the line before ("3.0.0-RC3" and "before 2.10.40"): both stay asked
  (`clearOfBounds`, `TestMatch_AnEarlyBuildPastAFix`); a channel's build the closing gate holds as before (INV-14t).
  The same holds for NVD's rows and a CNA's list: a record that lists only the release lines its vendor still supports says nothing
  about an older line it does not list, so a version outside every row, below a range that starts at the first release of a later
  line, and past no fix of its own line (a range from its line's start or ending on its train, a range from 0 ending on its line as
  the record's other ranges name lines, those of its own major first; a range on one line speaks for that line alone, a stated `LineFix`) is no proof of "not affected": undecided `ranges_start_at_branch_only`, asked as `no_range_data` (listed), never a
  finding on that basis (`unlistedLine`). The vendor's complete list (`VendorList`, a complete CVE.org record), the product's own CNA
  stating in the record every version it does not list unaffected (feeds `UnlistedUnaffected`), a line newer than every
  listed one, and a start inside a line (where the flaw came in) still decide. Windows releases and the vendor's own schemes keep
  their rules. `TestUnlistedLine_OlderLineIsNotClosed`. The closing gate reads that statement with the list it is about: the rows of
  the product's own list (`Vuln.VendorLists`, feeds `UnlistedUnaffected`, only a list the generic comparison reads whole) are each an
  affected statement, and every other version of the product is stated unaffected by its own CNA; on an exploited-list entry, whose
  match reads NVD's rows alone, this is the only way the vendor's word reaches the gate. The matcher does not read `VendorLists`.
  `TestGateShadow_TheVendorsWholeListProvesUnlistedLines`.
  A CNA row in the vendor's own notation for one release line (feeds `Range.OpensOnly`: version_type `vendor:semver`, start and
  end both plain numbers on the same major.minor, no system or model limit, a product without a version scheme, a vendor whose
  scheme findings does not compare itself) reaches the match as `VersionRange.VendorBranch`: affected only, with no fixed release,
  no default status and no vendor-list flag. It may open a finding for a version inside it; its `Contains` answers unknown, never
  no, for a version that is not plain numbers (rc, revision, R-S trains). It never states a version outside it unaffected, never
  makes the record's list complete, and `unlistedLine` sets it aside (its start inside a line is not the first release of a line).
  Its train is what its start and end share (10.5 for [10.5.0, 10.5.6), 7.2.3 for [7.2.3.1, 7.2.3.15)): a version at or past its
  end on that train carries the fix (`fixTrainReadings`, `onBranchTrain`), a version on another train does not. That reading is no
  proof (the row is not the vendor's complete list), so the closing gate keeps an open finding held (`no_proof`) for a person to
  confirm. A distribution build keeps its distribution's word (INV-14). `TestVendorBranch_*`.
  A row limited to an operating system whose builds do not run on the device's (`otherSystem`) states that system's fix and is not
  read here; only `systemReadings` may rule the line out by such rows. `TestPlatformRows_AnotherSystemsFixProvesNothing`.
  A version at or past a fix (an excluded end) on that fix's own major.minor, inside no row and below the start of no row of that
  train, is not affected under both readings of such a list (every affected release listed, or only the trains its writer tested), and
  so is decided, also for a record's rows read beside NVD's when no NVD row names the line (`fixTrainReadings`); never for a CVE on an
  exploited list, which a person closes. A record row limited to one operating system (feeds `recordSystems`) names it as target_sw.
  Such a list (partial, or beside NVD's rows when no NVD row names the line) whose every row of the line is limited to systems the
  device's own agent does not report is not affected under both readings too, when the vendor's own CNA wrote the rows or NVD has rows
  of the line's own product, all limited to such systems as well (a third party's record names the system it tested on; NVD's rows of
  another product, and a record row of a complete list, say nothing); both sides must read
  in the target_sw vocabulary and not meet (`systemReadings`; an iPhone or iPad app runs on macOS, `platformsMeet`, also for `judge`);
  a row for every system, an unknown device system or one outside the vocabulary (ESXi, a network OS) keeps it a question. A row of a
  product an entry of which the record reader could not keep, or kept in part (`Affected.Lost`, feeds `markLost`) only ever says "affected": while
  such a row names the line and none of NVD's own does, no verdict "not affected" stands (`lostRow`, after every reading and the vendor's scheme rows), so the CVE
  stays a question or, for a version inside a row, a finding. NVD read the whole record, so beside its rows (`nvdSpeaks`) the part the reader kept
  opens and takes nothing from them, as if it had kept nothing. `TestPlatformRows_ALostEntryOnlyEverOpens`, `TestAside_TheRowsThatStand`. A
  question left by a row that does not compare is `version_scheme_mismatch` only when the version does not read, a row is in another
  scheme, or a row is of the version's own train; else `ranges_do_not_decide`. `TestRecordShape_*`.
- **INV-4b** The finding page's fixed version comes from the same rows as the match; a version is a fix only when it is outside
  every applicable range.
- **INV-4c** Network device operating systems become software lines through one table, `content/catalog/network-os.json`. The
  device page shows the OS the matcher decides on (`DeclaredOSRow`). Which statement a row reads (`statedText`): the device's answer
  to Vedette's own SNMP read of its address (`Asset.SNMPOS`) always, and it wins; else, for a row with `card_ouis`, the device's own
  announcements (`Asset.StatedOS`, a list: LLDP, CDP or MNDP, as inventory gives them: every OS the device announces, each at the
  lowest orderable version announced within 24 hours of the newest announcement, and each a line of its own; inventory INV-44) only when the card a sighting confirmed at its address (`Asset.MAC`, inventory `ip_mac`)
  is one that row's vendor made (`cardSays` → `productid.CardVouches`, the one card check inventory reads too). No confirmed card (no
  address, or one a frame only stated) never counts. A row's `closed_platform` (Junos only) is a separate rule: only such an OS
  stated over SNMP or by a person also rules other systems out for every row of the device (`networkStated`, INV-16); an announcement
  never does (any host can send one, and a device whose own frames say nothing would take one forged frame for its OS). Each announced
  OS marks the line that holds its version as the device's own word (`statedRow`); `deviceOS` stands in for the first one without a line.
  `TestStatedCard_*`, `TestNetworkOS_*`.
- **INV-4d** Questions are computed in the same match pass and written in the same transaction as the findings (`fnd_question`).
- **INV-4e** `Reachability` sorts every exploited-list entry into the first class that explains whether it can reach a device; the
  result of each run is kept in `fnd_reach_run`.
- **INV-4f** A finding needs version evidence on every path; a product-name-only match is a question. On a line without a version
  Vedette can read (none given, or one it cannot read), rows that list every version of the product as affected are no version
  evidence either (`versionBacked`, `Match.every`): only whether the product runs there is missing. Such rows are what the record
  states (`statedEvery`): NVD's own row with no range (never set aside by its bounded rows beside it), or a CVE record row with no version
  and defaultStatus affected (CVE JSON 5: every version) while no row about the line (`entryFor`) states a bound; a record row with no
  version beside a bounded row of the line is no such statement, so the version decides the CVE and it is one of the line's "add its
  version" CVEs (`TestStatedEvery_*`). decide's own answer, which a line with a version reads (`Match.everyRow`, `sureOld`), is not
  narrowed. Such a CVE opens no finding, whatever its age, and is never dropped: it is asked about on each such line as its own question
  (`everyAsked`, `Unchecked.every`, undecided `every_version`), not read by a check of advisories (`checkable`). On a line with no version
  at all it is no possible CVE of its own: the line is one item (`version_waiting`, P-1) that names the exploited every-version CVEs
  (CISA KEV first). A person's "affected" answer (it runs on this device) makes the finding, confirmed by them, which the next match
  keeps; a version typed on the line decides it as any version does (inside every version: a version finding). A product the AI or a
  package's metadata chose for the line (no person confirmed it) is asked about the same way, never dropped, the question naming the
  choice (`QuestionDetail.Identity`, `aiGuard`; `TestEveryVersion_AnAIChosenProductIsAskedWithItsLabel`). **Nothing about a line without
  a version is told** (no event, no Telegram or email): a notice resting on a product whose version is unknown would be a guess; the
  line's one "add its version" item names the exploited every-version CVEs instead (`TestVersionWaiting_AVersionlessLineIsNeverTold`).
  Exceptions that carry a version or a person's scope stay: "I have this" (INV-11), a CPE's literal version, a firmware line's stated
  version (INV-4k), and a CVE a safe check reads (`HasTemplate`: the scan plans its checks from the findings) once a source has a record of it
  (`scanDecides`: NVD answered, or a record gave its publication day); before that it is a question (`nvd_pending`). An earlier
  finding of it is held, never closed or reopened by this. The scan of a new entry waits for such a question (`AwaitsMatch`, scan
  INV-9) (`TestNoRecordYet_*`).
  `TestEveryVersion_ALineWithoutAReadableVersionOpensNoFinding`, `TestEveryVersion_AnEarlierFindingIsNameOnlyNow`,
  `TestEveryVersion_TypingAVersionMakesTheFinding`, `TestEveryVersion_AnOldCVEIsStillAsked`, `TestEveryVersion_EachLineIsAskedAbout`,
  `TestEveryVersion_ConfirmingItRunsHereMakesTheFinding`. Exception: an exploited entry that states its product end of life (INV-4n).
- **INV-4g** A question is asked only when an answer can change the verdict. A CVE on no exploited list is compared only with a
  version the device or a person gives (its agent, its SNMP answer, the network OS release it states over SNMP or LLDP, also when
  another source recorded that very release, the firmware it states on its management interface (the reading's stated mark,
  `Software.SelfStated`, for every maker, never a guess; `TestTrust_SelfStatedIsTheDevicesWord`), a person's entry); against a
  version read from the network (a banner, the passive sensor) it is never compared: the pair asks for the version the device or a
  person states (undecided `version_from_network`, cause `version_needed`), as a line NVD names that has no version at all does
  (`no_version`; `askRow`, `TestQuestions_BannerAndACVEOnNoList`). Each line is its own pair: a finding or an "add the version" item
  of a CVE on one line of a device does not keep another line the CVE names from being asked (`apart`), also a line the entry matched
  by name or key alone, which the finding leaves out (`nameOnlyBeside`, with the reason the name-only path gives;
  `TestCoverage_ANameOnlyLineBesideAVersionFindingIsAsked`). A line NVD names only at exact
  releases older than its own is not asked either: the release numbers each side starts with decide, whatever update or build
  follows them (ESXi 8.0.3 is later than `esxi:6.5:update1`, not than `esxi:8.0:update_3`). A release line that NVD's exact list does not name stays asked, whether it is newer than, between or older than
  the listed lines (Junos 25.4R1 against 24.4 and 25.2 releases, Java 8 Update 491 against 8u441 and Java 11, 17 and 21, Junos
  15.1R7.9): the list does not say what an unlisted release is, and vendors often do not evaluate end-of-life lines; so does an
  older update of a listed line (Oracle's "8u77 and earlier"). Only the vendor's own complete record decides an unlisted release.
  `TestUnchecked_OtherReleaseLinesStayAsked`, `TestUnchecked_OlderLineThanEveryListedStaysAsked`. A release the product's version
  scheme reads as written (Junos "15.1R7.9", `schemeReads`) that NVD's rows do not decide is `no_range_data` listed (answered per CVE),
  never `not_comparable`, whose only action is to type the version again. NVD's NA in an edition ("-") is the plain
  edition, one of the alternatives. The build attributes NVD pins after the version (sw_edition, target_sw, target_hw) are derived
  for a line from evidence the box holds, in one table (`installattrs.go`, `installRules`, `installOf`): the architecture its name states
  ("(64-bit)", "x64", "(x86)"), or a product that ships one only (SQL Server 2016 and later: x64), or a 32-bit system; the system family
  its own agent reports (`platformOS`); Mozilla's version shape for Firefox and Thunderbird (an ESR build is M.N.x with N of 1 or more on
  an ESR major, a normal release M.0 or M.0.x on another major, and every build before a release, by its version or its name, is of the normal
  release: "147.0b1", "Firefox Developer Edition"; `TestMozillaEdition_EarlyBuilds`; M.N.x on a major later than every ESR the box knows is an
  ESR build too, since no other build has such a number); a product's rule holds for a line one of whose further names
  is the product. Where Mozilla's own record names the releases that fix a CVE (`ownEditions`, `rowstogether.go`: "unaffected from 115.47 to
  115.*, from 153.9 to 153.*, from 162 on", or an entry of each edition with its end), those rows are the CVE's word on the product in place
  of every other row of it: "-" before the normal release's fix, "esr" before each ESR line's, a line without one up to the next line's
  (`asRows`; NVD writes the edition of the same advisory in sw_edition, as a product "firefox_esr", or nowhere, and "firefox before 162"
  alone holds the fixed ESR 115.47 too). An ESR line NVD's rows end on is named as well: beside NVD's rows the feeds leave out a record's row that
  calls another line's fix affected (`otherRecordRows`). A record read in part, or one that names one of the two editions alone, changes no row. A build that may be either edition
  (153.0) is affected inside both and gets the normal release's fix (`TestReadTogether`, `TestMatch_EditionsByTheMakersOwnList`,
  `TestFixOf_TheBuildsOwnEdition`); Node.js's "-" and "lts" are release phases of one line, so its version
  alone decides; for every other product, the edition its name states (`ownEdition`, a package's "-ee" and "-ce" written out): the rows of
  that edition are its own, and beside them a row of another edition, of the plain product or of a release the product is named by
  (SharePoint "2019" beside its Subscription Edition) is another build's; so is, for a program named by the year of its release, a row of the
  edition its maker renews or serves instead (`renewed`: subscription, saas, cloud, online); a community build is none of an enterprise row
  (`TestMatchAsset_TheEditionTheNameStates`). Where the editions NVD's rows name are release channels (`channelWords`: LTS, long-term, stable,
  continuous delivery), each channel numbers its own releases, so the version says which one a build is: a row of any channel that holds it
  decides, except where another channel's row ends on the version's own line at or below it (Jenkins 2.426.3 past "lts before 2.426.3",
  whatever "- before 2.442" says: `otherChannel`). A version another channel may have numbered, past a release that channel lists on the same
  first number, says no channel and is asked about (`mayBeOther`: Acrobat Classic 2020's 20.005 inside the Continuous track's range). "-" where no row of the CVE names an edition of the product is every build, and so is a
  target_sw that only names what the program is written for (`runtimes`: node.js, python, go), never the host application of an add-on
  (`TestMatchAsset_TheVersionSaysTheReleaseChannel`). A row the derived attribute satisfies is read without that pin; a row about another build does not apply (`judge`)
  only when the CVE's rows of that product also speak for the build's own edition. When they name no row of it at all (an ESR build
  and no "esr" row; a normal release and only "esr" rows), the rows of the other edition say nothing of the build, either way and
  whatever its version (`unspoken`: NVD may name the normal release alone while the advisory states ESR fixes too, as for
  CVE-2026-8388): the pair stays asked whether that line is affected, never closed. Two kinds of such row still decide as before: one
  about another system or architecture (a "-" row for Android only, on a desktop), and, for an ESR build, a normal-release fix (an
  excluded end) on an earlier major than the ESR line's (ESR M branches from release M.0, which came after that fix: 153.7.0 past "-"
  before 150.0.3 is not affected). When the CVE has "esr" rows and none spans the
  build's ESR line (Mozilla lists supported ESR lines only, so an end-of-life line such as Thunderbird 115 is absent), the plain row
  stays pinned: inside it the pair is asked, past it the row decides. Either question names the line, never the edition
  (`detail.attribute` `unlisted_line`: `TestMatchAsset_UnlistedESRLineStaysAsked`, `TestMatchAsset_ESRBuildsAreNotClosedByNormalReleaseRows`,
  `TestInstallAttrs_AnEditionTheRowsDoNotNameIsNotRuledOut`). A platform's
  "-" alone is every build (Visual Studio Code); beside named systems (Office's "-" and "macos") it is the build for none of them. A
  row for a system whose builds run on the device's (iOS on macOS) stays pinned, never ruled out. A
  derived attribute is the device's evidence (the finding is verified `device`) and the evidence names it. What is not derivable stays
  pinned (#906): a version inside the range of every edition NVD lists is a version finding whichever it runs (`pinnedInside`); inside
  some only, a `not_comparable` question whose `detail.attribute` names what decides it (`edition`, `architecture`, `platform`,
  `blockingAttribute`), so the queue asks for it and never to retype the version; a row that states its edition is judged by it
  (`TestMatchAsset_EditionOfTheBuildDecides`, count test `TestQueue_Count_InstallAttributes`). A version inside a range with an end
  and an open-ended one is read with the range that has an end. A release the device states is stored as `device_version`. An ESXi
  update is never read as later than NVD's exact GA entry (`esxi:8.0:-`): NVD lists only 8.0 GA for flaws VMware fixed in 8.0 Update
  3d, so the question stays (`TestLaterThan_ESXiUpdateIsNotLaterThanTheGAEntry`). A `no_range_data` question says whether the CVE lists
  versions of the software at all (`detail.listed`, `versions_listed`): "gives no affected versions" only when it lists none. When
  the vendor's own rows (`Vuln.Schemed`) name fixed releases only on release lines later than the line's own and nothing about it
  (Synology naming DSM 7.3.2 and 7.4.1 for a device on 7.2.1), those CVEs of one line are one `older_line` question (`cve_list`, `line`,
  the newest fix of each later line in `fixes`): no verdict either way. A person's answer to one CVE's own question keeps that
  question whatever its kind, while it was given for the version the line runs (`answeredFor`): the CVE is not asked again under
  another kind nor in an `older_line` group; a CVE joining an answered `older_line` asks it again (`replaceQuestions`).
- **INV-4k** A device's own firmware meets every CVE that names its model, for every maker, by one rule and no row per product. The line is the
  firmware the device states that no row of `network-os.json` reads (inventory INV-44: `core/productid` `ReadOwnFirmware`; vendor the maker's brand,
  product "<brand> firmware", no model). Its model is the one the device's record gives at match time, when a statement of the device reads as
  that model's firmware (`firmwareName`, `DeriveStatement`: a model of 4 to 64 characters, a text that names no other model; "HPE iLO 4 firmware" is
  no firmware of the ProLiant server the iLO sits in): a model that changes changes what is compared, never the line, so a finding the earlier
  model opened is held without a proof, never closed (`TestFirmware_AModelThatChangesClosesNothing`). It is the device's own word (`firmwareStated`, `statedRow`) when the statement it was read from is its answer to Vedette's
  SNMP read or an announcement on its maker's card (`Statement.OnCard`, `CardIsMaker`: the card's IEEE organisation and the maker are one maker by string
  relation), or its answer to the box's firmware read (`Asset.AskedOS`, inventory INV-71: a printer's IPP attributes; no
  card check, the box asked it at its own address and card; the lowest version within 15 days of its newest answer); every one of them is
  the device's statement (the line is `stated`, its guide source `stated`, below an SNMP reading in `handlers.go`'s trust), never
  `SNMPOS`, so nothing that trusts the SNMP answer reads it (`TestFirmwareStatedFromAsk`, `TestAskLineIsStatedNotVerified`,
  `TestAskDatecodeNeverComparesWithDottedBound`); on any other card it is a reading from the network and INV-4g asks. A row names the device (`fwName.applies`) when: its vendor is the line's
  maker (`SameMaker`: equal brands, a short reviewed class such as hp/hpe, never a CVE assigner and never because two vendors share a product name); its
  part is o or a CVE record's (never h, never a); its product is the model itself, as NVD's "<model>_firmware" or a record's "<model>", read through the
  grammar NVD writes (`i\(w\)` is I and IW, `iu\/sl` is IU and SL; `MatchModel`), or the short name NVD's CPE dictionary title gives the
  product, unique to one product of the maker under every spelling of it (hp and hpe; `MatchModelOf`, `ModelAliasMaker`, `content/catalog/model-aliases.json` made by `make model-aliases`: a
  device stating "iLO 4" meets hp's `integrated_lights-out_4`; `TestFirmware_TheModelsDictionaryAliasReachesTheRow`), and a family or pattern the model may belong to ("DS-2CD Series",
  "DS-2CD2xx3G0") is not the model (no finding), and a model that holds another model's characters is nothing. Where feeds read NVD's hardware list it must hold
  the model, and a range is compared only when the version and each bound are written in one notation (`versionscheme.SameShape`: the same groups of numbers and letters, and a number written alone never against a dotted release or a date or build code of six or more digits against a short number, so an HP date code "20170728" is not compared with "4.11.2.1"; a start of "0" is every notation's first version); else the row says
  nothing to any reader (`entryFor`, `swInfo.owns`: no finding, no question of its own and no proof for the closing gate); a notation the generic comparison does not read is compared by its numbers (`CompareShaped`) only when every group of letters
  (a train, region or branch code) is equal in both, since a code is a name. A row of every version (NVD's with no range, a CVE record's from 0 with no end) opens nothing unless the CVE is on an exploited list.
  One firmware is one line (inventory `withoutRepeated`), so one CVE of one firmware is one finding. The scope keeps the rows of the model whatever
  grammar they are written in (`MatchScope.Keep`; one verdict per maker and catalogue vendor, each model once, so a site of many devices costs per
  maker and model), the candidates follow the maker's spellings (`withMakerCandidates`, `matchSet.vendorsOf`), and the
  device's stamp hashes the entries it reads, so a pull that adds a row for the model matches the device again. `TestFirmware_*`.
- **INV-4l** Spelling does not split one product, for every maker by one rule. A line is also known by each of its names (its own raw
  and normalised, the catalogue's NVD names of its product and its CPE's) as a loose name (`identity.fold`, `withFold`): the maker by
  `productid.MakerKey` (company and legal-form words, a certificate subject's other fields, a trailing version, places and kinds of
  company dropped, the reviewed spellings of one maker one: "Fortinet, Inc.", "Fortinet Technologies Inc" and NVD's `fortinet`,
  "Zabbix SIA" and `zabbix`, a record's `brotherindustries` and "Brother") and the product by `productid.ProductStem` (a parenthesised
  note, a version or bitness word after the name, the maker's name in front (whole words of any spelling of the maker: "HPE OneView" is `hpe:oneview`) and a trailing "firmware", "hardware" or "software"
  dropped: "Zabbix Agent (64-bit)" is `zabbix_agent`, "DBeaver 25.1.0" is `dbeaver`; another word stays another product: FortiClient
  EMS is not FortiClient, "PCRE2" of PCRE stays `pcre2`). Such a name
  reaches a row whose product is that name with or without any kind word (NVD writes HPE's iLO 4 firmware `integrated_lights-out_4_firmware`
  until 2019 and `integrated_lights-out_4` from 2020 on; `x_firmware` and `x_software` are one product too), never the name it was made of
  (a CPE's own name keeps its part, `CPE.SameProduct`). The match scope keeps a row under any spelling (`MatchScope.keep`), the pass's
  index and the candidate index reach a maker's rows under every spelling (`matchSet.byMaker`, `nvdCandidatesOf`, `rowVendors`), and
  `Products` names the rule (`scopeRule`, `rule:names-6-<stamps>`: the loose name, the dictionary's short model names and the further names below, the stamps naming the data they read, `productid.ModelAliasesStamp`, `cpenames.Stamp`, `programs.Stamp`), so every box fills the older CVEs once more under it (feeds INV-34); a
  change of the rule changes the name. A row only such a name reaches is read where every reader goes (`swInfo.owns`, `entryFor`;
  `foldReach`): a hardware row (part h), and any row of a line whose CPE is h, is not the line's; one vendor's stem may name an app and
  a device's firmware (`amazon:kindle` and `kindle_firmware`), so an installed program (the agent's line, or a CPE of part a) never reads
  a firmware or hardware row, and a firmware line (a CPE of part o, or a name ending in "firmware") never reads an application row built
  for a platform (`target_sw` one system or "-"); a row with no bound and no exact
  version (or only a start of 0) says nothing; a row whose bounds are in another notation than the line's version (`otherNotation`, a
  start of 0 aside) is unread: no finding, no proof, and the closing gate proves nothing beside it (`rangeProofs`, cause `row_unread`);
  not so for a program its maker built with a version it states, which has one numbering however a list writes its name. A list name the
  reviewed table below calls another product is none of a program's loose names (`TestMatch_ANameReviewedAsAnotherProductIsNot`), and none
  of its own when its installer registered it: a desktop app may have the very name of the server it opens (`otherProductsName`; what a
  person picked stays what they picked, and a version a person gives a program an agent found changes none of its names;
  `TestMatch_ADesktopAppIsNotTheServerOfItsName`, `TestMatch_ACorrectedVersionKeepsTheProgramsNames`).
  Every other such row opens and proves like a row of the line's own name, so a finding it opened closes when the version leaves the
  range. The finding says how NVD writes the product (`foldNote`). CISA's keys match the same way (INV-4).
  `TestMatch_ALooseNameReachesTheMakersRows`, `TestMatch_ALooseNameIsNoOtherProduct`, `TestFirmware_AMakerWrittenAsOneWordWithItsKindOfCompany`,
  `TestMatch_TheILO4FirmwareLineMeetsNVDsNameWithoutTheKindWord`, `TestMatch_TheFoldThatOpenedClosesOnUpdate`,
  `TestMatch_AKindFoldNeverReachesAHardwareRow`, `TestMatch_AKindFoldNeedsOneNotation`, `TestMatch_AFoldedEveryVersionRowSaysNothing`,
  `TestGate_AFoldRowInAnotherNotationBlocksProof`, `TestMatchScope_KeepsTheOtherSpelling`, `TestMatchScope_ProductsNameTheRule`,
  `TestMatch_AKindFoldNeverMakesAnAppADevicesFirmware`, `TestMatch_TheCataloguesNamesFoldToo`.
  A program (the agent's row), a package another party than the distribution built (`vendorPackage`) and a line a person picked, never
  firmware, an operating system, hardware or a guess, are also known by further names (`productid.Names`, `nameforms.go`): by rules for any
  maker, its name without the version, channel, bitness, release year, language or edition written in it, "and" as "&" or left out, its
  maker under a longer or a shorter name of it, a project filed under its own name (never a name of everyday words alone, `everydayName`); for a package, the makers its metadata names (the
  domains of its repository, homepage and maintainer, an rpm's vendor, an archive's label) and its name without the packager's words; and
  by the reviewed table `content/programs/names.tsv`, which joins what no rule can see (a former owner, a renamed product) and says which
  list names a rule would take for the program are another product ("!"). No list's name, stored key or product name is changed, and no
  product or maker is named in a rule. The line's own names are read first. A reading by them that settles the pair stands (`settles`: a
  finding with a version, a proof or a sentence that rules it out, a question only a person can answer, an entry of another product);
  where they say nothing or leave it open, the entry is read by all the names, and that reading counts whole: what it opened, it closes
  (`readNames`; the closing gate and the fix, `fixNames`, read the names the match read). A further name says something of an entry only
  when the CVE is exploited or a row it reaches compares with the line's version (`speaks`: a build without a release number, or a release
  from before its maker numbered by the year, is not asked about each CVE of the product). An entry that names both the line's edition and
  the plain product is read by the edition alone (`EditionOf`: "Vault Enterprise" beside "Vault"). Of the parts one installation registers
  at one version, or a product's packages, only the program's own line speaks of the product (`setBeside`, `PartOf`). An entry whose
  name goes on with a part's word (`partWords`: documentation, a driver, an extension, an SDK) is a part of the program, not the program.
  A name of everyday words alone ("Acme Client", "Acme Remote Desktop") speaks of the product only beside the maker itself, in full, by
  its first words or by the name the program's own begins with ("AcmeSoft" "Acme Viewer"), never beside a maker whose name begins alike, and a list's word for a desktop build stays beside a name that lost its own
  word for a part ("Acme SSH Server" is no "SSH Client"; `TestLineNames_RulesForAnyMaker`). A program an agent found under its maker's name
  alone is that maker's desktop app as the lists write it ("Signal" of "Signal Messenger, LLC", `signal` `signal-desktop`), a product a person
  picked by that name is not (`InstalledNames`, `TestInstalledNames_AMakersNameAloneIsItsDesktopApp`). A row about an extension of another program
  (`target_sw` "wordpress", "chrome"), or about a package of a language's collection that no company makes (NVD's "x_project" "x" for
  "node.js"), is reached by the maker itself or the table's word alone, never by a maker's shorter name or a project's own (`CPE.addon`,
  `ListedName.Addon`; `TestMatch_AnExtensionOrAPackageIsNoProgramOfItsName`, `TestNames_AnAddonIsNoProgramOfALikeName`). A name several products share
  by the reviewed table ("~": NVD files one flaw of Docker Desktop under "docker" "docker", which is Docker Engine; Mattermost files its
  desktop app's under the server's name) is the program's only in an entry about it: one an exploited list names the program itself in
  (`InOwnEntry`, `TestMatch_ANameOfOneEntryOnly`), or one whose own words name the program first, whose record rows feeds reads under the
  program's own name (feeds INV-35, `productid.SharedName`, `TestSharedName`). The match asks the catalogue for a shared name too
  (`MatchScope.keep`). What no name reaches stays silent. A picked line the catalogue lists as
  what a device itself runs (`productid.DeviceSystem`: its firmware or operating system) is no program: it is known by its product's name
  under its maker's names, and by what the table gives that very name (`SystemNames`), not by the words the catalogue shows it by, which may
  be the name of the program that manages it on a computer ("Ubiquiti UniFi"), and not by a list's word for a desktop or a phone build
  (`TestMatch_APickedSystemIsNoProgramShownByItsWords`, `TestMatch_APickedKernelIsTheRecordsLinux`, `TestFurtherNames_EveryPickedSystem`,
  `TestSystemNames`, `TestDeviceSystem`). A line that only a further name leads to an exploited entry, whose version is outside every row
  about it while those rows do not say every version's status, is asked about and opens no finding, also where a safe check reads the CVE
  (`Match.farOff`, `scanKeeps`; `TestMatch_AFurtherNameAloneIsAskedAbout`).
  `TestMatch_AFurtherNameOfTheLineOpensTheFinding`, `TestMatch_AFurtherNameClosesWhatItOpened`, `TestMatch_AnExactNamesAnswerIsNeverChanged`,
  `TestMatch_AFurtherNamesReadingIsRuledOutAsAnyOther`, `TestMatch_AnEntryNamesTheLinesEditionApart`,
  `TestMatch_AnUnreadableVersionIsNotAskedAboutByAFurtherName`, `TestMatch_APartLeavesTheProductToTheProgramsLine`,
  `TestMatch_AVendorsPackageIsItsMakersProduct`, `TestMatch_OneLineOfAProductsPackages`, `TestFixOf_FollowsTheNameTheFindingRestsOn`,
  `TestFurtherNames_OnlyProgramsAndPickedLines`; `TestLineNames_RulesForAnyMaker`, `TestReviewedNames_AreRead`, `TestPackageNames`,
  `TestLineForms_EveryExploitedName` (core/productid); `TestFurtherNames_AVendorRepositoryDatabaseServerIsMatched` (cmd/vedette, end to end).
  The catalogue's NVD names of a product are found by any spelling of its maker and name (`aliasesOf`: "Extreme Networks" for "Extreme"),
  so a record filed under the catalogue's name still meets a line a person typed (`TestAliasesOf_AnySpellingOfTheCataloguesNames`).
  A device's stated system that no row of `network-os.json` reads is a software line (core/productid `ReadSystem`), matched like any
  catalogue product. It counts from the device's SNMP answer, or from an announcement on the maker's card. A version that cannot be ordered
  gives a question or nothing, never "not affected".
- **INV-4m** A maker's version notation is data, ordered by one comparator for every reader. `content/catalog/notations.json` holds one
  row per notation the generic comparison reads wrongly or not at all (D-Link's and TRENDnet's build "1.14B06", which it read as a beta of
  1.14; Check Point's "R81.20 Take 54"; SonicWall's "10.2.1.2-24sv"; Tenda's region "15.03.05.20_multi"; the model letter of Brother's CVE
  record, "1.20(L)", which only the number orders), each with the maker's page and test rows that load only when they hold (a row that
  leaves some pairs unordered, by a variant or a missing build, shows one of them as a "?" test row) (core/versionscheme `NotationFor`, a scheme `notation:<id>` each, never one of the catalogue's
  `Names`). A row claims a pair when the row's maker (its CPE vendor, company words dropped) names the product and the line's version or
  one of the row's versions is written in the notation; a claimed pair is ordered only in it: by the release, inside one release by the
  build; two variants (regions) never; a version without its build never against a build of its release (unknown, never "not affected"),
  except as a range's included start (the release's first build) or included end (its last build). A text the notation does not read (a
  device's "1.14 B06", a bound "9.0.0") keeps the generic comparison's Yes, never its No. A fix proof ends at the next line's start; a
  next line written as bare numbers ("10.3") is that line's start, before every build of it in every variant, and a next line the notation
  cannot read at all gives no fix proof, never an open-ended one. The file is read strictly: an unknown key fails the load. The matcher (`evalAffected` through `notedEval`; `firmwareRow` leaves
  such a row to it, and a device's derived firmware line reads a row the notation reads with its version as one notation, whatever the
  two texts' shapes, `notedReads` in `otherNotation`; `decide` takes a No read in the notation as a proof), the closing gate (`rangeProofs` states the row's versions and
  the line's in the notation's scheme, which `compareIn` reads) and the fix it names (`fixedin` `boundOrder`, `notedBounds`) read it so;
  `listedNoFix` and a record row's start (`notedRowOrder`) too. Plain versions of the same makers stay with the generic comparison.
  `TestNotations_*` (core/versionscheme), `TestMatch_DLinkBuildIsNotABeta`, `TestMatch_CheckPointTakeOrdersInsideItsRelease`,
  `TestFixedIn_TheNotationOrdersTheFixChoice`, `TestGate_ANotationRowsProofUsesTheNotation`, `TestGate_AFixInANotationEndsAtTheNextLine`,
  `TestMatch_AnIncludedEndWithoutItsBuildIsTheReleasesLastBuild`, `TestMatch_ATextOffTheNotationKeepsTheGenericMatch`,
  `TestMatch_BrotherModelLetterIsNotABranch`, `TestMatch_BrotherRecordRowReadsAgainstTheDevicesFirmware`.
- **INV-4n** An exploited product at its end of life is a finding, its fix the replacement. An entry on an exploited list states its
  product end of life when its required action has a sentence that begins with a wording of `content/catalog/end-of-life.json` (CISA's "The
  impacted product is end-of-life ...", "... could be end-of-life ...", "All associated hardware revisions have reached their end-of-life";
  data, one row per wording, never code per maker; a part of the entry, a condition or some releases only is no row), or its CVE record
  carries the CVE Program's unsupported-when-assigned tag (`Vuln.Unsupported`, feeds `UnsupportedWhenAssigned`). When the rows that name the
  line itself (`entryFor`'s own, never a row only the entry's key reaches) state no bound (every version, or no version at all on an
  operating system or firmware row: NVD's "-" for a model's firmware it lists no releases of; an application's "-" row is no such
  statement, Flash Player's entries list Edge so) and none decides (`decide` Unknown), the match is a finding (`Match.eol`,
  `versionBacked`), on a line without a version too and through NVD's rows when the entry's key names no line (`eolReaches` in
  `nvdReaches`): no version decides it and no fix will. It is the one exception to INV-4f's "no finding on the name alone" and to its
  "nothing about a line without a version is told": the finding follows the finding rules (urgency, notices, the age rule's
  `confirmedMatch`), never the reporting window's sure-only read (`Match.everyRow`). Its evidence quotes the statement and says to replace
  the product (hedged when the list says "could be"). A row that bounds the versions leaves the version to decide, as on any entry. The fix
  of every finding of such an entry on a line its key or its own unbounded rows name, that names no release, is `end_of_life` (`FixOf`:
  a release that fixes it stays the fix).
  `TestEndOfLife_*`, `TestWiringEndOfLifeOpensAFindingOnAVersionlessLine` (cmd/vedette).
- **INV-4o** A version is read past what says only which build of a release it is. A commit id or the day of a build after the
  release ("1.17.12-d3ba1c85", "3.15.85.m0c2bba80", "9.4.57.v20241219", "9.0.2-20261031") places nothing (`buildMark`); two builds of one
  release order by their days, by nothing else, a release beside one build of it not at all; a day that counts on in the numbers
  ("6.6.8.20251023") is one of them. Metadata after a "+" is never before its release (`builtOnRelease`: "11.6.14+security-04" carries the fix 11.6.14, and
  11.6.14 is before a fix released as "11.6.14+security-04"). So is the count of a package after "-" or "_", one or two digits ("16.16-4", "5.1.10_1"), and
  with "-" it is that release beside a bound without one. Words in brackets after a version say nothing of its place but for its build's number ("7.1.1
  (32-bit)", "2021.2.1 (build 99602)": `withoutNote`).
  An installed version that is a listed release with the number of its build after it is that release, no later one ("2026.2.1.40000" at an included
  end 2026.2.1, "14.0.0.33046" of 14.0): a number of a thousand or more counts builds, not fixes (`numberedBuildOf`, read only between an
  installed version and a list's release, `compareInstalled`, never between two bounds; `TestVersionRange_Contains`). "-0" after a bound is its first
  build, before the release and all its early ones (semver's "2.0.0-0", core/versionscheme `FirstBuild`); after an installed release it counts packages.
  Canary, unstable, insider and early-access builds and milestones ("11.0.0-M1", "0.108.0-b.53") come before their release, like a beta. A
  program whose name says it is an early build of the release its version names, and whose version leaves that out ("Microsoft .NET Runtime - 11.0.0
  Preview 7" at 11.0.0.36331: core/versionscheme `NamedStage`), is that early build beside a row that names early builds of the release (an update
  "preview7", a bound "11.0.0-rc.2") and its numbers beside any other: "from 7.0.0, before 7.0.5" holds 7.0.0 Preview 6 (`readAt`;
  `TestNamedStage`, `TestMatch_AnEarlyBuildSaidByTheName`). A word before the
  number that names a build ("Build 268273") makes it no release number. A package its maker built is compared at the release it holds,
  without its packager's words for the distribution, the edition or the repackaging (core/versionscheme `PackageRelease`:
  "3.5.4.2~bookworm", "2.1.1+ent", "13.0.5.citus"); a count of the maker's own builds ("+k3s1", "+security-04") is kept. A build of
  Java 8 is read at its update however its maker numbers it for Windows (`javaUpdate`: "8.0.514.5", "1.8.0.514"), and is 8.0.514 beside a
  range numbered by the feature release (`javaPlain`: "before 8"; `TestJavaRanges_NumberedByTheFeatureRelease`). No row says whether .NET
  Framework holds a fix, since Windows shows its release and never its updates: it is asked about, never found affected nor not affected
  (`frameworkRelease`; `TestMatchAsset_DotNetFrameworksUpdatesAreNotInItsVersion`). A program no
  catalogue names takes the release its name states when the installer's version is that release written another way (inventory,
  core/versionscheme `Named`). `TestVersionRange_Contains`, `TestVersionRange_Contains_TailsAtBoundary`, `TestLaterThan`, `TestPackageRelease`, `TestNamed`.
- **INV-4h** A device a person added (not the box) that the matcher has nothing to match by (no software line, no network OS it
  states as a line, no OS its agent or SNMP states, no announcement of a network OS that counts (`StatedOS`, INV-4c), no OS a person
  set: `nothingToCheck`) has one `nothing_to_check` question. A passive family hint (a DHCP or browse "Microsoft Windows", an mDNS
  "Android 17") is no such OS: it is matched against nothing. The
  queue shows it as a `device_unchecked` item (add its firmware, SNMP read access, or an agent) and the device badge counts it; it
  cannot be answered "not affected" and leaves once something says what runs there (`TestNothingToCheck_QueueBadgeAndAnswer`). Count
  test: `TestQueue_Count_ResidueByKindAndCause`.
- **INV-4i** A vendor's "Multiple Products" entry whose rows name only other products than the line is never a proof: NVD's list of
  products does not state that the ones it leaves out are not affected (a product can ship another's code, and the CVE record's rows
  are not read for such an entry). The closing gate names the case instead of "no proof": cause `others_named` (`othersNamed`), and
  a finding of the pair that is no longer detected is held with an event that names the products the rows name, so a person can mark
  it not relevant in one step; the coverage counts the pair undecided (`unproved`, detail `others_named`). Only when the line's
  product has a stated identity whose NVD names are known (its own CPE, or the catalogue's CPE names for its vendor and product),
  there is at least one row, every row is readable and kept, and no row names the line's product by its CPE, names, aliases or chosen
  product, a later name of it (a product whose name starts with the line's), a shorter name the line's extends, the same product
  under another vendor (a rename or merger) or the device's own operating system; and only when every row of the line the entry
  reached is proved not affected or such a step. Anything else is `no_proof` as before. The matcher's outcome and sentence are
  unchanged. `TestOthersNamed_HeldWithTheProductsTheRowsName`, `TestOthersNamed_TheGateNeverClosesOnOtherProductsRows`.
- **INV-5** The severity a match reports for a new finding: version evidence is `high` (`critical` with ransomware use or EPSS ≥ 0.5);
  product only is `medium`. The shown severity of a finding is the CVE's CVSS band.
- **INV-6** Writing a match is idempotent per (device, CVE, line) and goes only through `Transition`.
- **INV-6c** A line a person marked not installed is not matched; its findings close as `not_relevant` via `not_installed` under
  that person's name.
- **INV-6e** **A web site a browser installed as an app is no program** (`siteApp`, `withoutSites`; `core/productid` `SiteApp`, agent-intake
  INV-35). On a Windows device an agent's line at the constant version of such a site (1.0, or 1.0.0.n) whose maker is a Chromium browser's
  folder or the site's host is the title of a page: the match leaves it out, so it opens nothing, asks nothing, is not asked of an AI and is
  offered to nobody (INV-75). A program that states no publisher is stored under its own name and is compared at those versions like any
  other, whatever that name looks like. What an older release opened on a site closes as `data_corrected`, never as a patch. A site that
  release had stored under its title or as the catalogue's product is compared as before until the agent's next list, which gives the site
  itself; the finding of the line that goes then closes the same way (`goneSiteNote`).
  `TestMatch_ASiteInstalledAsAnAppIsNoProgram`, `TestReconcile_ASitesFindingIsTakenBackNotPatched`,
  `TestReconcile_ASiteNamedAsAProductIsTakenBackWhenItsLineGoes`, `TestASiteInstalledAsAnAppIsNoProgramOfItsName` (cmd/vedette).
- **INV-6d** (S-INV-2; `replaced.go`) **A finding that opens or closes because a newer reading replaced a person's version says so.**
  Inventory gives a line whose person's value a newer reading replaced within 30 days (inventory INV-73) `Software.Replaced` on its
  row. The first match of the device after that lapse (the lapse is newer than the device's match before, `fnd_device_check`, read in
  the match's write before it records this one) writes, on every finding of the line it creates or opens again and on every one it
  closes as `version_moved`, the history note "The agent reports 7.2.7, replacing 7.2.5 entered by it@example.test." (the audit row
  says it too). A later match that opens a finding of the line (a CVE added since) says nothing of the person; the handling, the
  verdicts and the notices are those of any reading. `TestINV6d_ALapseSaysWhyAFindingClosedOrOpened`, `TestINV6d_ReplacedNoteWords`.
- **INV-11** "I have this" on a versionless product matches, on exactly the declared device, only entries added since its start date.
- **INV-14** A packaged agent line on Ubuntu, Debian, Alpine Linux or the Red Hat family (Red Hat Enterprise Linux, Rocky Linux, AlmaLinux 8 and 9) is judged by the distribution's fix data before NVD's ranges, one
  path for every distribution the feeds supply (`distroVerdict` through the distribution's adapter `distroData`: its release, release
  order, own builds and which row decides). A fixed release compares with the distribution's own build of the same upstream release, or
  of a later one (never a kernel's), and with the distribution's own build below it of any upstream release of the same epoch, which is
  affected with that fix (the release's records state "introduced 0, fixed F", as Grype and Trivy compare; Debian's kernel compares inside its series only,
  `debianKernelMoves`; a vendor's or PPA's build of the same source name never compares, nor does a plain revision of a later upstream
  release than a fix that carries the release's update mark (`+deb13u1`, `1ubuntu1.2`: `releaseUpdate`; a vendor's "4.0.5-1" is not
  that release's build, `TestDistroNoFix_AnUnmarkedBuildOfALaterUpstreamIsNotTheDistributions`); nor does a build whose revision names another
  release than the device's, a package left after an upgrade (`+deb12u3`, `0ubuntu0.22.04.1`, `~24.04.1`: `otherReleaseBuild`);
  `TestDistroPackageFindingScenarios`). On Ubuntu and Debian the version compared with the data is the source package's when
  dpkg states one of its own and the data lists the source under its own name (`comparesSource`; a signed kernel source is read under
  the kernel's and keeps the binary's, as does a `+bN` rebuild of that very source). Who built the package, for which release, and
  the version shown and matched on a finding stay the binary's (`buildVer`); the texts and `fixed_in` (`source_package`,
  `source_version`) name both when they differ (`TestSourceVersion_TheDataComparesTheSourcesVersion`,
  `TestSourceVersion_WhoBuiltItIsReadFromTheBinary`). An Alpine package release (`-rN`) counts within its branch only: only the device's own branch's
  fix of the same upstream release proves a package fixed; another branch's fixes on the package's own upstream release line
  (major.minor, `apkLine`) only show a release below them (an older upstream release than every one of them), never fixed; a fix on
  another line says nothing; otherwise NVD's upstream ranges decide, on an exploited CVE as on any other (`alpineFixBranch`,
  `TestMatchAsset_AnotherAlpineBranchsFixNeverPatches`, `TestMatchAsset_AnotherAlpineBranchsFixOfAnotherLineOpensNothing`). Alpine's data
  lists fixed releases only (secdb), so a CVE it names no fix of leaves its package to NVD's upstream ranges (`upstreamJudges`, as
  Grype's apk matcher; such a package whose upstream rows decide nothing is asked like any line). Ubuntu's and Debian's silence decides
  nothing but the rule of a release their data never lists the CVE for (below): the pair is a possible question with cause `distro_silent` and `distroSilence`'s reason (`distro_not_listed`,
  `distro_triage` when the distribution states it is still triaging the CVE for the package and release, `distro_other_packages`,
  `distro_other_releases`, `distro_other_build`, `distro_no_data`; an agent's package row without its release or
  source asks for it, `package_unknown`), which no check of the vendor's advisory reads (`checkable`: the vendor does not speak for the
  distribution's build); `TestCoverage_EveryRelatedPairIsDecidedOrAsked`. A distribution's own package on a Linux distribution whose
  data the box does not read (SUSE, CentOS, Oracle Linux, Fedora, Amazon Linux, Red Hat Enterprise Linux 7 or 10: `distroUnread`, a
  row not marked a vendor's build) is never judged by NVD's upstream ranges either: they do not see the fixes it backports (glibc
  2.34-60.el9_2.7 carries fixes NVD names for 2.39), so the pair is asked with `distro_no_data`, also for an exploited CVE;
  `TestCoverage_EveryDistributionPackagePairIsDecidedOrNamed`. The Red Hat family (`rpmdistro.go`, distro id `rhel`, release the
  major "8" or "9") reads Red Hat's and AlmaLinux's fixed releases (feeds `redhat-osv`, `alma-osv`, and the fixed builds of Red Hat's
  VEX documents, `redhat-vex`) for an agent's rpm row (its full
  version `epoch:version-release` and binary package name), compared in rpm's order (`core/rpmver`; AlmaLinux's rebuild mark
  `.alma[.N]` compared away when only the installed build carries it, while a fix only the mark names is above the plain build:
  `rpmCompare`; two module builds without the build id and context hash each builder counts on its own, `rpmModuleKey`). One CVE can
  be fixed on several build lines of a package (module streams, a rebase inside the release, a minor release's z-stream): only the
  fixes of the installed build's own line decide it (`chooseRPM`, `rpmLine`: the most leading version components shared, then the
  release's first number): at or above any of them is not affected, below every one is a finding naming the lowest. A module stream's
  build and a plain one are other builds, and a module build is decided by its own stream's fixes only (`rpmStream`: the major for
  nodejs, postgresql 10 and later and redis, else major.minor: php 8.1, ruby 3.1); no fix of its stream is `distro_other_build`. An
  AlmaLinux build of its own (a row of AlmaLinux's own advisory, `DistroFix.AlmaOwn`, or a fix with the `.alma` mark) speaks for
  devices whose OS names AlmaLinux only (`rhelName`), never a Red Hat Enterprise Linux or Rocky Linux package. On Red Hat Enterprise
  Linux a pair whose OS minor release and installed build's el mark (`el9_2`) are both below every fix of its line (each of a later
  minor's mainline stream: its el mark names a later minor, or none — a plain `el9` build above the installed z-stream build is a later
  minor release's own build) is `distro_other_build`, not a finding: the box may be pinned to an EUS/AUS stream the feeds do not read
  (`extendedSupport`; a mainline box that stopped updating at that minor release is asked too); Rocky Linux and AlmaLinux are judged by
  the mainline fixes. A kernel counts by its Kernel row alone (`distroData.kernelRule`, intake's running build of the running flavour's core package: kernel-core, kernel-rt-core, kernel-64k-core, kernel-debug-core, kernel-uki-virt, …): every other
  package of the kernel's source (kernel, kernel-*, perf, bpftool and the kernel's other tools: `rpmKernelPart`) is a part, never
  matched, as on Ubuntu and Debian (whose rule reads source packages, `kernelSource`, so Debian's kernel-wedge is no part); no restart
  hint is given on rpm (`installedKernel` reads Ubuntu's and Debian's images only); `TestRHELKernelOnceOnTheRunningKernel`. A build
  whose el mark names another major release (an el8 package left on RHEL 9) is not about the release's rows; a release without the distribution's el mark is another builder's, judged as its upstream product. With no fixed build of the
  installed build's kind at all (no plain fix for a plain build, none of its own stream for a module build), Red Hat's VEX statement of
  the release's package decides a plain build (`rpmStatement`): "affected, no fix yet" first (with Red Hat's reason: Fix deferred, Will
  not fix, Out of support scope, in `noUpdateWords`' Red Hat words), else "not affected", a proof the closing gate reads like any
  distribution's (`shadowDistro`). Such a statement speaks only for the family's own plain build as the device's package manager
  says (`Software.PkgOrigin` distribution, as the released-after-fix rule requires), never for a module stream's build nor for a
  build with no origin or another builder's, whose el mark proves nothing (a self-built "openssl-3.2.0-1.el9" with no vendor is not
  Red Hat's openssl): no word from it, no disagreement with a fix, no blocker of the gate (`rpmStatementSpeaksFor`); such a pair is
  a question as for the family's silence (`DistroOtherBuild`). And a fixed build stays stronger than it (a build below the fix is a
  finding whatever "not affected" says; one at or above a fix beside Red Hat's "affected" of the release keeps the cautious word,
  `disagreeing`). A statement does not go through `extendedSupport`: a Red Hat Enterprise Linux box pinned to an extended support
  minor release takes the mainline stream's "affected" or "not affected" of the release's package (the feed reads no extended support
  stream); the cost is that such a box whose package differs from the mainline one is judged by the mainline word. A "not affected"
  names the release's package with no build, so it holds for every build of the release, whatever Red Hat's justification flag
  (`vulnerable_code_not_in_execute_path` included: the code is in the package, and Red Hat states it cannot be reached).
  `TestRHELStatements_ThroughTheMatchAndTheGate`, `TestRHELStatements_AlmaLinux`,
  `TestChooseRPM_StatementsWhenNoFixOfTheBuildsKind`. Red Hat states nothing for many CVEs and releases, so its silence decides nothing
  (`distroData.silenceAsks`): such a pair
  is asked (`distro_not_listed`, `distro_other_build`; `distro_no_data` while its feeds are off or empty), never judged by NVD's upstream
  ranges and never ruled out by that silence either; `TestCoverage_RedHatFamilyPackagesAreDecidedByTheirData`. Red Hat's VEX
  document of a CVE is a word of its own (`rhelUnlisted`, same producer and cause `distro_unlisted` as INV-14's rule, so an open finding is
  held, never closed): for a build the family made (`PkgOriginDistribution`, the el mark of the device's release), the pair is ruled out
  when the `redhat-vex` feed is fresh and holds the CVE's document at the copy its list names, read with the releases it names
  (`DistroFresh.Docs`), that document names some release of Red Hat Enterprise Linux in any product family and package
  (`DistroFresh.NamesAny`: a document that names none is a container or layered product's and keeps the pair asked) but not the
  device's (`DistroFresh.Listed`), the CVE was published before the release's general availability day (`rhelReleaseDays`: 8 on
  2019-05-07, 9 on 2022-05-17) and `DistroTriageGrace` before the documents' content time with the release tracked then (`trackedWhen`,
  `rhelTrackEnds`), no row of the box names the release for the CVE, the data is not waiting (`distroWaits`) and an installed build below
  another release's fix stays asked. `TestSilence_RedHatDocumentNamesReleasesButNotTheDevices`,
  `TestSilence_RedHatDocumentRuleNeedsEveryFact`, `TestSilence_RedHatDocumentRuleGraceAndTrack`,
  `TestSilence_RedHatDocumentRuleHoldsAnOpenFinding`. Red Hat's "under investigation" (a triage row of `rhel`) never disagrees with a
  fixed release of the same release and package (`disagreeing`, the closing gate's `shadowDistro`): the fix decides as it does alone;
  `TestDistro_RedHatTriageBesideAFixLeavesTheFixDeciding`, `TestGate_RedHatTriageBesideAFixHoldsNothing`. Red Hat's days are not in
  `releaseDays`, which INV-14r reads. The closing gate reads
  its versions in `SchemeRPM`. Every CVE the distribution's data states anything about for the
  distribution's own build of a device's package, whatever the status, is a pair of that line, whether or not a CVE record or NVD names
  the product (feeds' `DistroCVEs` brings it to the pass, and the pass gives it to every device that has the package whatever vendor
  the CVE's rows name: `matchSet.byPkg`; `distroSpeaks`): fixed decides it (a finding below the fix, a proof at or
  above it), not affected proves it, being triaged leaves it undecided with `distro_triage` (asked, in the group that waits for the
  distribution), and "affected, no fix yet" (Ubuntu needed, deferred, pending; Debian open, postponed, ignored, end-of-life; Red Hat
  Affected, Fix deferred, Will not fix, Out of support scope; and the lowest priorities Debian unimportant and Ubuntu negligible) decides it affected with no fix (affected_no_fix). Of a CVE no
  exploitation signal names (`Vuln.Signalled`, feeds' `ExploitationSignalled`, and the exploited lists) it raises no finding (it would ask
  for an update that does not exist) until the fix or a signal comes; it is never a proof, so nothing closes by it and an upstream range
  never turns it into "not affected"; the coverage counts it decided affected (`distro_no_fix`) and by the distribution's reason, the
  running kernel's apart (`Coverage.NoFix`, `NoFixReasons`: the lowest priorities last). Another builder's package of the same source is
  never decided by these statements (a vendor's or PPA's build is its upstream product; a build of a builder Vedette cannot tell stays
  `distro_other_build`). An exploited-list entry carries the distributions' rows of its CVE whichever list it comes from (the CISA list
  or VulnCheck KEV: feeds' `DistroFixes`), and the identity of such a row is the (distribution, release, source package) it names, never
  the list's or the record's product names, nor the upstream release the record's ranges or the distribution's later fix name.
  `TestDistroNoFix_EveryStatementDecidesItsPair`, `TestDistroNoFix_NeverBecomesNotAffected`,
  `TestDistroListedEntry_DecidedByTheDistributionsRowOfItsOwnPackage`, cmd/vedette `TestDistroWordReachesFindingsOfEveryExploitedList`. The rows of a package's release rank fixed, then not affected, then being triaged, then
  "affected, no fix yet" (`chooseInRelease`): a stated triage outranks an OSV record without a fixed event, which mixes "needed" and
  "needs triage"; a "not affected" stated only for an Ubuntu Pro pocket never outranks the public release's own "affected, no fix
  yet" (`TestDistroStatus_ProPocketNotAffectedNeverOutranksThePublicReleasesAffected`). An exploited CVE being triaged is asked
  (`distro_triage`, in the group that waits for the distribution, P-11), never NVD's finding; where the release's package is also
  stated "affected, no fix yet", it is a suspected finding by that word (`triagedAffected`), never the distribution's confirmed
  "affected": a triage, stale or not, never weakens that word of an exploited CVE to nothing. "Affected, no fix yet" of a package
  Ubuntu tracks for the release only in an Ubuntu Pro pocket carries the fix channel `ubuntu_pro` (`none_yet`): its fix would come
  through Ubuntu Pro only, never a free update (`TestDistroStatus_*`).
  `TestMatchAsset_AlpineRowsDecideCatalogueCVEs`, `TestMatchAsset_UnfixedDistributionWordRaisesOnlyExploitedCVEs`. A package the
  distribution built (its revision carries the distribution's mark, or it is the distribution's kernel) is judged by that data alone
  while the distribution's feeds are on (`Vuln.DistroOn`, `distroDecides`): its word "affected, no fix yet" (status `open`) of an
  exploited CVE is a finding with no fixed package yet (fix `none_yet`; Debian's reason when it publishes no security update), and with
  no word NVD's upstream ranges never raise a finding on it, exploited or not, nor prove it outside them (Grype and Trivy read a
  distribution's package by its data alone): the pair is asked with the distribution's reason (`askRow`, `distroSilence`), and the
  distribution's word, when it comes, decides it (`TestSilence_ADistributionsDataThatNeverListsTheCVEForTheRelease`, the "no word"
  rows of `TestDistroPackageFindingScenarios`). **A release the distribution's data never lists the CVE for** (`distroUnlisted`,
  `silence.go`): Ubuntu and Debian track a CVE for every release it affects, and close it before a later release exists without ever
  adding that release, so the pair of the distribution's own build of the device's release (`distroDecides`; not a build left from
  another release, `otherReleaseBuild`; not while the data waits, `distroWaits`) is ruled out, no question and no finding, exploited or
  not, when no file of the distribution lists the CVE for that release at all, in any package and any status, and the box keeps no row
  of the CVE for that release (a row is the data's word whatever the listing read: one of any package keeps the rule off). That is read from the
  whole files, not from the rows the box keeps (feeds keeps rows for the devices' packages only): each pull that parses ubuntu-osv,
  ubuntu-vex or debian-tracker stores what the file lists for each release (feeds `feeds_distro_listed`, `Vuln.DistroFresh.Listed`), as
  Grype keeps the whole namespace, so "not listed" is the files' fact. A CVE a file lists for the release in another package keeps the
  pair asked with `distro_other_packages` (the package may be named otherwise there; OpenSSH beside libssh2 alone in 26.04), whether
  the box kept that package's rows or not; a triage keeps it asked too. When the package is listed in other releases, the installed
  build must be at or above every fixed release the package's rows name (as INV-14r reads them; another release's "affected" or triage
  says nothing of this release's build): a build below one (a kernel 6.8.0-49 left from 24.04 on 26.04, unmarked) stays asked. Known
  limit: a build left from an older release, without its release's mark and of a package the new release no longer ships, whose old
  release states the CVE affected with no fix yet, is ruled out like any build of the release (the measured cases were the new
  release's own builds, which Ubuntu states not affected). Three facts must hold, else the silence decides nothing: the distribution's
  data is fresh, every feed of it that states rows on and pulled within five days, or a day past its interval when an admin has it
  pulled less often (feeds' `DistroFresh`: ubuntu-osv and ubuntu-vex, debian-tracker; Grype refuses a database older than 120 hours; a pull answered "not modified" counts, the file did not
  change); every such file lists the device's release (`DistroFresh.Releases`: a release too new for one file says nothing); and the
  CVE was published at least `DistroTriageGrace` (14 days) before the oldest of those files' content (`DistroFresh.ContentAt`: the
  file's Last-Modified, else the start of its download, never later than the newest date a decoded entry of Ubuntu's files was last
  changed, and unknown, which rules nothing out, for Debian's undated file served with no Last-Modified from an address other than its
  built-in one; kept from the last parse), so the files had the chance to list it and the distribution to triage it, while the data
  still tracked the release when the files were made (`trackedWhen` at the content time: on or after the release's day, so a release in
  development, which distro-info dates by its planned day, is never ruled out from, and within distro-info's support columns the data
  covers, Ubuntu's standard, ESM and Legacy, Debian's security and LTS; after an interim release's end Ubuntu deletes almost all of its
  data, yet the files still name it, so once Ubuntu 25.04 or 25.10 left support their silence decides nothing, whenever the CVE was
  published); with no publication day known nothing is ruled out, nor a CVE whose id no listing holds (`core/cveset`: before 1999, or
  more than 12 digits). Known limit: a CVE the distribution lists for the release only
  more than 14 days after its publication, of which the box keeps no row, is ruled out until a file lists it; the parse that reads it
  listed asks the pair again. An
  old CVE that came into the window or onto the CISA list after the last parse is decided by what the files list like any other. What
  the files list is read once per pass and again whenever a distribution feed pulls, fails or is switched (`distroFresh` in
  cmd/vedette, keyed by feeds' `DistroFreshStamp`). The sentence
  (`Evidence.Summary`, "The Ubuntu security data Vedette keeps has no entry for CVE-2010-3904 on Ubuntu 26.04 (it lists linux in other
  releases only); Ubuntu tracks a CVE for every release it affects, so its build of linux … is not matched.") is no proof: the gate step
  (`prodDistroUnlisted`) states nothing and names the cause `distro_unlisted`, an open finding of the pair is held with it, never closed
  (M-3a), and the coverage counts the pair undecided under `unproved` with that cause (M-14); its held words say a later statement of
  the distribution may still close it. The Red Hat family (its data is not read as tracking every release a CVE affects) and Alpine are never ruled out by it
  (`TestSilence_ADistributionsDataThatNeverListsTheCVEForTheRelease`: an Alpine package keeps its finding). A person's patched mark on a fix only Ubuntu Pro
  has reopens saying so. While the distribution's data for the package is not on the box (`distroWaits`): its first download is still
  to come (`Vuln.DistroFirstLoad`, at most 48 hours after the feed was created, Ubuntu's "not affected" statements 3 hours; a CISA list entry waits for the fixed rows only, never
  for Ubuntu's "not affected" statements), or, for a CVE that is not a CISA list entry, the stored rows were kept for other packages or
  releases (`Vuln.DistroKept`, feeds' `DistroKept`), the pair is ruled out without a proof: no finding opens and an open one is not
  proved gone, and the wait is visible: the pair is counted undecided with cause `distro_loading` (exploited CVEs included; its
  detail names the feeds waited for, `distroWaitsOn`) and the device's `missing_data` names them while its state stays `checked`
  (`TestDistroLoading_AnExploitedCVEIsVisibleWhileItWaitsAndOpensAfter`); past the window a feed never loaded counts as off (`TestDistroWaits_*`, the "first load" rows of `TestDistroPackageFindingScenarios`).
  A plain revision whose maintainer is not known, and a distribution whose feeds are off, keep NVD's ranges. Who built a dpkg package
  is decided in one place, at match time and never stored (`upstreamPackage`; inventory's `pkg_meta` origin stays the package manager's
  word), and every rule reads that (`pkgBuilt`, `askRow`, `distroDecides`, `distroVerdict`, `judgedUpstream`, `distroUnlisted`, the
  coverage, the fix; `TestVendorBuild_EveryRuleReadsOneClassification`). It is read from the version (`debBuildOf`, Debian policy: the
  revision is the packager's): a version that carries none of the
  distribution's packaging marks (not the distribution's own revision form, no Ubuntu `ubuntuN`/`buildN`/`+esmN`/`~YY.MM` mark, no
  Debian `+debNuM`/`~debNuM`/`+bN`/`~bpoN` mark) is a vendor's or PPA's build (`1.28.0-1~noble`, `17.6-1.pgdg24.04+1`,
  `22.20.0-1nodesource1`, `8.3.27-1+ubuntu24.04.1+deb.sury.org+1`), another distribution's build or a native package: it is matched
  as its upstream product, by the upstream ranges on every CVE and both ways, and the distribution's data never decides it
  (`TestMatchAsset_UpstreamBuildIsJudgedAsTheUpstreamProduct`). On Ubuntu a plain revision (`17.0.21.1.0+2-0`, the form of a package
  Ubuntu took from Debian unchanged) with no archive known is the vendor's build when its maintainer's domain (`Software.Meta.Maint`) is
  known and none of Ubuntu's builders (ubuntu.com, canonical.com, debian.org, debian.net or a subdomain; Launchpad's is none), a
  kernel's excepted (`vendorPlainBuild`): matched as its upstream product the same way
  (`TestMatchAsset_VendorDebWithPlainRevisionIsItsUpstreamProduct`); no maintainer known, an archive's word or Debian (whose own
  maintainers write their own addresses) change nothing (`TestVendorBuild_EachFactAloneKeepsTheLineAsItWas`). Ubuntu's unchanged build
  for one of its releases (`17.0.21.1+2-1~24.04.1`, `ubuntuBackport`) is its own: its fixes compare with it and its data's silence
  rules it out like any own build, a build of another release stays apart (`otherReleaseBuild`), and its "not affected" holds only with
  a maintainer of Ubuntu's builders (`strictOwn`; `TestDistroVerdict_UbuntuNoChangeBackportIsUbuntusBuild`), or when the package
  manager says the distribution's archive holds it: that word makes any own-form build (a plain revision, a backport) strict
  (`TestStrictOwn_TheArchivesWordForAnOwnFormBuild`). A finding the
  distribution's word opened (`range_origin` distro) on a line later read as another party's build is never closed by a statement about
  the upstream build: the gate holds it with `origin_other_build` (`TestGate_DistroOpenedFindingHeldWhenBuildBecomesUpstream`).
  A version with the distribution's mark outside its own revision form
  (`1ubuntu24.04`, `~ubuntu24.04.3`) has a builder Vedette cannot tell: the distribution's word never closes it and it stays
  undecided (`distro_other_build`). A Debian tilde orders before the release itself whatever word follows it (`10.1.61~us1`), so an
  upstream range compares a repacked upstream release; the word does not say whether it is that release repacked or a snapshot
  before it, so against the release itself (a range bound or an exact release at 10.1.61) it is undecided
  (`TestCompareVersions_DebianTilde`). Debian's `X+reallyY` (the release is Y) compares with nothing
  (`TestMatchAsset_UpstreamBuildOfUnclearReleaseIsNotClosed`). A version move on a line with
  a package release is ordered by the package scheme alone ("1ubuntu2" to "1ubuntu2.1", "+esm3" or "+deb13u1" is `version_moved`).
- **INV-14r** A release published after every fix. Ubuntu's and Debian's data lists a CVE for a source package in the releases that
  existed while the distribution tracked it, and never adds a release published after the CVE was closed in all of them. The
  distribution's own build of such a release (`releasedAfterFix`, reached through `distroVerdict` as `distroReleasedAfter`) is not
  affected only when every fact holds: the device's package manager says the distribution built the installed version
  (`Software.PkgOrigin` = `distribution`, inventory's `pkg_meta` origin; unknown or vendor decides nothing), its version has the
  distribution's own revision form and is not a build left from another release; the distribution's feed of fixed and affected rows
  is on; no row of the data is about the device's release (any status, any pocket: a row's word decides as before); every row of the
  distribution for the source package is fixed (with a fixed release) or not affected, and at least one is fixed (any open, deferred,
  ignored or being-triaged row of any release decides nothing, except an end-of-life word, reason `end_of_life`, on a release
  older than the newest release stated fixed: not assessed because its support had ended, `outOfSupport`; on the newest listed
  release or one newer than every fixed release it still decides nothing); Debian's distro-info-data copy (`content/catalog/distro-info`,
  `distroreleases.go`) dates the device's release and every listed one, and the device's was published after each of them and after
  the CVE's publication when known; the installed release is at or above every fixed release the data names. Alpine (whose data lists
  fixes per branch only), a vendor's or PPA's build and an upstream product are never decided by it. The proof (an exploited CVE's
  too) says so in its sentence, which is the closing note of a finding it closes ("Ubuntu 26.04 was released on 23 Apr 2026, after
  CVE-… was fixed (or not affected) in every Ubuntu release its data lists …"); the closing gate reads it as a `ProofReleasedAfterFix`
  of the distribution tracker format, scoped to the distribution's build of that release and source package from the highest fixed
  release on; the coverage counts it under its own source `released_after_fix`. `TestReleasedAfterFix_*`, `TestDistroReleases_DataIsValid`.
- **INV-14s** A release line first released after the fix (closing gate). Once a vendor has
  shipped a fix for a CVE, every release it ships after that fix contains it; with no fix shipped, no release is fixed. Where the
  generic rows decide a pair not affected (the ranges step) or rule it out with nothing that proves it, the gate's shadow also reads,
  for each product the line's own rows name (`lineAfterFix`), a `ProofReleasedAfterFix` of NVD's format (`nvd_cpe`) or the CVE record's
  (`cve5`), whichever source gives the bound, only when every fact holds: the product's release lines (feeds `ReleaseLines`,
  endoflife.date by CPE) name the version's line, the longest line name that is the version or a dot-separated prefix of it ("160" of
  160.0.1, "17.5" of 17.5.1), with a release day and a name of dotted numbers, and the version is a plain release (no pre-release tail:
  rc, beta, alpha, preview, dev or any word but a release's own such as "esr"); the product has a fix bound (`Vuln.FixBounds`, feeds
  `FixBounds`: every row of the product in every source states a fix from NVD or the product's own CNA, with a known time, a fix
  dated by the day NVD first stated it when NVD's change history gives it (feeds INV-43) and otherwise by its source's last update;
  the latest of those times, by which every fix read was stated; the latest of several bounds) and the line's release day, read in any time zone,
  is after it; every fix the bound holds and every row of the product the matcher reads states a fix (an excluded end, or a fixed
  release past the row) at or below the line's first release, and none was lost (an open-ended row, an exact version, a last affected
  release alone: no fix covers it). No margin is added to the bound: it is already a time by which the fix was stated. The proof
  speaks for the line from its first release to the next line's (`[160, 161)`, `[17.5, 17.6)`), the vendor's own builds, every platform,
  an exploited CVE's too. A line first released before the bound (an older line, a parallel branch the rows do not list), a line with no
  day, a version on no listed line and a CVE with no stated fix are never proved. The allowed-kind table (`kindFormats`) lets
  `released_after_fix` come from a distribution tracker, NVD's configurations, a CVE record and Microsoft's release data (a Windows
  release first shipped after the fix builds NVD states, INV-15a), from all but the tracker only scoped to the vendor's own builds (a
  distribution's build is its tracker's word); the matrix's oracle states the same independently
  (`gate_matrix_test.go`, `oFormatKind`, `oAfterFixOrigin`). `TestLineAfterFix_*`, `TestGateMatrix_LayerA`.
  The same release lines also place a fix and the version on one line (`sameLineFix`): when the longest line name of a row's fix (its
  excluded end) and of the version is the same line, the data names no line inside it ("17.5" inside "17": its releases are not one
  sequence) and the version is a plain release at or past the fix, the gate reads a `fixed_at` proof of the row's format for that line,
  from the fix to the next line or to the next row's start inside it (Firefox ESR 153.8.0 past a fix at 153.3.0 on line 153). Never
  across lines, never on a line the data does not name: no hand table names a line. It never closes a version the release-line rule
  holds undecided on the same rows (`TestGateShadow_AFixHoldsOnItsOwnLine` runs every case again with the lines named by major and by
  two numbers): never when two rows start inside the line on different minors (the vendor patches minors in parallel) or a row starts
  at the fix; and on a later minor than the fix's only for a fix that is a release of the line itself (exactly three numbers ending in 0, as 153.3.0), from a row
  that does not start inside the line, below a later row's start: never past a patch fix (11.3.2 past 11.2.9; 11.1.2 past 11.0.9; 6.4.0 past 6.3.0.2 or a suffix as 16.4.0-2), a
  two-number fix (15.20 past 15.19), a row spanning the line's first minor (16.4.2 past 16.0.0 to 16.1.0) or every row (157.3.1 past
  rows up to 157.0.0). `TestSameLineFix_*`.
  A pair every reading of the record decides not affected (`everyReading`) is read by the gate only from the statement its readings
  rest on (`agreement.proof`): the vendor's own record's fix on the version's own release train (`fixed_at`, `cve5`, from the fix to
  the train's next line; a third party's record states what it tested), or the systems the vendor's own record limits the product to (`other_platform`, `cve5`, only from the vendor's complete list and never for an exploited CVE: INV-14w; scoped to every system but those,
  against the system the device's own agent reports: `Installation.Platform`). A third party's system beside NVD's rows states nothing
  the gate reads (NVD's own rows, every one for another system, do: INV-14v). `TestEveryReading_ProvedOnlyByAStatedProof`.
- **INV-14t** A pre-release channel's build is never closed by a statement about versions (closing gate). A line whose name
  states a pre-release channel beside its product's (`Installation.Channel`, `core/productid.PreReleaseChannel` of the display name:
  "Chrome Beta", "Microsoft Edge Canary"; agent-intake lists a vendor's channel package so, from any package manager) numbers its builds
  like the product's releases and may be built before a fix they carry. The gate refuses for it, in one place whatever step produced
  it, every not-affected proof read from versions (`versionProof`: a fix, a release after it, the versions before the flaw, the
  versions a source lists), with the cause `pre_release_channel`; another platform, other hardware, parts the build does not ship and
  a person's answer still decide.
  The matcher's own decision is unchanged. `TestGate_ChannelBuildNeverProvedByVersions` (a channel build past NVD's one fix, a line
  released after the fix; exploited too; the stable build of the same version is closed).
- **INV-14u** A distribution's statement proves exactly the build it is about (closing gate). The distribution's producers (a fixed
  release, a "not affected", a release published after every fix: `shadowDistro`; the platform list's step that reads Alpine's fix:
  `shadowPlatformFixed`) state the distribution's source package (as its data names it), the distribution's own build of the release
  the row is about, and the versions the row states (from the fixed release on, or every version of a "not affected"). The
  installation is the build its revision names (`packageBuild`): a build marked for another release than the device's
  ("0ubuntu0.22.04.3" or "~22.04.1" on 24.04, "+deb12u5" on 13: left from the release the device was upgraded from) is that release's,
  and an ESM upload ("+esmN", "~esmN") is of the release's Ubuntu Pro pocket. A fixed release or a "not affected" of the release
  itself speaks for its Pro pocket's builds too (an ESM upload is a later upload of the release's package); a row of Ubuntu Pro speaks
  for the Pro pocket, and its "not affected" or "affected" for the main archive's build too only when the release states nothing of
  its own about the package (Canonical tracks a universe package of an LTS release only in its Pro pocket); a fixed release of the Pro
  pocket with the ESM mark, or on a release still in standard support, never speaks for a main archive's build (a later public upload
  that sorts above it need not carry its patch: the matcher gives no word there either), while one numbered as the release's own update
  ("5.4.0-216.236", "2.4.1-0ubuntu0.20.04.5") on a release past its standard support (distro-info's `eol`, at the time the match runs:
  `proFixEveryBuild`) speaks for every own build at or above it, since the public archive takes no more uploads, and the release's
  own "affected" or triage is then about the public archive's last build below it (`publicBelowProFix`); an "affected, no fix yet" or a triage of the release is about its main archive (`rowBuilds`,
  `speaksFor`). Beside the chosen word, a row of the same release and package about the
  installation's build that says "being triaged" is a blocker (`distro_triage`), and beside a fixed release one that says "affected,
  no fix yet" is a blocker (`record_conflict`): neither ever proves (beside a "not affected" the stated word stands, as the match
  ranks it over Ubuntu's OSV record without a fixed event). The matcher reads the same disagreement: a build at or above a fix beside
  such a row of its build stays affected with no fixed release (a finding of an exploited CVE stays detected; the evidence says the
  data disagrees), and a "not affected" beside a triage of its build decides nothing. A package the device's package manager says
  another party's archive gave (`Software.PkgOrigin` = `vendor`) is its upstream product whatever its version looks like. The matcher never takes the device release's fix or "not affected" as a word on a build
  marked for another release (no word: `distro_other_build`; a build below the fix still opens). Ubuntu's own revision form includes
  its ESM uploads in either form and order (`3.9.2-1ubuntu0.1~esm1`, `2.7.12-1ubuntu0~16.04.18+esm1`). **Ubuntu Pro's streams of other
  builds** (`ubuntustream.go`): a build that carries a stream's mark (`ubuntuFamilyOf`: Ubuntu's own revision form with the FIPS mark
  after it, `.fips.N` or `+fipsN`; a kernel whose source package names the stream, `linux-fips`, `linux-aws-fips`, `linux-realtime…`,
  `linux-bluefield`, built by Ubuntu) is read by its family's streams' rows alone (feeds keeps them under the package key
  `<package>:<stream>`, `streamPackage`; the FIPS family is fips, fips-updates and fips-preview, whose builds carry one mark), never by
  the release's own word (a FIPS revision is no own build of the release, `TestDistroFIPSBuildIsNotThePlainPackage`); a stream's word
  never decides the release's own package (no reader of a package by its name sees a stream's rows). The members (each stream with a
  row of the package for the device's release, and for a kernel the release's own rows of that kernel, which the release may ship too)
  are read each as a release's rows are (`chooseInRelease`, `rowVerdict`) and decide only when they agree: not affected when every
  member that speaks for the build proves it, affected when every one says so (the highest fix named, with no fix channel: a stream's fix is
  its own update, not the ESM channel's "attach Ubuntu Pro"; a certified FIPS machine takes it by enabling fips-updates); members that disagree, or a triage beside a proof, leave the pair asked (`distro_other_build`,
  `distro_triage`). With no member, the build reads as before (a FIPS build: NVD's ranges; a kernel: its release's rows). The gate
  reads the same scope: a FIPS build is of its release's `fips` pocket (`packageBuild`), a stream's row of a userland package speaks
  for that pocket only and a stream kernel's for the kernel of its name (`rowBuilds`). `TestUbuntuStream_TheBuildsMark`,
  `TestUbuntuStream_AFIPSBuildReadsItsStreamsAndThePlainPackageItsRelease`, `TestUbuntuStream_AStreamsWordNeverDecidesTheReleasesPackage`,
  `TestUbuntuStream_TheFIPSStreamsDecideTogether`, `TestUbuntuStream_KernelsOfAStreamAreToldByTheirName`,
  `TestUbuntuStream_ACVEOnlyAStreamListsReachesItsBuilds`, `TestUbuntuStream_TheGateClosesAFIPSBuildOnItsStreamsWordOnly`. The generated layer
  (`TestDistroProofs_EveryClosureIsStatedForItsBuild`: Ubuntu with its Pro pocket, Debian, Alpine × package, binary of another name,
  kernel × every row combination × installed revision shape × NVD's rows × exploited, through the real match and `gateStepsOf`)
  checks that every pair the gate closes, and every pair the matcher closes by a distribution's word, is stated not affected by the
  generated rows for that build, that the proof's scope is inside what a row states, and that upstream data closes only an upstream
  build; its oracle orders versions by hand-written lists (`lbOrder`, checked against the comparators), not by the comparators.
- **INV-14v** NVD's rows speak for the platforms and the release they name (closing gate, `rangeProofs`).
  A row of another release of the product than the version's, as the matcher's release rules read it (`releaseRule`: an Office
  edition, a SQL Server release; `rowOfAnotherRelease`), states nothing about the line, neither affected nor a fix: NVD's
  "sql_server_2019 before 15.0.2190.7" (from the first release) is about SQL Server 2019, not a SQL Server 2017 build 14.0.x (the
  matcher already reads it so; the gate read it as affected). `lineAfterFix` skips such rows too.
  NVD's configurations state another platform only by what their rows pin. When every row of NVD's that names the line (its own names
  or the exploited list's key, any product, none lost; a row of another release set aside) pins a `target_sw` operating system family
  or a `target_hw` architecture the line is not on (`platformApart`), NVD names the flaw on those platforms alone: a
  `ProofOtherPlatform` of NVD's format for each of the rows' products, every version, scoped to every platform but the ones the rows pin
  (`Except`; an iOS build also excludes macOS, where it runs). The line's platform is the device's agent's word only
  (`installAttrs.osReported`: the system the agent reports, not one a person set or a fingerprint; `archReported`: the architecture
  the line's name states in the agent's own row, or a 32-bit system the agent reports), never a product's release practice (SQL
  Server's "x64 only from 2016") or a guess. A row with no platform (`*` or `-`), a host application's word, a platform that may be
  the line's (the same family, an iOS build on a Mac), an attribute the line's own CPE states, or a platform the agent does not report
  keeps the proof out. It is a reading of what NVD left out: `kindFormats` allows `other_platform` from `nvd_cpe` only in that shape
  (Except) and `allowedProof` refuses it for an exploited CVE (cause `exploited_kind`), whose pair stays undecided. A CVE record's own
  platforms (`cve5`): INV-14w. The matcher's outcome is unchanged. `TestGateShadow_NVDRowsPinnedToOtherPlatforms`,
  `TestGateShadow_AnArchitectureOfReleasePracticeProvesNothing`, `TestGateShadow_ARowSpeaksForTheReleaseItNames`,
  `TestRowOfAnotherRelease`, `TestGate_NVDStatesAnotherPlatformOnlyByExclusion`, `TestGateMatrix_LayerA` (`oFormatKind`,
  `oNVDPlatform`).
- **INV-14vr** NVD's "running on" condition speaks for the systems it names (matcher `swInfo.eval`, closing gate `rangeProofs`;
  `runsElsewhere`). NVD writes a product affected only on some operating systems either in the product's CPE (`target_sw`: INV-14v)
  or as a configuration that ANDs the vulnerable product with non-vulnerable operating-system entries ("Chrome running on Android").
  feeds keeps those systems with the row (`Affected.Platforms`; "*" last when the condition holds anything else: an application, a
  negated node, a name it cannot read, more systems than it keeps, hardware in the systems' own node) and whether its reader kept the whole condition
  (`PlatformsRead`; feeds CONTRACT, NVD's running-on systems). Such a row is about builds for other systems only when all of these hold:
  - feeds read the row with the reader that keeps the whole condition, and the condition names systems alone (no "*");
  - every system it names is surely one family (`runningOnFamily`: Microsoft's "windows..." products, macOS, iOS and iPadOS,
    Android, the Linux kernel and the common distributions' OS names), and none is the line's family or one whose builds run on it
    (`platformsMeet`: an iOS build on a Mac). Chrome OS, Fuchsia, tvOS, watchOS, macOS Server, a network system (Cisco's "ios" is no
    iPhone OS, Junos, FortiOS) or any other name keeps the row as it is;
  - the line's system is the one the device's own agent reports (`osReported`: never a system a person set or a guess, in the
    matcher too), and the line's own CPE states no system;
  - a line read from a package database is on a Linux device (on another system such a package runs in a Linux environment beside
    it: WSL, a container), and a distribution's build (`distroBuilt`: its package, the kernel it builds) is one NVD's rows judge
    (`upstreamJudges`), as `nvdReaches` reads them: otherwise its distribution's data alone judges it;
  - the CVE is on no exploited list: an exploited CVE's rows read as before, and a person decides;
  - every NVD row of the CVE that names the row's product or the line is about other systems too (its running-on condition as read
    here, or its `target_sw`: `otherSystem`). Where NVD gives a row for the device's system, its configurations for other systems
    may name release lines that row lacks (".NET 10" on macOS and Linux only, beside ".NET 8 and 9" on Windows), so every row reads
    as before;
  - the product's own CNA does not speak for the product beside NVD's condition (`vendorSpeaks`: the vendor's word ranks above
    NVD's): no row of the CVE record from the product's own CNA (`VendorCNA`; NVD's rows are told apart by `PlatformsRead`) names
    the row's product, the line's, or a product near either (`nearRowsApart`'s rule of names: ".NET 10.0 runtime" beside NVD's
    ".net") without being limited to a system the device does not run (`otherSystem`), nor was such a row lost. Its rows the match
    does not compare count too (`Vuln.VendorRecord`: a vendor findings reads with rules of its own, a range in its notation, and the
    "X lessThan X" rows feeds sets aside beside NVD's), the unread row feeds keeps for a product whose statement it left out among
    them (`feeds.UnreadNotation`, one per system the left-out entries are limited to, every system when one is not: Foxit's
    "Versions 2026.2 and earlier" on macOS rules out no line on Windows). A record that names no such product says nothing of it,
    and NVD's condition decides, unless the product's own vendor wrote it (NVD's row `VendorCNA`) and the box keeps no row of the
    record's CNA at all (none compared, `CNARow`, none set aside, none of a complete list): the reader could then tie none of its
    words to a product (an entry naming none it can tell, a container of more entries than it reads), and the row reads as before.
    `TestGateShadow_NVDRunningOnMore`, feeds `TestParseCVERecord_ALeftOutProductKeepsItsSystems`.
  Then the matcher reads the row as not applying (No), whatever versions it lists: such rows reach the line through NVD's list
  (`nvdReaches`, `viaNVD`: `ruledOutByRunningOn`) even when they name exact releases only, and `decide` does not read them as a list
  of the build's releases that leaves the version undecided (`exactListProves`) nor as a fix it is past; the readings that take a row's fix or affected span as the line's own skip it
  as they skip a `target_sw` row of another system (`otherSystemRow`: `unlistedLine` and the aside reader's `lineFix`;
  and the gate's `lineAfterFix`); and when every NVD row naming the line is such a row or one `platformApart` rules out,
  none lost, the gate has INV-14v's `ProofOtherPlatform` of NVD's format (`Except` the rows' families), noted as read from the
  systems the product runs on. A row written before the reader kept the whole condition never is one, so nothing changes until NVD's
  rows are read again. `TestGateShadow_NVDRunningOnOtherSystems`, `TestGateShadow_NVDRunningOnMore`,
  `TestRunsElsewhere_APackageOnlyOnLinux`, `TestLineAfterFix_RowsOfOtherSystemsProveNothing`, `TestRunningOnFamily`.
- **INV-14w** The vendor's own CVE record speaks for the versions and the systems it lists (closing gate, `rangeProofs`). A row of such a list read beside NVD's rows is never set aside by NVD's fix of a line (INV-4a). A record
  every entry of which for the product comes from the product's own CNA with `defaultStatus` "unaffected" (feeds reads it as a
  complete list: `Affected.VendorList`; a third party's "unaffected" is read as unknown, an ADP's is never read so) lists every
  affected version: each row is an affected statement and every other version of the product is stated unaffected (`stated_unaffected`,
  `cve5`, every version but the listed ones), below the first row, between two or past the last, in the generic comparison's order; a
  row the comparison cannot order leaves the version unknown. Below the first affected release the flaw had not come in yet: for an
  exploited CVE that is an inference only a person closes (`belowIntroduced`, `exploited_kind`). A row the reader lost (any entry of the
  product it could not keep) makes the list incomplete, and a pre-release channel's build is never placed by versions (INV-14t).
  An entry limited to operating systems (CVE JSON 5 `platforms`, a row per system as `target_sw`) names the flaw on those systems:
  when every record row that names the line is such a row of the vendor's own CNA's complete list from an entry whose `defaultStatus`
  is "unaffected" (`recordSpeaksApart`: `Affected.VendorCNA`, `VendorList`, `DefaultUnaffected`; with no `defaultStatus`, or
  "unknown", what the entry does not list is unknown, and "affected" says nothing of another system), none was lost and none is a
  system the device's own agent reports the line may be on (`platformApart`, the strictness of INV-14v), the gate reads a
  `ProofOtherPlatform` of the record's format, scoped to every system but those. A record that names a product per system ("Quillstack
  for Windows", "Zoom Workplace App for Windows") speaks for the line in those entries too: every row of the same vendor whose product
  name extends one of the line's names or of its rows' products, or that one of them extends, or that names the line's product under
  another vendor (as `othersNamed` reads names), must be ruled out the same way, else nothing is proved (`nearRowsApart`). It is a
  reading of what the record leaves out, so `allowedProof` refuses it for an exploited CVE (`exploited_kind`), as it does NVD's. The
  systems `systemReadings` reads (every reading of a list that is not complete, or a record read beside NVD's rows) give the gate the
  same proof under the same rules only: a partial record's systems decide the matcher's answer, never the gate's. A row for every
  system or for the device's own keeps it out (a complete list may still prove the version outside that row). The matcher's outcome is
  unchanged. `TestGateShadow_TheVendorsCompleteRecordProvesVersionsOutsideItsRanges`,
  `TestGateShadow_TheVendorsRecordLimitedToOtherSystems`, `TestEveryReading_ProvedOnlyByAStatedProof`, `TestGate_NVDStatesAnotherPlatformOnlyByExclusion`, `TestGateMatrix_LayerA`, feeds `TestAffectedRow_DefaultUnaffected`.
  A range the product's own CNA states unaffected (`Vuln.StatedUnaffected`) states those versions not affected (`stated_unaffected`,
  `cve5`, own CNA), beside the affected statements of every row that names the line: the gate closes on it only where no row's
  statement may hold the version (`shadowStatedUnaffected`, `rangeProofs`). An entry whose unlisted versions are affected states its
  unaffected ranges as a complete list of the stretches between them (feeds `complementEntry`), so the gate reads it as any such list:
  Kernel 6.18.63 against CVE-2026-72198 ("6.9" lessThan "7.1" unaffected) closes by the vendor's word
  (`TestCVE5Golden_TheVendorsUnaffectedRangeClosesAWrongFinding`, cmd/vedette).
- **INV-14x** A vendor's own notation, a release line and a sibling Windows release are read by the gate only for what they state
  (closing gate: `shadowScheme`, `shadowLine`, `shadowSibling`; the matcher's own outcome is unchanged).
  The vendor's rows read in the product's version scheme (`schemeJudge`) are stated in that notation (its `core/versionscheme` name as the scheme, compared by
  `core/versionscheme`'s release order: never across variants or with text the notation does not read back as the same release,
  `vendorText`), on the release train the scheme places the version in: each span the verdict weighed is an affected statement (the
  spans ending in the version's own train, else every span, as `versionscheme.Judge` reads them; each model-limited span alone); a span
  of the version's train ending at or before it is a `fixed_at` of that train, up to the next start in the train; a whole record of the
  vendor's own CNA with every unlisted version unaffected (`SchemedRange.Complete`) states the rest unaffected (and so the releases
  older than every start: `before_introduced` only then, never for an exploited CVE); a range the vendor's own record states unaffected
  states those releases. A fix or an unaffected range is read from NVD's rows and the vendor's own CNA only (`SchemedRange.VendorCNA`):
  a third party's record states none. "Affected only on other hardware" rests on the shape of a model's name, which no source states
  about the device: no proof, cause `hardware_unproved`, unless INV-16h's model and letters hold. A release-line statement is compared in the product's scheme where the version
  and the row's bounds read in it (`lineInScheme`: Oracle's Java releases), and a source's convention for lines it does not list
  states nothing about the line (`line_not_stated`). Parts the line's build does not ship (M-13, `lineRead.parts`) are a `not_shipped`
  proof (`ProofNotShipped`) of the line source, the only format `kindFormats` lets state it: every version (only from the line the build
  fact holds from, when it names one), of the one installation whose own name names the build (`Scope.Install`, its key: a sibling line
  of the same product, Oracle's JDK beside Temurin, is another installation); `allowedProof` refuses it without both. It is no
  statement about versions (`versionProof`: a pre-release channel's build is closed by it), and it closes an exploited CVE (the source's
  own word on where the flaw is, a build fact with its page, the build read from the line's name). `TestGateLine_PartsTheBuildDoesNotShip`,
  `TestGate_NotShippedProvesOnlyItsInstallation`, `TestGateMatrix_LayerA` (eight kinds, `oInstall`). A sibling Windows release's rows (`windowsDecide` `via`) state the sibling's fix
  build: the gate reads it for the device's release only where Microsoft's release information lists one update for both builds (the
  same KB at the same revision) at or past that fix (`sharedUpdateFix`), as a `fixed_at` of `ms_release` from that revision, on the
  row's target (the device's target is its agent's CPE); a row without one holds the pair with `line_not_stated`.
  A row of the vendor's the reader could not keep (`SchemedRange.Unread`: a bound the scheme does not read, or an affected entry feeds
  left out of the record, `feeds.UnreadNotation`) blocks the scheme's proofs: the rows read are not the vendor's whole word and the
  left-out row may cover the version (`row_unread`, `TestGateScheme_ARowLeftOutHoldsThePair`), unless every unread row is about another
  release line than the version's (`SchemedRange.UnreadLine`: the row has a start and an end, every bound reads in the scheme and
  names that one line, VMware's "7.0" through "7.0"; a side left open, "0" lessThan "8.0", reaches every earlier line and is never
  narrowed; `unreadLine` in cmd/vedette).
  `TestGateScheme_*`, `TestScope_VendorNotation`, `TestVendorText_RoundTrip`, `TestGateLine_StatementsInTheProductsScheme`,
  `TestGateSibling_*`.
- **INV-14e** A CVE no ESR update answers is not matched to an ESR build (`esrUnnamed`, `rowstogether.go`, gate producer `esr_unnamed`, cause
  `line_not_stated`). Mozilla fixes a flaw in every line it still releases and names each, so where its record names the releases that fix a CVE
  (INV-4g `ownEditions`) and none of the installed ESR's line, no update of that line answers it: the flaw is not in it, or Mozilla fixes it in
  the normal release alone. It holds while Mozilla released the line when the fix came out: the build came out with the fix or later
  (`cameWith`: ESR M.k ships beside the normal release M+k), the next ESR was not out yet (`nextESR`), or the release-date source ends the line
  later than the CVE's day (`lineReleased`: Firefox's alone, Thunderbird's ESR lines end earlier). It holds for a line out of support too where the
  record names no later ESR either: a flaw that is not in the later lines came in after them. Else such a line is matched by the later line's fix,
  the update that answers it. `TestMatch_EditionsByTheMakersOwnList`, `TestESRUnnamed_Sentence`.
- **INV-14y** A version later than every version the CVE states affected, a fix of it known or its release line out long after the CVE,
  is not matched (`pastAffected`,
  `silence.go`). Once a vendor has shipped a fix, a release past every affected version is not one the CVE names, whatever the CVE,
  exploited ones too (Java 8 Update 491 past rows of Java 1.4.2, 5 and 6; ESXi 8.0.3 past 6.0, 6.5 and 6.7; .NET 6.0.25 past .NET Core
  2.1 and 3.1). It reads the rows that name the line (`rowEntries`) and holds only when every fact holds: every row has an upper bound
  (the fix a record states above it, `LineFix`; one exact version; an excluded or included end) and the version is later than each in
  the product's own scheme (`pastEveryAffected` through `laterThan`: Java's "1.6.0 update 18" is line 6, a SQL Server release name its
  major, any other product its leading release numbers; never a raw string), at a fix counting as past it; where the rows' notation
  tells release lines (`affectedLine` through `lineOrder`: Oracle's Java SE, Junos), an exact release of a later line than the
  version's is that line's own and is skipped, provided an exact release of the version's own line is listed and the version is past
  it (Temurin 17.0.21.1 beside Oracle's 17.0.20.1 and 21.0.12.1; with none of its own line listed the pair stays asked), and an Oracle
  JRE or JDK row of the version's own line 8 or older bounds only Oracle's own build (`oracleBuilt`; Oracle numbers its Java 8 updates
  apart from OpenJDK's, 8u503 beside 8u504) and any other build of a later quarter (`javaQuarterPast`: an update ten or more above),
  deciding nothing for one of about that quarter; in plain release numbers a range that starts above the
  version is one of later releases and is skipped when the highest bound the version is past is a fix of the version's own line that
  still holds at it (`fixReaches`: Asterisk 22.12.0 past the fix 22.10.1, beside a range from 23.0.0; the line is the first two numbers, or
  the first where the rows name lines by their major; never when a row starts again on that line above the fix, nor past a third party's
  last affected release; `TestMatch_PastTheFixOfItsOwnLineAsksNothing`); a release numbered by the year ("2023.3.2") orders like any
  other, a year alone ("2016") does not; no row is open (every
  version, "-", a range with no end), a distribution's release (`distroRelease`: decide reads none as the version of the package it
  shipped, so "Ubuntu Linux 22.04" keyed to the kernel stays a product match of CVE-2021-3493), or of a product name that does not read
  (any vendor, a wildcard), and the record reader lost no row naming the line (`lostRow`, as the matcher reads it); a row limited to an
  edition, platform or hardware the line's build is known not to have is about another build and not read (`installAttrs.judge`), one
  the line may have must be past like any other, and a row of the other Mozilla edition where no row speaks for the line's own counts
  only by the fix the line's release carries (`esrFixCarried`: ESR M.k ships beside the normal release M+k, so Firefox 160 is past ESR
  140.9.0 and Firefox 145 is not); the version is a plain release (`notPlainRelease`) on no pre-release channel; the line is its
  upstream release as the matcher reads it (`judgedUpstream`: a program, a vendor's or a PPA's package, `upstreamPackage`, and an
  Alpine package its data names no fix of, `upstreamJudges`; never a Windows release, which INV-15 decides), or it is the
  distribution's own build read at the upstream release it carries (`builtRelease`, `packageRelease`: "1:10.2p1-2ubuntu3" is 10.2;
  a distribution carries fixes back into its packages, never out of a newer release): only with fresh data that lists the release,
  rows kept for the package and not waiting, and that says nothing of the CVE for this package (`distro_other_packages`,
  `distro_other_releases`, `distro_not_listed`; never a triage or another build of the release), no other release's fix of the same
  upstream release above the installed build, never on the Red Hat family (its data lists fixes only) and never for a version with
  no revision or a pre-release (`TestSilence_ADistributionsPackagePastTheUpstreamFix`), and its version is one the match compares (a
  reading from the network is not, for a CVE on no exploited list); no reading of the match puts the version inside (a finding with
  version evidence: a vendor's scheme, a release line, NVD's description; the question of a platform-limited CVE, asked only then);
  and a fix is known (`fixKnown`, the one place every statement of a fix is read, so a new source of fixes is one more case there): the
  rows state a fix above every version they state affected (`rangeFix`: an excluded end or `LineFix` at or above every included end and
  exact row; a fix below a later affected release did not hold), the vendor's own complete record states every other version
  unaffected (`VendorList` with `VendorCNA`), feeds' fix bounds name the product (`Vuln.FixBounds`), a record the product's own vendor
  assigned (`Affected.VendorCNA`) carries a reference that record's CNA tagged patch or release notes (`Vuln.FixRefs`, feeds
  `FixReferenced`, kept once NVD has analysed the CVE too), or vendor advisory alone where that record lists the last affected release
  of the version's own line and the version is past it (`Vuln.FixAdvisory`, `pastRead.ownRelease`: Oracle's Critical Patch Update beside
  its one release per line; an advisory alone may give a workaround only, so past another product's list it states no fix); NVD's tags, its analysts' reading of any reference, a fork's commit included, are not read), or the exploited
  list's entry whose key reaches the row tells to apply the vendor's updates and nothing else (`Vuln.RequiredAction`, exactly "Apply
  updates per vendor instructions."; "… or discontinue use of the product if updates are unavailable" states no fix); else a line
  source of the product states a fixed release for the version's own part of it and none of those rows holds the version
  (`lineFixStated`: a vendor's row of the version's release line; a reviewed database's agreeing ranges that span the version's major
  version; never while the line sources' own verdict is affected, not public yet or held by a clash; `TestPastAffected_ReviewedDatabaseFix`).
  With no fix known, the version's release line (`Vuln.Releases`) first released 180 days (`lineAfterPublication`) or more after the
  CVE's publication does the same (`lineCameLater`, gate producer `line_came_later`), only when every row of the product in every
  origin, the ones the match does not compare included (`Vuln.Ends`, feeds `ProductEnds`, read for such entries alone), ends before
  the version: none open-ended, for every version, "-", unread, lost or not comparable, each end read as the whole release it names. A line of
  Thunderbird is dated by Firefox's of the same number (`mozillaMail`: the release-date source has no Thunderbird, which takes its numbers
  from Firefox and comes out with it or later)
  (`TestSilence_AReleaseLineOutLongAfterTheCVE`, `TestLineCameLater_AnEndIsAWholeRelease`, `TestLineCameLater_ThunderbirdByFirefoxsDays`).
  Never where a line source of the product states, on the version's own release line, a fix above the version or one it cannot compare
  (`laterFixStated`: a source above NVD says the version may still be affected, and a one-way fixed release states no verdict below its
  fix; NVD's rows of CVE-2026-118747 end at 8.0.2 on .NET 8.0, Microsoft fixed 8.0 in 8.0.34; `TestPastAffected_LaterFixStated`).
  A version between listed lines, before a later release of its own line, below an older branch's rows (.NET 6.0.25 beside rows of 8
  and 9) with no release line out long after the CVE, past a third party's tested build or last affected release with no fix stated (FFmpeg 9.1 beside MITRE's 8.0.1), or a
  release name that does not order against the build (a year against "16.0.1000.6") stays asked. Every path that lists a pair reads it
  (`quieted`, in the row reader before any question, version item or finding is made of the reading: `uncheckedRow`, `askRow`, the
  name-only and age rules, a line beside a finding, the device's own OS row, the chosen product's numbering). The sentence ("Java 8
  Update 491 8.0.4910.10 is later than every version CVE-2010-0840 lists as affected (1.4.2_25, 1.5.0 update23, 1.6.0 update18), and the
  vendor's own CVE record links its fix …") is no proof: the gate step (`prodPastAffected`) names the cause `line_after_fix`, an open
  finding of the pair is held with it, never closed, and the coverage counts it undecided under `unproved` with that cause.
  `TestSilence_AVersionPastEveryAffectedOneWithAFixKnown` (each case on a made-up product too),
  `TestSilence_PastEveryAffectedOnlyWhereTheRowsSpeakForTheBuild` (a test per guard), `TestSilence_APlatformQuestionIsNeverRuledOut`,
  `TestSilence_AJavaVersionPastItsOwnLineIsNotHeldByTheReleasesOfLaterLines`, `TestSilence_TheSentenceNamesTheLaterLinesReleasesApart`,
  `TestPastEveryAffected_JunosOwnLineIsNeverPassed`, `TestSilence_AnAdvisoryAloneStatesAFixOnlyPastTheVersionsOwnLine`,
  `TestUnchecked_NewerThanListed_Class`, `TestEveryReading_DecidesOnlyWhenAllAgree`, `TestRecordShape_PartialRecordPastItsFix`, and
  end to end on the binary's wiring `TestCVE5Status_EndToEnd`, `TestRecordReader_EndToEnd` (cmd/vedette).
- **INV-14z** An exploited CVE whose latest evidence of exploitation is more than ten years old opens nothing (`evidenceAged`,
  `EvidenceAge`). An exploited CVE, or one with a public exploit, is compared only while the later of its publication and its latest
  evidence, by the evidence's own date (`Vuln.EvidenceAt`, feeds `EvidenceAt`: an exploited list's date added, a qualifying exploited
  signal's or a dated public exploit's first day, this network's latest intrusion alert; never the day the box read a feed), is less
  than ten years old: a CVE published this year with an old-dated exploit (AnyDesk 9.7.6 and CVE-2016-20094) is compared. With no dated
  evidence or no publication day it is never aged. Past that, a reading of it on any row (a finding, a version item, a question, the
  network OS a device states whose releases do not order, `TestSilence_ANetworkOSOpensNothingForAnAgedCVE`) is ruled out with a
  sentence ("CVE-… was published on …, and the latest evidence that it is exploited or has a public exploit dates from …, both more than
  10 years ago …") and a
  gate step (`prodEvidenceAged`) that names the cause `evidence_aged`: an open finding stays open, held, never closed, and never through
  the reporting window (M-15, which closes nothing). A CVE on no exploited list and with no public
  exploit keeps the 12 months of the reporting window (feeds INV-34); outside it, a line that holds no finding of it reads it for a sure
  finding only, and only while it was published less than ten years ago (`sureOld`, the same floor by its publication day alone). `TestSilence_AnExploitedCVEWhoseEvidenceIsTenYearsOld`,
  `TestSilence_AnOpenFindingOfARuledOutPairIsHeldNeverClosed`. A person's answer holds against each of the rules of what the match no
  longer opens (INV-14's unlisted release, INV-14e, INV-14y, INV-14z): a pair one of them rules out is listed apart (`MatchResult.Silenced`), and
  the match pass keeps a question of it a person answered at the version (`answeredSilenced`, `answeredFor`), so its row, its answer
  and who gave it stay and the answer keeps its effect (`checkedDetections`); an unanswered one goes. "I have this" on Home rebuilds a
  declared device's match from it (`haveScope`) and keeps those pairs too. `TestSilence_APersonsAnswerHolds`.
- **INV-14k** A distribution kernel is judged once per CVE, on its Kernel line (intake makes it of the running kernel's image alone).
  On Ubuntu and Debian an agent's package built from a kernel source package that is not the Kernel line (the ABI-named headers,
  modules and tools of any installed kernel, an image that does not run, a metapackage, linux-libc-dev) is never matched. When an
  installed image the device does not run, built by the distribution, is at or above the distribution's fix, the fix is `restart`
  (`fix_version` = that image's package release) and the evidence says so. Debian's own kernel builds compare across upstream point
  releases inside one kernel series (its stable kernel moves to them; a release never changes series), and a long-term-support
  series shipped as a source of its own (Debian 11's linux-6.1, signed by linux-signed-6.1-amd64) is judged by that source's rows.
  `TestDistroKernelOnceOnTheRunningKernel`, `TestCount_DistributionKernelFindings`, `TestMatchAsset_DebianKernelComparesOnlyInsideItsSeries`.
  Only those distributions' kernels are their builds: an agent's reading whose origin is `upstream` (`PkgOriginUpstream`, not
  packaged: agent-intake's Kernel row of an Alpine or Arch machine, the upstream stable release it runs, read from uname -r) is the
  upstream build at that release (`swInfo.runningUpstream`): `distroBuilt` is false and its build is upstream, so NVD's ranges and
  the upstream project's records open its finding and the closing gate proves it gone from them once the machine runs a fixed release,
  and no distribution's data (Alpine's secdb lists fixed apk releases of the package, not the kernel that runs) speaks for it. Every
  other Linux kernel row (a deb or rpm Kernel line, a person's entry, a scan's) is judged as before; only a reading of the Linux
  kernel's identity is ever one. Agent-intake makes the row only when the package it names is of the same upstream release as uname -r.
  An Alpine -r1 or Arch archN build that backports a fix under the same upstream release keeps the finding open (the safe direction),
  and a vendor's kernel packaged for Alpine (postmarketOS and the like) is judged by NVD's ranges as well. A person's correction of
  such a row is their own entry, without the mark: its finding is held open by the closing gate, never closed wrongly.
  `TestReporterKernel_AlpineRunningKernelOpensAndClosesByNVD`, `TestReporterKernel_ArchRunningKernelOpensAndClosesByNVD`,
  `TestReporterKernel_UbuntuKernelRowStaysTheDistributions` (cmd/vedette).
- **INV-15** A Windows release line is judged by its build revision against Microsoft's fixed builds (`windows.go`).
- **INV-15a** An entry whose NVD list names only Windows releases older than the device's (by build, or releases before Windows 10)
  states nothing about the device's release: that the list leaves it out is never a proof, however long the list has stood (CISA's or
  VulnCheck's listing date), however old the CVE, and whether or not the listed releases are all before Windows 10. Such an entry is
  "not checked" (no finding on the product name alone, a held finding with no proof), with a sentence naming why and asking to compare
  with Microsoft's advisory. It closes only on a stated fix date (`winShipped`): every listed 10.0 release's row states its fix (an
  excluded end at a 10.0 build with a revision), Microsoft's release information on the box (`core/winrel` `Updates`, feeds'
  `feeds_winrel_update`) dates each fix build (the first monthly update of that build at or above the revision), and the device's
  release's first public build (`GARev`, which the device runs or passes) carries a monthly update of a later calendar month than the
  last of those days (`winGABuildDay`: the newest update listed at or below `GARev` on the release's build or, for a client release, a
  build of its line; never later than `GA`): a release first shipped after a fix carries it. The general availability day alone proves
  nothing (Windows 11 24H2 and Server 2025 shipped 10.0.26100.1742, the update of 10 September 2024, on 1 October and 1 November
  2024), nor does a first public build Microsoft's release information does not date. A release before Windows 10 states no build and dates
  nothing; at least one 10.0 row must. The existing guards stay (NVD names the device's release in some entry, a first public revision
  known, not a release learned from Microsoft's list, not a CVE Microsoft later extended). The gate reads it as a `released_after_fix`
  proof of `ms_release` (producer `windows_shipped_after_fix`, `shadowShipped`) about the device's release from its first public build
  on, the vendor's own build, every platform; it holds for an exploited CVE. `TestMatchAsset_NewerThanEveryListedRelease`,
  `TestMatchAsset_ASettledListProvesNothing`, `TestMatchAsset_XPEraEntriesAreNeverClosedByTheirList`,
  `TestMatchAsset_NeitherTheCVEYearNorTheListingDateProves`, `TestMatchAsset_ShippedComparesWithTheFirstPublicBuildsUpdate`,
  `TestGateWindows_ReleasedAfterTheFixIsMicrosoftsReleaseData`.
- **INV-15m** Windows updates are cumulative, so a flaw of Windows Microsoft fixed in or before the month whose update a build carries is
  fixed in the build, whatever releases its entry names (`winMonthRule`). Which month that is, Microsoft's release information on the box
  says (`winUpdateMonth`: the newest of `core/winrel` `Updates` of the device's release at or below its revision); what the matched
  entries hold never changes it, so no single entry can take the month away from a release. Only for a release that information names no
  update of at or below the build is it read from the entries' own fix builds (`winBuildMonth`). Where the release information dates the
  build it dates the fixes of the other releases an entry lists too (`winFixedAfter`): one first released after the build's month keeps
  the entry open, whenever the CVE was published. A fix build no listed update dates says nothing either way; the published month and the
  other guards of `winMonthRule` still have to hold. `TestWindowsMonth_NoEntryTakesItAway`,
  `TestWindowsMonth_AFixReleasedAfterTheBuildKeepsTheEntryOpen`, `TestWindowsMonth_ReleaseInformationIsALowerBound`.
- **INV-15w** A Windows line with its build and no monthly update revision (version exactly `10.0.<build>`, `winBuildOnlyOf`: a
  network read such as NTLM's version field, or a person who typed only the build) decides no CVE either way: every Windows fix is a
  revision of a build, and the build alone may be any monthly update of it (24H2 and Server 2025 share 26100; 17763, 19044 and 26100
  also ship as LTSC; a preview build may sit below the first public one). One gate at the start of every (line, CVE) reading
  (`rowReader.row` -> `buildOnlyRow`), before NVD's or CVE.org's ranges, the Windows rules, the exploited list's key, a scan template or an
  advisory check, makes each CVE that reaches the line (CISA's key; for an exploited entry a row naming Windows or a component its
  update services; for any other a row of one of the build's releases, `winBuildOnlyReaches`) an undecided `windows_patch_level`
  question: never a finding, never a proof the closing gate reads, no fix step (`FixOf`, `windowsFixedIn`), never checkable by an
  advisory or the AI (`checkable`), never a reached line (`MatchResult.Reached`), never deferred. When the build is the client and the
  server release (`core/winrel` `ByBuildBoth`), both releases' rows reach it. Beside a row of the full build (an agent's, or a person's
  `10.0.B.R`) the build-only line is not read at all (`withoutCoveredWindows`). Its questions wait for the revision the way a line with
  no version waits (P-1): one `version_waiting` entry per line, reason `windows_revision`, with the build, the release(s) and every
  exploited CVE named; the device is `cannot_check` (`version_unknown`) while it waits.
  `TestWindowsBuildOnlyLineNeverYesFromARevisionBound`, `TestWindowsBuildOnly_EveryPathIsOneQuestion`,
  `TestWindowsBuildOnly_NoAdvisoryCheck`, `TestWindowsBuildOnly_NoFixStep`, `TestWindowsBuildOnly_NotReached`,
  `TestWindowsBuildOnly_AnAgentLineBesideIsTheOnlyOneRead`, `TestWindowsPatchWaiting_OneEntryPerLine`, `TestWindowsPatchWaiting_Items`.
- **INV-15y** **Windows before 10** (6.0 to 6.3: a CPE of `windows_server_2012`, `windows_8.1`, `windows_7` or
  `windows_server_2008` and a version "6.3.9600.22000"): the update revision is compared with the fixed revision a row of the CVE
  states for that build (`legacyDecide`, NVD's or the maker's record's, Extended Security Updates' revisions included): below it
  affected, at or past it not affected; NVD naming the release with no build is "not checked"; without the revision it is one
  `windows_patch_level` question per device as INV-15w. `TestLegacyDecide`, `TestLegacyBuildOnly`.
- **INV-15z** **What a range source states of a CVE it gives no affected range of** (feeds INV-74): a row `unaffected` closes it
  for the product; a row `fixed` closes it from its `Introduced` (before its `Fixed`); a version in none is not stated. Only a
  fresh source and only as INV-40 lets a line source close. `TestStatedHeld`.
- **INV-15x** A Windows line with its full build ("10.0.26100.1000") and no CPE naming its release (a network read's "Windows
  (build 26100)" after a person typed the full build winver shows, or a person's "Windows 11" with its build) is read as every
  release `core/winrel` says its build is (`withWindowsCandidates`, `winrel.ByBuildBoth`): one row per release with that release's CPE
  and the line's ID. A CVE is a finding when it affects any of them (one finding per line; its evidence says the machine may be either
  release and which one the CVE affects it as, `winAsNote`), proved not affected only when every release proves it, and a question
  when none decides; the fix is the release's fixed build (`FixOf`). The client and the server release of a build take the same
  monthly update revisions. A build `core/winrel` does not know stays `winUnknownBuild`.
  `TestWindowsSharedBuild_TypedFullBuildIsReadAsEveryRelease`, `TestMatchAsset_ManualWindowsRowIsCovered`.
- **INV-16** `content/catalog/platform-limits.json` lists CVEs that affect a product only on some platforms. The list is kept by hand,
  so it proves nothing: a row whose evidence names no platform, or names only platforms the list says the CVE does not affect (the
  device's own reading: agent OS, its SNMP answer, a `closed_platform` OS stated over SNMP or set by a person for every row
  (`networkStated`; never an LLDP, CDP or MNDP announcement); the software's version or banner; its package database), is a `platform` question
  (INV-16c, reason `platform_unknown`), never "not affected", never ruled out on the exposure page or the CVE page; its note says what
  the evidence names, and only a person's answer settles it (INV-16p). Once the platform is one the list names, the fixed versions per release
  come from the distribution's data, never copied by hand (INV-16d), and only they prove a release fixed (`shadowPlatformFixed`, a
  `fixed_at` of the distribution's tracker). A person's correction follows the corrected source's rules and earns no credit
  (INV-16a). `TestPlatform_AnotherSystemNamedIsAsked`, `TestPlatform_DeviceOSNeverClosesTheFinding`, `TestPlatform_EveryAnswerMovesOn`,
  `TestPlatformRuledOut`.
- **INV-16p** Platform questions, one rule for both ways a CVE is limited to some systems: the hand list (INV-16, it comes first: it is
  reviewed) and, for a CVE not on it, the systems NVD's rows and the CVE record's pin (`target_sw`) among the rows that do not leave the
  line's version out (a range Vedette cannot compare narrows nothing), every source together (`osScope`, `nvdPlatformScope`: the
  broadest; a feed never narrows an exploited CVE). One vocabulary of systems with parents (`core/platformid`: Alpine is Linux, Linux
  names no build, Junos is no BSD) reads both, the OS family the install attributes derive (`familyOf`, `osFamilies`) and inventory's
  basis of an answer. A scope naming Windows, macOS and Linux (`everyOS`; on NVD's path read from the same rows, `siblings.everyOS`; on
  the hand list `everyFamily`) limits nothing: nothing is asked, the version decides. A line with no version is asked the hand list's
  platform first ("Another system" settles it in one click). The question's answers (`UncheckedAnswer`, `platformAnswersFor`) are the
  scope's systems (each branch of the distribution's fixed list) and "Another system", each with what it decides (`outcome`, `says`:
  affected, not affected, the package release next, the version next, still unknown: a match on the product name alone, or an old CVE
  without version evidence, opens no finding and says so), computed by judging the row again as if the person had said it, stored
  with the question (`QuestionDetail.Answers`) and listed with its row of the possible list (`PossibleRow.choices`, kind platform or
  not_comparable of attribute platform only). What the box trusts about the line's system (`trustedPlatform`: the OS the device's
  agent reports or a person set for an agent's row, the device's SNMP answer for an SNMP row, the statement of a `closed_platform`
  network OS for any row (`networkStated`: Junos, over SNMP or set by a person, never announced, INV-4c), the package database) chooses one answer with that evidence (`chosen`, `evidence`); never a banner; it closes nothing by itself. An
  answer is a correction of the line in inventory (INV-60 there: `Software.Platform`, never the device's OS, kept across versions, set
  aside when the line's evidence or the device's OS moves). "Another system" for a scope (`PlatformSaid.rulesOut`) settles the pair: no
  finding, no question, no proof (the closing gate holds an open finding of it: a person's word about a platform is no proof); the
  coverage counts it decided by a person. A device whose own OS (a person's, its agent's, its SNMP answer, a network device's
  statement: `deviceStated`) states a system of the scope is never settled by it: the answer is set aside (`heldSaid`, `installOf`),
  the CVE is decided or asked as without it, and the note and the "Another system" answer say why. A system the scope names is read as
  the line's system (`installOf`, `platformCheck`). The generic "not affected" answer to a platform question keeps the question's
  version (a new version asks again). `TestPlatformAnswers_*`, `TestPlatformWords_ParentsAndFamilies`,
  `TestPossibleRow_APlatformQuestionCarriesItsAnswers`.
- **INV-16h** For a CVE on no exploited list, Juniper's own record of Junos OS limited to hardware of other letters than the device's
  model (every row other hardware, `otherHardware`, and every hardware it names of other letters, `otherFamily`: SRX, MX, QFX for an
  EX) decides "not affected" over NVD's rows of Junos OS when the model is one the device stated in Vedette's own SNMP answer, recent at
  the match's time (`snmpFresh`, set by `Asset.atNow` where the match or the gate reads the device; a read with no time or a zero
  time trusts none) and
  read with the OS that states the line's version as one word (`trustedModel`, `statesVersion`: never a passive LLDP, mDNS or SSDP
  statement, a person's OS standing, a Virtual Chassis or a stack, nor a switch built on another line's hardware, read from the model
  word: EX9200 and EX9250 carry MX's line cards, EX4600 and EX4650 are QFX5100 and QFX5120 hardware, `hybridModel`; the other way, a
  QFX5100, QFX5120 or MX is not of other letters than a record of the EX Series or of the EX line built on it, `twinLines`), and
  every NVD row covering the version names
  the hardware of its running-on condition (feeds `HardwareRead`; a hardware name feeds cannot read is "*") none of which may be the
  device's model (`hardwareMayBe`, by shape; a name that does not read may be the device by its leading letters, "*" may be any
  device): `otherHardwareOverNVD`. An NVD row written before the reader kept hardware, one naming hardware the device may be, or a
  record of the model's letters ("EX4100 Series" for an EX4200: a person decides) still decides; an exploited CVE stays a finding. For
  a CVE on no exploited list, a vendor row the reader could not keep, limited to other hardware of other letters than that model
  (`otherHardware` and `otherFamily`), does not block the record; any other such row, and any for an exploited one, does
  (`row_unread`). The closing gate takes the verdict as an `other_hardware` proof (refused for an
  exploited CVE), placing the model against the list by its shape (`PlatformSet.contains`: "EX4100-48P" is inside "EX4100 Series");
  a verdict of the record without that model (no NVD row covers the version) holds the finding (`hardware_unproved`, its held event
  naming the hardware and the model: `hardwareWhy`). An open finding of such a record that Vedette keeps (Junos OS only) carries the
  record's hardware, the model and why, the first that holds (`Evidence.Hardware`, `hardwareNoteOf`, written again at every match and
  with any hold, whose event says it when the record's step holds it; View and CveRow `other_hardware`, null once handled). The device
  may be affected: `shared_hardware` (a line listed shares the model's hardware, either way: `twinListed`), `nvd_may_cover` (a row NVD
  read with its hardware covers the version on every device or on hardware the model may be), both before the exploitation and never
  turned into an offer by it; `exploited` (an exploited list, or the finding exploited or under attack here, as the urgency pass rates
  it since the match: `otherHardwareOf`), `exploit_signal` (a public exploit or another signal, or a public exploit the urgency pass
  found since the match on a note only the model keeps). The model alone keeps it: `hybrid_model`, `unverified` (no recent SNMP answer of one chassis stating
  the version), `same_series`, `nvd_unread`. The finding page offers "Not relevant" with that evidence as the note one finding at a time
  for every reason but `shared_hardware` and `nvd_may_cover`, which it only states; the device's list offers it at once only for
  `unverified`, `same_series` and `nvd_unread`, never for a finding exploited, under attack or with a public exploit, and its request (`exclude_exploited`)
  leaves out, when written, a finding that is exploited by then (`exploited` in the answer). A person's handling, never a proof
  (INV-16p). A close that rests on a vendor row set aside for the model says so in its note. A third party's rows add versions, never
  hardware: when every affected row of the product's CNA names the hardware it holds on, as the vendor's whole word (`Complete`), an
  ADP's affected row of that product that names none is read as one of those rows, of that hardware, on a device whose model is other
  hardware than all of it (`cnaHardware`: CISA's rows of CVE-2024-30410 beside Juniper's EX4300 rows no longer open it on an EX4200 as
  rows for every device); on hardware the CNA names, where a CNA row names none, where the CNA has no row of the product, or on a model
  that is no one chassis (a Virtual Chassis, a stack, a series), nothing changes, and NVD's rows are never narrowed. For an exploited
  CVE the match keeps the ADP's rows unless the model is the device's own SNMP answer (`trustedModel`) or a person's: an LLDP model
  is any host's word, so it never hides an exploited CVE; the hardware note still says the record's limit there, kept as exploited
  (`TestMatchAsset_ADPRowsInheritTheCNAsHardware`). A device that
  stops answering SNMP for longer than `SNMPFresh` has these findings open again. The limits of this rule (a Virtual Chassis whose
  description names its master only, a vendor list that leaves hardware out) are recorded with the decision.
  `TestTrustedModel_OnlyTheDevicesOwnSNMPAnswer`, `TestHardwareMayBe_NVDsNamesAgainstTheModel`,
  `TestPlatformSet_HardwareIsReadByItsShape`, `TestMatchAsset_JunosOtherHardwareOverNVDsRow`,
  `TestGate_OtherHardwareClosesOnTheDevicesSNMPModel`, `TestGate_AnUnreadRowIsSetAsideOnlyForOtherLettersAndNoExploitedCVE`, `TestHardwareNote_WhatTheVendorListsAndWhyTheFindingStaysOpen`,
  `TestHardwareNote_TheFindingPageAndTheListsSayIt`, `TestHardwareNote_AFindingUnderAttackIsNeverOfferedInBulk`,
  `TestHardwareNote_AnExploitedFindingTheGateHoldsKeepsItsNote`, `TestHandle_ABulkOfferLeavesOutWhatIsExploitedNow`,
  `TestContract_HandleExcludeExploited`, `TestHardwareNote_MayBeAffectedWinsOverExploitation`,
  `TestHardwareNote_TheUrgencyPassNeverTurnsANoteIntoAnOffer`.
- **INV-17** A version match on an agent line says, in its evidence, what the agent reported.
- **INV-19** An exploited-list CVE published and added more than 365 days ago no longer matches by product name only.
- **INV-21** An Edge Legacy CVE (every Microsoft Edge row of NVD's list is EdgeHTML's, published before Chromium Edge) is about another
  product than a Chromium-based Edge row on a device where Edge Legacy cannot be left beside it (`edgeLegacyOnly`): an identity, not a
  proof. The entry does not reach the row (no finding, question or proof, and the coverage relates no pair), and the closing gate holds
  an open finding of it with `identity_rule`. `TestMatchAsset_EdgeLegacy`, `TestMatchAsset_EdgeLegacyBesideAnOldWindows10`.
- **INV-21a** A vendor-wide entry whose NVD list names only other products of the vendor never closes the product it leaves out,
  however long ago CISA added it (no retired list): the pair is unlisted and the closing gate holds a finding of it (`others_named`,
  INV-4i). `TestMultipleProducts_AnOldEntryNeverClosesAProductItLeavesOut`, `TestGolden_VMwareToolsMultipleProducts`.
- **INV-28** One software on one device is one line everywhere: inventory decides the effective reading (`MatchInput`), findings
  matches the readings it gives.

**Handling**
- **INV-2** The older read model (`LegacyStatus`, `legacy.go`) is a projection of `state`, `resolution` and `verified`; nothing of
  it is stored.
- **INV-3** The finding page changes a finding through `POST /findings/handle` (a resolution, a note of at most 500 characters,
  required for false positive, not relevant and accepted), `reopen`, and a person's `verify` / `unverify` (admin).
- **INV-13** An accepted risk always has a last day, from tomorrow to 365 days ahead (UTC days).
- **INV-27** Every list row carries `resolution_reason` (Vedette's close with or without patch credit), `software_id` and the proved
  version.
- **INV-29** A recommended update has no "done" mark: a person marks its findings patched, and a later reading that still shows the
  affected version reopens them.

**Reading**
- **INV-8** A finding's exploited-list facts come from feeds, never from mitigation's packs. The CVE rows of By device (and so of By fix's
  devices and Home's first fixes) carry `ransomware` from the same entry (`markRansomware`, best-effort like `linkAdvisories`), a
  device's row and a public target's alike.
- **INV-12** A device is named as on the Devices page, never by an internal id.
- **INV-22** Every finding row carries the CVE's base CVSS as feeds picks it (`Feeds.CVSS`).
- **INV-23** `GET /findings/overview` is Home in one read; its totals equal By device's whenever `stale` is false (a stale answer is the
  one of `generated_at`, kept while a newer one is counted: overview.go, `fnd_overview_kept`). `devices.affected` counts every device with an
  open finding (the Vedette box included, with its badge like any device: one rule on Devices, By device and Home). `devices.total` is the
  Devices page's count, so those of `affected` that page does not list are also counted apart, the devices nobody added yet in
  `affected_not_added` and the public targets in `affected_public`: Home says "8 of 8 devices + 1 not added", never "9 of 8"
  (`TestOverview_AffectedDevicesOutsideTheDevicesPageAreCountedApart`). The trend starts at `trend_start`, the day this box began keeping
  findings when that is inside the 30 days. `open.by_severity` bands the same open findings as By fix bands its cards and adds up to
  `open.findings`; `GET /findings/devices` and `/fixes` with `severity=critical|high|medium|low|unscored` list exactly the findings
  of that band (`unscored` also holds `none`, as Home's "No score" does), counted with the same function, public targets included, the
  blocks combined as without it (`severityfilter.go`, `TestSeverityFilter_ListsHoldWhatHomeCounts`); `fixes.total` equals By fix's `total` with no filter and `fixes.exploited` its cards under attack or exploited;
  `exploited` counts the open findings of layers 1–2, each source of their reasons line (layers 1–2) once per finding, and names the
  newest such reason. `open.news_at` is when an open finding of layers 1–4 last became news: made at such a layer, raised there as alerts
  tell it (news or a first-run line, not a backlog rise), or opened again, also by an ended acceptance; ignored devices left out. The menu
  marks Findings while it is later than the person's last look at the list, and shows no count (`TestOverview_NewsIsWhatAlertsTell`).
  `alerts` (a failure a person marked as seen is in `seen`, not in `failed`) and `incidents` are read at every request,
  never kept, so a mark or an acknowledgement shows at once. A request never waits for the counting once one answer exists:
  the last one is kept across a restart and served at once; after a change of the findings it is `stale` while the next is counted in
  the background (only while Home was asked for in the last 5 minutes); a start that finds no kept answer it can read (a new box, or an
  update whose answer has other fields) counts it in the background too, and the first request gets that answer `stale`, as one kept by a
  previous run (`TestOverview_TheStartComputesHomeWhenNothingKeptCanBeRead`); a request made while a first answer is counted waits for
  that one count, never for a second (`TestOverview_AFirstRequestWaitsForOneCount`); after 3 failed countings in a row a request gets the
  error.
  The public targets' findings (INV-60) are in `open`, `by_status`, `by_severity`, `exploited`, `fixes`, `first`, `devices.affected`
  (each target one device; `devices.by_status` stays the Devices page's badges) and the trend (by exposure's first seen, handled and
  last seen times); their weak CVEs are `public_review`, apart from `open` like `possible`. A change of the public issues
  (`PublicChanged`) makes the kept answer stale like a write of the findings (`TestPublic_OpenEqualsSumByDeviceEqualsSumByFix`,
  `TestPublic_ChangeMakesHomeAndTheKeptListsStale`).
- **INV-45** The Findings page's first lists (`GET /findings/devices` first page with no filter, `/fixes`, `/possible` and `/review`
  with limit 1, the last two read whole too) answer from kept answers, never computing on a person's request once the box has one. The page
  opens on the most urgent status with something in it, a list no default names: `/fixes` first page narrowed by statuses alone
  (`opensOn`) is kept like them from the first time it is asked for, the last three so opened, each for a week after it was last asked
  for or the box started (`TestKeptLists_TheListThePageOpensOnIsKept`, `TestKeptLists_OnlyTheLastListsOpenedStay`,
  `TestKeptLists_AnUnchangedListStaysAnAbandonedRequestLeavesNothing`). Each is computed
  again in the background after every change of the findings, every pull that moved the feeds and every change of a device inventory
  announces and every change of External exposure's public issues (`PublicChanged`), whether or not anyone looks, and replaces the
  kept answer when it is done (keptreads.go, `fnd_reads_kept`, across a
  restart). After a system change a request gets the kept answer with `stale` true at once; after a person's change (a write or device
  change made in their request) their own next request gets the answer computed after it, and everybody else the kept one with `stale`,
  as after a system change; after a change of `ReadState` every request gets the answer computed after it. Requests that need a newer
  answer share one computation, and at most two of a list run at once, however many people ask while a pass writes
  (`TestKeptLists_RequestsShareAComputation`). An answer older than a minute is renewed silently; after 3 failed computations in a row a
  request gets the error, also for an answer read back after a restart (`TestKeptLists_AListReadBackThatKeepsFailingSaysSo`). Only a box
  that never kept one of them answers 503 `findings_preparing` (`done`, `total`) for it while it is computed (a list the page opens on
  is computed on the request instead). Every other list state (a severity among them:
  `TestSeverityFilter_LeavesTheKeptListsAsTheyWere`) is computed on the
  request. The answers are those of the same functions on the request path.
  This background (the kept lists' and Home's, INV-23) lives as long as the service context given to `NewFindingHandlers`: when it
  ends, a refresher waiting for quiet writes ends at once, nothing is computed after it, and a computation it cut short is no failure
  to report (`TestKeptLists_TheServiceStoppingEndsTheBackground`, `TestOverview_TheServiceStoppingEndsTheBackground`).
- **INV-74** Every read that shows findings puts two derivations together from kept parts, one part a device: its possible CVEs, and the
  step of each of its fix blocks (displaykept.go, `displayTx`). A change retires the parts that read what changed, and no others: the
  device's findings and questions, the checks and readings of its CVEs (the database tells of every commit, `partTables`), its rows as
  the matcher reads them (inventory's events, an identity of one of its software names, a Windows release learned), whether a person
  ignored it, and what Feeds says about the CVEs the part asked for (`readsCVEs`, `FollowedFeeds`). A change of what every answer reads
  retires every part: the Feeds module or a feed switched, the CNA list, the scores, the line sources' words, release lines, the
  identity index, the reporting window, or which distributions' data is on or loading. A new box writes a page of a pull
  every few seconds for hours: it costs the pages nothing unless it names a CVE they show, and a match costs them the part of its device.
  A read is told of every change from before its transaction begins, so it is never served, and never leaves, a part of another state
  than its own (`TestDisplayKept_TheShownAnswerIsAlwaysTheComputedOne`, `TestDisplayKept_AnOlderTransactionKeepsNothing`). A part is kept
  only when nothing was left out (`TestDisplayKept_AnIncompleteAnswerIsNotKept`) and serves for 10 minutes at most. What depends on the
  clock or on this process's memory (due, held, unread) is set on every read. A read that decides what is written (`FixFindings`,
  `ConfirmReview`, a check's or the research worker's choice) always computes (`TestDisplayKept_DecidingReadsCompute`).
- **INV-30** Findings of a device not yet added show, marked; an ignored device's findings are listed only under Ignored, and readers
  of one finding outside its page answer "not found" for them.

- **INV-60** A public target of External exposure (an IP address or a domain, exposure's `exp_target`) is one device of the lists
  (`ext:<target id>`, `DeviceRef.public`), and each exploited CVE a strong issue of it names at one place is one open finding
  (`ext:<target id>:<service id, or "-" and the port>:<CVE>`): open total = Σ By device = Σ By fix with them, on every page and for every
  filter, the target ranked by urgency with the devices and, inside its layer, before them (reachable from the Internet). Exposure is
  their one source of truth: findings stores none of them, reads every issue of the public targets through `PublicSource` once per
  answer (totals, pages and cards from one read; publicset.go), and hands a person's handling and reopening back to it whole (one
  request never names a target and a device). Exploited: findings' exploited layers with no device, the rule exposure's alerts use;
  the layer: `Urgency` with the target reachable from the Internet and this network's attacks. Strong: exposure's rule
  (`PublicIssue.Strong`); a weak issue's CVE is listed in Needs review (`GET /findings/public-review`), never open. Product: the
  catalogue's product of the CPE the matcher compared, so a public fix shares its By fix block with a LAN line of the same product and
  fix (`blockKey`); no CPE: `public:<name>`, never a LAN key; no product: no line. The Closed tab lists what a person handled and the
  strong ones a later scan no longer found (patched, via `scan_clear`). A reader outside Findings and Home counts them as Home does by
  giving its answer one read (`Service.WithPublic`): `Views` (the open ones, and without `OpenOnly` the Closed tab's; no history),
  `View`, `ListedFixes` and `PublicCVEs` then read them from it; such a reader reads no CVE to review (a weak issue, open or closed
  from Needs review: not in `Views`, `View` answers `ErrNotFound`), which the Findings page still opens. The report (its totals, rows, fixes and reasons from one read per
  document; the PDPL risks), the assistant, the MCP tools and the History's count of exploited CVEs that matched nothing do; a reader of
  devices never does (the Devices page's badges, `DeviceStatuses`, `ExploitedFindings`, a response, a mitigation, `DeviceUpdates`), and
  notify's notice of a findings event never tells a public finding: exposure alerts on a new exploited public issue itself, once.
  Tests: `TestPublic_*` (public_test.go, publicreaders_test.go), cmd/vedette `TestWiringReportOpenTotalEqualsHome`,
  `TestWiringAssistantAndMCPCountAsHomeAndNoticesStayOnDevices`, `TestWiringUnmatchedExploitedLeavesOutAPublicTargetsCVE`.
- **INV-61** **One flaw of a source rpm is one finding on the Red Hat family.** On a device of the Red Hat family the agent's rpm rows
  the family built (its el mark, no vendor's origin) that name their source rpm (inventory INV-61, agent-intake INV-32) are, at one
  binary release, one software (`rpmGroups`, `rpmStand`): the catalogue product's row built from that source stands for its unnamed
  siblings (OpenSSL for openssl-devel), else the binary named as the source rpm (case aside), else the shortest name, then the first by
  name; another catalogue product's row, a kernel's packages, a row whose product was chosen (`AIProduct`), a binary at another release
  and a row without its source rpm (an older agent, Wazuh) keep their own rows. The family's data lists each binary under its own
  name, so the row that stands is read under every binary's name (`swInfo.pkgAlso`, set by `swInfoOn` from `sourceNames`; `pkgNames`):
  `distroVerdict`, `distroSpeaks`, `distroWaits` and `distroSilence` read each binary alone (`withPkg`) and take one word for the group
  (`groupVerdict`: a binary affected makes the group affected, "affected, no fix yet" over a fix, else the highest fix; else a binary
  still being triaged leaves the group without a word; else fixed here, else not affected; `groupSilence`: the most telling cause of the
  binaries'); the candidate indexes (`distroCandidates`, `speakIndex`), the missed pairs (`distroMissedOf`) and the closing gate's
  installation (`installationOf`: one product per binary) name every binary, so a fix listed only under a part opens and closes the
  group's finding. The evidence names the binary whose word decided; `DistroWait.Package` keeps the row's own name (one wait per
  group). `TestDistroPackageReadsKnowTheGroup` lists every function that reads a package name with the reads it makes, each with why
  it reads one name or all. Rows that stop naming their source rpm (a list from an agent without the column: an older one, Wazuh, the
  package reporter) undo the group: the group's finding goes to the binary of the same release that now finds the flaw (`sourceLines`
  keys such a row by its binary release), never left open on the row that stood for it beside a new one. A finding on a part folds into the row that stands as M-1 says; of findings that rank the same, the newest decision of a
  person keeps its id, else the finding already on that row, else the oldest (`foldOrder`); a person's answered question on a part
  moves to that row, the newest answer of each CVE and kind staying (`moveAnswers`). Known limit: a person's decision on a finding still
  detected covers the folded findings of its siblings. `TestSourceParts_RedHat*`, `TestSourceParts_FoldKeepsThePersonsDecision`,
  `TestSourceParts_AnAnswerOnAPartMovesToTheLineThatStands`, `TestDevicePackages_RedHatNamesEveryBinary`, `TestDistroPackageReadsCatchANewRead`,
  `TestRpmSourcePackage_OneFindingPerSourceRPM` (cmd/vedette).
**Consistency**
- **INV-7** Deleting a device deletes its findings and questions inside inventory's transaction (M-6).
- **INV-9** The events findings reads come through the event log (core/events): the `findings.match` reader is durable, so an event a
  busy writer or a restart interrupted is handed again. The `reconcile` job (at start, then hourly) still matches every device again
  and removes the findings of devices that are gone (a feeds event, read as a hint, can be missed). Each write of a match waits for
  the writer and writes within one minute (`eventWriteTimeout`).
- **INV-10** Every event of a change is written to the event log in the change's own transaction (`write`, `Publisher.AddTx`): a
  committed change is always announced, a rolled-back one never is, and a write never waits for a subscriber. An event under the
  Backlog mark (`Config.Backlog`, the binary's `events.WithBaseline`) carries it in the log; a first-run summary carries the mark of
  the pass, not the backlog's.
- **INV-64** **A device says where it stands, derived when read, never stored as an outcome** (`devicecheck.go`). `fnd_device_check` keeps
  only when each device was last matched and what that match could read of it (`readable`: a software line with a version reached the catalogue, `MatchResult.Reached`: some entry names its product and the match found a finding, a question or proved the version outside every range; or, with none, a line with a version, never a Windows build without its revision, that the data relates to a CVE, `MatchResult.Related` (`relatedPair`, M-14): its pairs are stored, undecided or older than the reporting window, so the device was checked even when every one stays undecided, `TestDeviceCheck_ADeviceTheDataNamesIsChecked`, `TestDeviceCheck_AVersionlessLineStaysVersionUnknown`, `TestDeviceCheck_NoDataNamesItStaysNotMatched`; `known`:
  something that names it; `lines`; `failed_at`), written in the match's own write for every path (`upsertPart`), refreshed by the pass
  for the devices it skips as unchanged and marked failed for those whose match failed, and deleted with the device. Migration 0018
  starts a device that has a finding or a question as checked at its last change, so an upgraded box shows none as checking. The
  state is `waiting_data` (before the vulnerability data loaded once, `Config.DataLoad`/`DataReady`: at least one exploited list and every enabled NVD and CVE-record source ended its first pull, feeds `DataLoadState`: a successful pull, never a paused one (the paged pulls of nvd-kev and nvd-recent write nothing while paused, so their success is NVD's affected versions loaded whole); cve-org's first success is its pull of the records the box asks for by ID, and the CVE Program's whole list (every other record, the older CVEs) is a background load that adds findings later, never waited for; a box that held the CISA list and nvd-kev for a day before this rule existed is loaded; a device never matched, or matched meanwhile, never shows as checked then; once loaded the box never waits again, feeds `feeds_data_loaded`; a source that failed five pulls in a row or gave nothing six hours after the box knew it is given up on, and `DeviceCheck.missing_data` names the sources awaited (`waiting_data`) or given up on (`checked`); a given-up source stops being named as soon as it ends a pull or a person turns it off, read live on every check, while the "loaded once" row stays). **A new device waits for the older CVEs of its software** (`olderwait.go`): while `Config.OlderAwaited` says they are on their way, a device no match has read anything of (no readable check, no finding) is not matched: nothing is written, its state is `waiting_data` with `missing_data` `older-cves`, a person's outcome is pending. A device matched before never waits. `OlderLoaded`, or a look every 10 seconds, ends the wait; at most 8 devices are then matched before the pass. A pass that leaves a device out records no coverage (`TestOlderWait_*`). **No match before the first load ends** (`datawait.go`): while the data waits, no path matches a device (the pass, the `findings.match` reader, a person's write: `holdForData` in `Reconcile` and `matchDevice`), so nothing is opened, closed or asked on data still loading (an exploited-list entry matched on its product name before NVD's affected versions are in would open, and the closing gate rightly keeps an exploited finding open on proof weaker than a statement); the pass still hands feeds what the devices run (`Config.Reached`), so the load keeps their older CVEs as it stores them; a held match starts one watch (`watchData`, every 30 s, at most 7 hours) that asks for the pass (`NoteNews`) once the load ended, so every device is matched then, not at the next hour. What the end of the load finds is old news: until the first pass that counted every device, matches run under the first load's baseline mark (`firstLoadMark`, `ServiceConfig.Backlog`), so a KEV entry added in the last 7 days is told in the first-run summary, never one alert each, as after a first CISA load. A person's change meanwhile is saved and its outcome says the device is matched when the load ends (`heldWhy`), never "matched again, nothing changed"; "Rematch now" answers `waiting_data` (running false) and runs, as the person's pass, when the load ends (`loadEnded`) (`TestDataWait_*`). `checking` (an event of
  the `findings.match` reader still asks a match, `Config.WaitingSince`, its last match failed, or it was never matched; late after
  two passes that matched something: `CheckLateAfter`), `cannot_check` (matched, nothing readable: reason `not_matched` when a version was read, every software
  line having one or, with no line, an OS the device, its agent, SNMP or a person states with one, but it reached no entry of the data.
  With no line, the name of a computer's system (Windows, a Linux distribution or kernel, macOS, BSD: `computerOS`) is never that
  version: "11" is part of "Windows 11" and a release says nothing of the software installed, so it is `version_unknown`
  (`TestDeviceCheck_AComputersSystemNameIsNoVersion`)
  (`fnd_device_check.known` 2, read at the match; `TestDeviceCheck_CheckedNeedsAVersionedLineThatReachedTheCatalogue`); `version_unknown`
  when a model, software or OS is known without a version; else `nothing_known`) or `checked`. A device a line of which waits
  for its version (P-1) while another line was matched is `checked`: the waiting line is one item to review, counted on its badge
  (`possible`), never "cannot check" of a device whose other software was matched
  (`TestDeviceCheck_AReadableDeviceWithAWaitingLineIsChecked`); with nothing readable the device is `cannot_check` and the waiting
  line is its reason, not an item beside it. A program on a release line out of support is one item on the badge the same way (P-13). The badge (`DeviceStatusOf`) orders findings (never hidden by a check that is slow
  or stuck: `check.state` says checking beside them), checking, possible, cannot_check; the two new codes are API output only and no stored column holds them. A person can hide the `cannot_check` marker (`MuteCheck`, light:
  matching is untouched, never ignore); the next match clears it when a version or another software line is there. Only devices a
  person added and did not ignore have a state. `TestDeviceCheck_*`, `TestDeviceStatusOf_Order`. The device page's check (one device asked,
  never the lists) carries `DeviceCheck.pairs`, read from the device's stored pair states (M-14s) by CVE: the CVEs the data relates to
  its software, those with an undecided line (the coverage's possible, unproved included) and those older than the reporting window
  on every line, the rest decided, so the parts add up; the three most frequent causes; and `as_of`, when the last full pass counted
  the device (the coverage's time, or a later row's: a pass writes only the rows that changed, an event's match none); never an
  affected or exploited count (`TestDeviceCheck_PairsAreTheStoredPairStates`). A line with a stored pair state gets no first-match
  note that only says no CVE matched it (`FirstMatchChecks`; what the AI is asked is unchanged,
  `TestFirstMatch_ALineWithAStoredPairShowsNoNote`). The CVE page reads the same facts for
  one CVE (`CVEWords`, through cmd's `feedsInventoryWord`, feeds INV-11): `finding` (open, or handled as still affected), `question`
  (unanswered, a version-waiting one included) or `clear`: neither of the others, no line waiting for its version, and the matcher run
  now on the device for this CVE's entry alone compared a line's version with the ranges the entry states for that line's own product
  and proved it outside every one (`outNotAffected`), or a person answered that the line runs on another system than the rows name
  (`outSaid`, `TestCVEWords_APersonsAnotherSystemAnswerIsClear`), leaving nothing open (`DecidesClear`). A line ruled out because the entry's rows
  name other products or models only (a "Multiple Products" entry beside FortiClient; a camera model NVD does not list: "check the
  vendor advisory") is no such proof: the device has no word and stays a maybe (`TestCVEWords_AVendorLineTheRowsDoNotNameIsNeverClear`).
  A device-wide "checked" is never enough (a camera tied to a CVE by its maker, whose only versioned line is another product, has no word), nor is
  an entry whose evidence aged (INV-14z: silenced, not proved). No word otherwise, also for a CVE the catalogue does not have, for a
  device with no line that has a version (answered before the matcher runs), and past the first `CVEWordDecideMax` (50) devices of one
  read, which stay a maybe so a page view's work is bounded (`TestCVEWords_WhatTheFindingsDecidedForEachDevice`,
  `TestCVEWords_AMakerOnlyDeviceWithAnUnrelatedLineHasNoWord`, `TestCVEWords_AnAgedEntryOrAnUnversionedDeviceIsNeverClear`,
  `TestCVEWords_TheMatcherRunsOnABoundedNumberOfDevices`).
- **INV-65** **A request to match every device again never fails because a pass runs**: it is queued and the job runs it right after
  (`RequestRematch`, `Jobs`); one waits at most, a second is the first. After a start, the first pass and the first event matches
  wait for the catalogue job's identification of the stored lines (`Config.StartGate`, bounded by cmd's gate), only when the catalogue
  changed, and never longer than ten minutes (the timeout is logged and matching runs). A failed feeds-news hint marks news
  (`NoteNews`) and wakes the `reconcile` job, which runs once more after a pass that was running. `TestRematch_*`, `TestRunPass_WaitsForTheStartGate`.
- **INV-62** The "why only suspected" line says how the vulnerability scan stands to the device in the words of the consent dialog
  (`why.go` `reachText`, from scan's `Reach` through `cmd/vedette` `scanReach`): a device outside the automatic scope (outside the
  networks or its address in doubt, added by hand, its network scan turned off) is still reached by a check a person starts once they
  confirm it, and the line says so; an excluded address and never scan get their own words (nothing reaches them); a reason not
  known says nothing. `TestContract_WhySuspectedSaysAPickWithConsentReachesTheDevice`, scan `TestReach_PerDevice`.
- **INV-63** **Software identifications are shared through the community feed, and a shared one never outranks this box's own AI or a
  person** (`community_identity.go`; core INV-44i sends and receives; wire format `vedette.identity.v1`, `core/communityfeed`
  `Identity`). **Out**: `SharedIdentities(since, limit)` gives, in mark order (`at`, then publisher and name: `identityMark`), the box's
  own `fnd_identity` rows of kind `ai`, choice `product`, fit `exact`, made at least `shareHold` (72 hours) before the call
  (`at <= now − shareHold` in the query, so the mark never passes a row still waiting), at most `limit` rows looked at. A row is held
  back, and the mark moves past it, when a person's `rejected` row names its product for the name, when the box's scrubber
  (`newScrubber(Identifier.PrivateNames, commonProductWords)`) would change its publisher or name (a text is never changed to be sent), when the catalogue
  no longer names its product, when the catalogue ties no CVE to its key (`Identifier.ExampleCVE`, feeds `ExampleCVE`: NVD's rows first,
  then a CVE on an exploited list, then the lowest id; CISA's list first for an exploited-list key), or when the item fails
  `communityfeed.Validate` (every word of publisher and name is the product's own or a closed generic word, `PublicIdentity`). The key
  is the catalogue's (`catalogueKeys.of`): a CPE's names when a range names the product by a CPE, else a CVE record's product key, else
  the exploited-list entry's own halves (`Kev`). An item carries only the cleaned publisher and name, the key, one CVE, `ModelFamily` and
  the day: never `none` or `unsure`, the version, a device, the reason, the model id or the box. No Identifier: nothing
  (`TestSharedIdentity_SentOnlyAfterTheHold`, `TestSharedIdentity_HeldBackRows`, `TestSharedIdentity_TheKeyKindFollowsTheCatalogue`).
  **In**: `SetIdentityFeed(version, items)` keeps, in memory only (never in `fnd_identity`), the items of this box's
  `IdentityKeyVersion` and kind `software` that are well formed with a contributor; two items that give one name different keys are both
  dropped, then an item whose product shares no telling word with the name (`sharesNameWord`, the check of the box's own AI) is dropped;
  `("", nil)` clears it. When a name's product changes or goes, the identity cache is dropped and every device whose last match had a
  line of that name (`covers.withNames`) is matched again at once; it returns the number of names kept
  (`TestSharedIdentity_ConflictsAndUnrelatedNamesAreDropped`). **Effect**: `aiProductOf` gives a line the feed's product
  (`AIProduct.Shared`; method `ai`, so the coverage, `weakMethod`, the deferred grouping and `aiGuard` read it as the AI's: it only
  opens) only when this box has no `ai` row for the name and no person rejected that product for it; the box's own answer (a product,
  `none` or `unsure`) always wins. A `cpe` key reads as a CPE's and a record key's names, a `record` key as a record key only, a `kev` key
  as the exploited-list entry (`Kev`). Its finding's summary says another box's AI identified the software, `Evidence.Identity.Shared`
  is stored, and the view's method is `ai_shared` with no reason or model (`TestSharedIdentity_OpensOnlyWhereTheBoxHasNoAnswer`).
  `identify` still asks the AI about such a name, after every other name, and matches its devices again on any answer
  (`TestSharedIdentity_ACoveredNameIsAskedLast`, `TestSharedIdentity_TheBoxsOwnAnswerWins`). "Not this product" works on it as on the
  AI's own (a `rejected` row for publisher, name and product; the audit line says the identification was shared), and the feed never
  brings it back (`TestSharedIdentity_APersonsRejectionBlocksIt`). **Withdrawal**: a finding whose evidence is a shared identification
  the line no longer takes because the feed dropped it (or receiving was switched off) ends by Vedette as `shared_research_withdrawn`
  with its own note (`sharedIdentityWithdrawnNote`): an exit of the closing gate, never "not affected", never patch credit
  (`TestSharedIdentity_AWithdrawnItemDisappears`). Only then (`sharedGone`, in `goneVia`): while the box has held no verified identity
  feed since it started (a restart, a slow or failed download, a release without the file) nothing is withdrawn and the closing gate
  judges as for any change of data (`TestSharedIdentity_NoFeedSinceStartWithdrawsNothing`); the box's own AI answering for the name
  (none, unsure or another product) is a change of data the closing gate judges, never this exit
  (`TestSharedIdentity_TheBoxsOwnAnswerWins`).
- **INV-63g** Before core applies a new shared feed it asks what it would close (`community_closing.go`): `CommunityClosing` counts the
  CVEs with an open finding whose stored, not withdrawn, shared reading the new claims no longer carry, of those with such a reading;
  `IdentityClosing` the names the applied identity feed gives a product that the new one drops or changes, on a device with an open
  finding, of all such names. Both are upper bounds and change nothing. `TestCommunity_ClosingCountsWhatANewFeedTakesAway`.
- **INV-75** **Program names the project's feed run placed** (`namemap.go`, `stucknames.go`, `namecatalogue.go`; core INV-44n). `SetNameMap` takes
  core's verified file, a salted hash of a cleaned name to a product (nil: none). A program no code of the box names is looked up in it
  before the customer's AI is asked, so a name it holds costs nobody a question. The box's own AI answer that names a product stands, and a
  person's "Not this product" and the box's own reviewed names (`SaysAnother`) win over it; a hash given two products is left out. Like every
  chosen product it only opens findings, and a part of a product's family opens none. A name whose entry changed or left has its devices
  matched again at once, and a finding that rested on it alone ends as `shared_research_withdrawn`, whatever "none" or "unsure" this box's
  own AI had said. `NamesClosing` counts the applied names on a device with an open finding that a new file would change, for core's hold.
  `StuckNames` lists what this box cannot place or compare in the form it may leave the box: cleaned names of programs an agent lists (never
  what a person typed or a device says of itself), none with an address, a path, a person's or this customer's word (`namesLeak`, asked of
  the raw name too). A name nothing places is not offered at the version browsers give the web sites they install as apps
  (`productid.SiteVersion`): it may be the title of a page only this network has. For a version that cannot be compared, the product's public
  name is offered and never the program's. It says not ready until the placed names are loaded and a pass since the start counted every device.
  `NameCatalogue` gives the feed run the box's own naming and checks over a catalogue, without a box. `TestNameMap_AnswersBeforeTheAI`,
  `TestNameMap_FamilyOpensNothing`, `TestNameMap_APersonAndTheBoxsOwnAnswerWin`, `TestNameMap_WithdrawnOverAnOwnNoneCloses`,
  `TestStuckNames_OnlyWhatNothingPlacedAndNothingThatNamesTheOwner`, `TestNamesLeak`, `TestNameCatalogue`.
- **INV-72** **A model's reading of a CVE record only opens** (`reading.go`; feeds INV-73). `Vuln.Read` is apart from `Affected`, and no
  rule over `Affected`, the closing gate or the advisories' checks reads it. A row the rest of the data gives no finding, no proof of
  "not affected" and no person's answer of it gets one when its version is inside a range the reading states, or is an exact release it
  names, or, for releases the comparison does not order, an included bound or one written the same way but for its numbers inside the
  bounds (`writtenOrder`: "R13" before "R14"): never for a distribution's package build, a sensor's guess, a version read from the network of a CVE on
  no list, or a CVE with a listed platform limit. A row the reading limits to operating systems holds only on a line known to run one of
  them (its own CPE's, else the system the matcher reads it on): an unknown system opens nothing and, on a finding such a row
  opened (`Evidence.OnSystem`), withdraws nothing; a finding opened by a reading of every system ends when the reading is limited
  (`TestReading_LimitedLater`). The finding is range origin `reading`, never verified, its fix the excluded end of the
  range, its evidence "Read by AI from the CVE's own text" or "Read by AI from the maker's page" with the address, the model's family
  and the day. It takes no other line's question away. A finding another source opened keeps its origin while only the reading calls it
  affected, and is shown as read by AI while it does (`Evidence.ByReading`, `Finding.ReadByAI`). A finding a reading opened ends as `shared_research_withdrawn` when the reading no longer calls the matched version affected
  (withdrawn, replaced, its source turned off, each with a note that says which of the two) while NVD and the record still give no
  version (`Vuln.ReadAnswered` false) and nothing else calls it affected. NVD or the record starting to answer is no exit: the finding
  is judged like any other (`data_corrected`), closed only on a proof and held otherwise. It ends as a version move when the line reads a release past
  the end of every range of the reading for its product, by the order that opened it (`writtenPast`, `writtenMoved` where releases do not compare otherwise); a
  placeholder version ("0.0.0") opens nothing; a person's handling of it stands. `TestReading_*`,
  `TestMatchSet_CarriesReadings`.
  Every surface that words the finding labels it: the verification of the view and of each list row carries `read_by_ai` (the pages' chip
  "Read by AI"), the verification line of notices and the report mail ends "versions read by AI", the sentence the assistant and MCP
  give says so, a block and a card of fixes count them (`read_by_ai`), and the coverage names the source `reading`
  (`TestReading_IsLabelledWhereverTheFindingIsWorded`, `TestReading_TheLabelFollowsTheEvidence`, `TestReading_Outranked`).

`GET /findings/devices/{id}/not-compared` (`notcompared.go`) lists, per software line, the CVEs of the last match that name its
program and whose rows gave nothing to compare (the coverage's unnamed classes, `fnd_verdict.cause`). They are in no list of findings
and no count: the device's Software tab says how many per program, the ids one press away. Left out, as answered: a CVE with a
finding on the device in any state, and one decided on another line of the same product (an entry of the CVE names both lines:
`markAnswered`, stored as the verdict's detail `answered_elsewhere`). The line of a stated operating system is `os:<device>`.
`TestNotCompared`, `TestMarkAnswered`.

## Preconditions and postconditions

- **PRE-1 / POST-1** `UpsertFromMatch` (from `OnMatchChanged`): the device exists; each new (CVE, line) becomes an open finding
  through `Transition` (event `created`, audit row); an ignored device writes nothing.
- **PRE-2 / POST-2** `ConfirmFromScan` (scan module): the template evidence is checked and cut like any untrusted answer; the
  finding of the line the matcher reads the CVE on is detected with `basis=scan`, `verified=scan`. A person's decision holds.
- **PRE-3 / POST-3** `GET /findings/{id}`: 404 for an unknown id; "What to do" comes from an optional `findings.Guidance` provider
  (mitigation registers it; it is skipped while mitigation is off). The stored evidence sentence keeps its last clause "no scan has
  confirmed it yet, so this is only suspected" only while the finding is suspected (`evidenceForStatus`; the stored row is unchanged).
  `known_version` comes from the row the exploited-list entry matches, or, for a finding on no exploited list, from the finding's
  stored software line; on a row with a package release it is that release, the one the match compared. Every history action has a label on the page; urgency_changed and fix_changed carry a note naming the new
  status or fix. Tests: `TestFindingPage_EvidenceFollowsTheStatus`, `TestFindingPage_FindingOnNoListKeepsItsSoftware`,
  `TestFindingPage_EveryHistoryActionHasALabel`.
- **PRE-4 / POST-4** handle and reopen (operator), verify and unverify (admin): handle answers how many it handled and skipped and
  is all or nothing. A person's claim is checked against the evidence: `patched` on a finding the latest match still detects on a
  version reading (`stillReported`: device version, package, banner or an entered version inside the affected versions) is refused once
  with that reading (409 `still_reported`, nothing written) and kept only with `confirm` (`HandleConfirmed`); it then opens again on a
  newer reading that still shows the version (M-3). `TestVersionEntryMatrix` (cmd/vedette).

## Forbidden

- **FORBID-1** Writing to a customer device or firewall, or blocking traffic; actions belong to response.
- **FORBID-2** Closing a finding without a person's action or a match or safe check that no longer detects it; crediting a patch
  when nothing on the device changed; deleting a finding outside the device and line lifecycle.
- **FORBID-3** Creating a "vulnerability" kind of incident.
- **FORBID-4** Claiming affected or not affected when the version cannot be compared.
- **FORBID-5** Another module writing `fnd_*`; others read through findings' Go API.
- **FORBID-6** A second closing path: deciding "not affected" or closing a finding on data anywhere but the closing gate (M-3b).
- **FORBID-7** A read of every finding of the box, or of every event, for a caller that needs one device, one CVE or a count:
  `Service.List` and `Service.Findings` need a device; scan reads `OpenFindingsOfCVE`, `FindingIDsOfCVE` and `CheckCounts`; a
  finding's history is read for that finding. The only whole-table readers are named in `TestWholeTableReadsAreNamed`.

## Tables owned (`fnd_`)
`fnd_coverage_run`, `fnd_device_check`, `fnd_finding`, `fnd_finding_event`, `fnd_first_check`, `fnd_identity`, `fnd_identity_confirmed`, `fnd_line_research`, `fnd_line_statement`, `fnd_overview_kept`, `fnd_possible_check`, `fnd_question`, `fnd_reach_run`, `fnd_reads_kept`, `fnd_verdict` (main database; migrations in `modules/findings/migrations/sqlite`, the schema of a fresh install in `docs/SCHEMA.sql`). No other module writes them; the read-only exceptions are a few queries of `fnd_finding` and `fnd_finding_event` in the binary's wiring (`cmd/vedette/urgency.go`, `cmd/vedette/notifyfindings.go`, `cmd/vedette/risestold.go`). Everything else goes through the `findings` service.

## Events

| Event | Subscribers |
|---|---|
| `findings.finding.created` | inventory (device earns review), notify, response, logs (SIEM export) |
| `findings.finding.urgency_raised` | inventory, notify, response, logs (SIEM export) |
| `findings.urgency.first_run` | notify (one summary per first load) |
| `findings.finding.status_changed` (older read model) | notify, response, logs (SIEM export) |
| `findings.finding.mitigation_check` (a mitigation not seen, or due for review: M-3c) | notify |

Findings listens to `inventory.match.changed`, `inventory.software.changed` and `inventory.asset.discovered` / `updated` with
`match=true` (match the device: the durable reader `findings.match` of `cmd/vedette` matches each device once for the events of a page
of the log, under the old-news mark of its events), and to stored intrusion alerts (rate urgency, a hint the `urgency` job reconciles).
The payloads (`CreatedEvent`, `UrgencyRaisedEvent`, `FirstRunEvent`, `StatusChangedEvent`, `MitigationCheckEvent`) are JSON; their field names are the contract.
Every match of a device runs under the device's own lock (`matchLedger`, `outcome.go`; the hourly pass takes it per device too, and
records no mark, its input being read before the lock): a person's match, the reader's and the pass's never run side by side on one
device, and of a person's and the reader's the second skips its match when the first read past its change. The reader (`MatchForEvents`) skips a
device whose last match read the event log past the group's last event (never a baseline group); a person's match skips one that
started after the write, or, for a device the write's events named, read the log past them. Each match logs one line "findings: a
device was matched" (device, cause person/reader/findings, skipped, wait_ms, ms, lag_ms from the event or write to the end, counts):
Info for a person's match or a lag of `slowMatch` (10 s) or more, Debug otherwise, so the lag of a person's change can be measured on a box
(`TestMatchForEvents_SkipsADeviceMatchedPastItsEvents`, `TestSettle_APersonsMatchSkipsWhatTheReaderMatchedPastTheWrite`).
A device's match runs cut loose from its caller's deadline: each of its writes waits for the writer and writes within one minute (`eventWriteTimeout`), while reading the device and
the catalogue and computing the match are bounded by ten minutes only (`eventRunTimeout`; a large device on a small box takes longer
than a minute: `TestASlowMatchIsWrittenPastTheWritersDeadline`, `TestMatchIsNotLostWhenTheWriterIsBusyPastTheBusDeadline`). A
match slower than ten seconds, or failing, is logged with the time of each step (`matchphases.go`). The closing gate derives the
device's rows once per match instead of once per gone finding (`deviceMemo`, set by `applyMatch`; a kernel row closing 5,000
findings at once, after its running release came, wrote past the deadline on every retry), and each gone finding still reads its
entry against every row: `TestGate_ManyGoneFindingsReadTheRowsOnce`. A write the deadline ends says so (the deadline's
error, not the closed statements it leaves).

## Dependencies

- **Depends on**: `core` (lifecycle, audit, version schemes, Windows releases, org time zone), `feeds` (`MatchSet`, CVSS,
  urgency facts, `HaveSince`), `inventory` (`MatchInput`, `AssetIDs`, device refs, ignored devices, `ToReviewIDs` for the one card of the devices not added yet with no open finding).
- **Used by** (adapters in `cmd/vedette` unless noted): mitigation (imports findings: guidance, AI answers), notify
  (`notifyfindings.go`), scan (`ConfirmFromScan`), response, reports (`Views`, events), ai and mcp-server (`Views`, `ByDevice`),
  inventory (`DeviceStatuses`, `EarnReview`), exposure (`MatchAsset`, `FixOf` in `exposurematch.go`), feeds (`PinnedCVEs`), ids
  (urgency reasons), the finding page (`findingcase.go`).

## When off

No `/findings*` routes and no `reconcile` or `urgency` jobs; tables stay. Notify has no vulnerability alerts, scan results carry
no finding, the Devices page loses findings and badges, reports lose their vulnerability section, and mitigation loses its input.
