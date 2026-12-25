# Ids — Change Impact Map

> Package `modules/ids`. Entry gates: `Inventory`, `Findings`, `Incidents`, `Publisher`, `Modules`; wired in `cmd/vedette/ids.go`.

## Modifying: `Parse` / `profileKinds` / a vendor's format
- Adding or changing a format: add a line to `testdata/ips_lines.json` (documentation addresses, example.com) for both lines that are events and lines that are not; `TestCountIPSLinesPerProfile` prints the count per profile. A new source type must be a `KIND_IDS` of the logs module (`content/logs/kinds.json`).
- `NativeIPS` decides the overview's `ips_events` watcher (`cmd/vedette/detection.go`) and the mock's `IPS_KINDS` (`web/src/features/detection/mocks.ts`): change them together.

## Modifying: `Attacked(ctx, since)` — the gate for findings
- The readers (through `ReadAttacked`, wired in the binary; the findings module does not import ids): findings' urgency pass (`urgencyAttacks` in `cmd/vedette/urgency.go`, window `AttackWindow`: layer 1, under attack) and feeds (`attacksSeen` in `cmd/vedette/feeds.go`: the CVE's "attacked here" signal). `Findings.Linked` (`idsFindings` in `cmd/vedette/ids.go`) shows each finding's stored urgency layer. Changing the grouping of rows (CVE, destination address) or the meaning of `since` → the finding state in the alert and the critical level become wrong without an error.

## Modifying: the event `ids.alert.detected` (`AlertEvent`)
- **notify** (`modules/notify/events.go` `intrusionEvent`): reads through the JSON `source, target, title, what, action, severity, link, at, devices`; `link` must start with `/detection/`. Changing `IncidentKey` → the old incident is no longer counted further and the alert's `incident` read (notify `IncidentOf`) loses its link.

## Modifying: `announce`'s hourly dedupe, `Incidents.ResolvedSince`
- `cmd/vedette/ids.go` `idsIncidents.ResolvedSince` → `incidentResolvedSince` → notify `ResolvedSince(ids.alert.detected, ev, since)`, false while notify is off. A key told in the hour is asked once a flush (only when an alert of it arrives) with the time it was last announced; true → it is announced again within `AlertEventsPerHour`, with all its devices. The summary is asked with the time it was last announced. A failed read keeps the repeat held back. Removing the check brings back "resolved, attacked again, nothing sent" within the hour.

## Modifying: the devices an announcement names (`newDevices`, `told`)
- notify refuses an event with more than 20 devices (`maxDevices`) for good and holds at most 100 on an incident (`maxNoticeItems`): `maxEventDevices` and `maxToldDevices` follow them.
- notify tells a device that joins a serious incident (its INV-45); ids announcing a key only once an hour would leave a second victim unnamed.

## Modifying: `Findings.Linked` (the merge gate: device → CVE)
- Installed in `idsFindings` (`cmd/vedette/ids.go`), reads `findings.Service.List` of each device.
- `Linked` is called once per page, per alert read and per flush (not per device); `Affected` once per list request and per `Summarize`; the `idsFindings` adapter reads `Attacked` once per call.
- Devices a person ignored are left out (one `inventory.IgnoredIDs` read per call): their findings never make an alert critical or count as affected. `TestWiringIPSEventAtAnIgnoredDeviceIsNotCriticalOrAffected`.

## Modifying: `Inventory.DevicesAt`/`Names` (the device gate)
- `idsInventory` combines `logsInventory` (cmd/vedette/logs.go: IPs in the list and addresses read through SNMP from sensor-active `ReadAddresses`; two devices with the same address → no device) and `notifyDevices.DeviceStates` for names. Changing the address-matching rule in logs → the alert's devices change accordingly.

## Modifying: `List`/`Get`/`Summarize`
- **web/features/detection** (`contract.ts` is the contract; the handler's `into`, through `core/api/apijson.Into`, rejects a response that drifts from the schema and writes an empty list as `[]`, never `null`). `Summarize` → the overview (`alerts.total/affected`, the `ips_events` watcher) in `cmd/vedette/detection.go`, together with `NativeIPS`.
- The `/detection/alerts*` routes are tied to the module in `core/server/modules.go` and `web/src/lib/apiModules.ts` (404 when the module is off); `cmd/vedette/handler.go` embeds `IDSHandlers`, `cmd/vedette/modules.go` registers migrations + jobs, `cmd/vedette/devicelifecycle.go` registers `DeviceMerged`.

## Modifying: `logs.Config.Received` (module logs)
- `cmd/vedette/ids.go` `idsReceived` connects it to `Offer` (only lines of the source type `Reads`).
- Called after the batch commit with the cleaned line; if logs changes when it calls or the content of `Text` (for example cuts differently), INV-1 of ids (a truncated line is not read) must change with it.

## Modifying: `Attacked` / `ReadAttacked` (layer 1 of a finding's urgency)
- findings' urgency pass reads `ReadAttacked(since now − 14 days)` while the module is on; a finding becomes "under attack here" for an
  attack aimed at its device or at any address while the device is affected. The selfcheck reads the same function as of the last pass.


## Modifying: the severity filter of `List`
- The severity is computed when read (priority, and the attacked device's findings), so `List` rates every alert of the range (`rate`: one `Findings.Affected` read) before it filters, counts (`by_severity`) and pages; the findings (`Findings.Linked`) and incidents are read for the page only. `Affected` and the `Affected` of `Linked` are one rule (`cmd/vedette/ids.go` `idsFindings`): change them together. The mock (`web/src/features/detection/mocks.ts`) and `ALERT_SEVERITIES` (`types.ts`) follow the same five values.

## Modifying: `fold` / `keyOf` (one list row per alert across hours)
- `List`, `Summarize` and `Get` fold the per-hour rows of one alert into one. The overview's "Firewall IPS events" count (`cmd/vedette/detection.go` `ips`, `Summary.Alerts`) is the number of list rows: change both together, or the count and the list disagree. The table keeps one row per hour (INV-3): the announcement budget and the incident key read the stored rows, not the folded ones. `TestOneAlertPerSignatureSourceDestinationAndHour`.

## Modifying: the module's events (core/events, the event log)

- `Publisher` is `AddTx(ctx, tx, events.Event)`: the alerts of a flush are announced in the flush's own write (a stored alert is always announced; `ids.alert.detected` has a durable reader, notify), and the hourly budget the announcements spent is kept only once that write committed.
