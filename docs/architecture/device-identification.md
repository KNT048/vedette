# How a device gets its identity

Matching needs to know what a device is (maker, model, type), what it runs (OS or firmware, software lines) and which versions.
Several sources report these facts, and each source is trusted to a different degree. This page is the map. The rules are in
inventory [`CONTRACT.md`](../../modules/inventory/CONTRACT.md), sensor-passive and sensor-active `CONTRACT.md`, findings
[`CONTRACT.md`](../../modules/findings/CONTRACT.md) (P-9, P-9f, INV-64) and ai [`CONTRACT.md`](../../modules/ai/CONTRACT.md)
(INV-4c, INV-4d, INV-6d, INV-6f).

## Sources

| Source (`observe` source) | What it reports | Where it runs |
|---|---|---|
| `manual` / `declared` | what a person types or imports | inventory API |
| `agent` | an osquery or Wazuh agent's OS and package list | agent-intake |
| `snmp` | a read-only SNMP read (system group, ENTITY-MIB) with the customer's credentials | sensor-active, `scan` container |
| `nmap`, `scan` | open services, service versions, an OS guess | sensor-active, `scan` container |
| `ask` | the firmware a device states when the box asks it (a printer's IPP attributes, a UPnP description) | sensor-active, `scan` container |
| `passive` | what the LAN shows: DHCP, ARP, mDNS, SSDP, WS-Discovery, LLDP, CDP, MNDP, SADP, UniFi, browse; SPAN metadata | sensor-passive, `sensor` container |
| `says.*` texts | short texts a device states about itself (LLDP and CDP descriptions, mDNS and UPnP records, DHCP vendor class, SIP and web user agents, `Server` lines) | sensor-passive (`capture/says.go`) and SNMP |
| `recog`, `ai` (applied sources) | a reading of the `says.*` texts: Recog's fingerprints, or the customer's AI | inventory (`applied.go`, `appliedai.go`) |

The passive sensor takes a device's texts only from a frame the device itself sent on the box's link: a message to a link-scoped
group (224.0.0.0/24 or broadcast, which no router forwards), or an answer to the box's own discovery question. It never takes them
from a frame a router may have forwarded with its own MAC (`modules/sensor-passive/capture/engine.go`, `onLink`, `neverForwarded`).

## Which value wins

Observations are append-only (`inv_observation`). One function folds them into the device's current fields
(`modules/inventory/merge.go`, [DATA_MODEL.md](../DATA_MODEL.md) §5.1). In short: a person's value wins, then an agent's, then SNMP,
then the firmware read, then a scan. What a device states about itself ranks above a scan's guess, field by field (inventory INV-44).
A person's value keeps winning, and the device page says when a trusted source reads something else.

The **identity applier** (inventory INV-67) decides which readings of a device's own texts apply without a click. A gate table
(`appliedGates`) sets, per source, kind of text and field, whether a reading is never used, shown as a suggestion, or applied. A
field is switched on only after it was measured on labelled corpora with no wrong value on real devices. A person can answer
**Not this** to an applied value (and undo it). The answer is kept by value, so that value is not applied to the device again.

## The firmware read

A device's firmware version is basic data for matching, so the box reads it by default, at most **once a day** per device
(inventory INV-70, INV-71; sensor-active INV-47, INV-48):

- **Printers**: one IPP `Get-Printer-Attributes` request on port 631 (path `/ipp/print`), with no credentials.
- **Devices that announce UPnP**: one GET of the description document they announced, from that device only.

The read is not a scan, so it also reaches fragile and unclassified devices. Each reader sends at most 60 requests an hour and 16
devices a job, from the worker in the `scan` container. The IPP read goes only to a device on the box's own subnet whose MAC matches
the ARP entry; the UPnP read only to the card and address that made the announcement. An administrator can turn the read off for one
device (the **Firmware read** row of its Sources tab). A device set never to be scanned is not read. When network discovery or the
network listener is off for the box, no read is sent.

## The customer's AI

Every call below goes to the customer's own AI profile, only while the AI module and its automatic reading are on. Each one counts in
the identification's share of the day's automatic reads (ai INV-4, INV-6d), and is asked once per input, through the ledger of asked
questions (`ai_asked`, ai INV-4c). A restart, a pass or a feed update asks nothing again.

- **Devices** (inventory INV-68, job `ai-identity`, hourly and after each Recog pass): for a device with no maker or model from a
  stronger source, the AI reads the device's `says.*` texts and names its maker and model. Each distinct text is asked once, never
  once per device.
- **Software** (findings P-9): a software line that no standard data names (no CPE, package or alias) is matched to one of up to 20
  products that the box's own catalogue offers as candidates. The box keeps only a product it offered. With sharing on, such an
  identification is shared and received through the signed identity feed ([DATA_PIPELINE.md](../DATA_PIPELINE.md) §5).
- **First match** (findings P-9f, ai INV-4d): a line a device or a person states whose first match found no CVE gets one check. The
  AI answers an NVD product name and the CVEs it believes affect that version. The box keeps the name only when NVD's CPE dictionary
  has it, and a CVE only when the catalogue's record names that product. The AI's word alone decides nothing.

## Where a device's check stands

Each device shows where its check stands. The state is derived when it is read, never stored (findings INV-64,
`modules/findings/devicecheck.go`):

| State | Meaning |
|---|---|
| `waiting_data` | the first data load has not ended ([first-data-load.md](first-data-load.md)) |
| `checking` | a match of the device is still to come (late after two passes) |
| `cannot_check` | matched, but nothing readable: `version_unknown`, `not_matched` or `nothing_known` |
| `checked` | matched against the data |

```mermaid
flowchart LR
    P[passive sensor] --> O[(inv_observation)]
    S[SNMP, nmap, firmware read] --> O
    A[agents] --> O
    M[person] --> O
    O --> R[merge.go: current fields]
    T[says.* texts] --> AP[identity applier: Recog, AI]
    AP --> R
    R --> SW[software lines inv_software]
    SW --> F[findings match]
    F --> C{check state}
```
