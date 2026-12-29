# Modules: switched on/off separately

Principle: the user switches on exactly what they need. Each module is a Go package in `modules/<name>/` with:

```
modules/<name>/
  MANIFEST.yaml   # id, display name, a 1-sentence description, dependencies, permissions needed, ports opened, data written, stories served
  CONTRACT.md     # INV/PRE/POST/FORBID, endpoints, tables, events, behaviour when off — docs/MODULE_CONTRACTS.md
  IMPACT.md       # who calls what, who is affected when this module is switched off
  module.go       # (most modules) the package doc and the embedded migrations (Migrations)
  migrations/sqlite/  # tables prefixed with the module's prefix; switching off does not delete
  ...
```

There is no module interface. The one binary wires each module in `cmd/vedette`: one entry in `wiredModules`
(`cmd/vedette/modules.go`: id, migrations, jobs, body limits, the teardown run when it is switched off), its HTTP handlers in
`cmd/vedette/handler.go`, the ports it reads from other modules in `cmd/vedette/<module>.go`, and its event readers in `subscribe`
(`cmd/vedette/wiring.go`). The route of each operation names its owning module (`api/route-modules.json`, generated); a route of a
module that is off answers 404.

General rules:
- **Off** = no routes registered, no jobs run, no ports opened; the data is kept as is; the UI shows "off" where data is missing (S-CORE-1).
- **Dependencies** are declared in the MANIFEST; switching on a module with missing dependencies → the UI asks to turn them on together, never silently.
- **Needs `vedette-host`**: `needs_host: true` in the MANIFEST (honeypot, scan-credentialed). A container-only install cannot turn that module on: `GET /modules` reports `available: false`, turning on → 409 `not_appliance`, the setup bundle leaves it out.
- **Permissions** (raw socket, port <1024, reading files) are declared; core grants exactly those (capabilities / a systemd socket), and does not run everything as root.
- **Stories**: the MANIFEST lists the story IDs the module serves; no story → no module.
- Tiers: *core* is always on; *standard* is on by default for an SMB; *optional* is off by default.

| ID (contract) | Name | Tier | Depends on | Container | Permissions/ports | Tables owned | Stories | v1 group |
|---|---|---|---|---|---|---|---|---|
| [`core`](../modules/core/CONTRACT.md) | Core: UI, auth, configuration, module registry, job scheduler, audit, update client | core | host (Appliance type) | `core` | HTTPS 8443 | `core_*` | S-CORE-1..7 | v1 |
| [`feeds`](../modules/feeds/CONTRACT.md) | Local feed store: the box pulls and parses feeds directly from the sources, the hot board, CVE/IOC lookup | standard | core | `core` | out to the Internet (HTTPS) | `feeds_*` | S-FEED-1..5 | v1 |
| [`inventory`](../modules/inventory/CONTRACT.md) | Asset inventory: hand declaration + import from sensors/agents; matched against feeds; "This box" is the first device | standard | core, feeds | `core` | none | `inv_*` | S-INV-1..3, 5; S-FEED-1 the "Do you have it?" column | v1 |
| [`notify`](../modules/notify/CONTRACT.md) | Channels Zalo OA/personal Zalo/Telegram/Slack/email/webhook, merging, quiet schedule, approvers in each channel | standard | core | `core` | out to the Internet | `notify_*` | S-NOT-1, 2; S-ALERT-1, 3 | v1 |
| [`sensor-passive`](../modules/sensor-passive/CONTRACT.md) | Passive: DHCP/ARP/mDNS/SSDP/WS-Discovery/LLDP/CDP/MNDP/browse listeners, membership of the discovery multicast group on the box's own card and fixed discovery questions (SSDP, WS-Discovery, mDNS) to multicast groups about every 30 minutes (with SPAN that card is also read for discovery), a SPAN metadata analyser written in Go (no Zeek/Suricata), OUI vendor lookup | standard | core, inventory | `sensor` | raw socket, pcap, IGMP membership on the LAN | `sp_*` (and observations with source=passive into `inv_*` through the inventory service) | S-INV-1, 3; S-LOG-4 | v1 |
| [`sensor-active`](../modules/sensor-active/CONTRACT.md) | Active: nmap (`-sV -O`, a time window in the organisation's time zone, throttling), a fragile or unclassified device gets one light scan (no `-sV`) inside the window; read-only SNMP (GET system + ENTITY-MIB index 1) from the `scan` worker to approved devices in scope, one pass per window and a Test button; v2c/v3 credentials in Scans › Advanced; a daily firmware read (one IPP request to a printer, one GET of the UPnP description a device announced), on by default, an admin can turn it off per device | standard | core, inventory | `scan` (the worker runs nmap, SNMP and the firmware reads; policy in `core`) | raw socket | `sa_*` (writes observations into inventory through `core/observe`) | S-INV-1, S-SCAN-4 | v1 |
| [`findings`](../modules/findings/CONTRACT.md) | Matches flaw × device → a suspected/confirmed finding, a handling lifecycle; reads the vendor's word on CVEs its data cannot decide (reference pages, the customer's AI research, the signed shared research feed) | standard | core, feeds, inventory | `core` | none | `fnd_*` | S-MIT-1 (list, status), S-INV-2, S-SCAN-3, S-ALERT-1 | v1 |
| [`mitigation`](../modules/mitigation/CONTRACT.md) | Mitigation packs: patch guidance, temporary fixes, vendor-specific configuration, exploitation indicators; confirmed recommendations ship with the signed update | standard | core, findings, inventory | `core` | none | `mit_*` | S-MIT-1 ("What to do"), 3, 4; S-AI-2 | v1 |
| [`exposure`](../modules/exposure/CONTRACT.md) | External surface: ownership verification of domains and public IPs (the box's own detected), CT (crt.sh) → DNS; a deep scan of every proven target, on demand and, when an administrator sets them up, automatically with the checks chosen for them: every port with nmap service detection and safe scripts, nuclei, ZAP web scans, OpenVAS, and the disruptive checks in a scan a person starts or in automatic scans they are turned on and confirmed for; a report per scan | optional | core, inventory | `core` (nmap and nuclei in `scan`; ZAP and OpenVAS in containers `vedette-host` starts) | out to the Internet | `exp_*` | S-EXP-1, S-EXP-2 | v1 |
| [`scan`](../modules/scan/CONTRACT.md) | Nuclei confirmation scans (the kev/vkev safe set), rescans on a KEV event, evidence | optional | core, inventory, feeds | `scan` | out to the LAN/Internet | `scan_*` | S-SCAN-1..4 | Preview |
| [`scan-credentialed`](../modules/scan-credentialed/CONTRACT.md) | Greenbone CE in its own container, SSH key | optional | core, inventory, scan | `greenbone` | OCI | `scan_*` | S-SCAN-5 | Not offered in v1 (no backend) |
| [`honeypot`](../modules/honeypot/CONTRACT.md) | Traps (OpenCanary, BSD-3): fake SMB/RDP/SSH/MSSQL/HTTP and 13 other OpenCanary services, device roles taken from the inventory, honey tokens, detection of scans of trap IPs | optional | core, inventory (soft: notify, response) | `honeypot` (+ API in `core`) | ports 445/3389/22/1433/80 on a secondary IP (macvlan) | `hp_*` | S-HP-1, 2 | Preview |
| [`logs`](../modules/logs/CONTRACT.md) | Receives syslog (UDP/TCP/TLS 514/6514), parsers by a catalogue of 48 sources, aggregation + a 7-day baseline, IOC matching, SPAN metadata, SIEM forwarding, sign-ins and changes read from the lines and followed per person into incidents, learning to read an unknown device (with the `ai` module) | optional | core, feeds, inventory (soft: notify, ai, response, sensor-passive) | `core` (listener, storage, API) | ports 514/6514 | `logs_*` | S-LOG-1..4 | Preview |
| [`ids`](../modules/ids/CONTRACT.md) | Intrusion detection: reads the IPS/IDS events in the firewall logs sent to the box (FortiGate, Suricata/Snort, Sophos, SonicWall, Palo Alto, Meraki), one alert per signature, source, destination and hour with the CVE code; links to the finding of the targeted device (the "under attack" tier) | optional | core, inventory, logs (soft: notify, findings) | `core` | none | `ids_*` | S-IDS-1 | Preview |
| [`response`](../modules/response/CONTRACT.md) | Response: WHEN-IF-THEN rules and AI proposals → actions on a firewall/switch/DNS, **approval required by default**, 2 people for high risk, a blocklist for firewalls to pull; a separate execution switch is OFF by default. The only exception to SYS-8 | optional (high risk) | core, notify, inventory (soft: ai, findings, honeypot, logs, exposure, scan, sensor-passive; the connection to devices belongs to `core`) | `core` | none (public routes on 8443) | `resp_*` | S-RESP-1..4, S-AI-8 | Not offered in v1 |
| [`agent-intake`](../modules/agent-intake/CONTRACT.md) | Receives packages from osquery (Vedette is the TLS server, a one-line install script for Linux/Windows Server) or pulls the read-only Wazuh API; ships no agent, only the server | optional | core, inventory | `core` | HTTPS 8443 | `intake_*` (writes observations with source=agent into `inv_*` through an interface) | S-INV-4 | v1 |
| [`ai`](../modules/ai/CONTRACT.md) | BYOK assistant: several profiles + job assignment with fallback, the harness (rules, memory, skills, RAG, external connections, hooks), a tamper-resistant AI log, 3 token levels, watching the logs and checking incidents, **no write tools** | optional | core (soft: feeds, inventory, logs, scan, notify, honeypot) | `core` | out to the Internet to the provider | `ai_*` | S-AI-1..8 | Preview |
| [`reports`](../modules/reports/CONTRACT.md) | A weekly report, a PDPL report (Law 91/2025/QH15, Decree 356/2025/ND-CP), print/save as PDF | optional | core, inventory, feeds (soft: notify, exposure, ai, scan, logs, honeypot, sensor-passive, ids) | `core` | none | `rep_*` | S-REP-1, 2 | Preview |
| `fleet` | ~~A central server for many sites/customers~~ **postponed, not in the GUI** | none | none | none | none | none | S-FLEET-1 `[failed]` | Not offered |
| [`mcp-server`](../modules/mcp-server/CONTRACT.md) | A read-only MCP for outside agents/SIEMs (7 tools, tokens scoped to assets/findings/feeds) | optional | core (soft: inventory, findings, feeds) | `core` | HTTP 127.0.0.1:8765 | `mcp_*` | S-MCP-1 | Not offered in v1 |
| [`auth-oidc`](../modules/auth-oidc/CONTRACT.md) | OIDC/SSO (code + PKCE), maps groups → 3 roles | optional | core | `core` | out to the IdP | `oidc_*` | S-CORE-3 | Not offered in v1 |

The "Container" column follows the container list in `ARCHITECTURE.md` §2; the group A modules follow that list and may be adjusted in their own `MANIFEST.yaml`, and `MANIFEST.yaml` wins on a difference.

**`host`: a component, not a module.** [`vedette-host`](../modules/host/CONTRACT.md) is a very small systemd process that runs as root and runs only a **fixed command list** (OS updates, network/SPAN/secondary IP, pulling and rolling back cosign-signed images, backups); only `core` can call it, through an internal socket. It is not switched on/off in Settings, it is present on the **Appliance** install type and **absent on the "Container only" type** (features that need it say "not supported"). It has `modules/host/{MANIFEST.yaml,CONTRACT.md,IMPACT.md}` like a module so others can work on it in parallel.

Notes:
- `feeds` pulls one feed that needs the customer's own key, VulnCheck KEV, directly from the source; it is off until a key is saved (`DATA_PIPELINE.md` §2).
- `sensor-passive` and `sensor-active` run in their own containers (`sensor`, `scan`) and talk to `core` over the sensor protocol; moving a sensor to another machine is not offered yet (`ARCHITECTURE.md` §6).
- The "v1 group" column follows `web/src/lib/v1.ts` and `docs/ROADMAP.md`: Preview modules are off by default and labelled Preview; modules marked "Not offered in v1" are hidden in the v1 interface and their code stays.
