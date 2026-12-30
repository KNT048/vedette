# Technical architecture

This document describes the system as built for v1. Each module's exact rules are in its `CONTRACT.md`; where this overview and a contract differ, the contract and the code win.

Related documents: [`DEPLOYMENT.md`](DEPLOYMENT.md) (containers, installation, upgrades) · [`DATA_MODEL.md`](DATA_MODEL.md) (tables, relations) · [`API_CONVENTIONS.md`](API_CONVENTIONS.md) (REST, errors, pagination) · [`specs/`](specs/) (`specs/*.md`, including [`specs/host-api.md`](specs/host-api.md)) · `modules/<id>/CONTRACT.md` (per-module contracts, `MODULE_CONTRACTS.md`) · `UPDATES.md` · `DATA_PIPELINE.md` · `AI_ASSISTANT.md` · `../PRIVACY.md` · `../SECURITY.md`.

Flows that cross several modules have a page of their own in [`architecture/`](architecture/): [the first data load](architecture/first-data-load.md), [how a device gets its identity](architecture/device-identification.md) and [the box's own network](architecture/box-network.md).

## 1. Overview

Vedette is an **appliance** placed in a business's LAN (one site): it pulls exploited-vulnerability feeds, matches them against the device inventory, researches the CVEs its own data cannot decide with the customer's own AI, shares and receives that research of public pages through the shared research feed, runs confirming scans and deep scans of verified external targets, honeypots, logs, approved responses and a BYOK AI assistant. It is **not inline and does not block traffic**. Every connection to the Internet is opened by the box itself; no inbound port from the Internet is needed.

```
                         Internet (outbound connections only, HTTPS 443)
   ┌─────────────────────────────────────────────────────────────────────────────┐
   │ feed sources (CISA, FIRST, NVD, abuse.ch…)        GitHub Releases + registry │
   │ the customer's AI provider (BYOK)                 (signed software only)     │
   │ channels: the customer's Slack/Telegram/Zalo/SMTP                            │
   │ the project's shared-research relay and signed feed files (flow 17)          │
   └──────────────────────────────▲──────────────────────────────────────────────┘
                                  │ only the box opens connections
┌─────────────────────────────────┴────────────────── customer LAN ───────────────┐
│  VEDETTE BOX (Debian/Ubuntu + vedette-host + Podman)                             │
│                                                                                  │
│   vedette-host (systemd, root, very small)   ◄── internal socket, fixed commands │
│     OS update · network files · image pull + cosign · start/rollback · backup    │
│        │ manages                                                                 │
│   ┌────▼─────────────────────────────────────────────────────────────────────┐  │
│   │ core   (Go + embedded SPA + SQLite)   ◄── mTLS poll ── sensor  (host net)│  │
│   │  module registry, feeds, inventory, findings, ◄───── honeypot (macvlan)  │  │
│   │  mitigation, notify, logs, ids, ai, response, ◄─ mTLS ── scan (host net) │  │
│   │  reports, exposure, mcp-server                ◄───── greenbone (optional)│  │
│   └──────────────────────────────────────────────────────────────────────────┘  │
│        ▲ HTTPS 8443        ▲ syslog 514      ▲ SPAN/TAP        ▲ trap (2nd IP)   │
└────────┼───────────────────┼─────────────────┼─────────────────┼─────────────────┘
   browser (3 roles)    firewall/switch/server   mirror port       LAN machine touching a trap
                         (syslog source, osquery, Wazuh API, device API)
```

The box is **not** on the network path: it is a host in the LAN that optionally receives SPAN/TAP (read-only metadata) and syslog. The only write connection to customer devices is the `response` module, off by default, with every action approved by a person.

**Two install kinds**: *Appliance* (full features, `vedette-host` manages the OS) and *Container-only* (the customer's existing Docker/Podman, no OS management). Only the Appliance is supported and tested; the Container-only kind no longer is. The differences are in `DEPLOYMENT.md` §5.

## 2. Components

| Component | Role | Runs where | Privileges | Basis |
|---|---|---|---|---|
| `vedette-host` | OS update, network configuration (the management card through its own netplan file or the card's own ifupdown or NetworkManager setup; the SPAN card through whichever tool owns it; secondary IPs; NTP), pull + verify images, start/stop/rollback containers, backup, read dpkg for "This box" ([`architecture/box-network.md`](architecture/box-network.md)) | systemd process on the host | root, very small surface (fixed commands, SYS-1) | — |
| `core` | Go + embedded SPA + SQLite: auth, module registry, jobs, audit, secrets, feeds, inventory, matching, mitigation, notify, ai, response, reports, mcp-server | Container, internal bridge network, publishes 8443 | non-root, cap_drop ALL, read-only rootfs | — |
| `sensor` | passive packet capture: the `capture` half of `sensor-passive` (DHCP/ARP/mDNS/SSDP/WS-Discovery/Hikvision SADP/UniFi/LLDP/CDP/MNDP/browse, a SPAN metadata analyzer written in Go; member of the discovery multicast group on the box's own card, where it asks fixed discovery questions (SSDP, WS-Discovery, mDNS and the Hikvision SADP inquiry, to their multicast groups) about every 30 minutes and reads the announcements UniFi devices broadcast, and which it also reads for discovery when a SPAN card is set), `vedette-sensor passive`, sends observations and heartbeats to `core` over the sensor protocol; syslog is received by `core` (the `logs` module), not by the sensor | Container, **host network** | `User=<sensor_uid>:<sensor_gid>`, no `UserNS`, only `CAP_NET_RAW` (ambient; no `NET_BIND_SERVICE`, no `NET_ADMIN`) | — |
| `honeypot` | One OpenCanary process + honey tokens; configuration read from a file `core` writes, hits written to a file `core` reads | Container in the `vedette-hp` namespace held by the host: each secondary IP/decoy gets its own **macvlan** link and MAC, nft blocks new outbound connections | no capabilities (`ip_unprivileged_port_start=0` in the namespace) | — |
| `scan` | the worker of `sensor-active` (`vedette-sensor active`): receives nmap, read-only SNMP, UPnP description and printer (IPP) jobs by long-poll and returns their results (nmap as XML); policy and consent live in `core`. Also: the `scan` module's nuclei jobs, and the nmap and nuclei steps of External exposure's deep scans, on the same channel (exposure's own surface runner, pure Go, runs inside `core`) | Container, host network; image **built on the box** from the signed base image + nmap from the OS package repository | like `sensor`: `User=<sensor_uid>:<sensor_gid>`, no `UserNS`, only `CAP_NET_RAW` | — |
| `greenbone` | OpenVAS (Greenbone Community Edition): a step of External exposure's deep scan, run without logging in on every verified public address of a target (credentialed scanning, S-SCAN-5, is not offered in v1) | Upstream container group that `vedette-host` starts; on by default from the first proven target, never on a box below its memory or disk floor; an administrator can turn it off (PRIVACY flow 16) | GPL/AGPL, unmodified | S-EXP-2 |
| `zap` | ZAP: the passive web scan of External exposure's pages and, when the scan's settings turn it on, the active web scan | One-shot container that `vedette-host` starts per page (`zap.baseline`, `zap.active`, `specs/host-api.md`), pulled by digest the first time a scan needs it | Apache-2.0, unmodified; only its JSON report is read | S-EXP-2 |
| SPA (`web/`) | React, a single `en` locale via i18next | Embedded in `core` | — | — |

One Go codebase, packaged as several images: `core` (`cmd/vedette`) and `sensor`/`scan` (`cmd/vedette-sensor`, subcommands `passive`/`active`/`healthcheck`) are the same Go module with different entrypoints; the sensor binary does not link `database/sql`/SQLite.

## 3. Stack and rationale

| Layer | Choice | Rationale |
|---|---|---|
| Backend | Go (pinned in `go.mod`), `net/http` + a light router, embedded SPA via `embed`, cross-compiled for amd64/arm64 | The external-surface scanner is written with the Go standard library, without httpx/naabu/subfinder (nuclei: a binary in the `scan` container); the sensor I/O is light; one codebase |
| DB | SQLite (`modernc.org/sqlite`, no cgo, WAL), queries through sqlc; FTS5 for the AI knowledge base | Backup = a consistent copy of a file; PostgreSQL is not supported |
| Frontend | React + TypeScript + Vite + Tailwind + Radix + TanStack Query/Table + React Router; English only | Details in `FRONTEND.md` |
| Jobs | In-process (`core/jobs`), with locks + history, no message queue (one process) | Enough for ≤1,000 devices per site |
| Own health | `core/health`: a catalogue of conditions, checks registered by each module, one engine that runs them once a minute and keeps one episode per problem; `notify` turns an episode into an incident and a message | One place decides what counts, when it is told and when it ends ([contract](../core/health/CONTRACT.md)) |
| Audit | `core/audit`: append-only, hash-chained; each line has the address, the way in and the session | A changed or missing line is found |
| Sensor ↔ core communication | HTTPS JSON on the standard library's `net/http`/`crypto/tls`, mTLS with `core`'s own sensor CA, permissions per role, **sensors long-poll core** (core never calls into a sensor) | No inbound port on the sensor; §6, `specs/sensor-protocol.md` |
| Container runtime | **Podman + systemd Quadlet** on the appliance; Docker Compose for dev/CI; the same OCI images | No root daemon; does not open ports through the firewall on its own the way Docker does |
| Supply chain | **cosign**-signed images, CycloneDX SBOM, staged rollout, rollback by the old tag | `UPDATES.md` |
| Discovery/Scan | nmap (separate process, NPSL), gosnmp, nuclei (binary pinned in the `vedette-scan` image, safe template pack `kev,vkev` signed with the image) | — |
| Honeypot | OpenCanary (BSD-3) as a separate process, configuration generated from the DB | The honeypot is not rewritten |
| AI | Anthropic / OpenAI-compatible / Gemini / custom adapters; harness | BYOK: the customer chooses the provider |

Not used: Zeek, Suricata, a central builder or CDN, A/B binary slots, fleet/tenant mechanisms. The project's one hosted service is the relay of the shared research feed (a Cloudflare Worker that writes accepted submissions to the public feed repository; `PRIVACY.md` flow 17); the box works without it.

## 4. Module map

Modules are switched on and off individually (`MODULES.md`): off = no routes, no jobs, no ports, data kept (SYS-5; except jobs that delete by retention period or storage cap). The "Container" column shows which process actually runs.

| Module | Tier | Container | Depends on (soft) | Ports/permissions | Story |
|---|---|---|---|---|---|
| `core` | core | core | — | 8443; outbound HTTPS, LAN | S-CORE-1…7, S-AI-7, S-RESP-4 |
| `feeds` | standard | core | core | outbound HTTPS | S-FEED-1…5 |
| `inventory` | standard | core | core, feeds | — | S-INV-1…3, S-INV-5, S-FEED-1 |
| `findings` | standard | core | core, feeds, inventory | — | S-MIT-1, S-INV-2, S-SCAN-3, S-ALERT-1, S-TIER-1, S-TIER-2, S-TIER-4 |
| `mitigation` | standard | core | core, findings, inventory | — | S-MIT-1, S-MIT-3, S-MIT-4, S-AI-2 |
| `notify` | standard | core | core | outbound HTTPS/SMTP | S-NOT-1, S-NOT-2, S-ALERT-1, S-ALERT-3, S-RESP-2 |
| `sensor-passive` | standard | sensor (capture) + core (`sp_*`) | core, inventory | raw socket, pcap; IGMP membership and discovery questions on the box's own link | S-INV-1, S-INV-3, S-LOG-4 |
| `sensor-active` | standard | core (policy) + scan (nmap, SNMP, firmware reads) | core, inventory | raw socket; nmap | S-INV-1, S-SCAN-4 |
| `exposure` | optional | core (its surface runner runs in `core`; the nmap and nuclei steps run in `scan`, ZAP and OpenVAS in containers `vedette-host` starts) | core, inventory | outbound to the Internet | S-EXP-1, S-EXP-2 |
| `scan` | optional | scan | core, inventory, feeds | LAN/Internet within scope | S-SCAN-1…4 |
| `scan-credentialed` | optional | greenbone | core, inventory, scan | separate container; no backend yet | S-SCAN-5 |
| `honeypot` | optional | honeypot (needs `vedette-host`) | core, inventory (notify, response) | the service ports of each Trap IP (18 TCP/UDP services) | S-HP-1, S-HP-2 |
| `logs` | optional | core (receive, aggregate, baseline, IOC) | core, feeds, inventory (notify, ai, response, sensor-passive) | UDP/TCP 514, TLS 6514; SIEM forwarding | S-LOG-1…4 |
| `ids` | optional | core | core, inventory, logs (notify, findings) | — | S-IDS-1 |
| `response` | optional | core | core, notify, inventory (ai, findings, honeypot, logs, exposure, scan, sensor-passive) | writes through approved connections | S-RESP-1…4, S-AI-8 |
| `agent-intake` | optional | core | core, inventory | HTTPS (osquery TLS) | S-INV-4 |
| `ai` | optional | core | core (feeds, inventory, logs, scan, notify, honeypot) | outbound to the provider | S-AI-1…8 |
| `reports` | optional | core | core, inventory, feeds (notify, exposure, ai, scan, logs, honeypot, sensor-passive, ids) | — | S-REP-1, S-REP-2 |
| `mcp-server` | optional | core | core (inventory, findings, feeds) | 127.0.0.1:8765 | S-MCP-1 |
| `auth-oidc` | optional | core | core | outbound to the IdP | S-CORE-3 |
| `host` | core (component) | none: `vedette-host` on the host | — | root; systemd, apt, podman, netlink | S-CORE-7, S-INV-5 |

The table follows each module's `MANIFEST.yaml` (which wins on a difference). `fleet` (S-FLEET-1) was dropped.

**How modules talk.** Each module is a Go package that the one binary `cmd/vedette` builds and wires. A module rarely imports another
(today: `mitigation` imports `findings`, `exposure` and `sensor-active` import small packages of `scan`, `sensor-active` imports the
`capture` package of `sensor-passive`, `ids` and `response` import packages of `logs`). The binary connects them through small
interfaces (ports) written in `cmd/vedette/*.go`, and through the event log (§5.9).

Conventions still in force: DB tables carry a module prefix, and a module writes only its own tables; another module's data is read through its service, wired by the binary. The few read-only exceptions are listed in the owning module's `CONTRACT.md` (Tables owned). Table details: `DATA_MODEL.md`.

## 5. Main data flows

**5.1 Feed → matching → finding → alert (S-FEED-1, S-ALERT-1)**

```mermaid
flowchart LR
    SRC[feed publishers<br/>CISA, NVD, CVE Program, vendors...] -->|HTTPS, fail-closed parsers| FEEDS[feeds<br/>feeds_* catalogue]
    PROJ[signed feed files<br/>research, identity, bulletins...] -->|signature first| FEEDS
    INV[inventory<br/>devices, software lines] --> FIND[findings<br/>fnd_* findings and questions]
    FEEDS --> FIND
    FIND -->|findings.finding.*| NOTIFY[notify<br/>notices, channels]
    FIND --> MIT[mitigation<br/>what to do]
    FIND --> REP[reports]
    FIND -->|findings.finding.*| RESP[response]
```

Feeds pull each source on its schedule ([`DATA_PIPELINE.md`](DATA_PIPELINE.md)). Findings matches devices against the catalogue:
when a device or its software changes (`inventory.software.changed`, `inventory.match.changed`, read by the `findings.match` reader),
when feeds announce news (`feeds.vuln.new_kev`, `feeds.vuln.updated`, `feeds.ranges.updated`, `feeds.sync.baseline`, read by `inventory.rematch`), when a
person asks (**Rematch now**), and in an hourly pass that catches anything missed. A new device is matched at once against the
whole catalogue already held. **No device is matched before the first full
data load ends**, and the findings of that load are told as one first-run summary
([`architecture/first-data-load.md`](architecture/first-data-load.md)). A match opens a finding, asks a person a question, or proves the
version outside every range (findings `CONTRACT.md`). An open finding is confirmed when the device itself reports the
affected version (its agent, its SNMP answer), a safe check confirms it (S-SCAN-3) or a person does; otherwise it is suspected (a
version read from a banner, a package list read by name; `Verified` in `modules/findings/model.go`). Notify sends a notice at once only for a finding exploited in the wild or under attack here (notify
INV-32); every other new finding is in the daily summary. A finding is a notice, not an incident. Notices due in the same delivery
pass go out as one digest per channel, and quiet hours hold what is not critical (notify INV-3, INV-5). An indicator on a whitelisted domain gets no verdict, and Vedette never blocks
traffic itself (`DATA_PIPELINE.md` §3).

**5.2 Device inventory (S-INV-1…5)**: observation sources write to `inv_observation` (append-only), and a device is the merged view: a person's value first, then agent, SNMP, the device's answer to the firmware read, a scan, and the passive sensor, with what a device states about itself above a scan's guess ([`DATA_MODEL.md`](DATA_MODEL.md) §5.1). Passive: DHCP/ARP/mDNS/SSDP/WS-Discovery/SADP/UniFi/LLDP/CDP/MNDP/browse + SPAN metadata (DNS queries, TLS SNI, HTTP Host, IP flows; **payloads are not stored**); the sensor is a member of the SSDP/WS-Discovery group 239.255.255.250 on the box's own card, so that an IGMP-snooping switch delivers device announcements to it, and asks fixed discovery questions about every 30 minutes (SSDP, WS-Discovery, mDNS and the Hikvision SADP inquiry, to their multicast groups, never to a device, never on a mirror port; not a scan, LEGAL.md §3). Active: nmap only once an administrator allowed scanning (`scope_confirmed_at`, recorded when they add a network or turn scanning on) and only in the scan scope (the ranges with an explicit prefix and the devices included one by one), fragile and unclassified devices get one light scan and are then not scanned again; read-only SNMP per device; the firmware read (one IPP or UPnP request a day). Agents: osquery (the box is the TLS server) or the read-only Wazuh API. What a device states in short texts is read by Recog's fingerprints and the customer's AI, and applied only where a measured gate allows it. **"This box"** is the first device, with its package list read from dpkg through `vedette-host` (S-INV-5). The whole flow: [`architecture/device-identification.md`](architecture/device-identification.md).

**5.3 Confirming scans (S-SCAN-1…4)**: `core` queues the work → `scan` polls and receives it → nuclei (safe tags) / nmap → condensed evidence → `core`. External targets only once verified: a domain by DNS TXT, an IP the box itself uses to reach the Internet (probed every 60 minutes and renewed on its own), or a typed IP by a token file or reverse DNS; a proof holds for 90 days from its last pass and is read from what is stored, once, when a scan is queued and when its run starts (exposure INV-1); the box looks for it again by itself before it runs out. Adding a target accepts its testing terms, so every scan of a proven target is a deep scan (every port, nmap service detection and safe scripts, nuclei, ZAP, OpenVAS); the disruptive checks run in a scan a person starts, and in automatic scans (only those an administrator set up) only when turned on and confirmed for them. Every probe is logged (SYS-7).

**5.4 Log / SPAN → IOC → incident (S-LOG-1…4)**: `core` receives syslog (UDP/TCP 514, TLS 6514) and `sensor` reads SPAN metadata → `core` aggregates by window, 7-day baseline, matches IOCs → incident. Each source keeps its lines for 24 hours or 7, 30, 90 or 180 days, or saves none. The box also reads sign-ins and changes from the lines; the job `stories` follows one person across devices into a story, and the event `logs.story.changed` makes it one incident of kind `access` in `notify`, which may ask a question; the answer returns to `logs` as `notify.incident.answered`. With an AI model, the `ai` module reads the stored lines through `ai.LogBox` (implemented by `logs`, masked): it watches what is new and checks incidents, and what it notices goes back to `logs` as one more event (`noticed`), so that the rules, not the model, make it a step of a story and an incident. IPS/IDS events in the firewall lines (FortiGate, Suricata/Snort, Sophos, SonicWall, Palo Alto, Meraki) become alerts of the `ids` module, one per signature, source, destination and hour, raised to "under attack" on the targeted device's open finding of that CVE (S-IDS-1).

**5.5 Traps (S-HP-1, S-HP-2)**: `honeypot` writes JSON hits to a file and `core` reads it (not through the sensor protocol) → incident + (if any) response rule.

**5.6 One AI call**: task → pre-hook (blocks personal data, out-of-scope security topics; on log lines only secrets are masked and the company's own rules read line by line) → choose a profile (primary → fallback; logs/devices go only to an internal profile if enabled) → RAG (BM25) + memory + rules → provider → **read-only** tools → post-hook + schema check + "AI-generated" label → the AI log's hash chain.

**5.7 Update**: `core` asks `vedette-host` over the socket → the host pulls the signed manifest → verifies cosign → backs up the DB → swaps images by digest → health check → on failure, goes back to the old tag. Details in `DEPLOYMENT.md` §9 and `UPDATES.md`.

**5.8 CVE research and the shared research feed**: for a possible CVE the box's own data cannot decide (no range it can compare with the installed version), `findings` first fetches the CVE's public reference pages and reads the vendor's ranges itself; when that does not decide it, the `research-cves` job of the `ai` module asks the customer's own profile once per CVE and release line, and the box looks up the quote the answer relies on in what it read. An affected answer with a quote the box found opens a finding labelled "Found by your AI"; a "not affected" answer never closes anything and waits for a person. While sharing is on, what the public pages the research read state about the product (the CVE, the product's CPE, version bounds the quote names, the page and the quote; never the installed version or anything of the box) goes at most once a day to the project's relay (`core/communityfeed`, schema `vedette.research.v2`); every 6 hours the box downloads the signed feed that `cmd/vedette-feed` builds from every box's claims in the public feed repository, verifies it with the release keys or the feed key and reads it as it reads its own research: a shared affected range opens a finding only with a quote the box can check, and a shared "not affected" is a proposal for a person. Software identifications the box's AI made are shared and received the same way (`identity.json`). Under the same switches the box sends the names of installed programs it cannot place or compare (`findings` picks them, `core` seals them for the public key of the feed run built into the release and sends each once; the relay and the public repository hold ciphertext only), and reads the names the run placed for every box (`names.json`, salted hashes) before it asks the customer's AI. A feed release that would close an abnormal share of the box's open findings is held for the administrator (`core/feedguard`). What leaves the box: `PRIVACY.md` flows 3 and 17; the details: [`DATA_PIPELINE.md`](DATA_PIPELINE.md) §5.

**5.9 Events between modules**: an event is a row of the event log (`core_event_log`), written in the same transaction as the change it announces, with names `<module>.<object>.<verb>` (`core/events`). The binary subscribes the readers (`subscribe` in `cmd/vedette/wiring.go`); each reader reads the log in order on its own goroutine. A **durable** reader stores its place (`core_event_cursor`) and is handed a row again until it succeeds, so its handler must be safe to run twice; a **hint** reader names the job that rebuilds what it keeps when it misses one (for example, findings' hourly pass). A reader acts only while its module is on (SYS-5). Each module's `CONTRACT.md` lists the events it emits and receives.

**5.10 The box's own network (S-CORE-8)**: installing Vedette means Vedette manages the box's network; installing and updating change no network file. A person changes the management card in Box network, in a 5-minute confirmation window, where the host's own netplan file or the card's own ifupdown or NetworkManager setup holds it; elsewhere the host records the network files and shows what changed, with Keep or Restore. The SPAN card is set through whichever tool owns it. The uninstall gives back only what Vedette changed. [`architecture/box-network.md`](architecture/box-network.md).

**5.10a The way out (S-CORE-8)**: the box connects directly, or through one HTTP proxy an administrator sets. `vedette-host` keeps the proxy (root only) and gives it to image pulls, `apt` and the podman service; `core` reads it from there and `core/outproxy` decides, connection by connection, by how the host is known: named in the code, typed by an administrator, or found in data. Scans, the customer's own devices, SMTP, DNS and NTP never use it. Rules: core INV-65, host INV-44, feeds INV-71.

## 6. Separable sensor / server

- Same Go codebase; on the appliance, two sensor containers sit beside `core`: `sensor` (role `passive`: passive packet capture) and `scan` (role `active`: the worker of nmap, nuclei, SNMP and the firmware reads). Both speak the same protocol (`specs/sensor-protocol.md`). Moving a sensor to another machine in the LAN is **later**: it is not exposed in the GUI, and there is no enrolment, LAN listener or disk queue.
- A sensor **only calls out** to `core` over mTLS; `core` never calls into a sensor; commands (capture configuration, jobs, cancel) arrive by long-poll. There is no inbound port on `sensor`/`scan`. The honeypot does not use this protocol: hits travel through a file.
- PKI: `core` is a private internal CA for sensors (key held through `core/secrets`); 7-day leaf certificates, URI SAN `vedette:sensor:passive|active`, separate server/client EKUs, serial checked on every request. `core` hands out keys as files in a per-role volume; the host never sees the keys.
- Permissions by role: `passive` only `config`/`observations`/`metadata`/`heartbeat`, `active` only `jobs`/`result`/`progress`/`heartbeat`; scan policy, scope and consent live only in `core`; flood-protection limits are applied again in `core`.
- Observations follow OTLP semantics: batches are idempotent by `(epoch, seq)`, partial success is not retried, 429/503 carry `Retry-After`; no write-ahead log on the sensor, because observations repeat themselves. A 30 s heartbeat feeds the sensor and SPAN state.
- On the appliance, port `8444` is published only as `127.0.0.1:8444` and is not opened to the LAN (`DEPLOYMENT.md` §7).

## 7. Security architecture

### 7.1 System invariants (`MODULE_CONTRACTS.md`)

| ID | Invariant | Enforcement in the container architecture |
|---|---|---|
| SYS-1 | External processes only through `core/exec`, binary + argv allowlist, no shell | Also applies to `vedette-host`: a fixed command list, type-checked parameters; lint forbids `os/exec` outside `core/exec` |
| SYS-2 | Input at the boundary is validated against a schema | Handlers are generated from OpenAPI; `vedette-host` re-validates parameters from the socket |
| SYS-3 | Every mutation is written to `core_audit` | Includes commands `core` sends to `vedette-host` (who, command, parameters, result) |
| SYS-4 | Secrets only through `core/secrets` (AES-256-GCM), never logged or exported | Key file 0600 outside the DB, mounted read-only into `core`; not part of the default backup |
| SYS-5 | A disabled module has no routes/jobs/ports, data kept | When every module using a container is off, the container does not start (honeypot, scan, greenbone) |
| SYS-6 | Feeds/logs/web/agents are untrusted | Fail-closed parsers, size/time limits, fuzzing |
| SYS-7 | Scans outside the LAN only within a verified scope; other requests out of the LAN only to a destination `PRIVACY.md` lists for its flow | `scan` egress is checked against the scope table; egress tests |
| SYS-8 | AI has no write tools | The only exception: `response` (§7.2) |

### 7.2 Exception: executing approved actions

`response` is off by default; turning it on needs an administrator + 2FA + typing a risk-acceptance sentence (audited). Every action passes through the gates, checked **on the server**:

| Gate | Rule |
|---|---|
| G-1 | Execution is on and the emergency stop is not triggered |
| G-2 | The action type is in the allowed list, and the write tool is enabled on an enabled connection |
| G-3 | The request shows the exact before/after change + the undo step |
| G-4 | The approver is a Vedette user with role ≥ operator and a linked channel identity; high risk needs 2 people |
| G-5 | Not expired (15–30 minutes), one approval for exactly one action |
| G-6 | Not over the hourly/per-rule limit; a shared circuit breaker |
| G-7 | Every step is written to the hash-chained audit |
| G-8 | The emergency stop turns execution off and cancels pending requests |

The exception does not extend to `vedette-host`: AI never calls `vedette-host`; only `core` code (the update path, network, backup that an admin clicks) calls it, through the fixed command list.

### 7.3 Trust boundaries

| Boundary | Other side | Main controls |
|---|---|---|
| TB-1 browser ↔ core | LAN users | TLS (own certificate or one self-signed at first start, `-tls-cert`/`-tls-key`; plain HTTP only on loopback), allowed Host list (421, `-hosts`), `__Host-vedette_session` cookie (Secure/HttpOnly/SameSite=Strict) + CSRF + `__Secure-vedette_device` device cookie, 2FA, RBAC, CSP without inline, rate limit |
| TB-2 core ↔ feed sources | Internet data | HTTPS, size/time limits, fail-closed parser, no connection to Vedette itself or to metadata addresses |
| TB-3 box ↔ LAN devices | devices that may be compromised | banners/syslog/agents are untrusted; read-only scans within scope |
| TB-4 harness ↔ AI provider | external service | only when configured; PII masking; internal profile; output by schema |
| TB-5 AI ↔ tools | a model that can be prompt-injected | labelled data blocks; read tools by allowlist; writes only through §7.2 |
| TB-6 chat/email channel ↔ core | approvals from outside | linked identity, signed one-time token, POST to confirm |
| TB-7 box ↔ registry/GitHub | supply chain | minisign for the index/manifest and cosign for images, **verified in `vedette-host` code** before pulling (embedded key, offline); pull references built from constants + digest; revocation, anti-downgrade; staged rollout |
| TB-8 core ↔ `vedette-host` | root process | tightly permissioned internal socket, fixed commands, type-checked parameters, one job at a time, audit; see `specs/host-api.md` |
| TB-9 sensor/honeypot/scan ↔ core | containers with an attack surface from the LAN (packets, scan responses, traps) | `sensor`/`scan`: mTLS with `core`'s own sensor CA, 7-day per-role leaf, serial checked on every request, per-role routes, strict decoding with caps, limits and confidence clamping in `core`, nmap XML parsed in `core`; non-root, no `UserNS`, only `NET_RAW`, no DB; the honeypot has no network port to `core`, only a one-way file, and cannot open a new connection out of its namespace; a compromised honeypot has no path to the DB |

### 7.4 Container isolation layer

| Layer | Applied |
|---|---|
| Privileges | No `--privileged`; `cap_drop ALL` + exactly the capabilities needed (table in `DEPLOYMENT.md` §2); `no-new-privileges`; read-only rootfs + tmpfs |
| User | No root in the container. `core` and `sensor`/`scan` run fixed uids from `host.conf` (`core_uid`, `sensor_uid`), not `UserNS=auto` (a child user namespace's capabilities do not cover the host's network namespace); `sensor`/`scan` receive `NET_RAW` through the ambient set (checked in the lab, fallback UID 0 + `NET_RAW`); other services use `UserNS=auto` |
| Network | Internal bridge by default; host/macvlan only for `sensor`, `scan`, `honeypot` where needed |
| Image | Pinned digest; cosign mandatory; only the minimal runtime; SBOM for every release; `govulncheck`, `trivy` in CI |
| Host | `vedette-host` is systemd-hardened; no SSH into containers |

### 7.5 Authentication, authorisation, API

- REST JSON `/api/v1`, OpenAPI 3.1 **spec-first**: the contract `api/openapi.json` is generated from the Zod schemas in `web/src/features/*/contract.ts` (the file name is fixed in `API_CONVENTIONS.md`). Go generates types/handlers (ogen, `core/api/oas`) and the route table with each operation's minimum role (`core/api/routes`); CI checks they match. There is no server push yet: the SPA polls while something runs (`API_CONVENTIONS.md` §10). Standard error `{"error": {"code","message"}}`.
- 3 roles: viewer / operator / admin; real permissions are always checked on the server (the GUI only hides buttons). Enabling response execution: admin + 2FA only.
- Passwords argon2id (minimum 12 characters); 2FA TOTP or email code; OIDC optional (`auth-oidc`); no general API tokens: the MCP server's tokens are read-only and scoped, and it listens on localhost.
- Secrets: `core/secrets` AES-256-GCM, the UI shows only the last 4 characters. Headers: strict CSP, no external CDN resources, only three login cookies (session, CSRF, device), no analytics.

## 8. AI harness

The box does **not** embed an external agent; Vedette's own harness wraps every call (`AI_ASSISTANT.md`):

| Component | Role |
|---|---|
| Profiles + task assignment | Several providers, one primary + one fallback profile per task, the rule "logs/devices go only to an internal profile" |
| Rules / Memory / Skills / RAG | Rules injected into every call; memory can be viewed/edited/deleted/disabled; product skills (listed in code, each can be switched off); FTS5 knowledge base (+ optional vectors) |
| Connections (MCP/SSH/HTTP) | Host/command allowlist per connection; each tool is read or write; writes only through §7.2 |
| Hooks | Block PII, block out-of-scope-for-security work, write tools need approval (lock always on); hooks the customer adds |
| Log | one entry per call with hashes of what was sent and received, hash chain, kept 365 days by default (at least 90), downloadable (S-AI-8, S-CORE-6) |
| Label | Every output is marked "AI-generated, needs human review", cannot be removed |

Besides what a person asks, the box asks the customer's AI by itself, only while the AI module and its automatic reading are on:
it identifies devices from what they say about themselves and software lines no standard data names, checks a stated line whose
first match found no CVE, and researches CVEs its data cannot decide. These background calls share a daily number of automatic
calls (`daily_reads`), with the identifications' pending calls kept aside before research takes its part (released in four parts
of the box's day). Each question is asked once per input, through a ledger kept in the database (`ai_asked`, ai INV-4c), so a
restart or a new pass asks nothing again. The AI's answer never decides alone: the box checks it against its own data first
([`architecture/device-identification.md`](architecture/device-identification.md)).

With a model assigned and **Let the AI read log lines** on (the default), the box also asks by itself to test that model, to watch the
logs, to check incidents and to learn how to read an unknown device. These runs are queued in `ai_log_run`, not in `ai_asked`, and are
limited by their own limits and by the monthly budget ([`AI_ASSISTANT.md`](AI_ASSISTANT.md) §2.2, §4).

Mitigation recommendations have two sources that are not mixed: the pack the maintainers confirm (shipped with the release) and the customer's own AI answer when there is no pack.

## 9. Response

```
trigger (trap touched, malicious connection, new finding, unknown device, log over threshold,
         new port on a public IP, schedule, manual run)
   ─► WHEN/IF/THEN (user rule) or an AI proposal (with guard rails)
   ─► safety envelope: never-touch list, deduplication, limits, circuit breaker, maintenance window
   ─► grouped approval request (channels: Slack, Telegram, email/Zalo via link, in-app)
   ─► execute through a connection (pull preferred: an internal URL blocklist with a token; push: API/SSH from a template)
   ─► re-check after the run · undo + TTL · hash-chained audit
```

Parameters controlled by an attacker (IPs, domains in logs) are type-checked and escaped for the transport (SYS-1). Every action needs approval; rule-based "pre-approved" is an option that is OFF by default. A new rule runs as a dry run first. Devices with no API/SSH: alert only.

## 10. Component licences

| Component | Licence | How it is used in the container architecture |
|---|---|---|
| Vedette code | Apache-2.0 | |
| nuclei, nuclei-templates | MIT | separate process in the `scan` container (pinned binary + template pack signed with the image) |
| ZAP | Apache-2.0 (the image also carries OpenJDK under GPL-2.0 with the Classpath Exception) | its own upstream one-shot container, pulled by digest on the box, unmodified, not embedded or redistributed |
| httpx, naabu, subfinder, dnsx | MIT | not used: the external-surface scanner (`modules/scan/surface`) is the Go standard library |
| Recog fingerprint data (Rapid7) | BSD-2 | embedded as data (`content/recog`, pinned by `make recog`) and read by our own loader (`core/recog`); no Recog library is linked |
| nmap | NPSL 0.95 | **separate process** in `scan`; installed from the OS package repository into the `scan` image that `vedette-host` builds on the box; the project does not distribute it |
| OpenCanary | BSD-3 | separate process in the `honeypot` image |
| Greenbone CE | GPL-2/AGPL-3 | its own upstream container group, pulled on the box from Greenbone's registry, unmodified, not embedded |
| Podman, Quadlet, cosign, netavark | Apache-2.0 | host tools, not redistributed in images |
| Zeek, Suricata | — | **not installed**; a customer's Suricata logs still arrive through syslog like any source, and IPS events in them become alerts of the `ids` module |
| Wazuh, osquery | GPL-2 / Apache-2.0+GPL-2 | not shipped; osquery reports to the box, Wazuh is read through its API |
| Feed data | per source | the box pulls directly; IOCs with restrictive licences are still pulled by the box |
| OpenCVE | BSL 1.1 | not used in the core |

A new dependency/feed → update `../THIRD_PARTY_NOTICES.md` in the same commit.

## 11. Target performance (targets, to be measured on a real box)

- A 4-core/8 GB box: 1,000 devices, 50k IOCs, 7 days of aggregated logs ≤ 2 GB of SQLite; UI < 300 ms p95 for the main pages.
- Passive sensor ≤ 5% of one core at 100 Mbps SPAN.
- Feed pulls ≤ 5 MB/hour thanks to ETag/If-Modified-Since.
- Per-container resource limits and the measurement method: `DEPLOYMENT.md` §2.6.
- Upgrade: roll back to the previous version in ≤ 5 minutes (proposal: measured by an effect test).

## 12. Settled design questions

- **Operating systems**: the appliance runs on Ubuntu 24.04, Ubuntu 26.04 and Debian 13, with chrony (`DEPLOYMENT.md` §4). The
  box's network may be set by netplan, ifupdown or NetworkManager; `vedette-host` changes it only through its own files, or through the
  card's own setup (the management card's ifupdown stanza or NetworkManager profile, and a recorded, reversible take-over of a SPAN
  card's ifupdown stanza) ([`architecture/box-network.md`](architecture/box-network.md)).
- **nmap**: not redistributed; `vedette-host` builds the `scan` image on the box from the signed base image, with nmap from the
  distribution's package repository.
- **Images**: `ghcr.io/knt048/vedette-<service>`, signed with a cosign key; the signature travels in the signed manifest and is
  verified offline in `vedette-host`'s code.
- **Sensor privileges**: `User=<sensor_uid>:<sensor_gid>`, no `UserNS`, `DropCapability=ALL` + `AddCapability=NET_RAW` (ambient).
- **Honeypot**: one container, one OpenCanary process in the `vedette-hp` namespace with every decoy; nft blocks new outbound
  connections from it.
- **Container-only "This box"**: the device exists without a package list (the interface says why); the customer runs the image update
  with the commands the Updates page shows.
- **Backup and the secret key**: a backup downloaded with a password carries the decryption key inside its encryption; one without a
  password never holds it (`DEPLOYMENT.md` §10).
