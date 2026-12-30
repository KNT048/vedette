# Vedette: product description

Document version: 2026-12-30, Vedette 1.3.0 (what 1.0 set out to cover: [ROADMAP.md](ROADMAP.md))

## 1. In one sentence

Free, open-source software that tells a business **within 1 hour** if a device/software it uses is on the list of flaws **being exploited by attackers for real**, shows what it **has** and **where it is exposed**, and hands over a ready **way to fix it**, without getting in the way of the network.

## 2. The problem (measurable)

| Fact | Source |
|---|---|
| Exploiting a vulnerability is the number 1 intrusion vector (31%), ahead of credentials for the first time | Verizon DBIR 2026 |
| Only 26% of the flaws in CISA KEV are fully patched; median 43 days | DBIR 2026 |
| 29% of exploitation happens before/on the day a CVE is published; 36% targets a CVE more than 1 year old | VulnCheck 2026 |
| The most targeted class: network edge devices (firewall/VPN/NAS), then CMS | VulnCheck 2026, DBIR 2025 |
| Companies of 100-250 people stop only 34% of ransomware attacks before encryption | Sophos 2026 |
| Time from intrusion to hand-over to a ransomware group: 22 seconds | Mandiant M-Trends 2026 |
| VN: 52.3% of organisations suffered damage; 47.7% have no security staff; >50% have no central anti-malware | NCA 2025 (5,300 organisations) |
| VN: the Personal Data Protection Law 91/2025 (1/1/2026) fines up to 5% of revenue; Decrees 330/2026 and 363/2026 have specific fine schedules | thuvienphapluat, PwC |

In short: edge devices cannot run an EDR, they are exploited faster than they are patched, and an SMB has nobody to read the warnings. The gap: **"what is being exploited" × "do I have it" × "what to do now"**. No free product connects all three.

## 3. Audience

| Persona | Situation | What they need | What they **do not** do |
|---|---|---|---|
| **P1: SMB owner/manager with no IT** (10-100 people) | Has 1 home/SMB firewall, 1 Synology/QNAP NAS, a few old servers, a WordPress site. IT is an outside person or a staff member who does it on the side | To know "is there danger, who to call, what to tell them", in plain language, through a chat app they already use | Does not read dashboards, configure scans, or understand CVEs |
| **P2: one-person IT** (100-500 people) | Manages everything: network, servers, users. Has FortiGate/MikroTik/pfSense, AD, a few web apps, maybe Wazuh/Zabbix | A short list of "what to do this morning", copy-paste configuration, evidence to ask for budget | Has no time to read English advisories, does not write IPS rules |
| **P3: deployment team / MSP** (postponed: multiple sites not supported yet) | Manages 10-200 customers | One place to see many customers, to know which customer is hit by a new KEV, mitigation packs to send to customers, a monthly report | Does not want to sign in to each box |
| **P4: enterprise SOC/IT** (500+ people, with a SOC or an outsourced SOC) | Already has a commercial SIEM/EDR/VM | A cheap extra signal "KEV × inventory", an internal honeypot, API/MCP to pull into the SIEM, SSO/RBAC | Does not replace the SIEM; does not accept an inline box |

Build priority: P2 → P1 → P3 → P4. P2 is the person who will **install and keep** the product; P1 is the person who will **pay for deployment**; P3/P4 are expansion.

## 4. Promises (allowed in marketing; each line traces to a story)

**Know early**
- 24/7 monitoring of the sources of flaws being exploited for real (CISA KEV, VulnCheck KEV with your own free key, the CVE Program, EPSS, the exploitation claims of Microsoft, Cisco, Fortinet, Google and Android, public exploit indexes), the exploited list checked every hour. (S-FEED-1)
- A "hot this week" board: which vendors and devices are hit the most. (S-FEED-2)
- Email, Telegram, Slack, Zalo or webhook alerts, only for devices you have: at once for what is exploited in the wild and for attacks the box sees, the rest in an optional daily summary. (S-ALERT-1)

**Know what you have**
- Automatic network inventory: devices, vendor, model, OS, version, open services, with nothing installed on employee machines; a printer's firmware version read once a day with the one question every computer asks it before printing (IPP), by default (an admin can turn it off per printer). (S-INV-1)
- Lists what is exposed to the Internet: domains, subdomains, IPs, ports, admin interfaces. (S-EXP-1)
- Reports a new unknown device when it appears. (S-INV-3)

**Know where you are exposed**
- Vulnerability scans for declared assets (only an IP/domain is needed) or ones the box finds itself; **whenever a new exploited flaw appears, it rescans by itself**. (S-SCAN-1, S-SCAN-2)
- Reports "has the flaw" only when it can be confirmed; clearly separates "confirmed" from "suspected by version". A vendor's package that no catalogue names but whose own metadata points at the vendor is labelled as such; once you confirm the product for that device, the vendor's own data can also clear it. (S-SCAN-3)
- Safe scanning: a speed limit, no dangerous tests, inside an allowed time window. (S-SCAN-4)
- A report for each scan of your outside, on its run page and, if you want it, by email. (S-EXP-1)

**Know what to do**
- For every matching flaw: the right-version patch guidance and a temporary fix; for a growing list of exploited CVEs, a **confirmed recommendation pack** with vendor-specific configuration steps; for the rest, a draft from your own AI, labelled as such. (S-MIT-1)
- Signs to tell whether that flaw has already been exploited on your machine. (S-MIT-3)

**Know when someone gets in**
- An internal honeypot that pretends to be a file/RDP/SSH/SQL server: touching it raises an alert at once, with almost no false alarms. (S-HP-1)
- Receives logs from your existing firewall/servers, compares them with the previous 7 days to point out what is new, and matches them against malicious IP/domain lists updated every hour. (S-LOG-1, S-LOG-2)
- Reads from those logs who signed in, from where, and what was changed; makes what one person did one incident and, when needed, asks whether it was you. For a device it has no reader for, your AI can propose how to read its lines, and nothing is used before an administrator agrees. (S-LOG-1, S-ALERT-3)

**Your own AI assistant**
- Plug in the AI API key you choose (Anthropic, OpenAI, Gemini, or an internal model through Ollama/vLLM). The key stays on your box and goes only to your provider. (S-AI-1)
- Explains what a flaw means for exactly your devices, drafts a mitigation configuration, summarises news and public exploits. (S-AI-2, S-AI-3)
- When the data on the box cannot decide whether your version is affected, one click reads the vendor's advisory and asks your AI only for what is left; a "not affected" answer waits for a person to confirm it. (S-MIT-1)
- When a device's first check finds no CVE for the firmware or software it states, your AI is asked once per product and version (shared by every identical device) which NVD name the product goes by and which CVEs it knows of; Vedette keeps the name only if NVD's product dictionary has it and lets its normal check decide every CVE, so the AI never opens a finding by itself. (S-MIT-1, S-INV-1)
- Answers questions about your own devices and findings in conversations, with read-only tools. (S-AI-5)
- Watches your logs for what fixed rules cannot see: reads what is new, says when something needs you, checks what the evidence of an incident is and answers questions from the lines, within its share of the monthly token budget you set. It never acts, closes, lowers or silences anything, and never says that something is fine. Log lines go to the model you chose: switch it off, or keep them on a model inside your network. (S-AI-4)
- A one-page weekly report; a safety assessment report under the Personal Data Protection Law. (S-REP-1, S-REP-2)

**Model**
- Open source, free forever (Apache-2.0). Install it yourself or hire someone to deploy/operate it.
- Your data stays where you are: inventory and logs stay on the box unless you turn on a flow that sends them (an AI model you add is one: it reads log lines while you let it), and an AI key goes only to the AI provider you chose. The box sends no anonymous signal or usage data to the Vedette project; apart from plain downloads of the project's signed data files from GitHub releases (the daily CVE pack among them), the only things that reach the project's servers are the update check (the running version, in the request to GitHub releases) and the shared research (facts about products the customer's AI researched, which public product a program's name stands for, and, sealed so that only the project's daily run can read them, the names of programs the box cannot place and of known products whose version it cannot compare; never the devices or installed versions), which goes to the project's relay built into Vedette (or another relay an administrator sets; with neither, nothing is sent), is shown with its address under Settings → Privacy and can be turned off; every outbound connection is listed in `PRIVACY.md` and can be turned off in Settings → Privacy. (S-CORE-4)
- Any amd64 or arm64 machine running Ubuntu 24.04, Ubuntu 26.04 or Debian 13, with 4 GB of memory (8 GB recommended). It is not in the network path: it listens to a mirror port and never blocks traffic, and it can be taken out at any time. From the install until it is uninstalled, Vedette manages the machine's network, but installing and updating change nothing in it: it records the network files and says when they change, changes the management address from Box network (with a confirmation window) where its own network file sets the card (address changes for the other setups, such as a person's netplan file, ifupdown or NetworkManager, come in later versions), sets up the SPAN card you choose and puts its settings back if something removes them (Box network > Stop managing undoes that), and an uninstall gives back every network file it changed. The SPAN card is silent once the system has started (on Ubuntu 26.04 the boot stage before that sends about 6 DHCP frames that no file under /etc can stop; taking the card over from an active NetworkManager profile sends one frame at that moment, then none).

## 5. What we do not do (said plainly to customers)

- Does not replace the firewall, **does not block traffic by itself** (the inline IPS/WAF idea was dropped on 2026-11-06).
- Not an antivirus/EDR; does not back up your data (it backs up only its own).
- No actions taken by the AI on its own: the AI is an adviser, a person clicks. What it notices in the logs can open an incident and ask you; only a person answers or closes it.
- Does not sell a feed, does not sell AI, does not charge for the software.
- Does not defend against Zalo/email phishing (the market already has that).

## 6. Deployment forms

Vedette ships in one form: **one box = server + sensor**, on SQLite, with local users in three roles (viewer, operator, administrator) and
two-step sign-in, installed as an appliance (`install.sh`, with the system helper `vedette-host`) on Ubuntu 24.04, Ubuntu 26.04 or
Debian 13. Running the containers alone (`docs/INSTALL-CONTAINER.md`) is no longer supported or tested. Every feature comes from **one** codebase with modules
switched on or off, no separate editions.

For larger customers: separate sensors per site or VLAN (the sensor link already uses its own mutual-TLS protocol,
`ARCHITECTURE.md` §6). Single sign-on (`auth-oidc`), the MCP server for a SIEM and response actions exist in the code but are not
offered in the interface. Several sites or customers in one place (P3) are not supported.

## 7. Real differences (against the competitor survey)

1. Connects the LAN inventory with the 7-day hot board, so it alerts only on what you have. Nobody has done that for free.
2. Copy-paste mitigation packs by firewall vendor. Nobody has them, commercial products included.
3. BYOK AI that reads your logs within a token budget, and a data protection report. No OSS has this yet.
4. Rescans on a KEV event (not on a schedule).
5. Honeypot + syslog + inventory in the same box.

Do not say: "the first exploitation feed", "the first AI EASM".

## 8. Name

**Vedette** (chosen 2026-11-06). Checked: there is no security product/repo with the same name. Avoid: Exploit Shield, KEV Watch, PatchWatch, the word "Shield" (CyRadar Internet Shield in VN). Tagline: *Know early. Know exactly. Know what to do.*
