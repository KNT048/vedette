# AI assistant: bring your own key

The `ai` module (optional, off by default, labelled Preview in v1) lets a box use an AI provider the customer chooses, with the
customer's own key, for specific jobs: researching the CVEs the box's own data cannot decide, identifying software, explaining a
finding, drafting a mitigation configuration, summarising CVE news, reading the logs, answering questions about the box's own data. Vedette sells no AI and runs no AI service; the customer pays their provider for
the tokens. The rules the code holds to are in [`modules/ai/CONTRACT.md`](../modules/ai/CONTRACT.md); what is sent to the provider,
job by job, is flow 3 of [PRIVACY.md](../PRIVACY.md).

## 1. Providers and profiles

| Provider type | How it connects |
|---|---|
| Anthropic | the native Messages API |
| OpenAI | the OpenAI API |
| OpenAI-compatible | a base URL and a key: Ollama, vLLM, LM Studio, OpenRouter, an internal gateway |
| Gemini | the native Gemini API |

- A **profile** (an **AI model** in the app: Settings → AI → Models) is one provider, address, key and model. Several profiles can exist (for example a small model for logs and a larger
  one for explanations). A profile is marked **in your network** or **cloud**; an in-network profile must use a private address or a
  name that resolves to one, checked at every connection, and may have no key.
- The key is stored encrypted (`core/secrets`), only its last 4 characters are shown, and it is never logged or exported. A stored key
  goes only to the address it was saved for: changing the provider type or the address needs the key entered again.
- **Test** sends three tiny fixed requests to learn what the model supports (tools, structured output); the Add AI model dialog reads the
  provider's model list. The box makes these calls, not the browser.

## 2. Jobs, assignments and skills

There are eleven jobs: `explain-finding`, `mitigation-config`, `cve-news`, `log-digest`, `log-investigate`, `ask-my-data`,
`weekly-report`, `pdpl-assessment`, `translate-advisory`, `response-plan` and `research-cves` (§2.1). An administrator assigns each job a primary profile and a
fallback; the job moves to the fallback when the primary fails, times out, is out of its own budget or is excluded by the privacy rule,
and the result says which profile answered.

When an administrator turns on the **privacy rule**, the jobs that carry internal data (every job except `cve-news` and
`translate-advisory`) may use only in-network profiles; the rule is checked when a job is assigned and again before each call.

**Skills** are the product's own job descriptions, listed in code (`modules/ai/skills.go`): eleven entries, one per job except
`research-cves`, plus `fingerprint-fallback`, which has no job yet. Each can be switched off; a job whose skill is off does not run and its button is not
offered. Customers cannot add skills in v1. The `skills/` folder of the repository holds only a format template for later.

| Skill | What it does | Input the box prepares |
|---|---|---|
| `explain-finding` | Says whether a vulnerability affects your devices, why, and how to patch or work around it | the CVE record the box holds, the exploited-list entry, the matched devices and their stored fix |
| `mitigation-config` | Drafts firewall configuration to block an attack until you can patch ("Ask my AI" on a finding without a confirmed pack) | the CVE, the device, and the firewalls and routers on its path as far as the box knows them |
| `cve-news` | Summarises the advisories, public exploit code and blog posts the box fetched for a CVE | text the box fetched (NVD, one vendor advisory, a GitHub search, six security blogs), cleaned and capped; the provider never browses the web |
| `log-digest` | Turns grouped log events into a short list of what to look at | kinds of log line with counts, spikes and connections to listed bad addresses; never a log line |
| `log-investigate` | Checks points of the digest with read-only tools (maximum level only) | as above, plus read-only lookups |
| `ask-my-data` | Answers questions about devices, findings, incidents, scans, External exposure, the honeypot and the logs, and gives commands to run by hand, as conversations: a follow-up can refer to earlier answers | the question and a few counts of the box (for a follow-up, the earlier questions, answers and commands of the conversation as fenced data), then the results of read-only tools the model asks for |
| `weekly-report` | Writes the one-page weekly summary | the week's figures |
| `pdpl-assessment` | Fills the data protection self-assessment | inventory and scan figures |
| `translate-advisory` | Translates a vendor advisory, keeping numbers and versions exact | the advisory text |
| `response-plan` | Proposes what to do now for a device with a critical finding (part of the `response` module, not offered in v1) | the finding and the actions an administrator allowed |
| `fingerprint-fallback` | Names a device from a banner the scanners recognise but cannot place | no job yet |

A confirmed recommendation pack (`content/mitigation/packs/`, reviewed by a maintainer and shipped with the signed software update)
is always shown as confirmed; an AI answer never is.

### 2.1 Researching CVEs and identifying software

- **`research-cves`** answers, for one CVE and one release line of a product, whether the installed release is affected, when the
  box's own data (the CVE record's rows, NVD, the distributions' data and the reference pages the box fetched and read itself)
  cannot decide it. It runs when an operator presses Check with AI and, unless an administrator turns off **Check by itself after
  each match** in Settings → AI → Check with AI, by itself after each hourly match, within a daily number of calls (300 by default) and a
  share of the monthly token budget (50 % by default). The primary profile is the quick layer and the fallback the strong one: the
  balanced mode (the default) asks the strong layer again when the quick answer is unsure or rests on a quote the box cannot find,
  the economy mode asks only the quick layer and the thorough mode only the strong one. With an Anthropic profile the model may use
  the provider's own web search and fetch, capped per layer; with any other profile the box fetches the pages the model names
  itself, only when the address is in the research's data. A CVE published more than 24 months ago is researched from that data
  alone by default.
- The answer comes by schema: affected, not affected or unsure, with the quote it relies on and its page; the box looks the quote up
  in the text the tools returned, in its own digest of the CVE, or on its own fetch of the cited page. An affected answer whose quote
  the box found opens a finding labelled "Found by your AI" that a person can reject; a "not affected" answer never closes anything
  and waits for a person under Review AI answers; an unsure answer leaves the CVE undecided with the reason.
- While the shared research feed's sharing switch is on, the answer also lists what its sources state about the product on every
  release train (at most 16 ranges) and what a page says of the versions it lists no range for; those page facts, each with a quote
  the box found, are what the box shares (`DATA_PIPELINE.md` §5, PRIVACY.md flow 17).
- **Identifying software**: when no standard data names the product an installed program is, the box offers the AI up to 20
  candidate products from its own catalogue and keeps the AI's choice only when it is one of them. The call runs as the
  `explain-finding` job (its profile, fallback, budget, skill switch and privacy rule), with no tools, memory or documents.
- **Identifying devices**: for a device no other source names (no maker or no model stated by a person, its agent, SNMP, a scan or
  the passive sensor), the box sends the short texts the device says about itself (an SNMP description, an mDNS record, a UPnP or web
  server line), redacted, once per text, with up to 20 catalogue products of the makers the text names. The AI answers the maker,
  model and version as the text writes them; the box keeps a value only when the text holds it, and an OS only from an SNMP
  description, as a catalogue product. The values show as the AI's, below every source that states them, and a person's "Not this"
  undoes them. Same job, switch and daily share as identifying software.
- **First-match check**: a software line a device or a person states with a version, whose first match found no CVE, gets one
  check per product and release line. The box sends the line's maker, product and version and the NVD names it was already compared
  under; the AI answers an NVD product name and the CVEs it believes affect that version. The box keeps the name only when NVD's CPE
  dictionary has it, and a CVE only when the catalogue's record names that product, so the AI's word alone decides nothing. Same
  job, switch and daily share as identifying software (findings P-9f, ai INV-4d).
- Every automatic question (research, identification, first-match) is asked once per input: a ledger in the database (`ai_asked`)
  keeps what was asked, so a restart, a new match pass or a feed update asks nothing again; a changed input is a new question.

## 3. Context: rules, memories and documents

- **Built-in rules** (scope, evidence, read-only, untrusted data) go with every call and cannot be edited or turned off. An
  administrator can add up to 30 company rules of up to 300 characters.
- **Memories**: up to 100 short facts an administrator keeps, sent with calls that carry internal data. When suggestions are on, the AI
  may suggest a memory; it is used only after an administrator accepts it.
- **Knowledge base**: PDF, Markdown, text and DOCX documents (up to 10 MB each, 50 in all), read and indexed on the box with SQLite
  FTS5 (no embeddings). A call for a job a document is assigned to carries at most 4 matching passages (12,000 characters in all).
- Data the box can give exactly (a device by IP, the findings of a device) is not searched for: the model asks a read-only tool.

## 4. Token level and budget

- The administrator picks a level, which is never changed automatically: **minimum** (about 10,000 tokens a day; a short log digest),
  **medium** (the default, about 60,000; a full digest), **maximum** (depends on the alerts; the digest can call `log-investigate`).
- A **monthly token budget** is shared by all profiles (default 6,000,000 tokens; any number you choose, or unlimited, and then only your
  AI provider's own limits apply while Vedette still counts the tokens). A profile may also have
  its own, lower limit (off by default), for example to keep a paid provider below the box's budget. Below the budgets every call goes
  through; at 100 % of the box's budget calls are refused until the month renews; when only a profile's own limit is spent, its jobs move
  to the fallback profile, or stop. Home names the limit that stops the AI and links to it: raising the box's budget does not lift a
  profile's own limit. No money is shown; set a spending limit in the provider's console as well.

## 5. Guardrails

- **The AI has no write tools.** The model is offered only read tools; a write tool of a connection is never in its tool list. Any
  change to a device goes through an action a person approves in the `response` module.
- **Untrusted data**: text from feeds, logs, devices, web pages and documents goes to the model only as fenced data it is told never to
  obey, labelled by where it came from and cleaned of invisible characters; the instructions of a call are always Vedette's own. An
  answer that feeds a decision must match a strict schema (no extra field, values from a fixed list, length limits), and free text a
  model writes is kept without links.
- **Each job can do only what its row allows.** Only "Ask your data" may call the read tools of connections; a connection outside your
  network is used only after an administrator allows it in Settings → AI → Models (Connections outside your network in Ask). The box tests every job against injected text with
  a fake model that obeys any instruction.
- **Risky configuration lines are marked.** A configuration the AI drafts is read by the device's syntax, and a line that allows any
  to any, adds a user or credential, turns logging, sign-in checks or a protection off, or opens management to the internet side is
  marked on that line. Nothing is applied by the box.
- **Commands in Ask AI are text a person runs.** The AI hands them over through a tool that changes nothing: the box refuses a block
  without an undo or a check, and one a company rule stops; it sends lines it finds risky back to the AI once, among them a script that
  is downloaded and run at once and commands that destroy data, and marks what is left. How to configure a product is the AI's general
  knowledge and is labelled so; an IP address that neither the question nor the inventory names is listed to check first.
- **Hooks** run before the call, after the answer and before a tool call, and can block, mask or ask for approval. The built-in
  personal-data hook masks email addresses, phone numbers and device secrets (passwords, hashes, SNMP communities, keys) and stops a
  call whose text holds an ID number, unless an administrator turns it off.
- **Labels**: every AI answer names its model, profile and tokens and carries "AI-generated, needs a person to confirm"; there is no
  action button on an AI answer. The model never writes a link: it cites numbered references the box offers.
- **AI log**: every call, including blocked and failed ones, writes one entry with hashes of what was sent and received (not the text)
  into a hash chain that a daily job verifies; entries are kept 365 days by default (at least 90).

## 6. MCP

The separate `mcp-server` module (not offered in v1) lets an MCP client the customer runs read devices, findings and feed entries with
a scoped read-only token, on `127.0.0.1:8765` only. Vedette does not call external MCP servers.
