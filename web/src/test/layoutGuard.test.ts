// The layout guard: every page builds its tabs, list toolbars, count lines, row toggles and the way back from a detail page with
// the shared parts, so two tabs or two pages never draw the same thing two ways (docs/UI.md §3–§5):
//  - tabs: PageTabs (panels of one page) or UnderlineNav (links between pages); components/ui/tabs is private to PageTabs and no
//    page writes role="tab" / role="tablist" itself;
//  - the search above a list: DataTable's own, or ListToolbar (search first, then filters, then actions) when the page keeps it
//    above a server-paged list; no page places a ListSearch itself;
//  - the count line of a list: DataTable `summary` or ListSummary; a page that renders a DataTable does not write its own
//    role="status" line with a count next to it;
//  - a row or block that opens: ExpandToggle (a chevron pointing right when closed, down when open); no page pairs aria-expanded
//    with a chevron icon of its own;
//  - a row of a list of cards is a ListRow (DataTable `list`, or RowList outside a table): no <li> lays out a title on the left and
//    actions on the right by hand, and no DataTable `list` draws a row of its own;
//  - the name of a row's object, in a list or a table cell, is drawn by RowTitle (primary colour, medium, a link only by its hover
//    underline): no link carries a title's weight with a colour of its own;
//  - a detail page goes back with breadcrumbs (PageHeader `breadcrumbs`), not a "Back to …" arrow link;
//  - a page title is the short noun of the page's sidebar entry or settings menu entry ("Findings", "Devices", "Logs", "Updates"), never a
//    sentence or a count: those go in the header's `meta` line under it (see PAGE_TITLES);
//  - the "Sample data" label is the shell's (once, in the top bar), never a chip inside a page's header, `meta` or actions;
//  - a list with a search says how many rows it holds: every DataTable of the SUMMARY_LISTS files passes `summary` (its count line);
//  - the pages of an incident, an intrusion alert and a trap hit hold no form of their own: a note is asked in a dialog opened from
//    the header's actions, and their rows are ListRows, not an <li> with padding of its own (NO_INLINE_FORM);
//  - a tab panel does not open with a heading that repeats its tab's name ("Trap hits" in the Hits tab): its Section has no
//    `title`, only a `label` (the English texts of the feature's tab labels and Section titles are compared).
// A named exception is listed in ALLOWED with why it stays; an entry no longer used fails too, so the list only shrinks.
import { readdirSync, readFileSync } from 'node:fs'
import { join, relative, resolve } from 'node:path'
import { describe, expect, it } from 'vitest'

const SRC = resolve(process.cwd(), 'src') // vitest runs from web/
const ROOTS = ['features', 'components', 'app']

const files = ROOTS.flatMap((root) => (readdirSync(join(SRC, root), { recursive: true }) as string[])
  .filter((f) => /\.tsx$/.test(f) && !/\.test\.tsx$/.test(f))
  .map((f) => ({ file: relative(SRC, join(SRC, root, f)).split('\\').join('/'), text: readFileSync(join(SRC, root, f), 'utf8') })))

type Rule = { id: string; why: string; owners: string[]; hits: (text: string) => number }

const count = (text: string, re: RegExp) => [...text.matchAll(re)].length

/** The role="status" elements of a source whose opening tag or the two lines after it interpolate a count ({ count: … }). */
function countLines(text: string): number {
  const lines = text.split('\n')
  let n = 0
  lines.forEach((l, i) => {
    if (/role="status"/.test(l) && /\{\s*count:/.test(lines.slice(i, i + 3).join('\n'))) n++
  })
  return n
}

/** The index of the `>` that ends the opening tag starting at `at` (braces and strings inside it skipped). */
function openEnd(text: string, at: number): number {
  let depth = 0
  let quote = ''
  for (let i = at + 1; i < text.length; i++) {
    const c = text[i]
    if (quote) { if (c === quote && text[i - 1] !== '\\') quote = ''; continue }
    if (c === '{') depth++
    else if (c === '}') depth--
    else if (c === '"' || c === "'" || c === '`') quote = c
    else if (c === '>' && depth === 0) return i
  }
  return text.length
}

/** The value of a prop of an opening tag (not of a tag nested in its props): the text of `name="…"` or of the braces of `name={…}`. */
function prop(tag: string, name: string): string | undefined {
  let depth = 0
  for (let i = 0; i < tag.length; i++) {
    const c = tag[i]
    if (c === '{') depth++
    else if (c === '}') depth--
    else if (depth === 0 && /\s/.test(c!) && tag.startsWith(`${name}=`, i + 1)) {
      const from = i + name.length + 3
      if (tag[from - 1] === '"') return tag.slice(from, tag.indexOf('"', from))
      for (let j = from, d = 1; j < tag.length; j++) {
        if (tag[j] === '{') d++
        else if (tag[j] === '}' && --d === 0) return tag.slice(from, j)
      }
      return tag.slice(from)
    }
  }
  return undefined
}

/** A file's string constants (`const link = 'text-accent …'`), so a class list built from one reads as its words. */
function constants(text: string): Map<string, string> {
  return new Map([...text.matchAll(/^const (\w+) = '([^'\n]*)'/gm)].map((m) => [m[1]!, m[2]!]))
}

/** Links styled as a row's title by hand: a title's weight (medium or bolder) with the accent colour and a hover underline. The name
 *  of a row's object is RowTitle (or ListRow `title` / `to`); a link inside text is the accent link without a weight of its own. */
function handTitles(text: string): number {
  const consts = constants(text)
  let n = 0
  for (const m of text.matchAll(/<(?:Link|a)(?=[\s>])/g)) {
    const raw = prop(text.slice(m.index, openEnd(text, m.index) + 1), 'className')
    if (raw === undefined) continue
    const cls = raw.replace(/\$\{(\w+)\}|\b(\w+)\b/g, (w, a?: string, b?: string) => consts.get((a ?? b)!) ?? w)
    if (/\bfont-(?:medium|semibold|bold)\b/.test(cls) && /\btext-accent\b/.test(cls) && /\bhover:underline\b/.test(cls)) n++
  }
  return n
}

/** The components of the app that draw a ListRow (by name), so a DataTable `list={(x) => <DeviceRow …/>}` is read through them. */
const ROW_COMPONENTS = new Set(files.flatMap((f) => [...f.text.matchAll(/^(?:export )?function (\w+)\b[\s\S]*?^\}/gm)]
  .filter((m) => /<ListRow\b/.test(m[0])).map((m) => /function (\w+)/.exec(m[0])![1]!)))

/** DataTable lists of cards (`list={…}`) whose row is not a ListRow (directly, or a component of the app that draws one). */
function ownCardRows(text: string): number {
  let n = 0
  for (const m of text.matchAll(/<DataTable\b/g)) {
    const body = prop(text.slice(m.index, openEnd(text, m.index) + 1), 'list')
    if (body === undefined) continue
    // the element the render returns: `(x) => <Row …/>`, or its block's `return (<Row …/>)`
    const after = body.slice(body.indexOf('=>') + 2)
    const el = (/^\s*\{/.test(after) ? /\breturn\s*\(?\s*<(\w+)/.exec(after) : /^\s*\(?\s*<(\w+)/.exec(after))?.[1]
    if (!el || (el !== 'ListRow' && !ROW_COMPONENTS.has(el))) n++
  }
  return n
}

/** <li> rows laid out by hand: a title on the left and actions on the right (justify-between, or a grid with an `auto` column). */
const handRows = (t: string) => count(t, /<li\b[^>]*className="[^"]*(?:\bjustify-between\b|grid-cols-\[[^\]"]*_auto\])/g)

const RULES: Rule[] = [
  {
    id: 'sample-label', why: 'the "Sample data" label is drawn once by the shell, in its top bar: a page does not place it in its header, meta or actions',
    owners: ['app/Layout.tsx', 'components/common/SampleDataNote.tsx'], hits: (t) => count(t, /<SampleDataNote\b/g),
  },
  {
    id: 'private-tabs', why: 'tabs are PageTabs (panels) or UnderlineNav (links): components/ui/tabs is private to PageTabs',
    owners: ['components/common/PageFrame.tsx'], hits: (t) => count(t, /from '@\/components\/ui\/tabs'/g),
  },
  {
    id: 'hand-tabs', why: 'a tab row of its own (role="tab" / "tablist"): use PageTabs or UnderlineNav',
    owners: [], hits: (t) => count(t, /role=["'](?:tab|tablist)["']/g),
  },
  {
    id: 'list-search', why: 'a search placed by hand: DataTable draws it, or ListToolbar above a server-paged list',
    owners: ['components/common/ListParts.tsx', 'components/common/Pager.tsx', 'components/common/DataTable.tsx'], hits: (t) => count(t, /<ListSearch\b/g),
  },
  {
    id: 'count-line', why: 'a list\'s count line of its own next to a DataTable: pass it as DataTable `summary` (or ListSummary)',
    owners: ['components/common/ListParts.tsx', 'components/common/Pager.tsx', 'components/common/DataTable.tsx'],
    hits: (t) => (/<DataTable\b/.test(t) ? countLines(t) : 0),
  },
  {
    id: 'expand-toggle', why: 'a disclosure chevron of its own (aria-expanded with a Chevron icon): use ExpandToggle, or FixRow in a hairline list',
    owners: ['components/common/ListParts.tsx', 'components/common/ListTable.tsx'],
    hits: (t) => (/\bChevron(?:Down|Right|Up)\b/.test(t) ? count(t, /aria-expanded=/g) : 0),
  },
  {
    id: 'list-row', why: 'a row of a list of cards drawn by hand: a DataTable `list` row is a ListRow (or a component that draws one)',
    owners: ['components/common/DataTable.tsx'], hits: ownCardRows,
  },
  {
    id: 'hand-row', why: 'a list row laid out by hand (title left, actions right): a ListRow inside a RowList (or DataTable `list`)',
    owners: ['components/common/ListParts.tsx'], hits: handRows,
  },
  {
    id: 'row-title', why: 'a link styled as a row\'s title with a colour of its own: RowTitle (or ListRow `title` and `to`) draws every title',
    owners: ['components/common/ListParts.tsx'], hits: handTitles,
  },
  {
    id: 'back-link', why: 'a "Back to …" arrow link: a detail page names its parents with PageHeader breadcrumbs',
    owners: [], hits: (t) => count(t, /<ArrowLeft\b/g),
  },
]

/** Exceptions that stay, with the reason; each must still match exactly `hits` times. */
const ALLOWED: { rule: string; file: string; hits: number; why: string }[] = [
  { rule: 'expand-toggle', file: 'app/Sidebar.tsx', hits: 1, why: 'a navigation group of the shell: its header is the whole row, with the group name and its badge' },
  { rule: 'expand-toggle', file: 'components/ui/combobox.tsx', hits: 1, why: 'the combobox field: aria-expanded says its list is open (ARIA combobox), the chevron opens the list' },
  { rule: 'count-line', file: 'features/feeds/ParserEditor.tsx', hits: 1, why: 'the result of one parser test run (accepted and rejected chips), not the count of a list' },
  { rule: 'hand-row', file: 'features/feeds/HomeDashboard.tsx', hits: 1, why: 'the first-run checklist: each step leads with its done or to-do mark, a checklist, not a list of records' },
  { rule: 'hand-row', file: 'features/inventory/DeviceSources.tsx', hits: 1, why: 'the device\'s data sources: one fixed status row per source (state dot, switch, deep-link anchor), a status panel' },
  { rule: 'hand-row', file: 'features/core/AccountPage.tsx', hits: 2, why: 'the two ways to receive a two-step code, inside the Two-step settings row: a choice of methods, not a list of records' },
  { rule: 'hand-row', file: 'features/core/SetupPage.tsx', hits: 2, why: 'the other ways to start the first-run setup (sample data, restore a backup): a choice, not a list of records' },
  { rule: 'hand-row', file: 'features/scanning/SafetyTab.tsx', hits: 1, why: 'the fragile device types of the scan policy form: a checkbox per type with its regular-scans switch, saved together, not a list of records' },
  { rule: 'hand-row', file: 'features/core/NetworkSection.tsx', hits: 1, why: 'the box\'s earlier addresses inside the Box address form, each a sentence with Forget' },
  { rule: 'hand-row', file: 'features/logs/LogsPage.tsx', hits: 1, why: 'the unknown senders inside a warning notice, each a sentence with its one fix' },
  { rule: 'hand-row', file: 'features/response/NeverTouch.tsx', hits: 1, why: 'the rows of one settings form being edited, saved together' },
  { rule: 'hand-row', file: 'features/reports/SecurityReport.tsx', hits: 2, why: 'the printed report: its own A4 layout, read on paper' },
  { rule: 'hand-row', file: 'features/reports/ManagementPage.tsx', hits: 1, why: 'the decisions of the printed management page: its own A4 layout, read on paper' },
]

const LOCALES: Record<string, unknown> = Object.fromEntries(readdirSync(join(SRC, 'locales/en')).filter((f) => f.endsWith('.json'))
  .map((f) => [f.replace(/\.json$/, ''), JSON.parse(readFileSync(join(SRC, 'locales/en', f), 'utf8')) as unknown]))

/** The English text of an i18n key used in a file of namespace `ns` ("common:x.y" names its own); a plural key's other form. */
function english(ns: string, key: string): string | undefined {
  const [n, k] = key.includes(':') ? key.split(':', 2) as [string, string] : [ns, key]
  const at = (path: string) => path.split('.').reduce<unknown>((o, p) => (o && typeof o === 'object' ? (o as Record<string, unknown>)[p] : undefined), LOCALES[n])
  const v = at(k) ?? at(`${k}_other`)
  return typeof v === 'string' ? v : undefined
}
const words = (s: string) => s.toLowerCase().replace(/\(.*?\)|\{\{.*?\}\}/g, '').replace(/\s+/g, ' ').trim()
const nsOf = (text: string) => /useTranslation\('(\w+)'\)/.exec(text)?.[1] ?? 'common'
const featureOf = (file: string) => file.split('/').slice(0, 2).join('/')

/** Per feature: the tab labels of its PageTabs, in words. */
const tabLabels = new Map<string, Set<string>>()
for (const f of files) {
  for (const block of f.text.match(/<PageTabs[\s\S]*?\]\}\s*\/>/g) ?? []) {
    for (const m of block.matchAll(/label: t\('([^']+)'/g)) {
      const v = english(nsOf(f.text), m[1]!)
      if (v) tabLabels.set(featureOf(f.file), new Set([...(tabLabels.get(featureOf(f.file)) ?? []), words(v)]))
    }
  }
}

/** The Sections of a file whose title repeats a tab label of its feature (the same words, or ending in them). */
function tabHeadings(file: string, text: string): string[] {
  const labels = tabLabels.get(featureOf(file)) ?? new Set<string>()
  return [...text.matchAll(/<Section\b[^>]*?\btitle=\{t\('([^']+)'/g)].flatMap((m) => {
    const v = english(nsOf(text), m[1]!)
    const w = v ? words(v) : ''
    return w && [...labels].some((l) => w === l || w.endsWith(` ${l}`)) ? [m[1]!] : []
  })
}

const TAB_HEADING_ALLOWED: { file: string; key: string; why: string }[] = [
  { file: 'features/ai/ResearchPanel.tsx', key: 'cve.research.title', why: 'a panel of the CVE page, not the Research tab of Settings › AI' },
  { file: 'features/ai/AiSettings.tsx', key: 'profiles.title', why: 'the second of three blocks of the Profiles tab (where data goes, the AI profiles, task routing), each with its own heading' },
  { file: 'features/exposure/ExposurePage.tsx', key: 'settings.scanTitle', why: 'one of three blocks of the Settings tab, each with its own heading' },
  { file: 'features/honeypot/DevicePanel.tsx', key: 'device.title', why: 'a block of the device page, not of the trap page\'s Hits tab' },
  { file: 'features/reports/PdplTab.tsx', key: 'pdpl.report.title', why: 'one block of the assessment tab, not the Report tab' },
  { file: 'features/response/MetricsTab.tsx', key: 'ai.title', why: 'one of several blocks of the metrics tab, not the Requests tab' },
  { file: 'features/response/MetricsTab.tsx', key: 'metrics.rejectedTitle', why: 'one of several blocks of the metrics tab, not the Requests tab' },
]

/** The page behind each sidebar entry and settings menu entry: its source file and the translation key of its entry. The page's
 *  PageHeader title is that same key (`t('common:shell.findings')`, or `t('settings.users')` in core), so the heading is the word the
 *  person just clicked. A status line or a count goes in `meta`. A new nav or settings entry must be listed here (or in
 *  TITLE_EXEMPT) or the test below fails. */
const PAGE_TITLES: { entry: string; file: string; key: string }[] = [
  { entry: 'common:shell.findings', file: 'features/findings/FindingsPage.tsx', key: 'common:shell.findings' },
  { entry: 'core:settings.system', file: 'features/core/SystemSection.tsx', key: 'settings.system' },
  { entry: 'common:shell.devices', file: 'features/inventory/DevicesPage.tsx', key: 'common:shell.devices' },
  { entry: 'common:shell.exposure', file: 'features/exposure/ExposurePage.tsx', key: 'common:shell.exposure' },
  { entry: 'common:shell.logs', file: 'features/logs/LogsPage.tsx', key: 'common:shell.logs' },
  { entry: 'common:shell.assistant', file: 'features/ai/AssistantPage.tsx', key: 'common:shell.assistant' },
  { entry: 'common:shell.honeypot', file: 'features/honeypot/HoneypotPage.tsx', key: 'common:shell.honeypot' },
  { entry: 'common:shell.reports', file: 'features/reports/ReportsPage.tsx', key: 'common:shell.reports' },
  { entry: 'common:shell.incidents', file: 'features/notify/IncidentsPage.tsx', key: 'common:shell.incidents' },
  { entry: 'common:shell.detection', file: 'features/detection/DetectionPage.tsx', key: 'common:shell.detection' },
  { entry: 'common:shell.response', file: 'features/response/ResponsePage.tsx', key: 'common:shell.response' },
  { entry: 'common:shell.lookup', file: 'features/feeds/LookupPage.tsx', key: 'common:shell.lookup' },
  { entry: 'common:shell.scans', file: 'features/scanning/ScanningPage.tsx', key: 'common:shell.scans' },
  { entry: 'common:shell.siem', file: 'features/logs/SiemSettings.tsx', key: 'common:shell.siem' },
  { entry: 'common:shell.declared', file: 'features/inventory/DeclaredSoftwareSection.tsx', key: 'common:shell.declared' },
  { entry: 'common:shell.aiSettings', file: 'features/ai/AiSettings.tsx', key: 'common:shell.aiSettings' },
  { entry: 'common:shell.feedsSettings', file: 'features/feeds/FeedsSettings.tsx', key: 'common:shell.feedsSettings' },
  { entry: 'common:shell.diagnostics', file: 'features/findings/CoverageSection.tsx', key: 'common:shell.diagnostics' },
  { entry: 'common:shell.channels', file: 'features/notify/ChannelsSettings.tsx', key: 'common:shell.channels' },
  { entry: 'common:shell.responseSettings', file: 'features/response/ResponseSettings.tsx', key: 'common:shell.responseSettings' },
  { entry: 'core:settings.general', file: 'features/core/GeneralSection.tsx', key: 'settings.general' },
  { entry: 'core:settings.modules', file: 'features/core/ModulesSection.tsx', key: 'settings.modules' },
  { entry: 'core:settings.users', file: 'features/core/UsersSection.tsx', key: 'settings.users' },
  { entry: 'core:settings.connections', file: 'features/core/ConnectionsSection.tsx', key: 'settings.connections' },
  { entry: 'core:settings.log', file: 'features/core/SystemLogSection.tsx', key: 'settings.log' },
  { entry: 'core:settings.internet', file: 'features/core/InternetSection.tsx', key: 'settings.internet' },
  { entry: 'core:settings.updates', file: 'features/core/UpdatesSection.tsx', key: 'settings.updates' },
  { entry: 'core:settings.network', file: 'features/core/NetworkSection.tsx', key: 'settings.network' },
  { entry: 'core:settings.privacy', file: 'features/core/PrivacySection.tsx', key: 'settings.privacy' },
  { entry: 'core:settings.mcp', file: 'features/core/McpSection.tsx', key: 'settings.mcp' },
  { entry: 'core:settings.data', file: 'features/core/DataSection.tsx', key: 'settings.data' },
]

/** Entries whose page keeps a heading of its own, with why. */
const TITLE_EXEMPT: { entry: string; why: string }[] = [
  { entry: 'common:shell.home', why: 'the dashboard: its heading is the answer to "is anything I run being exploited?", not the word Home' },
]

/** Files whose every DataTable has a count line (`summary`): the lists a person searches and filters. */
const SUMMARY_LISTS = [
  'features/notify/IncidentsPage.tsx', 'features/notify/History.tsx',
  'features/reports/HistoryTab.tsx', 'features/exposure/BoxIpPanel.tsx', 'features/detection/DetectionPage.tsx',
  'features/scanning/RunsTab.tsx',
]

/** The detail pages that hold no inline form and draw no <li> row of their own. */
const NO_INLINE_FORM = ['features/notify/IncidentDetailPage.tsx', 'features/detection/AlertPage.tsx', 'features/detection/DetectionPage.tsx', 'features/honeypot/HitPage.tsx']

/** DataTables of a source without a `summary` prop. */
const noSummary = (source: string) => {
  const text = source.replace(/<DataTable<[\w<>, |]+?>(?=\s)/g, '<DataTable') // a typed table: <DataTable<Row> …>
  return [...text.matchAll(/<DataTable\b/g)].filter((m) => prop(text.slice(m.index, openEnd(text, m.index) + 1), 'summary') === undefined).length
}

describe('layout guard: tabs, list toolbars, count lines, rows, row titles, row toggles and breadcrumbs come from the shared parts', () => {
  it('reads the app sources', () => {
    expect(files.length).toBeGreaterThan(200)
  })

  for (const rule of RULES) {
    it(`${rule.id}: ${rule.why}`, () => {
      const found = files
        .filter((f) => !rule.owners.includes(f.file))
        .map((f) => ({ file: f.file, hits: rule.hits(f.text) }))
        .filter((f) => f.hits > 0)
      const allowed = ALLOWED.filter((a) => a.rule === rule.id)
      const bad = found.filter((f) => !allowed.some((a) => a.file === f.file && a.hits === f.hits)).map((f) => `${f.file} (${f.hits})`)
      expect(bad, `${rule.why}:\n${bad.join('\n')}`).toEqual([])
      const stale = allowed.filter((a) => !found.some((f) => f.file === a.file && f.hits === a.hits)).map((a) => `${a.file} (${a.hits})`)
      expect(stale, `ALLOWED entries that no longer match (remove them or fix the count):\n${stale.join('\n')}`).toEqual([])
    })
  }

  // The management lists (Trap IPs, tokens, ready-made decoys, the AI rules, memory, skills, hooks, knowledge, users) draw every row with
  // ListRow: no <li> of their own, and the users list is a DataTable `list`, not a table of control columns.
  const ROW_LISTS = (f: { file: string }) => f.file.startsWith('features/honeypot/') || f.file.startsWith('features/ai/harness/') || f.file === 'features/core/UsersSection.tsx'
  it('row-lists: honeypot, AI settings and users rows are ListRows, not <li> or table rows of their own', () => {
    const own = files.filter(ROW_LISTS).filter((f) => /<li\b[^>]*className=/.test(f.text)).map((f) => f.file)
    expect(own, 'a row of these lists is a ListRow in a RowList (or DataTable `list`)').toEqual([])
    const users = files.find((f) => f.file === 'features/core/UsersSection.tsx')!
    expect(users.text).toMatch(/<DataTable\b[\s\S]*?\blist=\{/)
    expect(users.text).not.toMatch(/mobileRow=/)
    // a list with a search has its add action in the toolbar (DataTable `actions`), not a loose button above it
    for (const file of ['features/honeypot/TrapIps.tsx', 'features/honeypot/Tokens.tsx', 'features/core/UsersSection.tsx']) {
      expect(files.find((f) => f.file === file)!.text, file).toMatch(/<DataTable\b[\s\S]*?\bactions=\{/)
    }
    // the text of a row's actions is a word, not an icon alone
    for (const f of files.filter((x) => x.file === 'features/honeypot/TrapIps.tsx' || x.file === 'features/honeypot/Tokens.tsx')) {
      expect(f.text, f.file).not.toMatch(/<(?:Pencil|Trash2) \/>/)
    }
  })

  // The line of help or state under a control is FieldHint (text-meta, muted, wrapping): no <p> of its own with those classes.
  it('field-hint: hints on General and the Exposure address settings are FieldHint', () => {
    for (const file of ['features/core/GeneralSection.tsx', 'features/exposure/BoxIpPanel.tsx']) {
      const text = files.find((f) => f.file === file)!.text
      expect(text, file).toMatch(/<FieldHint\b/)
      expect(text.match(/<p\b[^>]*className="[^"]*\btext-meta (?:text-muted|text-warn)\b/g) ?? [], `${file}: a hint drawn by hand`).toEqual([])
    }
  })

  it('tab-heading: a tab panel does not open with a heading that repeats the tab name (Section `label`, not `title`)', () => {
    const found = files.flatMap((f) => tabHeadings(f.file, f.text).map((key) => ({ file: f.file, key })))
    const bad = found.filter((x) => !TAB_HEADING_ALLOWED.some((a) => a.file === x.file && a.key === x.key)).map((x) => `${x.file} ${x.key}`)
    expect(bad).toEqual([])
    const stale = TAB_HEADING_ALLOWED.filter((a) => !found.some((x) => x.file === a.file && x.key === a.key)).map((a) => `${a.file} ${a.key}`)
    expect(stale).toEqual([])
    expect(tabLabels.get('features/honeypot')?.has('hits')).toBe(true)
    expect(tabHeadings('features/honeypot/X.tsx', `useTranslation('honeypot')\n<Section id="x" title={t('hits.title')}>`)).toEqual(['hits.title'])
  })

  it('page-title: a page header carries its sidebar or settings entry name, not a sentence or a count', () => {
    // Every entry of the shell is listed.
    const entries = files.flatMap((f) => [...f.text.matchAll(/\blabel: '((?:common:shell|core:settings)\.\w+)'/g)].map((m) => m[1]!))
    const unlisted = [...new Set(entries)].filter((e) => !PAGE_TITLES.some((p) => p.entry === e) && !TITLE_EXEMPT.some((x) => x.entry === e))
    expect(unlisted, `nav or settings entries with no page in PAGE_TITLES (add the page, or an exemption with why):\n${unlisted.join('\n')}`).toEqual([])
    const gone = [...PAGE_TITLES.map((p) => p.entry), ...TITLE_EXEMPT.map((x) => x.entry)].filter((e) => !entries.includes(e))
    expect(gone, `listed entries that no longer exist:\n${gone.join('\n')}`).toEqual([])
    // Each listed page titles itself with that key, and no header of its file computes a title from data.
    const bad = PAGE_TITLES.flatMap((p) => {
      const text = files.find((f) => f.file === p.file)?.text
      if (text === undefined) return [`${p.file}: no such file`]
      const out: string[] = []
      if (!new RegExp(`<PageHeader\\s+title=\\{t\\('${p.key}'\\)\\}`).test(text)) out.push(`${p.file}: no PageHeader title={t('${p.key}')}`)
      for (const m of text.matchAll(/<PageHeader\s+title=\{(?!t\(')([^}]{0,40})/g)) out.push(`${p.file}: PageHeader title computed from data (${m[1]}): put the status in meta`)
      return out
    })
    expect(bad).toEqual([])
    // The names themselves are short nouns: a status sentence in a locale entry would pass the checks above.
    for (const p of PAGE_TITLES) {
      const [ns, k] = p.entry.split(':') as [string, string]
      const v = english(ns, k) ?? ''
      expect(v.split(' ').length, `${p.entry} reads as a sentence: "${v}"`).toBeLessThanOrEqual(5)
      expect(v, `${p.entry} carries a count or punctuation: "${v}"`).not.toMatch(/[.:,{}\d]/)
    }
  })

  it('summary: every list of the searchable lists has its count line', () => {
    for (const file of SUMMARY_LISTS) {
      const text = files.find((f) => f.file === file)?.text
      expect(text, `${file}: no such file`).toBeDefined()
      expect(/<DataTable\b/.test(text!), `${file} has no DataTable`).toBe(true)
      expect(noSummary(text!), `${file}: a DataTable with no \`summary\` (its count line)`).toBe(0)
    }
    expect(noSummary(`<DataTable caption="x" data={d} />`)).toBe(1)
    expect(noSummary(`<DataTable<Row> caption="x" data={d} />`)).toBe(1)
    expect(noSummary(`<DataTable caption="x" summary={t('n', { count: 1 })} data={d} />`)).toBe(0)
  })

  it('no-inline-form: an incident, an alert and a hit page ask a note in a dialog, and list their rows with ListRow', () => {
    for (const file of NO_INLINE_FORM) {
      const text = files.find((f) => f.file === file)?.text
      expect(text, `${file}: no such file`).toBeDefined()
      // a Textarea is only inside a dialog
      if (/<Textarea\b/.test(text!)) expect(/<DialogContent\b/.test(text!), `${file}: a note field outside a dialog`).toBe(true)
      expect(count(text!, /<li\b[^>]*className="[^"]*\bpx-4\b/g), `${file}: a row with its own <li> padding: use ListRow in a RowList`).toBe(0)
    }
  })

  it('the rules find what they are written for', () => {
    const byId = Object.fromEntries(RULES.map((r) => [r.id, r]))
    expect(byId['private-tabs']!.hits(`import { Tabs } from '@/components/ui/tabs'`)).toBe(1)
    expect(byId['hand-tabs']!.hits('<div role="tablist"><button role="tab" /></div>')).toBe(2)
    expect(byId['list-search']!.hits('<ListSearch value={q} onChange={setQ} label="x" />')).toBe(1)
    expect(byId['count-line']!.hits(`<p role="status">{t('x', { count: n })}</p>\n<DataTable caption="x" />`)).toBe(1)
    expect(byId['count-line']!.hits(`<p role="status">{t('saved')}</p>\n<DataTable caption="x" />`)).toBe(0)
    expect(byId['expand-toggle']!.hits(`<Button aria-expanded={open}><ChevronDown /></Button>`)).toBe(1)
    expect(byId['back-link']!.hits(`<Link to="/x"><ArrowLeft />Back</Link>`)).toBe(1)
    expect(byId['list-row']!.hits(`<DataTable caption="x" list={(r) => <div className="grid">{r.name}</div>} />`)).toBe(1)
    expect(byId['list-row']!.hits(`<DataTable caption="x" list={(r) => <ListRow title={r.name} />} />`)).toBe(0)
    expect(byId['list-row']!.hits(`<DataTable caption="x" mobileRow={(r) => <Addresses list={r.ips} />} />`)).toBe(0)
    expect(byId['list-row']!.hits(`<DataTable caption="x" list={(r) => { const on = r.on; return (<ListRow title={r.name} off={!on} />) }} />`)).toBe(0)
    expect(ROW_COMPONENTS.has('DeviceCardView')).toBe(true)
    expect(byId['hand-row']!.hits(`<li className="flex items-center justify-between gap-2"><span>{x}</span><Button /></li>`)).toBe(1)
    expect(byId['hand-row']!.hits(`<li className="grid gap-3 md:grid-cols-[1fr_auto]"><span>{x}</span><Button /></li>`)).toBe(1)
    expect(byId['row-title']!.hits(`<Link to="/x" className="font-medium text-accent underline-offset-4 hover:underline">{x}</Link>`)).toBe(1)
    expect(byId['row-title']!.hits(`const link = 'font-medium text-accent hover:underline'\n<Link to="/x" className={\`\${link} truncate\`}>{x}</Link>`)).toBe(1)
    expect(byId['row-title']!.hits(`const link = 'text-accent hover:underline'\n<Link to="/x" className={cn('font-medium', link)}>{x}</Link>`)).toBe(1)
    expect(byId['row-title']!.hits(`<Link to="/x" className="text-accent underline-offset-4 hover:underline">{x}</Link>`)).toBe(0)
  })
})
