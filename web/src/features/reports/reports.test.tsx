import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { describe, expect, it, vi } from 'vitest'
import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { http, HttpResponse } from 'msw'
import { renderApp, expectNoA11yViolations } from '@/test/render'
import { server } from '@/test/server'
import { assetsStore, aiRunsStore, auditStore, modulesStore, sessionStore } from '@/mocks/stores'
import { asSentBefore } from './document'
import { regimeOf } from './pdpl'
import type { ReportDefinition, ReportDocument } from './types'

const enabled = (el: HTMLElement) => waitFor(() => expect(el).toBeEnabled())
const api = (path: string, init?: RequestInit) => fetch(`${location.origin}/api/v1${path}`, { headers: { 'Content-Type': 'application/json' }, ...init })
const DIACRITICS = /[àáảãạăắằẳẵặâấầẩẫậèéẻẽẹêếềểễệìíỉĩịòóỏõọôốồổỗộơớờởỡợùúủũụưứừửữựỳýỷỹỵđ]/i
const report = () => screen.findByRole('article', { name: 'Security report' })
/** The document as a release before the management page made it: its sections are Summary, Still open and New, as in History. */
async function before() {
  sessionStore.set({ userId: 'u-admin' })
  const doc = asSentBefore(await (await api('/reports/document')).json() as ReportDocument)
  server.use(http.get('*/api/v1/reports/document', () => HttpResponse.json(doc)))
  return doc
}
async function define(change: (d: ReportDefinition) => ReportDefinition) {
  sessionStore.set({ userId: 'u-admin' })
  const d = await (await api('/reports/definition')).json() as ReportDefinition
  const next = change(d)
  expect((await api('/reports/definition', { method: 'PUT', body: JSON.stringify({ name: next.name, options: next.options, recipients: next.recipients }) })).status).toBe(200)
}

describe('reports: the security report (S-REP-1)', () => {
  it('the management page opens the report: the verdict, the figures, the decisions with their reasons, what is unexplained; then the work plan and the evidence', async () => {
    renderApp('/reports')
    const doc = await report()
    expect(within(doc).getAllByRole('heading', { level: 2 }).map((h) => h.textContent)).toEqual(['Action needed: 4 devices run software that attackers are known to exploit', 'Work plan', 'Closed this period', 'External exposure', 'Detections', 'Coverage'])
    const index = screen.getByRole('navigation', { name: 'Report sections' })
    expect(within(index).getAllByRole('link').map((a) => a.textContent)).toEqual(['For management', 'Work plan', 'Closed this period', 'External exposure', 'Detections', 'Coverage'])
    const kpi = within(doc).getByLabelText('Key figures')
    expect(within(kpi).getByText('Devices at risk now').nextElementSibling).toHaveTextContent(/^3\s*of 8$/) // the laptop nobody added is said apart
    expect(kpi).toHaveTextContent('4 flaws with known attacks, and 1 device not added or public address')
    const ask = within(doc).getByRole('region', { name: 'Decisions needed from you' })
    expect(within(ask).getAllByRole('listitem')).toHaveLength(2)
    expect(ask).toHaveTextContent('Approve a maintenance window for Fortinet FortiOS (edge-firewall) and QNAP Photo Station (nas-files-01).They carry 2 flaws with known attacks, 1 used in ransomware attacks.')
    expect(within(doc).getByRole('region', { name: 'Still unexplained' })).toHaveTextContent(/Exploit attempt for CVE-2021-41773 against web-01.*Nobody has closed this alert\./)
    const plan = within(doc).getByRole('table', { name: 'Work plan' })
    expect(within(plan).getByRole('link', { name: 'Update Apache HTTP Server 2.4.49 → 2.4.51' })).toHaveAttribute('href', '/findings/f-101')
    expect(within(doc).getByRole('table', { name: 'Serious alerts' })).toHaveTextContent('A device touched the SSH trap')
    expect(within(doc).queryByText('Open now')).toBeNull() // the total is not the headline
    await expectNoA11yViolations()
  })

  it('a flaw a measure blocks stays in the report, under the work plan and beside the headline; what has no room is counted', async () => {
    sessionStore.set({ userId: 'u-admin' })
    const d = await (await api('/reports/document')).json() as ReportDocument
    const doc = { ...d, open: { ...d.open!, mitigated: [d.open!.groups[0]!.items[0]!] }, brief: { ...d.brief!, mitigated: 1, unexplained_more: 2, decisions_more: 1 } }
    server.use(http.get('*/api/v1/reports/document', () => HttpResponse.json(doc)))
    renderApp('/reports')
    const r = await report()
    expect(within(within(r).getByRole('region', { name: 'Work plan' })).getByTestId('report-mitigated')).toBeInTheDocument()
    expect(within(r).getByText(/1 more flaw with known attacks is blocked by a measure, not fixed\./)).toBeInTheDocument()
    expect(within(r).getByText('2 more events are open under Incidents.')).toBeInTheDocument()
    expect(within(r).getByText('1 more device or product to replace is in the work plan.')).toBeInTheDocument()
  })

  it('the lead never says the updates cover it when the plan leaves flaws they are not known to fix', async () => {
    sessionStore.set({ userId: 'u-admin' })
    const d = await (await api('/reports/document')).json() as ReportDocument
    const doc = { ...d, brief: { ...d.brief!, plan_steps: 14, plan_computers: 6, steps: [35, 21, 9].map((left) => ({ ...d.brief!.steps[0]!, left })) } }
    server.use(http.get('*/api/v1/reports/document', () => HttpResponse.json(doc)))
    renderApp('/reports')
    expect(within(await report()).getByText(/^14 updates, 6 of them on PCs, fix 26 of the 35 flaws with known attacks\./)).toBeInTheDocument()
  })

  it('Management page: what is chosen is all that shows and prints, with nothing to edit', async () => {
    renderApp('/reports')
    await report()
    await userEvent.click(screen.getByRole('button', { name: 'Management page' }))
    const doc = await report()
    expect(within(doc).getAllByRole('heading', { level: 2 })).toHaveLength(1)
    expect(within(doc).queryByRole('button')).toBeNull()
    expect(screen.queryByRole('navigation', { name: 'Report sections' })).toBeNull()
  })

  it('an operator leaves a decision out, puts it back and writes a note; a viewer can do neither', async () => {
    const { unmount } = renderApp('/reports', { role: 'operator' })
    let ask = within(await report()).getByRole('region', { name: 'Decisions needed from you' })
    await userEvent.click(await within(ask).findByRole('button', { name: /^Leave out: Agree that company PCs/ }))
    const back = await screen.findByRole('button', { name: /^Put back: Agree that company PCs/ })
    ask = within(await report()).getByRole('region', { name: 'Decisions needed from you' })
    expect(ask.querySelectorAll('ol > li')).toHaveLength(1)
    expect(within(await report()).getByText(/1 decision is needed from you\./)).toBeInTheDocument()
    await userEvent.click(back)
    await waitFor(() => expect(screen.queryByRole('button', { name: /^Put back/ })).toBeNull())
    await userEvent.click(screen.getByRole('button', { name: 'Add a note' }))
    const dlg = await screen.findByRole('dialog', { name: 'Note to management' })
    await userEvent.type(within(dlg).getByLabelText('Note'), 'The switch is ordered.')
    await userEvent.click(within(dlg).getByRole('button', { name: 'Save' }))
    expect(await within(await report()).findByText('The switch is ordered.')).toBeInTheDocument()
    expect(auditStore.get().some((a) => a.action === 'report.draft')).toBe(true)
    unmount()
    renderApp('/reports', { role: 'viewer' })
    await report()
    expect(screen.queryByRole('button', { name: /^Leave out|note$/ })).toBeNull()
    expect((await api('/reports/draft', { method: 'PUT', body: JSON.stringify({ note: '', hidden: [] }) })).status).toBe(403)
  })

  it('Settings: a recipient gets the management page alone; Send now says who gets what; turning the page off sends everyone the full report', async () => {
    renderApp('/reports?tab=settings', { role: 'admin' })
    const gets = await screen.findByRole('combobox', { name: 'What director@acme.example gets' })
    await enabled(gets)
    await userEvent.selectOptions(gets, 'Management page')
    await userEvent.click(screen.getByRole('button', { name: 'Save' }))
    await waitFor(async () => expect((await (await api('/reports/definition')).json() as ReportDefinition).brief_recipients).toEqual(['director@acme.example']))
    await userEvent.click(screen.getByRole('tab', { name: 'Report' }))
    const send = await screen.findByRole('button', { name: 'Send now' })
    await enabled(send)
    await userEvent.click(send)
    const dlg = await screen.findByRole('dialog', { name: 'Send the report now?' })
    expect(within(dlg).getAllByRole('listitem').map((x) => x.textContent)).toEqual(['director@acme.example · Management page', 'it@acme.example · Full report'])
    await userEvent.click(within(dlg).getByRole('button', { name: 'Cancel' }))
    await userEvent.click(screen.getByRole('tab', { name: 'Settings' }))
    await userEvent.click(await screen.findByRole('checkbox', { name: 'Management page' }))
    expect(screen.getByRole('combobox', { name: 'What director@acme.example gets' })).toHaveValue('full')
  })

  it('a report sent before the management page: seven sections in order with an index of names; handled findings grouped by what happened, saying who and how; English only; no a11y violations', async () => {
    await before()
    renderApp('/reports')
    expect(await screen.findByText('Not sent automatically')).toBeInTheDocument() // the header: when the report goes out
    const doc = await report()
    const sections = ['Summary', 'Closed this period', 'Still open', 'New this period', 'External exposure', 'Detections', 'Coverage']
    expect(within(doc).getAllByRole('heading', { level: 2 }).map((h) => h.textContent).filter((x) => x !== 'Security report')).toEqual(sections)
    const index = screen.getByRole('navigation', { name: 'Report sections' })
    expect(within(index).getAllByRole('link').map((a) => a.getAttribute('href'))).toEqual(['#sr-summary', '#sr-handled', '#sr-open', '#sr-new', '#sr-exposure', '#sr-detections', '#sr-coverage'])
    expect(within(index).getByRole('link', { name: 'Still open' })).toHaveTextContent(/^Still open$/) // names only: each section says its count
    const handled = within(doc).getByRole('region', { name: 'Closed this period' })
    // the two WinRAR findings moved by one update on one device are one line, with both CVEs
    const winrar = within(handled).getByText(/^By Vedette: version moved 6\.24 → 7\.23/).closest('tr') as HTMLElement
    expect(winrar).toHaveTextContent('CVE-2023-38831, CVE-2023-40477')
    expect(within(winrar).getAllByRole('cell')[1]).toHaveTextContent('2')
    expect(within(handled).getByText(/^By Vedette: Notepad\+\+ was removed/)).toBeInTheDocument()
    expect(within(handled).getByRole('list', { name: 'Closed, by outcome' })).toHaveTextContent(/4 patched \(.*updated.*\)/)
    expect(within(handled).queryByText(/Not relevant/)).toBeNull() // left out by default
    expect(within(doc).getAllByText('Not added').length).toBeGreaterThan(0) // the laptop nobody added, included by default
    expect(document.body.textContent).not.toMatch(DIACRITICS)
    await expectNoA11yViolations()
  })

  it('the summary: each figure once, the statuses, and the three things to do first with their CVE and severity once', async () => {
    await before()
    renderApp('/reports')
    const doc = await report()
    const kpi = within(doc).getByLabelText('Key figures')
    expect(within(kpi).getByText('Open now').nextElementSibling).toHaveTextContent('8')
    expect(within(kpi).getByText('1 more than at the start')).toBeInTheDocument()
    expect(within(kpi).getByText('Median days to fix').nextElementSibling).toHaveTextContent('3 days') // patched and mitigated: 2, 3, 3, 6, 9
    expect(within(doc).queryByText(/findings are open\./)).toBeNull() // no sentence that repeats the figures
    const first = within(doc).getByRole('heading', { name: 'Do these first' }).nextElementSibling as HTMLElement
    const rows = within(first).getAllByRole('button')
    expect(rows).toHaveLength(3)
    expect(rows[0]).toHaveTextContent(/Update Apache HTTP Server to 2\.4\.51.*CVE-2021-41773/)
    expect(within(rows[0]!).getAllByText('High')).toHaveLength(1) // the severity once, on the fix
    // New is one line (its findings are marked New under Still open, not listed twice)
    const fresh = within(doc).getByRole('region', { name: 'New this period' })
    expect(within(fresh).queryAllByRole('button')).toHaveLength(0)
    expect(fresh).toHaveTextContent(/4 still open: marked New under Still open\.\s*3 already closed in this period: see Closed\./)
    // Still open lists fixes; a fix opens onto its CVEs, and a CVE row opens its finding
    const open = within(doc).getByRole('region', { name: 'Still open' })
    expect(within(open).getAllByText('New').length).toBeGreaterThan(0)
    await userEvent.click(within(open).getByRole('button', { name: /Update Apache HTTP Server/ }))
    await userEvent.click(await within(open).findByText('CVE-2021-41773'))
    await waitFor(() => expect(screen.queryByRole('article', { name: 'Security report' })).toBeNull()) // the finding's page opened
  })

  it('do these first is Home\'s step; when it is not known to fix the CVE it comes first for, the row and a note say what that CVE needs, and a release on another line says so', async () => {
    const doc0 = await before()
    const step = { key: 'juniper junos os|update|23.2r2-s7.7', kind: 'update' as const, product: 'Juniper Junos OS', version: '23.2R2-S7.7', ref: null, url: null }
    const first = [{ ...doc0.summary!.first[0]!, cve: 'CVE-2020-1631', product: 'Juniper Junos OS', fix: step, version: '15.1R7.9', line_change: true,
      cause_fix: { ...step, key: 'juniper junos os|update|15.1r7-s11', version: '15.1R7-S11' } }, ...doc0.summary!.first.slice(1)]
    server.use(http.get('*/api/v1/reports/document', () => HttpResponse.json({ ...doc0, summary: { ...doc0.summary!, first } })))
    renderApp('/reports')
    const doc = await report()
    const block = within(doc).getByRole('heading', { name: 'Do these first' }).nextElementSibling as HTMLElement
    const rows = within(block).getAllByRole('button')
    expect(rows[0]).toHaveTextContent(/Update Juniper Junos OS to 23\.2R2-S7\.7.*CVE-2020-1631 · Fixed in 15\.1R7-S11/)
    expect(rows[1]).not.toHaveTextContent(/Fixed in/)
    const notes = within(doc).getByRole('list', { name: 'Notes on the fixes to do first' })
    expect(within(notes).getAllByRole('listitem')).toHaveLength(1)
    expect(notes).toHaveTextContent('1. It is not known to fix CVE-2020-1631, the CVE it is ranked by: it is fixed in 15.1R7-S11. 23.2R2-S7.7 is on another release line than 15.1R7.9: check that this device can run it.')
  })

  it('still open: one row per device step; the CVEs the step is not known to fix are tagged with what they need and said once on the row', async () => {
    const doc0 = await before()
    const tpl = doc0.open!.groups[0]!.items[0]!
    const step = { key: 'juniper junos os|update|23.2r2-s7.7', kind: 'update' as const, product: 'Juniper Junos OS', version: '23.2R2-S7.7', ref: null, url: null }
    const train = { ...step, key: 'juniper junos os|update|15.1r7-s11', version: '15.1R7-S11' }
    const sw = { id: 'a-sw', name: 'EX4200-48T', added: true }
    const item = (id: string, cve: string, rest?: typeof train) => ({ ...tpl, finding_id: id, cve, device: sw, product: 'Juniper Junos OS', version: '15.1R7.9', status: 'exploited' as const, fix: step, ...(rest ? { rest_fix: rest } : {}) })
    const items = [item('f-a', 'CVE-2023-36845'), item('f-b', 'CVE-2020-1631', train), item('f-c', 'CVE-2024-0001')]
    const open = { grouping: 'device' as const, total: 3, more: 0, groups: [{ key: sw.id, label: sw.name, status: 'exploited' as const, items, total: 3 }] }
    server.use(http.get('*/api/v1/reports/document', () => HttpResponse.json({ ...doc0, open })))
    renderApp('/reports')
    const region = within(await report()).getByRole('region', { name: 'Still open' })
    const rows = within(region).getAllByRole('button')
    expect(rows).toHaveLength(1) // one step, not one per release
    expect(rows[0]).toHaveTextContent(/Update Juniper Junos OS.*23\.2R2-S7\.7/)
    expect(rows[0]).toHaveTextContent(/clears 2 of 3.*15\.1R7-S11/) // what the one CVE it does not fix needs, said once
    await userEvent.click(rows[0]!)
    expect(await within(region).findByText('CVE-2020-1631')).toBeInTheDocument()
    expect(within(region).getByText('CVE-2023-36845')).toBeInTheDocument() // every open CVE stays visible
    expect(within(region).getByText('CVE-2024-0001')).toBeInTheDocument()
  })

  it('a box that began keeping findings in the period says so instead of "N more than at the start"', async () => {
    const doc0 = await before()
    const doc = { ...doc0, summary: { ...doc0.summary!, open_before: 0, kept_since: '2026-12-16T04:29:59.000Z' } }
    server.use(http.get('*/api/v1/reports/document', () => HttpResponse.json(doc)))
    renderApp('/reports')
    const kpi = within(await report()).getByLabelText('Key figures')
    expect(within(kpi).getByText(/^Vedette began keeping findings on \d{1,2} Dec 2026, so everything it found in this period is new$/)).toBeInTheDocument()
    expect(within(kpi).queryByText(/more than at the start/)).toBeNull()
  })

  it("coverage says how many added devices Vedette can't check yet", async () => {
    renderApp('/reports')
    const cov = within(await report()).getByRole('region', { name: 'Coverage' })
    expect(within(cov).getByText("2 can't be checked yet: add their versions.")).toBeInTheDocument()
  })

  it('coverage: a feed no device needs says so, after the others, and is never read as out of date or never updated', async () => {
    await before()
    renderApp('/reports')
    const cov = within(await report()).getByRole('region', { name: 'Coverage' })
    const feeds = within(cov).getByText('Vulnerability data').nextElementSibling as HTMLElement
    const rows = within(feeds).getAllByRole('listitem')
    expect(rows.map((r) => r.firstElementChild?.textContent)).toEqual(['CISA KEV', 'NVD', 'Red Hat security data'])
    expect(rows[2]).toHaveTextContent('Not needed: no device runs it')
    expect(rows[2]).not.toHaveTextContent(/Never updated|Out of date/)
    expect(rows[1]).toHaveTextContent('Out of date: last update')
  })

  it('a long period: each list shows its ten largest groups and says how many more, with thousands separators', async () => {
    const doc0 = await before()
    const tpl = doc0.open!.groups[0]!.items[0]!
    const many = Array.from({ length: 1500 }, (_, i) => ({ ...tpl, finding_id: `f-many-${i}`, cve: `CVE-2026-${10000 + i}`, fix: { ...tpl.fix, key: `fix-${i % 40}`, product: `Product ${i % 40}` } }))
    const handledTpl = doc0.handled!.devices[0]!.items[0]!
    const removed = Array.from({ length: 421 }, (_, i) => ({ ...handledTpl, finding_id: `h-many-${i}`, cve: `CVE-2025-${20000 + i}`, product: 'Mozilla Thunderbird', handled: { ...handledTpl.handled, via: 'software_removed' as const, resolution: 'patched' as const, by: 'system', from_version: null, to_version: null } }))
    const doc = { ...doc0, summary: { ...doc0.summary!, open_now: 1500, open_before: 300, new: 1621, handled: 421 },
      open: { grouping: 'device' as const, total: 1500, more: 0, groups: [{ key: 'd', label: 'd', status: tpl.status, items: many, total: 1500 }] },
      handled: { ...doc0.handled!, totals: [{ resolution: 'patched' as const, via: 'software_removed' as const, n: 421 }], devices: [{ device: doc0.handled!.devices[0]!.device, items: removed }], more: 0 } }
    server.use(http.get('*/api/v1/reports/document', () => HttpResponse.json(doc)))
    renderApp('/reports')
    const report1 = await report()
    expect(within(within(report1).getByLabelText('Key figures')).getByText('Open now').nextElementSibling).toHaveTextContent('1,500')
    const open = within(report1).getByRole('region', { name: 'Still open' })
    expect(within(open).getAllByRole('button', { expanded: false })).toHaveLength(10)
    expect(open).toHaveTextContent(/and 1,\d{3} more open findings, under 30 more fixes\./)
    const handled = within(report1).getByRole('region', { name: 'Closed this period' })
    expect(within(handled).getAllByRole('row')).toHaveLength(2) // the header and one line: 421 findings, one removal
    expect(handled).toHaveTextContent('421 patched (Vedette saw the software removed)')
  })

  it('external exposure: per target, ports opened and closed in the period, issues by engine, certificate expiry and proof', async () => {
    renderApp('/reports')
    const exp = within(await report()).getByRole('region', { name: 'External exposure' })
    expect(within(exp).getAllByText('example.com').length).toBeGreaterThan(0)
    expect(within(exp).getAllByText('Verified')).toHaveLength(4) // its own proof, or covered by its domain: one word
    expect(within(exp).getByText('Opened')).toBeInTheDocument()
    expect(within(exp).getByText('Closed')).toBeInTheDocument()
    expect(within(exp).getByText(/^Expires /)).toBeInTheDocument() // the certificate that ends in 12 days
    expect(within(exp).getByText('ZAP')).toBeInTheDocument()
    // a target not scanned yet claims no count of ports or issues
    const unscanned = within(exp).getByText('198.51.100.30').closest('.report-block') as HTMLElement
    expect(within(unscanned).getByText('Not scanned yet')).toBeInTheDocument()
    expect(within(unscanned).queryByText(/open port/i)).toBeNull()
    expect(within(unscanned).queryByText('No open issue')).toBeNull()
  })

  it('Handled says how many not-relevant closures it leaves out, so its count is not read as a smaller Findings › Handled', async () => {
    renderApp('/reports')
    const doc = await report()
    expect(within(doc).getByTestId('not-relevant-left-out')).toHaveTextContent(/^1 finding closed as not relevant in this period is left out \(Settings: Include not relevant\)\.$/)
  })

  it('the figures add up: open at the start + new - handled = open now, and new counts the New section, with or without not relevant', async () => {
    for (const nr of [false, true]) {
      await define((d) => ({ ...d, options: { ...d.options, include_not_relevant: nr } }))
      const d = await (await api('/reports/document')).json() as ReportDocument
      const s = d.summary!
      expect(s.open_before + s.new - s.handled, `not relevant ${nr}`).toBe(s.open_now)
      expect(d.new!.total).toBe(s.new)
      expect(d.handled!.totals.reduce((n, x) => n + x.n, 0)).toBe(s.handled)
      expect(d.new!.items.some((f) => f.status === 'patched')).toBe(true) // new in the period and already handled counts as new
      // each group counts its whole open list and new counts what is still open of all of it, never the rows listed
      expect(d.open!.groups.reduce((n, g) => n + (g.total ?? 0), 0)).toBe(d.open!.total)
      expect(d.new!.open).toBe(d.new!.items.filter((f) => !['patched', 'mitigated', 'accepted', 'not_relevant', 'false_positive'].includes(f.status)).length)
    }
  })

  it('Settings: saving the schedule in its dialog does not save the report settings being edited', async () => {
    const puts: string[] = []
    server.events.on('request:start', ({ request }) => { if (request.method === 'PUT') puts.push(new URL(request.url).pathname) })
    renderApp('/reports?tab=settings', { role: 'admin' })
    const title = await screen.findByLabelText('Report title')
    await enabled(title)
    await userEvent.type(title, ' draft')
    await userEvent.click(await screen.findByRole('button', { name: 'Change the schedule of the security report' }))
    const dlg = await screen.findByRole('dialog')
    await userEvent.click(within(dlg).getByRole('button', { name: 'Save' }))
    expect((await screen.findAllByText('Schedule of the security report saved.')).length).toBeGreaterThan(0)
    expect(puts.some((p) => p.endsWith('/schedules/reports.def:rd-1'))).toBe(true)
    expect(puts.some((p) => p.endsWith('/reports/definition'))).toBe(false)
    expect(screen.getByText('Unsaved changes')).toBeInTheDocument()
    expect(screen.queryByText('Report settings saved')).toBeNull()
    server.events.removeAllListeners()
  })

  it('Settings: while the schedule sends the report, the period follows it (each report covers the time since the one before)', async () => {
    renderApp('/reports?tab=settings', { role: 'admin' })
    const period = await screen.findByLabelText('Period')
    await enabled(period)
    await userEvent.selectOptions(period, 'Last 30 days')
    await userEvent.click(await screen.findByRole('button', { name: 'Change the schedule of the security report' }))
    const dlg = await screen.findByRole('dialog')
    const on = within(dlg).getByRole('switch', { name: 'Run on a schedule' })
    if (on.getAttribute('aria-checked') !== 'true') await userEvent.click(on)
    await userEvent.selectOptions(within(dlg).getByLabelText('Repeat'), 'Every month')
    await userEvent.click(within(dlg).getByRole('button', { name: 'Save' }))
    await waitFor(() => expect(screen.getByLabelText('Period')).toBeDisabled())
    expect(screen.getByLabelText('Period')).toHaveValue('calendar_month')
    expect(screen.getByText('Follows the schedule: each report covers the time since the one before it.')).toBeInTheDocument()
  })

  it('Settings: sections, not relevant and charts change the next report; the saved settings stay', async () => {
    const first = renderApp('/reports?tab=settings', { role: 'admin' })
    const save = await screen.findByRole('button', { name: 'Save' })
    expect(save).toBeDisabled() // nothing changed yet
    await userEvent.click(await screen.findByRole('checkbox', { name: 'External exposure' }))
    await userEvent.click(screen.getByRole('switch', { name: 'Include findings closed as not relevant' }))
    await userEvent.click(screen.getByRole('switch', { name: 'Include charts' }))
    expect(screen.getByText('Unsaved changes')).toBeInTheDocument()
    await userEvent.click(save)
    expect((await screen.findAllByText('Report settings saved')).length).toBeGreaterThan(0)
    first.unmount()

    renderApp('/reports')
    const doc = await report()
    expect(within(doc).queryByRole('region', { name: 'External exposure' })).toBeNull()
    expect(within(doc).queryByRole('img', { name: /^Open findings by status/ })).toBeNull() // no charts
    expect(within(within(doc).getByRole('region', { name: 'Closed this period' })).getByText(/^By Vedette: the match was corrected/)).toBeInTheDocument()
    expect(within(doc).getByText(/Includes findings closed as not relevant\./)).toBeInTheDocument()
  })

  it('Settings: an email is checked on Add, a typed but un-added one blocks Save, and at least one section stays on', async () => {
    renderApp('/reports?tab=settings', { role: 'admin' })
    const email = await screen.findByLabelText('Add a recipient')
    await enabled(email)
    await userEvent.type(email, 'not-an-email')
    await userEvent.click(screen.getByRole('button', { name: 'Add' }))
    expect(screen.getByText('Enter an email address like name@company.com.')).toBeInTheDocument()
    await userEvent.clear(email)
    await userEvent.type(email, 'Boss@Example.com{Enter}')
    expect(within(screen.getByRole('list', { name: 'Recipient list' })).getByText('boss@example.com')).toBeInTheDocument()
    await userEvent.type(email, 'boss@example.com')
    await userEvent.click(screen.getByRole('button', { name: 'Add' }))
    expect(screen.getByText('This address is already on the list.')).toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: 'Save' }))
    expect(screen.getByText('Click Add to put this address on the list, or clear the field.')).toBeInTheDocument()
    await userEvent.clear(email)
    for (const s of ['Management page', 'Closed this period', 'Work plan', 'What changed in the total', 'External exposure', 'Detections', 'Coverage']) await userEvent.click(screen.getByRole('checkbox', { name: s }))
    await userEvent.click(screen.getByRole('button', { name: 'Save' }))
    expect(screen.getByRole('alert')).toHaveTextContent('Turn on at least one section.')
  })

  it('Settings: the schedule is the shared editor (weekly or monthly), and a viewer cannot change anything', async () => {
    renderApp('/reports?tab=settings', { role: 'viewer' })
    expect(await screen.findByText('Only an admin changes the report settings.')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Save' })).toBeDisabled()
    expect(screen.getByRole('switch', { name: 'Include charts' })).toBeDisabled()
    expect(await screen.findByRole('button', { name: /Change the schedule of the security report/i })).toBeDisabled()
  })

  it('Send now: the confirmation lists recipients; after sending, History and the audit log gain an entry', async () => {
    renderApp('/reports')
    const btn = await screen.findByRole('button', { name: 'Send now' })
    await enabled(btn)
    await userEvent.click(btn)
    const dlg = await screen.findByRole('dialog', { name: 'Send the report now?' })
    expect(within(dlg).getByText('director@acme.example')).toBeInTheDocument()
    await userEvent.click(within(dlg).getByRole('button', { name: 'Send' }))
    expect((await screen.findAllByText('Report sent. It is kept in History.')).length).toBeGreaterThan(0)
    expect(auditStore.get().some((a) => a.action === 'report.send')).toBe(true)
    await userEvent.click(screen.getByRole('tab', { name: 'History' }))
    const table = await screen.findByRole('table', { name: 'Reports sent' })
    await waitFor(() => expect(within(table).getAllByRole('row')).toHaveLength(4))
    expect(within(table).getByText(/^Sent by /)).toBeInTheDocument()
  })

  it('Send now that the mail server refused: the dialog stays open on the reason, never "Report sent"', async () => {
    server.use(http.post('*/api/v1/reports/send', () => HttpResponse.json({ id: 'rh-x', definition_id: 'r1', title: 'Security report', sent_at: '2026-12-10T03:00:00Z',
      period: { from: '2026-12-01T00:00:00Z', to: '2026-12-08T00:00:00Z' }, trigger: 'manual', recipients: ['director@acme.example'], status: 'failed',
      error: 'The mail server refused the sign-in (535 authentication failed).', sent_by: 'admin@acme.example' })))
    renderApp('/reports')
    const btn = await screen.findByRole('button', { name: 'Send now' })
    await enabled(btn)
    await userEvent.click(btn)
    const dlg = await screen.findByRole('dialog', { name: 'Send the report now?' })
    const sentBefore = screen.queryAllByText('Report sent. It is kept in History.').length // a toast of an earlier test may linger
    await userEvent.click(within(dlg).getByRole('button', { name: 'Send' }))
    expect(await within(dlg).findByRole('alert')).toHaveTextContent('Not sent: The mail server refused the sign-in (535 authentication failed). The attempt is kept in History.')
    await waitFor(() => expect(within(dlg).getByRole('button', { name: 'Send again' })).toHaveFocus())
    expect(screen.queryAllByText('Report sent. It is kept in History.')).toHaveLength(sentBefore)
  })

  it('no recipients: no Send now, one line says where to add them', async () => {
    await define((d) => ({ ...d, recipients: [] }))
    renderApp('/reports')
    expect(await screen.findByText('Not sent automatically')).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Set up sending' })).toHaveAttribute('href', '/reports?tab=settings#rep-recipients')
    expect(screen.queryByRole('button', { name: 'Send now' })).toBeNull()
  })

  it('viewer: can read and print, cannot send; the server refuses too', async () => {
    renderApp('/reports', { role: 'viewer' })
    await report()
    const send = await screen.findByRole('button', { name: 'Send now' })
    await waitFor(() => expect(send).toBeDisabled())
    expect(send).toHaveAttribute('title', 'Requires Operator role')
    expect(screen.getByRole('button', { name: 'Print / Save PDF' })).toBeEnabled()
    expect((await api('/reports/send', { method: 'POST' })).status).toBe(403)
  })

  it('History: the sent reports, a failed one says why; each opens exactly as sent, even after the settings changed, and prints', async () => {
    const print = vi.spyOn(window, 'print').mockImplementation(() => {})
    await define((d) => ({ ...d, options: { ...d.options, period: 'last_30_days' } }))
    renderApp('/reports?tab=history')
    const table = await screen.findByRole('table', { name: 'Reports sent' })
    expect(within(table).getAllByRole('row')).toHaveLength(3)
    expect(within(table).getByText('Not delivered')).toBeInTheDocument()
    expect(within(table).getByText(/The email channel has no valid SMTP settings/)).toBeInTheDocument()
    await userEvent.click(within(table).getAllByRole('link', { name: /^Open the report sent / })[0]!)
    const doc = await report()
    expect(within(doc).getByText(/^Last 7 days · /)).toBeInTheDocument() // as sent, not today's 30 days
    // the page says what it is and to whom it went, and makes no claim about what the e-mail held: the mail is the report's sections
    // (cut when long), or only the digest when the document cannot be read, with a link only when the box has a web address
    expect(screen.getByText(/^The report as it stood when it was sent to director@acme\.example, it@acme\.example\.$/)).toBeInTheDocument()
    expect(screen.queryByText(/e-mail carried/)).toBeNull()
    const back = screen.getAllByRole('link', { name: 'Reports' }).filter((a) => !a.closest('nav[aria-label="Main navigation"]')) // the page's own link, not the menu
    expect(back).toHaveLength(1)
    expect(back[0]).toHaveAttribute('href', '/reports')
    expect(screen.queryByText('nav.reports')).toBeNull()
    expect(doc.closest('.print-report')).not.toBeNull()
    await userEvent.click(screen.getByRole('button', { name: 'Print / Save PDF' }))
    expect(print).toHaveBeenCalledTimes(1)
    await expectNoA11yViolations()
    print.mockRestore()
  })

  it('History: a period that ends at midnight names its last whole day, not the day after', async () => {
    // a weekly report sent Wednesday 11 November covers 4 – 10 November in the organisation's zone (Ho Chi Minh City, UTC+7, in tests)
    const item = { id: 'rh-week', definition_id: 'security', title: 'Security report', sent_at: '2026-11-11T01:00:00.000Z',
      period: { from: '2026-11-03T17:00:00.000Z', to: '2026-11-10T17:00:00.000Z' }, trigger: 'schedule', recipients: ['it@acme.example'], status: 'sent' }
    server.use(http.get('*/api/v1/reports/history', () => HttpResponse.json({ items: [item] })))
    renderApp('/reports?tab=history')
    const table = await screen.findByRole('table', { name: 'Reports sent' })
    expect(table).toHaveTextContent('4 Nov 2026 – 10 Nov 2026')
    expect(table).not.toHaveTextContent('11 Nov 2026 –')
  })

  it('a sent report that is not in the history says so', async () => {
    renderApp('/reports/sent/rh-missing')
    expect(await screen.findByText('This report is not in the history.')).toBeInTheDocument()
  })

  it('only the report prints, in colour on the light tokens (index.css)', async () => {
    const css = readFileSync(resolve(process.cwd(), 'src/index.css'), 'utf8')
    expect(css).toMatch(/:where\(body:has\(\.print-report\)\) :where\(:not\(:has\(\.print-report\)\)/)
    expect(css).toMatch(/@page report \{ size: A4; margin: 16mm; \}/)
    expect(css).toMatch(/print-color-adjust: exact/)
    renderApp('/reports')
    expect((await report()).closest('.print-report')).not.toBeNull()
  })

  it('reports module off: says so and where to turn it on', async () => {
    modulesStore.update((l) => l.map((m) => (m.id === 'reports' ? { ...m, enabled: false } : m)))
    renderApp('/reports')
    expect(await screen.findByText(/Reports module is off/i)).toBeInTheDocument()
  })

  it('API error: message and a retry button', async () => {
    server.use(http.get('*/api/v1/reports/document', () => HttpResponse.json({ error: { code: 'x', message: 'Could not build the report.' } }, { status: 500 })))
    renderApp('/reports')
    expect((await screen.findAllByText('Could not build the report.')).length).toBeGreaterThan(0)
    expect(screen.getAllByRole('button', { name: 'Try again' }).length).toBeGreaterThan(0)
  })
})

describe('reports: assessment print page', () => {
  it('no assessment report yet: the print page tells you to go back', async () => {
    renderApp('/reports/print/pdpl')
    expect(await screen.findByText('No assessment report to print yet')).toBeInTheDocument()
  })
})

async function fillOrg(over: { tax?: string; crossBorder?: boolean; size?: string; sensitive?: boolean } = {}) {
  const name = await screen.findByLabelText('Organisation name')
  await enabled(name)
  await userEvent.type(screen.getByLabelText('Tax code'), over.tax ?? '0312345678')
  await userEvent.type(screen.getByLabelText('Head office address'), '12 Nguyen Hue, District 1, Ho Chi Minh City')
  await userEvent.selectOptions(screen.getByLabelText('Line of business'), 'Retail and trade')
  await userEvent.type(screen.getByLabelText('Number of staff'), '45')
  await userEvent.selectOptions(screen.getByLabelText('Organisation size'), over.size ?? 'Medium or large enterprise, or other organisation')
  await userEvent.type(screen.getByLabelText('Data protection contact'), 'Tran Van An')
  await userEvent.type(screen.getByLabelText('Contact email'), 'anna@acme.example')
  await userEvent.type(screen.getByLabelText('Contact phone'), '0901234567')
  if (over.sensitive) await userEvent.click(screen.getByRole('checkbox', { name: 'We process sensitive personal data' }))
  if (over.crossBorder) await userEvent.click(screen.getByRole('checkbox', { name: 'We transfer data abroad' }))
}
const generate = async () => {
  await userEvent.click(screen.getByRole('button', { name: 'Save details' }))
  await screen.findAllByText('Organisation details saved')
  await waitFor(() => expect(screen.getByRole('button', { name: 'Generate report' })).toBeEnabled())
  await userEvent.click(screen.getByRole('button', { name: 'Generate report' }))
  return screen.findByRole('article', { name: /Information security and personal data assessment report/ })
}

describe('reports: data protection assessment under Vietnam\'s Law 91/2025/QH15 (S-REP-2)', () => {
  it('the tab shows the disclaimer first; without saved organisation details the report cannot be generated', async () => {
    renderApp('/reports?tab=pdpl')
    expect(await screen.findByText('Assessment support, not legal advice')).toBeInTheDocument()
    const gen = await screen.findByRole('button', { name: 'Generate report' })
    expect(gen).toBeDisabled()
    expect(gen).toHaveAttribute('title', 'Save the organisation details first')
    expect(screen.getByLabelText('Organisation name')).toHaveValue('Sample Company')
    await expectNoA11yViolations()
  })

  it('an empty submit explains every field; a bad tax code is flagged at the field and nothing is saved', async () => {
    renderApp('/reports?tab=pdpl')
    await enabled(await screen.findByLabelText('Organisation name'))
    await userEvent.clear(screen.getByLabelText('Organisation name'))
    await userEvent.click(screen.getByRole('button', { name: 'Save details' }))
    for (const m of ['Enter the organisation name', 'The tax code is 10 digits', 'Enter the head office address', 'Pick the field of activity', 'Enter the headcount', 'Pick the organisation size', 'Enter the name of the person', 'Enter the contact email. It is required.', 'Enter the contact phone number. It is required.']) expect(await screen.findByText(new RegExp(m))).toBeInTheDocument()
    expect(screen.getByLabelText('Tax code')).toBeInvalid()
    await userEvent.type(screen.getByLabelText('Organisation name'), 'Sample Co')
    await fillOrg({ tax: '123' })
    await userEvent.click(screen.getByRole('button', { name: 'Save details' }))
    expect(await screen.findByText(/The tax code is 10 digits/)).toBeInTheDocument()
    expect(screen.getByLabelText('Head office address')).toHaveValue('12 Nguyen Hue, District 1, Ho Chi Minh City')
    expect(((await (await api('/reports/pdpl')).json()) as { org: unknown }).org).toBeNull()
  })

  it('fill in, save, generate from inventory and scans; obligations follow the declared traits; legal references and disclaimer are in the report', async () => {
    renderApp('/reports?tab=pdpl')
    await fillOrg({ crossBorder: true })
    const doc = await generate()
    expect(within(doc).getByText(/The inventory records \d+ devices/)).toBeInTheDocument()
    const measures = within(doc).getByRole('table', { name: '3. Technical protection measures' })
    expect(within(measures).getByText(/machines expose RDP \(3389\): .*SRV-AD/)).toBeInTheDocument()
    expect(within(measures).getByText(/operating system at or near end of support: .*SRV-AD/)).toBeInTheDocument()
    expect(within(measures).getAllByText('No data').length).toBeGreaterThan(0)
    expect(within(doc).getByText('Transfer of data abroad')).toBeInTheDocument()
    expect(within(doc).queryByText('Sensitive personal data')).toBeNull()
    expect(within(doc).getByText('Person or unit in charge of personal data protection').parentElement).toHaveTextContent('Contact recorded')
    expect(within(doc).getAllByText('Assessment support, not legal advice')).toHaveLength(2)
    expect(await within(doc).findByRole('table', { name: '4. Unresolved exploited vulnerabilities' })).toBeInTheDocument()
    // legal content checked against the original text
    const text = doc.textContent ?? ''
    for (const must of ['91/2025/QH15', 'Decree 356/2025/ND-CP', '72 hours', '60 days', 'Article 23', 'Articles 21, 22', 'Article 20', 'Form 09']) expect(text).toContain(must)
    expect(text).not.toMatch(DIACRITICS)
    await expectNoA11yViolations()
  })

  it('a device type is printed by its label and counted by the kind it acts as (a virtual machine is a key system)', async () => {
    assetsStore.update((l) => l.map((a) => (a.id === 'a-srvad' ? { ...a, kind: 'virtual_machine' } : a)))
    renderApp('/reports?tab=pdpl')
    await fillOrg()
    const doc = await generate()
    expect(doc.textContent).not.toContain('virtual_machine')
    const key = within(doc).getByRole('table', { name: 'Key systems: servers, NAS and firewalls' })
    expect(within(key).getByText('Virtual machine')).toBeInTheDocument()
  })

  it('with no devices the report has no raw translation keys, one measures heading and sensible empty text', async () => {
    assetsStore.set([])
    renderApp('/reports?tab=pdpl')
    await fillOrg()
    const doc = await generate()
    expect(doc.textContent).not.toMatch(/\bdoc\.[a-z]/)
    expect(within(doc).getAllByText('3. Technical protection measures')).toHaveLength(1)
    expect(within(doc).getByText('No devices are recorded yet.')).toBeInTheDocument()
    expect(doc.textContent).not.toContain('By type:')
  })

  it('AI commentary sits in the AI block with model and profile; the print page shows the same report', async () => {
    renderApp('/reports?tab=pdpl')
    await fillOrg()
    const doc = await generate()
    const aiBtn = screen.getByRole('button', { name: 'Write AI commentary' })
    const aiBlock = aiBtn.closest('[data-ai="true"]') as HTMLElement
    expect(aiBlock).not.toBeNull()
    await userEvent.click(aiBtn)
    expect(await within(doc).findByText('AI-generated · review before use')).toBeInTheDocument()
    expect(within(aiBlock).getByText(/Model claude-sonnet-5-5 \(Claude Sonnet\)/)).toBeInTheDocument()
    expect(aiRunsStore.get().some((r) => r.skill === 'pdpl-assessment')).toBe(true)
    expect(screen.getByRole('link', { name: 'Print / Save PDF' })).toHaveAttribute('href', '/reports/print/pdpl')
  })

  it('size decides the obligations: a micro enterprise is exempt from the dossier and the data protection person (Decree 356 Article 41); sensitive data makes them mandatory', async () => {
    renderApp('/reports?tab=pdpl')
    await fillOrg({ size: 'Micro enterprise' })
    const doc = await generate()
    expect(within(doc).getAllByText('Not mandatory at your size')).toHaveLength(2)
    expect(within(doc).getByText('7. Legal basis and sources')).toBeInTheDocument()
    expect(regimeOf({ size: 'micro', processing_service: false, sensitive: true, data_volume: 'lt1k' })).toBe('required')
    expect(regimeOf({ size: 'small', processing_service: false, sensitive: false, data_volume: 'lt1k' })).toBe('optional')
    expect(regimeOf({ size: 'micro', processing_service: false, sensitive: false, data_volume: 'gte100k' })).toBe('required')
    expect(regimeOf({ size: 'household', processing_service: true, sensitive: false, data_volume: 'lt1k' })).toBe('required')
    expect(regimeOf({ size: 'other', processing_service: false, sensitive: false, data_volume: 'lt1k' })).toBe('required')
  })

  it('server: generating without organisation details is refused (409); AI without a report is refused; bad bodies are 400', async () => {
    sessionStore.set({ userId: 'u-op' })
    const g = await api('/reports/pdpl/generate', { method: 'POST', body: '{}' })
    expect(g.status).toBe(409)
    expect(((await g.json()) as { error: { message: string } }).error.message).toMatch(/Fill in and save the organisation details/)
    expect((await api('/reports/pdpl/ai-summary', { method: 'POST', body: '{}' })).status).toBe(409)
    for (const body of [{ name: 'A' }, { name: 'Company A', tax_code: '0312345678', address: 'abc', sector: 'it' }]) expect((await api('/reports/pdpl/org', { method: 'PUT', body: JSON.stringify(body) })).status).toBe(400)
  })

  it('viewer: the form is read-only and the server refuses writes', async () => {
    renderApp('/reports?tab=pdpl', { role: 'viewer' })
    const name = await screen.findByLabelText('Organisation name')
    expect(name).toBeDisabled()
    expect(screen.getByRole('button', { name: 'Save details' })).toBeDisabled()
    expect((await api('/reports/pdpl/org', { method: 'PUT', body: '{}' })).status).toBe(403)
    expect((await api('/reports/pdpl/generate', { method: 'POST', body: '{}' })).status).toBe(403)
  })

  it('load error: message and retry button', async () => {
    server.use(http.get('*/api/v1/reports/pdpl', () => HttpResponse.json({ error: { code: 'x', message: 'Could not read the assessment.' } }, { status: 500 })))
    renderApp('/reports?tab=pdpl')
    expect(await screen.findByText('Could not read the assessment.')).toBeInTheDocument()
  })
})
