// Findings › Open and the exploited vulnerabilities External exposure found on the public addresses: each public target a group of its
// own by device, each update a group of its own by fix, tagged External, at the head of the Exploited section; the search and the
// urgency chips filter them; the chips and the page's counts stay the devices'; a row opens the issue on its target's page; a quiet
// line and no request while External exposure is off.
import { describe, expect, it } from 'vitest'
import { screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { http, HttpResponse } from 'msw'
import { renderApp, expectNoA11yViolations } from '@/test/render'
import { server } from '@/test/server'
import { api } from '@/lib/api'
import { modulesStore, sessionStore } from '@/mocks/stores'
import type { ExploitedIssue, ExploitedIssues } from '@/features/exposure/types'
import { overview } from './modelMocks'
import { PUBLIC_TOP } from './contract'
import type { Overview } from './types'

const EXPLOITED = '/api/v1/exposure/issues/exploited'
/** Every path the page asks for while the test runs. */
function recordRequests() {
  const asked: string[] = []
  const listener = ({ request }: { request: Request }) => asked.push(new URL(request.url).pathname)
  server.events.on('request:start', listener)
  return { asked, stop: () => server.events.removeListener('request:start', listener) }
}
const byFix = () => screen.findByRole('region', { name: 'Open findings by fix' })
const byDevice = () => screen.findByRole('region', { name: 'Open findings by device' })
/** The group rows of a list, in order: a fix row's button, a device row's line. */
const fixRows = (list: HTMLElement) => within(list).getAllByRole('button', { expanded: false }).filter((b) => b.classList.contains('lt-fix'))
const deviceRows = (list: HTMLElement) => within(list).getAllByTestId('device-row')
const isExternal = (el: HTMLElement) => !!within(el).queryByText('External')
const precedes = (a: Element, b: Element) => !!(a.compareDocumentPosition(b) & Node.DOCUMENT_POSITION_FOLLOWING)
/** The rows of a list that sit in one urgency section: after its words, before the next section's. */
const inSection = (list: HTMLElement, rows: HTMLElement[], layer: string) => {
  const start = list.querySelector(`.lt-band[data-layer="${layer}"]`)!
  const next = [...list.querySelectorAll('.lt-band[data-layer]')].find((x) => precedes(start, x))
  return rows.filter((r) => precedes(start, r) && (!next || precedes(r, next)))
}
const sample = async () => {
  sessionStore.set({ userId: 'u-admin' })
  return (await api.get<ExploitedIssues>('/exposure/issues/exploited')).items
}
const withIssues = (items: ExploitedIssue[]) =>
  server.use(http.get('*/api/v1/exposure/issues/exploited', () => HttpResponse.json({ items, total: items.length })))

describe('findings: the public addresses as groups of the open list', () => {
  it('the sample agrees with itself: the overview counts the list and carries its first items in the same order', async () => {
    sessionStore.set({ userId: 'u-admin' })
    const [o, list] = await Promise.all([api.get<Overview>('/findings/overview'), api.get<ExploitedIssues>('/exposure/issues/exploited')])
    expect(o.public!.exploited).toBe(list.total)
    expect(o.public!.strong).toBe(list.items.filter((i) => i.strong).length)
    expect(o.public!.items).toEqual(list.items.slice(0, PUBLIC_TOP))
    // not added to the devices' findings
    expect(o.open.findings).toBe(Object.values(o.open.by_status).reduce((a, n) => a + n, 0))
  })

  it('by device: each public target is a group tagged External among the Exploited devices, the strong first, with its count and evidence', async () => {
    const r = recordRequests()
    try {
      renderApp('/findings?tab=open&group=device&status=all')
      const list = await byDevice()
      const rows = deviceRows(list)
      const external = rows.filter(isExternal)
      expect(external.map((x) => within(x).getByRole('link').textContent)).toEqual(['example.com', '198.51.100.2'])
      const [site, box] = external as [HTMLElement, HTMLElement]
      // with strong evidence: first (none of the sample's devices is under attack); only may-be-false-alarms: after the exploited
      // devices, before the devices of the next layers
      const lanExploited = rows.filter((x) => !isExternal(x) && within(x).queryByText('Exploited'))
      expect(lanExploited.length).toBeGreaterThan(0)
      expect(rows[0]).toBe(site)
      expect(rows.slice(1, 1 + lanExploited.length)).toEqual(lanExploited)
      expect(rows[1 + lanExploited.length]).toBe(box)
      expect(rows.length).toBeGreaterThan(2 + lanExploited.length)
      expect(site).toHaveTextContent('2 with strong evidence, 2 may be false alarms')
      expect(site).toHaveTextContent(/Critical/)
      expect(site.querySelector('.lt-num')).toHaveTextContent('4')
      expect(box).toHaveTextContent('None with strong evidence: each may be a false alarm')
      expect(box).toHaveTextContent(/High/)
      expect(box.querySelector('.lt-num')).toHaveTextContent('2')
      expect(within(site).getByRole('link', { name: 'example.com' })).toHaveAttribute('href', '/exposure/xt-11')
      // read once, with the page
      expect(r.asked.filter((p) => p === EXPLOITED)).toHaveLength(1)
      // opening a target lists its issues: CVE, title, where, how found, severity, when seen
      await userEvent.click(within(box).getByRole('button', { name: 'Show or hide the exploited vulnerabilities of 198.51.100.2' }))
      const issues = within(within(box).getByRole('group', { name: '198.51.100.2' })).getAllByRole('button', { name: /CVE-/ })
      expect(issues).toHaveLength(2)
      expect(issues[0]).toHaveTextContent('CVE-2018-13379')
      expect(issues[0]).toHaveTextContent('Fortinet FortiOS SSL VPN path traversal')
      expect(issues[0]).toHaveTextContent('198.51.100.2:11443')
      expect(issues[0]).toHaveTextContent('Ransomware')
      expect(issues[1]).toHaveTextContent('Product name only: may be a false alarm')
      expect(issues[1]).toHaveTextContent(/seen /)
      // no Close here: it is closed on the target's page
      expect(within(box).queryByRole('button', { name: /^Close/ })).toBeNull()
      expect(within(box).getByRole('link', { name: 'Close them in External exposure' })).toHaveAttribute('href', '/exposure/xt-14?tab=issues')
      await expectNoA11yViolations()
      await userEvent.click(issues[1]!)
    } finally {
      r.stop()
    }
    expect(await screen.findByRole('heading', { level: 1, name: '198.51.100.2' })).toBeInTheDocument()
    expect(await screen.findByRole('dialog', { name: 'GitLab ExifTool remote code execution' })).toBeInTheDocument()
  })

  it('by fix: one group per update, tagged External in the Exploited section: the strong before the devices\' fixes, the rest after; a row opens the issue', async () => {
    renderApp('/findings?tab=open&status=all')
    const list = await byFix()
    const rows = fixRows(list)
    const external = rows.filter(isExternal)
    expect(external.map((x) => x.querySelector('.lt-title')!.textContent)).toEqual([
      'Update wp-file-manager to 6.9 or later', 'Apache HTTP Server 2.4.49 path traversal', 'Fortinet FortiOS SSL VPN path traversal (FG-IR-18-384)',
      'Update GitLab', 'Update Apache httpd', 'Update jQuery to 3.5.0 or later',
    ])
    // all in the Exploited section: the two with strong evidence head it, the devices' exploited fixes follow, then the four that
    // may be a false alarm close it
    const section = inSection(list, rows, 'exploited')
    expect(external.every((x) => section.includes(x))).toBe(true)
    const lan = section.filter((x) => !isExternal(x))
    expect(lan.length).toBeGreaterThan(0)
    expect(section).toEqual([...external.slice(0, 2), ...lan, ...external.slice(2)])
    // where it was seen in the devices column, the version read as a fix's installed one, its count of CVEs
    const wp = external[0]!
    expect(wp).toHaveTextContent('6.8 installed')
    expect(wp.querySelector('.lt-dev')).toHaveTextContent('www.example.com:443')
    expect(wp.querySelector('.lt-num')).toHaveTextContent('1')
    await userEvent.click(wp)
    const [row] = within(screen.getByRole('group', { name: 'Update wp-file-manager to 6.9 or later' })).getAllByRole('button', { name: /CVE-/ })
    expect(row).toHaveTextContent('CVE-2020-25213')
    expect(row).toHaveTextContent('WordPress File Manager plugin remote code execution')
    expect(row).toHaveTextContent('Version in range')
    // a group titled by its one issue does not say it twice
    await userEvent.click(external[1]!)
    const [fortiless] = within(screen.getByRole('group', { name: 'Apache HTTP Server 2.4.49 path traversal' })).getAllByRole('button', { name: /CVE-/ })
    expect(fortiless).toHaveTextContent('CVE-2021-41773')
    expect(fortiless).not.toHaveTextContent('path traversal')
    await expectNoA11yViolations()
    await userEvent.click(row!)
    expect(await screen.findByRole('heading', { level: 1, name: 'example.com' })).toBeInTheDocument()
    expect(await screen.findByRole('dialog', { name: 'WordPress File Manager plugin remote code execution' })).toBeInTheDocument()
  })

  it('by fix: the issues one update clears are one group across targets; by device each target keeps its own', async () => {
    const items = await sample()
    const wp = items[0]!
    // the second may be a false alarm: the group is strong all the same, since one of its issues is
    withIssues([...items, { ...wp, issue_id: 'xi-wp-2', target: { id: 'xt-14', value: '198.51.100.2', kind: 'ip' }, host: '198.51.100.2', port: 8080, version: '6.7', cves: ['CVE-2020-25213'], basis: 'version', backport: true, strong: false }])
    const { unmount } = renderApp('/findings?tab=open&status=all')
    const list = await byFix()
    const group = fixRows(list).find((x) => x.textContent!.includes('Update wp-file-manager to 6.9 or later'))!
    expect(inSection(list, fixRows(list), 'exploited')[0]).toBe(group)
    expect(group.querySelector('.lt-dev')).toHaveTextContent('www.example.com:443+1')
    expect(group).toHaveTextContent('6.8, 6.7 installed')
    expect(group.querySelector('.lt-num')).toHaveTextContent('2')
    await userEvent.click(group)
    expect(within(screen.getByRole('group', { name: 'Update wp-file-manager to 6.9 or later' })).getAllByRole('button', { name: /CVE-/ })).toHaveLength(2)
    // on two targets: closed on External exposure's list
    expect(screen.getByRole('link', { name: 'Close them in External exposure' })).toHaveAttribute('href', '/exposure')
    unmount()
    renderApp('/findings?tab=open&group=device&status=all')
    const box = deviceRows(await byDevice()).find((x) => within(x).queryByRole('link', { name: '198.51.100.2' }))!
    expect(box.querySelector('.lt-num')).toHaveTextContent('3')
  })

  it('a long group shows its first 6, the strongest first; Show all lists the rest in place', async () => {
    const one = (await sample())[0]!
    withIssues(Array.from({ length: 13 }, (_, n) => ({ ...one, issue_id: `xi-many-${n}`, cves: [`CVE-2026-${String(9000 + n)}`] })))
    renderApp('/findings?tab=open&group=device&status=all')
    const site = deviceRows(await byDevice()).find(isExternal)!
    expect(site.querySelector('.lt-num')).toHaveTextContent('13')
    await userEvent.click(within(site).getByRole('button', { name: /^Show or hide/ }))
    const body = within(site).getByRole('group', { name: 'example.com' })
    expect(within(body).getAllByRole('button', { name: /CVE-/ })).toHaveLength(6)
    await userEvent.click(within(body).getByRole('button', { name: 'Show all 13' }))
    expect(within(body).getAllByRole('button', { name: /CVE-/ })).toHaveLength(13)
  })

  it('the search box finds them by CVE, product, host or target; the chips keep them at the Exploited layer', async () => {
    const r = recordRequests()
    try {
      const { unmount } = renderApp('/findings?tab=open&status=all&q=gitlab')
      expect(fixRows(await byFix()).filter(isExternal).map((x) => x.querySelector('.lt-title')!.textContent)).toEqual(['Update GitLab'])
      unmount()
      const m = renderApp('/findings?tab=open&group=device&status=all&q=mail.example.com')
      const site = deviceRows(await byDevice()).filter(isExternal)
      expect(site).toHaveLength(1)
      expect(site[0]!.querySelector('.lt-num')).toHaveTextContent('1')
      m.unmount()
      const e = renderApp('/findings?tab=open&status=exploited&q=CVE-2020-11023')
      expect(fixRows(await byFix()).filter(isExternal).map((x) => x.querySelector('.lt-title')!.textContent)).toEqual(['Update jQuery to 3.5.0 or later'])
      e.unmount()
      // under another layer's chip: none, and nothing asked of External exposure
      r.asked.length = 0
      renderApp('/findings?tab=open&status=update_recommended')
      expect(fixRows(await byFix()).filter(isExternal)).toEqual([])
      expect(r.asked).not.toContain(EXPLOITED)
    } finally {
      r.stop()
    }
  })

  it('a search that matches only a public address shows its group, not "No findings match"', async () => {
    renderApp('/findings?tab=open&status=all&q=wp-file-manager')
    const rows = fixRows(await byFix())
    expect(rows).toHaveLength(1)
    expect(isExternal(rows[0]!)).toBe(true)
    expect(screen.queryByText('No findings match')).toBeNull()
  })

  it('the chips and the page count the devices\' findings only', async () => {
    sessionStore.set({ userId: 'u-admin' })
    const o = await api.get<Overview>('/findings/overview')
    renderApp('/findings?tab=open&status=all')
    await byFix()
    const chips = screen.getByRole('radiogroup', { name: 'Filter by urgency' })
    expect(within(chips).getByRole('radio', { name: /^All/ })).toHaveTextContent(`All ${o.open.findings.toLocaleString('en-US')}`)
    expect(within(chips).getByRole('radio', { name: /^Exploited/ })).toHaveTextContent(`Exploited ${o.open.by_status.exploited.toLocaleString('en-US')}`)
  })

  it('with no device exploited, the Exploited chip still holds the public addresses and opens first', async () => {
    const o = overview()
    const lan = { ...o.open.by_status, under_attack: 0, exploited: 0 }
    server.use(http.get('*/api/v1/findings/overview', () => HttpResponse.json({ ...o, open: { ...o.open, by_status: lan, findings: Object.values(lan).reduce((a, n) => a + n, 0) } })))
    renderApp('/findings')
    const chips = await screen.findByRole('radiogroup', { name: 'Filter by urgency' })
    const exploited = await within(chips).findByRole('radio', { name: /^Exploited/ })
    expect(exploited).toHaveTextContent('Exploited 0')
    expect(exploited).toHaveAttribute('aria-checked', 'true')
    await screen.findByText('Update wp-file-manager to 6.9 or later')
  })

  it('no device with an open finding: the header says so and counts the public addresses\' instead of "No open findings"', async () => {
    const o = overview()
    const none = Object.fromEntries(Object.keys(o.open.by_status).map((k) => [k, 0])) as Overview['open']['by_status']
    const empty = { ...o, open: { ...o.open, findings: 0, by_status: none } }
    server.use(http.get('*/api/v1/findings/overview', () => HttpResponse.json(empty)))
    const { unmount } = renderApp('/findings')
    expect(await screen.findByText('No open findings on your devices; 6 exploited vulnerabilities on your public addresses.')).toBeInTheDocument()
    unmount()
    server.use(http.get('*/api/v1/findings/overview', () => HttpResponse.json({ ...empty, public: { ...o.public!, exploited: 1, strong: 1, items: o.public!.items.slice(0, 1) } })))
    const one = renderApp('/findings')
    expect(await screen.findByText('No open findings on your devices; 1 exploited vulnerability on your public addresses.')).toBeInTheDocument()
    one.unmount()
    // none on the public addresses, or External exposure off: the plain words
    for (const pub of [{ exploited: 0, strong: 0, items: [] }, null]) {
      server.use(http.get('*/api/v1/findings/overview', () => HttpResponse.json({ ...empty, public: pub })))
      const r = renderApp('/findings')
      expect(await screen.findByText('No open findings')).toBeInTheDocument()
      expect(screen.queryByText(/on your public addresses\./)).toBeNull()
      r.unmount()
    }
  })

  it('one device\'s list has none of them, and asks nothing of External exposure', async () => {
    const r = recordRequests()
    try {
      renderApp('/findings?tab=open&group=device&device=a-fw01')
      const list = await byDevice()
      expect(within(list).queryByText('External')).toBeNull()
    } finally {
      r.stop()
    }
    expect(r.asked).not.toContain(EXPLOITED)
  })

  it('a closed issue leaves its group; none left shows nothing of them and asks nothing', async () => {
    const list = await sample()
    await api.post('/exposure/issues/handle', { ids: [list[0]!.issue_id], resolution: 'patched', note: '' })
    expect((await api.get<Overview>('/findings/overview')).public!.exploited).toBe(list.length - 1)
    const { unmount } = renderApp('/findings?tab=open&status=all')
    expect(fixRows(await byFix()).filter(isExternal)).toHaveLength(list.length - 1)
    expect(screen.queryByText('Update wp-file-manager to 6.9 or later')).toBeNull()
    unmount()
    server.use(http.get('*/api/v1/findings/overview', () => HttpResponse.json({ ...overview(), public: { exploited: 0, strong: 0, items: [] } })))
    const r = recordRequests()
    try {
      renderApp('/findings?tab=open&status=all')
      expect(fixRows(await byFix()).filter(isExternal)).toEqual([])
      expect(screen.queryByText(/public addresses/)).toBeNull()
    } finally {
      r.stop()
    }
    expect(r.asked).not.toContain(EXPLOITED)
  })

  it('External exposure off: one quiet line with the way to turn it on, and no request to it', async () => {
    modulesStore.update((l) => l.map((m) => (m.id === 'exposure' ? { ...m, enabled: false } : m)))
    const r = recordRequests()
    try {
      renderApp('/findings')
      const line = await screen.findByText(/^External exposure is off: public addresses are not checked\./)
      expect(within(line).getByRole('link', { name: 'Turn it on' })).toHaveAttribute('href', '/settings/modules#module-exposure')
      expect(fixRows(await byFix()).filter(isExternal)).toEqual([])
    } finally {
      r.stop()
    }
    expect(r.asked.filter((p) => p.startsWith('/api/v1/exposure'))).toEqual([])
  })

  it('a viewer sees the line without the way to turn it on', async () => {
    modulesStore.update((l) => l.map((m) => (m.id === 'exposure' ? { ...m, enabled: false } : m)))
    renderApp('/findings', { role: 'viewer' })
    const line = await screen.findByText(/^External exposure is off: public addresses are not checked\./)
    expect(within(line).queryByRole('link')).toBeNull()
  })

  it('the list cannot be read: the devices\' list stays, with the error above it', async () => {
    server.use(http.get('*/api/v1/exposure/issues/exploited', () => HttpResponse.json({ code: 'internal', message: 'The box could not read the issues.' }, { status: 500 })))
    renderApp('/findings?tab=open&status=all')
    const list = await byFix()
    expect(await screen.findByRole('alert')).toBeInTheDocument()
    expect(fixRows(list).length).toBeGreaterThan(0)
    expect(fixRows(list).filter(isExternal)).toEqual([])
  })
})
