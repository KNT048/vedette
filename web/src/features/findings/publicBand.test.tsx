// Findings › Open and the exploited vulnerabilities External exposure found on the public addresses: one band above the list with
// their count, read only when opened, each row opening the issue on its target's page; a quiet line while External exposure is off.
import { describe, expect, it } from 'vitest'
import { screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { http, HttpResponse } from 'msw'
import { renderApp, expectNoA11yViolations } from '@/test/render'
import { server } from '@/test/server'
import { api } from '@/lib/api'
import { modulesStore, sessionStore } from '@/mocks/stores'
import type { ExploitedIssues } from '@/features/exposure/types'
import { overview } from './modelMocks'
import { PUBLIC_TOP } from './contract'
import type { Overview } from './types'

const TITLE = 'Exploited vulnerabilities on your public addresses'
/** Every path the page asks for while the test runs. */
function recordRequests() {
  const asked: string[] = []
  const listener = ({ request }: { request: Request }) => asked.push(new URL(request.url).pathname)
  server.events.on('request:start', listener)
  return { asked, stop: () => server.events.removeListener('request:start', listener) }
}
const band = () => screen.findByRole('region', { name: TITLE })

describe('findings: the public addresses band', () => {
  it('the sample agrees with itself: the overview counts the list and carries its first items in the same order', async () => {
    sessionStore.set({ userId: 'u-admin' })
    const [o, list] = await Promise.all([api.get<Overview>('/findings/overview'), api.get<ExploitedIssues>('/exposure/issues/exploited')])
    expect(o.public!.exploited).toBe(list.total)
    expect(o.public!.strong).toBe(list.items.filter((i) => i.strong).length)
    expect(o.public!.items).toEqual(list.items.slice(0, PUBLIC_TOP))
    // not added to the devices' findings
    expect(o.open.findings).toBe(Object.values(o.open.by_status).reduce((a, n) => a + n, 0))
  })

  it('a long list shows its first 10, the strongest first; Show all lists the rest in place', async () => {
    sessionStore.set({ userId: 'u-admin' })
    const one = (await api.get<ExploitedIssues>('/exposure/issues/exploited')).items[0]!
    const items = Array.from({ length: 13 }, (_, n) => ({ ...one, issue_id: `xi-many-${n}`, cves: [`CVE-2026-${String(9000 + n)}`] }))
    server.use(http.get('*/api/v1/exposure/issues/exploited', () => HttpResponse.json({ items, total: items.length })))
    renderApp('/findings?tab=open&public=open')
    const b = await band()
    expect(await within(b).findAllByRole('button', { name: /CVE-/ })).toHaveLength(10)
    await userEvent.click(within(b).getByRole('button', { name: 'Show all 13' }))
    expect(within(b).getAllByRole('button', { name: /CVE-/ })).toHaveLength(13)
    expect(within(b).queryByRole('button', { name: /^Show all/ })).toBeNull()
  })

  it('shows the count above the list, reads the issues only when opened, one row each with how it was found; a row opens the issue', async () => {
    const r = recordRequests()
    try {
      renderApp('/findings')
      const b = await band()
      const toggle = within(b).getByRole('button', { name: new RegExp(TITLE) })
      expect(toggle).toHaveTextContent('2 with strong evidence, 4 may be false alarms')
      expect(toggle).toHaveTextContent(/6/)
      expect(toggle).toHaveAttribute('aria-expanded', 'false')
      // the band sits above the list's toolbar, apart from By fix
      const search = screen.getByLabelText('Search the open findings')
      expect(b.compareDocumentPosition(search) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy()
      expect(r.asked).not.toContain('/api/v1/exposure/issues/exploited')
      await userEvent.click(toggle)
      const rows = await within(b).findAllByRole('button', { name: /CVE-/ })
      expect(r.asked.filter((p) => p === '/api/v1/exposure/issues/exploited')).toHaveLength(1)
      expect(rows).toHaveLength(6)
      expect(rows[0]).toHaveTextContent('CVE-2020-25213')
      expect(rows[0]).toHaveTextContent('WordPress File Manager plugin remote code execution')
      expect(rows[0]).toHaveTextContent('www.example.com:443')
      expect(rows[0]).toHaveTextContent('Version in range')
      expect(rows[0]).toHaveTextContent(/Critical/)
      expect(rows[0]).toHaveTextContent(/seen /)
      // the ones not proved say they may be a false alarm
      expect(rows.find((x) => x.textContent!.includes('GitLab'))).toHaveTextContent('Product name only: may be a false alarm')
      expect(rows.find((x) => x.textContent!.includes('mod_proxy'))).toHaveTextContent('Distribution version: may be a false alarm')
      // no Close here: it is closed on External exposure
      expect(within(b).queryByRole('button', { name: /^Close/ })).toBeNull()
      expect(within(b).getByRole('link', { name: 'Close them in External exposure' })).toHaveAttribute('href', '/exposure')
      await expectNoA11yViolations()
      await userEvent.click(rows.find((x) => x.textContent!.includes('GitLab'))!)
    } finally {
      r.stop()
    }
    expect(await screen.findByRole('heading', { level: 1, name: '198.51.100.2' })).toBeInTheDocument()
    expect(await screen.findByRole('dialog', { name: 'GitLab ExifTool remote code execution' })).toBeInTheDocument()
  })

  it('opens at once from Home\'s tile; one device\'s list has no band', async () => {
    const { unmount } = renderApp('/findings?tab=open&public=open')
    expect(await within(await band()).findAllByRole('button', { name: /CVE-/ })).toHaveLength(6)
    unmount()
    renderApp('/findings?tab=open&group=device&device=a-fw01')
    await screen.findByRole('region', { name: 'Open findings by device' })
    expect(screen.queryByRole('region', { name: TITLE })).toBeNull()
  })

  it('a closed issue leaves the band; none left says so without the danger row', async () => {
    sessionStore.set({ userId: 'u-admin' })
    const list = await api.get<ExploitedIssues>('/exposure/issues/exploited')
    await api.post('/exposure/issues/handle', { ids: [list.items[0]!.issue_id], resolution: 'patched', note: '' })
    expect((await api.get<Overview>('/findings/overview')).public!.exploited).toBe(list.total - 1)
    server.use(http.get('*/api/v1/findings/overview', () => HttpResponse.json({ ...overview(), public: { exploited: 0, strong: 0, items: [] } })))
    renderApp('/findings')
    expect(await screen.findByText('No exploited vulnerability on your public addresses.')).toBeInTheDocument()
    expect(screen.queryByRole('region', { name: TITLE })).toBeNull()
  })

  it('External exposure off: one quiet line with the way to turn it on, and no request to it', async () => {
    modulesStore.update((l) => l.map((m) => (m.id === 'exposure' ? { ...m, enabled: false } : m)))
    const r = recordRequests()
    try {
      renderApp('/findings')
      const line = await screen.findByText(/^External exposure is off: public addresses are not checked\./)
      expect(within(line).getByRole('link', { name: 'Turn it on' })).toHaveAttribute('href', '/settings/modules#module-exposure')
      expect(screen.queryByRole('region', { name: TITLE })).toBeNull()
      await screen.findByRole('region', { name: 'Open findings by fix' })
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
})
