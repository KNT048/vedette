// Home and the exploited vulnerabilities External exposure found on the public addresses: a proved one takes its place in the order
// of work by the urgency layers (Exploited: it yields to an active attack on the network, wins a tie at Exploited), one that may be
// a false alarm never leads, and the tile counts them apart from the devices' open findings.
import { describe, expect, it } from 'vitest'
import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { http, HttpResponse } from 'msw'
import { renderApp, expectNoA11yViolations } from '@/test/render'
import { server } from '@/test/server'
import { modulesStore } from '@/mocks/stores'
import { overview } from '@/features/findings/modelMocks'
import type { Overview } from '@/features/findings/types'
import { homeOrder, type PublicItem } from './homeLead'

const sample = () => overview()
const withOverview = (fn: (o: Overview) => Overview) => server.use(http.get('*/api/v1/findings/overview', () => HttpResponse.json(fn(overview()))))
/** The sample with its first fix under an active attack on the network. */
const attacked = (o: Overview): Overview => ({ ...o, first: o.first.map((f, i) => (i === 0 ? { ...f, block: { ...f.block, status: 'under_attack' } } : f)) })
const weakOnly = (o: Overview): Overview => ({ ...o, public: { ...o.public!, strong: 0, items: o.public!.items.map((i) => ({ ...i, strong: false })) } })
const headline = () => screen.findByRole('heading', { level: 1, name: /^Today: / })

describe('home order across the devices and the public addresses', () => {
  it('a proved public issue wins a tie at Exploited, yields to an active attack; one that may be a false alarm never leads', () => {
    const o = sample()
    expect(o.first[0]!.block.status).toBe('exploited') // the sample's first fix
    const proved = o.public!.items.filter((i) => i.strong)
    expect(proved.length).toBeGreaterThan(1)
    // a tie at Exploited: the public one leads, the devices' first fix follows the other proved public ones
    const tie = homeOrder(o)
    expect(tie.lead).toMatchObject({ kind: 'public', item: { issue_id: proved[0]!.issue_id } })
    expect(tie.next.map((x) => x.kind)).toEqual([...proved.slice(1).map(() => 'public'), ...o.first.map(() => 'lan')].slice(0, 5))
    // an active attack on the network leads; the proved public issues come right after the attacks, before the exploited fixes
    const a = homeOrder(attacked(o))
    expect(a.lead).toMatchObject({ kind: 'lan', status: 'under_attack' })
    expect(a.next[0]).toMatchObject({ kind: 'public', item: { issue_id: proved[0]!.issue_id } })
    // not proved: never in the order, even with nothing else to do
    expect(homeOrder(weakOnly(o)).lead).toMatchObject({ kind: 'lan' })
    expect(homeOrder({ ...weakOnly(o), first: [] })).toEqual({ lead: null, next: [] })
    expect(homeOrder({ ...o, public: null }).lead).toMatchObject({ kind: 'lan' })
  })
})

describe('home: the exploited vulnerabilities on the public addresses', () => {
  it('a proved one leads as an action on its address, says why and how it is known, and opens the issue on its target', async () => {
    renderApp('/')
    const h1 = await headline()
    expect(h1).toHaveTextContent('Today: Update wp-file-manager to 6.9 or later on www.example.com:443')
    expect(within(h1).getByRole('link', { name: 'on www.example.com:443' })).toHaveAttribute('href', '/exposure/xt-11?tab=issues')
    expect(screen.getByText('Reachable from the Internet · Version in range')).toBeInTheDocument()
    expect(screen.getByText(/^Do this first\. It closes CVE-2020-25213, rated critical\. Version 6\.8 is installed now\.$/)).toBeInTheDocument()
    expect(screen.queryByRole('link', { name: 'Open the fix' })).toBeNull()
    await userEvent.click(screen.getByRole('link', { name: 'Open the issue' }))
    // the target's page, on its Issues tab, with the issue open where it is closed
    expect(await screen.findByRole('heading', { level: 1, name: 'example.com' })).toBeInTheDocument()
    const issue = await screen.findByRole('dialog', { name: 'WordPress File Manager plugin remote code execution' })
    expect(within(issue).getByRole('button', { name: 'Close…' })).toBeInTheDocument()
  })

  it('without a fixed release or a product the headline says what it can; ransomware is said', async () => {
    const lead = (i: Partial<PublicItem>) => withOverview((o) => ({ ...o, public: { ...o.public!, items: [{ ...o.public!.items[0]!, ...i }] } }))
    lead({ fixed_in: null, ransomware: true })
    const { unmount } = renderApp('/')
    expect(await headline()).toHaveTextContent('Today: Update wp-file-manager on www.example.com:443')
    expect(screen.getByText('Ransomware')).toBeInTheDocument()
    unmount()
    lead({ product: null, version: null, fixed_in: null, basis: 'template', title: 'Apache HTTP Server 2.4.49 path traversal', host: '198.51.100.20', port: 8443 })
    renderApp('/')
    expect(await headline()).toHaveTextContent('Today: Apache HTTP Server 2.4.49 path traversal on 198.51.100.20:8443')
    expect(screen.getByText('Reachable from the Internet · Confirmed by a check')).toBeInTheDocument()
    expect(screen.queryByText(/is installed now/)).toBeNull()
  })

  it('After that: the other proved ones in the Exploited section, before the devices\' exploited fixes, tagged External with their address', async () => {
    renderApp('/')
    const after = await screen.findByRole('region', { name: 'After that' })
    const list = within(after).getByRole('region', { name: 'The next fixes' })
    const rows = within(list).getAllByRole('button')
    expect(rows[0]).toHaveTextContent('Apache HTTP Server 2.4.49 path traversal')
    expect(rows[0]).toHaveTextContent('External')
    expect(rows[0]).toHaveTextContent('198.51.100.20:8443')
    expect(rows[0]).not.toHaveAttribute('aria-expanded') // it opens the issue, it has no CVE rows of its own
    // one Exploited section holds both: the public row first, then the devices' exploited fixes
    const sections = list.querySelectorAll('[data-layer]')
    expect(sections[0]).toHaveAttribute('data-layer', 'exploited')
    expect(rows[1]).toHaveAttribute('aria-expanded', 'false')
    expect(rows.length).toBeLessThanOrEqual(5)
    // the ones that may be a false alarm are not in Home's order
    expect(rows.filter((x) => x.textContent!.includes('External'))).toHaveLength(1)
    expect(within(after).queryByText(/GitLab|FG-IR-18-384|jQuery|mod_proxy/)).toBeNull()
    await userEvent.click(rows[0]!)
    expect(await screen.findByRole('dialog', { name: 'Apache HTTP Server 2.4.49 path traversal' })).toBeInTheDocument()
  })

  it('an active attack on the network keeps the headline; the public row sits under it, after the attacks', async () => {
    withOverview(attacked)
    renderApp('/')
    expect(await screen.findByRole('link', { name: 'Open the fix' })).toBeInTheDocument()
    const list = within(screen.getByRole('region', { name: 'After that' })).getByRole('region', { name: 'The next fixes' })
    const first = within(list).getAllByRole('button')[0]!
    expect(first).toHaveTextContent('Update wp-file-manager to 6.9 or later')
    expect(first).toHaveTextContent('External')
    expect(first).toHaveTextContent('www.example.com:443')
  })

  it('one that may be a false alarm never leads: the devices\' fix does, or no headline claims all clear', async () => {
    withOverview(weakOnly)
    const { unmount } = renderApp('/')
    expect(await screen.findByRole('link', { name: 'Open the fix' })).toBeInTheDocument()
    expect(screen.queryByRole('link', { name: 'Open the issue' })).toBeNull()
    unmount()
    withOverview((o) => ({ ...weakOnly(o), first: [] }))
    renderApp('/')
    await screen.findByRole('region', { name: 'Your posture' })
    expect(screen.queryByRole('link', { name: 'Open the issue' })).toBeNull()
    expect(screen.queryByText('All clear')).toBeNull() // the tile still counts them
  })

  it('the tile counts them apart: Open findings stays the devices\' count, the public count says how many are proved', async () => {
    const o = sample()
    renderApp('/')
    const posture = await screen.findByRole('region', { name: 'Your posture' })
    expect(posture.textContent).toContain(`Open findings${o.open.findings.toLocaleString('en-US')}`)
    expect(posture.textContent).toContain('Public addresses6exploited vulnerabilities')
    expect(within(posture).getByText('2 with strong evidence, 4 may be false alarms')).toBeInTheDocument()
    expect(within(posture).getByRole('link', { name: 'exploited vulnerabilities' })).toHaveAttribute('href', '/findings?tab=open&status=exploited')
    await expectNoA11yViolations()
  })

  it('External exposure off: nothing of it on Home and no request to it', async () => {
    modulesStore.update((l) => l.map((m) => (m.id === 'exposure' ? { ...m, enabled: false } : m)))
    const asked: string[] = []
    const listener = ({ request }: { request: Request }) => asked.push(new URL(request.url).pathname)
    server.events.on('request:start', listener)
    try {
      renderApp('/')
      const posture = await screen.findByRole('region', { name: 'Your posture' })
      expect(await screen.findByRole('link', { name: 'Open the fix' })).toBeInTheDocument()
      expect(posture.textContent).not.toContain('Public addresses')
      await waitFor(() => expect(asked).toContain('/api/v1/findings/overview'))
    } finally {
      server.events.removeListener('request:start', listener)
    }
    expect(asked.filter((p) => p.startsWith('/api/v1/exposure'))).toEqual([])
  })
})
