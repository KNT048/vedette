// docs/UI.md §2 (#842): pinned entries, collapsible groups remembered per user, single-entry groups as plain items, the icon rail,
// the "new" marks from GET /findings/overview.
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { fireEvent, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { http, HttpResponse } from 'msw'
import axe from 'axe-core'
import { renderApp, expectNoA11yViolations } from '@/test/render'
import { server } from '@/test/server'
import { API } from '@/mocks/http'
import { modulesStore } from '@/mocks/stores'

const mainNav = () => screen.findByRole('navigation', { name: 'Main navigation' })
const off = (...ids: string[]) => modulesStore.update((l) => l.map((m) => (ids.includes(m.id) ? { ...m, enabled: false } : m)))
// A nav link's name, the words of its "new" mark allowed after it ("Incidents new high or critical incidents"): the mock box answers GET /findings/overview.
const named = (label: string) => new RegExp(`^${label}( new .+)?$`)
const region = (button: HTMLElement) => document.getElementById(button.getAttribute('aria-controls')!)!

beforeEach(() => localStorage.clear())

describe('sidebar groups (docs/UI.md §2)', () => {
  it('Home, Findings and Incidents are always there (no Plan entry: its updates are findings); other groups start closed and hidden, the current page opens its own', async () => {
    renderApp('/devices')
    const nav = within(await mainNav())
    for (const name of ['Home', 'Findings', 'Incidents']) expect(await nav.findByRole('link', { name: named(name) })).toBeInTheDocument()
    expect(nav.queryByRole('link', { name: named('Recommended updates'), hidden: true })).toBeNull()
    expect(nav.getByRole('link', { name: named('Incidents') }).closest('[role=group]')).toBeNull() // pinned, in no group
    const assets = await nav.findByRole('button', { name: 'Assets, holds this page' })
    expect(assets).toHaveAttribute('aria-expanded', 'true') // holds /devices
    expect(region(assets)).not.toHaveAttribute('hidden')
    const detect = nav.getByRole('button', { name: 'Detect' })
    expect(detect).toHaveAttribute('aria-expanded', 'false')
    expect(region(detect)).toHaveAttribute('hidden')
    await expectNoA11yViolations()
  })

  it('a closed group\'s links are out of the accessibility tree and the tab order; opening brings them back, closing hides them again', async () => {
    const u = userEvent.setup()
    renderApp('/')
    const nav = within(await mainNav())
    const assets = await nav.findByRole('button', { name: named('Assets') })
    expect(assets).toHaveAttribute('aria-expanded', 'false')
    expect(region(assets)).toHaveAttribute('id', assets.getAttribute('aria-controls'))
    expect(region(assets)).toHaveAttribute('hidden')
    for (const name of ['Devices', 'External exposure']) expect(nav.queryByRole('link', { name: named(name) })).toBeNull()
    // Keyboard: Tab from the closed header goes past the group's links to the next header.
    assets.focus()
    await u.tab()
    expect(document.activeElement?.closest('#' + assets.getAttribute('aria-controls'))).toBeNull()

    await u.click(assets)
    expect(assets).toHaveAttribute('aria-expanded', 'true')
    expect(region(assets)).not.toHaveAttribute('hidden')
    for (const name of ['Devices', 'External exposure']) expect(nav.getByRole('link', { name: named(name) })).toBeVisible()
    await u.tab()
    expect(nav.getByRole('link', { name: named('Devices') })).toHaveFocus()

    await u.click(assets)
    expect(assets).toHaveAttribute('aria-expanded', 'false')
    for (const name of ['Devices', 'External exposure']) expect(nav.queryByRole('link', { name: named(name) })).toBeNull()
  })

  it('opening a group is remembered after a reload; the current group opening by itself is not saved', async () => {
    const u = userEvent.setup()
    const first = renderApp('/')
    const nav = within(await mainNav())
    await u.click(await nav.findByRole('button', { name: 'Detect' }))
    expect(nav.getByRole('button', { name: 'Detect' })).toHaveAttribute('aria-expanded', 'true')
    first.unmount()
    renderApp('/')
    const again = within(await mainNav())
    expect(await again.findByRole('button', { name: 'Detect' })).toHaveAttribute('aria-expanded', 'true')
    expect(again.getByRole('button', { name: 'Assets' })).toHaveAttribute('aria-expanded', 'false')
  })

  it('one group is open at a time; going to a page outside the groups leaves the menu as it is', async () => {
    const u = userEvent.setup()
    renderApp('/devices')
    const nav = within(await mainNav())
    const assets = await nav.findByRole('button', { name: 'Assets, holds this page' })
    const detect = nav.getByRole('button', { name: 'Detect' })
    await u.click(detect)
    expect(detect).toHaveAttribute('aria-expanded', 'true')
    expect(assets).toHaveAttribute('aria-expanded', 'false') // closed over the page shown: its header says so
    expect(assets).toHaveClass('nav-current')
    await u.click(nav.getByRole('link', { name: named('Home') }))
    await waitFor(() => expect(assets).toHaveAccessibleName('Assets'))
    expect(detect).toHaveAttribute('aria-expanded', 'true')
    expect(assets).not.toHaveClass('nav-current')
  })

  it('the group of the page shown closes like any other, and stays closed while the person moves inside it', async () => {
    const u = userEvent.setup()
    renderApp('/devices')
    const nav = within(await mainNav())
    const assets = await nav.findByRole('button', { name: 'Assets, holds this page' })
    await u.click(assets)
    expect(assets).toHaveAttribute('aria-expanded', 'false')
    await u.click(await screen.findByRole('link', { name: 'SRV-AD' }))
    expect(await screen.findByRole('heading', { level: 1, name: /SRV-AD/ }, { timeout: 8000 })).toBeInTheDocument()
    expect(assets).toHaveAttribute('aria-expanded', 'false')
  })

  it('arriving in another group by a link of a page opens that group', async () => {
    const u = userEvent.setup()
    renderApp('/')
    const nav = within(await mainNav())
    await u.click(await nav.findByRole('button', { name: 'Detect' }))
    await u.keyboard('{Control>}k{/Control}')
    await u.keyboard('devices{Enter}')
    expect(await nav.findByRole('button', { name: 'Assets, holds this page' })).toHaveAttribute('aria-expanded', 'true')
    expect(nav.getByRole('button', { name: 'Detect' })).toHaveAttribute('aria-expanded', 'false')
  })

  it('several groups saved by an earlier version: the last one opened is open', async () => {
    localStorage.setItem('vedette.nav.u-admin', JSON.stringify({ rail: false, open: ['assets', 'detect'] }))
    renderApp('/')
    const nav = within(await mainNav())
    expect(await nav.findByRole('button', { name: 'Detect' })).toHaveAttribute('aria-expanded', 'true')
    expect(nav.getByRole('button', { name: 'Assets' })).toHaveAttribute('aria-expanded', 'false')
  })

  it('the second press of a double click on a header never opens the entry that moved under the pointer', async () => {
    renderApp('/')
    const nav = within(await mainNav())
    fireEvent.click(await nav.findByRole('button', { name: 'Assets' }), { detail: 1 })
    fireEvent.click(nav.getByRole('link', { name: named('Devices') }), { detail: 2 })
    expect(screen.queryByRole('heading', { level: 1, name: 'Devices' })).toBeNull()
    expect(nav.getByRole('link', { name: named('Devices') })).not.toHaveAttribute('aria-current')
  })

  it('the logo leads Home', async () => {
    const u = userEvent.setup()
    renderApp('/devices')
    await screen.findByRole('heading', { level: 1, name: 'Devices' })
    await u.click(screen.getAllByRole('link', { name: /^Vedette .*home page$/ })[0]!)
    const nav = within(await mainNav())
    await waitFor(() => expect(nav.getByRole('link', { name: 'Home' })).toHaveAttribute('aria-current', 'page'))
  })

  it('a group with one visible entry is that plain entry, a group with none is not drawn (default v1 box: Preview modules off)', async () => {
    off('honeypot', 'logs', 'response', 'ai', 'reports', 'scan')
    renderApp('/')
    const nav = within(await mainNav())
    // While the module list loads every entry shows; wait for the box's own list, drawn whole (the Assets group is in it): the
    // Detect group going away alone can be seen in a render before the rest of the list is drawn.
    await waitFor(() => {
      expect(nav.queryByRole('button', { name: /Detect/ })).toBeNull()
      expect(nav.getByRole('button', { name: 'Assets' })).toBeInTheDocument()
    })
    expect(nav.getByRole('link', { name: named('Incidents') })).toBeInTheDocument()
    // Search is not a sidebar entry: the top bar's search (⌘K) leads to it on every page, for every role
    expect(nav.queryByRole('link', { name: 'Search' })).toBeNull()
    expect(screen.getByRole('search', { name: 'Search this box' })).toBeInTheDocument()
    expect(nav.queryByRole('button', { name: /AI and reports/ })).toBeNull()
    expect(nav.getByRole('button', { name: 'Assets' })).toBeInTheDocument() // Devices + External exposure + Scans
  })
})

describe('Scans in the main menu (it was Settings › Scanning)', () => {
  it('Scans sits in Assets after External exposure, opens /scans titled Scans; a run opened from it keeps it lit and leads back', async () => {
    renderApp('/scans')
    const nav = within(await mainNav())
    const assets = await nav.findByRole('group', { name: 'Assets' })
    expect(within(assets).getAllByRole('link').map((a) => a.textContent)).toEqual(['Devices', 'External exposure', 'Scans'])
    expect(within(assets).getByRole('link', { name: 'Scans' })).toHaveAttribute('aria-current', 'page')
    expect(await screen.findByRole('heading', { level: 1, name: 'Scans' })).toBeInTheDocument()
    await waitFor(() => expect(document.title).toBe('Scans | Vedette'))
    expect(screen.getByRole('tab', { name: 'Scan policy' })).toBeInTheDocument()
  })

  it('the settings search still finds it and opens it in the main menu; the settings list does not show it otherwise', async () => {
    const u = userEvent.setup()
    renderApp('/settings/general')
    const settings = await screen.findByRole('navigation', { name: 'Settings sections' })
    expect(within(settings).queryByRole('link', { name: /^Scans/ })).toBeNull()
    await u.type(screen.getByRole('searchbox', { name: 'Search settings' }), 'scan window')
    const link = await within(settings).findByRole('link', { name: 'Scans (opens in the main menu)' })
    expect(link).toHaveAttribute('href', '/scans')
    await u.click(link)
    expect(await screen.findByRole('heading', { level: 1, name: 'Scans' })).toBeInTheDocument()
  })
})

// GET /findings/overview with only what the menu reads and Home needs to draw.
const layers = { under_attack: 0, exploited: 2, public_exploit: 1, critical_edge: 0, update_recommended: 6 }
const overview = (findings: string | null, incidents: string | null, more: object = {}) => ({ open: { findings: 9, by_status: layers, news_at: findings }, devices: { total: 30, not_added: 15, by_status: { ...layers, possible: 0 }, affected: layers }, input: 0, possible: { possible: 0, proposals: 0, unchecked: 0, settled: 0 }, first: [], trend: [], trend_start: '2026-10-18', held: [], generated_at: '2026-11-16T00:00:00Z', incidents: { open: 4, urgent: 2, news_at: incidents }, alerts: null, ...more })
const SEEN = 'vedette.nav-seen.u-admin'
const NEW_FINDINGS = 'Findings new urgent findings'
const NEW_INCIDENTS = 'Incidents new high or critical incidents'

describe('the "new" mark of Findings and Incidents', () => {
  it('no number anywhere in the menu; a mark until the list is opened, then none, also after a reload', async () => {
    server.use(http.get(`${API}/findings/overview`, () => HttpResponse.json(overview('2026-11-16T01:00:00Z', '2026-11-16T02:00:00Z'))))
    const u = userEvent.setup()
    const first = renderApp('/')
    const nav = within(await mainNav())
    const findings = await nav.findByRole('link', { name: NEW_FINDINGS }, { timeout: 3000 })
    expect(findings.querySelector('.lucide-triangle-alert')).not.toBeNull()
    expect(nav.getByRole('link', { name: NEW_INCIDENTS })).toBeInTheDocument()
    expect(await mainNav()).not.toHaveTextContent(/\d/)
    expect(nav.getByRole('button', { name: 'Assets' })).toBeInTheDocument() // devices to review are not an alarm
    // WCAG 2.5.3: every name starts with its visible text (axe's label-content-name-mismatch, off by default, is turned on here).
    const r = await axe.run(await mainNav(), { runOnly: ['label-content-name-mismatch'] })
    expect(r.violations.map((v) => v.nodes.map((n) => n.target.join(' ')).join(', '))).toEqual([])
    await u.click(findings)
    await waitFor(() => expect(nav.getByRole('link', { name: 'Findings' }).querySelector('.lucide-triangle-alert')).toBeNull())
    expect(nav.getByRole('link', { name: NEW_INCIDENTS })).toBeInTheDocument() // the other one waits for its own page
    await u.click(nav.getByRole('link', { name: 'Home' }))
    expect(await nav.findByRole('link', { name: 'Findings' })).toBeInTheDocument()
    first.unmount()
    renderApp('/')
    const again = within(await mainNav())
    expect(await again.findByRole('link', { name: NEW_INCIDENTS }, { timeout: 3000 })).toBeInTheDocument()
    expect(again.getByRole('link', { name: 'Findings' })).toBeInTheDocument()
  })

  it('something newer marks it again; the same news, or none, does not', async () => {
    localStorage.setItem(SEEN, JSON.stringify({ '/findings': '2026-11-16T01:00:00Z', '/incidents': '2026-11-16T02:00:00Z' }))
    server.use(http.get(`${API}/findings/overview`, () => HttpResponse.json(overview('2026-11-16T01:00:00Z', '2026-11-16T02:00:01Z'))))
    renderApp('/')
    const nav = within(await mainNav())
    expect(await nav.findByRole('link', { name: NEW_INCIDENTS }, { timeout: 3000 })).toBeInTheDocument()
    expect(nav.getByRole('link', { name: 'Findings' })).toBeInTheDocument()
  })

  it("one incident's page does not clear the mark: the list may hold others", async () => {
    server.use(http.get(`${API}/findings/overview`, () => HttpResponse.json(overview(null, '2026-11-16T02:00:00Z'))))
    renderApp('/incidents/none')
    const nav = within(await mainNav())
    expect(await nav.findByRole('link', { name: NEW_INCIDENTS }, { timeout: 3000 })).toBeInTheDocument()
    expect(nav.getByRole('link', { name: 'Findings' })).toBeInTheDocument()
    expect(localStorage.getItem(SEEN)).toBeNull()
  })

  it('an older box that says no time shows no mark', async () => {
    let calls = 0
    server.use(http.get(`${API}/findings/overview`, () => { calls++; return HttpResponse.json(overview(null, null, { incidents: { open: 4, urgent: 2 } })) }))
    renderApp('/devices')
    const nav = within(await mainNav())
    await waitFor(() => expect(calls).toBeGreaterThan(0))
    expect(nav.getByRole('link', { name: 'Findings' })).toBeInTheDocument()
    expect(nav.getByRole('link', { name: 'Incidents' })).toBeInTheDocument()
  })

  it('the rail carries the mark on the icon, with its meaning in the name', async () => {
    server.use(http.get(`${API}/findings/overview`, () => HttpResponse.json(overview('2026-11-16T01:00:00Z', null))))
    localStorage.setItem('vedette.nav.u-admin', JSON.stringify({ rail: true, open: [] }))
    renderApp('/')
    const nav = within(await mainNav())
    expect((await nav.findByRole('link', { name: NEW_FINDINGS }, { timeout: 3000 })).querySelector('.lucide-triangle-alert')).not.toBeNull()
    expect(nav.getByRole('link', { name: 'Devices' })).toHaveAccessibleName('Devices')
  })

  it('a kept answer is asked again every few seconds on any page, and the mark follows', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    try {
      let calls = 0
      server.use(http.get(`${API}/findings/overview`, () => {
        calls++
        return HttpResponse.json(overview(calls === 1 ? null : '2026-11-16T01:00:00Z', null, { stale: calls === 1 }))
      }))
      renderApp('/incidents')
      const nav = within(await mainNav())
      await waitFor(() => expect(calls).toBe(1))
      expect(await nav.findByRole('link', { name: 'Findings' })).toBeInTheDocument()
      await vi.advanceTimersByTimeAsync(3_000)
      expect(await nav.findByRole('link', { name: NEW_FINDINGS })).toBeInTheDocument()
      const asked = calls
      await vi.advanceTimersByTimeAsync(30_000) // fresh now: back to once a minute
      expect(calls).toBe(asked)
    } finally {
      vi.useRealTimers()
    }
  })
})

describe('icon rail', () => {
  it('"Collapse menu" turns the list into named icons and is remembered', async () => {
    const u = userEvent.setup()
    const first = renderApp('/')
    await u.click(await screen.findByRole('button', { name: 'Collapse menu' }))
    expect(screen.getByRole('button', { name: 'Expand menu' })).toHaveFocus() // pressed again by the same key
    expect(screen.getByRole('button', { name: 'Expand menu' }).closest('header')).toBeNull() // it belongs to the menu
    const nav = within(await mainNav())
    expect(nav.queryByRole('button', { name: 'Assets' })).toBeNull() // groups flatten
    expect(nav.getByRole('group', { name: 'Assets' })).toBeInTheDocument()
    expect(nav.getByRole('link', { name: named('Devices') })).toBeInTheDocument()
    first.unmount()
    renderApp('/')
    expect(await screen.findByRole('button', { name: 'Expand menu' })).toBeInTheDocument()
    await expectNoA11yViolations()
  })

  it('a rail link focused by keyboard shows its tooltip but is not described by it (its name already says it)', async () => {
    localStorage.setItem('vedette.nav.u-admin', JSON.stringify({ rail: true, open: [] }))
    const u = userEvent.setup()
    renderApp('/')
    const nav = within(await mainNav())
    const home = await nav.findByRole('link', { name: 'Home' })
    home.focus()
    await u.keyboard('{Shift>}{Tab}{/Shift}{Tab}') // a keyboard focus, as Radix opens tooltips on focus-visible
    expect(await screen.findByRole('tooltip')).toHaveTextContent('Home')
    expect(home).not.toHaveAttribute('aria-describedby')
  })
})

describe('phone drawer', () => {
  it('Esc gives focus back to "Open menu"; a link closes it', async () => {
    const u = userEvent.setup()
    renderApp('/')
    const open = await screen.findByRole('button', { name: 'Open menu' })
    await u.click(open)
    const drawer = await screen.findByRole('dialog', { name: 'Main navigation' })
    expect(within(drawer).getByRole('link', { name: 'Home' })).toBeInTheDocument()
    await u.keyboard('{Escape}')
    expect(screen.queryByRole('dialog', { name: 'Main navigation' })).toBeNull()
    expect(open).toHaveFocus()
    await u.click(open)
    await u.click(within(await screen.findByRole('dialog', { name: 'Main navigation' })).getByRole('link', { name: named('Findings') }))
    expect(screen.queryByRole('dialog', { name: 'Main navigation' })).toBeNull()
    // The Findings page's own heading: Home's stays on screen while the lazy Findings route loads, so any h1 could be Home's, about to go.
    expect(await screen.findByRole('heading', { level: 1, name: /finding/i })).toBeInTheDocument()
  })
})

describe('sign out', () => {
  it('a refusal is said and the person stays signed in', async () => {
    server.use(http.post(`${API}/auth/logout`, () => HttpResponse.json({ error: { code: 'server_busy', message: 'The box is busy.' } }, { status: 503 })))
    const u = userEvent.setup()
    renderApp('/')
    const nav = await mainNav()
    const account = await waitFor(() => { const b = document.querySelector<HTMLElement>('button[aria-haspopup="menu"].w-full'); if (!b) throw new Error('account'); return b })
    await u.click(account)
    await u.click(await screen.findByRole('menuitem', { name: 'Sign out' }))
    expect(await screen.findByText('The box is busy.')).toBeInTheDocument()
    expect(nav).toBeInTheDocument()
  })
})
