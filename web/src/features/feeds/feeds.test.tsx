import { afterEach, describe, expect, it, vi } from 'vitest'
import { cleanup, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { http, HttpResponse } from 'msw'
import { renderApp, expectNoA11yViolations } from '@/test/render'
import { eachOption } from '@/test/formMatrix'
import { server } from '@/test/server'
import { api } from '@/lib/api'
import { guideOf } from '@/lib/guides'
import { briefOfVuln } from './briefSamples'
import { assetsStore, modulesStore, sessionStore } from '@/mocks/stores'
import { records as modelRecords } from '@/features/findings/modelMocks'
import { inventorySettingsStore } from '@/features/inventory/mocks'

/** External exposure off: Home has only the devices' fixes to order (the sample's public targets add a finding of their own to
 *  the open count and to Home's order). */
const noPublicAddresses = () => modulesStore.update((l) => l.map((m) => (m.id === 'exposure' ? { ...m, enabled: false } : m)))

/** Settings → Feeds: opens a feed's drawer from its row (the row's name is its button) and returns the drawer. */
async function openFeed(name: string) {
  await userEvent.click(await screen.findByRole('button', { name: `Open ${name}` }, { timeout: 5000 }))
  return screen.findByRole('dialog', { name })
}

describe('feeds: home (S-FEED-1, S-FEED-2)', () => {
  // The first-run card remembers per user in this browser (#825): each test starts as a new visitor.
  afterEach(() => { for (const k of Object.keys(localStorage)) if (k.startsWith('vedette.home.')) localStorage.removeItem(k) })

  it('shows the answer line and the hot board from real KEV data, a11y clean', async () => {
    renderApp('/')
    // the headline is the next action; its name starts with "Today" for a screen reader
    expect(await screen.findByRole('heading', { level: 1, name: /^Today: / })).toBeInTheDocument()
    expect(screen.queryByRole('textbox', { name: 'CVE, product, IP or domain' })).toBeNull() // Home has no search box; Lookup has
    const hot = await screen.findByRole('region', { name: 'Newly exploited' })
    expect((await within(hot).findAllByRole('listitem')).length).toBeGreaterThan(1)
    await expectNoA11yViolations()
  })

  it('Home at a glance comes from one read: the next fix is the headline, the posture counts once, the fixes after it open onto their CVEs, the queue links to its lists', async () => {
    noPublicAddresses() // the devices' fixes alone (the public addresses' issues: homePublic.test.tsx)
    const seen: string[] = []
    server.events.on('request:start', ({ request }) => { seen.push(new URL(request.url).pathname) })
    renderApp('/')
    // the headline: the first fix, on its device, and the one primary action that opens it
    const h1 = await screen.findByRole('heading', { level: 1, name: /^Today: .+ on .+$/ })
    expect(within(h1).getByRole('link')).toHaveAttribute('href', expect.stringMatching(/^\/devices\//))
    expect(screen.getByRole('link', { name: 'Open the fix' })).toHaveAttribute('href', expect.stringMatching(/^\/findings\/.+/))
    // the posture: open findings with the trend and the urgency split (each part filters Findings), severity, devices
    const posture = await screen.findByRole('region', { name: 'Your posture' })
    expect(within(posture).getByRole('img', { name: /^Open findings over 30 days: \d+ then, \d+ now$/ })).toBeInTheDocument()
    expect(within(posture).getByRole('img', { name: /^Open findings by urgency: / })).toBeInTheDocument()
    expect(within(posture).getByRole('button', { name: /^Exploited ?\d+$/ })).toBeInTheDocument()
    expect(within(posture).getByRole('link', { name: /^of \d+ devices?$/ })).toHaveAttribute('href', '/devices')
    expect(await within(posture).findByRole('img', { name: /^Open findings by severity: \d+ Critical/ })).toBeInTheDocument()
    // the queue: each kind of work leads to the list that holds it
    const waiting = screen.getByRole('list', { name: 'Needs review' })
    expect(within(waiting).getByRole('link', { name: /open incidents?$/ })).toHaveAttribute('href', '/incidents?tab=open&kind=every') // every kind: the count is every open incident
    expect(within(waiting).getByRole('link', { name: /high or critical$/ })).toHaveAttribute('href', '/incidents?tab=open&severity=urgent&kind=every')
    expect(within(waiting).getByRole('link', { name: /alerts? not delivered/ })).toHaveAttribute('href', '/settings/channels/history')
    expect(within(waiting).getByRole('link', { name: /devices? found, not added$/ })).toHaveAttribute('href', '/devices?tab=review')
    // After that: the fixes after the headline's, in the shared rows; a row opens onto its CVEs, each with its severity
    const after = screen.getByRole('region', { name: 'After that' })
    // the rows are siblings (no element around each), which is what draws the hairline between two of them
    const fixRows = [...after.querySelectorAll('.lt-fix')].map((b) => b.parentElement!)
    expect(new Set(fixRows.map((f) => f.parentElement))).toHaveProperty('size', 1)
    expect(fixRows.length).toBeGreaterThan(1)
    const fixes = within(within(after).getByRole('region', { name: 'The next fixes' })).getAllByRole('button', { expanded: false })
    expect(fixes.length).toBeGreaterThan(0)
    expect(fixes.length).toBeLessThanOrEqual(4)
    await userEvent.click(fixes[0]!)
    const cves = within(after).getByRole('group')
    expect(cves.querySelector('[data-band]')).not.toBeNull()
    expect(within(cves).getByRole('link', { name: /in Findings$/ })).toHaveAttribute('href', expect.stringMatching(/^\/findings\?tab=device&device=/))
    expect(within(after).getByRole('link', { name: /^All \d+ open findings?$/ })).toHaveAttribute('href', '/findings?tab=device&status=all')
    expect(within(after).queryByText(/^0\.0$/)).toBeNull()
    // Home reads the overview once; the shell's badges share the same read, and nothing lists every finding just to count them.
    expect(seen.filter((p) => p === '/api/v1/findings/overview')).toHaveLength(1)
    expect(seen).not.toContain('/api/v1/findings/summary')
    expect(seen).not.toContain('/api/v1/findings')
    expect(seen).not.toContain('/api/v1/inventory/devices')
    expect(seen).not.toContain('/api/v1/notify/incidents')
    server.events.removeAllListeners()
    expect(screen.queryByRole('tablist')).not.toBeInTheDocument()
    await expectNoA11yViolations()
  })

  it('Home counts the findings Vedette holds open, with their causes', async () => {
    const { overview } = await import('@/features/findings/modelMocks')
    server.use(http.get('*/api/v1/findings/overview', () => HttpResponse.json({ ...overview(),
      held: [{ cause: 'line_not_stated', count: 2 }, { cause: 'no_proof', count: 1 }] })))
    renderApp('/')
    const line = await screen.findByTestId('home-held')
    // one line; the causes are the row's hover text
    const link = within(line).getByRole('link', { name: '3 findings kept open' })
    expect(link).toHaveAttribute('href', '/findings?tab=device&status=all')
    expect(link).toHaveAttribute('title', expect.stringContaining('2: no fix is stated for this release line'))
    expect(link).toHaveAttribute('title', expect.stringContaining('1: nothing states this version is not affected'))
  })

  it('the trend line says the change since the first day', async () => {
    const { overview } = await import('@/features/findings/modelMocks')
    server.use(http.get('*/api/v1/findings/overview', () => {
      const v = overview()
      return HttpResponse.json({ ...v, trend: v.trend.map((_, i) => (i === v.trend.length - 1 ? 49 : 0)) })
    }))
    renderApp('/')
    expect(await screen.findByText(/^\+49 since \d{1,2} [A-Z][a-z]{2,3}$/)).toHaveAttribute('title', '0 open then')
    expect(screen.queryByText(/more than 30 days ago/)).toBeNull()
  })

  it('a box installed today has no trend before its install: no "was 0 on 25 Oct"', async () => {
    const { overview } = await import('@/features/findings/modelMocks')
    const { dayOf } = await import('@/lib/format')
    server.use(http.get('*/api/v1/findings/overview', () => {
      const v = overview()
      // the box began keeping findings today (the organization's day of the answer)
      return HttpResponse.json({ ...v, trend: v.trend.map((_, i) => (i === v.trend.length - 1 ? 3 : 0)), trend_start: dayOf(v.generated_at) })
    }))
    renderApp('/')
    expect(await screen.findByText(/^Counting since \d{1,2} [A-Z][a-z]{2} \d{4}, when this box began keeping findings$/)).toBeInTheDocument()
    expect(screen.queryByText(/^Up 3 since/)).toBeNull()
    expect(screen.queryByRole('img', { name: /^Open findings over/ })).toBeNull()
  })

  it('a box that began inside the 30 days counts from its start, when it held none: "+4,597", as that week\'s report says', async () => {
    const { overview } = await import('@/features/findings/modelMocks')
    const { dayOf } = await import('@/lib/format')
    server.use(http.get('*/api/v1/findings/overview', () => {
      const v = overview()
      const n = v.trend.length
      // the box began 4 days before the answer: 2,276 open at the end of its first day, 4,597 now
      const [y, m, d] = dayOf(v.generated_at).split('-').map(Number) as [number, number, number]
      const start = new Date(Date.UTC(y, m - 1, d - 4)).toISOString().slice(0, 10)
      const counts = [2276, 2562, 4551, 4597, 4597]
      return HttpResponse.json({ ...v, trend: v.trend.map((_, i) => (i < n - 5 ? 0 : counts[i - (n - 5)]!)), trend_start: start })
    }))
    renderApp('/')
    expect(await screen.findByText(/^\+4,597 since \d{1,2} [A-Z][a-z]{2,3}$/)).toHaveAttribute('title', expect.stringMatching(/when this box began keeping findings$/))
    expect(screen.queryByText(/^\+2,321 since/)).toBeNull()
  })

  it('the devices count counts the box: 3 findings on the box are on 1 device, never on 0 devices', async () => {
    const { overview } = await import('@/features/findings/modelMocks')
    server.use(http.get('*/api/v1/findings/overview', () => {
      const v = overview()
      const none = { under_attack: 0, exploited: 0, public_exploit: 0, critical_edge: 0, update_recommended: 0 }
      return HttpResponse.json({ ...v, open: { findings: 3, by_status: { ...none, critical_edge: 3 } },
        devices: { ...v.devices, by_status: { ...none, possible: 0 }, affected: { ...none, critical_edge: 1 }, affected_not_added: 0, affected_public: 0 } })
    }))
    renderApp('/')
    const posture = await screen.findByRole('region', { name: 'Your posture' })
    expect(posture.textContent).toMatch(/Devices affected1of \d+ devices/)
  })

  it('the trend reads day by day from the keyboard (#825)', async () => {
    renderApp('/')
    const chart = await screen.findByRole('img', { name: /^Open findings over 30 days/ })
    chart.focus()
    expect(await screen.findByText(/^Now: \d+ open$/)).toBeInTheDocument()
    await userEvent.keyboard('{Home}')
    expect(screen.getByText(/^\d{1,2} [A-Z][a-z]{2}: \d+ open$/)).toBeInTheDocument()
  })

  it('with Notifications off there is no alert or incident line, never a 0 that means "unknown" (#825)', async () => {
    modulesStore.update((l) => l.map((m) => (m.id === 'notify' ? { ...m, enabled: false } : m)))
    renderApp('/')
    await screen.findByRole('region', { name: 'Your posture' })
    const waiting = screen.getByRole('region', { name: 'Needs review' })
    expect(within(waiting).queryByRole('link', { name: /alerts? (not delivered|sent)/ })).toBeNull()
    expect(within(waiting).queryByRole('link', { name: /incidents?/ })).toBeNull()
  })

  it('nothing open: the good-news headline, no list of fixes (#825)', async () => {
    modelRecords.set([])
    noPublicAddresses()
    renderApp('/')
    // the sample has devices Vedette cannot check yet (cameras with no firmware version): the claim names its scope
    expect(await screen.findByRole('heading', { level: 1, name: 'Today: No open findings on the checked devices' })).toBeInTheDocument()
    expect(screen.queryByRole('region', { name: 'After that' })).toBeNull()
  })

  it('first run: the steps instead of tiles of zeros; a device is added right on Home; done steps say so (#825, docs/UI.md §0)', async () => {
    modelRecords.set([])
    assetsStore.set([])
    renderApp('/')
    const card = await screen.findByRole('region', { name: 'Get started' })
    expect(screen.queryByRole('region', { name: 'Your posture' })).toBeNull()
    // No device known yet: Newly exploited never claims a product is not on your devices; it says why it cannot tell.
    const hot = await screen.findByRole('region', { name: 'Newly exploited' })
    await within(hot).findAllByRole('listitem')
    expect(within(hot).queryByRole('region', { name: 'Not on your devices' })).toBeNull()
    expect(within(hot).queryByText('No', { exact: true })).toBeNull()
    expect(within(card).getByText('Find your devices')).toBeInTheDocument()
    expect(await within(card).findByText('Get alerts')).toBeInTheDocument()
    // Two-step sign-in is asked once, in the top bar on every page, so the card does not list it again.
    expect(await screen.findByRole('button', { name: 'Turn on two-step sign-in' })).toBeInTheDocument()
    expect(within(card).queryByText('Turn on two-step sign-in')).toBeNull()
    // A step not done yet links to its exact place; a done one says so instead.
    const alerts = within(card).getByText('Get alerts').closest('li')!
    expect(within(alerts).queryByRole('link', { name: 'Set up alerts' }) ?? within(alerts).getByText('An alert channel is on.')).toBeInTheDocument()
    // The card holds the alert step, so its notice is not shown twice.
    expect(screen.queryByRole('link', { name: 'Set up an alert channel' })).toBeNull()
    await userEvent.click(within(card).getByRole('button', { name: 'Add a device' }))
    expect(await screen.findByRole('dialog', { name: /Add a device/ })).toBeInTheDocument()
    await expectNoA11yViolations()
  })

  it('first run: the network range is added right on Home with the scope commitment, then scanned now in place (#825, #860, docs/UI.md §0.1)', async () => {
    modelRecords.set([])
    assetsStore.set([])
    const sent: unknown[] = []
    const runs: string[] = []
    server.events.on('request:start', async ({ request }) => {
      if (request.method === 'POST' && request.url.endsWith('/scanning/safety/ranges')) sent.push(await request.clone().json())
      if (request.method === 'POST' && request.url.endsWith('/scanning/engines/nmap-discovery/run')) runs.push(await request.clone().text())
    })
    renderApp('/')
    const card = await screen.findByRole('region', { name: 'Get started' })
    // The sample box already has ranges in its scope: the step says so and when they are scanned, instead of asking for a range again.
    const step = (await within(card).findByText(/^Range set: 192\.168\.10\.0\/24, 192\.168\.20\.0\/24\. Next scan .+, or scan it now\.$/)).closest('li')!
    await userEvent.click(within(step).getByRole('button', { name: 'Add a range' }))
    const dlg = await screen.findByRole('dialog', { name: 'Set the network range' })
    const input = await within(dlg).findByLabelText('Network range')
    // the whole scope has one editor: the dialog links to it
    expect(within(dlg).getByRole('link', { name: 'Edit every range, the scan window and exclusions' })).toHaveAttribute('href', '/scans?tab=policy#scope')
    await userEvent.click(within(dlg).getByRole('button', { name: 'Add range' }))
    expect(await within(dlg).findByText('Write the range, for example 192.168.1.0/24.')).toBeInTheDocument()
    await userEvent.type(input, '192.168.77.9/24')
    await userEvent.click(within(dlg).getByRole('button', { name: 'Add range' }))
    expect(await within(dlg).findByText('Tick to confirm the ranges before adding one.')).toBeInTheDocument()
    expect(sent).toHaveLength(0)
    await userEvent.click(within(dlg).getByRole('checkbox', { name: 'I confirm these networks, and the devices I include, belong to my company and I am allowed to scan them.' }))
    await expectNoA11yViolations()
    await userEvent.click(within(dlg).getByRole('button', { name: 'Add range' }))
    expect(await screen.findByText('192.168.77.0/24 added. Scan it now from Get started, or Vedette scans it in its next window.')).toBeInTheDocument()
    await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Set the network range' })).toBeNull())
    expect(sent).toEqual([expect.objectContaining({ range: '192.168.77.9/24', confirm: true, shown_ranges: expect.any(Array) })])
    // The toast's promise holds: the step names the new range and "Scan network now" starts the sweep (#850), whatever the window.
    expect(await within(card).findByText(/^Range set: .*192\.168\.77\.0\/24\. Next scan/)).toBeInTheDocument()
    expect(runs).toHaveLength(0)
    await userEvent.click(within(card).getByRole('button', { name: 'Scan network now' }))
    expect(await screen.findByText('Scan started. Devices appear on Home and under Devices as they are found.')).toBeInTheDocument()
    expect(runs).toEqual(['{}'])
    expect(await within(card).findByText(/^Scanning .*192\.168\.77\.0\/24 now\. Devices appear here as they are found\.$/)).toBeInTheDocument()
    expect(within(card).queryByRole('button', { name: 'Scan network now' })).toBeNull()
    server.events.removeAllListeners()
  })

  it('first run: ranges not confirmed yet lead straight to the one scope editor, Scans › Scan policy', async () => {
    modelRecords.set([])
    assetsStore.set([])
    inventorySettingsStore.update((st) => ({ ...st, scope_confirmed_at: null }))
    renderApp('/')
    const card = await screen.findByRole('region', { name: 'Get started' })
    const link = await within(card).findByRole('link', { name: 'Confirm the scope' }, { timeout: 5000 })
    expect(link).toHaveAttribute('href', '/scans?tab=policy#scope-confirm')
    expect(link.closest('p')).toHaveTextContent(/^On Scans: Confirm the scope$/)
  })

  it('first run: a public range is refused at the field, nothing added (#825, #860)', async () => {
    modelRecords.set([])
    assetsStore.set([])
    renderApp('/')
    const card = await screen.findByRole('region', { name: 'Get started' })
    await userEvent.click(await within(card).findByRole('button', { name: 'Add a range' }))
    const dlg = await screen.findByRole('dialog', { name: 'Set the network range' })
    await userEvent.type(await within(dlg).findByLabelText('Network range'), '8.8.8.0/24')
    await userEvent.click(within(dlg).getByRole('checkbox'))
    await userEvent.click(within(dlg).getByRole('button', { name: 'Add range' }))
    expect(await within(dlg).findByLabelText('Network range')).toHaveAttribute('aria-invalid', 'true')
    expect(screen.getByRole('dialog', { name: 'Set the network range' })).toBeInTheDocument()
  })

  it('first run: a viewer sees the steps but cannot add a device (#825)', async () => {
    modelRecords.set([])
    assetsStore.set([])
    renderApp('/', { role: 'viewer' })
    const card = await screen.findByRole('region', { name: 'Get started' })
    expect(within(card).getByRole('button', { name: 'Add a device' })).toBeDisabled()
    // The reason is on the page, not only in a tooltip touch and keyboard cannot reach.
    expect(within(card).getByText('Requires Operator role')).toBeInTheDocument()
    expect(within(card).queryByRole('button', { name: 'Set the network range' })).toBeNull()
    expect(within(card).queryByRole('button', { name: 'Scan network now' })).toBeNull()
  })

  it('first run: a box with no range keeps "Set the network range" (#825)', async () => {
    modelRecords.set([])
    assetsStore.set([])
    server.use(http.get('*/api/v1/scanning', () => HttpResponse.json({ error: { code: 'x', message: 'Not available.' } }, { status: 503 })))
    renderApp('/')
    const card = await screen.findByRole('region', { name: 'Get started' })
    expect(within(card).getByText('Give Vedette your network range to scan, or add a device by hand.')).toBeInTheDocument()
    expect(within(card).getByRole('button', { name: 'Set the network range' })).toBeInTheDocument()
  })

  it('first run on a phone: "In your network?" says "No devices yet", never a guessed No (#825)', async () => {
    modelRecords.set([])
    assetsStore.set([])
    vi.stubGlobal('matchMedia', (q: string) => ({ matches: q.includes('max-width'), media: q, addEventListener: () => {}, removeEventListener: () => {} }))
    try {
      renderApp('/')
      await screen.findByRole('region', { name: 'Get started' })
      const hot = await screen.findByRole('region', { name: 'Newly exploited' })
      await userEvent.click(await within(hot).findByRole('button', { name: /^See (all|the) \d+ newly exploited products?$/ }))
      const drawer = await screen.findByRole('dialog', { name: 'Newly exploited' })
      // nothing is called "not on your devices" while Vedette knows no device; what it cannot tell says why
      expect(within(drawer).queryByRole('region', { name: 'Not on your devices' })).toBeNull()
      const unchecked = within(drawer).queryByRole('region', { name: 'Not checked' })
      if (unchecked) expect(unchecked).toHaveTextContent('Vedette knows no device yet, so it cannot find these.')
    } finally {
      vi.unstubAllGlobals()
    }
  })

  it('on a box that never fetched a feed, Home at a glance claims nothing: no green 0, no "nothing exploited" (#825)', async () => {
    modelRecords.set([])
    noPublicAddresses()
    server.use(http.get('*/api/v1/feeds/status', () => HttpResponse.json({ generated_at: '1970-01-01T00:00:00Z', kev_catalog_version: '', sources: [], inventory_on: true })))
    renderApp('/')
    const glance = await screen.findByRole('region', { name: 'Your posture' })
    expect(await screen.findByText(/No exploited list has been fetched yet, so Vedette cannot say whether anything you run is exploited\./)).toBeInTheDocument()
    expect(screen.queryByText('No open findings')).toBeNull()
    expect(glance.querySelector('.text-ok, .bg-ok')).toBeNull()
  })

  it('first run has no Hide (the card is the only way forward); after it, Hide keeps the card away (#825, docs/UI.md §0)', async () => {
    modelRecords.set([])
    const devices = assetsStore.get()
    assetsStore.set([])
    renderApp('/')
    const card = await screen.findByRole('region', { name: 'Get started' })
    expect(await within(card).findByText('Get alerts')).toBeInTheDocument()
    expect(within(card).queryByRole('button', { name: 'Hide' })).toBeNull()
    cleanup()
    // Devices found: the card stays for the person who saw it with steps to do, until Hide (every step done here: it says so).
    assetsStore.set(devices)
    renderApp('/')
    const after = await screen.findByRole('region', { name: /^(Get started|You're set up)$/ })
    await userEvent.click(within(after).getByRole('button', { name: 'Hide' }))
    await waitFor(() => expect(screen.queryByRole('region', { name: /^(Get started|You're set up)$/ })).toBeNull())
    cleanup()
    renderApp('/')
    await screen.findByRole('region', { name: 'Your posture' })
    expect(screen.queryByRole('region', { name: 'Get started' })).toBeNull()
  })

  it('the overview failing shows its error, the rest of Home still works', async () => {
    server.use(http.get('*/api/v1/findings/overview', () => HttpResponse.json({ error: { code: 'x', message: 'The overview is not available.' } }, { status: 503 })))
    renderApp('/')
    expect(await screen.findByText('The overview is not available.')).toBeInTheDocument()
    expect(await screen.findByRole('region', { name: 'Newly exploited' })).toBeInTheDocument()
  })

  it('"I have this" adds a manual device', async () => {
    const manual = () => assetsStore.get().filter((a) => a.origin === 'manual').length // Home's device count may seed the box's own row
    const before = manual()
    renderApp('/')
    const buttons = await screen.findAllByRole('button', { name: 'I have this' })
    await userEvent.click(buttons[0]!)
    expect(await screen.findByText('Alerts on for this product')).toBeInTheDocument()
    expect(manual()).toBe(before + 1)
    // what the box holds now, and the way to the finding, never a claim that the CVE became one before the match says so
    expect(await screen.findByText(/^Saved: you run .+\. Vedette added it as a device declared by you and alerts you on new exploited vulnerabilities in it\./)).toBeInTheDocument()
    expect(screen.getByRole('button', { name: /^Open CVE-\d{4}-\d+$/ })).toBeInTheDocument()
    expect(screen.queryByText(/is now a finding/)).toBeNull()
  })

  it('"I have this" that the box did not record says "Not saved"', async () => {
    const item = { id: 'v|p9', key: 'v|p9', text: 'Asked Plugin has a vulnerability', date_added: '2026-12-05', cve: 'CVE-2026-70009', answer: null }
    server.use(
      http.get('*/api/v1/feeds/weekly', () => HttpResponse.json({ items: [item] })),
      http.post('*/api/v1/feeds/weekly/:id', () => HttpResponse.json({ items: [item] })),
    )
    renderApp('/')
    const asks = await screen.findByRole('region', { name: 'Do you run these?' })
    await userEvent.click(within(asks).getByRole('button', { name: 'I have this' }))
    expect(await screen.findByText('Not saved: the box did not record your answer. Try again.')).toBeInTheDocument()
  })

  it('a viewer cannot press "I have this"', async () => {
    renderApp('/', { role: 'viewer' })
    const buttons = await screen.findAllByRole('button', { name: 'I have this' })
    expect(buttons[0]).toBeDisabled()
  })

  it('with inventory off Newly exploited says why it cannot tell (S-CORE-1)', async () => {
    modulesStore.update((l) => l.map((m) => (m.id === 'inventory' ? { ...m, enabled: false } : m)))
    renderApp('/')
    const hot = await screen.findByRole('region', { name: 'Newly exploited' })
    await userEvent.click(await within(hot).findByRole('button', { name: /^See (all|the) \d+ newly exploited products?$/ }))
    const drawer = await screen.findByRole('dialog', { name: 'Newly exploited' })
    // with the inventory off nothing is claimed found or not found: the products are questions, or not checked, saying why
    expect(within(drawer).queryByRole('region', { name: 'On your devices' })).toBeNull()
    expect(within(drawer).queryByRole('region', { name: 'Not on your devices' })).toBeNull()
    const unchecked = within(drawer).queryByRole('region', { name: 'Not checked' })
    if (unchecked) expect(unchecked).toHaveTextContent('The device inventory is off, so Vedette cannot tell whether you run these.')
  })

  it('a server error shows the message and a retry button', async () => {
    server.use(http.get('*/api/v1/feeds/hot', () => HttpResponse.json({ error: { code: 'x', message: 'The data service is not responding.' } }, { status: 503 })))
    renderApp('/')
    expect(await screen.findByText('The data service is not responding.')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Try again' })).toBeInTheDocument()
  })

  it('Newly exploited is grouped by what Vedette knows: found (with its finding), asked (with the two answers), not on your devices (closed)', async () => {
    const cve = (n: number) => ({ cve: `CVE-2026-7000${n}`, date_added: '2026-12-05', ransomware: false, epss: 0.1, has_template: false })
    const row = (n: number, display: string, you: 'yes' | 'maybe' | 'no') => ({ key: `v|p${n}`, vendor: 'v', product: `p${n}`, display, cves: [cve(n)], max_epss: 0.1, max_epss_delta: null, has_template: false, ransomware: false, you_have: you, matched_assets: you === 'no' ? [] : ['a-fw01'] })
    const rows = [row(1, 'Found Server', 'yes'), row(2, 'Asked Plugin', 'no'), row(3, 'Absent Mail', 'no'), row(4, 'Absent Two', 'no'), row(5, 'Absent Three', 'no'), row(6, 'Absent Four', 'no'), row(7, 'Absent Five', 'no')]
    server.use(
      http.get('*/api/v1/feeds/hot', () => HttpResponse.json({ window: '7d', rows, latest: null })),
      http.get('*/api/v1/feeds/weekly', () => HttpResponse.json({ items: [{ id: 'v|p2', key: 'v|p2', text: 'Asked Plugin has a vulnerability', date_added: '2026-12-05', cve: 'CVE-2026-70002', answer: null }] })),
    )
    renderApp('/')
    const hot = await screen.findByRole('region', { name: 'Newly exploited' })
    const yours = await within(hot).findByRole('region', { name: 'On your devices' })
    expect(within(yours).getByRole('link', { name: 'Open finding' })).toHaveAttribute('href', '/findings?q=CVE-2026-70001')
    expect(within(yours).queryByRole('button', { name: 'I have this' })).toBeNull()
    const asks = within(hot).getByRole('region', { name: 'Do you run these?' })
    expect(asks).toHaveTextContent('Scans and agents cannot see every web app, plugin or appliance.')
    expect(within(asks).getByRole('button', { name: 'I have this' })).toBeInTheDocument()
    expect(within(asks).getByRole('button', { name: 'Not relevant' })).toBeInTheDocument()
    // the products not on your devices are not on Home; "See all" names what it counts and lists them closed
    expect(within(hot).queryByText('Absent Mail')).toBeNull()
    await userEvent.click(within(hot).getByRole('button', { name: 'See all 7 newly exploited products' }))
    const drawer = await screen.findByRole('dialog', { name: 'Newly exploited' })
    const absent = within(drawer).getByRole('region', { name: 'Not on your devices' })
    expect(within(absent).queryByText('Absent Mail')).toBeNull()
    await userEvent.click(within(absent).getByRole('button', { name: /Not on your devices/ }))
    expect(within(absent).getByText('Absent Mail')).toBeInTheDocument()
    expect(within(drawer).getAllByRole('button', { name: 'I have this' })).toHaveLength(1) // the answers live only in Do you run these?
  })

  it('the 24 hours view of Newly exploited is a subset of the 7 days view: last week\'s questions do not come back as rows', async () => {
    const day = (ago: number) => new Date(Date.now() - ago * 86_400_000).toISOString().slice(0, 10)
    const cve = (n: number, ago: number) => ({ cve: `CVE-2026-7100${n}`, date_added: day(ago), ransomware: false, epss: 0.1, has_template: false })
    const row = (n: number, display: string, you: 'yes' | 'no', ago: number) => ({ key: `v|q${n}`, vendor: 'v', product: `q${n}`, display, cves: [cve(n, ago)], max_epss: 0.1, max_epss_delta: null, has_template: false, ransomware: false, you_have: you, matched_assets: you === 'no' ? [] : ['a-fw01'] })
    const ask = (n: number, ago: number) => ({ id: `v|q${n}`, key: `v|q${n}`, text: `Plugin ${n} has a vulnerability`, date_added: day(ago), cve: `CVE-2026-7100${n}`, answer: null })
    const all = [row(1, 'Found Server', 'yes', 0), row(2, 'Fresh Plugin', 'no', 0)]
    server.use(
      http.get('*/api/v1/feeds/hot', ({ request }) => HttpResponse.json({ window: new URL(request.url).searchParams.get('window'), rows: new URL(request.url).searchParams.get('window') === '24h' ? all : [...all, row(3, 'Old Plugin', 'no', 4)], latest: null })),
      http.get('*/api/v1/feeds/weekly', () => HttpResponse.json({ items: [ask(2, 0), ask(4, 3), ask(5, 5)] })),
    )
    renderApp('/')
    const hot = await screen.findByRole('region', { name: 'Newly exploited' })
    const asks7 = await within(hot).findByRole('region', { name: 'Do you run these?' })
    expect(within(asks7).getByText('Plugin 4')).toBeInTheDocument()
    await userEvent.click(within(hot).getByRole('button', { name: '24 hours' }))
    await waitFor(() => expect(within(hot).queryByText('Plugin 4')).toBeNull())
    const asks24 = within(hot).getByRole('region', { name: 'Do you run these?' })
    expect(within(asks24).getByText('Fresh Plugin')).toBeInTheDocument()
    expect(within(asks24).queryByText('Plugin 5')).toBeNull()
    expect(within(asks24).queryByText('Old Plugin')).toBeNull()
    expect(within(hot).getByRole('region', { name: 'On your devices' })).toHaveTextContent('Found Server')
  })

  it('no Vietnamese text on the page', async () => {
    renderApp('/')
    await screen.findByRole('region', { name: 'Newly exploited' })
    expect(document.body.textContent).not.toMatch(/[ăâđêôơưạảấầẩẫậắằẳẵặẹẻẽếềểễệỉịọỏốồổỗộớờởỡợụủứừửữựỳỵỷỹ]/i)
  })
})

describe('feeds: lookup and CVE (S-FEED-3)', () => {
  it('looking up a bad IP shows sources and advice', async () => {
    renderApp('/lookup?q=185.220.101.47')
    expect(await screen.findByText('Block')).toBeInTheDocument()
    expect(screen.getByText(/Tor exit list/)).toBeInTheDocument()
  })

  it('a feed that is switched off is not named in a lookup, and an indicator only it lists is not found (POST-4)', async () => {
    sessionStore.set({ userId: 'u-admin' })
    await api.put('/feeds/sources/et-open', { enabled: false })
    renderApp('/lookup?q=45.148.10.95')
    expect(await screen.findByText(/IPsum \(5 sources\)/)).toBeInTheDocument()
    expect(screen.queryByText(/ET Open compromised/)).not.toBeInTheDocument()
    cleanup()
    await api.put('/feeds/sources/ipsum', { enabled: false })
    renderApp('/lookup?q=45.148.10.95')
    expect(await screen.findByText(/is not on the bad IP\/domain lists/)).toBeInTheDocument()
  })

  it('the CVE page shows matching devices', async () => {
    renderApp('/cve/CVE-2022-27593')
    expect(await screen.findByRole('heading', { level: 1, name: /CVE-2022-27593/ })).toBeInTheDocument()
    expect(await screen.findByText('NAS-PHOTOS')).toBeInTheDocument()
    await expectNoA11yViolations()
  })

  it('a CVE not in KEV is reported as not found, without a retry button', async () => {
    renderApp('/cve/CVE-2020-0001')
    expect(await screen.findByText(/does not hold this CVE/)).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Try again' })).toBeNull()
  })
})

describe('feeds: the missing VulnCheck key is added where the row says so (docs/UI.md §0)', () => {
  it('an administrator clicks "Off: add your VulnCheck API key" and gets the key field of that feed', async () => {
    renderApp('/settings/feeds')
    await userEvent.click((await screen.findAllByRole('button', { name: 'Off: add your VulnCheck API key' }))[0]!)
    const dlg = await screen.findByRole('dialog', { name: 'VulnCheck KEV settings' })
    expect(within(dlg).getByLabelText('VulnCheck API key')).toBeInTheDocument()
    // the steps to get one open beside the form, which stays open for the key
    const how = within(dlg).getByRole('link', { name: 'How to get a free key' })
    expect(how).toHaveAttribute('href', `/help/${guideOf('/settings/feeds')}`)
    expect(how).toHaveAttribute('target', '_blank')
  })
})

describe('feeds: custom feed form matrix', () => {
  async function openAdd() {
    renderApp('/settings/feeds')
    await userEvent.click((await screen.findAllByRole('button', { name: 'Add a feed' }))[0]!)
    return screen.findByRole('dialog', { name: 'Add a feed' })
  }
  const pick = (dlg: HTMLElement, label: string) => async (o: string) => { const s = within(dlg).getByLabelText(label); await userEvent.selectOptions(s, within(s).getByRole('option', { name: o })) }

  it('each authentication type shows only its own fields, and the secret typed for one is dropped when the type changes', async () => {
    const dlg = await openAdd()
    await eachOption([
      { option: 'None', hidden: ['Header name', 'User name', 'Password', 'Secret'] },
      { option: 'Custom header', shown: ['Header name', 'Secret'], hidden: ['User name', 'Password'] },
      { option: 'Bearer token', shown: ['Secret'], hidden: ['Header name', 'User name', 'Password'] },
      { option: 'Basic (user and password)', shown: ['User name', 'Password'], hidden: ['Header name', 'Secret'] },
      { option: 'None', hidden: ['Header name', 'User name', 'Password', 'Secret'] },
    ], pick(dlg, 'Authentication'), dlg)
    await pick(dlg, 'Authentication')('Bearer token')
    await userEvent.type(within(dlg).getByLabelText('Secret'), 'abcdefgh-secret')
    await pick(dlg, 'Authentication')('Basic (user and password)')
    expect(within(dlg).getByLabelText('Password')).toHaveValue('')
  })

  it('a user name or header name typed for one type does not come back with it', async () => {
    const dlg = await openAdd()
    await pick(dlg, 'Authentication')('Basic (user and password)')
    await userEvent.type(within(dlg).getByLabelText('User name'), 'alice')
    await pick(dlg, 'Authentication')('Custom header')
    await userEvent.clear(within(dlg).getByLabelText('Header name')); await userEvent.type(within(dlg).getByLabelText('Header name'), 'X-Token')
    await pick(dlg, 'Authentication')('Basic (user and password)')
    expect(within(dlg).getByLabelText('User name')).toHaveValue('')
    await pick(dlg, 'Authentication')('Custom header')
    expect(within(dlg).getByLabelText('Header name')).toHaveValue('X-Api-Key')
  })

  it('a header name error is shown at the header name, a missing user at the user name, not under the secret', async () => {
    const dlg = await openAdd()
    await userEvent.type(within(dlg).getByLabelText('Name'), 'Partner IOC')
    await userEvent.type(within(dlg).getByLabelText('Address'), 'https://feeds.partner.example/ioc.json')
    await pick(dlg, 'Authentication')('Custom header')
    await userEvent.clear(within(dlg).getByLabelText('Header name')); await userEvent.type(within(dlg).getByLabelText('Header name'), 'bad header!')
    await userEvent.type(within(dlg).getByLabelText('Secret'), 'abcdefgh-secret')
    await userEvent.click(within(dlg).getByRole('button', { name: /^Add feed$|^Add$/ }))
    expect(within(dlg).getByLabelText('Header name')).toBeInvalid()
    expect(within(dlg).getByLabelText('Secret')).toBeValid()
    await pick(dlg, 'Authentication')('Basic (user and password)')
    await userEvent.type(within(dlg).getByLabelText('Password'), 'abcdefgh-secret')
    await userEvent.click(within(dlg).getByRole('button', { name: /^Add feed$|^Add$/ }))
    expect(within(dlg).getByLabelText('User name')).toBeInvalid()
    expect(within(dlg).getByLabelText('Password')).toBeValid()
  })

  it('each format shows its own reading rules; a vulnerability feed offers no STIX or plain list', async () => {
    const dlg = await openAdd()
    const fmt = pick(dlg, 'Format')
    await eachOption([
      { option: 'JSON', shown: ['Records path'], hidden: ['Delimiter', 'First row is a header'] },
      { option: 'CSV', shown: ['Delimiter', 'First row is a header'], hidden: ['Records path'] },
      { option: 'RSS / Atom', hidden: ['Records path', 'Delimiter', 'First row is a header'] },
      { option: 'STIX 2.1 / TAXII 2.1', hidden: ['Records path', 'Delimiter'] },
      { option: 'Plain list (one per line)', hidden: ['Records path', 'Delimiter'] },
      { option: 'JSON', shown: ['Records path'], hidden: ['Delimiter'] },
    ], fmt, dlg)
    const formats = within(within(dlg).getByLabelText('Format')).getAllByRole('option').map((o) => o.textContent)
    expect(formats).toEqual(['JSON', 'CSV', 'RSS / Atom', 'STIX 2.1 / TAXII 2.1', 'Plain list (one per line)'])
    await userEvent.click(within(dlg).getByRole('button', { name: 'Vulnerabilities' }))
    await waitFor(() => expect(within(within(dlg).getByLabelText('Format')).getAllByRole('option').map((o) => o.textContent)).toEqual(['JSON', 'CSV', 'RSS / Atom']))
    // a format the new type does not offer falls back to the first one, with that format's default rules
    expect(within(dlg).getByLabelText('Format')).toHaveValue('json')
  })
})

describe('feeds: what the real backend needs from the GUI (mock → real)', () => {
  it('asks the API for a CVE in capitals even when the address bar has it in lower case', async () => {
    const asked: string[] = []
    server.use(http.get('*/api/v1/feeds/cve/:id', ({ params }) => { asked.push(String(params.id)); return HttpResponse.json({ error: { code: 'not_in_data', message: 'The vulnerability data on this box does not hold this CVE.' } }, { status: 404 }) }))
    renderApp('/cve/cve-2022-27593')
    expect(await screen.findByText(/does not hold this CVE/)).toBeInTheDocument()
    expect(asked).toEqual(['CVE-2022-27593'])
  })

  it('a box that has never fetched (generated_at 1970) says so instead of showing the date', async () => {
    server.use(http.get('*/api/v1/feeds/status', () => HttpResponse.json({ generated_at: '1970-01-01T00:00:00Z', kev_catalog_version: '', sources: [], inventory_on: false })))
    server.use(http.get('*/api/v1/feeds/hot', () => HttpResponse.json({ window: '7d', rows: [], latest: null })))
    // nothing to fix first, so the dashboard has room for the "no data yet" sentence instead of a green "nothing exploited"
    noPublicAddresses()
    const { overview } = await import('@/features/findings/modelMocks')
    server.use(http.get('*/api/v1/findings/overview', () => HttpResponse.json({ ...overview(), first: [] })))
    renderApp('/')
    expect((await screen.findAllByText(/No exploited list has been fetched yet/)).length).toBeGreaterThan(0)
    expect(document.body.textContent).not.toMatch(/1970/)
  })

  it('Home never says 0 newly exploited when the CISA list never loaded: it says why and links to Settings, Feeds', async () => {
    const status = (kev: unknown) => server.use(http.get('*/api/v1/feeds/status', () => HttpResponse.json({ generated_at: '2026-11-09T10:00:00Z', kev_catalog_version: '', sources: [], inventory_on: true, kev })))
    server.use(http.get('*/api/v1/feeds/hot', () => HttpResponse.json({ window: '7d', rows: [], latest: null })))
    status({ state: 'never_loaded', error: 'cisa.gov answered HTTP 403' })
    renderApp('/')
    const notice = (await screen.findAllByText(/The CISA list could not be fetched yet: cisa\.gov answered HTTP 403\./))[0]!.parentElement!
    expect(within(notice).getByRole('link', { name: 'See Settings → Threat data.' })).toHaveAttribute('href', '/settings/feeds')
    expect(notice.textContent).not.toMatch(/\b0 vulnerabilit/)
  })

  it('a turned-off CISA list says so; a loaded one keeps its count even when the last pull failed', async () => {
    server.use(http.get('*/api/v1/feeds/hot', () => HttpResponse.json({ window: '7d', rows: [], latest: null })))
    server.use(http.get('*/api/v1/feeds/status', () => HttpResponse.json({ generated_at: '2026-11-09T10:00:00Z', kev_catalog_version: '', sources: [], inventory_on: true, kev: { state: 'off', error: null } })))
    const first = renderApp('/')
    expect((await screen.findAllByText(/The CISA list is turned off\./)).length).toBeGreaterThan(0)
    first.unmount()
    server.use(http.get('*/api/v1/feeds/status', () => HttpResponse.json({ generated_at: '2026-11-09T10:00:00Z', kev_catalog_version: '', sources: [], inventory_on: true, kev: { state: 'loaded', error: null } })))
    renderApp('/')
    // Loaded: no CISA notice anywhere, the dashboard shows the answer from the findings overview.
    await screen.findByRole('region', { name: 'Your posture' })
    expect(screen.queryByText(/The CISA list is turned off/)).toBeNull()
  })

  it('the hot board does not read as "none" when the CISA list never loaded; it says why and links to Settings, Feeds', async () => {
    server.use(http.get('*/api/v1/feeds/hot', () => HttpResponse.json({ window: '7d', rows: [], latest: null })))
    server.use(http.get('*/api/v1/feeds/status', () => HttpResponse.json({ generated_at: '2026-11-09T10:00:00Z', kev_catalog_version: '', sources: [], inventory_on: true, kev: { state: 'never_loaded', error: 'cisa.gov answered HTTP 403' } })))
    renderApp('/')
    await waitFor(() => expect(document.getElementById('hot')).not.toBeNull())
    const hot = within(document.getElementById('hot')!)
    expect(await hot.findByText(/The CISA list could not be fetched yet: cisa\.gov answered HTTP 403\./)).toBeInTheDocument()
    expect(hot.getByRole('link', { name: 'See Settings → Threat data.' })).toHaveAttribute('href', '/settings/feeds')
    expect(hot.queryByText(/No newly exploited/)).toBeNull()
  })

  it('the hot board of a turned-off CISA list says so; a loaded, enabled one keeps the empty sentence', async () => {
    server.use(http.get('*/api/v1/feeds/hot', () => HttpResponse.json({ window: '7d', rows: [], latest: null })))
    server.use(http.get('*/api/v1/feeds/status', () => HttpResponse.json({ generated_at: '2026-11-09T10:00:00Z', kev_catalog_version: '', sources: [], inventory_on: true, kev: { state: 'off', error: null } })))
    const first = renderApp('/')
    await waitFor(() => expect(document.getElementById('hot')).not.toBeNull())
    const hot = within(document.getElementById('hot')!)
    expect(await hot.findByText(/The CISA list is turned off\./)).toBeInTheDocument()
    expect(hot.getByRole('link', { name: 'See Settings → Threat data.' })).toHaveAttribute('href', '/settings/feeds')
    expect(hot.queryByText(/No newly exploited/)).toBeNull()
    first.unmount()
    server.use(http.get('*/api/v1/feeds/status', () => HttpResponse.json({ generated_at: '2026-11-09T10:00:00Z', kev_catalog_version: '', sources: [], inventory_on: true, kev: { state: 'loaded', error: null } })))
    renderApp('/')
    expect(await screen.findByText(/No newly exploited vulnerabilities in the last 7 days/)).toBeInTheDocument()
  })

  it('the search boxes stop at 200 characters, the most the API accepts', async () => {
    renderApp('/lookup')
    expect(await screen.findByRole('textbox', { name: 'CVE, product, IP or domain' })).toHaveAttribute('maxlength', '200')
  })
})

describe('feeds: CVE links (contract.ts: http(s) only)', () => {
  it('renders http(s) links, anchors included, and never a javascript: href', async () => {
    const brief = briefOfVuln({ cve: 'CVE-2026-20001', vendor: 'Acme', product: 'Widget', name: 'n', description: 'd', required_action: 'a', links: [], date_added: '2026-11-03', due_date: null, ransomware: false, epss: null, epss_7d_ago: null, has_template: false }, null)
    brief.lists[0]!.links = ['https://example.com/CHANGELOG.md#563', 'javascript:alert(1)', 'data:text/html,x']
    server.use(http.get('*/api/v1/feeds/cve/:id', () => HttpResponse.json({ ...brief, matched: null, not_affected: 0 })))
    renderApp('/cve/CVE-2026-20001')
    // a reference reads as its site and page, the full address on hover
    const ok = await screen.findByRole('link', { name: 'example.com › CHANGELOG.md' })
    expect(ok).toHaveAttribute('title', 'https://example.com/CHANGELOG.md#563')
    expect(ok).toHaveAttribute('href', 'https://example.com/CHANGELOG.md#563')
    expect(document.querySelectorAll('a[href^="javascript:"], a[href^="data:"]')).toHaveLength(0)
  })
})

describe('feeds: CVE page agrees with the findings (KF-CVEPAGE)', () => {
  it('devices the platform rules prove not affected are counted, not invited to be added again', async () => {
    const brief = briefOfVuln({ cve: 'CVE-2026-123158', vendor: 'OpenBSD', product: 'OpenSSH', name: 'n', description: 'd', required_action: 'a', links: [], date_added: '2026-11-09', due_date: null, ransomware: false, epss: null, epss_7d_ago: null, has_template: false }, null)
    server.use(http.get('*/api/v1/feeds/cve/:id', () => HttpResponse.json({ ...brief, matched: [], not_affected: 2 })))
    renderApp('/cve/CVE-2026-123158')
    expect(await screen.findByText('2 devices run this product but are not affected: Vedette checked their version or platform (see their findings).')).toBeInTheDocument()
    expect(screen.queryByText('No matching devices found')).toBeNull()
  })
})

describe('feeds: after a refused submit the first wrong field takes focus (phone: the message is off-screen)', () => {
  async function openAdd() {
    renderApp('/settings/feeds')
    await userEvent.click((await screen.findAllByRole('button', { name: 'Add a feed' }))[0]!)
    return screen.findByRole('dialog', { name: 'Add a feed' })
  }
  const add = (dlg: HTMLElement) => userEvent.click(within(dlg).getByRole('button', { name: /^Add feed$|^Add$/ }))

  it('the browser-side checks: name, then address, then the secret', async () => {
    const dlg = await openAdd()
    await add(dlg)
    expect(within(dlg).getByLabelText('Name')).toHaveFocus()
    await userEvent.type(within(dlg).getByLabelText('Name'), 'Partner IOC')
    await add(dlg)
    expect(within(dlg).getByLabelText('Address')).toHaveFocus()
    await userEvent.type(within(dlg).getByLabelText('Address'), 'https://feeds.partner.example/ioc.json')
    await userEvent.selectOptions(within(dlg).getByLabelText('Authentication'), 'bearer')
    await add(dlg)
    expect(within(dlg).getByLabelText('Secret')).toHaveFocus()
  })

  it('an answer from the server: a name that exists takes focus; an unknown error takes the message', async () => {
    const dlg = await openAdd()
    await userEvent.type(within(dlg).getByLabelText('Name'), 'CISA KEV')
    await userEvent.type(within(dlg).getByLabelText('Address'), 'https://feeds.partner.example/ioc.json')
    await userEvent.click(within(dlg).getByLabelText('Address')) // focus away from the name
    await add(dlg)
    await waitFor(() => expect(within(dlg).getByLabelText('Name')).toHaveFocus())
    server.use(http.post('*/api/v1/feeds/custom', () => HttpResponse.json({ error: { code: 'x', message: 'The box is busy.' } }, { status: 503 })))
    await userEvent.clear(within(dlg).getByLabelText('Name')); await userEvent.type(within(dlg).getByLabelText('Name'), 'Another one')
    await userEvent.click(within(dlg).getByLabelText('Address'))
    await add(dlg)
    await waitFor(() => expect(within(dlg).getByRole('alert')).toHaveFocus())
  })
})

describe('feeds: Lookup asks the box which devices match (S-FEED-3)', () => {
  it('a name, a type or a product: the box matches the devices (q=, type=, software=); the page never loads the whole device list', async () => {
    const asked: string[] = []
    const seen = ({ request }: { request: Request }) => { const u = new URL(request.url); if (u.pathname === '/api/v1/inventory/devices') asked.push(u.search) }
    server.events.on('request:start', seen)
    try {
      renderApp('/lookup?q=firewall')
      const devices = await screen.findByRole('list', { name: /firewall/i })
      expect(within(devices).getAllByRole('listitem').length).toBeGreaterThan(0)
      expect(asked.length).toBeGreaterThan(0)
      expect(asked.filter((q) => !/[?&](q|type|software)=/.test(q))).toEqual([])
    } finally { server.events.removeListener('request:start', seen) }
  })
})

describe('feeds: Lookup keeps a long query inside the page', () => {
  it('a 200-character string without spaces is allowed to break anywhere', async () => {
    const q = 'a'.repeat(200)
    renderApp(`/lookup?q=${q}`)
    const title = await screen.findByText(`Nothing on this box matches “${q}”`)
    // jsdom has no layout: the rule is inherited from the wrapper that holds the result
    expect(title.closest('[class*="overflow-wrap:anywhere"]')).not.toBeNull()
  })
})

describe('feeds: a button\'s accessible name contains its visible text (WCAG 2.5.3)', () => {
  it('Settings -> Feeds: no label-content-name-mismatch on any button', async () => {
    renderApp('/settings/feeds')
    await screen.findByRole('button', { name: 'Open CISA KEV' })
    await openFeed('CISA KEV') // the drawer's buttons too
    // axe's own rule needs a real layout engine; this is the same rule: the label must contain what is written on the button
    const bad = [...document.querySelectorAll('button[aria-label]')].filter((b) => {
      const visible = (b.textContent ?? '').trim().toLowerCase()
      return visible && !(b.getAttribute('aria-label') ?? '').toLowerCase().includes(visible)
    }).map((b) => `${b.getAttribute('aria-label')} (shows "${b.textContent}")`)
    expect(bad).toEqual([])
  })
})

describe('feeds: plain words for what is not a CVE, and dates that mean one thing', () => {
  it('/cve/hello says it is not a CVE ID, with an example, and never asks the API', async () => {
    let asked = 0
    server.use(http.get('*/api/v1/feeds/cve/:id', () => { asked++; return HttpResponse.json({ error: { code: 'invalid', message: 'Invalid request. The parameter "id" is not valid.' } }, { status: 400 }) }))
    renderApp('/cve/hello')
    expect(await screen.findByText('“hello” is not a CVE ID')).toBeInTheDocument()
    expect(screen.getByText(/CVE IDs look like CVE-2021-44228/)).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Look up this ID' })).toHaveAttribute('href', '/lookup?q=hello')
    expect(document.body.textContent).not.toMatch(/Invalid request|parameter "id"/)
    expect(asked).toBe(0)
  })

  it('dates are written with the month in letters', async () => {
    renderApp('/cve/CVE-2024-27834')
    expect(await screen.findByText('on 4 Nov 2026')).toBeInTheDocument()
    expect(document.body.textContent).not.toMatch(/\b\d{2}\/\d{2}\/20\d\d\b/)
  })
})

describe('feeds: which address answered the CISA list', () => {
  it('Settings -> Feeds says who answered; the CISA GitHub mirror is named as such', async () => {
    renderApp('/settings/feeds')
    expect(within(await openFeed('CISA KEV')).getByText('Newest list from').nextSibling).toHaveTextContent(/^CISA$/) // the mock's own list
    await userEvent.keyboard('{Escape}')
    expect(within(await openFeed('EPSS, every CVE')).queryByText('Newest list from')).toBeNull() // only the CISA list has an answer
    const feed = { id: 'cisa-kev', builtin: true, name: 'CISA KEV', kind: 'vulnerabilities', format: 'json', url: 'https://www.cisa.gov/x.json', default_url: 'https://www.cisa.gov/x.json', enabled: true, interval_hours: 24,
      auth: { type: 'none', header_name: null, username: null, secret_last4: null }, parser: null, last_fetch: '2026-11-09T10:00:00Z', records: 1769, status: 'ok', error: null, license: 'CC0', answered_by: 'CISA GitHub mirror' }
    server.use(http.get('*/api/v1/feeds/sources', () => HttpResponse.json({ items: [feed] })))
    cleanup()
    renderApp('/settings/feeds')
    expect(within(await openFeed('CISA KEV')).getByText('CISA GitHub mirror')).toBeInTheDocument()
  })

  it('the NVD versions still loading say how far they got, not "fetched at the next check"; Fetch now shows it as progress', async () => {
    const line = 'Loading version ranges from NVD: page 8 of 18. NVD was busy (HTTP 503); trying page 8 again in 30 s.'
    const feed = { id: 'nvd-kev', builtin: true, name: 'NVD affected versions', kind: 'vulnerabilities', format: 'json', url: 'https://services.nvd.nist.gov/rest/json/cves/2.0', default_url: 'https://services.nvd.nist.gov/rest/json/cves/2.0', enabled: true, interval_hours: 24,
      auth: { type: 'none', header_name: null, username: null, secret_last4: null }, parser: null, last_fetch: null, records: null, status: 'never', error: line, license: null, answered_by: null, state: 'paused', next_at: null }
    server.use(http.get('*/api/v1/feeds/sources', () => HttpResponse.json({ items: [feed] })))
    server.use(http.post('*/api/v1/feeds/sources/nvd-kev/fetch', () => HttpResponse.json(feed)))
    renderApp('/settings/feeds')
    expect((await screen.findAllByText(line)).length).toBeGreaterThan(0)
    expect(screen.queryByText(/Fetched as soon as its turn comes/)).toBeNull() // a progress line says more than the state
    const drawer = await openFeed('NVD affected versions')
    expect(within(drawer).getAllByText(line).length).toBeGreaterThan(0)
    await userEvent.click(within(drawer).getByRole('button', { name: /Fetch now/ }))
    expect(await screen.findByText(`NVD affected versions: ${line}`)).toBeInTheDocument()
  })
})

describe('feeds: a distribution feed no device needs is not pulled (LEAN)', () => {
  it('the Debian tracker says why it is not pulled, Fetch now fetches nothing and shows the same note, the Ubuntu feeds are pulled', async () => {
    const note = 'Not updated: no Debian device now. Vedette updates it on the next check after an agent reports the packages of a Debian device.'
    renderApp('/settings/feeds')
    expect(await within(await openFeed('Ubuntu fixed versions')).findByText('Status')).toBeInTheDocument()
    expect(screen.queryByText(/no Ubuntu device now/)).toBeNull()
    await userEvent.keyboard('{Escape}')
    const drawer = await openFeed('Debian security tracker')
    expect(within(drawer).getByText(note)).toBeInTheDocument()
    await userEvent.click(within(drawer).getByRole('button', { name: /^Fetch now: Debian security tracker$/ }))
    expect(await screen.findByText(`Debian security tracker: ${note}`)).toBeInTheDocument()
  })
})

describe('feeds: a feed whose count needs words says what it holds', () => {
  it('CVE records shows its note, and Fetch now confirms the pull with that note under it', async () => {
    const note = /catalogue CVEs have their record read; .* Exploited: 77 without affected versions from NVD, 41 of them with versions from the record/
    renderApp('/settings/feeds')
    const drawer = await openFeed('CVE records')
    expect(within(drawer).getByText(note)).toBeInTheDocument()
    await userEvent.click(within(drawer).getByRole('button', { name: /^Fetch now: CVE records$/ }))
    expect(await screen.findByText(/^Fetched CVE records: 107,?276 records$/)).toBeInTheDocument()
  })
})

describe('feeds: a custom vulnerability feed does not drive matching (S-FEED-4)', () => {
  const feed = (kind: 'ioc' | 'vulnerabilities') => ({ id: 'cf-x', builtin: false, name: 'Partner list', kind, format: 'json', url: 'https://feeds.partner.example/x.json', default_url: null, enabled: true, interval_hours: 24, auth: { type: 'none' }, parser: null, last_fetch: null, records: null, status: 'never', error: null, license: null, answered_by: null })
  const note = /does not create findings or alerts: only the exploited lists/

  it('says so under Your own feeds when a custom vulnerability feed exists, and not for an IOC list alone', async () => {
    server.use(http.get('*/api/v1/feeds/sources', () => HttpResponse.json({ items: [feed('vulnerabilities')] })))
    renderApp('/settings/feeds')
    expect(await screen.findByText(note)).toBeInTheDocument()
    cleanup()
    server.use(http.get('*/api/v1/feeds/sources', () => HttpResponse.json({ items: [feed('ioc')] })))
    renderApp('/settings/feeds')
    await screen.findByText('Partner list')
    expect(screen.queryByText(note)).toBeNull()
  })

  it('the add dialog says it when the type is Vulnerabilities', async () => {
    renderApp('/settings/feeds')
    await userEvent.click((await screen.findAllByRole('button', { name: 'Add a feed' }))[0]!)
    const dlg = await screen.findByRole('dialog', { name: 'Add a feed' })
    expect(within(dlg).queryByText(/never creates findings or alerts/)).toBeNull()
    await userEvent.click(within(dlg).getByRole('button', { name: 'Vulnerabilities' }))
    expect(within(dlg).getByText(/never creates findings or alerts/)).toBeInTheDocument()
  })
})

describe('feeds: Settings -> Feeds lists every host the box pulls from (INV-13, PRIVACY flow 1)', () => {
  it('lists built-in and custom hosts from the API, marks a feed that is off, and links to Privacy', async () => {
    const list = [
      { id: 'cisa-kev', builtin: true, name: 'CISA KEV', kind: 'vulnerabilities', format: 'json', url: 'https://www.cisa.gov/x.json', default_url: 'https://www.cisa.gov/x.json', enabled: true, interval_hours: 24, auth: { type: 'none' }, parser: null, last_fetch: null, records: null, status: 'never', error: null, license: null, answered_by: null },
      { id: 'tor-exit', builtin: true, name: 'Tor exit list', kind: 'ioc', format: 'lines', url: 'https://check.torproject.org/torbulkexitlist', default_url: 'https://check.torproject.org/torbulkexitlist', enabled: false, interval_hours: 6, auth: { type: 'none' }, parser: null, last_fetch: null, records: null, status: 'never', error: null, license: null, answered_by: null },
      { id: 'cf-1', builtin: false, name: 'Partner list', kind: 'ioc', format: 'json', url: 'https://intel.partner.example:8443/feed.json?token=s3cret', default_url: null, enabled: true, interval_hours: 24, auth: { type: 'none' }, parser: null, last_fetch: null, records: null, status: 'never', error: null, license: null, answered_by: null },
    ]
    server.use(http.get('*/api/v1/feeds/sources', () => HttpResponse.json({ items: list })))
    renderApp('/settings/feeds')
    const fold = await screen.findByRole('button', { name: 'Where this box connects' })
    await userEvent.click(fold) // folded: a privacy fact one click away
    const sec = fold.closest('section')!
    expect(within(sec).getByText('www.cisa.gov')).toBeInTheDocument()
    expect(within(sec).getByText(/raw\.githubusercontent\.com, CISA.s GitHub copy: both are asked every time/)).toBeInTheDocument()
    expect(within(sec).getByText('intel.partner.example')).toBeInTheDocument()
    expect(within(sec).getByText(/Partner list, your feed/)).toBeInTheDocument()
    expect(within(sec).getByText(/Tor exit list, off, not pulled/)).toBeInTheDocument()
    expect(sec.textContent).not.toContain('s3cret')
    expect(within(sec).getByRole('link', { name: 'See Privacy, flow 1' })).toHaveAttribute('href', '/settings/privacy')
  })
})

describe('feeds: parser preview form matrix', () => {
  it('a preview belongs to the type and format it ran with: changing either hides it', async () => {
    renderApp('/settings/feeds')
    await userEvent.click((await screen.findAllByRole('button', { name: 'Add a feed' }))[0]!)
    const dlg = await screen.findByRole('dialog', { name: 'Add a feed' })
    const ran = /rows? accepted/
    await eachOption([
      { option: 'CSV', hidden: [ran] },
      { option: 'Vulnerabilities', hidden: [ran] },
    ], async (o) => {
      await userEvent.click(within(dlg).getByRole('button', { name: 'Test on a sample' }))
      await within(dlg).findByText(ran)
      if (o === 'CSV') await userEvent.selectOptions(within(dlg).getByLabelText('Format'), 'CSV')
      else await userEvent.click(within(dlg).getByRole('button', { name: o }))
    }, dlg)
  })
})

describe('feeds: Settings -> Feeds (S-FEED-4)', () => {
  it('the header names GitHub-hosted lists, and the schedule of a feed is the shared one, limited by what sources allow', async () => {
    renderApp('/settings/feeds')
    expect(await screen.findByText(/Some sources publish their lists on GitHub, so those come from raw\.githubusercontent\.com/)).toBeInTheDocument()
    await userEvent.click(within(await openFeed('CISA KEV')).getByRole('button', { name: 'Settings' }))
    const dlg = await screen.findByRole('dialog', { name: 'CISA KEV settings' })
    const fs = within(await within(dlg).findByRole('group', { name: 'Fetch schedule' }))
    expect(await fs.findByText('Sources ask clients not to poll more often.')).toBeInTheDocument()
    expect(within(fs.getByLabelText('Unit')).getAllByRole('option').map((o) => (o as HTMLOptionElement).value)).toEqual(['hours', 'days'])
    await userEvent.clear(fs.getByLabelText('Every'))
    await userEvent.type(fs.getByLabelText('Every'), '2')
    await userEvent.selectOptions(fs.getByLabelText('Unit'), 'days')
    await userEvent.click(within(dlg).getByRole('button', { name: 'Save' }))
    await waitFor(() => expect(screen.queryByRole('dialog', { name: 'CISA KEV settings' })).toBeNull())
    expect((await screen.findAllByText('Every 2 days')).length).toBeGreaterThan(0) // the feed's drawer shows the shared schedule
  })
})

describe('feeds: which CVEs the box reports (S-FEED-4)', () => {
  it('off by default; every age asks first, says what it costs, and switches back with what it closes', async () => {
    renderApp('/settings/feeds')
    const every = await screen.findByRole('switch', { name: 'Report CVEs of every age' })
    expect(every).not.toBeChecked()
    expect(screen.getByText(/Off \(the default\)/)).toBeInTheDocument()
    await userEvent.click(every)
    let dlg = await screen.findByRole('dialog', { name: 'Report CVEs of every age?' })
    expect(within(dlg).getByText(/about 0\.9 GB of data instead of about 0\.35 GB/)).toBeInTheDocument()
    await userEvent.click(within(dlg).getByRole('button', { name: 'Cancel' }))
    expect(every).not.toBeChecked()
    await userEvent.click(every)
    dlg = await screen.findByRole('dialog', { name: 'Report CVEs of every age?' })
    await userEvent.click(within(dlg).getByRole('button', { name: 'Report every age' }))
    await waitFor(() => expect(screen.getByRole('switch', { name: 'Report CVEs of every age' })).toBeChecked())
    expect(screen.getByText(/^Changed by /)).toBeInTheDocument()
    await userEvent.click(screen.getByRole('switch', { name: 'Report CVEs of every age' }))
    dlg = await screen.findByRole('dialog', { name: 'Report only the last 12 months and exploited CVEs?' })
    expect(within(dlg).getByText(/Findings Vedette already found stay/)).toBeInTheDocument()
    await userEvent.click(within(dlg).getByRole('button', { name: 'Switch off' }))
    await waitFor(() => expect(screen.getByRole('switch', { name: 'Report CVEs of every age' })).not.toBeChecked())
    await expectNoA11yViolations()
  })
})

describe('feeds: Add a feed (S-FEED-5)', () => {
  it('the JSON Source hint gives an example that fits the field and the feed type', async () => {
    renderApp('/settings/feeds')
    await userEvent.click((await screen.findAllByRole('button', { name: 'Add a feed' }))[0]!)
    const dlg = await screen.findByRole('dialog', { name: 'Add a feed' })
    await userEvent.selectOptions(within(dlg).getByLabelText('Format'), 'json')
    expect(within(dlg).getByText('JSONPath, for example $.type. Empty = not mapped.')).toBeInTheDocument()
    expect(within(dlg).getByText('JSONPath, for example $.score. Empty = not mapped.')).toBeInTheDocument()
    expect(dlg.textContent).not.toContain('$.cveID')
    await userEvent.click(within(dlg).getByRole('button', { name: 'Vulnerabilities' }))
    expect(within(dlg).getByText('JSONPath, for example $.cveID. Empty = not mapped.')).toBeInTheDocument()
    expect(within(dlg).getByText('JSONPath, for example $.vendorProject. Empty = not mapped.')).toBeInTheDocument()
  })

  it('a pasted plain list names the rejected lines and shows each value as text', async () => {
    renderApp('/settings/feeds')
    await userEvent.click((await screen.findAllByRole('button', { name: 'Add a feed' }))[0]!)
    const dlg = await screen.findByRole('dialog', { name: 'Add a feed' })
    await userEvent.selectOptions(within(dlg).getByLabelText('Format'), 'lines')
    await userEvent.click(within(dlg).getByText('Test with your own sample (optional)', { selector: 'summary' }))
    await userEvent.click(within(dlg).getByLabelText('Test with your own sample (optional)'))
    await userEvent.paste('# partner list\n203.0.113.9\n\nnot an ip!!\n<img src=x onerror=alert(1)>\n')
    await userEvent.click(within(dlg).getByRole('button', { name: 'Test on a sample' }))
    expect(await within(dlg).findByText('First rejected lines of the sample')).toBeInTheDocument()
    const items = within(dlg).getAllByRole('listitem').filter((li) => /^Line \d+:/.test(li.textContent ?? ''))
    expect(items.map((li) => li.textContent)).toEqual(['Line 4: indicator: "not" is not a valid indicator', 'Line 5: indicator: "<img" is not a valid indicator'])
    expect(dlg.querySelector('img')).toBeNull()
  })
})

describe('feeds: an address Vedette never pulls from is refused when the feed is saved', () => {
  async function openAdd() {
    renderApp('/settings/feeds')
    await userEvent.click((await screen.findAllByRole('button', { name: 'Add a feed' }))[0]!)
    return screen.findByRole('dialog', { name: 'Add a feed' })
  }
  const add = (dlg: HTMLElement) => userEvent.click(within(dlg).getByRole('button', { name: /^Add feed$|^Add$/ }))

  it('loopback, the box itself and cloud metadata show the pull\'s sentence under the address; a copy of a built-in names it', async () => {
    const dlg = await openAdd()
    await userEvent.type(within(dlg).getByLabelText('Name'), 'Metadata')
    for (const [url, text] of [['https://169.254.169.254/latest/meta-data', 'Vedette does not pull feeds from link-local, multicast, unspecified or cloud metadata addresses.'],
      ['https://localhost:8443/x', "That address is Vedette itself: loopback, Vedette's own container, or one of its ports (8443, 8444, 8765, 514, 6514) on the machine that runs it. For another program on that machine, enter the machine's LAN address and that program's port."],
      ['https://127.0.0.1/list.txt', 'That address is Vedette itself']] as const) { // Vedette itself has its own sentence
      await userEvent.clear(within(dlg).getByLabelText('Address')); await userEvent.type(within(dlg).getByLabelText('Address'), url)
      await add(dlg)
      expect(within(dlg).getByLabelText('Address')).toHaveFocus()
      expect(dlg.querySelector('#cf-url-error')).toHaveTextContent(text)
    }
    await userEvent.clear(within(dlg).getByLabelText('Address')); await userEvent.type(within(dlg).getByLabelText('Address'), 'https://check.torproject.org/torbulkexitlist')
    await add(dlg)
    await waitFor(() => expect(dlg.querySelector('#cf-url-error')).toHaveTextContent('The feed "Tor exit list" already uses this address.'))
    expect(within(dlg).getByLabelText('Address')).toHaveFocus()
  })

  it('a new feed that has not been fetched says when it will be; the name field says its limit', async () => {
    const dlg = await openAdd()
    expect(within(dlg).getByText('Up to 60 characters.')).toBeInTheDocument()
    // An IOC feed in JSON gets an IOC example for the records path, not the vulnerability one
    expect(within(dlg).getByText(/for example \$\.data\[\*\] or \$\.indicators\[\*\]/)).toBeInTheDocument()
    expect(within(dlg).queryByText(/\$\.vulnerabilities\[\*\]/)).toBeNull()
    await userEvent.type(within(dlg).getByLabelText('Name'), 'Partner IOC')
    await userEvent.type(within(dlg).getByLabelText('Address'), 'https://feeds.partner.example/ioc.json')
    await add(dlg)
    // a new feed waits for its lane's turn: its row's state and its drawer say so (Feed.state queued)
    await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Add a feed' })).toBeNull())
    expect(within(await openFeed('Partner IOC')).getByText('Fetched as soon as its turn comes; a large feed ahead of it can take a few minutes.')).toBeInTheDocument()
  })
})

describe('feeds: Fetch now shows the shared busy state while the pull runs', () => {
  it('the drawer\'s Fetch now is busy, and the row and the drawer say a large feed can take minutes', async () => {
    let release!: () => void
    const gate = new Promise<void>((r) => { release = r })
    // waits, then falls through to the mock's own handler
    server.use(http.post('*/api/v1/feeds/sources/cisa-kev/fetch', async () => { await gate }))
    renderApp('/settings/feeds')
    const drawer = await openFeed('CISA KEV')
    const btn = within(drawer).getByRole('button', { name: /^Fetch now: CISA KEV$/ })
    await waitFor(() => expect(btn).toBeEnabled())
    await userEvent.click(btn)
    // the table renders its cells again: ask for the button each time
    const fetchBtn = () => screen.getByRole('button', { name: /^(?:Fetching… )?Fetch now: CISA KEV$/ })
    // WCAG 2.5.3: while busy the name starts with the visible busy label
    await waitFor(() => expect(screen.getByRole('button', { name: /^Fetching… Fetch now: CISA KEV$/ })).toHaveAttribute('aria-busy', 'true'))
    expect(screen.getAllByText(/Fetching CISA KEV from its source… a large feed can take several minutes\./).length).toBeGreaterThan(0)
    release()
    await waitFor(() => expect(fetchBtn()).not.toHaveAttribute('aria-busy'))
  })
})
