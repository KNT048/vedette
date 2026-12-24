import { describe, expect, it } from 'vitest'
import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { http, HttpResponse } from 'msw'
import { server } from '@/test/server'
import { renderApp, expectNoA11yViolations } from '@/test/render'
import { networkStore } from '@/mocks/network'
import { installStore, modulesStore, sessionStore } from '@/mocks/stores'
import { badAddressRow } from './DetectionPage'
import { DETECTION_KINDS, WATCHER_IDS, type Overview, type Watcher } from './types'

const T = { timeout: 5000 }
const row = async (id: string) => within(await screen.findByTestId(`watcher-${id}`, undefined, T))

describe('intrusion detection page', () => {
  it('shows each watcher with its true state and one action, and no row for an engine that does not exist', async () => {
    renderApp('/detection')
    expect(await screen.findByRole('heading', { level: 1, name: 'Coverage' }, T)).toBeInTheDocument()
    const items = (await screen.findAllByTestId(/^watcher-/, undefined, T)).map((x) => x.getAttribute('data-testid'))
    expect(items).toEqual(['watcher-traps', 'watcher-logs', 'watcher-mirror_port', 'watcher-ips_events', 'watcher-bad-addresses'])
    expect(document.body.textContent).not.toMatch(/Suricata|signature engine/i)
    const mirror = await row('mirror_port')
    expect(mirror.getByText('Watching')).toBeInTheDocument()
    expect(mirror.getByRole('link', { name: 'Open mirror port' })).toHaveAttribute('href', '/settings/network#span')
    await expectNoA11yViolations()
  })

  it('without a mirror port the row says it is not set up and the way to set one up is on the row', async () => {
    networkStore.update((s) => ({ ...s, span: { ...s.span, enabled: false, interface: null }, ifaces: s.ifaces.map((i) => (i.role === 'span' ? { ...i, role: 'unused' as const } : i)) }))
    renderApp('/detection')
    const mirror = await row('mirror_port')
    expect(mirror.getByText('Not set up')).toBeInTheDocument()
    expect(mirror.getByRole('link', { name: 'Set up a mirror port' })).toHaveAttribute('href', '/settings/network#span')
  })

  it('on a container-only install the mirror port is set up on the sensor card', async () => {
    installStore.set({ kind: 'container' })
    renderApp('/detection')
    const mirror = await row('mirror_port')
    expect(mirror.getByRole('link', { name: /mirror port$/ })).toHaveAttribute('href', '/devices/setup?tab=sensor')
  })

  it('lists the alerts with their incident and opens one in full with its finding', async () => {
    const u = userEvent.setup()
    renderApp('/detection')
    const table = await screen.findByRole('table', { name: 'Intrusion alerts' }, T)
    const nas = within(table).getByRole('link', { name: 'QNAP.Photo.Station.Path.Traversal' }).closest('tr')!
    expect(within(nas).getByText('Critical')).toBeInTheDocument()
    expect(within(nas).getByText('Incident new')).toBeInTheDocument()
    // An alert outside the 7-day range is not in the default list
    expect(within(table).queryByText(/FortiOS SSL VPN/)).toBeNull()
    // the row opens the alert in the drawer beside the list, with its finding and its incident
    await u.click(within(nas).getByRole('link', { name: 'QNAP.Photo.Station.Path.Traversal' }))
    const drawer = await screen.findByRole('dialog', { name: 'Intrusion alert' }, T)
    expect(await within(drawer).findByRole('link', { name: /Finding on / }, T)).toHaveAttribute('href', expect.stringMatching(/^\/findings\//))
    expect(within(drawer).getByRole('link', { name: 'Handle it on the incident' })).toHaveAttribute('href', '/incidents?incident=in-ids-1')
    // and expands to its own page
    await u.click(within(drawer).getAllByRole('link', { name: 'Open the full page' })[0]!)
    expect(await screen.findByRole('heading', { level: 1, name: 'QNAP.Photo.Station.Path.Traversal' }, T)).toBeInTheDocument()
    expect(await screen.findByRole('link', { name: /Finding on / }, T)).toHaveAttribute('href', expect.stringMatching(/^\/findings\//))
  })

  it('narrows the alerts by severity, each choice with its count, and keeps the choice in the address', async () => {
    const u = userEvent.setup()
    const asked: string[] = []
    server.events.on('request:start', ({ request }) => { const url = new URL(request.url); if (url.pathname.endsWith('/detection/alerts')) asked.push(url.searchParams.get('severity') ?? '') })
    renderApp('/detection')
    const table = () => screen.getByRole('table', { name: 'Intrusion alerts' })
    await screen.findByRole('table', { name: 'Intrusion alerts' }, T)
    const choices = within(screen.getByRole('radiogroup', { name: 'Severity' }))
    expect(choices.getByRole('radio', { name: /^All 4$/ })).toBeChecked()
    // only the severities the range has
    expect(choices.queryByRole('radio', { name: /^Info/ })).toBeNull()
    await u.click(choices.getByRole('radio', { name: /^Critical 1$/ }))
    await waitFor(() => expect(within(table()).getAllByRole('row')).toHaveLength(2))
    expect(within(table()).getByRole('link', { name: 'QNAP.Photo.Station.Path.Traversal' })).toBeInTheDocument()
    expect(asked.at(-1)).toBe('critical')
    // the chosen one again: every severity
    await u.click(choices.getByRole('radio', { name: /^Critical 1$/ }))
    await waitFor(() => expect(within(table()).getAllByRole('row')).toHaveLength(5))
    server.events.removeAllListeners()
  })

  it('with IPS events coming in, the row has no link to the alerts list it sits above (no jump to the page it is on)', async () => {
    renderApp('/detection')
    await screen.findByRole('table', { name: 'Intrusion alerts' }, T)
    const ips = await row('ips_events')
    // its only link is to the incidents it raised, never to the list under it
    for (const l of ips.queryAllByRole('link')) expect(l).toHaveAttribute('href', '/incidents?kind=intrusion')
    expect(document.querySelector('a[href="#alerts"]')).toBeNull()
  })

  it('while the ids module is off there is no alert list and the row offers to turn it on', async () => {
    modulesStore.update((l) => [...l.filter((m) => (m.id as string) !== 'ids'), { id: 'ids', enabled: false, tier: 'optional', depends: ['logs'], enabled_at: null, available: true } as never])
    sessionStore.update((s) => ({ ...s }))
    renderApp('/detection')
    const ips = await row('ips_events')
    expect(ips.getByText('Off')).toBeInTheDocument()
    expect(ips.getByRole('link', { name: 'Turn on IPS events' })).toHaveAttribute('href', '/settings/modules#module-ids')
    expect(screen.queryByRole('table', { name: 'Intrusion alerts' })).toBeNull()
  })
})

describe('intrusion detection: the tiles', () => {
  it('a working sensor shows its count of 7 days and a bar for each day', async () => {
    renderApp('/detection')
    const ips = await row('ips_events')
    expect(ips.getByText('4')).toBeInTheDocument()
    expect(ips.getByText('detections in 7 days')).toBeInTheDocument()
    expect(ips.getByRole('img', { name: 'Firewall IPS events by day: 6 days ago: 0; 5 days ago: 0; 4 days ago: 0; 3 days ago: 1; 2 days ago: 0; 1 day ago: 1; Last 24 hours: 2' })).toBeInTheDocument()
  })

  const overview = (patch: (o: Overview) => Overview) => server.use(http.get('*/api/v1/detection/overview', () => HttpResponse.json(patch({
    generated_at: '2026-12-22T03:00:00.000Z', window_days: 7, alerts: { total: 0, affected: 0 }, bad_addresses: { total: 3, daily_7d: [0, 0, 0, 0, 0, 0, 3] },
    kinds: DETECTION_KINDS.map((kind) => ({ kind, incidents: kind === 'bad_address' ? 3 : 0, new: kind === 'bad_address' ? 2 : 0 })),
    watchers: WATCHER_IDS.map((id) => ({ id, module: 'x', state: 'quiet', detail: 'Stopped.', last_input_at: null, detections_7d: id === 'logs' ? 3 : 0, daily_7d: [0, 0, 0, 0, 0, 0, id === 'logs' ? 3 : 0], action: 'fix' })),
  }))))

  it('a sensor that is not set up and raised nothing has no count and no bars, only what it needs', async () => {
    overview((o) => ({ ...o, watchers: o.watchers.map((w) => ({ ...w, state: 'not_set_up', action: 'set_up' })) }))
    renderApp('/detection')
    const mirror = await row('mirror_port')
    expect(mirror.queryByRole('img')).toBeNull()
    expect(mirror.queryByText(/in 7 days/)).toBeNull()
    expect(mirror.getByRole('link', { name: 'Set up a mirror port' })).toBeInTheDocument()
  })

  it('the logs tile counts both kinds of incident logs raise, so it never says none beside its own detections', async () => {
    overview((o) => o)
    renderApp('/detection')
    const logs = await row('logs')
    expect(logs.getByRole('link', { name: '2 new incidents' })).toHaveAttribute('href', '/incidents?kind=bad_address')
    expect(logs.queryByText('No incidents in 7 days')).toBeNull()
  })

  it('once what feeds it stopped or was removed, the bad-address tile still shows its count and leads to the list', async () => {
    for (const state of ['quiet', 'not_set_up'] as const) {
      overview((o) => ({ ...o, watchers: o.watchers.map((w) => ({ ...w, state })) }))
      const page = renderApp('/detection')
      const bad = await row('bad-addresses')
      expect(bad.getByText('3')).toBeInTheDocument()
      expect(bad.getByRole('link', { name: 'Open bad destinations' })).toHaveAttribute('href', '/logs?view=bad')
      page.unmount()
    }
  })

  it('does not list bad connections: Logs has that list, and the tile leads to it', async () => {
    renderApp('/detection')
    const bad = await row('bad-addresses')
    expect(bad.getByRole('link', { name: 'Open bad destinations' })).toHaveAttribute('href', '/logs?view=bad')
    expect(screen.queryByText(/seen on the mirror port/)).toBeNull()
  })
})

describe('intrusion detection: the bad-address row says what feeds it', () => {
  const w = (id: Watcher['id'], state: Watcher['state'], last: string | null = null): Watcher => ({ id, module: 'x', state, detail: '', last_input_at: last, detections_7d: 0, daily_7d: [0, 0, 0, 0, 0, 0, 0], action: null })
  it('watching while the mirror port or received logs are; else it needs one of them, with the step to take', () => {
    expect(badAddressRow([w('logs', 'watching', '2026-11-24T00:00:00.000Z'), w('mirror_port', 'not_set_up')])).toMatchObject({ state: 'watching', sources: ['logs'], last: '2026-11-24T00:00:00.000Z' })
    expect(badAddressRow([w('logs', 'quiet'), w('mirror_port', 'not_set_up')])).toMatchObject({ state: 'quiet', to: '/logs?tab=sources' })
    expect(badAddressRow([w('logs', 'not_set_up'), w('mirror_port', 'not_set_up')])).toMatchObject({ state: 'not_set_up', to: '/logs?tab=sources&add=source' })
    expect(badAddressRow([w('logs', 'off'), w('mirror_port', 'off')])).toMatchObject({ state: 'not_set_up', to: '/settings/modules#module-logs' })
  })

  it('fed by received logs alone, it says DNS lookups of the box and the LAN need a mirror port or a DNS log, with the step to add one', () => {
    expect(badAddressRow([w('logs', 'watching', '2026-11-24T00:00:00.000Z'), w('mirror_port', 'not_set_up')]).dnsGap).toBe('/logs?tab=sources&add=source')
    expect(badAddressRow([w('logs', 'quiet'), w('mirror_port', 'off')]).dnsGap).toBe('/logs?tab=sources&add=source')
    // a mirror port sees the lookups on the LAN: nothing to add
    expect(badAddressRow([w('logs', 'watching'), w('mirror_port', 'watching')]).dnsGap).toBeNull()
    expect(badAddressRow([w('logs', 'off'), w('mirror_port', 'quiet')]).dnsGap).toBeNull()
    // nothing feeds it: the row's own text already says what is needed
    expect(badAddressRow([w('logs', 'not_set_up'), w('mirror_port', 'not_set_up')]).dnsGap).toBeNull()
  })

  it('on the page, logs without a mirror port: the DNS line and its link are on the row', async () => {
    networkStore.update((s) => ({ ...s, span: { ...s.span, enabled: false, interface: null }, ifaces: s.ifaces.map((i) => (i.role === 'span' ? { ...i, role: 'unused' as const } : i)) }))
    renderApp('/detection')
    const r = await row('bad-addresses')
    expect(r.getByTestId('bad-addresses-dns-gap')).toHaveTextContent(/Without a mirror port, the names the box and the devices on your LAN look up \(DNS\)/)
    expect(r.getByRole('link', { name: 'Add a DNS log source' })).toHaveAttribute('href', '/logs?tab=sources&add=source')
  })

  it('on the page, with no input: it says a mirror port or a firewall or DNS log is needed and offers to add a log source', async () => {
    renderApp('/detection')
    const r = await row('bad-addresses')
    expect(r.getByText('Bad addresses')).toBeInTheDocument()
    expect(r.getByText(/^(Watching|Quiet|Not set up)$/)).toBeInTheDocument()
    for (const l of r.getAllByRole('link')) expect(l).toHaveAttribute('href', expect.stringMatching(/^\/(logs|settings|incidents)/))
  })
})
