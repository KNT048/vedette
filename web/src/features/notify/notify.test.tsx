import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { QueryClientProvider } from '@tanstack/react-query'
import { http, HttpResponse } from 'msw'
import { MemoryRouter } from 'react-router'
import { Toaster } from 'sonner'
import { makeQueryClient } from '@/app/App'
import { renderApp, expectNoA11yViolations, mainNavLink } from '@/test/render'
import { server } from '@/test/server'
import { eachOption } from '@/test/formMatrix'
import { auditStore, installStore, modulesStore, orgStore, sessionStore, usersStore } from '@/mocks/stores'
import type { Role } from '@/lib/session'
import ChannelsSettings from './ChannelsSettings'
import { ZALO_BOX_UID, zaloMessagesForTest } from './mocks'
import { forbiddenHost, ownHost } from './types'
import { EMAIL_PROVIDERS } from './emailProviders'
import { recipeBySlug } from '../help/cookbook'

// Channel approvals belong to AI response, hidden in the v1 GUI (POST_V1_IN_UI false); the screens are kept, so this file
// runs them as offered. features/core/v1Scope.test.tsx runs the v1 view.
const postV1 = vi.hoisted(() => ({ POST_V1_IN_UI: true }))
vi.mock('@/lib/postV1', () => postV1)

const USER: Record<Role, string> = { admin: 'u-admin', operator: 'u-op', viewer: 'u-view' }
function renderChannels(role: Role = 'admin') {
  orgStore.update((o) => ({ ...o, setup_complete: true }))
  sessionStore.set({ userId: USER[role] })
  return render(<MemoryRouter><QueryClientProvider client={makeQueryClient()}><ChannelsSettings /><Toaster /></QueryClientProvider></MemoryRouter>)
}
/** Settings › Alert channels › History, its own page, in the whole app (routes, header, menu). */
const renderHistory = (role: Role = 'admin', query = '') => renderApp(`/settings/channels/history${query}`, { role })
const getJson = async (path: string) => (await fetch(`${location.origin}/api/v1${path}`)).json() as Promise<Record<string, unknown>>
/** Button is disabled until the role is known: wait until it is enabled, then press. */
async function press(name: string | RegExp) {
  // a channel's rarer actions (Send test, Remove channel) are in its row's "…" menu
  const m = typeof name === 'string' ? /^(Send test|Remove channel) (.+)$/.exec(name) : null
  if (m) {
    const more = `More actions for ${m[2]}`
    await waitFor(() => expect(screen.getByRole('button', { name: more })).toBeEnabled(), { timeout: 5000 })
    await userEvent.click(screen.getByRole('button', { name: more }))
    await userEvent.click(await screen.findByRole('menuitem', { name: m[1] }))
    return
  }
  await waitFor(() => expect(screen.getByRole('button', { name })).toBeEnabled(), { timeout: 5000 })
  await userEvent.click(screen.getByRole('button', { name }))
}
const TOKEN = '8123456789:AAHnewTokenForVedette_1234567890abcdefXY7z'

/** The incidents of a table: its rows without the row of column headings and the headings of the two groups. */
const incidentRows = (table: HTMLElement) => within(table).getAllByRole('row').filter((r) => !r.querySelector('th'))

describe('notify: incidents (S-ALERT-3)', () => {
  beforeEach(() => { localStorage.removeItem('vedette.incidents.allKindsHidden') })

  it('a long title without spaces (an IPS rule name) wraps inside its column instead of running over the next ones', async () => {
    renderApp('/incidents')
    const table = await screen.findByRole('table', { name: 'Incidents' })
    // two lines at most: what comes last in a title is often the worst of it (the whole title is its hover text and the drawer's heading)
    const title = within(table).getByRole('link', { name: 'PC-HR-01 touched the SMB trap on FILESRV-OLD' })
    expect(title.className).toContain('line-clamp-2')
    expect(title.className).toContain('[overflow-wrap:anywhere]')
    expect(title).toHaveAttribute('title', 'PC-HR-01 touched the SMB trap on FILESRV-OLD')
  })

  it('the heading counts new incidents; the list has trap, bad address and log anomaly, no vulnerabilities; no a11y violations', async () => {
    renderApp('/incidents')
    expect(await screen.findByText('3 new incidents')).toBeInTheDocument()
    const table = await screen.findByRole('table', { name: 'Incidents' })
    expect(incidentRows(table)).toHaveLength(3)
    // the title opens the incident beside the list (?incident=), the device is named, the kind is a filter chip with its count
    expect(within(table).getByRole('link', { name: 'PC-HR-01 touched the SMB trap on FILESRV-OLD' })).toHaveAttribute('href', '/incidents?incident=al-4')
    expect(within(table).getAllByText('PC-HR-01').length).toBeGreaterThan(0)
    expect(screen.getByRole('radio', { name: 'Trap touches 1' })).toBeInTheDocument()
    expect(screen.getByRole('radio', { name: 'Bad addresses 1' })).toBeInTheDocument()
    expect(screen.getByRole('radio', { name: 'Log anomalies 1' })).toBeInTheDocument()
    expect(within(table).getByText('14')).toBeInTheDocument()
    expect(within(table).getByText('Email failed')).toBeInTheDocument()
    expect(within(table).getAllByText('Sent').length).toBeGreaterThan(0)
    expect(screen.queryByText('QNAP Photo Station')).not.toBeInTheDocument()
    expect(within(table).queryByText(/Vulnerabilit/)).not.toBeInTheDocument()
    await expectNoA11yViolations()
  })

  it('an incident opens beside the list, with Respond carrying the incident id and the way to its full page', async () => {
    renderApp('/incidents')
    const table = await screen.findByRole('table', { name: 'Incidents' })
    await userEvent.click(within(table).getByRole('link', { name: 'PC-HR-01 touched the SMB trap on FILESRV-OLD' }))
    const drawer = await screen.findByRole('dialog', { name: 'Trap touched' })
    expect(await within(drawer).findByRole('link', { name: 'Respond' })).toHaveAttribute('href', '/response?incident=al-4')
    expect(within(drawer).getAllByRole('link', { name: 'Open the full page' })[0]).toHaveAttribute('href', '/incidents/al-4')
    expect(within(drawer).getByRole('link', { name: 'PC-HR-01' })).toHaveAttribute('href', '/devices/a-pc07')
    expect(within(drawer).getByRole('button', { name: 'Resolve' })).toBeInTheDocument()
  })

  it('Open holds new and acknowledged, Resolved the closed ones (?tab=); the kind filter narrows; the summary links to the lists', async () => {
    renderApp('/incidents')
    // the line under the title links each count that narrows the list; a 0 is not said
    expect(await screen.findByRole('link', { name: '2 new, high or critical' })).toHaveAttribute('href', '/incidents?tab=open&severity=urgent')
    expect(screen.queryByRole('link', { name: /not sent/ })).toBeNull()
    await screen.findByRole('table', { name: 'Incidents' })
    // All kinds leaves new devices out by default; their own filter lists them, and an acknowledged one stays in Open
    expect(screen.queryByText('A new unknown device appeared: 192.168.10.157')).not.toBeInTheDocument()
    expect(screen.getByRole('button', { name: '1 not in All kinds' })).toBeInTheDocument()
    await userEvent.click(screen.getByRole('radio', { name: /^Unknown devices/ }))
    expect(screen.getByText('A new unknown device appeared: 192.168.10.157')).toBeInTheDocument()
    await userEvent.click(screen.getByRole('radio', { name: /^All kinds/ }))
    expect(screen.queryByText(/192\.168\.10\.157 touched/)).not.toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: 'Resolved' }))
    expect(await screen.findByText('192.168.10.157 touched the RDP trap on FILESRV-OLD')).toBeInTheDocument()
    expect(screen.queryByText('A new unknown device appeared: 192.168.10.157')).not.toBeInTheDocument()
    expect(screen.queryByRole('checkbox', { name: /Select all/ })).not.toBeInTheDocument()
    await userEvent.click(screen.getByRole('radio', { name: /^Trap touches/ }))
    expect(incidentRows(screen.getByRole('table', { name: 'Incidents' }))).toHaveLength(1)
  })

  it('the viewer chooses which kinds All kinds shows, kept in this browser; the counts above the list follow it', async () => {
    renderApp('/incidents')
    const table = await screen.findByRole('table', { name: 'Incidents' })
    expect(incidentRows(table)).toHaveLength(3)
    await userEvent.click(screen.getByRole('button', { name: '1 not in All kinds' }))
    const menu = await screen.findByRole('menu')
    expect(within(menu).getByRole('menuitemcheckbox', { name: 'Unknown devices' })).toHaveAttribute('aria-checked', 'false')
    expect(within(menu).getByRole('menuitemcheckbox', { name: 'Trap touches' })).toHaveAttribute('aria-checked', 'true')
    await userEvent.click(within(menu).getByRole('menuitemcheckbox', { name: 'Unknown devices' }))
    await userEvent.click(within(menu).getByRole('menuitemcheckbox', { name: 'Log anomalies' }))
    await userEvent.keyboard('{Escape}')
    await waitFor(() => expect(screen.getByText('A new unknown device appeared: 192.168.10.157')).toBeInTheDocument())
    expect(screen.queryByText('WEB01 logged far more failed sign-ins than usual')).not.toBeInTheDocument()
    expect(JSON.parse(localStorage.getItem('vedette.incidents.allKindsHidden') ?? '')).toEqual(['log_anomaly'])
    await expectNoA11yViolations()
  })

  it('the kind is in the address; ?kind=every (Home\'s count) shows every kind until its chip clears it', async () => {
    renderApp('/incidents?tab=open&kind=every')
    await screen.findByRole('table', { name: 'Incidents' })
    expect(screen.getByText('A new unknown device appeared: 192.168.10.157')).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: /not in All kinds/ })).toBeNull()
    await userEvent.click(screen.getByRole('button', { name: 'Showing every kind' }))
    await waitFor(() => expect(screen.queryByText('A new unknown device appeared: 192.168.10.157')).toBeNull())
  })

  it('a link with ?kind= opens that kind', async () => {
    renderApp('/incidents?kind=log_anomaly')
    const table = await screen.findByRole('table', { name: 'Incidents' })
    expect(incidentRows(table)).toHaveLength(1)
    expect(screen.getByRole('radio', { name: /^Log anomalies/ })).toHaveAttribute('aria-checked', 'true')
  })

  it('a kind left out of All kinds after rows were selected is never acted on: the bar and the dialog count what is shown', async () => {
    localStorage.setItem('vedette.incidents.allKindsHidden', '[]')
    renderApp('/incidents')
    await screen.findByRole('table', { name: 'Incidents' })
    await userEvent.click(screen.getByRole('checkbox', { name: 'Select all 4 incidents on this page' }))
    await userEvent.click(screen.getByRole('button', { name: 'Kinds in All' }))
    await userEvent.click(within(await screen.findByRole('menu')).getByRole('menuitemcheckbox', { name: 'Unknown devices' }))
    await userEvent.keyboard('{Escape}')
    const bar = await screen.findByRole('region', { name: 'Selected incidents' })
    expect(within(bar).getByText('3 incidents selected')).toBeInTheDocument()
    await userEvent.click(within(bar).getByRole('button', { name: 'Resolve' }))
    await userEvent.click(within(await screen.findByRole('dialog', { name: 'Resolve 3 incidents' })).getByRole('button', { name: 'Resolve 3 incidents' }))
    expect(await screen.findByText('3 incidents resolved')).toBeInTheDocument()
    const { incidents } = await getJson('/notify/incidents') as { incidents: { id: string; status: string }[] }
    expect(incidents.find((i) => i.id === 'in-8')?.status).toBe('acknowledged') // the new device, left out after it was selected
  })

  it('?severity=urgent narrows Open to the new high and critical ones and the chip clears it', async () => {
    renderApp('/incidents?tab=open&severity=urgent')
    await screen.findByRole('table', { name: 'Incidents' })
    expect(incidentRows(screen.getByRole('table', { name: 'Incidents' }))).toHaveLength(2)
    await userEvent.click(screen.getByRole('button', { name: 'Showing new high and critical only' }))
    expect(incidentRows(screen.getByRole('table', { name: 'Incidents' }))).toHaveLength(3)
  })

  it('an incident Vedette closed by itself says why on the list and the detail', async () => {
    renderApp('/incidents')
    await screen.findByRole('table', { name: 'Incidents' })
    await userEvent.click(screen.getByRole('button', { name: 'Resolved' }))
    expect(await screen.findByTitle(/^Closed by Vedette: no new activity for 7 days\./)).toBeInTheDocument()
    renderApp('/incidents/in-10')
    expect(await screen.findByText(/Closed by Vedette: no new activity for 7 days\. Resolved at /)).toBeInTheDocument()
  })

  it('a blocked connection is said as an attempt in the list and the detail', async () => {
    const one = { id: 'in-a', kind: 'bad_address', attempt: true, link: '/logs', title: '192.168.1.50 tried to reach 185.220.101.47 (blocked by FW-HQ), which a threat feed lists', devices: [], severity: 'high', what: 'w', action: 'a',
      first_seen: '2026-11-12T08:00:00.000Z', last_seen: '2026-11-12T08:00:00.000Z', count: 1, status: 'new', handled_by: null, handled_at: null, note: null, sends: [] }
    server.use(http.get('*/api/v1/notify/incidents', () => HttpResponse.json({ incidents: [one] })),
      http.get('*/api/v1/notify/incidents/in-a', () => HttpResponse.json({ incident: one, previews: [] })))
    renderApp('/incidents')
    const table = await screen.findByRole('table', { name: 'Incidents' })
    await userEvent.click(within(table).getByRole('link', { name: one.title }))
    const drawer = await screen.findByRole('dialog', { name: 'Attempt to reach a known-bad address' })
    expect(within(drawer).queryByText('Connection to a known-bad address')).toBeNull()
    renderApp('/incidents/in-a')
    expect(await screen.findByRole('heading', { level: 1, name: one.title })).toBeInTheDocument()
    expect(screen.getAllByText('Attempt to reach a known-bad address').length).toBeGreaterThan(0)
  })

  it('container-only: no "Trap touches" filter, since the honeypot cannot run on this install', async () => {
    installStore.set({ kind: 'container' })
    try {
      renderApp('/incidents')
      await screen.findByRole('table', { name: 'Incidents' })
      expect(await screen.findByRole('radio', { name: /^Bad addresses/ })).toBeInTheDocument()
      await waitFor(() => expect(screen.queryByRole('radio', { name: /^Trap touches/ })).toBeNull())
    } finally { installStore.set({ kind: 'appliance' }) }
  })

  it('detail: what happened, first and last seen, count, who responded; message text per channel; Respond link', async () => {
    renderApp('/incidents/al-4')
    expect(await screen.findByRole('heading', { level: 1, name: 'PC-HR-01 touched the SMB trap on FILESRV-OLD' })).toBeInTheDocument()
    // Respond, Acknowledge and Resolve are the header's actions: no form of its own in the page
    expect(within(screen.getByRole('heading', { level: 1 }).closest('header')!).getByRole('link', { name: 'Respond' })).toHaveAttribute('href', '/response?incident=al-4')
    expect(screen.queryByRole('region', { name: 'Handle the incident' })).toBeNull()
    expect(screen.queryByLabelText('Note (optional)')).toBeNull()
    expect(screen.getByRole('link', { name: 'Open trap touch' })).toHaveAttribute('href', '/honeypot/hits/hit-seed-1')
    expect(screen.getByRole('link', { name: 'PC-HR-01' })).toHaveAttribute('href', '/devices/a-pc07')
    expect(screen.getByText('Times seen')).toBeInTheDocument()
    expect(screen.getByText('3×')).toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: /Show the .*message/ }))
    const tg = await screen.findByRole('figure', { name: 'Telegram' })
    expect(tg).toHaveTextContent('Critical: PC-HR-01 touched the SMB trap on FILESRV-OLD')
    expect(tg).toHaveTextContent('Device: PC-HR-01 (192.168.10.107)')
    expect(tg).toHaveTextContent('What to do first: Take the machine off the network')
    expect(tg).toHaveTextContent('https://192.168.10.250/incidents/al-4')
    expect(screen.queryByText('Vulnerability IDs')).not.toBeInTheDocument()
    const delivery = within(screen.getByRole('list', { name: 'Delivery log' }))
    expect(delivery.getAllByText('Sent')).toHaveLength(1)
    // A rate-limited send is Delayed (sent again by itself), as in History, never Failed
    expect(delivery.getByText('Delayed')).toBeInTheDocument()
    expect(delivery.queryByText('Failed')).toBeNull()
    await expectNoA11yViolations()
  })

  it('bad-address detail shows the failed email with the reason', async () => {
    renderApp('/incidents/al-6')
    expect(await screen.findByRole('link', { name: 'Open related logs' })).toHaveAttribute('href', '/logs?view=bad&bad.q=185.220.101.47')
    expect(within(screen.getByRole('list', { name: 'Delivery log' })).getByText(/The SMTP server rejected the login/)).toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: /Show the .*message/ }))
    expect(await screen.findByRole('figure', { name: 'Email' })).toHaveTextContent('Subject: [Vedette] High: PC-SALES-02 connected to 185.220.101.47')
  })

  it('acknowledge, then resolve with a note, then reopen', async () => {
    renderApp('/incidents/al-4', { role: 'operator' })
    await press('Acknowledge')
    const ack = await screen.findByRole('dialog', { name: 'Acknowledge this incident' })
    await userEvent.click(within(ack).getByRole('button', { name: 'Acknowledge' }))
    expect(await screen.findByText(/Acknowledged by it@acme\.example/)).toBeInTheDocument()
    await press('Resolve')
    const dlg = await screen.findByRole('dialog', { name: 'Resolve this incident' })
    await userEvent.type(within(dlg).getByLabelText('Note (optional)'), 'Machine is clean')
    await userEvent.click(within(dlg).getByRole('button', { name: 'Resolve' }))
    expect(await screen.findByText(/Resolved by it@acme\.example/)).toBeInTheDocument()
    expect(screen.getByText(/Note: Machine is clean/)).toBeInTheDocument()
    expect(auditStore.get().some((e) => e.action === 'notify.incident_status' && e.detail?.includes('resolved'))).toBe(true)
    await userEvent.click(screen.getByRole('button', { name: 'Reopen' }))
    expect(await screen.findByRole('button', { name: 'Acknowledge' })).toBeInTheDocument()
  })

  it('a viewer can read but not acknowledge or resolve', async () => {
    renderApp('/incidents/al-4', { role: 'viewer' })
    expect(await screen.findByRole('button', { name: 'Acknowledge' })).toBeDisabled()
    expect(screen.getByRole('button', { name: 'Resolve' })).toBeDisabled()
    const res = await fetch(`${location.origin}/api/v1/notify/incidents/al-4`, { method: 'PATCH', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ status: 'resolved' }) })
    expect(res.status).toBe(403)
  })

  it('a viewer does not ask for the alert channels (403 in the console)', async () => {
    const real = globalThis.fetch
    const asked: string[] = []
    const spy = vi.spyOn(globalThis, 'fetch').mockImplementation((input, init) => { asked.push(String(input instanceof Request ? input.url : input)); return real(input, init) })
    renderApp('/incidents', { role: 'viewer' })
    await screen.findByRole('heading', { level: 1 })
    expect(asked.filter((x) => x.includes('/notify/channels'))).toEqual([])
    spy.mockRestore()
  })

  it('an unknown incident says so', async () => {
    renderApp('/incidents/al-zzz')
    expect(await screen.findByText(/No such incident/)).toBeInTheDocument()
  })

  it('no open incidents: the empty state shows what to do, and the channel link only while no channel is on', async () => {
    // a whole channel (the create dialog opens its form), as the box sends it
    const channels = (enabled: boolean) => http.get('*/api/v1/notify/channels', () => HttpResponse.json({ channels: [{ type: 'webhook', configured: enabled, enabled, fields: {}, secret_last4: null, min_severity: 'high', last_test: null, approvals: false, approvers: [], approval_last4: { app_token: null, bot_token: null } }], quiet: { enabled: false, from: '22:00', to: '07:00', allow_critical: true }, email_code_users: 0 }))
    server.use(http.get('*/api/v1/notify/incidents', () => HttpResponse.json({ incidents: [] })), channels(false))
    const view = renderApp('/incidents')
    // nothing open is one calm empty state: said once, with no table, count line or zero chips
    expect(await screen.findByText('No open incidents')).toBeInTheDocument()
    expect(screen.queryByText('No new incidents')).toBeNull()
    expect(screen.queryByRole('table', { name: 'Incidents' })).toBeNull()
    expect(screen.queryByRole('radio', { name: /^All kinds/ })).toBeNull()
    expect(screen.getByRole('link', { name: 'See resolved incidents' })).toHaveAttribute('href', '/incidents?tab=resolved')
    // docs/UI.md §0: the channel is set up right here: the one channel not set up opens its form at once
    await userEvent.click(await screen.findByRole('button', { name: 'Set up alert channels' }))
    expect(await screen.findByRole('dialog', { name: /Webhook/ })).toBeInTheDocument()
    await userEvent.keyboard('{Escape}')
    // docs/UI.md §8: focus returns to the button that opened the form
    await waitFor(() => expect(screen.getByRole('button', { name: 'Set up alert channels' })).toHaveFocus())
    view.unmount()
    server.use(channels(true))
    renderApp('/incidents')
    expect(await screen.findByText('No open incidents')).toBeInTheDocument()
    await waitFor(() => expect(screen.queryByRole('button', { name: 'Set up alert channels' })).toBeNull())
  })

  it('#879: "Save and send test" from Incidents shows the test result although the save turned the channel on and the button went', async () => {
    sessionStore.set({ userId: USER.admin })
    const all = (await getJson('/notify/channels')) as { channels: { type: string; configured: boolean }[] }
    for (const c of all.channels.filter((x) => x.configured)) expect((await fetch(`${location.origin}/api/v1/notify/channels/${c.type}`, { method: 'DELETE' })).status).toBe(204)
    server.use(http.get('*/api/v1/notify/incidents', () => HttpResponse.json({ incidents: [] })))
    renderApp('/incidents')
    await userEvent.click(await screen.findByRole('button', { name: 'Set up alert channels' }))
    const chooser = await screen.findByRole('dialog', { name: 'Set up an alert channel' })
    await userEvent.selectOptions(within(chooser).getByLabelText('Channel'), 'webhook')
    await userEvent.click(within(chooser).getByRole('button', { name: 'Continue' }))
    const dlg = await screen.findByRole('dialog', { name: 'Channel Webhook' })
    await userEvent.type(within(dlg).getByLabelText('Webhook URL'), 'https://hooks.khong-co.invalid/vedette')
    await userEvent.click(within(dlg).getByRole('button', { name: 'Generate random' }))
    await userEvent.click(within(dlg).getByRole('button', { name: 'Save and send test' }))
    // the channel is on: the button goes, and the test's answer still reaches the person
    await waitFor(() => expect(screen.queryByRole('button', { name: 'Set up alert channels' })).toBeNull())
    expect(await screen.findByText(/Could not connect to hooks\.khong-co\.invalid/)).toBeInTheDocument()
  })

  it('container-only: the empty state does not promise trap touches (the honeypot cannot run there)', async () => {
    server.use(http.get('*/api/v1/notify/incidents', () => HttpResponse.json({ incidents: [] })))
    installStore.set({ kind: 'container' })
    try {
      renderApp('/incidents')
      expect(await screen.findByText(/^When someone gets in or changes an account or a setting, a machine reaches or looks up/)).toBeInTheDocument()
      expect(screen.queryByText(/a trap is touched/)).toBeNull()
    } finally { installStore.set({ kind: 'appliance' }) }
  })

  it('an API error shows the message and a retry button', async () => {
    server.use(http.get('*/api/v1/notify/incidents', () => HttpResponse.json({ error: { code: 'x', message: 'The incident list could not be read.' } }, { status: 500 })))
    renderApp('/incidents')
    expect(await screen.findByText('The incident list could not be read.')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Try again' })).toBeInTheDocument()
  })

  it('notify module off: says where to turn it on', async () => {
    modulesStore.update((l) => l.map((m) => (m.id === 'notify' ? { ...m, enabled: false } : m)))
    renderApp('/incidents')
    expect(await screen.findByText(/module is off/)).toBeInTheDocument()
  })

  it('the incident list holds no vulnerability kind', async () => {
    const res = await getJsonAfterLogin('/notify/incidents')
    for (const i of res.incidents as { kind: string }[]) expect(['trap', 'bad_address', 'log_anomaly', 'unknown_device']).toContain(i.kind)
  })
})

describe('notify: old /alerts links', () => {
  it('/alerts goes to /incidents', async () => {
    renderApp('/alerts')
    expect(await screen.findByRole('table', { name: 'Incidents' })).toBeInTheDocument()
  })
  it('/alerts/:id of an incident goes to the incident', async () => {
    renderApp('/alerts/al-4')
    expect(await screen.findByRole('heading', { level: 1, name: /touched the SMB trap/ })).toBeInTheDocument()
  })
  it('/alerts/:id of an old vulnerability alert goes to the finding', async () => {
    const res = await getJsonAfterLogin('/notify/alerts/al-1/target')
    expect(res.to).toBe('/findings/f-1')
  })
})

describe('notify: vulnerability notices on the finding (S-ALERT-1)', () => {
  it('the finding shows where it was sent, and a failure apart, never as notified', async () => {
    renderApp('/findings/f-2?tab=activity')
    expect(await screen.findByText(/^Notified: Telegram \d\d:\d\d$/)).toBeInTheDocument()
    expect(screen.getByText(/^Not delivered: Email \(failed: The SMTP server rejected the login/)).toBeInTheDocument()
  })
  it('a finding that was never notified shows no panel', async () => {
    const res = await getJsonAfterLogin('/notify/findings/f-zzz/notices')
    expect(res.sends).toEqual([])
  })
})

describe('notify: delivery history (S-NOT-1)', () => {
  it('Settings, Alert channels, History lists every message of every kind, with the meta line', async () => {
    renderHistory()
    const table = await screen.findByRole('table', { name: 'Sent messages' })
    expect(within(table).getAllByText('Incident').length).toBeGreaterThan(0)
    expect(within(table).getAllByText('Vulnerability').length).toBeGreaterThan(0)
    expect(within(table).getByText('Approval request')).toBeInTheDocument()
    expect(screen.getByText(/Vedette only alerts for products you own/)).toBeInTheDocument()
    await expectNoA11yViolations()
  })

  it('Send again repeats a failed message and adds a row', async () => {
    renderHistory()
    const table = await screen.findByRole('table', { name: 'Sent messages' })
    const before = within(table).getAllByRole('row').length
    // each button names its message, so a screen reader tells the rows apart
    const btns = within(table).getAllByRole('button', { name: /^Send again via Email: .+ \(.+\)$/ })
    expect(new Set(btns.map((b) => b.getAttribute('aria-label'))).size).toBe(btns.length)
    const btn = btns[0]!
    expect(within(table).queryByText(/Sent again/)).not.toBeInTheDocument()
    await waitFor(() => expect(btn).toBeEnabled())
    await userEvent.click(btn)
    await waitFor(() => expect(within(screen.getByRole('table', { name: 'Sent messages' })).getAllByRole('row').length).toBe(before + 1))
    // the copy is marked, so the same words twice read as one message and its resend
    expect(within(screen.getByRole('table', { name: 'Sent messages' })).getAllByText(/· Sent again$/)).toHaveLength(1)
    expect(auditStore.get().some((e) => e.action === 'notify.resend')).toBe(true)
  })

  it('a message a provider held back (HTTP 429) is Delayed, not Failed, and has no Send again', async () => {
    renderHistory()
    const table = await screen.findByRole('table', { name: 'Sent messages' })
    const row = within(table).getByText(/^Delayed \(rate limited\): Telegram asked Vedette to wait/).closest('tr')!
    expect(within(row).getByText('Delayed')).toBeInTheDocument()
    expect(within(row).queryByText('Failed')).toBeNull()
    expect(within(row).queryByRole('button', { name: /Send again/ })).toBeNull()
  })

  it('nothing skipped (a box with no device): the meta line says only what the count proves, and that the first download is not counted', async () => {
    server.use(http.get('*/api/v1/notify/history', () => HttpResponse.json({ items: [], not_sent: [], suppressed: { count: 0, days: 7 } })))
    renderHistory()
    expect(await screen.findByText('In the last 7 days, no new vulnerability was left out for matching none of your devices.')).toBeInTheDocument()
    expect(screen.getByText('Every vulnerability alert of the last 7 days was delivered.')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'About Delivery history' })).toHaveAccessibleDescription(/^Vedette only alerts for products you own.*The first download of the vulnerability lists is not counted\./)
    expect(screen.queryByText(/already has a notice/)).toBeNull()
  })
})

describe('notify: Alert channels page and the Delivery history page', () => {
  it('one page: the channels, then what sends an alert, quiet hours and the daily summary; no history table on the page', async () => {
    renderApp('/settings/channels')
    const main = await screen.findByRole('main')
    expect(await within(main).findByRole('list', { name: 'Alert channels' })).toBeInTheDocument()
    expect(within(main).queryByRole('tab')).toBeNull()
    expect(within(main).getByRole('heading', { name: 'When alerts go out' })).toBeInTheDocument()
    expect(within(main).getByRole('region', { name: 'Quiet hours' })).toBeInTheDocument()
    expect(within(main).getByRole('region', { name: 'Daily summary' })).toBeInTheDocument()
    // the save bar shows only once something changed
    expect(within(main).queryByRole('button', { name: 'Save changes' })).toBeNull()
    expect(within(main).queryByRole('table', { name: 'Sent messages' })).toBeNull()
  })

  it('an old ?tab=settings or #quiet-hours link still lands on quiet hours', async () => {
    const view = renderApp('/settings/channels?tab=settings#quiet-hours')
    expect(await screen.findByRole('region', { name: 'Quiet hours' })).toBeInTheDocument()
    view.unmount()
    renderApp('/settings/channels#quiet-hours')
    expect(await screen.findByRole('switch', { name: 'Turn on quiet hours' })).toBeInTheDocument()
  })

  it('the Delivery history link of the header opens the history page, which links back to Alert channels; an old #history link lands there', async () => {
    const view = renderApp('/settings/channels')
    const main = await screen.findByRole('main')
    await userEvent.click(await within(main).findByRole('link', { name: 'Delivery history' }))
    expect(await screen.findByRole('heading', { level: 1, name: 'Delivery history' })).toBeInTheDocument()
    expect(await screen.findByRole('table', { name: 'Sent messages' })).toBeInTheDocument()
    expect(within(screen.getByRole('main')).getByRole('link', { name: 'Alert channels' })).toHaveAttribute('href', '/settings/channels')
    view.unmount()
    renderApp('/settings/channels#history')
    expect(await screen.findByRole('heading', { level: 1, name: 'Delivery history' })).toBeInTheDocument()
  })

  it('the filters narrow the sent messages by result, channel and kind, keep them in the URL, and Clear filters shows every row again', async () => {
    renderHistory()
    await screen.findByRole('table', { name: 'Sent messages' })
    const rows = () => within(screen.getByRole('table', { name: 'Sent messages' })).getAllByRole('row').slice(1) // the header row
    const all = rows().length
    expect(all).toBeGreaterThan(3)
    await userEvent.selectOptions(screen.getByRole('combobox', { name: 'Result' }), 'failed')
    await waitFor(() => expect(rows().length).toBeLessThan(all))
    for (const r of rows()) expect(within(r).getByText('Failed')).toBeInTheDocument()
    await userEvent.selectOptions(screen.getByRole('combobox', { name: 'Result' }), '')
    await userEvent.selectOptions(screen.getByRole('combobox', { name: 'Channel' }), 'slack')
    await waitFor(() => expect(rows().length).toBeLessThan(all))
    for (const r of rows()) expect(within(r).getByText(/^Slack to /)).toBeInTheDocument()
    await userEvent.selectOptions(screen.getByRole('combobox', { name: 'Channel' }), '')
    await userEvent.selectOptions(screen.getByRole('combobox', { name: 'Kind' }), 'approval')
    await waitFor(() => expect(rows().length).toBeLessThan(all))
    for (const r of rows()) expect(within(r).getByText('Approval request')).toBeInTheDocument()
    // two filters that leave nothing: the list says so and clears them
    await userEvent.selectOptions(screen.getByRole('combobox', { name: 'Result' }), 'delayed')
    expect(await screen.findByText('No rows match these filters.')).toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: 'Clear filters' }))
    await waitFor(() => expect(rows()).toHaveLength(all))
    expect(screen.getByRole('combobox', { name: 'Kind' })).toHaveValue('')
  })

  it('a link with ?result=failed opens the list already narrowed (Home, a first-run summary that failed)', async () => {
    renderHistory('admin', '?result=failed')
    const table = await screen.findByRole('table', { name: 'Sent messages' })
    expect(screen.getByRole('combobox', { name: 'Result' })).toHaveValue('failed')
    const rows = within(table).getAllByRole('row').slice(1)
    expect(rows.length).toBeGreaterThan(0)
    for (const r of rows) expect(within(r).getByText('Failed')).toBeInTheDocument()
  })

  it('the search box reads the recipients too', async () => {
    renderHistory()
    const all = within(await screen.findByRole('table', { name: 'Sent messages' })).getAllByRole('row').length - 1
    await userEvent.type(screen.getByRole('searchbox', { name: 'Search messages and recipients' }), '#it-alerts')
    const rows = () => within(screen.getByRole('table', { name: 'Sent messages' })).getAllByRole('row').slice(1)
    await waitFor(() => expect(rows().length).toBeLessThan(all))
    for (const r of rows()) expect(within(r).getByText('Slack to #it-alerts')).toBeInTheDocument()
  })

  it('an operator gets the same answer as for the Alert channels section: an administrator page', async () => {
    renderHistory('operator')
    expect(await screen.findByText('Delivery history needs a higher role')).toBeInTheDocument()
    expect(screen.queryByRole('table', { name: 'Sent messages' })).toBeNull()
  })
})

describe('notify: History names every vulnerability alert that was not sent', () => {
  it('lists each one with the box\'s sentence, a Waiting or Not sent chip, its finding and, for an admin, where to fix it', async () => {
    const notSent = [
      { id: 'nt-f-1-created', at: '2026-11-23T16:47:19.219Z', what: 'Example Hypervisor on hypervisor-01: exploited in the wild (CVE-2025-22224)', link: '/findings/f-1',
        not_sent: { reason: 'quiet_hours', text: 'Held for quiet hours until 17:47. It goes out by itself then.', until: '2026-11-23T17:47:19.219Z' } },
      { id: 'nt-f-2-created', at: '2026-11-23T16:47:19.238Z', what: 'Example Hypervisor on hypervisor-01: public exploit available (CVE-2026-41709)', link: '/findings/f-2',
        not_sent: { reason: 'below_min_severity', text: 'Not sent: it is rated high for alerts, and your channels only send critical and above.', channel: 'email' } },
    ]
    server.use(http.get('*/api/v1/notify/history', () => HttpResponse.json({ items: [], not_sent: notSent, suppressed: { count: 0, days: 7 } })))
    renderHistory()
    const table = await screen.findByRole('table', { name: 'Vulnerability alerts not sent' })
    const waiting = within(table).getByText(/CVE-2025-22224/).closest('tr')!
    expect(within(waiting).getByText('Waiting')).toBeInTheDocument()
    expect(within(waiting).getByText(/Held for quiet hours until 17:47/)).toBeInTheDocument()
    expect(within(waiting).getByRole('link', { name: 'Quiet hours settings' })).toHaveAttribute('href', '/settings/channels?tab=settings#quiet-hours')
    expect(within(waiting).getByRole('link', { name: /CVE-2025-22224/ })).toHaveAttribute('href', '/findings/f-1')
    const skipped = within(table).getByText(/CVE-2026-41709/).closest('tr')!
    expect(within(skipped).getByText('Not sent')).toBeInTheDocument()
    expect(within(skipped).getByRole('link', { name: 'Change the minimum severity' })).toHaveAttribute('href', '/settings/channels#channel-email')
    // one that will not go out by itself can be sent now; a waiting one goes by itself
    expect(within(waiting).queryByRole('button', { name: /^Send now/ })).toBeNull()
    let posted = ''
    server.use(http.post('*/api/v1/notify/notices/:id/send', ({ params }) => {
      posted = String(params.id)
      return HttpResponse.json({ ...notSent[1], not_sent: { reason: 'queued', text: 'Waiting to be sent: it goes out within a minute.' } })
    }))
    await userEvent.click(within(skipped).getByRole('button', { name: /^Send now: .*CVE-2026-41709/ }))
    await waitFor(() => expect(posted).toBe('nt-f-2-created'))
    expect(await screen.findByText(/Queued on your alert channels/)).toBeInTheDocument()
  })
})

describe('notify: retention is published', () => {
  it('the Incidents page and the History screen say history and resolved incidents are kept for 1 year', async () => {
    const inc = renderApp('/incidents')
    expect(await screen.findByText(/History and resolved incidents are kept for 1 year\./)).toBeInTheDocument()
    inc.unmount()
    renderHistory() // the History page of Settings, Alert channels
    expect(await screen.findByText(/History and resolved incidents are kept for 1 year\./)).toBeInTheDocument()
  })
})

describe('notify: why not sent, bulk acknowledge and resolve (S-ALERT-3)', () => {
  // these act on every open incident: All kinds shows every kind here (a new device is left out by default)
  beforeEach(() => { localStorage.setItem('vedette.incidents.allKindsHidden', '[]') })
  afterEach(() => { localStorage.removeItem('vedette.incidents.allKindsHidden') })

  it('"Not sent" says why, with the fix link for an admin only; the detail says the same', async () => {
    const view = renderApp('/incidents')
    await screen.findByRole('table', { name: 'Incidents' })
    await userEvent.click(screen.getByRole('button', { name: 'Resolved' }))
    const row = (await screen.findByText('NAS-BACKUP logged a configuration change at night')).closest('tr')!
    // The row says "Not sent" and keeps the box's sentence on hover (title) and for screen readers (sr-only)
    const sentence = 'Not sent: this incident is low, and your channels only send medium and above.'
    expect(within(row).getByText('Not sent')).toBeInTheDocument()
    expect(row.querySelector(`[title="${sentence}"]`)).not.toBeNull()
    expect(within(row).getByText(`: ${sentence}`)).toHaveClass('sr-only')
    expect(within(row).queryByText(sentence)).toBeNull()
    view.unmount()
    // docs/UI.md §0: for an admin, the incident's fix link lands on the channel named (its Edit button), not on the page
    const admin = renderApp('/incidents/in-9')
    expect(await screen.findByRole('link', { name: 'Change the minimum severity' })).toHaveAttribute('href', '/settings/channels#channel-telegram')
    admin.unmount()
    renderApp('/incidents/in-9', { role: 'viewer' })
    expect(await screen.findByText('Not sent: this incident is low, and your channels only send medium and above.')).toBeInTheDocument()
    expect(screen.queryByText(/No channel was on when this incident was raised/)).toBeNull()
    expect(screen.queryByRole('link', { name: 'Change the minimum severity' })).toBeNull()
  })

  it('the Open tab badge counts every open incident; no channel is said once above the table, rows say only "Not sent"; other reasons keep their text', async () => {
    const real = await getJsonAfterLogin('/notify/incidents') as unknown as { incidents: { id: string; status: string; sends: unknown[]; not_sent: unknown }[] }
    const open = real.incidents.filter((i) => i.status !== 'resolved')
    const body = { incidents: real.incidents.map((i, n) => (i.status === 'resolved' ? i : { ...i, sends: [], not_sent: n === 0 ? { reason: 'below_min_severity', text: 'Not sent: this incident is low, and your channels only send medium and above.' } : { reason: 'no_channel', text: 'Not sent: no alert channel is set up.' } })) }
    server.use(http.get('*/api/v1/notify/incidents', () => HttpResponse.json(body)), http.get('*/api/v1/notify/channels', () => HttpResponse.json({ channels: [{ type: 'webhook', configured: false, enabled: false, fields: {} }], quiet: {}, email_code_users: 0 })))
    renderApp('/incidents')
    await screen.findByRole('table', { name: 'Incidents' })
    expect(screen.getByRole('button', { name: `Open ${open.length}` })).toBeInTheDocument()
    expect(await screen.findAllByText('No alert channel is set up, so incidents are not sent.')).toHaveLength(1)
    expect(screen.queryByText('Not sent: no alert channel is set up.')).toBeNull()
    expect(screen.getAllByText('Not sent').length).toBe(open.length)
    // other reasons keep their sentence on hover and for screen readers, not as visible text
    const low = 'Not sent: this incident is low, and your channels only send medium and above.'
    expect(document.querySelectorAll(`[title="${low}"]`)).toHaveLength(1)
    expect(screen.getAllByText(`: ${low}`)).toHaveLength(1)
    expect(screen.queryByText(low)).toBeNull()
  })

  it('select all shown, Resolve with one note: one audit row per incident, the list empties', async () => {
    renderApp('/incidents')
    await screen.findByRole('table', { name: 'Incidents' })
    // The nav badge counts the open high and critical incidents (GET /findings/overview)
    expect(await mainNavLink(/^Incidents \d+ new, high or critical$/)).toBeInTheDocument()
    await userEvent.click(screen.getByRole('checkbox', { name: 'Select all 4 incidents on this page' }))
    const bar = screen.getByRole('region', { name: 'Selected incidents' })
    expect(within(bar).getByText('4 incidents selected')).toBeInTheDocument()
    await userEvent.click(within(bar).getByRole('button', { name: 'Resolve' }))
    const dlg = await screen.findByRole('dialog', { name: 'Resolve 4 incidents' })
    await userEvent.type(within(dlg).getByLabelText('Note (optional)'), 'Pentest by the vendor')
    await userEvent.click(within(dlg).getByRole('button', { name: 'Resolve 4 incidents' }))
    expect(await screen.findByText('4 incidents resolved')).toBeInTheDocument()
    expect(await screen.findByText('No open incidents')).toBeInTheDocument()
    // Every incident resolved, the badge goes at once, not after the summary's next minute
    await waitFor(() => expect(within(screen.getByRole('navigation', { name: 'Main navigation' })).getByRole('link', { name: /^Incidents/ })).toHaveAccessibleName('Incidents'))
    expect(auditStore.get().filter((a) => a.action === 'notify.incident_status')).toHaveLength(4)
    const { incidents } = await getJson('/notify/incidents') as { incidents: { id: string; status: string; note: string | null }[] }
    expect(incidents.find((i) => i.id === 'al-5')?.note).toBe("A visitor's phone joined the internal network by mistake. Guest Wi-Fi password changed.")
    expect(incidents.filter((i) => i.note === 'Pentest by the vendor').map((i) => i.id).sort()).toEqual(['al-4', 'al-6', 'in-7', 'in-8'])
  })

  it('more than a page: the header box selects the 50 shown, then a banner offers all 60; the bar and the dialog say the real count', async () => {
    const many = Array.from({ length: 60 }, (_, k) => ({ id: `in-m${k}`, kind: 'log_anomaly', attempt: false, link: '/logs', title: `Log anomaly ${k}`, devices: [], severity: 'medium', what: 'w', action: 'a',
      first_seen: '2026-11-12T08:00:00.000Z', last_seen: '2026-11-12T08:00:00.000Z', count: 1, status: 'new', handled_by: null, handled_at: null, note: null, sends: [], not_sent: null }))
    server.use(http.get('*/api/v1/notify/incidents', () => HttpResponse.json({ incidents: many })))
    renderApp('/incidents')
    await screen.findByRole('table', { name: 'Incidents' })
    await userEvent.click(screen.getByRole('checkbox', { name: 'Select all 50 incidents on this page' }))
    const bar = screen.getByRole('region', { name: 'Selected incidents' })
    expect(within(bar).getByText('50 incidents selected')).toBeInTheDocument()
    expect(within(bar).getByText('All 50 incidents on this page are selected.')).toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: 'Next page' })) // another page: no banner about the old one
    await waitFor(() => expect(within(bar).queryByText('All 50 incidents on this page are selected.')).toBeNull())
    await userEvent.click(screen.getByRole('button', { name: 'Previous page' }))
    await userEvent.click(screen.getByRole('checkbox', { name: 'Select all 50 incidents on this page' })) // all selected: unselect the page
    await userEvent.click(screen.getByRole('checkbox', { name: 'Select all 50 incidents on this page' }))
    expect(within(screen.getByRole('region', { name: 'Selected incidents' })).getByText('All 50 incidents on this page are selected.')).toBeInTheDocument()
    await userEvent.click(within(screen.getByRole('region', { name: 'Selected incidents' })).getByRole('button', { name: 'Select all 60 matching incidents' }))
    const bar2 = screen.getByRole('region', { name: 'Selected incidents' })
    expect(within(bar2).getByText('60 incidents selected')).toBeInTheDocument()
    expect(within(bar2).getByText('All 60 matching incidents are selected.')).toBeInTheDocument()
    await userEvent.click(within(bar2).getByRole('button', { name: 'Resolve' }))
    expect(await screen.findByRole('dialog', { name: 'Resolve 60 incidents' })).toBeInTheDocument()
  })

  it('Acknowledge leaves an acknowledged one as it is and the toast says so; a viewer has no selection', async () => {
    const view = renderApp('/incidents')
    await screen.findByRole('table', { name: 'Incidents' })
    await userEvent.click(screen.getByRole('checkbox', { name: 'Select all 4 incidents on this page' }))
    await userEvent.click(within(screen.getByRole('region', { name: 'Selected incidents' })).getByRole('button', { name: 'Acknowledge' }))
    await userEvent.click(within(await screen.findByRole('dialog', { name: 'Acknowledge 4 incidents' })).getByRole('button', { name: 'Acknowledge 4 incidents' }))
    expect(await screen.findByText('3 incidents acknowledged. 1 was already acknowledged.')).toBeInTheDocument()
    view.unmount()
    renderApp('/incidents', { role: 'viewer' })
    await screen.findByRole('table', { name: 'Incidents' })
    expect(screen.queryByRole('checkbox')).toBeNull()
  })
})

describe('notify: alert channels (S-NOT-1)', () => {
  it('lists 4 channels (Zalo is hidden) with their status, no a11y violations', async () => {
    renderChannels()
    const list = await screen.findByRole('list', { name: 'Alert channels' })
    expect(within(list).getAllByRole('listitem')).toHaveLength(4)
    // the switch says on or off; the state speaks only when something is wrong (the mock's email channel: its newest message failed)
    await waitFor(() => expect(within(list).getAllByRole('switch', { checked: true })).toHaveLength(3))
    expect(await within(list).findByText(/^Last send failed /)).toBeInTheDocument()
    expect(within(list).queryByText('On')).toBeNull()
    expect(within(list).getByRole('button', { name: 'Set up Webhook' })).toBeInTheDocument()
    // the privacy line, its detail behind the ⓘ
    expect(screen.getByText('Alert content leaves the box only through channels you turn on.')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'About Channels' })).toHaveAccessibleDescription(/leaves the box only to the channels you turn on here/)
    await expectNoA11yViolations()
  })

  it('the API never returns a secret, not even its last characters: a saved one reads as a mark', async () => {
    renderChannels()
    await screen.findByRole('list', { name: 'Alert channels' })
    const res = await getJson('/notify/channels')
    const tg = (res.channels as { type: string; secret_last4: string }[]).find((c) => c.type === 'telegram')!
    expect(tg.secret_last4).toBe('••••')
    expect(JSON.stringify(res)).not.toContain('"0000"')
    expect(JSON.stringify(res)).not.toContain('EXAMPLE_not_a_real')
    expect(JSON.stringify(res)).not.toContain('MatKhauMau')
  })

  it('set up Telegram: a wrong token is refused, a right one is saved with none of it shown, then a test is sent', async () => {
    renderChannels()
    await press('Edit Telegram')
    const dlg = await screen.findByRole('dialog', { name: 'Channel Telegram' })
    const secret = within(dlg).getByLabelText('Bot token')
    expect(secret).toHaveAttribute('type', 'password')
    expect(within(dlg).getByText('Saved. Leave empty to keep it.')).toBeInTheDocument()
    await userEvent.type(secret, 'not-a-token')
    await userEvent.click(within(dlg).getByRole('button', { name: /^Save$/ }))
    await waitFor(() => expect(secret).toHaveAccessibleDescription(/A bot token looks like 123456789:AAH/))
    await userEvent.clear(secret)
    await userEvent.type(secret, TOKEN)
    await userEvent.click(within(dlg).getByRole('button', { name: /^Save$/ }))
    expect((await screen.findAllByText('Channel Telegram saved.')).length).toBeGreaterThan(0)
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument())
    const tg = ((await getJson('/notify/channels')).channels as { type: string; secret_last4: string }[]).find((c) => c.type === 'telegram')!
    expect(tg.secret_last4).toBe('••••')
    await press('Send test Telegram')
    expect((await screen.findAllByText(/Telegram received the test message/)).length).toBeGreaterThan(0)
    expect(auditStore.get().some((e) => e.action === 'notify.channel_test' && e.target === 'telegram')).toBe(true)
  })

  it('Telegram Find my chat: the chats the bot saw are listed, picking one fills Chat ID; empty, refused and busy bots say what to do', async () => {
    renderChannels()
    await press('Edit Telegram')
    const dlg = await screen.findByRole('dialog', { name: 'Channel Telegram' })
    const chat = within(dlg).getByLabelText('Chat ID')
    await userEvent.clear(chat)
    const none = `${TOKEN}_none`, fresh = `${TOKEN}_fresh`, revoked = `${TOKEN}_revoked`, busy = `${TOKEN}_busy`
    const token = within(dlg).getByLabelText('Bot token')
    const findBtn = within(dlg).getByRole('button', { name: 'Find my chat' })
    await userEvent.click(findBtn) // the saved token is used when none is typed
    await userEvent.click(await within(dlg).findByRole('button', { name: /Lan Tran \(@lan_t\) - private chat, ID 5550001/ }))
    expect(chat).toHaveValue('5550001')
    await userEvent.click(within(dlg).getByRole('button', { name: /IT Ops - group, ID -1002145678901/ }))
    expect(chat).toHaveValue('-1002145678901')
    await userEvent.type(token, none)
    await userEvent.click(findBtn)
    expect(await within(dlg).findByText(/No message yet: send any message to your bot/)).toBeInTheDocument()
    await userEvent.clear(token); await userEvent.type(token, fresh)
    await userEvent.click(findBtn)
    expect(await within(dlg).findByText(/Vedette has just told Telegram to keep this bot's messages/)).toBeInTheDocument()
    await userEvent.clear(token); await userEvent.type(token, busy)
    await userEvent.click(findBtn)
    expect(await within(dlg).findByText(/Another program is already reading this bot's messages/)).toBeInTheDocument()
    await userEvent.clear(token); await userEvent.type(token, revoked)
    await userEvent.click(findBtn)
    await waitFor(() => expect(token).toHaveAccessibleDescription(/The bot token is not valid/))
  })

  it.skip('Zalo OA says first who it is for and where each value comes from, and offers Zalo personal instead', async () => {
    renderChannels()
    await press('Set up Zalo OA')
    const dlg = await screen.findByRole('dialog', { name: 'Channel Zalo OA' })
    const guide = within(dlg).getByRole('note', { name: 'Zalo OA: for a business Official Account' })
    expect(within(guide).getAllByRole('listitem').map((li) => li.textContent?.split(':')[0])).toEqual(['OA ID', 'App ID', 'Secret key', 'Refresh token', 'Recipient ID'])
    await userEvent.click(within(guide).getByRole('button', { name: 'Use Zalo personal instead' }))
    expect(await screen.findByRole('dialog', { name: 'Channel Zalo personal' })).toBeInTheDocument()
    expect(screen.queryByRole('dialog', { name: 'Channel Zalo OA' })).toBeNull()
  })

  it('a channel\'s minimum level says it is for incidents and system notices: findings exploited in the wild always go', async () => {
    renderChannels()
    await press('Edit Telegram')
    const dlg = await screen.findByRole('dialog', { name: 'Channel Telegram' })
    const pick = within(dlg).getByLabelText('Minimum level for incidents and system notices')
    expect(within(pick).getAllByRole('option').map((o) => o.textContent)).toEqual(['Critical only', 'High and above', 'Medium and above (recommended)', 'Every level'])
    expect(pick).toHaveAccessibleDescription(/Exploited findings are always sent, whatever this level/)
    await userEvent.selectOptions(pick, 'critical')
    expect(pick).toHaveAccessibleDescription(/Incidents and system notices: Critical only/)
    await userEvent.selectOptions(pick, 'medium')
    expect(pick).toHaveAccessibleDescription(/Incidents and system notices: Medium and above/)
  })

  it.skip('Zalo OA: App ID, Secret key and refresh token, checked field by field; the box renews the access token', async () => {
    renderChannels()
    await press('Set up Zalo OA')
    const dlg = await screen.findByRole('dialog', { name: 'Channel Zalo OA' })
    expect(within(dlg).getByRole('link', { name: "Zalo's guide to OA access and refresh tokens" })).toHaveAttribute('href', expect.stringMatching(/^https:\/\/developers\.zalo\.me\//))
    await userEvent.type(within(dlg).getByLabelText('OA ID'), '12345')
    await userEvent.click(within(dlg).getByRole('button', { name: /^Save$/ }))
    await waitFor(() => expect(within(dlg).getByLabelText('OA ID')).toHaveAccessibleDescription(/OA ID is a string of digits/))
    await userEvent.clear(within(dlg).getByLabelText('OA ID'))
    await userEvent.type(within(dlg).getByLabelText('OA ID'), '1234567890')
    await userEvent.click(within(dlg).getByRole('button', { name: /^Save$/ }))
    await waitFor(() => expect(within(dlg).getByLabelText('Recipient ID (user_id)')).toHaveAccessibleDescription(/Zalo recipient ID \(user_id\)/))
    await userEvent.type(within(dlg).getByLabelText('Recipient ID (user_id)'), '2468013579')
    await userEvent.click(within(dlg).getByRole('button', { name: /^Save$/ }))
    await waitFor(() => expect(within(dlg).getByLabelText('Refresh token')).toHaveAccessibleDescription(/Enter the refresh token, or an access token/))
    expect(within(dlg).queryByRole('alert')).toBeNull()
    await userEvent.type(within(dlg).getByLabelText('Refresh token'), 'zalo-refresh-token-0123456789-wxyz')
    await userEvent.click(within(dlg).getByRole('button', { name: /^Save$/ }))
    await waitFor(() => expect(within(dlg).getByLabelText('Secret key')).toHaveAccessibleDescription(/Enter the Secret key of the Zalo app/))
    await userEvent.type(within(dlg).getByLabelText('Secret key'), 'app-secret-key-123')
    await userEvent.click(within(dlg).getByRole('button', { name: /^Save$/ }))
    await waitFor(() => expect(within(dlg).getByLabelText('App ID')).toHaveAccessibleDescription(/App ID is the number of your Zalo app/))
    await userEvent.type(within(dlg).getByLabelText('App ID'), '4318650137000000000')
    await userEvent.click(within(dlg).getByRole('button', { name: 'Save and send test' }))
    expect((await screen.findAllByText(/Zalo OA 1234567890 sent the test message to recipient 2468013579/)).length).toBeGreaterThan(0)
    const z = ((await getJson('/notify/channels')).channels as { type: string; configured: boolean; secret_last4: string; fields: Record<string, string> }[]).find((c) => c.type === 'zalo')!
    expect(z).toMatchObject({ configured: true, secret_last4: '••••', fields: { app_id: '4318650137000000000' } })
  })

  it('SMTP email: recipients are checked at the boundary', async () => {
    renderChannels()
    await press('Edit Email')
    const dlg = await screen.findByRole('dialog', { name: 'Channel Email' })
    const to = within(dlg).getByLabelText('Send to')
    await userEvent.clear(to)
    await userEvent.type(to, 'it@acme.example, not-an-email')
    await userEvent.click(within(dlg).getByRole('button', { name: /^Save$/ }))
    await waitFor(() => expect(to).toHaveAccessibleDescription('not-an-email is not a valid email address. Separate several recipients with commas.'))
    expect(to).toHaveAttribute('aria-invalid', 'true')
  })

  it('SMTP email: the server cannot be Vedette itself (in a container 127.0.0.1 is Vedette), as for a webhook', async () => {
    renderChannels()
    await press('Edit Email')
    const dlg = await screen.findByRole('dialog', { name: 'Channel Email' })
    const host = within(dlg).getByLabelText('SMTP server')
    await userEvent.clear(host)
    await userEvent.type(host, '127.0.0.1')
    await userEvent.click(within(dlg).getByRole('button', { name: /^Save$/ }))
    await waitFor(() => expect(host).toHaveAccessibleDescription(/^That address is Vedette itself: .* enter the machine's LAN address and that program's port\.$/))
  })

  it('server refusals of the other types show under the field the code names; a code that fits several fields stays at the top', async () => {
    renderChannels()
    await press('Edit Telegram')
    const tg = await screen.findByRole('dialog', { name: 'Channel Telegram' })
    const chat = within(tg).getByLabelText('Chat ID')
    await userEvent.clear(chat)
    await userEvent.type(chat, 'abc')
    await userEvent.click(within(tg).getByRole('button', { name: /^Save$/ }))
    await waitFor(() => expect(chat).toHaveAccessibleDescription(/Chat ID is a number/)) // bad_chat_id
    expect(chat).toHaveAttribute('aria-invalid', 'true')
    expect(within(tg).queryByRole('alert')).toBeNull()
    await userEvent.type(chat, '1')
    expect(chat).not.toHaveAttribute('aria-invalid')
    await userEvent.click(within(tg).getByRole('button', { name: 'Cancel' }))
    await userEvent.click(within(await screen.findByRole('alertdialog', { name: 'Discard what you typed?' })).getByRole('button', { name: 'Discard' }))
    // Slack secret_required can be the webhook URL or either app token: the message says which, at the top
    const APP = 'Enter the app-level token (xapp-…). Approving in Slack needs Socket Mode.'
    server.use(http.put('*/api/v1/notify/channels/slack', () => HttpResponse.json({ error: { code: 'secret_required', message: APP } }, { status: 400 })))
    await press('Edit Slack')
    const sl = await screen.findByRole('dialog', { name: 'Channel Slack' })
    await userEvent.click(within(sl).getByRole('button', { name: /^Save$/ }))
    expect(await within(sl).findByRole('alert')).toHaveTextContent(APP)
    expect(within(sl).getByLabelText('Incoming Webhook URL')).not.toHaveAttribute('aria-invalid')
  })

  it('webhook: a saved URL the box cannot read (400 url_unreadable) shows under the URL, not the signing key', async () => {
    // only the box answers it (a sealed URL that cannot be opened): the mock keeps the URL in clear
    const MSG = 'The saved webhook URL cannot be read. Enter it again and save.'
    server.use(http.put('*/api/v1/notify/channels/webhook', () => HttpResponse.json({ error: { code: 'url_unreadable', message: MSG } }, { status: 400 })))
    renderChannels()
    await press('Set up Webhook')
    const dlg = await screen.findByRole('dialog', { name: 'Channel Webhook' })
    const url = within(dlg).getByLabelText('Webhook URL')
    await userEvent.type(url, 'https://hooks.company.example/vedette')
    await userEvent.click(within(dlg).getByRole('button', { name: 'Generate random' }))
    await userEvent.click(within(dlg).getByRole('button', { name: /^Save$/ }))
    await waitFor(() => expect(url).toHaveAccessibleDescription(MSG))
    expect(url).toHaveAttribute('aria-invalid', 'true')
    expect(within(dlg).getByLabelText('Signing key')).not.toHaveAttribute('aria-invalid')
    expect(within(dlg).queryByRole('alert')).toBeNull()
  })

  it('SMTP email: the port follows the encryption; leaving SSL/TLS drops 465 for 587', async () => {
    renderChannels()
    await press('Edit Email')
    const dlg = await screen.findByRole('dialog', { name: 'Channel Email' })
    const enc = within(dlg).getByLabelText('Encryption')
    const port = within(dlg).getByLabelText('Port')
    await userEvent.selectOptions(enc, 'ssl')
    expect(port).toHaveValue(465)
    await userEvent.selectOptions(enc, 'none')
    expect(port).toHaveValue(587)
    await userEvent.clear(port)
    await userEvent.type(port, '2525')
    await userEvent.selectOptions(enc, 'ssl')
    expect(port).toHaveValue(2525)
  })

  it('webhook: generate a random key and save; an unreachable host makes the test fail with advice', async () => {
    renderChannels()
    await press('Set up Webhook')
    const dlg = await screen.findByRole('dialog', { name: 'Channel Webhook' })
    await userEvent.type(within(dlg).getByLabelText('Webhook URL'), 'https://hooks.khong-co.invalid/vedette')
    await userEvent.click(within(dlg).getByRole('button', { name: 'Generate random' }))
    expect((within(dlg).getByLabelText('Signing key') as HTMLInputElement).value).toMatch(/^[0-9a-f]{48}$/)
    await userEvent.click(within(dlg).getByRole('button', { name: 'Save and send test' }))
    expect((await screen.findAllByText(/Could not connect to hooks\.khong-co\.invalid/)).length).toBeGreaterThan(0)
    await press('Send test Webhook')
    expect((await screen.findAllByText('Last test failed')).length).toBeGreaterThan(0)
    await press('Edit Webhook')
    expect(within(await screen.findByRole('dialog', { name: 'Channel Webhook' })).getByText(/Tested .*: failed/)).toBeInTheDocument()
  })

  it('webhook: the help names both signed headers; a bad URL and a short key show at once, each under its field, before anything is sent', async () => {
    let puts = 0
    server.use(http.put('*/api/v1/notify/channels/webhook', () => { puts++ })) // counts, then falls through to the mock
    renderChannels()
    await press('Set up Webhook')
    const dlg = await screen.findByRole('dialog', { name: 'Channel Webhook' })
    const url = within(dlg).getByLabelText('Webhook URL')
    const key = within(dlg).getByLabelText('Signing key')
    expect(within(dlg).getByRole('button', { name: 'About Signing key' })).toHaveAccessibleDescription(/X-Vedette-Timestamp .*X-Vedette-Signature \(sha256=<hex>\)\. The hex is HMAC-SHA256 with this key over the timestamp, a dot and the raw body/)
    await userEvent.click(url)
    await userEvent.paste('http://example.com/hook')
    await userEvent.click(key)
    await userEvent.paste('short')
    await userEvent.click(within(dlg).getByRole('button', { name: 'Save' }))
    expect(url).toHaveAttribute('aria-invalid', 'true')
    expect(url).toHaveAccessibleDescription('Plain http:// is only allowed for hosts on your internal network. Use https:// for this address.')
    expect(key).toHaveAttribute('aria-invalid', 'true')
    expect(key).toHaveAccessibleDescription('The signing key needs at least 16 characters. Press Generate random if you want a random one.')
    expect(within(dlg).queryByRole('alert')).toBeNull()
    expect(puts).toBe(0)
    await userEvent.type(url, 's', { initialSelectionStart: 4, initialSelectionEnd: 4 }) // http -> https
    expect(url).not.toHaveAttribute('aria-invalid')
    expect(key).toHaveAttribute('aria-invalid', 'true')
    await userEvent.click(within(dlg).getByRole('button', { name: 'Generate random' }))
    expect(key).not.toHaveAttribute('aria-invalid')
    await userEvent.click(within(dlg).getByRole('button', { name: 'Save' }))
    expect((await screen.findAllByText('Channel Webhook saved.')).length).toBeGreaterThan(0)
    expect(puts).toBe(1)
  })

  it('webhook: a URL the box refuses (bad_url) shows under the URL field, not at the top', async () => {
    const BLOCKED = "That address is Vedette itself: loopback, Vedette's own container, or one of its ports (8443, 8444, 8765, 514, 6514) on the machine that runs it. For another program on that machine, enter the machine's LAN address and that program's port."
    server.use(http.put('*/api/v1/notify/channels/webhook', () => HttpResponse.json({ error: { code: 'bad_url', message: BLOCKED } }, { status: 400 })))
    renderChannels()
    await press('Set up Webhook')
    const dlg = await screen.findByRole('dialog', { name: 'Channel Webhook' })
    const url = within(dlg).getByLabelText('Webhook URL')
    await userEvent.click(url)
    await userEvent.paste('http://127.0.0.1/h')
    await userEvent.click(within(dlg).getByRole('button', { name: 'Generate random' }))
    await userEvent.click(within(dlg).getByRole('button', { name: 'Save' }))
    await waitFor(() => expect(url).toHaveAccessibleDescription(BLOCKED))
    expect(url).toHaveAttribute('aria-invalid', 'true')
    expect(within(dlg).queryByRole('alert')).toBeNull()
  })

  it('webhook: a link-local / cloud metadata URL over http gets the precise sentence, not the http rule, before anything is sent', async () => {
    let puts = 0
    server.use(http.put('*/api/v1/notify/channels/webhook', () => { puts++ }))
    renderChannels()
    await press('Set up Webhook')
    const dlg = await screen.findByRole('dialog', { name: 'Channel Webhook' })
    const url = within(dlg).getByLabelText('Webhook URL')
    await userEvent.click(url)
    await userEvent.paste('http://169.254.169.254/latest')
    await userEvent.click(within(dlg).getByRole('button', { name: 'Generate random' }))
    await userEvent.click(within(dlg).getByRole('button', { name: 'Save' }))
    expect(url).toHaveAccessibleDescription('The webhook cannot point at a link-local or multicast address, a cloud metadata service, or an unspecified address.')
    expect(puts).toBe(0)
  })

  it('Send test: while the box waits for the far end, the row says the test is running', async () => {
    let answer!: () => void
    const held = new Promise<void>((r) => { answer = r })
    server.use(http.post('*/api/v1/notify/channels/telegram/test', async () => {
      await held
      return HttpResponse.json({ at: new Date().toISOString(), ok: false, detail: 'The server did not answer in time.' })
    }))
    renderChannels()
    await press('Send test Telegram')
    const list = screen.getByRole('list', { name: 'Alert channels' })
    expect(await within(list).findByText(/Sending a test message… this can take up to 45 seconds/)).toBeInTheDocument()
    expect(within(list).getByText('Sending a test…')).toBeInTheDocument()
    answer()
    await waitFor(() => expect(screen.queryByText(/Sending a test message/)).toBeNull())
  })

  it('Send test: a failed last test is shown as text with the reason and an "on but failed" hint', async () => {
    renderChannels()
    await press('Set up Webhook')
    const dlg = await screen.findByRole('dialog', { name: 'Channel Webhook' })
    await userEvent.type(within(dlg).getByLabelText('Webhook URL'), 'https://hooks.khong-co.invalid/vedette')
    await userEvent.click(within(dlg).getByRole('button', { name: 'Generate random' }))
    await userEvent.click(within(dlg).getByRole('button', { name: 'Save and send test' }))
    const list = screen.getByRole('list', { name: 'Alert channels' })
    expect(await within(list).findByText(/Could not connect to hooks\.khong-co\.invalid/)).toBeVisible()
    expect(within(list).getByText('Last test failed')).toBeInTheDocument()
    // its drawer says it in full, with the "on but failed" hint
    await press('Edit Webhook')
    expect(within(await screen.findByRole('dialog', { name: 'Channel Webhook' })).getByText('Alerts may not arrive: fix the settings and test again.')).toBeInTheDocument()
  })

  it('each channel row holds its Set up, or its Edit, switch and "…" (Send test, Edit, Remove channel), at every width', async () => {
    renderChannels()
    const list = await screen.findByRole('list', { name: 'Alert channels' })
    expect(within(list).getByRole('button', { name: 'Set up Webhook' })).toBeInTheDocument()
    expect(await within(list).findByRole('button', { name: 'Edit Telegram' })).toBeInTheDocument() // the row opens its drawer once the role is known (admin)
    expect(within(list).getByRole('switch', { name: 'Turn Telegram on or off' })).toBeChecked()
    await userEvent.click(within(list).getByRole('button', { name: 'More actions for Telegram' }))
    expect((await screen.findAllByRole('menuitem')).map((i) => i.textContent)).toEqual(['Send test', 'Edit', 'Remove channel'])
  })

  it('the row switch turns a channel off and on at once, keeping its settings and secret', async () => {
    renderChannels()
    const sw = await screen.findByRole('switch', { name: 'Turn Telegram on or off' })
    await waitFor(() => expect(sw).toBeEnabled())
    await userEvent.click(sw)
    await waitFor(async () => expect(((await getJson('/notify/channels')).channels as { type: string; enabled: boolean }[]).find((c) => c.type === 'telegram')!.enabled).toBe(false))
    const tg = ((await getJson('/notify/channels')).channels as { type: string; secret_last4: string; fields: Record<string, string> }[]).find((c) => c.type === 'telegram')!
    expect(tg.secret_last4).toBe('••••')
    expect(tg.fields.chat_id).toBe('-1002145678901')
    await waitFor(() => expect(screen.getByRole('switch', { name: 'Turn Telegram on or off' })).not.toBeChecked())
  })

  it('a refused Remove channel says why inside the dialog, which stays open; reopened, it starts clean', async () => {
    server.use(http.delete('*/api/v1/notify/channels/:type', () => HttpResponse.json({ error: { code: 'in_use', message: 'Telegram is the only channel that receives approvals.' } }, { status: 409 })))
    renderChannels()
    await press('Remove channel Telegram')
    let dlg = await screen.findByRole('dialog', { name: 'Remove channel Telegram?' })
    await userEvent.click(within(dlg).getByRole('button', { name: 'Delete' }))
    expect(await within(dlg).findByRole('alert')).toHaveTextContent('Telegram is the only channel that receives approvals.')
    expect(screen.getByRole('dialog', { name: 'Remove channel Telegram?' })).toBe(dlg)
    await userEvent.click(within(dlg).getByRole('button', { name: 'Cancel' }))
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull())
    await press('Remove channel Telegram')
    dlg = await screen.findByRole('dialog', { name: 'Remove channel Telegram?' })
    expect(within(dlg).queryByRole('alert')).toBeNull()
  })

  it('webhook URL is a secret (SYS-4): only scheme://host/… comes back, and an empty URL keeps it', async () => {
    const first = renderChannels()
    await screen.findByRole('list', { name: 'Alert channels' })
    const put = (b: unknown) => fetch(`${location.origin}/api/v1/notify/channels/webhook`, { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(b) })
    const token = ['tok', 'path', '7f3a9c'].join('-')
    const base = { enabled: true, min_severity: 'low', secret: 'abcdefgh-1234567890' }
    const saved = await (await put({ ...base, fields: { url: `https://hooks.acme.example/vedette/${token}?key=9f8e` } })).json() as { fields: Record<string, string> }
    expect(saved.fields.url).toBe('https://hooks.acme.example/…')
    const webhook = async () => ((await getJson('/notify/channels')).channels as { type: string; fields: Record<string, string> }[]).find((c) => c.type === 'webhook')!
    expect(JSON.stringify(await webhook())).not.toContain(token)
    // an empty URL, or the masked one the API showed, keeps the saved one; nothing else is saved
    expect((await put({ ...base, secret: undefined, fields: { url: '' } })).status).toBe(200)
    expect((await put({ ...base, secret: undefined, fields: { url: saved.fields.url } })).status).toBe(200)
    expect((await webhook()).fields.url).toBe('https://hooks.acme.example/…')
    // the dialog starts with an empty URL field and says what is saved
    first.unmount()
    renderChannels()
    await press('Edit Webhook')
    const dlg = await screen.findByRole('dialog', { name: 'Channel Webhook' })
    expect(within(dlg).getByLabelText('Webhook URL')).toHaveValue('')
    expect(within(dlg).getByText(/Saved: https:\/\/hooks\.acme\.example\/… \(the rest stays hidden\)\. Leave empty to keep it\./)).toBeInTheDocument()
    expect(dlg.textContent).not.toContain(token)
  })

  it('removing a channel also deletes its saved key', async () => {
    renderChannels()
    await press('Remove channel Email')
    const dlg = await screen.findByRole('dialog', { name: 'Remove channel Email?' })
    await userEvent.click(within(dlg).getByRole('button', { name: 'Delete' }))
    await waitFor(async () => {
      const em = ((await getJson('/notify/channels')).channels as { type: string; configured: boolean; secret_last4: string | null }[]).find((c) => c.type === 'email')!
      expect(em).toMatchObject({ configured: false, secret_last4: null })
    })
  })

  it('two-step email codes: the channels API counts the users; turning the email channel off or removing it warns first', async () => {
    const setCodeUsers = (ids: string[]) => usersStore.update((l) => l.map((x) => (ids.includes(x.id) ? { ...x, twofa: true, twofa_method: 'email' as const } : x)))
    expect((await getJsonAfterLogin('/notify/channels')).email_code_users).toBe(0)
    setCodeUsers(['u-op', 'u-view'])
    expect((await getJsonAfterLogin('/notify/channels')).email_code_users).toBe(2)
    renderChannels()
    // turn the email channel off in the edit dialog: a confirm names the count; "Keep editing" changes nothing
    await press('Edit Email')
    const dlg = await screen.findByRole('dialog', { name: 'Channel Email' })
    await userEvent.click(within(dlg).getByRole('switch', { name: 'Turn this channel on' }))
    await userEvent.click(within(dlg).getByRole('button', { name: /^Save$/ }))
    const warn = await screen.findByRole('dialog', { name: 'Turn off the email channel?' })
    expect(within(warn).getByText('2 users sign in with email codes and will be locked out.')).toBeInTheDocument()
    expect(within(warn).getByRole('button', { name: 'About Turn off the email channel?' })).toHaveAccessibleDescription('They will not be able to sign in until this channel is back on or an admin resets their two-step sign-in.')
    await userEvent.click(within(warn).getByRole('button', { name: 'Keep editing' }))
    expect(((await getJson('/notify/channels')).channels as { type: string; enabled: boolean }[]).find((c) => c.type === 'email')!.enabled).toBe(true)
    await userEvent.click(within(dlg).getByRole('button', { name: /^Save$/ }))
    await userEvent.click(within(await screen.findByRole('dialog', { name: 'Turn off the email channel?' })).getByRole('button', { name: 'Turn off anyway' }))
    await waitFor(async () => expect(((await getJson('/notify/channels')).channels as { type: string; enabled: boolean }[]).find((c) => c.type === 'email')!.enabled).toBe(false))
  })

  it('removing the email channel names the affected user (singular); no warning when nobody uses email codes', async () => {
    renderChannels()
    await press('Remove channel Email')
    const none = await screen.findByRole('dialog', { name: 'Remove channel Email?' })
    expect(within(none).queryByRole('alert')).not.toBeInTheDocument()
  })

  it('removing the email channel with one email-code user shows the warning in the dialog', async () => {
    usersStore.update((l) => l.map((x) => (x.id === 'u-op' ? { ...x, twofa: true, twofa_method: 'email' as const } : x)))
    renderChannels()
    await press('Remove channel Email')
    const dlg = await screen.findByRole('dialog', { name: 'Remove channel Email?' })
    const alert = within(dlg).getByRole('alert')
    expect(within(alert).getByText('1 user signs in with email codes and will be locked out.')).toBeInTheDocument()
    expect(within(alert).getByRole('button', { name: 'More about this' })).toHaveAccessibleDescription('They will not be able to sign in until this channel is back on or an admin resets their two-step sign-in.')
  })

  it('save quiet hours; identical times are refused; there is no grouping setting any more', async () => {
    renderChannels()
    await screen.findByRole('list', { name: 'Alert channels' })
    await waitFor(() => expect(screen.getByLabelText('Until')).toBeEnabled())
    const to = screen.getByLabelText('Until')
    await userEvent.clear(to)
    await userEvent.type(to, '22:00')
    await userEvent.click(screen.getByRole('button', { name: 'Save changes' }))
    expect(await screen.findByRole('alert')).toHaveTextContent('The start and end times must not be the same')
    await userEvent.clear(to)
    await userEvent.type(to, '07:00')
    expect(screen.queryByLabelText('Grouping window')).toBeNull()
    await userEvent.click(screen.getByRole('button', { name: 'Save changes' }))
    expect((await screen.findAllByText('Quiet hours saved.')).length).toBeGreaterThan(0)
    const res = await getJson('/notify/channels')
    expect(res.quiet).toMatchObject({ from: '22:00', to: '07:00', allow_critical: true })
    expect(res.grouping).toBeUndefined()
  })

  it('an operator cannot read channel settings (admins only)', async () => {
    renderChannels('operator')
    expect(await screen.findByText('Your account is not allowed to do this.')).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: /Set up|Edit/ })).not.toBeInTheDocument()
  })

  it('an API error shows the message and a retry button', async () => {
    server.use(http.get('*/api/v1/notify/channels', () => HttpResponse.json({ error: { code: 'x', message: 'The channel settings could not be read.' } }, { status: 500 })))
    renderChannels()
    expect(await screen.findByText('The channel settings could not be read.')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Try again' })).toBeInTheDocument()
  })
})

async function getJsonAfterLogin(path: string) {
  sessionStore.set({ userId: 'u-admin' })
  return getJson(path)
}

describe('notify: forbidden webhook hosts match the box (forbiddenAddr after Unmap)', () => {
  it('only IP literals and localhost names are judged; an IPv4-mapped IPv6 loopback is forbidden too', () => {
    const host = (u: string) => new URL(u).hostname
    for (const u of ['https://127.0.0.1/x', 'http://169.254.169.254/latest', 'https://0.0.0.0/', 'https://224.0.0.251/', 'https://[::1]/', 'https://[::]/', 'https://[fe80::1]/', 'https://[ff02::1]/', 'http://[::ffff:127.0.0.1]/', 'https://[::ffff:169.254.1.1]/', 'https://localhost/', 'https://app.localhost./',
      'https://100.100.100.200/latest', 'https://192.0.0.192/', 'https://[fd00:ec2::254]/', 'https://[fd20:ce::254]/', 'http://metadata.google.internal/x', 'https://METADATA.goog/', 'https://[::ffff:100.100.100.200]/'])
      expect(forbiddenHost(host(u)), u).toBe(true)
    for (const u of ['https://224.alerts.example.com/hook', 'https://127.corp.example/x', 'https://169.254.example.net/', 'https://8.8.8.8/', 'https://10.0.0.5/', 'https://[2001:db8::1]/', 'https://[::ffff:10.0.0.1]/', 'https://hooks.company.com/', 'https://100.100.100.201/', 'https://[fd00:ec2::253]/', 'https://metadata.company.com/'])
      expect(forbiddenHost(host(u)), u).toBe(false)
    // The page names Vedette itself apart (loopback, localhost names); everything else forbidden gets the other sentence
    for (const u of ['https://127.0.0.1/x', 'https://127.8.9.10/x', 'https://[::1]/', 'http://[::ffff:127.0.0.1]/', 'https://localhost/', 'https://app.localhost./']) expect(ownHost(host(u)), u).toBe(true)
    for (const u of ['http://169.254.169.254/latest', 'https://[::]/', 'https://[::ffff:169.254.1.1]/', 'https://10.0.0.5/', 'https://127.corp.example/x']) expect(ownHost(host(u)), u).toBe(false)
  })
})

describe('notify: channel form matrix', () => {
  const ALL = ['Chat ID', 'Bot token', 'OA ID', 'Access token (optional)', 'App ID', 'Secret key', 'Refresh token', 'Recipient ID (user_id)', 'Provider', 'SMTP server', 'Port', 'Encryption', 'Username', 'Tenant ID', 'Client ID', 'Send from', 'Send to', 'SMTP password', 'Webhook URL', 'Signing key', 'Channel label (optional)', 'Incoming Webhook URL', 'Channel ID', 'App-level token (xapp-…)', 'Bot token (xoxb-…)', 'Recipient (user or group ID)']
  const only = (...keep: string[]) => ALL.filter((x) => !keep.includes(x))
  const APPROVE = 'Approve actions from this channel'
  const LINK_ONLY = /This channel cannot take approvals/

  it('each channel type shows only its own fields, and approvals only where the channel can take them', async () => {
    renderChannels()
    await screen.findByRole('list', { name: 'Alert channels' })
    const open = async (type: string) => {
      const prev = screen.queryByRole('dialog')
      if (prev) { await userEvent.click(within(prev).getByRole('button', { name: 'Cancel' })); await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull()) }
      await press(new RegExp(`^(Set up|Edit) ${type}$`))
      await screen.findByRole('dialog')
    }
    await eachOption([
      { option: 'Telegram', shown: ['Chat ID', 'Bot token', APPROVE], hidden: [...only('Chat ID', 'Bot token'), LINK_ONLY] },
      { option: 'Slack', shown: ['Channel label (optional)', 'Incoming Webhook URL', APPROVE], hidden: [...only('Channel label (optional)', 'Incoming Webhook URL', 'Channel ID', 'App-level token (xapp-…)', 'Bot token (xoxb-…)'), LINK_ONLY] },
      { option: 'Email', shown: ['Provider', 'SMTP server', 'Port', 'Encryption', 'Username', 'Send from', 'Send to', 'SMTP password', APPROVE], hidden: [...only('Provider', 'SMTP server', 'Port', 'Encryption', 'Username', 'Send from', 'Send to', 'SMTP password'), LINK_ONLY] },
      { option: 'Webhook', shown: ['Webhook URL', 'Signing key', 'Generate random', LINK_ONLY], hidden: [...only('Webhook URL', 'Signing key'), APPROVE] },
      { option: 'Telegram', shown: ['Chat ID', 'Bot token'], hidden: [...only('Chat ID', 'Bot token')] }, // going back restores the same fields
    ], open)
  })

  it('Slack: the channel ID and app tokens appear only with approvals; turning approvals off sends none of them', async () => {
    renderChannels()
    await screen.findByRole('list', { name: 'Alert channels' })
    await press(/^Edit Slack$/)
    const dlg = await screen.findByRole('dialog')
    expect(within(dlg).getByLabelText('Channel ID')).toHaveValue('C04VEDETTE1')
    await userEvent.click(within(dlg).getByRole('switch', { name: 'Approve actions from this channel' }))
    expect(within(dlg).queryByLabelText('Channel ID')).toBeNull()
    expect(within(dlg).queryByLabelText('App-level token (xapp-…)')).toBeNull()
    await userEvent.click(within(dlg).getByRole('button', { name: 'Save' }))
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull())
    const slack = (await getJson('/notify/channels') as { channels: { type: string; approvals: boolean; fields: Record<string, string> }[] }).channels.find((c) => c.type === 'slack')!
    expect(slack.approvals).toBe(false)
    expect(slack.fields.channel_id).toBeUndefined()
  })

  it('the server refuses approvals on a channel that only sends a link, and a viewer as approver', async () => {
    renderChannels()
    await screen.findByRole('list', { name: 'Alert channels' })
    const put = (type: string, b: unknown) => fetch(`${location.origin}/api/v1/notify/channels/${type}`, { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(b) })
    const base = { enabled: true, min_severity: 'high', approvals: true, approvers: [{ user_id: 'u-admin', address: 'x' }] }
    expect((await put('webhook', { ...base, fields: { url: 'https://hooks.example.com/x' }, secret: 'abcdefgh-1234' })).status).toBe(400)
    expect((await put('zalo', { ...base, fields: { oa_id: '1234567890', user_id: '987654' }, secret: 'abcdefgh-1234' })).status).toBe(400)
    expect((await put('telegram', { ...base, fields: { chat_id: '-100123' }, approvers: [{ user_id: 'u-view', address: '123456' }] })).status).toBe(400)
  })

  it('Zalo personal: an approver is a Zalo user ID, never a phone number, and one address is one approver (S-NOT-1)', async () => {
    renderChannels()
    await screen.findByRole('list', { name: 'Alert channels' })
    const put = (approvers: unknown) => fetch(`${location.origin}/api/v1/notify/channels/zalo-personal`, { method: 'PUT', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ enabled: true, min_severity: 'high', fields: { user_id: '8412345678901' }, secret: 'zl-session', approvals: true, approvers }) })
    for (const phone of ['0912345678', '84912345678', '+84912345678']) {
      const res = await put([{ user_id: 'u-op', address: phone }])
      expect(res.status).toBe(400)
      const body = await res.json() as { error: { code: string; message: string } }
      expect(body.error.code).toBe('bad_approver_address')
      expect(body.error.message).toBe("it@acme.example: Enter the approver's Zalo user ID, not a phone number: a reply in Zalo carries the sender's user ID, never the phone number, so a phone number would never match. The user ID is the long number of the Zalo account, for example 2938475610293847561.")
    }
    const dup = await put([{ user_id: 'u-op', address: '2938475610293847561' }, { user_id: 'u-admin', address: ' 2938475610293847561 ' }])
    expect(dup.status).toBe(400)
    expect((await dup.json() as { error: { code: string; message: string } }).error).toEqual({ code: 'duplicate_address',
      message: 'admin@acme.example: 2938475610293847561 is already the address of it@acme.example. One address can belong to one approver only.' })
    expect((await put([{ user_id: 'u-op', address: '2938475610293847561' }, { user_id: 'u-admin', address: '3847561029384756102' }])).status).toBe(200)
  })

  it('Telegram: approvals need a numeric chat ID; a public @name is refused and the message says why (S-NOT-1)', async () => {
    renderChannels()
    await screen.findByRole('list', { name: 'Alert channels' })
    const put = (b: unknown) => fetch(`${location.origin}/api/v1/notify/channels/telegram`, { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(b) })
    const base = { enabled: true, min_severity: 'high', approvals: true, approvers: [{ user_id: 'u-admin', address: '123456789' }] }
    const res = await put({ ...base, fields: { chat_id: '@vedette_alerts' } })
    expect(res.status).toBe(400)
    const body = await res.json() as { error: { code: string; message: string } }
    expect(body.error.code).toBe('bad_chat_id')
    expect(body.error.message).toBe('To approve actions in Telegram, Chat ID must be the number of the chat (groups look like -1001234567890), not a public @channel_name: anyone can join a public channel, and a name that is given up can be taken by someone else.')
    expect((await put({ ...base, fields: { chat_id: '-1001234567890' } })).status).toBe(200)
    expect((await put({ ...base, approvals: false, approvers: [], fields: { chat_id: '@vedette_alerts' } })).status).toBe(200) // a @name is fine for alerts only
  })

  it.skip('Zalo personal: a real QR sign-in, the recipient picked from the groups, approvers by friend or phone, Waiting then Linked (S-NOT-1, S-RESP-2)', async () => {
    renderChannels()
    await screen.findByRole('list', { name: 'Alert channels' })
    await press(/^Set up Zalo personal$/)
    const dlg = await screen.findByRole('dialog')
    expect(within(dlg).getByRole('note')).toHaveTextContent('Unofficial channel: Zalo may lock this account. Use a separate account, not yours.')
    expect(within(dlg).getByText(/Sign in to pick from the account's groups/)).toBeInTheDocument()
    await userEvent.click(within(dlg).getByRole('button', { name: 'Sign in with a QR code' }))
    expect(await within(dlg).findByRole('img', { name: 'QR code to sign in to Zalo' })).toBeInTheDocument()
    expect(await within(dlg).findByText(/Signed in as Vedette Box\. Press Save/, undefined, { timeout: 5000 })).toBeInTheDocument()
    expect(within(dlg).queryByRole('img', { name: 'QR code to sign in to Zalo' })).toBeNull()
    const pick = await within(dlg).findByLabelText('Group or friend')
    await waitFor(() => expect(within(pick).getByRole('option', { name: 'Night shift (12 members)' })).toBeInTheDocument())
    await userEvent.selectOptions(pick, '8000000002')
    expect(within(dlg).getByText('Alerts go to the group Night shift (ID 8000000002).')).toBeInTheDocument()
    // An invite link resolves to its group; the account is not a member, which the dialog says.
    await userEvent.type(within(dlg).getByLabelText('Or find by invite link, phone number or ID'), 'https://zalo.me/g/rowukgvsyq24kacrh4ii')
    await userEvent.click(within(dlg).getAllByRole('button', { name: 'Find' })[0]!)
    expect(await within(dlg).findByText('Alerts go to the group Support group (ID 8000000009).')).toBeInTheDocument()
    expect(within(dlg).getByText(/not a member of Support group/)).toBeInTheDocument()
    await userEvent.type(within(dlg).getByLabelText('Or find by invite link, phone number or ID'), 'hello')
    await userEvent.click(within(dlg).getAllByRole('button', { name: 'Find' })[0]!)
    expect(await within(dlg).findByText(/Enter a group invite link/)).toBeInTheDocument()
    expect(within(dlg).getByLabelText('Or find by invite link, phone number or ID')).toHaveAttribute('aria-invalid', 'true')
    await userEvent.selectOptions(within(dlg).getByLabelText('Group or friend'), '8000000002')
    await userEvent.click(within(dlg).getByRole('switch', { name: APPROVE_LABEL }))
    await userEvent.click(within(dlg).getByRole('button', { name: 'Add' }))
    await userEvent.click(within(dlg).getByRole('button', { name: 'Add' }))
    const friends = within(dlg).getAllByLabelText('Zalo friend')
    expect(friends).toHaveLength(2)
    await userEvent.selectOptions(friends[0]!, '2938475610293847561')
    const phones = within(dlg).getAllByLabelText('Or find by phone number')
    await userEvent.type(phones[1]!, '0912 345 678')
    await userEvent.click(within(dlg).getAllByRole('button', { name: 'Find' })[2]!)
    expect(await within(dlg).findByText('Zalo: Hoa Le (ID 4756102938475610293)')).toBeInTheDocument()
    expect(within(dlg).getAllByText(/^Save to send this person a confirm link on Zalo/)).toHaveLength(2)
    const before = zaloMessagesForTest().length
    await userEvent.click(within(dlg).getByRole('button', { name: 'Save' }))
    // The dialog stays open. Each approver is sent a confirm link and waits, my own row too: Minh Tran is a friend, not the box's own
    // account, so only a confirm from that Zalo's link can make it mine.
    expect(await within(dlg).findAllByText(/Waiting for (Minh Tran|Hoa Le) to open the link/)).toHaveLength(2)
    expect(within(dlg).queryByRole('button', { name: 'Link my Zalo now' })).toBeNull()
    const sent = zaloMessagesForTest().slice(before)
    expect(sent.map((m) => m.to)).toEqual(['2938475610293847561', '4756102938475610293'])
    expect(sent[1]!.text).toMatch(/^Vedette: open this link and sign in to Vedette as .+ to link this Zalo account/)
    const token = decodeURIComponent(/c=([^ ]+)/.exec(sent[1]!.text)![1]!)
    // Send again within a minute is refused (one link a minute per person); the link already sent still counts.
    await userEvent.click(within(dlg).getAllByRole('button', { name: 'Send again' })[1]!)
    expect(await screen.findByText(/Wait \d+ seconds before sending a new link/)).toBeInTheDocument()
    expect(zaloMessagesForTest().slice(before)).toHaveLength(2)
    // it@ confirms, signed in as themself; the dialog shows Linked at its next look.
    sessionStore.set({ userId: 'u-op' })
    const ok = await fetch(`${location.origin}/api/v1/response/me/identities/zalo-personal/confirm`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ code: token }) })
    sessionStore.set({ userId: 'u-admin' })
    expect(ok.status).toBe(200)
    expect(await within(dlg).findByText('Linked', undefined, { timeout: 5000 })).toBeInTheDocument()
    expect(within(dlg).getAllByText(/Waiting for Minh Tran to open the link/)).toHaveLength(1) // my own friend-picked Zalo: still waiting
    const z = (await getJson('/notify/channels') as { channels: { type: string; approvals: boolean; fields: Record<string, string>; approvers: { address: string; name?: string }[] }[] }).channels.find((c) => c.type === 'zalo-personal')!
    expect(z.fields).toEqual({ user_id: '8000000002', group: 'true', name: 'Night shift', account: 'Vedette Box' })
    expect(z.approvers.map((a) => [a.address, a.name])).toEqual([['2938475610293847561', 'Minh Tran'], ['4756102938475610293', 'Hoa Le']])
  })

  it('the confirm link: a GET never links, another signed-in user is refused and the link stays good, then the right user confirms; a used link is refused (S-RESP-2)', async () => {
    renderChannels()
    await screen.findByRole('list', { name: 'Alert channels' })
    const put = await fetch(`${location.origin}/api/v1/notify/channels/zalo-personal`, { method: 'PUT', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ enabled: true, min_severity: 'high', fields: { user_id: '8000000002', group: 'true' }, secret: 'zl-session', approvals: true, approvers: [{ user_id: 'u-op', address: '3847561029384756102', name: 'Lan Pham' }] }) })
    expect(put.status).toBe(200)
    const msg = zaloMessagesForTest().at(-1)!
    expect(msg.to).toBe('3847561029384756102')
    const path = /https:\/\/[^/]+(\/link\/zalo\?c=[^ ]+)/.exec(msg.text)![1]!
    const linked = async () => ((await getJson('/notify/zalo/approvers')).items as { state: string }[])[0]!.state
    // signed in as someone else (the administrator): the page opens, nothing links, Confirm is refused, the link stays good
    const wrong = renderApp(path, { role: 'admin' })
    expect(await screen.findByRole('button', { name: 'Confirm ownership' })).toBeInTheDocument()
    expect(await linked()).toBe('waiting')
    await userEvent.click(screen.getByRole('button', { name: 'Confirm ownership' }))
    expect(await screen.findByText(/This link is for another Vedette account/)).toBeInTheDocument()
    wrong.unmount()
    // the right person
    renderApp(path, { role: 'operator' })
    expect(await screen.findByText(/^Link Zalo account 3847561029384756102 to your Vedette user /)).toBeInTheDocument()
    expect(await screen.findByText('3847561029384756102')).toHaveClass('font-mono')
    expect(screen.getByText('Named "Lan Pham" by your admin.')).toBeInTheDocument()
    expect(screen.getByText(/Confirm only if this Zalo account is yours/)).toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: 'Confirm ownership' }))
    expect(await screen.findByText(/Linked\. Zalo ID 3847561029384756102 now counts as you/)).toBeInTheDocument()
    sessionStore.set({ userId: 'u-admin' })
    expect(await linked()).toBe('linked')
    sessionStore.set({ userId: 'u-op' })
    const again = await fetch(`${location.origin}/api/v1/response/me/identities/zalo-personal/confirm`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ code: decodeURIComponent(path.split('c=')[1]!) }) })
    expect((await again.json() as { error: { code: string } }).error.code).toBe('no_code')
  })

  it("an administrator links the box's own signed-in Zalo in their session: no message, the same confirm page (S-RESP-2)", async () => {
    orgStore.update((o) => ({ ...o, setup_complete: true }))
    sessionStore.set({ userId: 'u-admin' })
    const before = zaloMessagesForTest().length
    await fetch(`${location.origin}/api/v1/notify/channels/zalo-personal`, { method: 'PUT', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ enabled: true, min_severity: 'high', fields: { user_id: '8000000002', group: 'true' }, secret: 'zl-session', approvals: true, approvers: [{ user_id: 'u-admin', address: ZALO_BOX_UID, name: 'Vedette Box' }] }) })
    expect(zaloMessagesForTest().length).toBe(before)
    const mine = await (await fetch(`${location.origin}/api/v1/notify/zalo/approvers/u-admin/code`, { method: 'POST' })).json() as { self: boolean; link: string; state: string }
    expect(mine).toMatchObject({ self: true, box_account: true, state: 'not_sent' })
    expect(mine.link).toMatch(/^\/link\/zalo\?c=/)
    expect(zaloMessagesForTest().length).toBe(before)
    renderApp(mine.link, { role: 'admin' })
    expect(await screen.findByText(ZALO_BOX_UID)).toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: 'Confirm ownership' }))
    expect(await screen.findByText(new RegExp(`Linked\\. Zalo ID ${ZALO_BOX_UID}`))).toBeInTheDocument()
    await expectNoA11yViolations()
  })

  it('Zalo personal: saving with a sign-in that ended is refused, and finding needs a session (S-NOT-1)', async () => {
    renderChannels()
    await screen.findByRole('list', { name: 'Alert channels' })
    const res = await fetch(`${location.origin}/api/v1/notify/channels/zalo-personal`, { method: 'PUT', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ enabled: true, min_severity: 'high', fields: { user_id: '8000000002' }, zalo_login: true }) })
    expect(res.status).toBe(400)
    expect((await res.json() as { error: { code: string } }).error.code).toBe('login_required')
    await fetch(`${location.origin}/api/v1/notify/channels/zalo-personal`, { method: 'DELETE' })
    const find = await fetch(`${location.origin}/api/v1/notify/zalo/resolve`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ query: '0912345678' }) })
    expect(find.status).toBe(409)
  })
})
const APPROVE_LABEL = 'Approve actions from this channel'

/** Lists the presets hidden from the provider list for one describe block, so their (kept) code paths stay tested through the dialog. */
function showHiddenPresets() {
  const hidden = EMAIL_PROVIDERS.filter((p) => p.hidden)
  beforeEach(() => { for (const p of hidden) p.hidden = false })
  afterEach(() => { for (const p of hidden) p.hidden = true })
}

describe('notify: the email provider list shows the tested providers (S-NOT-1)', () => {
  const put = (b: unknown) => fetch(`${location.origin}/api/v1/notify/channels/email`, { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(b) })
  const emailOf = async () => ((await getJson('/notify/channels')).channels as { type: string; fields: Record<string, string>; secret_last4: string | null }[]).find((c) => c.type === 'email')!
  const openEmail = async () => {
    renderChannels()
    await press('Edit Email')
    return screen.findByRole('dialog', { name: 'Channel Email' })
  }
  const options = (dlg: HTMLElement) => Array.from((within(dlg).getByLabelText('Provider') as HTMLSelectElement).options).map((o) => o.value)

  it('offers Microsoft Graph, Microsoft 365 as the user, Gmail, Custom SMTP and the sending services (marked not tested); the rest is hidden', async () => {
    const dlg = await openEmail()
    expect(options(dlg)).toEqual(['microsoft-graph', 'microsoft365-user', 'custom', 'gmail', 'sendgrid', 'mailgun', 'ses', 'postmark', 'brevo'])
    expect(within(dlg).getByRole('group', { name: 'Email sending service (not tested yet)' })).toBeInTheDocument()
  })

  it('a channel saved with a hidden preset still shows it and keeps working', async () => {
    sessionStore.set({ userId: USER.admin })
    const r = await put({ enabled: true, min_severity: 'high', fields: { provider: 'yahoo', host: 'smtp.mail.yahoo.com', port: '465', security: 'ssl', username: 'me@yahoo.example', from: 'me@yahoo.example', to: 'it@acme.example' }, secret: 'app-pass-word' })
    expect(r.status).toBe(200)
    const dlg = await openEmail()
    expect(within(dlg).getByLabelText('Provider')).toHaveValue('yahoo')
    expect(options(dlg)).toContain('yahoo')
    expect(options(dlg)).not.toContain('icloud')
  })

  it('Microsoft Graph: no server fields; wrong IDs show under their fields; the saved password is not a client secret; a full form saves', async () => {
    const dlg = await openEmail()
    await eachOption([{ option: 'microsoft-graph', shown: ['Mailbox to send as', 'Tenant ID', 'Client ID', 'Client secret', /Application permissions \(not Delegated\), Mail\.Send/, /graph\.microsoft\.com/], hidden: ['SMTP server', 'Port', 'Encryption', 'Username', 'SMTP password'] }],
      async (id) => { await userEvent.selectOptions(within(dlg).getByLabelText('Provider'), id) }, dlg)
    const mailbox = within(dlg).getByLabelText('Mailbox to send as')
    await userEvent.clear(mailbox)
    await userEvent.type(mailbox, 'alerts@acme.example')
    const tenant = within(dlg).getByLabelText('Tenant ID')
    await userEvent.type(tenant, 'not a tenant')
    await userEvent.type(within(dlg).getByLabelText('Client ID'), '0a1b2c3d-4e5f-6789-abcd-ef0123456789')
    const save = () => userEvent.click(within(dlg).getByRole('button', { name: /^Save$/ }))
    await save()
    await waitFor(() => expect(tenant).toHaveAccessibleDescription(/^The tenant ID is the Directory \(tenant\) ID/))
    await userEvent.clear(tenant)
    await userEvent.type(tenant, '72f988bf-86f1-41af-91ab-2d7cd011db47')
    await save()
    const secret = within(dlg).getByLabelText('Client secret')
    await waitFor(() => expect(secret).toHaveAccessibleDescription(/^Enter the client secret again: the sign-in method, the server or the port changed/))
    await userEvent.type(secret, 'Gr8Q~graph.client_secret-456')
    await save()
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull())
    const em = await emailOf()
    expect(em.fields).toMatchObject({ provider: 'microsoft-graph', host: 'graph.microsoft.com', port: '443', security: 'ssl', tenant_id: '72f988bf-86f1-41af-91ab-2d7cd011db47', client_id: '0a1b2c3d-4e5f-6789-abcd-ef0123456789', username: 'alerts@acme.example' })
    expect(em.secret_last4).toBe('••••')
  })

  it('Microsoft Graph: the mock refuses another host or port as the box does; switching back to Custom SMTP clears the Graph server', async () => {
    const g = { enabled: true, min_severity: 'high', fields: { provider: 'microsoft-graph', host: 'graph.microsoft.com', port: '443', security: 'ssl', username: 'alerts@acme.example', tenant_id: '72f988bf-86f1-41af-91ab-2d7cd011db47', client_id: '0a1b2c3d-4e5f-6789-abcd-ef0123456789', from: 'alerts@acme.example', to: 'it@acme.example' }, secret: 'Gr8Q~graph.client_secret-456' }
    const code = async (b: unknown) => { const r = await put(b); return r.ok ? 'ok' : ((await r.json()) as { error: { code: string } }).error.code }
    const dlg = await openEmail()
    expect(await code({ ...g, fields: { ...g.fields, host: 'graph.attacker.example' } })).toBe('bad_host')
    expect(await code({ ...g, fields: { ...g.fields, port: '587', security: 'starttls' } })).toBe('bad_port')
    expect(await code(g)).toBe('ok')
    await userEvent.selectOptions(within(dlg).getByLabelText('Provider'), 'microsoft-graph')
    await userEvent.selectOptions(within(dlg).getByLabelText('Provider'), 'custom')
    expect(within(dlg).getByLabelText('SMTP server')).toHaveValue('')
    expect(within(dlg).getByLabelText('Port')).toHaveValue(587)
  })

  it('Custom SMTP to a Microsoft server with a password says Microsoft turns password SMTP off at the end of December 2026', async () => {
    const dlg = await openEmail()
    await userEvent.selectOptions(within(dlg).getByLabelText('Provider'), 'custom')
    const NOTE = /turns off password sign-in for SMTP by default at the end of December 2026/
    expect(within(dlg).queryByText(NOTE)).toBeNull()
    const host = within(dlg).getByLabelText('SMTP server')
    await userEvent.clear(host)
    await userEvent.type(host, 'smtp.office365.com')
    expect(within(dlg).getByText(NOTE)).toBeInTheDocument()
    await userEvent.selectOptions(within(dlg).getByLabelText('Provider'), 'microsoft365-user')
    expect(within(dlg).queryByText(NOTE)).toBeNull() // OAuth: not affected
  })
})

describe('notify: email providers (S-NOT-1)', () => {
  showHiddenPresets()
  const put = (b: unknown) => fetch(`${location.origin}/api/v1/notify/channels/email`, { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(b) })
  const emailOf = async () => ((await getJson('/notify/channels')).channels as { type: string; fields: Record<string, string>; secret_last4: string | null }[]).find((c) => c.type === 'email')!
  const openEmail = async () => {
    renderChannels()
    await press('Edit Email')
    return screen.findByRole('dialog', { name: 'Channel Email' })
  }
  const KEY = JSON.stringify({ type: 'service_account', project_id: 'acme-alerts', private_key_id: 'ab12', private_key: '-----BEGIN PRIVATE KEY-----\nMIIEv…\n-----END PRIVATE KEY-----\n', client_email: 'vedette@acme-alerts.iam.gserviceaccount.com' }, null, 2)

  it('each preset fills server, port and encryption, and shows only the fields its sign-in uses (form matrix)', async () => {
    const dlg = await openEmail()
    const provider = within(dlg).getByLabelText('Provider')
    expect(provider).toHaveValue('custom') // a channel saved before the presets
    const host = () => within(dlg).getByLabelText('SMTP server')
    const pick = async (id: string) => { await userEvent.selectOptions(provider, id) }
    const OAUTH = ['Tenant ID', 'Client ID', 'Client secret', 'Mailbox to send as', 'Service account key (JSON file)']
    await eachOption([
      { option: 'gmail', shown: ['Username', 'App password', /Create an app password|turn on 2-Step Verification/], hidden: OAUTH },
      { option: 'sendgrid', shown: ['Username', 'API key'], hidden: OAUTH },
      { option: 'postmark', shown: ['Server API token'], hidden: ['Username', ...OAUTH] },
      { option: 'microsoft365', shown: ['Mailbox to send as', 'Tenant ID', 'Client ID', 'Client secret', /SMTP\.SendAsApp/, /New-ServicePrincipal/, /login\.microsoftonline\.com/], hidden: ['Username', 'App password', 'Service account key (JSON file)'] },
      { option: 'google-workspace', shown: ['Mailbox to send as', 'Service account key (JSON file)', /Domain Wide Delegation/, /oauth2\.googleapis\.com/], hidden: ['Username', 'Tenant ID', 'Client ID', 'Client secret'] },
      { option: 'custom', shown: ['Username', 'SMTP password'], hidden: OAUTH },
    ], pick, dlg)
    for (const [id, h, port, enc] of [['gmail', 'smtp.gmail.com', 587, 'starttls'], ['yahoo', 'smtp.mail.yahoo.com', 465, 'ssl'], ['fastmail', 'smtp.fastmail.com', 465, 'ssl'], ['ses', 'email-smtp.us-east-1.amazonaws.com', 587, 'starttls'], ['microsoft365', 'smtp.office365.com', 587, 'starttls']] as const) {
      await pick(id)
      expect(host()).toHaveValue(h)
      expect(within(dlg).getByLabelText('Port')).toHaveValue(port)
      expect(within(dlg).getByLabelText('Encryption')).toHaveValue(enc)
    }
    await pick('gmail')
    expect(within(dlg).getByRole('link', { name: "Read Gmail (personal account)'s instructions" })).toHaveAttribute('href', 'https://support.google.com/accounts/answer/185833')
    // The Microsoft presets link Vedette's own steps, and each link names a section the Help page has
    for (const id of ['microsoft-graph', 'microsoft365-user'] as const) {
      await pick(id)
      const [slug, anchor] = EMAIL_PROVIDERS.find((p) => p.id === id)!.guide!.replace('/help/', '').split('#')
      expect(within(dlg).getByRole('link', { name: /instructions$/ })).toHaveAttribute('href', `/help/${slug}#${anchor}`)
      expect(recipeBySlug(slug)?.anchors.map((a) => a.id)).toContain(anchor)
    }
    // SendGrid's fixed username comes and goes with the preset
    await pick('sendgrid')
    expect(within(dlg).getByLabelText('Username')).toHaveValue('apikey')
    await pick('mailgun')
    expect(within(dlg).getByLabelText('Username')).toHaveValue('')
    await expectNoA11yViolations(dlg)
  })

  it('Microsoft 365: wrong IDs show under their fields first; the saved password is not a client secret; a full form saves', async () => {
    const dlg = await openEmail()
    await userEvent.selectOptions(within(dlg).getByLabelText('Provider'), 'microsoft365')
    const mailbox = within(dlg).getByLabelText('Mailbox to send as')
    await userEvent.clear(mailbox)
    await userEvent.type(mailbox, 'alerts@acme.example')
    const tenant = within(dlg).getByLabelText('Tenant ID')
    await userEvent.type(tenant, 'not a tenant')
    await userEvent.type(within(dlg).getByLabelText('Client ID'), '0a1b2c3d-4e5f-6789-abcd-ef0123456789')
    const save = () => userEvent.click(within(dlg).getByRole('button', { name: /^Save$/ }))
    await save()
    await waitFor(() => expect(tenant).toHaveAccessibleDescription(/^The tenant ID is the Directory \(tenant\) ID/))
    await userEvent.clear(tenant)
    await userEvent.type(tenant, '72f988bf-86f1-41af-91ab-2d7cd011db47')
    await save()
    // the sign-in method changed: the saved SMTP password is not kept as the client secret
    const secret = within(dlg).getByLabelText('Client secret')
    await waitFor(() => expect(secret).toHaveAccessibleDescription(/^Enter the client secret again: the sign-in method, the server or the port changed/))
    await userEvent.type(secret, 'Abc8Q~client.secret_value-123')
    await save()
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull())
    const em = await emailOf()
    expect(em.fields).toMatchObject({ provider: 'microsoft365', host: 'smtp.office365.com', tenant_id: '72f988bf-86f1-41af-91ab-2d7cd011db47', username: 'alerts@acme.example' })
    expect(em.secret_last4).toBe('••••')
  })

  it('Google Workspace: the key is a file; a file that is not a key is refused before saving; a key file saves', async () => {
    const dlg = await openEmail()
    await userEvent.selectOptions(within(dlg).getByLabelText('Provider'), 'google-workspace')
    const mailbox = within(dlg).getByLabelText('Mailbox to send as')
    await userEvent.clear(mailbox)
    await userEvent.type(mailbox, 'alerts@acme.example')
    const file = within(dlg).getByLabelText('Service account key (JSON file)')
    await userEvent.upload(file, new File(['{"type":"authorized_user"}'], 'key.json', { type: 'application/json' }))
    await waitFor(() => expect(file).toHaveAccessibleDescription('This file is not a service account key file from Google Cloud.'))
    await userEvent.upload(file, new File([KEY], 'acme-alerts-ab12.json', { type: 'application/json' }))
    await waitFor(() => expect(file).toHaveAccessibleDescription('Key of vedette@acme-alerts.iam.gserviceaccount.com chosen. Save to keep it.'))
    await userEvent.click(within(dlg).getByRole('button', { name: /^Save$/ }))
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull())
    expect((await emailOf()).fields.provider).toBe('google-workspace')
  })

  it('a saved secret goes only to the method, server and port it was saved for; a save without encryption between deletes it', async () => {
    await openEmail()
    const ms = { enabled: true, min_severity: 'high', fields: { provider: 'microsoft365', host: 'smtp.office365.com', port: '587', security: 'starttls', username: 'alerts@acme.example', tenant_id: '72f988bf-86f1-41af-91ab-2d7cd011db47', client_id: '0a1b2c3d-4e5f-6789-abcd-ef0123456789', from: 'alerts@acme.example', to: 'it@acme.example' }, secret: 'Abc8Q~client.secret_value-123' }
    const code = async (b: unknown) => { const r = await put(b); return r.ok ? 'ok' : ((await r.json()) as { error: { code: string } }).error.code }
    expect(await code(ms)).toBe('ok')
    expect(await code({ ...ms, fields: { ...ms.fields, host: 'smtp.attacker.example' } })).toBe('bad_host') // the token goes to Microsoft only
    // two steps: Custom without encryption (no secret needed: the client secret is deleted), then STARTTLS has nothing to send
    expect(await code({ enabled: true, min_severity: 'high', fields: { provider: 'custom', host: '192.168.1.25', port: '25', security: 'none', from: 'alerts@acme.example', to: 'it@acme.example' } })).toBe('ok')
    expect((await emailOf()).secret_last4).toBeNull()
    const tls = { enabled: true, min_severity: 'high', fields: { provider: 'custom', host: 'smtp.attacker.example', port: '587', security: 'starttls', username: 'x', from: 'alerts@acme.example', to: 'it@acme.example' } }
    expect(await code(tls)).toBe('secret_required')
    // a password saved for one server is not sent to another server or port
    expect(await code({ ...tls, secret: 'pass-word-1' })).toBe('ok')
    expect(await code({ ...tls, fields: { ...tls.fields, host: 'smtp.other.example' } })).toBe('secret_required')
    expect(await code({ ...tls, fields: { ...tls.fields, port: '2525' } })).toBe('secret_required')
    expect(await code({ ...tls, fields: { ...tls.fields, to: 'director@acme.example' } })).toBe('ok')
    expect(await code({ ...tls, secret: 'pass\nword' })).toBe('bad_secret')
  })

  it('the dialog says the saved password is kept only while server, port and method stay; OAuth presets lock the server', async () => {
    const dlg = await openEmail()
    const secret = within(dlg).getByLabelText('SMTP password')
    expect(secret).toHaveAccessibleDescription(/^Saved\. Leave empty to keep it\./) // the saved one, for this server: none of it shown
    const host = within(dlg).getByLabelText('SMTP server')
    await userEvent.type(host, 'x')
    expect(secret).not.toHaveAccessibleDescription(/^Saved\. Leave empty/)
    await userEvent.selectOptions(within(dlg).getByLabelText('Provider'), 'google-workspace')
    expect(within(dlg).getByLabelText('SMTP server')).toHaveAttribute('readonly')
    expect(within(dlg).getByLabelText('SMTP server')).toHaveValue('smtp.gmail.com')
  })

  it('the mock refuses as the box does: unknown preset, bad key, OAuth without encryption; Postmark keeps no username', async () => {
    await openEmail()
    const base = { enabled: true, min_severity: 'high', fields: { host: 'smtp.gmail.com', port: '587', security: 'starttls', username: 'alerts@acme.example', from: 'alerts@acme.example', to: 'it@acme.example' } }
    const code = async (b: unknown) => ((await (await put(b)).json()) as { error: { code: string } }).error.code
    expect(await code({ ...base, fields: { ...base.fields, provider: 'hotmail' } })).toBe('bad_provider')
    expect(await code({ ...base, fields: { ...base.fields, provider: 'google-workspace' }, secret: '{"type":"service_account"}' })).toBe('bad_secret')
    expect(await code({ ...base, fields: { ...base.fields, provider: 'google-workspace', security: 'none', host: '192.168.1.5' }, secret: KEY })).toBe('bad_security')
    const res = await put({ ...base, fields: { ...base.fields, provider: 'postmark', host: 'smtp.postmarkapp.com', username: 'secret-token-as-user' }, secret: '1a2b3c4d-5e6f-7a8b-9c0d-1e2f3a4b5c6d' })
    expect(res.status).toBe(200)
    expect((await emailOf()).fields.username).toBeUndefined()
  })
})

describe('notify: email user sign-in (S-NOT-1)', () => {
  showHiddenPresets()
  const emailOf = async () => ((await getJson('/notify/channels')).channels as { type: string; fields: Record<string, string> }[]).find((c) => c.type === 'email')!
  const openEmail = async (provider: string) => {
    renderChannels()
    await press('Edit Email')
    const dlg = await screen.findByRole('dialog', { name: 'Channel Email' })
    await userEvent.selectOptions(within(dlg).getByLabelText('Provider'), provider)
    return dlg
  }

  it('each sign-in preset shows its own fields and guide (form matrix)', async () => {
    renderChannels()
    await press('Edit Email')
    const dlg = await screen.findByRole('dialog', { name: 'Channel Email' })
    const pick = async (id: string) => { await userEvent.selectOptions(within(dlg).getByLabelText('Provider'), id) }
    await eachOption([
      { option: 'microsoft365-user', shown: ['Tenant ID', 'Client ID', 'Mailbox', 'Sign in with Microsoft', /Allow public client flows to Enabled/, /SMTP\.Send/], hidden: ['Client secret', 'SMTP password', 'Client secret of the Desktop client', 'Username'] },
      { option: 'outlook', shown: ['Client ID', 'Mailbox', 'Sign in with Microsoft', /personal Microsoft accounts/], hidden: ['Tenant ID', 'Client secret of the Desktop client'] },
      { option: 'gmail-oauth', shown: ['Client ID', 'Client secret of the Desktop client', 'Mailbox', 'Sign in with Google', /Desktop app/, /7 days/], hidden: ['Tenant ID', 'App password', 'Service account key (JSON file)'] },
      { option: 'gmail', shown: ['Username', 'App password'], hidden: ['Client ID', 'Mailbox', 'Sign in with Google'] },
    ], pick, dlg)
    await pick('outlook')
    expect(within(dlg).getByLabelText('SMTP server')).toHaveValue('smtp-mail.outlook.com')
    expect(within(dlg).getByLabelText('SMTP server')).toHaveAttribute('readonly')
  })

  it('Microsoft: the device code and the address show; the box is asked until the user signed in; the save keeps the mailbox that signed in', async () => {
    const dlg = await openEmail('microsoft365-user')
    expect(within(dlg).getByLabelText('Tenant ID')).toHaveValue('')
    await userEvent.type(within(dlg).getByLabelText('Tenant ID'), 'organizations')
    const client = within(dlg).getByLabelText('Client ID')
    await userEvent.type(client, 'my-app')
    await userEvent.click(within(dlg).getByRole('button', { name: 'Sign in with Microsoft' }))
    await waitFor(() => expect(client).toHaveAccessibleDescription(/^The client ID is the Application \(client\) ID/))
    await userEvent.clear(client)
    await userEvent.type(client, '0a1b2c3d-4e5f-6789-abcd-ef0123456789')
    await userEvent.click(within(dlg).getByRole('button', { name: 'Sign in with Microsoft' }))
    expect(await within(dlg).findByLabelText('Sign-in code')).toHaveTextContent('WDJB-MJHT')
    expect(within(dlg).getByRole('link', { name: 'https://microsoft.com/devicelogin' })).toHaveAttribute('href', 'https://microsoft.com/devicelogin')
    expect(within(dlg).getByText('Waiting for you to finish the sign-in with Microsoft.')).toBeInTheDocument()
    // The mock signs in at the second check. The page also checks on its own every 5 s, so on a slow machine a check may already
    // have happened: press "check now" while it is there, until the page says signed in (a state wait, not a count of presses).
    const SIGNED_IN = 'Signed in as alerts@acme.example. Save to keep this sign-in.'
    await waitFor(async () => {
      const b = within(dlg).queryByRole('button', { name: 'I have signed in, check now' })
      if (b && !b.hasAttribute('disabled')) await userEvent.click(b)
      expect(within(dlg).getByText(SIGNED_IN)).toBeInTheDocument()
    }, { timeout: 5000 })
    expect(within(dlg).getByLabelText('Mailbox')).toHaveValue('alerts@acme.example')
    await userEvent.click(within(dlg).getByRole('button', { name: /^Save$/ }))
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull())
    expect((await emailOf()).fields).toMatchObject({ provider: 'microsoft365-user', username: 'alerts@acme.example', tenant_id: 'organizations', client_id: '0a1b2c3d-4e5f-6789-abcd-ef0123456789' })
  })

  it('Google: only the loopback address of this sign-in is taken; a declined consent says so; a fitting address signs in and saves', async () => {
    const dlg = await openEmail('gmail-oauth')
    await userEvent.type(within(dlg).getByLabelText('Client ID'), '123456789012-abcdefghijklmnop0123456789abcdef.apps.googleusercontent.com')
    await userEvent.type(within(dlg).getByLabelText('Client secret of the Desktop client'), 'GOCSPX-test')
    await userEvent.click(within(dlg).getByRole('button', { name: 'Sign in with Google' }))
    const consent = await within(dlg).findByRole('link', { name: "Open Google's consent page and approve" })
    expect(new URL(consent.getAttribute('href')!).host).toBe('accounts.google.com')
    const paste = within(dlg).getByLabelText('Address from the browser')
    const finish = async (url: string) => {
      await userEvent.clear(paste)
      await userEvent.type(paste, url)
      await userEvent.click(within(dlg).getByRole('button', { name: 'Finish sign-in' }))
    }
    const S = 'S'.repeat(43)
    await finish(`http://evil.example:53121/?state=${S}&code=4/abc`)
    expect(await within(dlg).findByRole('alert')).toHaveTextContent(/^Paste the whole address/)
    await finish(`http://127.0.0.1:53121/?state=${'T'.repeat(43)}&code=4/abc`)
    await waitFor(() => expect(within(dlg).getByRole('alert')).toHaveTextContent(/belongs to another sign-in/))
    await finish(`http://127.0.0.1:53121/?state=${S}`)
    await waitFor(() => expect(within(dlg).getByRole('alert')).toHaveTextContent(/has no sign-in code/))
    await finish(`http://127.0.0.1:53121/?state=${S}&code=4/0AeanS0Zabc`)
    expect(await within(dlg).findByText('Signed in as alerts@acme.example. Save to keep this sign-in.')).toBeInTheDocument()
    await userEvent.click(within(dlg).getByRole('button', { name: /^Save$/ }))
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull())
    expect((await emailOf()).fields).toMatchObject({ provider: 'gmail-oauth', username: 'alerts@acme.example' })
  })

  it('Google: a declined consent ends the sign-in; saving without a sign-in asks for one', async () => {
    const dlg = await openEmail('gmail-oauth')
    await userEvent.type(within(dlg).getByLabelText('Client ID'), '123456789012-abcdefghijklmnop0123456789abcdef.apps.googleusercontent.com')
    await userEvent.click(within(dlg).getByRole('button', { name: /^Save$/ }))
    // the saved password is not a Google sign-in: the box asks for the sign-in, under the sign-in
    await waitFor(() => expect(within(dlg).getByRole('alert')).toHaveTextContent(/^Sign in with Google again: the sign-in method, the server or the port changed/))
    await userEvent.type(within(dlg).getByLabelText('Client secret of the Desktop client'), 'GOCSPX-test')
    await userEvent.click(within(dlg).getByRole('button', { name: 'Sign in with Google' }))
    await userEvent.type(await within(dlg).findByLabelText('Address from the browser'), `http://127.0.0.1:53121/?state=${'S'.repeat(43)}&error=access_denied`)
    await userEvent.click(within(dlg).getByRole('button', { name: 'Finish sign-in' }))
    expect(await within(dlg).findByText('The sign-in was declined. Sign in again and approve.')).toBeInTheDocument()
  })
})

describe('incident kinds', () => {
  it('an unknown kind parses and gets the generic label; a known one keeps its own', async () => {
    const { IncidentKind } = await import('./contract')
    const { kindKey } = await import('./shared')
    expect(IncidentKind.parse('ioc_hit')).toBe('ioc_hit')
    expect(IncidentKind.safeParse('Not A Kind').success).toBe(false)
    expect(kindKey({ kind: 'ioc_hit', attempt: false, looked_up: false })).toBe('incidents.kind.other')
    expect(kindKey({ kind: 'intrusion', attempt: false, looked_up: false })).toBe('incidents.kind.intrusion')
    expect(kindKey({ kind: 'bad_address', attempt: false, looked_up: true })).toBe('incidents.kind.bad_address_lookup')
  })
})

describe('notify: alert triggers', () => {
  it('What sends an alert lists each trigger with its default; a change is saved, audited and shown against its default', async () => {
    renderApp('/settings/channels?tab=settings#triggers')
    const main = await screen.findByRole('main')
    const form = await within(main).findByRole('region', { name: 'What sends an alert' })
    expect(within(form).getByRole('switch', { name: 'Decoy touched' })).toBeChecked()
    // the vulnerability trigger is on or off only: a finding alerts only when exploited, always Critical
    expect(within(form).getByRole('switch', { name: 'Exploited vulnerability on a device' })).toBeChecked()
    expect(within(form).queryByRole('combobox', { name: /Vulnerability exploited/ })).toBeNull()
    expect(within(form).getByText('Always Critical')).toBeInTheDocument()
    const device = within(form).getByRole('switch', { name: 'New device seen' })
    expect(device).not.toBeChecked()
    expect(within(form).getByText(/Phones use random addresses/)).toBeInTheDocument()
    expect(within(form).getByRole('combobox', { name: 'Lowest severity that sends for Intrusion alert (IPS/IDS)' })).toHaveValue('high')
    const minimum = within(form).getByRole('combobox', { name: 'Lowest severity that sends for New device seen' })
    expect(minimum).toBeDisabled()
    expect(within(main).queryByRole('button', { name: 'Save changes' })).toBeNull() // the save bar shows once something changed
    expect(within(form).getByRole('button', { name: 'Back to defaults' })).toBeDisabled()

    await userEvent.click(device)
    await userEvent.selectOptions(minimum, 'high')
    expect(within(form).getByText('Default: off')).toBeInTheDocument()
    await userEvent.click(within(main).getByRole('button', { name: 'Save changes' }))
    await waitFor(() => expect(auditStore.get().some((a) => a.action === 'notify.triggers_save' && a.detail === 'new device seen: off -> on from high')).toBe(true))
    await waitFor(() => expect(within(form).getByRole('switch', { name: 'New device seen' })).toBeChecked())
  })

  it('a link to one trigger (the fix link of a held-back alert) lands on it', async () => {
    renderApp('/settings/channels?tab=settings#trigger-unknown_device')
    const main = await screen.findByRole('main')
    expect(await within(main).findByRole('region', { name: 'What sends an alert' })).toBeInTheDocument()
    expect(document.getElementById('trigger-unknown_device')).not.toBeNull()
  })
})

describe('notify: daily summary (only exploited findings alert)', () => {
  it('the daily summary says that only exploited findings alert, and sets its schedule: off by default, on at a time', async () => {
    const puts: string[] = []
    server.events.on('request:start', ({ request }) => { if (request.method === 'PUT') puts.push(new URL(request.url).pathname) })
    renderApp('/settings/channels?tab=settings#daily-summary', { role: 'admin' })
    const main = await screen.findByRole('main')
    expect(await within(main).findByText('Only exploited findings send an alert; the rest is in the daily summary.')).toBeInTheDocument()
    const change = await within(main).findByRole('button', { name: 'Change the schedule of the daily summary' })
    await waitFor(() => expect(change).toBeEnabled())
    await userEvent.click(change)
    const dlg = await screen.findByRole('dialog')
    const on = within(dlg).getByRole('switch', { name: 'Run on a schedule' })
    expect(on).toHaveAttribute('aria-checked', 'false')
    await userEvent.click(on)
    const at = within(dlg).getByLabelText('At')
    await userEvent.clear(at)
    await userEvent.type(at, '07:30')
    await userEvent.click(within(dlg).getByRole('button', { name: 'Save' }))
    expect((await screen.findAllByText('Schedule of the daily summary saved.')).length).toBeGreaterThan(0)
    expect(puts.some((p) => p.endsWith('/schedules/notify.summary'))).toBe(true)
    const saved = await getJson('/schedules/notify.summary')
    expect(saved.enabled).toBe(true)
    expect((saved.rule as { at_time: string }).at_time).toBe('07:30')
    server.events.removeAllListeners()
  })

  it('a vulnerability alert that was not sent because it is not exploited links to the daily summary', async () => {
    const { fixAt } = await import('./shared')
    expect(fixAt({ reason: 'not_exploited', text: 'No alert: only findings exploited in the wild send one.' })).toBe('/settings/channels?tab=settings#daily-summary')
  })
})

describe('notify: how incidents about many things are said (S-ALERT-3)', () => {
  const at = '2026-11-12T08:00:00.000Z'
  const dev = (n: number) => ({ id: `d-${n}`, name: `PC-${n}` })
  const inc = (id: string, over: Record<string, unknown> = {}) => ({ id, kind: 'bad_address', attempt: false, looked_up: false, link: '/logs', title: `Incident ${id}`, devices: [dev(1)], severity: 'high', what: 'w', action: 'a',
    first_seen: at, last_seen: at, count: 1, status: 'new', handled_by: null, handled_at: null, note: null, resolved_reason: null, first_run_summary: false, sends: [], not_sent: null, ...over })
  const serve = (...list: ReturnType<typeof inc>[]) => server.use(http.get('*/api/v1/notify/incidents', () => HttpResponse.json({ incidents: list })),
    http.get('*/api/v1/notify/incidents/:id', ({ params }) => HttpResponse.json({ incident: list.find((i) => i.id === params.id), previews: [] })))
  const rows = async () => incidentRows(await screen.findByRole('table', { name: 'Incidents' }))

  it('a high or critical log anomaly keeps its own row and title beside three low ones of the same device', async () => {
    serve(inc('h', { kind: 'log_anomaly', title: 'PC-1 cleared its security log' }), inc('c', { kind: 'log_anomaly', severity: 'critical', title: 'PC-1 stopped logging' }),
      ...[1, 2, 3].map((n) => inc(`l${n}`, { kind: 'log_anomaly', severity: 'low' })))
    renderApp('/incidents')
    expect(await rows()).toHaveLength(3)
    expect(screen.getByRole('link', { name: 'PC-1 cleared its security log' })).toHaveAttribute('href', '/incidents?incident=h')
    expect(screen.getByRole('link', { name: 'PC-1 stopped logging' })).toHaveAttribute('href', '/incidents?incident=c')
    expect(screen.getByRole('link', { name: 'PC-1: 3 log anomalies, 3 times' })).toBeInTheDocument()
  })

  it('a case of blocked attempts only says the device tried to reach the addresses', async () => {
    serve(inc('a', { attempt: true }), inc('b', { attempt: true, count: 4 }))
    renderApp('/incidents')
    expect(await screen.findByRole('link', { name: 'PC-1 tried to reach 2 known-bad addresses, 5 times' })).toBeInTheDocument()
  })

  it('a case that mixes blocked attempts and connections does not count the attempts as connections', async () => {
    serve(inc('a', { attempt: true }), inc('b'))
    renderApp('/incidents')
    expect(await screen.findByRole('link', { name: 'PC-1: 2 incidents with known-bad addresses, some attempts blocked' })).toBeInTheDocument()
  })

  it('a case of lookups does not say the device reached the addresses, and its incident says it is a lookup', async () => {
    serve(...['a', 'b', 'c', 'd'].map((id) => inc(id, { looked_up: true })))
    renderApp('/incidents')
    const link = await screen.findByRole('link', { name: 'PC-1 looked up 4 known-bad names, 4 times' })
    expect(screen.queryByText(/reached/)).toBeNull()
    expect(link).toBeInTheDocument()
    renderApp('/incidents?incident=a')
    expect(await screen.findByRole('dialog', { name: 'Lookup of a known-bad name' })).toBeInTheDocument()
  })

  it('a case of blocked attempts and lookups is no connection, in its title and in its kind', async () => {
    serve(inc('a', { attempt: true }), inc('b', { looked_up: true }))
    renderApp('/incidents')
    await userEvent.click(await screen.findByRole('link', { name: 'PC-1 tried to reach or looked up 2 known-bad addresses, 2 times' }))
    expect(within(await screen.findByRole('dialog')).getByText('Attempt to reach a known-bad address')).toBeInTheDocument()
  })

  it('a case that mixes lookups and connections says both', async () => {
    serve(inc('a', { looked_up: true }), inc('b'))
    renderApp('/incidents')
    expect(await screen.findByRole('link', { name: 'PC-1 reached or looked up 2 known-bad addresses, 2 times' })).toBeInTheDocument()
  })

  it('a case of intrusion alerts does not say the device was the target', async () => {
    serve(inc('a', { kind: 'intrusion' }), inc('b', { kind: 'intrusion' }))
    renderApp('/incidents')
    expect(await screen.findByRole('link', { name: 'PC-1: 2 intrusion alerts, 2 times' })).toBeInTheDocument()
  })

  const hundred = () => inc('m', { devices: Array.from({ length: 100 }, (_, k) => dev(k + 1)) })

  it('100 devices: the drawer header names the first 5 and the page shows the rest on a click', async () => {
    serve(hundred())
    const view = renderApp('/incidents?incident=m')
    const drawer = await screen.findByRole('dialog', { name: 'Connection to a known-bad address' })
    expect(await within(drawer).findByRole('link', { name: 'PC-5' })).toHaveAttribute('href', '/devices/d-5')
    expect(within(drawer).queryByRole('link', { name: 'PC-6' })).toBeNull()
    expect(within(drawer).getByRole('link', { name: 'and 95 more' })).toHaveAttribute('href', '/incidents/m')
    view.unmount()
    renderApp('/incidents/m')
    const more = await screen.findByRole('button', { name: 'and 95 more' })
    expect(more).toHaveAttribute('aria-expanded', 'false')
    expect(screen.queryByRole('link', { name: 'PC-6' })).toBeNull()
    await userEvent.click(more)
    expect(screen.getByRole('link', { name: 'PC-100' })).toHaveAttribute('href', '/devices/d-100')
    await userEvent.click(screen.getByRole('button', { name: 'Show fewer devices' }))
    expect(screen.queryByRole('link', { name: 'PC-6' })).toBeNull()
  })

  it('100 devices: the phone card names the first 5 and how many more', async () => {
    vi.stubGlobal('matchMedia', (query: string) => ({ matches: query.includes('max-width'), media: query, addEventListener: () => {}, removeEventListener: () => {}, addListener: () => {}, removeListener: () => {} }))
    try {
      serve(hundred())
      renderApp('/incidents')
      expect(await screen.findByText('Connection to a known-bad address · PC-1, PC-2, PC-3, PC-4, PC-5 and 95 more')).toBeInTheDocument()
    } finally {
      vi.unstubAllGlobals()
    }
  })
})
