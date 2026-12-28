// The Activity view: what people and devices did, as the box read it, and what a person can say about it.
import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { http, HttpResponse } from 'msw'
import { describe, expect, it, vi } from 'vitest'
import { renderApp, expectNoA11yViolations } from '@/test/render'
import { server } from '@/test/server'
import { accessStories, seedAccessIncidents } from '@/features/notify/mocks'
import type { ActivityItem, KnownItem } from './types'

vi.setConfig({ testTimeout: 30_000 })

const item = (over: Partial<ActivityItem> = {}): ActivityItem => ({
  id: 'ev-1', at: '2026-11-13T10:00:00Z', first_at: '2026-11-13T10:00:00Z', type: 'signin', ok: true, text: 'anna signed in to the VPN from 203.0.113.24.', detail: null,
  account: 'anna', address: '203.0.113.24', device: null, source_id: 'ls-1', source_name: 'FW-HQ', count: 1, line: '7.ls-1.1763028000000', story: null, weighty: false, reported: false, ...over,
})

let held = 0
/** The box answers with these rows; returns every query it was asked. */
function box(items: ActivityItem[] | (() => ActivityItem[]), total?: number) {
  const asked: URLSearchParams[] = []
  server.use(http.get('*/logs/activity', ({ request }) => {
    asked.push(new URL(request.url).searchParams)
    const rows = typeof items === 'function' ? items() : items
    return HttpResponse.json({ items: rows, total: total ?? rows.length, held_today: held })
  }))
  return asked
}

async function open(url = '/logs?view=activity', opts?: Parameters<typeof renderApp>[1]) {
  const u = userEvent.setup()
  renderApp(url, opts)
  const table = await screen.findByRole('table', { name: 'What people and devices did' })
  return { u, table: within(table) }
}

describe('logs: activity', () => {
  it('lists a sentence per row with its source and the incident it belongs to', async () => {
    box([
      item(),
      item({ id: 'ev-2', text: '12 wrong passwords from 198.51.100.7 on FW-HQ for admin', ok: false, count: 12, story: 'st-0a0b0c0d-a1', weighty: true }),
    ])
    const { table } = await open()
    expect(table.getByText('anna signed in to the VPN from 203.0.113.24.')).toBeInTheDocument()
    expect(table.getAllByText('FW-HQ')).toHaveLength(2)
    // the sentence says how many: the number is not said twice
    expect(table.getByText('12 wrong passwords from 198.51.100.7 on FW-HQ for admin')).toBeInTheDocument()
    expect(table.queryByText('12 times')).toBeNull()
    expect(table.getByText('Important')).toBeInTheDocument()
    expect(table.getByRole('link', { name: /^Part of an incident/ })).toHaveAttribute('href', '/incidents/st-0a0b0c0d-a1')
    await expectNoA11yViolations()
  })

  it('says what exactly was changed, as the device wrote it, in the list and in the details', async () => {
    box([item({ type: 'access_opened', ok: null, text: 'marco opened new access on FW-HQ', detail: 'Add firewall.vip rdp-in', line: null })])
    const { u, table } = await open()
    expect(table.getByText('Add firewall.vip rdp-in')).toBeInTheDocument()
    await u.click(table.getByRole('button', { name: /details of marco opened new access/ }))
    const d = within(await screen.findByRole('dialog', { name: 'What happened' }))
    expect(d.getByText('What exactly')).toBeInTheDocument()
    expect(d.getByText('Add firewall.vip rdp-in')).toBeInTheDocument()
    await expectNoA11yViolations()
  })

  it('says when stories of today are only in this list', async () => {
    held = 12
    try {
      box([item()])
      await open()
      expect(screen.getByText(/^12 less serious stories of today are only in this list/)).toBeInTheDocument()
    } finally { held = 0 }
  })

  it('the filters are in the URL and are what the box is asked for', async () => {
    const asked = box([item()])
    const { u } = await open()
    expect(Object.fromEntries(asked[0]!)).toMatchObject({ window: '7d', offset: '0', limit: '50' })
    expect(asked[0]!.has('type')).toBe(false)
    await u.click(screen.getByRole('button', { name: '30 days' }))
    await u.selectOptions(screen.getByRole('combobox', { name: 'Kind' }), 'refused')
    await u.selectOptions(await screen.findByRole('combobox', { name: 'Source' }), 'ls-1')
    await u.type(screen.getByRole('searchbox', { name: 'Search account, address or device' }), 'anna')
    await waitFor(() => expect(Object.fromEntries(asked.at(-1)!)).toMatchObject({ window: '30d', type: 'refused', source: 'ls-1', q: 'anna' }))
  })

  it('a link with filters asks for them at once, and the steps of an incident are asked for by its story', async () => {
    const asked = box([item({ story: 'st-0a0b0c0d-a1' })])
    const { table } = await open('/logs?view=activity&story=st-0a0b0c0d-a1')
    expect(asked[0]!.get('story')).toBe('st-0a0b0c0d-a1')
    expect(screen.getByRole('link', { name: 'Open the incident' })).toHaveAttribute('href', '/incidents/st-0a0b0c0d-a1')
    expect(screen.getByRole('link', { name: 'Show all activity' })).toHaveAttribute('href', '/logs?view=activity')
    // every row is part of this incident: it is said once, above
    expect(table.queryByRole('link', { name: /^Part of an incident/ })).toBeNull()
    expect(table.getByRole('button', { name: /^This was not us/ })).toBeEnabled()
  })

  it('a row opens its details and the stored line', async () => {
    box([item({ count: 3, first_at: '2026-11-13T09:00:00Z' })])
    let refs = ''
    server.use(http.get('*/logs/lines', ({ request }) => {
      refs = new URL(request.url).searchParams.get('refs')!
      return HttpResponse.json({ items: [{ id: '7', ts: '2026-11-13T10:00:00Z', source_id: 'ls-1', source_name: 'FW-HQ', line: 'action="tunnel-up" user="anna"', host: null, app: null, message: 'action="tunnel-up" user="anna"' }] })
    }))
    const { u, table } = await open()
    await u.click(table.getByRole('button', { name: /details of anna signed in/ }))
    const d = within(await screen.findByRole('dialog', { name: 'What happened' }))
    expect(await d.findByText(/tunnel-up/)).toBeInTheDocument()
    expect(refs).toBe('7.ls-1.1763028000000')
    expect(d.getByText('203.0.113.24')).toBeInTheDocument()
    await expectNoA11yViolations()
  })

  it.each([
    [null, [], 'This source does not save its lines, so there is no line to show.'],
    ['7.ls-1.1', [], 'The line is no longer kept.'],
  ] as const)('says why there is no line (%s)', async (line, items, words) => {
    box([item({ line })])
    server.use(http.get('*/logs/lines', () => HttpResponse.json({ items })))
    const { u, table } = await open()
    await u.click(table.getByRole('button', { name: /details of/ }))
    expect(await within(await screen.findByRole('dialog')).findByText(words)).toBeInTheDocument()
  })

  it('what the AI noticed is a row of the box: nothing on it can be disowned', async () => {
    seedAccessIncidents()
    const { table, u } = await open('/logs?view=activity&story=st-0a0b0c0d-a8')
    const noticed = table.getByRole('row', { name: /noticed by the AI/ })
    expect(within(noticed).queryByRole('button', { name: /^This was not us/ })).toBeNull()
    expect(within(table.getByRole('row', { name: /jonas signed in/ })).getByRole('button', { name: /^This was not us/ })).toBeInTheDocument()
    await u.click(within(noticed).getByRole('button', { name: /details of/ }))
    expect(within(await screen.findByRole('dialog', { name: 'What happened' })).queryByRole('button', { name: 'This was not us' })).toBeNull()
  })

  it('This was not us says what happens, then shows the new incident', async () => {
    let rows = [item()]
    box(() => rows)
    const sent: string[] = []
    server.use(http.post('*/logs/activity/:id/not-us', ({ params }) => {
      sent.push(String(params.id))
      rows = [item({ reported: true, story: 'st-0a0b0c0d-a1' })]
      return new HttpResponse(null, { status: 204 })
    }))
    const opened: string[] = []
    server.use(http.get('*/notify/incidents/:id', ({ params }) => { opened.push(String(params.id)); return HttpResponse.json({ error: { code: 'not_found', message: 'No such incident.' } }, { status: 404 }) }))
    const u = userEvent.setup()
    renderApp('/logs?view=activity')
    await u.click(await screen.findByRole('button', { name: /details of/ }))
    await u.click(within(await screen.findByRole('dialog', { name: 'What happened' })).getByRole('button', { name: 'This was not us' }))
    const confirm = within(await screen.findByRole('dialog', { name: 'Was this somebody else?' }))
    expect(confirm.getByText(/critical incident/)).toBeInTheDocument()
    expect(sent).toEqual([])
    await u.click(confirm.getByRole('button', { name: 'Yes, it was not us' }))
    await waitFor(() => expect(sent).toEqual(['ev-1']))
    await waitFor(() => expect(opened).toContain('st-0a0b0c0d-a1'))
  })

  it('a row that was already reported has no button and says so', async () => {
    box([item({ reported: true })])
    const { u, table } = await open()
    expect(table.getByText('You said: not us')).toBeInTheDocument()
    await u.click(table.getByRole('button', { name: /details of/ }))
    const d = within(await screen.findByRole('dialog', { name: 'What happened' }))
    expect(d.queryByRole('button', { name: 'This was not us' })).toBeNull()
  })

  it('an answer the box refuses is said in the confirm dialog', async () => {
    box([item()])
    server.use(http.post('*/logs/activity/:id/not-us', () => HttpResponse.json({ error: { code: 'already_reported', message: 'This was already marked as not you.' } }, { status: 409 })))
    const { u, table } = await open()
    await u.click(table.getByRole('button', { name: /details of/ }))
    await u.click(within(await screen.findByRole('dialog', { name: 'What happened' })).getByRole('button', { name: 'This was not us' }))
    const confirm = within(await screen.findByRole('dialog', { name: 'Was this somebody else?' }))
    await u.click(confirm.getByRole('button', { name: 'Yes, it was not us' }))
    expect(await confirm.findByRole('alert')).toHaveTextContent('already marked')
  })

  it('a viewer cannot say that it was not them', async () => {
    box([item()])
    const { u, table } = await open('/logs?view=activity', { role: 'viewer' })
    await u.click(table.getByRole('button', { name: /details of/ }))
    const d = within(await screen.findByRole('dialog', { name: 'What happened' }))
    expect(d.getByRole('button', { name: 'This was not us' })).toBeDisabled()
  })

  it('an empty diary says what will appear and what makes it appear', async () => {
    box([])
    renderApp('/logs?view=activity')
    expect(await screen.findByText('Nothing recorded in this time range')).toBeInTheDocument()
    expect(screen.getByText(/appear here once a device sends its logs/)).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Check log sources' })).toHaveAttribute('href', '/logs?tab=sources')
  })

  it('a later page asks for the rows past the first', async () => {
    const asked = box([item()], 120)
    await open('/logs?view=activity&activity.page=3')
    expect(asked[0]!.get('offset')).toBe('100')
  })

  it('remembered sign-ins are listed in a dialog and can be removed', async () => {
    box([item()])
    let known: KnownItem[] = [{ id: 'k-1', kind: 'signin', source_id: 'ls-1', source_name: 'FW-HQ', account: 'anna', address: '203.0.113.24', device: null, until: '2027-02-11T00:00:00Z', created_at: '2026-11-13T00:00:00Z', created_by: 'it@acme.example' }]
    const gone: string[] = []
    server.use(
      http.get('*/logs/known', () => HttpResponse.json({ items: known })),
      http.delete('*/logs/known/:id', ({ params }) => { gone.push(String(params.id)); known = []; return new HttpResponse(null, { status: 204 }) }),
    )
    const { u } = await open()
    await u.click(screen.getByRole('button', { name: 'Remembered answers' }))
    const d = within(await screen.findByRole('dialog', { name: 'Remembered answers' }))
    expect(await d.findByText('anna signs in from 203.0.113.24')).toBeInTheDocument()
    await expectNoA11yViolations()
    await u.click(d.getByRole('button', { name: 'Remove: anna signs in from 203.0.113.24' }))
    await waitFor(() => expect(gone).toEqual(['k-1']))
    expect(await d.findByText(/Nothing remembered yet/)).toBeInTheDocument()
  })

  it('what was said to be expected of the AI\'s findings is listed and removable with the sign-ins', async () => {
    const { u } = await open()
    await u.click(screen.getByRole('button', { name: 'Remembered answers' }))
    const d = within(await screen.findByRole('dialog', { name: 'Remembered answers' }))
    expect(await d.findByText('Expected for backup-svc: data leaving')).toBeInTheDocument()
    await u.click(d.getByRole('button', { name: 'Remove: Expected for backup-svc: data leaving' }))
    await waitFor(() => expect(d.queryByText('Expected for backup-svc: data leaving')).toBeNull())
  })

  it('the sample data has a week of a small office and the steps of the sample incidents, each with the line its step points to', async () => {
    seedAccessIncidents()
    const { table } = await open()
    expect(table.getAllByRole('button', { name: /details of/ }).length).toBeGreaterThan(20)
    expect(table.getAllByRole('link', { name: /^Part of an incident/ }).length).toBeGreaterThan(0)
    const refs = accessStories().flatMap((x) => x.steps).filter((x) => x.line && x.type !== 'scan').map((x) => x.line!)
    const got = await (await fetch(`/api/v1/logs/lines?refs=${refs.join(',')}`)).json() as { items: unknown[] }
    expect(got.items).toHaveLength(refs.length)
  })
})
