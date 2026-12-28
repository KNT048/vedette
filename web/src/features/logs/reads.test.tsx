// What Vedette reads from each source, and checking that it works.
import { screen, within, act } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { http, HttpResponse } from 'msw'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { renderApp, expectNoA11yViolations } from '@/test/render'
import { server } from '@/test/server'
import { sources as sourcesStore } from './mocks'
import type { ActivityItem, SourceCoverage } from './types'

vi.setConfig({ testTimeout: 30_000 })
afterEach(() => { vi.useRealTimers() })

const COVERAGE: SourceCoverage = { reads: 'changes', signin_at: '2026-11-13T10:00:00Z', refused_at: null, change_at: null, events_24h: 41, over_24h: 7, learned: 'none' }

/** The box lists three sources, the first with the given coverage. */
function stubSources(first: Partial<SourceCoverage> = {}, reads: SourceCoverage['reads'][] = ['changes', 'signins', 'none']) {
  server.use(http.get('*/logs/sources', () => HttpResponse.json({
    box: { ip: '192.168.10.5', hostname: 'box', lan: null, iface: 'eth0', tls: null }, mirror: null, logs_bytes: 0, disk_free_bytes: 0, shared_bytes: 0, auto_bytes: 0, max_bytes: null, logs_used_bytes: 0, disk_total_bytes: 0, disk_floor_bytes: 0, oldest_line_at: null, space_cut: null, paused: null,
    sources: sourcesStore.get().slice(0, 3).map((s, i) => ({ ...s, asset_id: null, asset_name: null, asset_via: null, asset_matches: [], state: 'receiving', kept_bytes: 0, oldest_line_at: null, coverage: { ...COVERAGE, over_24h: 0, ...(i === 0 ? first : {}), reads: (i === 0 ? first.reads : undefined) ?? reads[i]! } })),
  })))
}

async function open(coverage: Partial<SourceCoverage> = {}) {
  stubSources(coverage)
  const u = userEvent.setup({ advanceTimers: (ms) => vi.advanceTimersByTime(ms) })
  renderApp('/logs?tab=sources')
  await u.click(await screen.findByRole('button', { name: /details for FW-HQ$/ }))
  return { u, d: within(await screen.findByRole('dialog', { name: 'What Vedette reads: FW-HQ' })) }
}

const row = (over: Partial<ActivityItem>): ActivityItem => ({
  id: 'ev-9', at: '2026-11-13T10:00:00Z', first_at: '2026-11-13T10:00:00Z', type: 'signin', ok: false, text: 'Somebody tried to sign in as anna from 192.168.10.105 and was refused.', detail: null,
  account: 'anna', address: '192.168.10.105', device: null, source_id: 'ls-1', source_name: 'FW-HQ', count: 1, line: null, story: null, weighty: false, reported: false, ...over,
})

describe('logs: what is read from a source', () => {
  it('one line per source says it in plain words', async () => {
    stubSources()
    renderApp('/logs?tab=sources')
    for (const words of ['Reads sign-ins and changes', 'Reads sign-ins only', 'Reads no sign-ins yet']) expect(await screen.findByText(words)).toBeInTheDocument()
  })

  it('the details say when each was last seen, what could not be read and what was too many', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    const { d } = await open({ over_24h: 7 })
    const value = (label: string) => d.getByText(label).nextElementSibling
    expect(screen.queryByText('Lines it could not read')).not.toBeInTheDocument()
    expect(value('Too many to keep one by one')).toHaveTextContent('7')
    expect(value('Read as activity')).toHaveTextContent('41')
    expect(value('Refused sign-in')).toHaveTextContent('Not seen yet')
    await expectNoA11yViolations()
  })

  async function startTest(rows: () => ActivityItem[]) {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    server.use(http.get('*/logs/activity', () => { const l = rows(); return HttpResponse.json({ items: l, total: l.length }) }))
    const { u, d } = await open()
    await u.click(d.getByRole('button', { name: 'Test it' }))
    expect(await d.findByText('Now try to sign in to FW-HQ with a wrong password.')).toBeInTheDocument()
    return d
  }

  it('Test it says what arrived once a refused sign-in comes in', async () => {
    let rows: ActivityItem[] = [row({ id: 'old', text: 'An older refused sign-in.' })]
    const d = await startTest(() => rows)
    rows = [row({}), ...rows]
    await act(() => vi.advanceTimersByTimeAsync(6000))
    expect(await d.findByText('It works. Vedette read:')).toBeInTheDocument()
    expect(d.getByText(/tried to sign in as anna/)).toBeInTheDocument()
    expect(d.queryByText('An older refused sign-in.')).toBeNull()
  })

  it('a row that only took more lines counts as arrived', async () => {
    let rows = [row({ id: 'ev-9', count: 2 })]
    const d = await startTest(() => rows)
    rows = [row({ id: 'ev-9', count: 3, at: '2026-11-13T10:01:00Z' })]
    await act(() => vi.advanceTimersByTimeAsync(6000))
    expect(await d.findByText('It works. Vedette read:')).toBeInTheDocument()
  })

  it('after two minutes with nothing it says what to check, and can be tried again', async () => {
    let asked = 0
    const d = await startTest(() => { asked++; return [] })
    await act(() => vi.advanceTimersByTimeAsync(121_000))
    expect(await d.findByText(/Nothing arrived from FW-HQ/)).toBeInTheDocument()
    const stopped = asked
    await act(() => vi.advanceTimersByTimeAsync(20_000))
    expect(asked).toBe(stopped)
    expect(d.getByRole('button', { name: 'Test again' })).toBeEnabled()
  })

  it('after two minutes with another kind of event it shows that one', async () => {
    let rows: ActivityItem[] = []
    const d = await startTest(() => rows)
    rows = [row({ id: 'n', ok: true, text: 'anna signed in.' })]
    await act(() => vi.advanceTimersByTimeAsync(121_000))
    expect(await d.findByText('No refused sign-in arrived, but this did:')).toBeInTheDocument()
    expect(d.getByText('anna signed in.')).toBeInTheDocument()
  })

  it('a source nothing is read from offers no test and says so', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    const { d } = await open({ reads: 'none' })
    expect(d.getByText(/cannot read sign-ins or changes from this kind of device yet/)).toBeInTheDocument()
    expect(d.queryByRole('button', { name: 'Test it' })).toBeNull()
  })
})
