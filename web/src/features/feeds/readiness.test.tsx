import { describe, expect, it } from 'vitest'
import { screen, within } from '@testing-library/react'
import { http, HttpResponse } from 'msw'
import { renderApp } from '@/test/render'
import { server } from '@/test/server'
import type { Readiness, ReadinessFeed } from './types'

// The first load can wait for twenty sources at once: the panel shows six, what is pulling or failed first, and folds the rest.
const T = { timeout: 5000 }
const feed = (i: number, state: ReadinessFeed['state'] = 'queued'): ReadinessFeed => ({ id: `f${i}`, name: `Source ${i}`, state, note: null, next_at: null })

function readiness(r: Partial<Readiness>) {
  server.use(http.get('*/api/v1/feeds/readiness', () => HttpResponse.json({ ready: false, ready_at: null, total: 12, settled: 2, waiting: [], background: [], recent: [], internet: null, ...r })))
}

describe('Data readiness panel', () => {
  it('shows six waiting sources, pulling and failed first, and folds the rest', async () => {
    readiness({ waiting: [...Array.from({ length: 8 }, (_, i) => feed(i)), feed(8, 'retry_wait'), feed(9, 'pulling')] })
    renderApp('/')
    const card = (await screen.findByRole('heading', { name: 'Preparing the vulnerability data' }, T)).closest('section')!
    const rows = within(card).getAllByRole('listitem').map((li) => li.textContent ?? '')
    expect(rows[0]).toContain('Source 9')
    expect(rows[1]).toContain('Source 8')
    expect(within(card).getByText('and 4 more')).toBeInTheDocument()
    expect(within(card).queryByText('Source 7')).not.toBeInTheDocument()
  })

  it('never folds a single row away', async () => {
    readiness({ waiting: Array.from({ length: 7 }, (_, i) => feed(i)) })
    renderApp('/')
    expect(await screen.findByText('Source 6', undefined, T)).toBeInTheDocument()
    expect(screen.queryByText(/and \d+ more/)).not.toBeInTheDocument()
  })

  it('Findings says the data is still loading instead of "No open findings"', async () => {
    const zero = { under_attack: 0, exploited: 0, public_exploit: 0, critical_edge: 0, update_recommended: 0 }
    server.use(http.get('*/api/v1/findings/overview', () => HttpResponse.json({ open: { findings: 0, by_status: zero }, devices: { total: 0, not_added: 0, by_status: { ...zero, possible: 0 }, affected: zero }, input: 0, possible: { possible: 0, proposals: 0, unchecked: 0, settled: 0 }, first: [], trend: [], trend_start: '2026-10-18', held: [], generated_at: '2026-11-16T00:00:00Z', incidents: { open: 0, urgent: 0 }, alerts: null })))
    readiness({ waiting: [feed(1)] })
    renderApp('/findings')
    expect(await screen.findByText('Data still loading', undefined, T)).toBeInTheDocument()
    expect(screen.queryByText('No open findings')).not.toBeInTheDocument()
  })
})

describe('a box that never loaded its feeds, asked to fetch every feed', () => {
  it('has loaded each feed that never loaded by the time the answer is back, so Fetch all ends the first load', async () => {
    const { api } = await import('@/lib/api')
    const { collection } = await import('@/mocks/db')
    const { sessionStore } = await import('@/mocks/stores')
    sessionStore.set({ userId: 'u-admin' })
    await api.get('/feeds/sources') // the feed table exists before the test edits it
    type Held = Record<string, { status: string; last_fetch: string | null; last_success: string | null; records: number | null; error: string | null }>
    collection<{ builtin: Held }>('feeds_config', () => ({ builtin: {} })).update((x) => ({ ...x, builtin: Object.fromEntries(Object.entries(x.builtin).map(([k, v]) => [k, { ...v, status: 'never', last_fetch: null, last_success: null, records: null, error: null }])) }))
    expect((await api.get<Readiness>('/feeds/readiness')).ready).toBe(false)
    await api.post('/feeds/fetch-all', {})
    expect((await api.get<Readiness>('/feeds/readiness')).ready).toBe(true)
  })
})
