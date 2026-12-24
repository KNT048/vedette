// The open Incidents list reads itself again, but never while rows are selected, and a failed read keeps the rows.
import { act, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { http, HttpResponse } from 'msw'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { server } from '@/test/server'
import { renderApp } from '@/test/render'
import { LIVE_MS, STILL_MS } from '@/components/common/Fresh'

vi.setConfig({ testTimeout: 30_000 })
beforeEach(() => { vi.useFakeTimers({ shouldAdvanceTime: true }) })
afterEach(() => { server.events.removeAllListeners(); vi.useRealTimers() })

const wait = (ms: number) => act(async () => { await vi.advanceTimersByTimeAsync(ms) })

describe('incidents: the list stays true', () => {
  it('reads again every minute, holds while rows are selected, and keeps the rows when a read fails', async () => {
    let reads = 0
    server.events.on('request:start', ({ request }) => { if (new URL(request.url).pathname.endsWith('/notify/incidents')) reads++ })
    const u = userEvent.setup({ advanceTimers: vi.advanceTimersByTime })
    renderApp('/incidents')
    const table = await screen.findByRole('table', { name: 'Incidents' })
    expect(screen.getByText('Updated just now')).toBeInTheDocument()
    const before = reads
    await wait(LIVE_MS + 5_000)
    await vi.waitFor(() => expect(reads).toBe(before + 1))

    const box = within(table).getAllByRole('checkbox')[1]!
    await u.click(box)
    await wait(STILL_MS + LIVE_MS)
    expect(reads).toBe(before + 1)
    await u.click(box)

    server.use(http.get('*/notify/incidents', () => HttpResponse.json({ error: { code: 'internal', message: 'No.' } }, { status: 500 })))
    const rows = within(table).getAllByRole('row').length
    await wait(STILL_MS + 10_000)
    expect(await screen.findAllByText(/^Could not update\./)).not.toHaveLength(0)
    expect(within(table).getAllByRole('row')).toHaveLength(rows)
  })
})
