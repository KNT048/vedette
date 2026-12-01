// The findings lists answer from kept answers the box computes in the background: while it prepares them after a start the content
// area says so with the progress and asks again by itself; a kept answer a newer one is computed for (stale) is asked again too.
import type { ReactNode } from 'react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { act, render, renderHook, screen, waitFor } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { http, HttpResponse } from 'msw'
import '@/lib/i18n'
import { server } from '@/test/server'
import { sessionStore } from '@/mocks/stores'
import { QueryState } from '@/components/common/States'
import { useDeviceCards } from './api'

function wrapper({ children }: { children: ReactNode }) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  return <QueryClientProvider client={qc}>{children}</QueryClientProvider>
}
const preparing = (done: number, total: number) =>
  HttpResponse.json({ error: { code: 'findings_preparing', message: 'Vedette is preparing the findings.', done, total, retry_after: 2 } }, { status: 503 })

function Devices() {
  const q = useDeviceCards({}, { offset: 0, limit: 20 })
  return <QueryState query={q}>{(d) => <p>{d.findings} open findings</p>}</QueryState>
}

describe('kept findings lists', () => {
  // the page asks again after a few seconds: the clock is moved on, nothing waits for it
  beforeEach(() => { vi.useFakeTimers({ shouldAdvanceTime: true }) })
  afterEach(() => { vi.useRealTimers() })
  const later = (ms: number) => act(async () => { await vi.advanceTimersByTimeAsync(ms) })

  it('says the findings are being prepared, with the progress, then shows the list by itself', async () => {
    sessionStore.set({ userId: 'u-admin' })
    let calls = 0
    server.use(http.get('*/api/v1/findings/devices', () => (++calls === 1 ? preparing(2, 6) : HttpResponse.json({ items: [], total: 0, findings: 3 }))))
    render(<Devices />, { wrapper })
    expect(await screen.findByText('Preparing findings…')).toBeInTheDocument()
    expect(screen.getByText('2 of 6 lists ready')).toBeInTheDocument()
    expect(screen.getByRole('progressbar')).toHaveAttribute('aria-valuenow', '2')
    await later(2_000)
    expect(await screen.findByText('3 open findings')).toBeInTheDocument()
    expect(screen.queryByRole('alert')).toBeNull()
  })

  it('asks again while the answer is a kept one a newer is computed for', async () => {
    sessionStore.set({ userId: 'u-admin' })
    let calls = 0
    server.use(http.get('*/api/v1/findings/devices', () => (++calls === 1
      ? HttpResponse.json({ items: [], total: 0, findings: 1, stale: true })
      : HttpResponse.json({ items: [], total: 0, findings: 0 }))))
    const { result } = renderHook(() => useDeviceCards({}, { offset: 0, limit: 20 }), { wrapper })
    await waitFor(() => expect(result.current.data?.stale).toBe(true))
    await later(3_000)
    await waitFor(() => expect(result.current.data?.findings).toBe(0))
    expect(result.current.data?.stale).toBeUndefined()
  })
})
