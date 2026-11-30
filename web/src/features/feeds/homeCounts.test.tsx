// Home and the Findings screen are two views of one status model: the open count Home shows is the one the Findings screen
// shows, and it equals the sum over By device and over By fix. Reruns on the sample box like any test.
import { describe, expect, it, vi } from 'vitest'
import { cleanup, screen, waitFor, within } from '@testing-library/react'
import { getResponse, http, HttpResponse } from 'msw'
import { renderApp } from '@/test/render'
import { server } from '@/test/server'
import { handlers } from '@/mocks/handlers'
import { api } from '@/lib/api'
import type { DeviceCards, FixCards, Overview } from '@/features/findings/types'

describe('home counts agree with the findings screen', () => {
  it('open on Home = open on Findings = sum by device = sum by fix', async () => {
    renderApp('/')
    const strip = await screen.findByRole('list', { name: 'Today at a glance' })
    const home = Number(within(within(strip).getAllByRole('listitem')[0]!).getAllByRole('link')[0]!.textContent!.match(/^\d+/)![0])
    cleanup()
    renderApp('/findings')
    const heading = await waitFor(() => within(screen.getByRole('heading', { level: 1, name: 'Findings' }).closest('header')!).getByText(/^\d+ open findings?$/))
    const findings = Number(heading.textContent!.match(/^\d+/)![0])
    const [overview, devices, fixes] = await Promise.all([
      api.get<Overview>('/findings/overview'), api.get<DeviceCards>('/findings/devices?limit=1'), api.get<FixCards>('/findings/fixes?limit=1'),
    ])
    expect(home).toBe(findings)
    expect([overview.open.findings, devices.findings, fixes.findings]).toEqual([findings, findings, findings])
  })
})

describe('home while the box counts newer findings', () => {
  it('shows the kept counts at once with their time, drops the line once the new counts arrive, then stops asking', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    try {
      let calls = 0
      server.use(http.get('*/api/v1/findings/overview', async ({ request }) => {
        calls++
        const kept = await getResponse(handlers, request.clone()).then((r) => r!.json() as Promise<Overview>) // the sample box's answer
        return HttpResponse.json({ ...kept, stale: calls === 1, generated_at: calls === 1 ? '2026-11-30T03:00:00.000Z' : kept.generated_at })
      }))
      renderApp('/')
      expect(await screen.findByText(/^Counts from .+; newer counts are on the way$/)).toBeInTheDocument()
      expect(screen.getByRole('list', { name: 'Today at a glance' })).toBeInTheDocument() // the counts show meanwhile
      await vi.advanceTimersByTimeAsync(3_000)
      await waitFor(() => expect(screen.queryByText(/newer counts are on the way/)).toBeNull())
      const asked = calls
      await vi.advanceTimersByTimeAsync(30_000) // fresh: no more asking every few seconds
      expect(calls).toBe(asked)
    } finally {
      vi.useRealTimers()
    }
  })

  it('stops asking once the box answers with an error after a stale answer', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    try {
      let calls = 0
      server.use(http.get('*/api/v1/findings/overview', async ({ request }) => {
        calls++
        if (calls > 1) return HttpResponse.json({ code: 'internal', message: 'Counting the overview failed.' }, { status: 500 })
        const kept = await getResponse(handlers, request.clone()).then((r) => r!.json() as Promise<Overview>)
        return HttpResponse.json({ ...kept, stale: true })
      }))
      renderApp('/')
      expect(await screen.findByText(/newer counts are on the way$/)).toBeInTheDocument()
      await vi.advanceTimersByTimeAsync(3_000)
      await waitFor(() => expect(calls).toBeGreaterThanOrEqual(2))
      const asked = calls
      await vi.advanceTimersByTimeAsync(30_000)
      expect(calls - asked).toBeLessThanOrEqual(1) // the nav's minute poll is off too once the read failed
    } finally {
      vi.useRealTimers()
    }
  })
})
