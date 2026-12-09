// An engine card says when the box runs it next when the box names a time, and "Only when you start it" only when it names none.
import { describe, expect, it } from 'vitest'
import { screen, within } from '@testing-library/react'
import { getResponse, http, HttpResponse } from 'msw'
import { renderApp } from '@/test/render'
import { server } from '@/test/server'
import { handlers } from '@/mocks/handlers'
import { fmtDateTime } from '@/lib/format'
import type { Scanning } from './types'

describe('engine cards: next run', () => {
  it('shows the next run of ZAP and the on-demand line for OpenVAS', async () => {
    const next = new Date(Date.now() + 2 * 86_400_000).toISOString()
    server.use(http.get('*/api/v1/scanning', async ({ request }) => {
      const kept = await getResponse(handlers, request.clone()).then((r) => r!.json() as Promise<Scanning>)
      return HttpResponse.json({ ...kept, engines: kept.engines.map((e) => (e.id === 'zap' ? { ...e, enabled: true, next_run_at: next } : e.id === 'openvas' ? { ...e, enabled: true, next_run_at: null } : e)) })
    }))
    renderApp('/scans?tab=engines')
    const zap = await screen.findByRole('listitem', { name: /Web checks \(ZAP baseline\)/ }, { timeout: 4000 })
    expect(within(zap).getByText(fmtDateTime(next))).toBeInTheDocument()
    expect(within(zap).queryByText('Only when you start it')).toBeNull()
    const openvas = await screen.findByRole('listitem', { name: /OpenVAS deep scan/ })
    expect(within(openvas).getByText('Only when you start it')).toBeInTheDocument()
  })
})
