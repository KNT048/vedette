// Home reads the severity bands, the fix counts and the exploited evidence from the findings overview: no list of fixes or
// devices is paged in the browser, and a missing field is "not yet", never a zero.
import { describe, expect, it } from 'vitest'
import { screen, waitFor, within } from '@testing-library/react'
import { getResponse, http, HttpResponse } from 'msw'
import { renderApp } from '@/test/render'
import { server } from '@/test/server'
import { handlers } from '@/mocks/handlers'
import { api } from '@/lib/api'
import { sessionStore } from '@/mocks/stores'
import type { FixCards, Overview } from '@/features/findings/types'

describe('home reads the overview fields', () => {
  it('shows severity, fixes and signals from the overview without asking for the fix or device lists', async () => {
    const asked: string[] = []
    const listener = ({ request }: { request: Request }) => asked.push(new URL(request.url).pathname)
    server.events.on('request:start', listener)
    try {
      renderApp('/')
      const posture = await screen.findByRole('region', { name: 'Your posture' })
      await within(posture).findByRole('img', { name: /^Open findings by severity: \d+ Critical/ })
      await screen.findByText('Exploit signals')
    } finally {
      server.events.removeListener('request:start', listener)
    }
    expect(asked).toContain('/api/v1/findings/overview')
    expect(asked).not.toContain('/api/v1/findings/fixes')
    expect(asked).not.toContain('/api/v1/findings/devices')
  })

  it('the sample overview is consistent with its lists: bands add up to the open findings, fixes equal the cards', async () => {
    sessionStore.set({ userId: 'u-admin' })
    const [o, fixes] = await Promise.all([api.get<Overview>('/findings/overview'), api.get<FixCards>('/findings/fixes?limit=100')])
    const bands = o.open.by_severity!
    expect(Object.values(bands).reduce((a, n) => a + n, 0)).toBe(o.open.findings)
    expect(o.fixes!.total).toBe(fixes.total)
    expect(o.fixes!.exploited).toBe(fixes.items.filter((c) => c.status === 'under_attack' || c.status === 'exploited').length)
    expect(o.exploited!.findings).toBe(o.open.by_status.under_attack + o.open.by_status.exploited)
  })

  it('shows the fix counts of the overview and says "not yet" for severity when the box has not counted them', async () => {
    server.use(http.get('*/api/v1/findings/overview', async ({ request }) => {
      const kept = await getResponse(handlers, request.clone()).then((r) => r!.json() as Promise<Overview>)
      const { by_severity: _s, ...open } = kept.open
      return HttpResponse.json({ ...kept, open, fixes: { total: 1234, exploited: 56 }, exploited: undefined })
    }))
    renderApp('/')
    const posture = await screen.findByRole('region', { name: 'Your posture' })
    await waitFor(() => expect(posture.textContent).toMatch(/Cleared by 1,234 fixes, 56 for/))
    expect(within(posture).queryByRole('img', { name: /by severity/ })).toBeNull()
    expect(screen.queryByText('Exploit signals')).toBeNull()
  })
})
