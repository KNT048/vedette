// "Your last change (09:21): …" on the device page: a change whose match was still running when the box answered is read again
// (GET /findings/outcome with its since and follow.after) until it settled, then says what came of it until dismissed.
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { MemoryRouter } from 'react-router'
import { http, HttpResponse } from 'msw'
import { server } from '@/test/server'
import { outcome } from '@/test/outcome'
import { sessionStore } from '@/mocks/stores'
import { follow, FOLLOW_POLL } from '@/lib/outcomeFollow'
import { OutcomeFollower } from '@/components/common/OutcomeFollower'
import { LastChange } from './LastChange'

const device = { id: 'a-1', name: 'core-1' }
const show = () => render(
  <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
    <MemoryRouter initialEntries={['/devices/a-1']}><OutcomeFollower /><LastChange device={device} /></MemoryRouter>
  </QueryClientProvider>,
)

describe('Your last change', () => {
  const fast = FOLLOW_POLL.fast
  beforeEach(() => { sessionStore.set({ userId: 'u-op' }); FOLLOW_POLL.fast = 20 })
  afterEach(() => { FOLLOW_POLL.fast = fast })

  it('nothing when no change of the device is waiting', () => {
    show()
    expect(screen.queryByTestId('last-change')).toBeNull()
  })

  it('reads the result until it settled, says it, and goes on Dismiss', async () => {
    const asked: string[] = []
    let reads = 0
    server.use(http.get('*/api/v1/findings/outcome', ({ request }) => {
      asked.push(new URL(request.url).search)
      reads++
      return HttpResponse.json(reads < 3 ? outcome({ state: 'pending', closed: ['CVE-2026-1'] }) : outcome({ closed: ['CVE-2026-1', 'CVE-2026-2'] }))
    }))
    follow({ ok: true, outcome: outcome({ state: 'pending', follow: { after: 42, other_changes: false } }) })
    show()
    const line = await screen.findByTestId('last-change')
    expect(line).toHaveTextContent(/^Your last change \(.+\)/)
    await waitFor(() => expect(line).toHaveTextContent('Vedette is still matching this device with the change. So far: 1 finding closed (CVE-2026-1).'))
    expect(screen.queryByRole('button', { name: 'Dismiss the result of your last change' })).toBeNull()
    await waitFor(() => expect(line).toHaveTextContent(/\)2 findings closed \(CVE-2026-1, CVE-2026-2\)\.Dismiss$/))
    expect(screen.getByRole('link', { name: 'CVE-2026-2' })).toHaveAttribute('href', '/cve/CVE-2026-2')
    expect(asked[0]).toBe('?device=a-1&since=2026-12-10T09%3A21%3A00.000Z&after=42')
    const n = reads
    await new Promise((r) => setTimeout(r, 100))
    expect(reads).toBe(n) // settled: no more reads
    await userEvent.click(screen.getByRole('button', { name: 'Dismiss the result of your last change' }))
    await waitFor(() => expect(screen.queryByTestId('last-change')).toBeNull())
  })

  it('an answer that already counted other changes says so to the later read', async () => {
    const asked: string[] = []
    server.use(http.get('*/api/v1/findings/outcome', ({ request }) => {
      asked.push(new URL(request.url).search)
      return HttpResponse.json(outcome({ closed: ['CVE-2026-1'], other_changes: true }))
    }))
    follow({ outcome: outcome({ state: 'pending', other_changes: true, follow: { after: 5, other_changes: true } }) })
    show()
    await waitFor(() => expect(screen.getByTestId('last-change')).toHaveTextContent('1 finding closed (CVE-2026-1).'))
    expect(asked[0]).toBe('?device=a-1&since=2026-12-10T09%3A21%3A00.000Z&after=5&others=true')
  })

  it('a read that fails says why, and can be dismissed', async () => {
    server.use(http.get('*/api/v1/findings/outcome', () => HttpResponse.json({ error: { code: 'not_found', message: 'No such device.' } }, { status: 404 })))
    follow({ outcome: outcome({ state: 'pending', follow: { after: 0, other_changes: false } }) })
    show()
    expect(await screen.findByText('No such device.')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Dismiss the result of your last change' })).toBeInTheDocument()
  })
})
