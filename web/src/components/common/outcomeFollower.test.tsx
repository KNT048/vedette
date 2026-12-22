// A change whose match was still running when the box answered: the shell reads its result on any page, reads the lists again when it is
// in, and says it, except on the device's own page, which says it itself.
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
import { QueryClient, QueryClientProvider, useQuery } from '@tanstack/react-query'
import { MemoryRouter } from 'react-router'
import { Toaster, toast } from 'sonner'
import { http, HttpResponse } from 'msw'
import { server } from '@/test/server'
import { outcome } from '@/test/outcome'
import { sessionStore } from '@/mocks/stores'
import { follow, FOLLOW_POLL } from '@/lib/outcomeFollow'
import { OutcomeFollower } from './OutcomeFollower'

let lists = 0
function List() {
  useQuery({ queryKey: ['findings', 'list'], queryFn: () => ++lists })
  return null
}
const show = (path: string) => render(
  <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
    <MemoryRouter initialEntries={[path]}><OutcomeFollower /><List /></MemoryRouter>
    <Toaster />
  </QueryClientProvider>,
)
const pending = (devices: string[]) => follow({ outcome: outcome({ state: 'pending', devices, follow: { after: 5, other_changes: false } }) })

describe('OutcomeFollower', () => {
  const fast = FOLLOW_POLL.fast
  beforeEach(() => { sessionStore.set({ userId: 'u-op' }); FOLLOW_POLL.fast = 20; lists = 0 })
  afterEach(() => { FOLLOW_POLL.fast = fast; toast.dismiss() })

  it('on another page: reads until it settled, then reads the lists again and says the result once', async () => {
    let reads = 0
    server.use(http.get('*/api/v1/findings/outcome', () => HttpResponse.json(++reads < 3 ? outcome({ state: 'pending' }) : outcome({ closed: ['CVE-2026-1'] }))))
    show('/findings')
    await waitFor(() => expect(lists).toBe(1))
    pending(['a-1'])
    expect(await screen.findByText(/^Your last change \(.+\): 1 finding closed \(CVE-2026-1\)\.$/)).toBeInTheDocument()
    await waitFor(() => expect(lists).toBe(2))
    await new Promise((r) => setTimeout(r, 100))
    expect([reads, lists]).toEqual([3, 2])
  })

  it('on the device\'s own page: the lists are read again, nothing is said twice', async () => {
    server.use(http.get('*/api/v1/findings/outcome', () => HttpResponse.json(outcome({ closed: ['CVE-2026-1'] }))))
    show('/devices/a-1')
    pending(['a-1'])
    await waitFor(() => expect(lists).toBe(2))
    expect(screen.queryByText(/Your last change/)).toBeNull()
  })

  it('a change of many devices is read a few at a time, to the last', async () => {
    const asked = new Set<string>()
    let running = 0
    let most = 0
    server.use(http.get('*/api/v1/findings/outcome', async ({ request }) => {
      most = Math.max(most, ++running)
      await new Promise((r) => setTimeout(r, 5))
      running--
      asked.add(new URL(request.url).searchParams.get('device')!)
      return HttpResponse.json(outcome())
    }))
    show('/findings')
    pending(Array.from({ length: 11 }, (_, i) => `a-${i}`))
    await waitFor(() => expect(asked.size).toBe(11))
    expect(most).toBeLessThanOrEqual(4)
    expect(screen.queryByText(/Your last change/)).toBeNull()
  })
})
