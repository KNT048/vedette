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
import { LastChange } from '@/features/inventory/LastChange'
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

  it('a read that fails on the way (a restart, no network) is tried again until the result is in', async () => {
    let reads = 0
    server.use(http.get('*/api/v1/findings/outcome', () => {
      reads++
      if (reads === 1) return HttpResponse.json(outcome({ state: 'pending' }))
      if (reads === 2) return new HttpResponse(null, { status: 502 })
      if (reads === 3) return HttpResponse.error()
      return HttpResponse.json(outcome({ closed: ['CVE-2026-1'] }))
    }))
    show('/findings')
    pending(['a-1'])
    expect(await screen.findByText(/^Your last change .+ 1 finding closed/)).toBeInTheDocument()
    expect(screen.queryByText(/still matching/)).toBeNull()
  })

  it('a result is said once, also when the shell is drawn again, and never to another person', async () => {
    let reads = 0
    server.use(http.get('*/api/v1/findings/outcome', () => { reads++; return HttpResponse.json(outcome({ closed: ['CVE-2026-1'] })) }))
    const first = show('/findings')
    pending(['a-1'])
    await screen.findByText(/^Your last change/)
    first.unmount()
    toast.dismiss()
    const again = show('/findings')
    await waitFor(() => expect(lists).toBeGreaterThan(2))
    expect(reads).toBe(1)
    again.unmount()
    pending(['a-2']) // left waiting when the session ended
    sessionStore.set({ userId: 'u-view' })
    const before = lists
    show('/findings')
    await waitFor(() => expect(lists).toBeGreaterThan(before))
    await waitFor(() => expect(sessionStorage.getItem('vedette.outcome.follow')).toBe('[]'))
    expect(reads).toBe(1)
  })

  it('the device page says a result read elsewhere without reading it again', async () => {
    let reads = 0
    server.use(http.get('*/api/v1/findings/outcome', () => HttpResponse.json(++reads === 1 ? outcome({ closed: ['CVE-2026-1'] }) : outcome({ state: 'pending' }))))
    const list = show('/findings')
    pending(['a-1'])
    await screen.findByText(/^Your last change/)
    list.unmount()
    render(
      <QueryClientProvider client={new QueryClient()}><MemoryRouter><LastChange device={{ id: 'a-1', name: 'core-1' }} /></MemoryRouter></QueryClientProvider>,
    )
    expect(screen.getByTestId('last-change')).toHaveTextContent('1 finding closed (CVE-2026-1).')
    expect(screen.getByRole('button', { name: 'Dismiss the result of your last change' })).toBeInTheDocument()
    expect(reads).toBe(1)
  })
})
