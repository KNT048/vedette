// A switch that saves at once never goes back without a word. What the box kept is judged once the reads after the save are over:
// the new state came back (the caller's `saved` sentence), the reads ended without it ("Not saved"), or no read showed it in time
// ("Saved; the box has not shown it yet"). A failed save goes back at once (its caller says why); a slow read is not a refusal.
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { act, fireEvent, render, screen } from '@testing-library/react'
import { QueryClient, QueryClientProvider, useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { toast } from 'sonner'
import { Switch } from './switch'

vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn(), info: vi.fn() } }))
const said = () => [
  ...vi.mocked(toast.success).mock.calls.map((c) => `ok: ${String(c[0])}`),
  ...vi.mocked(toast.error).mock.calls.map((c) => `error: ${String(c[0])}`),
  ...vi.mocked(toast.info).mock.calls.map((c) => `info: ${String(c[0])}`),
]

/** The box behind the switch: whether it keeps a change, fails the request, how long a read takes, whether the caller reads again. */
type Box = { on: boolean; keep: boolean; fail: boolean; readMs: number; reread: boolean; awaitRead: boolean }
let box: Box

function Alerts() {
  const qc = useQueryClient()
  const q = useQuery({ queryKey: ['alerts'], queryFn: () => new Promise<boolean>((r) => window.setTimeout(() => r(box.on), box.readMs)) })
  const m = useMutation({
    mutationFn: (v: boolean) => new Promise<void>((res, rej) => window.setTimeout(() => { if (box.fail) rej(new Error('x')); else { if (box.keep) box.on = v; res() } }, 300)),
    onSettled: () => { if (!box.reread) return; const read = qc.invalidateQueries({ queryKey: ['alerts'] }); return box.awaitRead ? read : undefined },
  })
  if (q.data === undefined) return null
  return <Switch aria-label="Alerts" checked={q.data} pending={m.isPending} failed={m.isError} onCheckedChange={(v) => m.mutate(v)} saved={(v) => (v ? 'Alerts are on.' : 'Alerts are off.')} />
}

const advance = async (ms: number) => { await act(async () => { await vi.advanceTimersByTimeAsync(ms) }) }
async function start(b: Partial<Box>) {
  box = { on: false, keep: true, fail: false, readMs: 100, reread: true, awaitRead: true, ...b }
  render(<QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false, staleTime: Infinity } } })}><Alerts /></QueryClientProvider>)
  await advance(box.readMs + 50)
  fireEvent.click(screen.getByRole('switch', { name: 'Alerts' }))
  await advance(1) // the request is seen running
}

describe('Switch', () => {
  beforeEach(() => { vi.useFakeTimers(); for (const f of [toast.success, toast.error, toast.info]) vi.mocked(f).mockClear() })

  it('announces a change only once a read shows the new state, however slow the read', async () => {
    await start({ readMs: 6000 })
    expect(screen.getByRole('switch')).toHaveAttribute('aria-checked', 'true')
    await advance(300 + 5000)
    expect(said()).toEqual([]) // the request returned and the read is still running: nothing is said yet, and not "Not saved"
    await advance(1100)
    expect(said()).toEqual(['ok: Alerts are on.'])
    expect(screen.getByRole('switch')).toHaveAttribute('aria-checked', 'true')
    vi.useRealTimers()
  })

  it('a change the box answered but did not keep goes back and says "Not saved" once the read is over', async () => {
    await start({ keep: false })
    await advance(300 + 100 + 1000)
    expect(screen.getByRole('switch')).toHaveAttribute('aria-checked', 'false')
    expect(said()).toEqual(['error: Not saved: the box still reports this switch off. Try again.'])
    vi.useRealTimers()
  })

  it('the same when the caller does not wait for its re-read', async () => {
    await start({ keep: false, awaitRead: false, readMs: 6000 })
    await advance(300 + 5000)
    expect(said()).toEqual([])
    await advance(1500)
    expect(said()).toEqual(['error: Not saved: the box still reports this switch off. Try again.'])
    vi.useRealTimers()
  })

  it('no read after the save: it says the box has not shown it yet, never "Not saved"', async () => {
    await start({ reread: false })
    await advance(300 + 8100)
    expect(said()).toEqual(['info: Saved; the box has not shown it yet. Reload the page in a minute to see it.'])
    vi.useRealTimers()
  })

  it('a failed save goes back at once and leaves the words to its caller', async () => {
    await start({ fail: true })
    await advance(400)
    expect(screen.getByRole('switch')).toHaveAttribute('aria-checked', 'false')
    await advance(9000)
    expect(said()).toEqual([])
    vi.useRealTimers()
  })

  it('a change the caller never sent (a confirmation cancelled) lets go quietly', async () => {
    render(<Switch aria-label="Alerts" checked={false} pending={false} onCheckedChange={() => {}} saved={() => 'Alerts are on.'} />)
    fireEvent.click(screen.getByRole('switch', { name: 'Alerts' }))
    await advance(9000)
    expect(screen.getByRole('switch')).toHaveAttribute('aria-checked', 'false')
    expect(said()).toEqual([])
    vi.useRealTimers()
  })
})
