// A switch that saves at once never goes back without a word: the change the server confirms is announced then, a change the
// server answered without keeping says "Not saved", and a failed save goes back at once (its caller says why).
import { useState } from 'react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { act, fireEvent, render, screen } from '@testing-library/react'
import { toast } from 'sonner'
import { Switch } from './switch'

vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn() } }))
const said = () => [...vi.mocked(toast.success).mock.calls.map((c) => `ok: ${String(c[0])}`), ...vi.mocked(toast.error).mock.calls.map((c) => `error: ${String(c[0])}`)]

/** A switch saved by a fake request: `keep` whether the server takes the new value, `fail` whether the request fails. */
function Saved({ keep, fail = false }: { keep: boolean; fail?: boolean }) {
  const [on, setOn] = useState(false)
  const [pending, setPending] = useState(false)
  const [failed, setFailed] = useState(false)
  const change = (v: boolean) => {
    setPending(true); setFailed(false)
    window.setTimeout(() => {
      setPending(false)
      if (fail) { setFailed(true); return }
      if (keep) window.setTimeout(() => setOn(v), 500) // the read after the save brings the new value
    }, 300)
  }
  return <><Switch aria-label="Alerts" checked={on} pending={pending} failed={failed} onCheckedChange={change} saved={(v) => (v ? 'Alerts are on.' : 'Alerts are off.')} /></>
}

const advance = async (ms: number) => { await act(async () => { await vi.advanceTimersByTimeAsync(ms) }) }

describe('Switch', () => {
  beforeEach(() => { vi.mocked(toast.success).mockClear(); vi.mocked(toast.error).mockClear() })
  it('announces a change only once the server reports the new state', async () => {
    vi.useFakeTimers()
    render(<Saved keep />)
    fireEvent.click(screen.getByRole('switch', { name: 'Alerts' }))
    expect(screen.getByRole('switch')).toHaveAttribute('aria-checked', 'true')
    await advance(300)
    expect(said()).toEqual([]) // the request returned; the new state has not come back yet
    await advance(600)
    expect(said()).toEqual(['ok: Alerts are on.'])
    expect(screen.getByRole('switch')).toHaveAttribute('aria-checked', 'true')
    vi.useRealTimers()
  })

  it('a change the server answered but did not keep goes back and says "Not saved", with no success said', async () => {
    vi.useFakeTimers()
    render(<Saved keep={false} />)
    fireEvent.click(screen.getByRole('switch', { name: 'Alerts' }))
    await advance(300)
    expect(screen.getByRole('switch')).toHaveAttribute('aria-checked', 'true') // still waiting for the state to come back
    await advance(4100)
    expect(screen.getByRole('switch')).toHaveAttribute('aria-checked', 'false')
    expect(said()).toEqual(['error: Not saved: the box still reports this switch off. Try again.'])
    vi.useRealTimers()
  })

  it('a failed save goes back at once and leaves the words to its caller', async () => {
    vi.useFakeTimers()
    render(<Saved keep fail />)
    fireEvent.click(screen.getByRole('switch', { name: 'Alerts' }))
    await advance(300)
    expect(screen.getByRole('switch')).toHaveAttribute('aria-checked', 'false')
    await advance(5000)
    expect(said()).toEqual([])
    vi.useRealTimers()
  })

  it('a change the caller never sent (a confirmation cancelled) lets go quietly', async () => {
    vi.useFakeTimers()
    render(<Switch aria-label="Alerts" checked={false} pending={false} onCheckedChange={() => {}} saved={() => 'Alerts are on.'} />)
    fireEvent.click(screen.getByRole('switch', { name: 'Alerts' }))
    await advance(5000)
    expect(screen.getByRole('switch')).toHaveAttribute('aria-checked', 'false')
    expect(said()).toEqual([])
    vi.useRealTimers()
  })
})
