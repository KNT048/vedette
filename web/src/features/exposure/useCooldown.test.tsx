import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { act, renderHook } from '@testing-library/react'
import { useCooldown } from './useCooldown'

// The clock is fake: the countdown is checked against the time it reads, not against how fast the machine runs.
describe('useCooldown', () => {
  beforeEach(() => { vi.useFakeTimers() })
  afterEach(() => { vi.useRealTimers() })

  // start(0) means "no pause": the button must be free at once, whatever the clock does between the reads inside start(). The clock here
  // moves on by one millisecond at every read, so a start() that read it twice would leave a pause of its own.
  it('a pause of zero seconds never leaves the button waiting', async () => {
    let t = Date.now()
    const now = vi.spyOn(Date, 'now').mockImplementation(() => ++t)
    const { result } = renderHook(() => useCooldown())
    act(() => { result.current.start(0) })
    expect(result.current.left).toBe(0)
    await act(async () => { await vi.advanceTimersByTimeAsync(1000) })
    expect(result.current.left).toBe(0)
    now.mockRestore()
  })

  it('a short pause counts down to free even when it ends before the first tick', async () => {
    const { result } = renderHook(() => useCooldown())
    act(() => { result.current.start(1) })
    expect(result.current.left).toBe(1)
    await act(async () => { await vi.advanceTimersByTimeAsync(900) })
    expect(result.current.left).toBe(1)
    await act(async () => { await vi.advanceTimersByTimeAsync(500) })
    expect(result.current.left).toBe(0)
  })
})
