import { act, fireEvent, render, screen } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import '@/lib/i18n'
import { CodeBlock } from './CodeBlock'

describe('CodeBlock', () => {
  beforeEach(() => {
    vi.useFakeTimers()
    Object.defineProperty(navigator, 'clipboard', { configurable: true, value: { writeText: vi.fn(() => Promise.resolve()) } })
  })
  afterEach(() => vi.useRealTimers())

  it('says Copied for a moment, then Copy again', async () => {
    render(<CodeBlock code="logger -n 10.0.0.5 test" label="Command" />)
    await act(async () => { fireEvent.click(screen.getByRole('button', { name: 'Copy' })) })
    expect(navigator.clipboard.writeText).toHaveBeenCalledWith('logger -n 10.0.0.5 test')
    expect(screen.getByText('Copied')).toBeInTheDocument()
    act(() => { vi.advanceTimersByTime(1500) })
    expect(screen.queryByText('Copied')).toBeNull()
  })

  it('a block closed right after Copy leaves no timer behind', async () => {
    const error = vi.spyOn(console, 'error').mockImplementation(() => {})
    const { unmount } = render(<CodeBlock code="x" />)
    await act(async () => { fireEvent.click(screen.getByRole('button', { name: 'Copy' })) })
    unmount()
    expect(vi.getTimerCount()).toBe(0)
    error.mockRestore()
  })
})
