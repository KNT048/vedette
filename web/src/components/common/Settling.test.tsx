import { act, render, screen } from '@testing-library/react'
import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import { Settling } from './Settling'

beforeEach(() => { vi.useFakeTimers() })
afterEach(() => { vi.useRealTimers() })

const line = (c: HTMLElement) => c.querySelector('.settling-bar')

it('says the rows are old only once the wait is felt, and keeps the rows', () => {
  const { container, rerender } = render(<Settling busy>rows</Settling>)
  act(() => { vi.advanceTimersByTime(200) })
  expect(line(container)).toBeNull()
  act(() => { vi.advanceTimersByTime(100) })
  expect(line(container)).not.toBeNull()
  expect(screen.getByText('rows')).toBeInTheDocument()
  rerender(<Settling busy={false}>rows</Settling>)
  expect(line(container)).toBeNull()
})
