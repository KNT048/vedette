import { useState } from 'react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { Segmented } from './segmented'
import { Tabs, TabsList, TabsTrigger } from './tabs'

const animate = vi.fn()
beforeEach(() => {
  animate.mockReset()
  Object.defineProperty(Element.prototype, 'animate', { configurable: true, value: animate })
  vi.stubGlobal('matchMedia', () => ({ matches: true, addEventListener() {}, removeEventListener() {} }))
})
afterEach(() => { delete document.documentElement.dataset.still; Reflect.deleteProperty(Element.prototype, 'animate'); vi.unstubAllGlobals() })

function Period() {
  const [v, setV] = useState('7')
  return <Segmented label="Period" value={v} onChange={setV} options={[{ value: '7', label: '7 days' }, { value: '30', label: '30 days' }]} />
}

describe('the mark of the chosen item slides', () => {
  it('a segment: its surface comes from the one chosen before; choosing it again moves nothing', async () => {
    const u = userEvent.setup()
    render(<Period />)
    expect(animate).not.toHaveBeenCalled() // nothing on load
    await u.click(screen.getByRole('button', { name: '30 days' }))
    await waitFor(() => expect(animate).toHaveBeenCalledTimes(1))
    expect(animate.mock.instances[0]).toBe(screen.getByRole('button', { name: '30 days' }))
    expect(animate.mock.calls[0]![1]).toMatchObject({ pseudoElement: '::before' })
    await u.click(screen.getByRole('button', { name: '30 days' }))
    expect(animate).toHaveBeenCalledTimes(1)
  })

  it('a tab whose value Radix keeps: its underline, and the caller still gets the row by its ref', async () => {
    const u = userEvent.setup()
    const row = vi.fn()
    render(<Tabs defaultValue="a"><TabsList ref={row}><TabsTrigger value="a">Open</TabsTrigger><TabsTrigger value="b">Handled</TabsTrigger></TabsList></Tabs>)
    expect(row).toHaveBeenCalledWith(screen.getByRole('tablist'))
    await u.click(screen.getByRole('tab', { name: 'Handled' }))
    await waitFor(() => expect(animate).toHaveBeenCalledTimes(1))
    expect(animate.mock.calls[0]![1]).toMatchObject({ pseudoElement: '::after' })
  })

  it('a browser driven by a program: the choice changes, nothing slides', async () => {
    document.documentElement.dataset.still = ''
    const u = userEvent.setup()
    render(<Period />)
    await u.click(screen.getByRole('button', { name: '30 days' }))
    expect(screen.getByRole('button', { name: '30 days' })).toHaveAttribute('aria-pressed', 'true')
    expect(animate).not.toHaveBeenCalled()
  })
})
