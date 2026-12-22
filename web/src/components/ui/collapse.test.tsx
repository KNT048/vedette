import { useState } from 'react'
import { describe, expect, it } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { Collapse } from './collapse'

function Part({ start = false, keep = false }: { start?: boolean; keep?: boolean }) {
  const [open, setOpen] = useState(start)
  return <><button onClick={() => setOpen((o) => !o)}>Details</button><Collapse id="part" open={open} keep={keep}><a href="/x">Inside</a></Collapse></>
}
const part = () => document.getElementById('part')

describe('Collapse', () => {
  it('draws nothing while closed, opens on a press, and leaves the page once it has folded', async () => {
    const u = userEvent.setup()
    render(<Part />)
    expect(part()).toBeNull()
    await u.click(screen.getByRole('button', { name: 'Details' }))
    expect(screen.getByRole('link', { name: 'Inside' })).toBeInTheDocument()
    expect(part()).toHaveClass('starting:grid-rows-[0fr]')
    await u.click(screen.getByRole('button', { name: 'Details' }))
    expect(screen.queryByRole('link', { name: 'Inside' })).toBeNull() // hidden at once, while it still folds
    await waitFor(() => expect(part()).toBeNull())
  })

  it('open when the page arrives: simply there, nothing moves until a press', () => {
    render(<Part start />)
    expect(part()!.className).not.toMatch(/transition|starting/)
  })

  it('keep: the closed content stays in the page, hidden', async () => {
    const u = userEvent.setup()
    render(<Part start keep />)
    await u.click(screen.getByRole('button', { name: 'Details' }))
    await new Promise((r) => { requestAnimationFrame(() => r(null)) })
    expect(part()).toHaveAttribute('hidden')
    expect(screen.queryByRole('link', { name: 'Inside' })).toBeNull()
  })
})
