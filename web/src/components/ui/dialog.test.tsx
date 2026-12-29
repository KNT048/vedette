import { useState } from 'react'
import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { describe, expect, it, vi } from 'vitest'
import { Link, RouterProvider, createMemoryRouter } from 'react-router'
import { Dialog, DialogClose, DialogContent, DialogFooter, useDialogDirty } from './dialog'
import { ApiError } from '@/lib/api'

describe('DialogContent title', () => {
  it('without a description the title is in the dialog once and the dialog has no description', () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {})
    render(<Dialog open><DialogContent title="Add a token"><p>Body</p></DialogContent></Dialog>)
    const dialog = screen.getByRole('dialog', { name: 'Add a token' })
    expect(dialog.textContent!.split('Add a token')).toHaveLength(2)
    expect(dialog).not.toHaveAttribute('aria-describedby')
    // Radix warns when a dialog has neither a description nor aria-describedby={undefined}
    expect(warn.mock.calls.flat().join(' ')).not.toMatch(/Description/)
    warn.mockRestore()
  })

  it('with a description the dialog is described by it and the title is still there once', () => {
    render(<Dialog open><DialogContent title="Add a token" description="A fake key that alerts when used."><p>Body</p></DialogContent></Dialog>)
    const dialog = screen.getByRole('dialog', { name: 'Add a token' })
    expect(dialog).toHaveAccessibleDescription('A fake key that alerts when used.')
    expect(dialog.textContent!.split('Add a token')).toHaveLength(2)
  })
})

describe('DialogContent focus', () => {
  it('a dialog that is always rendered and opened by state returns focus to the button that opened it', async () => {
    const user = userEvent.setup()
    const Box = () => {
      const [open, setOpen] = useState(false)
      return (
        <>
          <button type="button" onClick={() => setOpen(true)}>Stop now</button>
          <Dialog open={open} onOpenChange={setOpen}><DialogContent title="Stop this scan?"><button type="button">Cancel</button></DialogContent></Dialog>
        </>
      )
    }
    render(<Box />)
    const opener = screen.getByRole('button', { name: 'Stop now' })
    opener.focus()
    await user.keyboard('{Enter}')
    expect(await screen.findByRole('dialog', { name: 'Stop this scan?' })).toBeInTheDocument()
    await user.keyboard('{Escape}')
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull())
    expect(opener).toHaveFocus()
  })
})

describe('DialogFooter error', () => {
  const Box = ({ open, error }: { open: boolean; error: { error: unknown; submittedAt: number } }) => (
    <Dialog open={open}><DialogContent title="Remove channel"><DialogFooter error={error}><button type="button">Remove</button></DialogFooter></DialogContent></Dialog>
  )

  it('shows the failure of an action run while the dialog is open, above its buttons, as an alert', () => {
    const { rerender } = render(<Box open error={{ error: null, submittedAt: 0 }} />)
    expect(screen.queryByRole('alert')).toBeNull()
    rerender(<Box open error={{ error: new ApiError(409, 'in_use', 'The channel is used by 2 rules.'), submittedAt: Date.now() }} />)
    const alert = within(screen.getByRole('dialog')).getByRole('alert')
    expect(alert).toHaveTextContent('The channel is used by 2 rules.')
    expect(alert.nextElementSibling).toHaveTextContent('Remove')
  })

  it('an error left from an earlier opening does not come back; an error that is not the server\'s says so plainly', () => {
    vi.useFakeTimers({ now: 1_000 })
    const old = { error: new ApiError(500, 'x', 'Earlier failure.'), submittedAt: 1_000 }
    const { rerender } = render(<Box open={false} error={old} />)
    act(() => { vi.advanceTimersByTime(5_000) })
    rerender(<Box open error={old} />)
    expect(screen.queryByRole('alert')).toBeNull()
    rerender(<Box open error={{ error: new TypeError("Cannot read properties of undefined (reading 'id')"), submittedAt: Date.now() }} />)
    expect(screen.getByRole('alert')).toHaveTextContent('Something went wrong. Try again in a few minutes.')
    vi.useRealTimers()
  })

  it('a network error says the box did not answer, never the browser\'s words; a sentence the dialog wrote shows as it is', () => {
    const { rerender } = render(<Box open error={{ error: new TypeError('Failed to fetch'), submittedAt: Date.now() + 60_000 }} />)
    expect(screen.getByRole('alert')).toHaveTextContent('The box did not answer. Check the connection to it and try again.')
    expect(screen.getByRole('alert')).not.toHaveTextContent('Failed to fetch')
    rerender(<Box open error={{ error: 'Added 2 of 5, then it stopped.', submittedAt: Date.now() + 60_001 }} />)
    expect(screen.getByRole('alert')).toHaveTextContent('Added 2 of 5, then it stopped.')
  })

  it('with several actions, the latest failure shows', () => {
    const now = Date.now() + 60_000 // after the dialog opened, however slow the machine is
    render(<Dialog open><DialogContent title="Updates"><DialogFooter error={[{ error: new ApiError(409, 'a', 'First.'), submittedAt: now }, { error: new ApiError(409, 'b', 'Second.'), submittedAt: now + 5 }]} /></DialogContent></Dialog>)
    expect(screen.getByRole('alert')).toHaveTextContent('Second.')
  })
})

function Typing() {
  const [v, setV] = useState('')
  useDialogDirty(v !== '')
  return <input aria-label="Note" value={v} onChange={(e) => setV(e.target.value)} />
}
function Page() {
  const [open, setOpen] = useState(false)
  return (
    <>
      <button type="button" onClick={() => setOpen(true)}>New note</button>
      <Dialog open={open} onOpenChange={setOpen}>
        <DialogContent title="Draft">
          <Typing />
          <Link to="/other">Other page</Link>
          <button type="button" onClick={() => setOpen(false)}>Save</button>
          <DialogClose>Cancel</DialogClose>
        </DialogContent>
      </Dialog>
    </>
  )
}

it('a press on a message over an open dialog leaves the dialog open; a press elsewhere closes it', async () => {
  const user = userEvent.setup({ pointerEventsCheck: 0 })
  const Page = () => { const [open, setOpen] = useState(true); return <><div data-sonner-toaster><button type="button">Hide message</button></div><p>Page</p><Dialog open={open} onOpenChange={setOpen}><DialogContent title="Edit">x</DialogContent></Dialog></> }
  render(<Page />)
  await screen.findByRole('dialog')
  await new Promise((r) => setTimeout(r, 0)) // Radix listens for a press outside from the next task on
  await user.click(screen.getByText('Hide message'))
  expect(screen.getByRole('dialog')).toBeInTheDocument()
  await user.click(screen.getByText('Page'))
  await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument())
})

describe('unsaved typing', () => {
  async function opened() {
    const router = createMemoryRouter([{ path: '/before', element: <p>Before</p> }, { path: '/notes', element: <Page /> }, { path: '/other', element: <p>Other</p> }], { initialEntries: ['/before', '/notes'], initialIndex: 1 })
    const user = userEvent.setup()
    render(<RouterProvider router={router} />)
    await user.click(screen.getByRole('button', { name: 'New note' }))
    return { router, user }
  }
  const ask = () => screen.findByRole('alertdialog', { name: 'Discard what you typed?' })
  const reload = () => { const e = new Event('beforeunload', { cancelable: true }); window.dispatchEvent(e); return e.defaultPrevented }

  it('a press outside asks; a save closes without asking; reload is guarded only while typed', async () => {
    const { user } = await opened()
    expect(reload()).toBe(false)
    await user.type(screen.getByLabelText('Note'), 'a')
    expect(reload()).toBe(true)
    // the overlay is the dialog's previous sibling
    await user.click(screen.getByRole('dialog').previousElementSibling as HTMLElement)
    await user.click(within(await ask()).getByRole('button', { name: 'Keep editing' }))
    expect(screen.getByLabelText('Note')).toHaveValue('a')
    await user.click(screen.getByRole('button', { name: 'Save' }))
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument()
    expect(screen.queryByRole('alertdialog')).not.toBeInTheDocument()
    expect(reload()).toBe(false)
  })

  it('Back asks: Keep editing stays on the page with the text, Discard goes back', async () => {
    const { router, user } = await opened()
    await user.type(screen.getByLabelText('Note'), 'a')
    await act(() => router.navigate(-1))
    await user.click(within(await ask()).getByRole('button', { name: 'Keep editing' }))
    expect(router.state.location.pathname).toBe('/notes')
    expect(screen.getByLabelText('Note')).toHaveValue('a')
    await act(() => router.navigate(-1))
    await user.click(within(await ask()).getByRole('button', { name: 'Discard' }))
    expect(await screen.findByText('Before')).toBeInTheDocument()
  })

  it('a link inside the dialog asks, and Discard follows it; with nothing typed it just goes', async () => {
    const { router, user } = await opened()
    await user.type(screen.getByLabelText('Note'), 'a')
    await user.click(screen.getByRole('link', { name: 'Other page' }))
    await user.click(within(await ask()).getByRole('button', { name: 'Keep editing' }))
    expect(router.state.location.pathname).toBe('/notes')
    await user.click(screen.getByRole('link', { name: 'Other page' }))
    await user.click(within(await ask()).getByRole('button', { name: 'Discard' }))
    await waitFor(() => expect(router.state.location.pathname).toBe('/other'))
  })

  it('a form over a form: a link and Back ask once, and Keep editing keeps both', async () => {
    const Two = () => (
      <>
        <Dialog open><DialogContent title="Under"><Typing /></DialogContent></Dialog>
        <Dialog open><DialogContent title="Over" dirty><Link to="/other">Other page</Link></DialogContent></Dialog>
      </>
    )
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {})
    const router = createMemoryRouter([{ path: '/before', element: <p>Before</p> }, { path: '/notes', element: <Two /> }, { path: '/other', element: <p>Other</p> }], { initialEntries: ['/before', '/notes'], initialIndex: 1 })
    render(<RouterProvider router={router} />)
    fireEvent.change(screen.getByLabelText('Note'), { target: { value: 'a' } })
    fireEvent.click(screen.getByText('Other page'))
    expect(await screen.findAllByRole('alertdialog')).toHaveLength(1)
    fireEvent.click(screen.getByRole('button', { name: 'Keep editing' }))
    await waitFor(() => expect(screen.queryByRole('alertdialog')).not.toBeInTheDocument())
    await act(() => router.navigate(-1))
    expect(await screen.findAllByRole('alertdialog')).toHaveLength(1)
    fireEvent.click(screen.getByRole('button', { name: 'Keep editing' }))
    expect(router.state.location.pathname).toBe('/notes')
    expect(screen.getByLabelText('Note')).toHaveValue('a')
    warn.mockRestore()
  })

  it('a navigation the code makes is not stopped', async () => {
    const { router, user } = await opened()
    await user.type(screen.getByLabelText('Note'), 'a')
    await act(() => router.navigate('/other'))
    expect(router.state.location.pathname).toBe('/other')
    expect(screen.queryByRole('alertdialog')).not.toBeInTheDocument()
  })
})

describe('a form that says nothing about its typing', () => {
  const Box = ({ dirty }: { dirty?: boolean }) => {
    const [open, setOpen] = useState(true)
    return <Dialog open={open} onOpenChange={setOpen}><DialogContent title="Rename" dirty={dirty}><input aria-label="Name" defaultValue="old" /><input type="search" aria-label="Find" /></DialogContent></Dialog>
  }

  it('asks before Esc throws the typing away, not after it was put back, nor for a search', async () => {
    const user = userEvent.setup()
    render(<Box />)
    await user.type(screen.getByLabelText('Find'), 'abc')
    await user.type(screen.getByLabelText('Name'), 'er')
    await user.keyboard('{Escape}')
    await user.click(await screen.findByRole('button', { name: 'Keep editing' }))
    expect(screen.getByLabelText('Name')).toHaveValue('older')
    await user.type(screen.getByLabelText('Name'), '{Backspace}{Backspace}')
    await user.keyboard('{Escape}')
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull())
  })

  it('closes at once when the dialog says it keeps the text', async () => {
    const user = userEvent.setup()
    render(<Box dirty={false} />)
    await user.type(screen.getByLabelText('Name'), 'er')
    await user.keyboard('{Escape}')
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull())
  })

  it('typing in a dialog opened from it is that dialog\'s: once it is saved, closing the first asks nothing', async () => {
    const user = userEvent.setup()
    const Nested = () => {
      const [open, setOpen] = useState(true)
      const [inner, setInner] = useState(true)
      return (
        <Dialog open={open} onOpenChange={setOpen}><DialogContent title="Outer"><p>Body</p>
          <Dialog open={inner} onOpenChange={setInner}><DialogContent title="Inner"><input aria-label="Name" /><button type="button" onClick={() => setInner(false)}>Save</button></DialogContent></Dialog>
        </DialogContent></Dialog>
      )
    }
    render(<Nested />)
    await user.type(screen.getByLabelText('Name'), 'x')
    await user.click(screen.getByRole('button', { name: 'Save' }))
    const reload = new Event('beforeunload', { cancelable: true })
    window.dispatchEvent(reload)
    expect(reload.defaultPrevented).toBe(false)
    await user.keyboard('{Escape}')
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull())
  })
})
