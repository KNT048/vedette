import { act, fireEvent, render, screen } from '@testing-library/react'
import { QueryClientProvider, useQuery } from '@tanstack/react-query'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import '@/lib/i18n'
import { makeQueryClient } from '@/app/App'
import { Fresh, keepRows, LIVE_MS, SPIN_MS, STILL_MS, useLiveRead } from './Fresh'

beforeEach(() => { vi.useFakeTimers() })
afterEach(() => { vi.useRealTimers(); vi.restoreAllMocks() })

const wait = (ms: number) => act(async () => { await vi.advanceTimersByTimeAsync(ms) })
/** One check interval past the age at which a list is read again. */
const DUE = LIVE_MS + 5_000

function List({ read, busy = false }: { read: () => Promise<string>; busy?: boolean }) {
  const q = useQuery({ queryKey: ['live'], queryFn: read })
  const live = useLiveRead(q, ['live'], busy)
  return (
    <>
      <Fresh at={q.dataUpdatedAt} failed={q.isError} onRefresh={() => q.refetch()} />
      <div ref={live}>
        <p>toolbar</p>
        <table><tbody><tr><td><button type="button">{keepRows(q).data}</button></td></tr></tbody></table>
      </div>
    </>
  )
}

async function mount(read: () => Promise<string>, busy = false) {
  const client = makeQueryClient()
  const ui = (b: boolean) => <QueryClientProvider client={client}><List read={read} busy={b} /></QueryClientProvider>
  const view = render(ui(busy))
  await wait(0)
  return { setBusy: (b: boolean) => view.rerender(ui(b)) }
}
/** Each read answers "row 1", "row 2", … */
const counting = () => { let n = 0; return vi.fn(() => Promise.resolve(`row ${++n}`)) }
const row = () => screen.getByRole('button', { name: /^row/ })

describe('a list that reads itself again', () => {
  it('reads about every minute while the tab is visible, and not in a hidden tab', async () => {
    const read = counting()
    await mount(read)
    await wait(LIVE_MS - 5_000)
    expect(read).toHaveBeenCalledTimes(1)
    await wait(10_000)
    expect(row()).toHaveTextContent('row 2')
    const hidden = vi.spyOn(document, 'visibilityState', 'get').mockReturnValue('hidden')
    await wait(3 * LIVE_MS)
    expect(read).toHaveBeenCalledTimes(2)
    // back in view: read at once, not at the next minute
    hidden.mockReturnValue('visible')
    act(() => { document.dispatchEvent(new Event('visibilitychange')) })
    await wait(0)
    expect(row()).toHaveTextContent('row 3')
  })

  it('holds while rows are selected', async () => {
    const read = counting()
    const view = await mount(read, true)
    await wait(3 * LIVE_MS)
    expect(read).toHaveBeenCalledTimes(1)
    view.setBusy(false)
    await wait(5_000)
    expect(read).toHaveBeenCalledTimes(2)
  })

  it('holds while a dialog or a menu is open', async () => {
    const read = counting()
    await mount(read)
    const open = document.body.appendChild(document.createElement('div'))
    open.setAttribute('role', 'menu')
    await wait(3 * LIVE_MS)
    expect(read).toHaveBeenCalledTimes(1)
    open.remove()
    await wait(5_000)
    expect(read).toHaveBeenCalledTimes(2)
  })

  it('holds under a pointer on the rows, until it leaves or has rested a while; the toolbar does not hold it', async () => {
    const read = counting()
    await mount(read)
    await wait(LIVE_MS - 5_000)
    fireEvent.pointerMove(row())
    await wait(30_000)
    expect(read).toHaveBeenCalledTimes(1)
    fireEvent.pointerLeave(row().closest('table')!.parentElement!)
    await wait(5_000)
    expect(read).toHaveBeenCalledTimes(2)
    fireEvent.pointerMove(screen.getByText('toolbar'))
    await wait(DUE)
    expect(read).toHaveBeenCalledTimes(3)
    fireEvent.pointerMove(row())
    await wait(STILL_MS - 5_000)
    expect(read).toHaveBeenCalledTimes(3)
    await wait(10_000)
    expect(read).toHaveBeenCalledTimes(4)
  })

  it('holds while the keyboard is on the rows, and lets go when focus leaves them', async () => {
    const read = counting()
    await mount(read)
    fireEvent.keyUp(row(), { key: 'Tab' })
    await wait(DUE)
    expect(read).toHaveBeenCalledTimes(1)
    fireEvent.focusOut(row(), { relatedTarget: document.body })
    await wait(5_000)
    expect(read).toHaveBeenCalledTimes(2)
  })

  it('holds while text of a row is selected', async () => {
    const read = counting()
    await mount(read)
    const picked = vi.spyOn(window, 'getSelection').mockReturnValue({ toString: () => 'row', anchorNode: row().firstChild } as unknown as Selection)
    await wait(3 * LIVE_MS)
    expect(read).toHaveBeenCalledTimes(1)
    picked.mockRestore()
    await wait(5_000)
    expect(read).toHaveBeenCalledTimes(2)
  })

  it('drops a read already on its way when the person reaches the rows', async () => {
    let n = 0
    let answer: (v: string) => void = () => {}
    const read = vi.fn(() => (++n === 1 ? Promise.resolve('row 1') : new Promise<string>((done) => { answer = done })))
    await mount(read)
    await wait(DUE)
    expect(read).toHaveBeenCalledTimes(2)
    fireEvent.pointerDown(row())
    await act(async () => { answer('row 2') })
    await wait(0)
    expect(row()).toHaveTextContent('row 1')
  })

  it('keeps the rows when a read fails and says so quietly; the next good one clears it', async () => {
    let fail = false
    const read = vi.fn(() => (fail ? Promise.reject(new Error('no')) : Promise.resolve('row 1')))
    await mount(read)
    fail = true
    await wait(DUE)
    expect(row()).toHaveTextContent('row 1')
    expect(screen.getByRole('status')).toHaveTextContent(/^Could not update\. Showing the list as of \d\d:\d\d\.$/)
    fail = false
    await wait(LIVE_MS + 5_000)
    expect(screen.getByRole('status')).toBeEmptyDOMElement()
  })
})

describe('the freshness line', () => {
  it('says the age in steps, without announcing each one', async () => {
    render(<Fresh at={Date.now()} onRefresh={() => {}} />)
    expect(screen.getByText('Updated just now')).toBeInTheDocument()
    await wait(25_000)
    expect(screen.getByText('Updated 20 seconds ago')).toBeInTheDocument()
    await wait(100_000)
    expect(screen.getByText('Updated 2 minutes ago')).toBeInTheDocument()
    expect(screen.getByRole('status')).toBeEmptyDOMElement()
  })

  it('answers a press for at least half a second, then says the list was updated', async () => {
    const refresh = vi.fn(() => Promise.resolve())
    render(<Fresh at={Date.now()} onRefresh={refresh} />)
    const button = screen.getByRole('button', { name: 'Refresh this list' })
    fireEvent.click(button)
    expect(refresh).toHaveBeenCalledTimes(1)
    await wait(SPIN_MS - 100)
    expect(button).toHaveAttribute('aria-busy', 'true')
    await wait(100)
    expect(button).not.toHaveAttribute('aria-busy')
    expect(screen.getByRole('status')).toHaveTextContent('List updated.')
  })

  it('shows nothing before the first answer and keeps the last time while another is awaited', () => {
    const view = render(<Fresh at={0} onRefresh={() => {}} />)
    expect(view.container).toBeEmptyDOMElement()
    view.rerender(<Fresh at={Date.now()} onRefresh={() => {}} />)
    view.rerender(<Fresh at={0} onRefresh={() => {}} />)
    expect(screen.getByText('Updated just now')).toBeInTheDocument()
    // that other read failed: the list says so, and no earlier time stands beside its error
    view.rerender(<Fresh at={0} failed onRefresh={() => {}} />)
    expect(view.container).toBeEmptyDOMElement()
  })
})
