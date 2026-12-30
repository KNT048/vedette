// The sort mark of a column, the "still settling" state of a server-answered list, and the list a table becomes in a narrow box.
import { act, render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, describe, expect, it, vi } from 'vitest'
import '@/lib/i18n'
import { DataTable, type ColumnDef } from './DataTable'

afterEach(() => { vi.useRealTimers(); vi.unstubAllGlobals() })

type Row = { id: string; name: string }
const data: Row[] = [{ id: 'a', name: 'Alpha' }, { id: 'b', name: 'Beta' }]
const columns: ColumnDef<Row>[] = [{ id: 'name', header: 'Name', accessorFn: (r) => r.name }, { id: 'fixed', header: 'Fixed', enableSorting: false, accessorFn: (r) => r.id }]
const marks = (name: string) => [...screen.getByRole('columnheader', { name }).querySelectorAll('svg')].map((s) => s.getAttribute('class')!)

describe('DataTable', () => {
  it('marks a sortable column that is not sorted, with a mark of the same size as the sorted ones', async () => {
    const u = userEvent.setup()
    render(<DataTable caption="Rows" data={data} columns={columns} />)
    expect(marks('Name')).toEqual([expect.stringContaining('lucide-chevrons-up-down')])
    expect(marks('Fixed')).toEqual([])
    for (const way of ['arrow-up', 'arrow-down']) {
      await u.click(screen.getByRole('button', { name: 'Name' }))
      expect(marks('Name')).toEqual([expect.stringContaining(`lucide-${way}`)])
      expect(marks('Name')[0]).toContain('size-3')
    }
  })

  it('dims the earlier rows under a line only while a new answer is awaited', () => {
    vi.useFakeTimers()
    const view = render(<DataTable caption="Rows" data={data} columns={columns} settling={false} />)
    const table = screen.getByRole('table')
    view.rerender(<DataTable caption="Rows" data={data} columns={columns} settling />)
    act(() => { vi.advanceTimersByTime(300) })
    expect(view.container.querySelector('.settling-bar')).not.toBeNull()
    expect(screen.getByRole('table')).toBe(table) // the same table: nothing was rebuilt
    view.rerender(<DataTable caption="Rows" data={data} columns={columns} settling={false} />)
    expect(view.container.querySelector('.settling-bar')).toBeNull()
  })

  // Settings beside its two menus is 460 px wide in a window of 1024 px: six columns there were a few letters wide each
  it.each([[460, 'list'], [634, 'table'], [0, 'table']])('in a box %i px wide the rows are a %s, whatever the window', (width, role) => {
    vi.stubGlobal('ResizeObserver', class {
      cb: (e: { contentRect: { width: number } }[]) => void
      constructor(cb: (e: { contentRect: { width: number } }[]) => void) { this.cb = cb }
      observe() { this.cb([{ contentRect: { width } }]) }
      disconnect() {}
    })
    render(<DataTable caption="Rows" data={data} columns={columns} mobileRow={(r) => r.name} />)
    expect(screen.getByRole(role, { name: 'Rows' })).toHaveTextContent('Alpha')
    expect(screen.queryByRole(role === 'list' ? 'table' : 'list')).toBeNull()
  })

  it('a table without a list form stays a table in a narrow box', () => {
    vi.stubGlobal('ResizeObserver', class {
      cb: (e: { contentRect: { width: number } }[]) => void
      constructor(cb: (e: { contentRect: { width: number } }[]) => void) { this.cb = cb }
      observe() { this.cb([{ contentRect: { width: 460 } }]) }
      disconnect() {}
    })
    render(<DataTable caption="Rows" data={data} columns={columns} />)
    expect(screen.getByRole('table', { name: 'Rows' })).toBeInTheDocument()
  })
})
