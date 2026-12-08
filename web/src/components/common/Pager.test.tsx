import { useState } from 'react'
import { describe, expect, it, vi } from 'vitest'
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { createMemoryRouter, RouterProvider, useLocation } from 'react-router'
import '@/lib/i18n'
import { expectNoA11yViolations } from '@/test/render'
import { DataTable, type ColumnDef } from './DataTable'
import { ListSearch, Pager, pageSizes } from './Pager'
import { listKey } from './listParams'
import { EmptyState } from './States'

describe('page sizes and keys', () => {
  it('offers the usual sizes plus the list\'s own', () => {
    expect(pageSizes(50)).toEqual([25, 50, 100, 200])
    expect(pageSizes(20)).toEqual([20, 25, 50, 100, 200])
  })
  it('makes a short URL key of a caption', () => {
    expect(listKey('Software on the device')).toBe('software-on-the-device')
    expect(listKey('A very long caption that goes on and on')).toBe('a-very-long-caption-that')
    expect(listKey('!!!')).toBe('list')
  })
})

function PagerHarness({ pages = 20 }: { pages?: number }) {
  const [page, setPage] = useState(0)
  const [size, setSize] = useState(50)
  return <><Pager page={page} pages={pages} onPage={setPage} label="Pages" size={size} onSize={setSize} /><span data-testid="state">{`${page}/${size}`}</span></>
}
const state = () => screen.getByTestId('state').textContent

describe('Pager', () => {
  it('moves to the previous and next page; "Page x of y" says where you are and is disabled at the ends', async () => {
    const user = userEvent.setup()
    render(<PagerHarness />)
    const nav = screen.getByRole('navigation', { name: 'Pages' })
    expect(within(nav).getByRole('button', { name: 'Previous page' })).toBeDisabled()
    await user.click(within(nav).getByRole('button', { name: 'Next page' }))
    expect(state()).toBe('1/50')
    expect(within(nav).getByRole('button', { name: 'Page 2 of 20' })).toBeInTheDocument()
    await user.click(within(nav).getByRole('button', { name: 'Previous page' }))
    expect(state()).toBe('0/50')
    await expectNoA11yViolations()
  })

  it('"Page x of y" opens a box that jumps on Enter and keeps a page out of range at the nearest end', async () => {
    const user = userEvent.setup()
    render(<PagerHarness />)
    await user.click(screen.getByRole('button', { name: 'Page 1 of 20' }))
    await user.type(screen.getByLabelText('Go to page'), '10{Enter}')
    expect(state()).toBe('9/50')
    expect(screen.queryByLabelText('Go to page')).toBeNull()
    await user.click(screen.getByRole('button', { name: 'Page 10 of 20' }))
    await user.type(screen.getByLabelText('Go to page'), '99{Enter}')
    expect(state()).toBe('19/50')
    await user.click(screen.getByRole('button', { name: 'Page 20 of 20' }))
    await user.type(screen.getByLabelText('Go to page'), '0')
    await user.click(screen.getByRole('button', { name: 'Go to page 1' }))
    expect(state()).toBe('0/50')
  })

  it('changes the page size from its menu; with one page and the default size there is nothing to show', async () => {
    const user = userEvent.setup()
    render(<PagerHarness />)
    await user.click(screen.getByRole('button', { name: '50 per page' }))
    await user.click(screen.getByRole('menuitemradio', { name: '200' }))
    expect(state()).toBe('0/200')
    const { container } = render(<Pager page={0} pages={1} onPage={() => {}} label="One" />)
    expect(container).toBeEmptyDOMElement()
  })
})

describe('ListSearch', () => {
  it('applies the text once typing rests, and at once on Enter; a change from outside shows in the box', async () => {
    const user = userEvent.setup()
    const onChange = vi.fn()
    const { rerender } = render(<ListSearch value="" onChange={onChange} label="Search things" />)
    const box = screen.getByRole('searchbox', { name: 'Search things' })
    await user.type(box, 'ssh')
    expect(onChange).not.toHaveBeenCalled()
    await waitFor(() => expect(onChange).toHaveBeenCalledWith('ssh'))
    expect(onChange).toHaveBeenCalledTimes(1)
    onChange.mockClear()
    await user.type(box, 'd{Enter}')
    expect(onChange).toHaveBeenCalledWith('sshd')
    rerender(<ListSearch value="nginx" onChange={onChange} label="Search things" />)
    expect(box).toHaveValue('nginx')
  })
})

type Row = { id: number; name: string }
const rows: Row[] = Array.from({ length: 290 }, (_, i) => ({ id: i + 1, name: i === 200 ? 'OpenSSH' : `package-${String(i + 1).padStart(3, '0')}` }))
const cols: ColumnDef<Row>[] = [{ id: 'name', header: 'Name', accessorFn: (r) => r.name }]

function Where() {
  const l = useLocation()
  return <span data-testid="url">{l.search}</span>
}
function inRouter(path: string, el: React.ReactNode) {
  const router = createMemoryRouter([{ path: '/list', element: <>{el}<Where /></> }, { path: '/other', element: <p>Elsewhere</p> }], { initialEntries: [path] })
  render(<RouterProvider router={router} />)
  return router
}
const url = () => screen.getByTestId('url').textContent ?? ''
const shownNames = () => within(screen.getByRole('table', { name: 'Packages' })).getAllByRole('row').slice(1).map((r) => r.textContent)

describe('DataTable: search and pages', () => {
  it('a list that pages has a search box above it and one pager under it, after "x–y of N"; the toolbar holds no pager', async () => {
    const user = userEvent.setup()
    inRouter('/list', <DataTable caption="Packages" data={rows} columns={cols} actions={<button type="button">Add package</button>} />)
    expect(screen.getByRole('searchbox', { name: 'Search Packages' })).toBeInTheDocument()
    const pages = screen.getByRole('navigation', { name: 'Pages of Packages' })
    expect(document.querySelector('[data-list-toolbar]')).not.toContainElement(pages)
    expect(document.querySelector('[data-list-footer]')).toContainElement(pages)
    expect(screen.getAllByRole('status').map((s) => s.textContent)).toEqual(['1–50 of 290'])
    await user.click(within(pages).getByRole('button', { name: 'Page 1 of 6' }))
    await user.type(screen.getByLabelText('Go to page'), '6{Enter}')
    expect(shownNames()).toHaveLength(40)
    expect(url()).toBe('?packages.page=6')
    await user.click(within(pages).getByRole('button', { name: 'Previous page' }))
    await user.click(within(pages).getByRole('button', { name: 'Page 5 of 6' }))
    await user.type(screen.getByLabelText('Go to page'), '3{Enter}')
    expect(shownNames()[0]).toBe('package-101')
    expect(screen.getByRole('status')).toHaveTextContent('101–150 of 290')
    await expectNoA11yViolations()
  })

  it('a search filters the whole list, goes back to page 1 and is kept in the URL; reload and back restore it', async () => {
    const user = userEvent.setup()
    const router = inRouter('/list?packages.page=4', <DataTable caption="Packages" data={rows} columns={cols} />)
    expect(shownNames()[0]).toBe('package-151')
    await user.type(screen.getByRole('searchbox', { name: 'Search Packages' }), 'openssh')
    await waitFor(() => expect(shownNames()).toEqual(['OpenSSH']))
    expect(url()).toBe('?packages.q=openssh')
    expect(screen.getAllByRole('status')[0]).toHaveTextContent('1–1 of 1 matching (290 in all)')
    await router.navigate('/other')
    await router.navigate(-1)
    expect(await screen.findByRole('searchbox', { name: 'Search Packages' })).toHaveValue('openssh')
    expect(shownNames()).toEqual(['OpenSSH'])
  })

  it('opens on the page and size of the URL; a page past the end shows the last one', async () => {
    inRouter('/list?packages.page=99&packages.size=100', <DataTable caption="Packages" data={rows} columns={cols} />)
    expect(shownNames()).toHaveLength(90)
    expect(screen.getByRole('button', { name: '100 per page' })).toBeInTheDocument()
  })

  it('a short list has the search but no pager, an empty one too; a page with its own search turns the box off', () => {
    inRouter('/list', <><DataTable caption="Few" data={rows.slice(0, 10)} columns={cols} /><DataTable caption="None" data={[]} columns={cols} /><DataTable caption="Packages" data={rows} columns={cols} search={false} /></>)
    expect(screen.getAllByRole('searchbox').map((b) => b.getAttribute('aria-label'))).toEqual(['Search Few', 'Search None'])
    expect(screen.queryByRole('navigation', { name: /None/ })).toBeNull()
    expect(screen.queryByRole('navigation', { name: /Few/ })).toBeNull()
    expect(screen.getByRole('navigation', { name: 'Pages of Packages' })).toBeInTheDocument()
  })

  it('an empty list keeps its toolbar: search, filters and actions stay above the empty state that takes the table\'s place', async () => {
    const user = userEvent.setup()
    const Page = () => {
      const [kind, setKind] = useState('all')
      return <DataTable caption="Hits" data={[]} columns={cols} summary="0 hits" filtered={kind !== 'all'} onClearFilters={() => setKind('all')}
        toolbar={<button type="button" onClick={() => setKind('web')}>Only web</button>} actions={<button type="button">Add hit</button>}
        empty={<EmptyState title="No hits yet">A touch on a trap shows here.</EmptyState>} />
    }
    inRouter('/list', <Page />)
    expect(screen.getByRole('searchbox', { name: 'Search Hits' })).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Only web' })).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Add hit' })).toBeInTheDocument()
    expect(screen.getByText('No hits yet')).toBeInTheDocument()
    // nothing yet: the empty state stands alone, without empty column headers or a "0 hits" line, in a region named as the table
    expect(screen.queryByRole('table')).toBeNull()
    expect(screen.queryByText('0 hits')).toBeNull()
    expect(screen.getByRole('region', { name: 'Hits' })).toHaveTextContent('No hits yet')
    await expectNoA11yViolations()
    // a filter that finds nothing is text in the table, with the way back
    await user.click(screen.getByRole('button', { name: 'Only web' }))
    expect(screen.queryByText('No hits yet')).toBeNull()
    expect(screen.getByRole('table')).toHaveTextContent('No rows match these filters.')
    expect(screen.getByRole('searchbox', { name: 'Search Hits' })).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Clear filters' }))
    expect(screen.getByText('No hits yet')).toBeInTheDocument()
  })

  it('an empty value that is not an EmptyState (a line with an ⓘ) stays in the table body', () => {
    inRouter('/list', <DataTable caption="Events" data={[]} columns={cols} empty={<span>No events in this window</span>} />)
    expect(screen.getByRole('table', { name: 'Events' })).toHaveTextContent('No events in this window')
    expect(screen.queryByRole('region', { name: 'Events' })).toBeNull()
  })

  it('a list of cards (list={…}) has the same search and pager as a table', async () => {
    const user = userEvent.setup()
    inRouter('/list', <DataTable caption="Cards" urlKey="cards" data={rows} columns={cols} pageSize={25} list={(r) => <article>{r.name}</article>} />)
    expect(screen.queryByRole('table')).toBeNull()
    expect(within(screen.getByRole('list', { name: 'Cards' })).getAllByRole('article')).toHaveLength(25)
    expect(screen.getByRole('navigation', { name: 'Pages of Cards' })).toBeInTheDocument()
    await user.type(screen.getByRole('searchbox', { name: 'Search Cards' }), 'OpenSSH')
    await waitFor(() => expect(within(screen.getByRole('list', { name: 'Cards' })).getAllByRole('article').map((a) => a.textContent)).toEqual(['OpenSSH']))
  })

  it('a list the server pages shows the server\'s page and asks for another one', async () => {
    const user = userEvent.setup()
    function Server() {
      const [page, setPage] = useState(0)
      const list = { q: '', page, size: 25, sort: '', set: (p: { page?: number }) => setPage(p.page ?? 0) }
      return <DataTable caption="Packages" data={rows.slice(page * 25, page * 25 + 25)} columns={cols} pageSize={25} server={{ total: 290, list }} />
    }
    inRouter('/list', <Server />)
    expect(shownNames()).toHaveLength(25)
    expect(screen.getAllByRole('status')[0]).toHaveTextContent('1–25 of 290')
    await user.click(screen.getByRole('button', { name: 'Page 1 of 12' }))
    await user.type(screen.getByLabelText('Go to page'), '12{Enter}')
    expect(shownNames()[0]).toBe('package-276')
    expect(screen.getAllByRole('status')[0]).toHaveTextContent('276–290 of 290')
    expect(screen.queryByRole('searchbox')).toBeNull()
  })
})
