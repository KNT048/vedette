// A table's cells keep their nodes and state when the page renders again. Pages write their columns inline, so each render hands the
// table new cell functions; a cell must still be the same element, or a button found on screen is gone before it is clicked and a
// field inside a cell loses what was typed and its focus.
import { useState } from 'react'
import { describe, expect, it } from 'vitest'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { createMemoryRouter, RouterProvider } from 'react-router'
import '@/lib/i18n'
import { DataTable, type ColumnDef } from './DataTable'

type Row = { id: string; name: string }
const rows: Row[] = [{ id: 'a', name: 'Alpha' }, { id: 'b', name: 'Beta' }]

function Note({ name }: { name: string }) {
  const [text, setText] = useState('')
  return <input aria-label={`Note for ${name}`} value={text} onChange={(e) => setText(e.target.value)} />
}

function Page() {
  const [renders, setRenders] = useState(0)
  const [picked, setPicked] = useState('')
  // inline, as the pages write them: new functions on every render
  const columns: ColumnDef<Row>[] = [
    { id: 'name', header: () => <span>Name</span>, cell: ({ row }) => <button type="button" onClick={() => setPicked(row.original.name)}>Pick {row.original.name}</button> },
    { id: 'note', header: 'Note', cell: ({ row }) => <Note name={row.original.name} /> },
  ]
  return (
    <>
      <button type="button" onClick={() => setRenders((n) => n + 1)}>Render again</button>
      <p>Renders: {renders}. Picked: {picked || 'none'}</p>
      <DataTable caption="Items" urlKey="items" data={rows} columns={columns} />
    </>
  )
}

describe('DataTable cells', () => {
  it('keep their nodes and a typed value across a render of the page', async () => {
    const user = userEvent.setup()
    render(<RouterProvider router={createMemoryRouter([{ path: '/', element: <Page /> }])} />)
    const pick = screen.getByRole('button', { name: 'Pick Beta' })
    const note = screen.getByRole('textbox', { name: 'Note for Alpha' })
    await user.type(note, 'checked')
    await user.click(screen.getByRole('button', { name: 'Render again' }))
    expect(screen.getByText('Renders: 1. Picked: none')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Pick Beta' })).toBe(pick) // the same element: a click found before the render still lands
    expect(screen.getByRole('columnheader', { name: 'Name' })).toBeInTheDocument()
    expect(screen.getByRole('textbox', { name: 'Note for Alpha' })).toHaveValue('checked')
    await user.click(screen.getByRole('button', { name: 'Render again' }))
    await user.click(pick)
    expect(screen.getByText('Renders: 2. Picked: Beta')).toBeInTheDocument()
  })
})
