import { useState } from 'react'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { expect, it } from 'vitest'
import { Link, Outlet, RouterProvider, createMemoryRouter } from 'react-router'
import { SaveBar } from './SettingsLayout'
import { UnsavedGuard } from './UnsavedGuard'

function Page() {
  const [v, setV] = useState('')
  return (
    <form>
      <input aria-label="Name" value={v} onChange={(e) => setV(e.target.value)} />
      <Link to="/scans?tab=runs">Runs</Link> <Link to="/scans?tab=policy&q=x">Filter</Link> <Link to="/home">Home</Link>
      <SaveBar dirty={v !== ''} error={v === 'bad' ? 'The box refused it.' : null} actions={<button type="button" onClick={() => setV('')}>Save</button>} />
    </form>
  )
}
const at = () => {
  const router = createMemoryRouter([{ element: <><UnsavedGuard /><Outlet /></>, children: [{ path: '/scans', element: <Page /> }, { path: '/home', element: <h1>Home page</h1> }] }], { initialEntries: ['/scans?tab=policy'] })
  render(<RouterProvider router={router} />)
  return router
}
const reload = () => { const e = new Event('beforeunload', { cancelable: true }); window.dispatchEvent(e); return e.defaultPrevented }

it('asks before a page with unsaved changes is left, and keeps what was typed', async () => {
  const user = userEvent.setup()
  const router = at()
  expect(reload()).toBe(false)
  await user.type(screen.getByLabelText('Name'), 'bad')
  expect(screen.getByRole('alert')).toHaveTextContent('The box refused it.')
  expect(reload()).toBe(true)
  await user.click(screen.getByRole('link', { name: 'Home' }))
  await user.click(await screen.findByRole('button', { name: 'Keep editing' }))
  expect(screen.getByLabelText('Name')).toHaveValue('bad')
  // another tab of the page drops the form too; a filter of this tab does not
  await user.click(screen.getByRole('link', { name: 'Runs' }))
  await user.click(await screen.findByRole('button', { name: 'Keep editing' }))
  await user.click(screen.getByRole('link', { name: 'Filter' }))
  await waitFor(() => expect(router.state.location.search).toBe('?tab=policy&q=x'))
  await user.click(screen.getByRole('link', { name: 'Home' }))
  await user.click(await screen.findByRole('button', { name: 'Discard' }))
  expect(await screen.findByRole('heading', { name: 'Home page' })).toBeInTheDocument()
  expect(reload()).toBe(false)
})

it('lets the person go once it is saved', async () => {
  const user = userEvent.setup()
  at()
  await user.type(screen.getByLabelText('Name'), 'x')
  await user.click(screen.getByRole('button', { name: 'Save' }))
  await user.click(screen.getByRole('link', { name: 'Home' }))
  expect(await screen.findByRole('heading', { name: 'Home page' })).toBeInTheDocument()
})
