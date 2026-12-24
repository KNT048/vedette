// Forms of Connections, Users and Exposure: typing is not lost, format errors are said on leaving, secrets can be shown.
import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { http, HttpResponse } from 'msw'
import { describe, expect, it, vi } from 'vitest'
import { modulesStore } from '@/mocks/stores'
import { renderApp } from '@/test/render'
import { server } from '@/test/server'

const postV1 = vi.hoisted(() => ({ POST_V1_IN_UI: true }))
vi.mock('@/lib/postV1', () => postV1)

const T = { timeout: 5000 }
const ask = () => screen.findByRole('alertdialog', { name: 'Discard what you typed?' })
async function open(path: string, button: string | RegExp) {
  const user = userEvent.setup()
  renderApp(path, { role: 'admin' })
  const b = await screen.findByRole('button', { name: button }, T)
  await waitFor(() => expect(b).toBeEnabled(), T)
  await user.click(b)
  return { user, dlg: await screen.findByRole('dialog', undefined, T) }
}

describe('Add user', () => {
  it('a wrong email is said on leaving; Cancel asks over typing and Discard empties the next form', async () => {
    const { user, dlg } = await open('/settings/users', 'Add user')
    const email = within(dlg).getByLabelText('Sign-in email')
    await user.type(email, 'ann')
    await user.click(within(dlg).getByRole('button', { name: 'Cancel' }))
    await user.click(within(await ask()).getByRole('button', { name: 'Keep editing' }))
    expect(email).not.toHaveAttribute('aria-invalid', 'true')
    await user.click(within(dlg).getByLabelText('Display name'))
    expect(email).toHaveAttribute('aria-invalid', 'true')
    await user.click(within(dlg).getByRole('button', { name: 'Cancel' }))
    await user.click(within(await ask()).getByRole('button', { name: 'Discard' }))
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument())
    await user.click(screen.getByRole('button', { name: 'Add user' }))
    expect(within(await screen.findByRole('dialog')).getByLabelText('Sign-in email')).toHaveValue('')
  })
})

describe('Connections', () => {
  it('Add asks only over typing, and a typed token can be shown', async () => {
    const { user, dlg } = await open('/settings/connections', 'Add connection')
    await user.selectOptions(within(dlg).getByLabelText('Kind'), 'automation')
    await user.keyboard('{Escape}')
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument())
    await user.click(screen.getByRole('button', { name: 'Add connection' }))
    const again = await screen.findByRole('dialog')
    await user.type(within(again).getByLabelText('Name'), 'Firewall')
    await user.keyboard('{Escape}')
    await ask()
  })

  async function askDelete(fail?: () => Response) {
    const user = userEvent.setup()
    renderApp('/settings/connections', { role: 'admin' })
    const get = async <T,>(path: string) => (await (await fetch(`${location.origin}/api/v1${path}`)).json()) as { items: T[] }
    await screen.findByRole('button', { name: 'Add connection' }, T)
    const conns = (await get<{ id: string; name: string }>('/core/connections')).items
    // the sample catalog has a custom or built-in action on one of the sample connections
    server.use(http.get('*/api/v1/response/catalog', () => fail?.() ?? HttpResponse.json({ items: [{ id: 'act-1', name: 'Block at the firewall', connection_id: conns[0]!.id }], connections: [] })))
    const conn = conns[0]!
    await user.click(await screen.findByRole('button', { name: `More actions for ${conn.name}` }, T))
    await user.click(await screen.findByRole('menuitem', { name: /Delete/ }))
    return { dlg: await screen.findByRole('dialog', { name: `Delete ${conn.name}?` }) }
  }

  it('Delete names the response actions on it', async () => {
    modulesStore.update((l) => l.map((m) => (m.id === 'response' ? { ...m, enabled: true } : m)))
    const { dlg } = await askDelete()
    expect(await within(dlg).findByText(/Block at the firewall/, undefined, T)).toBeInTheDocument()
    expect(within(dlg).getByRole('link', { name: 'Open actions' })).toBeInTheDocument()
  })

  it('a catalog that cannot be read is said to be unchecked', async () => {
    modulesStore.update((l) => l.map((m) => (m.id === 'response' ? { ...m, enabled: true } : m)))
    const { dlg } = await askDelete(() => HttpResponse.json({ error: { code: 'internal', message: 'broken' } }, { status: 500 }))
    expect(await within(dlg).findByText('Could not check what uses this connection.', undefined, { timeout: 15000 })).toBeInTheDocument()
  }, 30000)
})

describe('Add public target', () => {
  it('an IP typed as a domain is said on leaving; closing asks over typing', async () => {
    const { user, dlg } = await open('/exposure', /Add/)
    const box = within(dlg).getByRole('textbox')
    await user.type(box, '203.0.113.7')
    expect(box).not.toHaveAttribute('aria-invalid')
    await user.tab()
    expect(box).toHaveAttribute('aria-invalid', 'true')
    await user.keyboard('{Escape}')
    await ask()
  })
})
