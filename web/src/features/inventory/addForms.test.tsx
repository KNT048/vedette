// The Add a device dialog and the SNMP form: typing is not lost, and a format error is said when its field is left.
import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { describe, expect, it } from 'vitest'
import { renderApp } from '@/test/render'

const T = { timeout: 5000 }
async function addDialog() {
  const user = userEvent.setup()
  renderApp('/devices?tab=add', { role: 'admin' })
  const dlg = await screen.findByRole('dialog', { name: 'Add a device' }, T)
  return { user, dlg }
}
const ask = () => screen.findByRole('alertdialog', { name: 'Discard what you typed?' })

describe('Add a device', () => {
  it('asks before closing over typing; nothing typed closes at once', async () => {
    const { user, dlg } = await addDialog()
    await user.type(within(dlg).getByLabelText('IP address'), '192.168.10.9')
    await user.keyboard('{Escape}')
    await user.click(within(await ask()).getByRole('button', { name: 'Keep editing' }))
    expect(within(dlg).getByLabelText('IP address')).toHaveValue('192.168.10.9')
    await user.clear(within(dlg).getByLabelText('IP address'))
    await user.keyboard('{Escape}')
    await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Add a device' })).not.toBeInTheDocument())
  })

  it('looking at another method and back keeps what was typed', async () => {
    const { user, dlg } = await addDialog()
    await user.type(within(dlg).getByLabelText('IP address'), '192.168.10.9')
    await user.click(within(dlg).getByRole('radio', { name: /^CSV import/ }))
    await user.click(within(dlg).getByRole('radio', { name: /^Manual/ }))
    expect(within(dlg).getByLabelText('IP address')).toHaveValue('192.168.10.9')
  })

  it('a wrong IP address is said when the field is left, not while typing, and goes as soon as it is right', async () => {
    const { user, dlg } = await addDialog()
    const ip = within(dlg).getByLabelText('IP address')
    await user.type(ip, '192.168.1')
    expect(ip).not.toHaveAttribute('aria-invalid')
    await user.tab()
    expect(ip).toHaveAttribute('aria-invalid', 'true')
    await user.type(ip, '0.9')
    expect(ip).not.toHaveAttribute('aria-invalid')
  })

  it('submit focuses the first wrong field', async () => {
    const { user, dlg } = await addDialog()
    await user.click(within(dlg).getByRole('button', { name: 'Add' }))
    await waitFor(() => expect(within(dlg).getByLabelText('IP address')).toHaveFocus())
  })
})

describe('SNMP settings', () => {
  async function setUp() {
    const user = userEvent.setup()
    renderApp('/devices/a-sw01?tab=checks', { role: 'admin' })
    await user.click(await screen.findByRole('button', { name: 'Set up' }, T))
    return { user, dlg: await screen.findByRole('dialog', { name: /^Set up SNMP/ }, T) }
  }

  it('Esc closes the device list first, then asks over the typing', async () => {
    const { user, dlg } = await setUp()
    await user.type(within(dlg).getByLabelText('Community'), 'public')
    await user.click(within(dlg).getByRole('combobox', { name: 'Copy from another device' }))
    expect(screen.getByRole('listbox')).toBeInTheDocument()
    await user.keyboard('{Escape}')
    expect(screen.queryByRole('listbox')).not.toBeInTheDocument()
    expect(screen.queryByRole('alertdialog')).not.toBeInTheDocument()
    await user.keyboard('{Escape}')
    await ask()
  })

  it('a wrong port and read address are said when left; submit focuses the first wrong field', async () => {
    const { user, dlg } = await setUp()
    const port = within(dlg).getByLabelText('Port')
    await user.type(port, '70000')
    expect(port).not.toHaveAttribute('aria-invalid')
    const from = within(dlg).getByLabelText('Read from')
    await user.type(from, '8.8.8.8')
    expect(port).toHaveAttribute('aria-invalid', 'true')
    await user.click(within(dlg).getByRole('button', { name: 'Set up SNMP' }))
    await waitFor(() => expect(from).toHaveFocus())
  })

  it('after a save, closing asks nothing', async () => {
    const { user, dlg } = await setUp()
    await user.type(within(dlg).getByLabelText('Community'), 'public')
    await user.click(within(dlg).getByRole('button', { name: 'Set up SNMP' }))
    await within(dlg).findByRole('button', { name: 'Edit settings' }, T)
    await user.keyboard('{Escape}')
    await waitFor(() => expect(screen.queryByRole('dialog', { name: /^Set up SNMP|^Edit SNMP/ })).not.toBeInTheDocument())
    expect(screen.queryByRole('alertdialog')).not.toBeInTheDocument()
  })
})

describe('device page', () => {
  it('copies the IP and MAC address', async () => {
    const user = userEvent.setup()
    renderApp('/devices/a-fw01', { role: 'viewer' })
    await user.click(await screen.findByRole('button', { name: 'Copy IP address' }, T))
    await waitFor(async () => expect(await navigator.clipboard.readText()).toBe('192.168.10.1'))
    await user.click(await screen.findByRole('button', { name: 'Copy MAC address' }, T))
    await waitFor(async () => expect(await navigator.clipboard.readText()).toMatch(/^([0-9a-f]{2}:){5}[0-9a-f]{2}$/i))
  })
})
