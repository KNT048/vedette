import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { QueryClientProvider } from '@tanstack/react-query'
import { http, HttpResponse } from 'msw'
import { MemoryRouter } from 'react-router'
import { Toaster } from 'sonner'
import { describe, expect, it } from 'vitest'
import { makeQueryClient } from '@/app/App'
import { orgStore, sessionStore } from '@/mocks/stores'
import { server } from '@/test/server'
import ChannelsSettings from './ChannelsSettings'

function open() {
  orgStore.update((o) => ({ ...o, setup_complete: true }))
  sessionStore.set({ userId: 'u-admin' })
  const user = userEvent.setup()
  render(<MemoryRouter><QueryClientProvider client={makeQueryClient()}><ChannelsSettings /><Toaster /></QueryClientProvider></MemoryRouter>)
  return user
}
type User = ReturnType<typeof userEvent.setup>
async function edit(user: User, name: string) {
  await waitFor(() => expect(screen.getByRole('button', { name: `Edit ${name}` })).toBeEnabled())
  await user.click(screen.getByRole('button', { name: `Edit ${name}` }))
  return screen.findByRole('dialog', { name: `Channel ${name}` })
}
async function setUp(user: User, name: string) {
  const button = await screen.findByRole('button', { name: `Set up ${name}` })
  await waitFor(() => expect(button).toBeEnabled())
  await user.click(button)
  return screen.findByRole('dialog', { name: `Channel ${name}` })
}
const ask = () => screen.findByRole('alertdialog', { name: 'Discard what you typed?' })

describe('channel form: unsaved typing', () => {
  it('nothing typed: Cancel, Esc and X close without asking', async () => {
    const user = open()
    for (const close of [(d: HTMLElement) => user.click(within(d).getByRole('button', { name: 'Cancel' })), () => user.keyboard('{Escape}'), (d: HTMLElement) => user.click(within(d).getByRole('button', { name: 'Close' }))]) {
      const dialog = await edit(user, 'Telegram')
      await close(dialog)
      await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument())
      expect(screen.queryByRole('alertdialog')).not.toBeInTheDocument()
    }
  })

  it('typed: each way of closing asks, Keep editing has the focus and keeps the text, Discard closes', async () => {
    const user = open()
    const dialog = await edit(user, 'Telegram')
    const chat = within(dialog).getByLabelText('Chat ID')
    await user.type(chat, '7')
    const value = (chat as HTMLInputElement).value
    for (const close of [() => user.click(within(dialog).getByRole('button', { name: 'Cancel' })), () => user.keyboard('{Escape}'), () => user.click(within(dialog).getByRole('button', { name: 'Close' }))]) {
      await close()
      const keep = within(await ask()).getByRole('button', { name: 'Keep editing' })
      await waitFor(() => expect(keep).toHaveFocus())
      await user.keyboard('{Escape}') // Esc on the question keeps editing
      await waitFor(() => expect(screen.queryByRole('alertdialog')).not.toBeInTheDocument())
      expect(chat).toHaveValue(value)
    }
    await user.click(within(dialog).getByRole('button', { name: 'Cancel' }))
    await user.click(within(await ask()).getByRole('button', { name: 'Discard' }))
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument())
  })

  it('typed and then put back as it was: no question', async () => {
    const user = open()
    const dialog = await edit(user, 'Telegram')
    await user.type(within(dialog).getByLabelText('Chat ID'), '7{Backspace}')
    await user.keyboard('{Escape}')
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument())
  })
})

describe('channel form: a user sign-in', () => {
  it('a typed client secret counts as typing', async () => {
    server.use(http.get('*/api/v1/notify/channels', () => HttpResponse.json({
      channels: [{ type: 'email', configured: true, enabled: true, fields: { provider: 'gmail-oauth', host: 'smtp.gmail.com', port: '587', security: 'starttls', to: 'it@acme.example' }, secret_last4: null, approval_last4: {}, min_severity: 'high', approvals: false, approvers: [], last_test: null, last_delivery: null }],
      email_code_users: 0, quiet: { enabled: false, from: '22:00', to: '06:00', allow_critical: true }, triggers: [], vulnerability_trigger: { on: true },
    })))
    const user = open()
    const dialog = await edit(user, 'Email')
    const secret = within(dialog).getByLabelText('Client secret of the Desktop client')
    await user.type(secret, 'GOCSPX-example')
    expect(within(dialog).getByRole('button', { name: 'Show what you typed' })).toBeInTheDocument()
    await user.keyboard('{Escape}')
    await ask()
  })
})

describe('channel form: secrets', () => {
  it('a typed secret can be shown; the saved one cannot; closing forgets it was shown', async () => {
    const user = open()
    let dialog = await edit(user, 'Telegram')
    expect(within(dialog).queryByRole('button', { name: 'Show what you typed' })).not.toBeInTheDocument()
    const token = within(dialog).getByLabelText('Bot token')
    await user.type(token, 'abc123')
    expect(token).toHaveAttribute('type', 'password')
    await user.click(within(dialog).getByRole('button', { name: 'Show what you typed' }))
    expect(token).toHaveAttribute('type', 'text')
    expect(token).toHaveAttribute('autocomplete', 'new-password')
    await user.click(within(dialog).getByRole('button', { name: 'Cancel' }))
    await user.click(within(await ask()).getByRole('button', { name: 'Discard' }))
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument())
    dialog = await edit(user, 'Telegram')
    expect(within(dialog).getByLabelText('Bot token')).toHaveValue('')
    expect(within(dialog).getByLabelText('Bot token')).toHaveAttribute('type', 'password')
  })

  it('a generated webhook key is shown and can be copied, also without navigator.clipboard', async () => {
    const user = open()
    const dialog = await setUp(user, 'Webhook')
    await user.click(within(dialog).getByRole('button', { name: 'Generate random' }))
    const key = within(dialog).getByLabelText<HTMLInputElement>('Signing key')
    expect(key.value).toMatch(/^[0-9a-f]{48}$/)
    expect(key).toHaveAttribute('type', 'text')
    expect(within(dialog).getByText(/The receiving side needs this same key/)).toBeInTheDocument()
    await user.click(within(dialog).getByRole('button', { name: 'Copy signing key' }))
    await waitFor(async () => expect(await navigator.clipboard.readText()).toBe(key.value))
  })
})

describe('channel form: the URL is checked when it is left', () => {
  it('not while typing, not on Cancel; after leaving until it is right', async () => {
    const user = open()
    const dialog = await setUp(user, 'Webhook')
    const url = within(dialog).getByLabelText('URL', { exact: false, selector: 'input' })
    await user.type(url, 'hooks')
    expect(url).not.toHaveAttribute('aria-invalid')
    await user.click(within(dialog).getByRole('button', { name: 'Cancel' }))
    await user.click(within(await ask()).getByRole('button', { name: 'Keep editing' }))
    expect(url).not.toHaveAttribute('aria-invalid')
    await waitFor(() => expect(url).toHaveFocus())
    await user.tab()
    expect(url).toHaveAttribute('aria-invalid', 'true')
    expect(url).toHaveAccessibleDescription(/must start with https/)
    await user.clear(url)
    await user.type(url, 'https://hooks.example.com/x')
    expect(url).not.toHaveAttribute('aria-invalid')
  })
})

describe('email channel: what stops is named', () => {
  // only the report's schedule: nothing returned lets the mock answer the daily summary's
  const reportScheduled = () => server.use(http.get('*/api/v1/schedules/:key', ({ params }) => (String(params.key).startsWith('reports.') ? HttpResponse.json({ owner_key: params.key, enabled: true }) : undefined)))
  async function remove(user: User) {
    await waitFor(() => expect(screen.getByRole('button', { name: 'More actions for Email' })).toBeEnabled())
    await user.click(screen.getByRole('button', { name: 'More actions for Email' }))
    await user.click(await screen.findByRole('menuitem', { name: 'Remove channel' }))
    return screen.findByRole('dialog', { name: 'Remove channel Email?' })
  }

  it('the scheduled report and its recipients, with a link; turning it off from the switch says so first', async () => {
    reportScheduled()
    const user = open()
    let dialog = await remove(user)
    expect(await within(dialog).findByText(/The scheduled report stops being sent to/)).toHaveTextContent('@')
    expect(within(dialog).getByRole('link', { name: 'Report settings' })).toHaveAttribute('href', '/reports?tab=settings')
    expect(within(dialog).queryByText(/No other channel is on/)).not.toBeInTheDocument()
    await user.click(within(dialog).getByRole('button', { name: 'Cancel' }))
    await user.click(screen.getByRole('switch', { name: 'Turn Email on or off' }))
    dialog = await screen.findByRole('dialog', { name: 'Turn off the email channel?' })
    expect(await within(dialog).findByText(/The scheduled report stops/)).toBeInTheDocument()
    await user.click(within(dialog).getByRole('button', { name: 'Keep it on' }))
    expect(screen.getByRole('switch', { name: 'Turn Email on or off' })).toBeChecked()
  })

  it('a report that cannot be read is said to be unchecked, never unused', async () => {
    server.use(http.get('*/api/v1/reports/definition', () => HttpResponse.json({ error: { code: 'internal', message: 'broken' } }, { status: 500 })))
    const user = open()
    const dialog = await remove(user)
    expect(await within(dialog).findByText(/Could not check whether a report is sent by email/, undefined, { timeout: 15000 })).toBeInTheDocument()
    expect(within(dialog).getByRole('button', { name: 'Delete' })).toBeEnabled()
  }, 30000)

  it('email as the only channel on: it says alerts would reach nobody', async () => {
    server.use(http.get('*/api/v1/notify/channels', async () => {
      const email = { type: 'email', configured: true, enabled: true, fields: { to: 'it@acme.example' }, secret_last4: '••••', approval_last4: {}, min_severity: 'high', approvals: false, approvers: [], last_test: null, last_delivery: null }
      return HttpResponse.json({ channels: [email], email_code_users: 0, quiet: { enabled: false, from: '22:00', to: '06:00', allow_critical: true }, triggers: [], vulnerability_trigger: { on: true } })
    }))
    const user = open()
    const dialog = await remove(user)
    expect(await within(dialog).findByText(/No other channel is on/)).toBeInTheDocument()
  })
})
