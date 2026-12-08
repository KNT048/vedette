// S-CORE-3: the top bar asks an administrator without two-step sign-in to turn it on, on every page, until it is on or snoozed.
import { describe, expect, it } from 'vitest'
import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { renderApp } from '@/test/render'
import { usersStore } from '@/mocks/stores'
import { server } from '@/test/server'

const ask = () => screen.queryByRole('button', { name: 'Turn on two-step sign-in' })
const topBar = () => screen.findByRole('banner')

describe('two-step sign-in ask in the top bar', () => {
  it('an administrator without two-step sign-in sees it on every page, once, with the way to My account; Remind me later hides it', async () => {
    localStorage.removeItem('vedette-two-step-later:u-admin')
    const u = userEvent.setup()
    const home = renderApp('/')
    expect(await within(await topBar()).findByRole('button', { name: 'Turn on two-step sign-in' })).toBeInTheDocument()
    expect(screen.getAllByText('Turn on two-step sign-in')).toHaveLength(1) // Home has no second ask
    home.unmount()
    renderApp('/devices')
    await u.click(await within(await topBar()).findByRole('button', { name: 'Turn on two-step sign-in' }))
    const pop = await screen.findByRole('dialog', { name: 'Turn on two-step sign-in for this admin account' })
    expect(within(pop).getByRole('link', { name: 'Turn on two-step sign-in' })).toHaveAttribute('href', '/account#twofa-start-pw')
    await u.click(within(pop).getByRole('button', { name: 'Remind me in 30 days' }))
    await waitFor(() => expect(ask()).toBeNull())
    const until = Number(localStorage.getItem('vedette-two-step-later:u-admin'))
    expect(Math.round((until - Date.now()) / 86_400_000)).toBe(30)
    localStorage.removeItem('vedette-two-step-later:u-admin')
  })

  it('not shown on My account itself, which holds the switch', async () => {
    localStorage.removeItem('vedette-two-step-later:u-admin')
    renderApp('/account')
    expect(await screen.findByRole('heading', { level: 1, name: 'My account' })).toBeInTheDocument()
    expect(ask()).toBeNull()
  })

  it('not shown to an operator or a viewer', async () => {
    for (const role of ['operator', 'viewer'] as const) {
      const v = renderApp('/', { role })
      expect(await screen.findByRole('heading', { level: 1 })).toBeInTheDocument()
      expect(ask()).toBeNull()
      v.unmount()
    }
  })

  it('not shown to an SSO administrator (the identity provider does two-step)', async () => {
    localStorage.removeItem('vedette-two-step-later:u-admin')
    usersStore.update((l) => l.map((x) => (x.id === 'u-admin' ? { ...x, sso: { iss: 'https://idp.example', sub: 'admin' } } : x)))
    let read = false
    const seen = ({ request }: { request: Request }) => { if (new URL(request.url).pathname.endsWith('/core/account')) read = true }
    server.events.on('response:mocked', seen)
    renderApp('/')
    await waitFor(() => expect(read).toBe(true)) // the account (with sso) was read, so the ask had its chance
    server.events.removeListener('response:mocked', seen)
    expect(ask()).toBeNull()
  })

  it('not shown once two-step sign-in is on', async () => {
    usersStore.update((l) => l.map((x) => (x.id === 'u-admin' ? { ...x, twofa: true } : x)))
    renderApp('/')
    expect(await screen.findByRole('heading', { level: 1 })).toBeInTheDocument()
    expect(ask()).toBeNull()
  })
})
