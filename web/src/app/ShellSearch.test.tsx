// The top bar's search: pages, settings, things to do and the lookup, all from ⌘K.
import { beforeEach, describe, expect, it } from 'vitest'
import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { expectNoA11yViolations, renderApp } from '@/test/render'
import { modulesStore } from '@/mocks/stores'

const field = () => screen.findByRole('combobox', { name: 'Search this box' })
const list = () => screen.findByRole('listbox', { name: 'Pages, actions and lookups' })
const names = async () => within(await list()).getAllByRole('option').map((o) => o.textContent)

beforeEach(() => localStorage.clear())

describe('the search of the shell', () => {
  it('opens with Ctrl+K on the pages opened last and the things to do; Esc leaves it', async () => {
    const u = userEvent.setup()
    localStorage.setItem('vedette.recent.u-admin', JSON.stringify(['/devices', '/settings/users', '/gone']))
    renderApp('/')
    const box = await field()
    expect(box).toHaveAttribute('aria-expanded', 'false')
    await waitFor(async () => { await u.keyboard('{Control>}k{/Control}'); expect(await names()).toEqual(['DevicesAssets', 'UsersSettings', 'Add a device', 'Scan now', 'Add a log source', 'Back up now']) })
    expect(box).toHaveFocus()
    await expectNoA11yViolations()
    await u.keyboard('{Escape}')
    expect(screen.queryByRole('listbox')).toBeNull()
    expect(box).not.toHaveFocus()
  })

  it('a page name opens the page; a product, an address or a CVE is still looked up by Enter', async () => {
    const u = userEvent.setup()
    renderApp('/')
    const box = await field()
    await u.type(box, 'dev')
    expect((await names())[0]).toBe('DevicesAssets')
    await u.clear(box)
    await u.type(box, 'qnap')
    expect(await names()).toEqual(['Look up “qnap” on this box'])
    await u.clear(box)
    await u.type(box, 'smtp')
    expect(await names()).toEqual(['Look up “smtp” on this box', 'Alert channelsSettings'])
    await u.clear(box)
    await u.type(box, 'cve-2022-27593{Enter}')
    expect(await screen.findByRole('heading', { level: 1, name: /CVE-2022-27593/ })).toBeInTheDocument()
    expect(box).toHaveValue('')
  })

  it('arrows choose and Enter opens; an action opens the dialog where it is done', async () => {
    const u = userEvent.setup()
    renderApp('/')
    await u.type(await field(), 'add')
    await list()
    const options = screen.getAllByRole('option')
    expect(options.map((o) => o.textContent)).toEqual(['Add a device', 'Add a log source', 'Look up “add” on this box', 'Box networkSettings'])
    await u.keyboard('{ArrowDown}{ArrowUp}')
    expect(options[0]).toHaveAttribute('aria-selected', 'true')
    expect(await field()).toHaveAttribute('aria-activedescendant', options[0]!.id)
    await u.keyboard('{Enter}')
    expect(await screen.findByRole('dialog', { name: 'Add a device' })).toBeInTheDocument()
  })

  it('offers only what the person may open: a viewer gets no action, a module that is off no page', async () => {
    const u = userEvent.setup()
    modulesStore.update((l) => l.map((m) => (m.id === 'logs' ? { ...m, enabled: false } : m)))
    renderApp('/', { role: 'viewer' })
    const box = await field()
    await u.type(box, 'add a')
    expect(await names()).not.toContain('Add a device')
    await u.clear(box)
    await u.type(box, 'logs')
    expect(await names()).toEqual(['Look up “logs” on this box'])
  })

  it('typed words answer Enter after the list has closed', async () => {
    const u = userEvent.setup()
    renderApp('/')
    const box = await field()
    await u.type(box, 'qnap{Tab}')
    expect(screen.queryByRole('listbox')).toBeNull()
    await u.tab({ shift: true })
    expect(box).toHaveFocus()
    await u.keyboard('{Enter}')
    expect(await screen.findByRole('heading', { level: 1, name: /search/i })).toBeInTheDocument()
  })

  it('an operator is not offered the network scan, which only an administrator starts', async () => {
    const u = userEvent.setup()
    renderApp('/', { role: 'operator' })
    await u.type(await field(), 'scan')
    expect(await names()).not.toContain('Scan now')
    expect(await names()).toContain('ScansAssets')
  })

  it('an action works from its own page too', async () => {
    const u = userEvent.setup()
    renderApp('/devices')
    await screen.findByRole('heading', { level: 1, name: 'Devices' })
    await u.type(await field(), 'add a dev{Enter}')
    expect(await screen.findByRole('dialog', { name: 'Add a device' })).toBeInTheDocument()
  })

  it('a press outside closes the list and keeps what was typed', async () => {
    const u = userEvent.setup()
    renderApp('/')
    const box = await field()
    await u.type(box, 'dev')
    await list()
    await u.click(document.body)
    expect(screen.queryByRole('listbox')).toBeNull()
    expect(box).toHaveValue('dev')
  })
})
