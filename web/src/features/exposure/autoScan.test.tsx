// A target's automatic scans: none until an administrator sets them up (checks, then when), their light said with a word on every tab,
// the risky checks behind a ticked sentence, and the way from a just-proven target to its first scan or its automatic scans.
import { describe, expect, it } from 'vitest'
import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { expectNoA11yViolations, renderApp } from '@/test/render'
import { usersStore } from '@/mocks/stores'
import { schedulesStore } from '@/features/core/schedulesMock'
import { exposureTreeStore } from './mocks'

const T = { timeout: 4000 }
const nodeOf = (id: string) => exposureTreeStore.get().find((n) => n.id === id)!
const card = () => screen.findByRole('region', { name: /^Automatic scans/ })

describe('automatic scans: the card and the line under the header', () => {
  it('not set up: every tab says so with the way there; the card says what that misses and offers Set up', async () => {
    renderApp('/exposure/xt-12')
    const line = await screen.findByTestId('auto-line', undefined, T)
    expect(line).toHaveTextContent('Not scanned automaticallySet up')
    expect(within(line).getByRole('link', { name: 'Set up' })).toHaveAttribute('href', expect.stringContaining('tab=scans#auto-scan'))
    await userEvent.click(screen.getByRole('tab', { name: 'Scans' }))
    const c = await card()
    expect(c).toHaveTextContent('Not scanned automatically. New exploited vulnerabilities here are only found when you scan.')
    expect(within(c).getByRole('button', { name: 'Set up automatic scans' })).toBeEnabled()
    expect(screen.queryByTestId('auto-line')).toBeNull() // the card says it on this tab
    await expectNoA11yViolations()
  })

  it('on, with risky checks: the word beside the dot, the rule, the checks with the amber tag, and the next start', async () => {
    renderApp('/exposure/xt-11?tab=scans')
    const c = await card()
    const state = within(c).getByText('On')
    expect(state).toHaveClass('text-ink') // the word, not the colour alone
    await waitFor(() => expect(within(c).getByTestId('auto-summary')).toHaveTextContent(/Every 3 days at 02:30.*·Safe checks \+ OpenVAS/))
    expect(within(c).getByText('Risky checks on')).toBeInTheDocument()
    expect(within(c).getByTestId('auto-detail')).toHaveTextContent(/^Next scan \w{3}, \d{1,2} \w{3} 20\d\d/)
  })

  it('on hold: the box\'s reason in amber, on the card and under the header', async () => {
    renderApp('/exposure/xt-13?tab=issues')
    const line = await screen.findByTestId('auto-line', undefined, T)
    expect(within(line).getByText('On hold')).toHaveClass('text-warn')
    expect(line).toHaveTextContent('shop.example.net has no ownership proof, so automatic scans do not start.')
    await userEvent.click(screen.getByRole('tab', { name: 'Scans' }))
    expect(within(await card()).getByTestId('auto-detail')).toHaveClass('text-warn')
  })

  it('failed: red, with the box\'s reason and a link straight to the run', async () => {
    renderApp('/exposure/xt-14?tab=scans')
    const c = await card()
    expect(within(c).getByText('Failed')).toHaveClass('text-danger')
    const detail = within(c).getByTestId('auto-detail')
    expect(detail).toHaveTextContent('Last automatic scan failed: The box no longer reached the Internet through this address when the scan started.')
    expect(within(detail).getByRole('link', { name: 'Open the run' })).toHaveAttribute('href', '/runs/run-x14-1')
    await waitFor(() => expect(within(c).getByTestId('auto-summary')).toHaveTextContent(/Weekly on Mon at 02:30.*·Safe checks \+ OpenVAS/))
    expect(within(c).queryByText('Risky checks on')).toBeNull()
  })

  it('turned off: Off, and nothing about a next start', async () => {
    schedulesStore.update((all) => ({ ...all, 'exposure.target:xt-11': { ...all['exposure.target:xt-11']!, enabled: false } }))
    renderApp('/exposure/xt-11?tab=scans')
    const c = await card()
    expect(within(c).getByText('Off')).toBeInTheDocument()
    expect(c).toHaveTextContent('Turned off: the box does not scan this target by itself until they are turned on.')
    expect(c).not.toHaveTextContent('Next scan')
  })

  it('anyone but an administrator reads them and cannot set them up', async () => {
    renderApp('/exposure/xt-12?tab=scans', { role: 'operator' })
    const c = await card()
    expect(within(c).getByRole('button', { name: 'Set up automatic scans' })).toBeDisabled()
    expect(within(c).getByText('Requires Admin role')).toBeInTheDocument()
  })
})

describe('automatic scans: the drawer', () => {
  it('first setup is two steps: safe checks with OpenVAS, then weekly on Monday at 02:30 in the scan window; the answer gives the first start', async () => {
    renderApp('/exposure/xt-12?tab=scans')
    await userEvent.click(within(await card()).getByRole('button', { name: 'Set up automatic scans' }))
    const drawer = await screen.findByRole('dialog', { name: 'Automatic scans for git.example.com' })
    expect(drawer).toHaveTextContent('Step 1 of 2')
    expect(within(drawer).getByRole('switch', { name: 'OpenVAS for this target' })).toBeChecked()
    for (const name of ['Denial-of-service checks', 'Password guessing and default logins', 'Active web attacks', 'Exploit checks that may change data']) expect(within(drawer).getByRole('switch', { name })).not.toBeChecked()
    expect(within(drawer).getByRole('heading', { name: 'Risky checks (run while nobody is watching)' })).toBeInTheDocument()
    expect(within(drawer).queryByRole('button', { name: 'Turn on automatic scans' })).toBeNull()
    await userEvent.click(within(drawer).getByRole('button', { name: 'Next' }))
    expect(drawer).toHaveTextContent('Step 2 of 2')
    expect(within(drawer).getByRole('heading', { name: 'When' })).toHaveFocus()
    expect(within(drawer).getByText(/Runs only inside this box's scan window\./)).toBeInTheDocument()
    expect(within(drawer).getByRole('link', { name: 'Scan policy' })).toHaveAttribute('href', '/scans?tab=policy#window')
    expect(within(drawer).getByRole('checkbox', { name: 'Monday' })).toBeChecked()
    expect(within(drawer).getByLabelText('At')).toHaveValue('02:30')
    expect(await within(drawer).findByText(/^Next starts/, undefined, T)).toBeInTheDocument()
    await userEvent.click(within(drawer).getByRole('button', { name: 'Back' }))
    expect(drawer).toHaveTextContent('Step 1 of 2')
    await userEvent.click(within(drawer).getByRole('button', { name: 'Next' }))
    await userEvent.click(within(drawer).getByRole('button', { name: 'Turn on automatic scans' }))
    expect(await screen.findByText(/^Automatic scans of git\.example\.com are on\. First scan Mon, /)).toBeInTheDocument()
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull())
    const c = await card()
    expect(within(c).getByText('On')).toBeInTheDocument()
    expect(within(c).getByTestId('auto-summary')).toHaveTextContent('Safe checks + OpenVAS')
    expect(schedulesStore.get()['exposure.target:xt-12']).toMatchObject({ enabled: true, rule: { freq: 'weekly', weekdays: [1], at_time: '02:30', window: 'global' } })
    expect(nodeOf('xt-12').auto).toMatchObject({ checks: { dos: false, logins: false, web_active: false, data_change: false, openvas: true }, ack: null })
  })

  it('a data-changing check asks for the sentence to be ticked before anything can be saved; it is stored as shown', async () => {
    usersStore.update((l) => l.map((u) => (u.id === 'u-admin' ? { ...u, twofa: true } : u)))
    renderApp('/exposure/xt-12?tab=scans')
    await userEvent.click(within(await card()).getByRole('button', { name: 'Set up automatic scans' }))
    const drawer = await screen.findByRole('dialog', { name: 'Automatic scans for git.example.com' })
    expect(within(drawer).queryByRole('checkbox')).toBeNull()
    await userEvent.click(within(drawer).getByRole('switch', { name: 'Exploit checks that may change data' }))
    const tick = within(drawer).getByRole('checkbox', { name: /^I understand these checks run while nobody is watching and may crash services, lock accounts, or delete or change data on git\.example\.com\./ })
    expect(within(drawer).getByRole('button', { name: 'Next' })).toBeDisabled()
    await userEvent.click(tick)
    await userEvent.click(within(drawer).getByRole('button', { name: 'Next' }))
    await userEvent.click(within(drawer).getByRole('button', { name: 'Turn on automatic scans' }))
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull())
    expect(nodeOf('xt-12').auto?.ack).toMatchObject({ by: 'admin@acme.example', text: expect.stringContaining('deleted a whole application database') })
    expect(within(await card()).getByText('Risky checks on')).toBeInTheDocument()
  })

  it('without two-step sign-in the risky checks are refused in the drawer, with the way there', async () => {
    usersStore.update((l) => l.map((u) => (u.id === 'u-admin' ? { ...u, twofa: false } : u)))
    renderApp('/exposure/xt-12?tab=scans')
    await userEvent.click(within(await card()).getByRole('button', { name: 'Set up automatic scans' }))
    const drawer = await screen.findByRole('dialog', { name: 'Automatic scans for git.example.com' })
    await userEvent.click(within(drawer).getByRole('switch', { name: 'Denial-of-service checks' }))
    await userEvent.click(within(drawer).getByRole('checkbox', { name: /^I understand/ }))
    await userEvent.click(within(drawer).getByRole('button', { name: 'Next' }))
    await userEvent.click(within(drawer).getByRole('button', { name: 'Turn on automatic scans' }))
    const alert = await within(drawer).findByRole('alert')
    expect(alert).toHaveTextContent('Turn on two-step sign-in for your account first')
    expect(within(alert).getByRole('link', { name: 'Turn on two-step sign-in' })).toHaveAttribute('href', '/settings/account?tab=sign-in#two-step')
    expect(nodeOf('xt-12').auto).toBeUndefined()
  })

  it('editing is one page: a stored confirmation is not asked again until a risky check is newly turned on', async () => {
    renderApp('/exposure/xt-11?tab=scans')
    await userEvent.click(within(await card()).getByRole('button', { name: 'Edit the automatic scans of example.com' }))
    const drawer = await screen.findByRole('dialog', { name: 'Automatic scans for example.com' })
    expect(drawer).not.toHaveTextContent('Step 1 of 2')
    expect(within(drawer).getByRole('switch', { name: 'Automatic scans on' })).toBeChecked()
    expect(within(drawer).getByRole('heading', { name: 'When' })).toBeInTheDocument()
    expect(within(drawer).getByRole('switch', { name: 'Password guessing and default logins' })).toBeChecked()
    expect(within(drawer).getByText(/^Confirmed by admin@example\.com on /)).toBeInTheDocument()
    expect(within(drawer).queryByRole('checkbox', { name: /^I understand/ })).toBeNull()
    await userEvent.click(within(drawer).getByRole('switch', { name: 'Denial-of-service checks' }))
    expect(within(drawer).getByRole('checkbox', { name: /^I understand/ })).not.toBeChecked()
    expect(within(drawer).getByRole('button', { name: 'Save' })).toBeDisabled()
    await userEvent.click(within(drawer).getByRole('switch', { name: 'Denial-of-service checks' }))
    expect(within(drawer).getByRole('button', { name: 'Save' })).toBeEnabled()
  })

  it('turning them off is never held by the tick, even with a risky check newly on; on again it asks for it', async () => {
    renderApp('/exposure/xt-11?tab=scans')
    await userEvent.click(within(await card()).getByRole('button', { name: 'Edit the automatic scans of example.com' }))
    let drawer = await screen.findByRole('dialog', { name: 'Automatic scans for example.com' })
    await userEvent.click(within(drawer).getByRole('switch', { name: 'Denial-of-service checks' }))
    expect(within(drawer).getByRole('button', { name: 'Save' })).toBeDisabled()
    await userEvent.click(within(drawer).getByRole('switch', { name: 'Automatic scans on' }))
    expect(within(drawer).getByRole('button', { name: 'Save' })).toBeEnabled()
    await userEvent.click(within(drawer).getByRole('button', { name: 'Save' }))
    expect(await screen.findByText('Automatic scans of example.com are turned off.')).toBeInTheDocument()
    expect(nodeOf('xt-11').auto?.checks.dos).toBe(true)
    await userEvent.click(within(await card()).getByRole('button', { name: 'Edit the automatic scans of example.com' }))
    drawer = await screen.findByRole('dialog', { name: 'Automatic scans for example.com' })
    await userEvent.click(within(drawer).getByRole('switch', { name: 'Automatic scans on' }))
    expect(within(drawer).getByRole('button', { name: 'Save' })).toBeDisabled()
  })

  it('turned off from the drawer: the answer says so; Remove asks first, then the card is back to Set up', async () => {
    renderApp('/exposure/xt-11?tab=scans')
    await userEvent.click(within(await card()).getByRole('button', { name: 'Edit the automatic scans of example.com' }))
    let drawer = await screen.findByRole('dialog', { name: 'Automatic scans for example.com' })
    await userEvent.click(within(drawer).getByRole('switch', { name: 'Automatic scans on' }))
    await userEvent.click(within(drawer).getByRole('button', { name: 'Save' }))
    expect(await screen.findByText('Automatic scans of example.com are turned off.')).toBeInTheDocument()
    expect(within(await card()).getByText('Off')).toBeInTheDocument()
    await userEvent.click(within(await card()).getByRole('button', { name: 'Edit the automatic scans of example.com' }))
    drawer = await screen.findByRole('dialog', { name: 'Automatic scans for example.com' })
    await userEvent.click(within(drawer).getByRole('button', { name: 'Remove automatic scans' }))
    const confirm = await screen.findByRole('dialog', { name: 'Remove the automatic scans of example.com?' })
    await userEvent.click(within(confirm).getByRole('button', { name: 'Remove automatic scans' }))
    expect(await screen.findByText('Automatic scans of example.com removed.')).toBeInTheDocument()
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull())
    expect(within(await card()).getByRole('button', { name: 'Set up automatic scans' })).toBeInTheDocument()
    expect(schedulesStore.get()['exposure.target:xt-11']).toBeUndefined()
  })

  it('a rule the schedule refuses is said at its field, and nothing is saved', async () => {
    renderApp('/exposure/xt-12?tab=scans')
    await userEvent.click(within(await card()).getByRole('button', { name: 'Set up automatic scans' }))
    const drawer = await screen.findByRole('dialog', { name: 'Automatic scans for git.example.com' })
    await userEvent.click(within(drawer).getByRole('button', { name: 'Next' }))
    await userEvent.click(within(drawer).getByRole('checkbox', { name: 'Monday' }))
    await userEvent.click(within(drawer).getByRole('button', { name: 'Turn on automatic scans' }))
    expect(await within(drawer).findByText('Choose at least one day of the week.')).toBeInTheDocument()
    expect(schedulesStore.get()['exposure.target:xt-12']).toBeUndefined()
  })
})

describe('automatic scans: the next step of a proven target', () => {
  it('once a typed IP is proven, the proof offers a first scan or automatic scans; Set up opens the drawer over the Scans tab', async () => {
    renderApp('/exposure/xt-15?tab=ownership')
    await userEvent.click(await screen.findByRole('button', { name: 'Check' }))
    const next = await screen.findByTestId('proof-next-steps')
    expect(within(next).getByRole('button', { name: 'Deep scan now' })).toBeEnabled()
    await userEvent.click(within(next).getByRole('button', { name: 'Set up automatic scans' }))
    expect(await screen.findByRole('dialog', { name: 'Automatic scans for 198.51.100.3' })).toBeInTheDocument()
    expect(screen.getByRole('tab', { name: 'Scans', selected: true, hidden: true })).toBeInTheDocument()
  })

  it('the Next step dialog opens the Scan drawer, once', async () => {
    renderApp('/exposure/xt-12?next=1')
    const dialog = await screen.findByRole('dialog', { name: 'Next step for git.example.com' })
    await userEvent.click(within(dialog).getByRole('button', { name: 'Deep scan now' }))
    expect(await screen.findByRole('dialog', { name: 'Scan git.example.com' })).toBeInTheDocument()
    expect(screen.queryByRole('dialog', { name: 'Next step for git.example.com' })).toBeNull()
  })
})
