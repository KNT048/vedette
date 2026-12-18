// Where shared research goes (Privacy flow 17): the relay address built into the release, or one an administrator sets, shown with which
// it is under Settings → Privacy and named next to the ticked box of first-run setup. A release with no built-in address sends nothing.
import { describe, expect, it } from 'vitest'
import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { http, HttpResponse } from 'msw'
import { renderApp } from '@/test/render'
import { server } from '@/test/server'
import { builtInRelayStore, MOCK_SETUP_CODE } from './mocks'

const BUILT_IN = 'https://relay.example.net'

async function communitySection() {
  return (await screen.findByRole('heading', { name: 'Shared research' })).closest('section')!
}

describe('the shared research relay address', () => {
  it('with no built-in address and none set, the page says nothing is sent and offers to set one', async () => {
    builtInRelayStore.set({ url: '' })
    renderApp('/settings/privacy')
    const section = await communitySection()
    expect(within(section).getByTestId('community-relay')).toHaveTextContent('No relay configured yet: nothing is sent.')
    expect(within(section).queryByTestId('community-relay-origin')).toBeNull()
    expect(within(section).getByTestId('community-last')).toHaveTextContent('No relay configured yet, so nothing has been sent.')
    expect(within(section).getByRole('button', { name: 'Set relay address' })).toBeInTheDocument()
  })

  it('a release with a built-in address shows it as built in; another address replaces it until the built-in one is chosen again', async () => {
    builtInRelayStore.set({ url: BUILT_IN })
    const u = userEvent.setup()
    renderApp('/settings/privacy')
    const section = await communitySection()
    expect(within(section).getByTestId('community-relay')).toHaveTextContent(BUILT_IN)
    expect(within(section).getByTestId('community-relay-origin')).toHaveTextContent('Built into Vedette')
    expect(within(section).getByRole('switch', { name: /Share researched product facts/ })).toBeChecked()
    expect(within(section).getByTestId('community-last')).toHaveTextContent(/Last sent /)
    // the software identifications' own run and feed, beside the research's
    expect(within(section).getByTestId('community-identity-last')).toHaveTextContent(/Software identifications last sent .*: 3 items, 3 accepted, 0 rejected\./)
    expect(within(section).getByTestId('community-identity-feed')).toHaveTextContent(/Identity feed 2026\.11\.29\.1 checked .*: 420 identifications, 2 usable here\./)

    await u.click(within(section).getByRole('button', { name: 'Use another address' }))
    let dialog = await screen.findByRole('dialog')
    expect(within(dialog).getByTestId('community-relay-builtin')).toHaveTextContent(`Shared research goes to the relay built into Vedette, ${BUILT_IN}, unless an address is set here.`)
    expect(within(dialog).getByLabelText('Relay address')).toHaveValue('')
    expect(within(dialog).queryByRole('button', { name: 'Use the built-in address' })).toBeNull()
    await u.type(within(dialog).getByLabelText('Relay address'), 'https://relay.example.org')
    await u.click(within(dialog).getByRole('button', { name: 'Save' }))
    await waitFor(() => expect(within(section).getByTestId('community-relay')).toHaveTextContent('https://relay.example.org'))
    expect(within(section).getByTestId('community-relay-origin')).toHaveTextContent('Set by an admin')

    await u.click(within(section).getByRole('button', { name: 'Change' }))
    dialog = await screen.findByRole('dialog')
    expect(within(dialog).getByLabelText('Relay address')).toHaveValue('https://relay.example.org')
    expect(within(dialog).queryByRole('button', { name: 'Remove address' })).toBeNull()
    await u.click(within(dialog).getByRole('button', { name: 'Use the built-in address' }))
    await waitFor(() => expect(within(section).getByTestId('community-relay')).toHaveTextContent(BUILT_IN))
    expect(within(section).getByTestId('community-relay-origin')).toHaveTextContent('Built into Vedette')
  })

  it('with sharing off nothing is sent, the built-in address still shown', async () => {
    builtInRelayStore.set({ url: BUILT_IN })
    const u = userEvent.setup()
    renderApp('/settings/privacy')
    const section = await communitySection()
    await u.click(within(section).getByRole('switch', { name: /Share researched product facts/ }))
    await waitFor(() => expect(within(section).getByTestId('community-last')).toHaveTextContent('Sharing is off: nothing is sent.'))
    expect(within(section).getByTestId('community-relay')).toHaveTextContent(BUILT_IN)
  })

  it('first-run setup: the sharing box is ticked and names where it sends, or that this version sends nothing', async () => {
    for (const url of [BUILT_IN, '']) {
      builtInRelayStore.set({ url })
      const u = userEvent.setup()
      const { unmount } = renderApp('/setup', { role: null, setupComplete: false })
      await u.click(await screen.findByRole('checkbox', { name: 'I have read, understood and agree to the terms of use' }))
      await u.click(screen.getByRole('button', { name: 'Continue' }))
      await u.type(await screen.findByLabelText('Organization name'), 'ABC Company')
      await u.type(screen.getByLabelText('Admin name'), 'Lan')
      await u.type(screen.getByLabelText('Sign-in email'), 'lan@abc.vn')
      await u.type(screen.getByLabelText('Password'), 'mot-cau-mat-khau-dai')
      await u.type(screen.getByLabelText('Repeat password'), 'mot-cau-mat-khau-dai')
      await u.type(screen.getByLabelText('Setup code'), MOCK_SETUP_CODE)
      await u.click(screen.getByRole('button', { name: 'Continue' }))
      expect(await screen.findByRole('heading', { level: 2, name: 'Network to watch' })).toBeInTheDocument()
      await u.click(screen.getByRole('checkbox', { name: /I confirm the networks above/ }))
      await u.click(screen.getByRole('button', { name: 'Continue' }))
      expect(await screen.findByRole('checkbox', { name: /Share what my AI researches about products/ })).toBeChecked()
      expect(await screen.findByTestId('setup-share-to')).toHaveTextContent(url
        ? `Sent at most once a day to the Vedette project's relay, ${url}, which publishes it publicly in github.com/KNT048/vedette-feed. Untick the box and nothing is sent.`
        : 'This version has no relay address built in, so nothing is sent until an admin sets one under Settings → Privacy.')
      unmount()
    }
  })

  it('first-run setup still shows the sharing box, with a neutral line, when the modules list cannot be read', async () => {
    server.use(http.get('*/api/v1/core/setup/modules', () => HttpResponse.json({ error: { code: 'internal', message: 'No.' } }, { status: 500 })))
    const u = userEvent.setup()
    renderApp('/setup', { role: null, setupComplete: false })
    await u.click(await screen.findByRole('checkbox', { name: 'I have read, understood and agree to the terms of use' }))
    await u.click(screen.getByRole('button', { name: 'Continue' }))
    await u.type(await screen.findByLabelText('Organization name'), 'ABC Company')
    await u.type(screen.getByLabelText('Admin name'), 'Lan')
    await u.type(screen.getByLabelText('Sign-in email'), 'lan@abc.vn')
    await u.type(screen.getByLabelText('Password'), 'mot-cau-mat-khau-dai')
    await u.type(screen.getByLabelText('Repeat password'), 'mot-cau-mat-khau-dai')
    await u.type(screen.getByLabelText('Setup code'), MOCK_SETUP_CODE)
    await u.click(screen.getByRole('button', { name: 'Continue' }))
    await u.type(await screen.findByLabelText('Range 1'), '192.168.10.0/24') // the detected range is not offered either
    await u.click(screen.getByRole('checkbox', { name: /I confirm the networks above/ }))
    await u.click(screen.getByRole('button', { name: 'Continue' }))
    expect(await screen.findByRole('checkbox', { name: /Share what my AI researches about products/ })).toBeChecked()
    expect(await screen.findByTestId('setup-share-to')).toHaveTextContent("Sends to the Vedette project's relay, which publishes it publicly in github.com/KNT048/vedette-feed. Untick the box and nothing is sent.")
  })
})
