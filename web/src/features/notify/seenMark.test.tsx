// A message that did not arrive can be marked as seen: it leaves the top bar and Home until another one fails (INV-37).
import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { expect, it } from 'vitest'
import { renderApp } from '@/test/render'

const T = { timeout: 8000 }
const overview = async () => ((await (await fetch(`${location.origin}/api/v1/findings/overview`)).json()) as { alerts: { failed: number; seen: number; last_failed_at: string | null } }).alerts

it('Mark as seen in the top bar takes the warning away, Undo brings it back', async () => {
  const u = userEvent.setup()
  renderApp('/', { role: 'operator' })
  const chip = await screen.findByRole('button', { name: /alerts not sent this week/ }, T)
  const { failed } = await overview()
  expect(failed).toBeGreaterThan(0)
  await u.click(chip)
  const pane = await screen.findByRole('dialog', { name: 'How Vedette keeps watch' })
  await u.click(within(pane).getByRole('button', { name: 'Mark as seen' }))
  await waitFor(() => expect(screen.queryByRole('button', { name: /alerts not sent this week/ })).toBeNull(), T)
  expect(await within(pane).findByText(new RegExp(`${failed} not sent \\(seen\\)`))).toBeInTheDocument()
  expect(within(pane).queryByRole('button', { name: 'Mark as seen' })).toBeNull()
  expect(await overview()).toMatchObject({ failed: 0, seen: failed, last_failed_at: null })
  await u.click(await screen.findByRole('button', { name: 'Undo' }))
  await waitFor(async () => expect(await overview()).toMatchObject({ failed, seen: 0 }), T)
})

it('a viewer sees the count and no button', async () => {
  renderApp('/', { role: 'viewer' })
  await userEvent.click(await screen.findByRole('button', { name: /alerts not sent this week/ }, T))
  expect(within(await screen.findByRole('dialog', { name: 'How Vedette keeps watch' })).queryByRole('button', { name: 'Mark as seen' })).toBeNull()
})

it('Delivery history marks one message, says who, and takes it back', async () => {
  const u = userEvent.setup()
  renderApp('/settings/channels/history?result=failed', { role: 'admin' })
  const one = (await screen.findAllByRole('button', { name: /^Mark as seen: / }, T))[0]!
  await u.click(one)
  expect(await screen.findByText(/^Marked as seen by /, undefined, T)).toBeInTheDocument()
  await u.click(screen.getByRole('button', { name: /^Take back the seen mark: / }))
  await waitFor(() => expect(screen.queryByText(/^Marked as seen by /)).toBeNull(), T)
  await u.click(screen.getByRole('button', { name: /^Mark \d+ failed as seen$/ }))
  await waitFor(() => expect(screen.queryAllByRole('button', { name: /^Mark as seen: / })).toHaveLength(0), T)
  await u.click((await screen.findAllByRole('button', { name: 'Undo' })).at(-1)!) // the sample data keeps marks between tests
  await waitFor(() => expect(screen.queryAllByRole('button', { name: /^Mark as seen: / })).not.toHaveLength(0), T)
})

it('the button for all marks only what is on screen: none while a search narrows the table', async () => {
  const u = userEvent.setup()
  renderApp('/settings/channels/history?result=failed', { role: 'admin' })
  expect(await screen.findByRole('button', { name: /^Mark \d+ failed as seen$/ }, T)).toBeInTheDocument()
  await u.type(screen.getByRole('searchbox', { name: 'Search messages and recipients' }), 'nothing like this')
  await waitFor(() => expect(screen.queryByRole('button', { name: /^Mark \d+ failed as seen$/ })).toBeNull())
})
