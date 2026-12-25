// The trigger "Vedette's own problems": the settings say which problems each level holds, and whether the rule sends it (INV-44).
import { screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { expect, it } from 'vitest'
import { renderApp } from '@/test/render'

it('lists what each level holds and follows the lowest severity chosen', async () => {
  const u = userEvent.setup()
  renderApp('/settings/channels?tab=settings')
  const main = await screen.findByRole('main')
  await u.click(await within(main).findByRole('button', { name: 'Which problems are at each level' }, { timeout: 8000 }))
  const list = within(main).getByRole('group', { name: 'Problems of Vedette itself by level' })
  expect(within(list).getByText('The backup failed')).toBeInTheDocument()
  expect(within(list).getByText('A log source went silent (a firewall)')).toBeInTheDocument()
  expect(within(list).getByText(/^Medium:/)).toHaveTextContent('Incidents only')
  await u.selectOptions(within(main).getByLabelText("Lowest severity that sends for Vedette's own problems"), 'medium')
  expect(within(list).getByText(/^Medium:/)).toHaveTextContent('sends a message')
  expect(within(list).getByText(/^Low:/)).toHaveTextContent('Incidents only')
})
