import { describe, expect, it } from 'vitest'
import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { renderApp } from '@/test/render'
import { aiConfigStore, sessionStore } from '@/mocks/stores'
import { aiLimitsStore } from './mocks'

describe('ai: safety limits (S-AI-4)', () => {
  it('Settings shows the limits on by default; any number or off is saved, also with an unlimited budget; a bad number is caught at the field', async () => {
    sessionStore.set({ userId: 'u-admin' })
    aiConfigStore.update((c) => ({ ...c, monthly_budget: null }))
    const user = userEvent.setup()
    renderApp('/settings/ai?tab=budgets')
    const form = await screen.findByRole('form', { name: 'Budgets and limits' })
    expect(within(form).getByLabelText('Tokens a run')).toHaveValue(2_000_000)
    expect(within(form).getByLabelText('Tokens a conversation')).toHaveValue(3_000_000)
    expect(within(form).getByLabelText('Runs a day')).toHaveValue(5)
    expect(within(form).getByLabelText('Tokens an hour')).toHaveValue(5_000_000)
    const run = within(form).getByLabelText('Tokens a run')
    await user.clear(run)
    await user.type(run, '0')
    await user.click(within(form).getByRole('button', { name: 'Save changes' }))
    expect(await within(form).findByText('Enter a whole number of tokens, at least 1.')).toBeInTheDocument()
    await user.clear(run)
    await user.type(run, '40000000')
    await user.click(within(form).getByRole('switch', { name: 'Runs a day on the same input' }))
    expect(within(form).queryByLabelText('Runs a day')).toBeNull()
    await user.click(within(form).getByRole('button', { name: 'Save changes' }))
    await waitFor(() => expect(aiLimitsStore.get()).toMatchObject({ run_limit: 40_000_000, conversation_limit: 3_000_000, repeat_limit: null, hourly_limit: 5_000_000 }))
    expect(aiConfigStore.get().monthly_budget).toBeNull() // saving the limits keeps the budget as it is
  })

  it('background jobs paused by the hourly limit: Home says so and an administrator resumes them; another person is told to ask one', async () => {
    aiLimitsStore.update((l) => ({ ...l, paused: { at: '2026-11-30T08:00:00.000Z', tokens: 6_200_000, limit: 5_000_000 } }))
    const v = renderApp('/', { role: 'operator' })
    expect(await screen.findByText('Background AI jobs are paused')).toBeInTheDocument()
    expect(screen.getByText(/used 6,200,000 AI tokens in an hour, more than the hourly limit of 5,000,000/)).toBeInTheDocument()
    expect(screen.getByText('An admin can resume them in Settings, AI, Budgets and limits.')).toBeInTheDocument()
    v.unmount()
    const user = userEvent.setup()
    renderApp('/')
    await user.click(await screen.findByRole('button', { name: 'Resume background jobs' }))
    await waitFor(() => expect(aiLimitsStore.get().paused).toBeNull())
    await waitFor(() => expect(screen.queryByText('Background AI jobs are paused')).toBeNull())
  })
})
