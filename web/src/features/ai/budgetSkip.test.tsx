// S-AI-4: the 80 % budget warning can be skipped until the budget renews; so can the "used up" notice, each on its own.
import { describe, expect, it } from 'vitest'
import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { renderApp } from '@/test/render'
import { aiConfigStore, aiRunsStore, sessionStore } from '@/mocks/stores'

/** The box's budget with `used` of its 100,000,000 tokens spent (large, so the sample calls of the month do not count). */
function budget(used: number) {
  sessionStore.set({ userId: 'u-admin' })
  aiConfigStore.update((c) => ({ ...c, monthly_budget: 100_000_000 }))
  aiRunsStore.set([{ id: 'run-1', ts: new Date().toISOString(), skill: 'ask-my-data', model: 'claude-haiku-5-5', tokens_in: used - 100, tokens_out: 100, status: 'ok', profile: 'Claude Haiku' }])
}
/** The key the page uses: it carries the day the budget renews. */
const renewsOn = async () => ((await (await fetch(`${location.origin}/api/v1/ai/config`)).json()) as { renews_on: string }).renews_on
const T = { timeout: 8000 }
const raise = () => screen.findByRole('link', { name: 'Raise the AI budget' }, T)
/** The Skip beside that link: a profile at its own limit has one too. */
const skip = async () => within((await raise()).parentElement!).getByRole('button', { name: 'Skip' })

describe('skipping the AI budget warning', () => {
  it('at 80 % Skip hides it', async () => {
    budget(85_000_000)
    renderApp('/')
    await raise()
    await userEvent.click(await skip())
    await waitFor(() => expect(screen.queryByRole('link', { name: 'Raise the AI budget' })).toBeNull())
  })

  it('at 100 % a skipped warning does not hide it; its own Skip does', async () => {
    budget(100_000_000)
    await fetch(`${location.origin}/api/v1/core/skips`, { method: 'POST', body: JSON.stringify({ key: `ai_budget:box:${await renewsOn()}`, skip: true }) })
    renderApp('/')
    await raise()
    await userEvent.click(await skip())
    await waitFor(() => expect(screen.queryByRole('link', { name: 'Raise the AI budget' })).toBeNull())
  })
})
