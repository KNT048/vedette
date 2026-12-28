// Settings, AI: "AI on your logs" (S-AI-1, S-AI-4): the switch, where the lines go, the models that read them with their test, what
// watching costs; and the notice after an update.
import { act, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { expectNoA11yViolations, renderApp } from '@/test/render'
import { server } from '@/test/server'
import { aiAssignStore, aiProfilesStore, modulesStore } from '@/mocks/stores'
import { aiLogsStore, logTestStore } from './logMocks'

vi.setConfig({ testTimeout: 30_000 })
afterEach(() => { server.events.removeAllListeners(); vi.useRealTimers() })

const open = async () => {
  renderApp('/settings/ai')
  const group = await screen.findByRole('region', { name: 'AI on your logs' })
  await within(group).findByRole('list', { name: 'Models that read log lines' })
  return group
}
const rows = (group: HTMLElement) => within(within(group).getByRole('list', { name: 'Models that read log lines' })).getAllByRole('listitem')
const theSwitch = () => screen.getByRole('switch', { name: 'Let the AI read log lines' })

describe('ai: settings, AI on your logs', () => {
  it('says where the lines go, which model does what with its test, and what watching costs', async () => {
    const group = await open()
    expect(theSwitch()).toBeChecked()
    expect(group).toHaveTextContent('Lines go to Company Ollama server (inside your network).')
    expect(group).toHaveTextContent('When it does not answer: Claude Haiku (in the cloud) and Claude Sonnet (in the cloud).')
    expect(group).toHaveTextContent('Masking is best effort.')
    const [ollama, haiku] = rows(group)
    expect(ollama).toHaveTextContent('qwen3:8b')
    expect(ollama).toHaveTextContent('AI watch and AI check')
    expect(ollama).toHaveTextContent('Passed')
    expect(ollama).toHaveTextContent('It called 5 of 5 break-ins and none of 4 ordinary days.')
    expect(haiku).toHaveTextContent('Fallback of AI watch')
    expect(haiku).toHaveTextContent('Not tested')
    await waitFor(() => expect(group).toHaveTextContent('About 6 looks a day, about 1.4M tokens a month.'))
    await expectNoA11yViolations()
  })

  it('names the model of the questions too, which also gets lines, once', async () => {
    aiAssignStore.update((a) => ({ ...a, jobs: { ...a.jobs, 'log-digest': { primary: 'p-ollama', fallback: null }, 'log-investigate': { primary: 'p-ollama', fallback: null }, 'ask-my-data': { primary: 'p-sonnet', fallback: 'p-haiku' } } }))
    const group = await open()
    expect(group).toHaveTextContent('Lines go to Company Ollama server (inside your network). Questions that need lines can send them to Claude Sonnet (in the cloud) and Claude Haiku (in the cloud).')
  })

  it('says nothing more when questions use the same model', async () => {
    aiAssignStore.update((a) => ({ ...a, jobs: { ...a.jobs, 'ask-my-data': { primary: 'p-ollama', fallback: null } } }))
    const group = await open()
    expect(group).not.toHaveTextContent('Questions that need lines')
  })

  it('switching it off saves at once; the tests and the costs go with it', async () => {
    const group = await open()
    await waitFor(() => expect(theSwitch()).toBeEnabled())
    await userEvent.click(theSwitch())
    await waitFor(() => expect(aiLogsStore.get().on).toBe(false))
    await waitFor(() => expect(within(group).queryByRole('list', { name: 'Models that read log lines' })).toBeNull())
    expect(group).toHaveTextContent('Nothing reads your log lines.')
    expect(group).not.toHaveTextContent('looks a day')
  })

  it('Test again runs the test and the page asks until it is done', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    const wait = (ms: number) => act(async () => { await vi.advanceTimersByTimeAsync(ms) })
    const u = userEvent.setup({ advanceTimers: vi.advanceTimersByTime })
    const group = await open()
    await u.click(within(group).getByRole('button', { name: 'Test again: Claude Haiku' }))
    await waitFor(() => expect(rows(group)[1]).toHaveTextContent('Testing'))
    await wait(5_100)
    await waitFor(() => expect(rows(group)[1]).toHaveTextContent('Passed'))
  })

  it('a test that failed says what was missed, one too slow or reading too little says so', async () => {
    logTestStore.update((m) => ({ ...m,
      'p-ollama': { state: 'failed', at: new Date().toISOString(), caught: 2, attacks: 5, false_calls: 0, ordinary: 4, text: 'It missed 3 of 5 break-ins. Choose a stronger model.' },
      'p-haiku': { state: 'reads_too_little', at: new Date().toISOString(), caught: 0, attacks: 0, false_calls: 0, ordinary: 0, text: 'It reads at most 4,096 tokens at once.' } }))
    const group = await open()
    expect(rows(group)[0]).toHaveTextContent('Not good enough')
    expect(rows(group)[0]).toHaveTextContent('It missed 3 of 5 break-ins. Choose a stronger model.')
    expect(rows(group)[1]).toHaveTextContent('Reads too little')
  })

  it('a job without a model says so, with the way to choose one', async () => {
    aiAssignStore.update((a) => ({ ...a, jobs: { ...a.jobs, 'log-investigate': { primary: null, fallback: null } } }))
    const group = await open()
    expect(group).toHaveTextContent('AI check has no model.')
    expect(within(group).getByRole('link', { name: 'Choose a model for AI check' })).toHaveAttribute('href', '/settings/ai#ai-job-log-investigate')
  })

  it('with no model at all there is nothing to test and no cost', async () => {
    aiProfilesStore.set([])
    renderApp('/settings/ai')
    const group = await screen.findByRole('region', { name: 'AI on your logs' })
    await waitFor(() => expect(group).toHaveTextContent('Add an AI model above first.'))
    expect(within(group).queryByRole('list')).toBeNull()
  })
})

describe('ai: the notice after an update', () => {
  const notice = async () => (await screen.findByText('The AI now reads log lines')).closest<HTMLElement>('[role="status"]')!

  it('tells an administrator once where the lines go, and Turn off switches it off', async () => {
    aiLogsStore.set({ on: true, notice: true })
    renderApp('/')
    const n = await notice()
    expect(n).toHaveTextContent('It watches for break-ins. The lines go to Company Ollama server, or to Claude Haiku or Claude Sonnet when that does not answer, and it works on its own within your monthly budget.')
    await userEvent.click(within(n).getByRole('button', { name: 'Turn off' }))
    await waitFor(() => expect(aiLogsStore.get()).toEqual({ on: false, notice: false }))
    await waitFor(() => expect(screen.queryByText('The AI now reads log lines')).toBeNull())
  })

  it('names the model of the questions too', async () => {
    aiLogsStore.set({ on: true, notice: true })
    aiAssignStore.update((a) => ({ ...a, jobs: { ...a.jobs, 'log-digest': { primary: 'p-ollama', fallback: null }, 'log-investigate': { primary: 'p-ollama', fallback: null }, 'ask-my-data': { primary: 'p-sonnet', fallback: null } } }))
    renderApp('/')
    expect(await notice()).toHaveTextContent('Questions that need lines can send them to Claude Sonnet.')
  })

  it('waits while nothing can read log lines', async () => {
    aiLogsStore.set({ on: true, notice: true })
    modulesStore.update((m) => m.map((x) => (x.id === 'logs' ? { ...x, enabled: false } : x)))
    let answered = false
    server.events.on('response:mocked', ({ request }) => { if (request.url.endsWith('/ai/config')) answered = true })
    renderApp('/')
    await waitFor(() => expect(answered).toBe(true))
    await act(() => new Promise((r) => setTimeout(r, 200)))
    expect(screen.queryByText('The AI now reads log lines')).toBeNull()
  })

  it('OK closes it and leaves it on', async () => {
    aiLogsStore.set({ on: true, notice: true })
    renderApp('/')
    await userEvent.click(within(await notice()).getByRole('button', { name: 'OK' }))
    await waitFor(() => expect(aiLogsStore.get()).toEqual({ on: true, notice: false }))
    await waitFor(() => expect(screen.queryByText('The AI now reads log lines')).toBeNull())
  })

  it('only an administrator is told', async () => {
    aiLogsStore.set({ on: true, notice: true })
    renderApp('/', { role: 'operator' })
    await screen.findByRole('heading', { level: 1, name: /^Today/ })
    await new Promise((r) => setTimeout(r, 50))
    expect(screen.queryByText('The AI now reads log lines')).toBeNull()
  })
})
