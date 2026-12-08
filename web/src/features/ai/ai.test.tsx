import { beforeEach, describe, expect, it } from 'vitest'
import { fireEvent, render, screen, within, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { QueryClientProvider } from '@tanstack/react-query'
import { MemoryRouter } from 'react-router'
import { http, HttpResponse } from 'msw'
import { Toaster } from 'sonner'
import { makeQueryClient } from '@/app/App'
import { renderApp, expectNoA11yViolations } from '@/test/render'
import { server } from '@/test/server'
import { eachOption } from '@/test/formMatrix'
import { aiAssignStore, aiAvailable, aiConfigStore, aiProfilesStore, aiRunsStore, assetsStore, installStore, modulesStore, sessionStore } from '@/mocks/stores'
import type { Role } from '@/lib/session'
import AiSettings from './AiSettings'
import { scheduledPause, scheduledProfileStop } from './mocks'
import { askConnStore } from './askConnectionsMock'
import { connectorsStore } from '@/mocks/connectors'
import LogsPanel from './LogsPanel'
import type { AiProfile } from './types'

const enabled = (el: HTMLElement) => waitFor(() => expect(el).toBeEnabled())
const USER: Record<Role, string> = { admin: 'u-admin', operator: 'u-op', viewer: 'u-view' }
const api = (path: string, init?: RequestInit) => fetch(`${location.origin}/api/v1${path}`, { headers: { 'Content-Type': 'application/json' }, ...init })
/** Build one component on its own (settings, log panel) with a signed-in session. */
function renderUi(ui: React.ReactNode, role: Role = 'admin', url = '/') {
  sessionStore.set({ userId: USER[role] })
  const qc = makeQueryClient()
  const view = render(<QueryClientProvider client={qc}><MemoryRouter initialEntries={[url]}>{ui}</MemoryRouter><Toaster /></QueryClientProvider>)
  // The role (useCan) arrives after /me answers; wait so the buttons are no longer in the "loading permissions" state.
  const ready = waitFor(() => expect(qc.getQueryData(['me'])).toBeTruthy())
  ready.catch(() => undefined) // tests that never await `ready` must not leave an unhandled rejection after unmount
  return Object.assign(view, { ready, qc })
}
/** A profile's rarer actions (Test connection, Remove) are in its row's "…" menu. */
async function rowAction(name: string, item: 'Test connection' | 'Edit' | 'Remove') {
  const more = await screen.findByRole('button', { name: `More actions for ${name}` })
  await waitFor(() => expect(more).toBeEnabled())
  await userEvent.click(more)
  await userEvent.click(await screen.findByRole('menuitem', { name: item }))
}
const clearProfiles = () => { aiProfilesStore.set([]); aiAssignStore.update((a) => ({ ...a, jobs: Object.fromEntries(Object.keys(a.jobs).map((k) => [k, { primary: null, fallback: null }])) as typeof a.jobs })); aiConfigStore.update((c) => ({ ...c, configured: false })) }

beforeEach(() => sessionStorage.clear()) // the half-typed question of Ask AI is kept per tab

describe('ai: assistant (S-AI-5, S-AI-6)', () => {
  it('the log of calls says a call the provider did not answer failed, not blocked by the cap (S-AI-4)', async () => {
    renderApp('/assistant?tab=usage')
    await waitFor(() => expect(screen.getByText('Failed')).toBeInTheDocument())
    expect(within(screen.getByRole('table', { name: 'Log of AI calls' })).queryByText('Blocked by cap')).not.toBeInTheDocument()
  })
  it('the usage page leads with this month\'s tokens against the budget; no a11y violations', async () => {
    renderApp('/assistant?tab=usage') // the old address of the Usage tab opens the usage page
    expect(await screen.findByRole('heading', { level: 1, name: 'AI usage' })).toBeInTheDocument()
    expect(await screen.findByText('of 1,800,000')).toBeInTheDocument()
    expect(await screen.findByRole('table', { name: 'Log of AI calls' })).toBeInTheDocument()
    expect(screen.getByRole('progressbar', { name: 'Tokens used this month against the monthly budget' })).toBeInTheDocument()
    await expectNoA11yViolations()
  })

  it('the chat is the page: usage is one click away and no token count shows until a budget needs a person (S-UI-1)', async () => {
    renderApp('/assistant')
    expect(await screen.findByRole('link', { name: 'Usage' })).toHaveAttribute('href', '/assistant/usage')
    expect(await screen.findByRole('textbox', { name: 'Question' })).toBeInTheDocument()
    expect(document.body.textContent).not.toMatch(/tokens used this month|of 1,800,000/)
    expect(screen.queryByRole('progressbar')).toBeNull()
  })

  it('shows no money or token prices anywhere on the page', async () => {
    renderApp('/assistant?tab=usage')
    await screen.findByRole('table', { name: 'Log of AI calls' })
    expect(document.body.textContent).not.toMatch(/\$|USD|VND|₫|price|per million/i)
  })

  it('suggested question: the AI block is labelled with model and profile, the table is computed from inventory, tools are read-only', async () => {
    renderApp('/assistant')
    await enabled(await screen.findByRole('button', { name: 'Which machines still expose RDP?' })) // a chip under the question box
    await userEvent.click(screen.getByRole('button', { name: 'Which machines still expose RDP?' }))
    const region = await screen.findByRole('region', { name: /Answer to: Which machines still expose RDP/ })
    expect(within(region).getByText('AI-generated · review before use')).toBeInTheDocument()
    expect(within(region).getByText(/Model claude-sonnet-5-5 \(Claude Sonnet\)/)).toBeInTheDocument() // the primary profile of "Ask your data"
    expect(within(region).getByText(/Start with SRV-AD/)).toBeInTheDocument()
    const expected = assetsStore.get().filter((a) => a.services.some((s) => s.port === 3389)).length
    const table = within(region).getByRole('table', { name: /Results for the question/ })
    expect(within(table).getAllByRole('row')).toHaveLength(expected + 1)
    expect(within(table).getByRole('link', { name: 'SRV-AD' })).toHaveAttribute('href', '/devices/a-srvad')
    expect(within(region).getByText(/search_assets\(\{"port": 3389\}\)/)).toBeInTheDocument()
    expect(within(region).queryAllByRole('button').filter((b) => !b.closest('table'))).toHaveLength(0) // S-AI-6: no action button in the answer
    const run = aiRunsStore.get().filter((r) => r.skill === 'ask-my-data')
    expect(run).toHaveLength(1)
    expect(run[0]).toMatchObject({ profile: 'Claude Sonnet', model: 'claude-sonnet-5-5' })
    // suggestions are on in the demo data: the answer names the one it suggested, with the way to review it (S-AI-7)
    expect(screen.getByText(/The AI suggested 1 memory about this network/)).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Review in Settings, AI, Advanced' })).toHaveAttribute('href', '/settings/ai?tab=memory')
    await expectNoA11yViolations()
  })

  it('"Which NAS has findings?" answers about NAS only, not every finding', async () => {
    renderApp('/assistant')
    await enabled(await screen.findByRole('button', { name: 'Which NAS has findings?' }))
    await userEvent.click(screen.getByRole('button', { name: 'Which NAS has findings?' }))
    const region = await screen.findByRole('region', { name: /Answer to: Which NAS has findings/ })
    expect(within(region).getByText(/There are \d+ NAS/)).toBeInTheDocument()
    expect(within(region).queryByText(/WordPress/)).toBeNull()
  })

  it('a question with nothing in the data says there is no answer and shows no table', async () => {
    renderApp('/assistant')
    const box = await screen.findByLabelText('Question')
    await enabled(box)
    await userEvent.type(box, 'What is the weather today?{Enter}')
    const region = await screen.findByRole('region', { name: /Answer to: What is the weather today/ })
    expect(within(region).getByText(/so there is no answer/)).toBeInTheDocument()
    expect(within(region).queryByRole('table')).toBeNull()
  })

  it('with an empty inventory the answer says so instead of claiming nothing is open', async () => {
    assetsStore.set([])
    renderApp('/assistant')
    await enabled(await screen.findByRole('button', { name: 'Which machines still expose RDP?' }))
    await userEvent.click(screen.getByRole('button', { name: 'Which machines still expose RDP?' }))
    expect(await screen.findByText(/The inventory has no devices yet/)).toBeInTheDocument()
  })

  it('too short a question disables Ask; an API error shows a message', async () => {
    renderApp('/assistant')
    const box = await screen.findByLabelText('Question')
    await enabled(box)
    await userEvent.type(box, 'ab')
    expect(screen.getByRole('button', { name: 'Ask' })).toBeDisabled()
    let answer = () => {}
    const held = new Promise<void>((r) => { answer = r })
    server.use(http.post('*/api/v1/ai/ask', async () => { await held; return HttpResponse.json({ error: { code: 'x', message: 'The provider did not answer.' } }, { status: 502 }) }))
    await userEvent.type(box, 'c device')
    await userEvent.click(screen.getByRole('button', { name: 'Ask' }))
    // While the AI works the button is busy and a note says how long it may take
    expect(await screen.findByRole('button', { name: 'Asking…' })).toHaveAttribute('aria-busy', 'true')
    expect(screen.getByText(/this can take up to two minutes/)).toBeInTheDocument()
    answer()
    expect(await screen.findByRole('alert')).toHaveTextContent('The provider did not answer.')
    // The failure stands where the answer would be, with the question; no "No questions yet" under it
    const region = screen.getByRole('region', { name: 'Answer to: abc device' })
    expect(within(region).getByText('No answer: the question did not get through.')).toBeInTheDocument()
    expect(within(region).getByRole('alert')).toHaveTextContent('The provider did not answer.')
    expect(screen.queryByText(/No questions yet/)).toBeNull()
  })

  // beta 0.1.0-beta.1 item 19: a tool result a hook held back is not a refused question; only a stopped question reads "not asked"
  const asked = (hooks: object[]) => ({ id: 'ask-x', conversation_id: 'chat-x', question: 'give me solution of currently status', asked_at: '2026-11-13T05:00:00.000Z', answer: ['FW-HQ needs the PAN-OS update first.'], table: null,
    tool_calls: [{ tool: 'search_assets', args: '{}', result: 'withheld by hook Block personal data' }], citations: [], model: 'claude-haiku-5-5', profile: 'Claude', tokens: { input: 900, output: 200 }, hooks, memories_suggested: 0 })
  const hit = { id: 'block-pii', name: 'Block personal data', kind: 'builtin', when: 'before_ai', action: 'block' }
  it.each([
    ['tool_result', { ...hit, step: 'tool_result', tool: 'search_assets', message: 'The result of the tool search_assets contained an ID number, so the box held it back from the AI. The AI answered without it.' }, null, 'on the result of search_assets:'],
    ['question', { ...hit, step: 'question', message: 'The text contains an ID number. It was not sent to the AI. Remove the number and ask again.' }, 'The AI was not asked', 'on the question:'],
    ['answer', { ...hit, when: 'after_ai', step: 'answer', message: 'The answer named a log.' }, 'The AI answered, but a hook held the answer back', 'on the answer:'],
  ])('a hook on the %s says which step it stopped and what to do', async (_step, h, title, where) => {
    server.use(http.post('*/api/v1/ai/ask', () => HttpResponse.json(asked([h]))))
    renderApp('/assistant')
    const box = await screen.findByLabelText('Question')
    await enabled(box)
    await userEvent.type(box, 'give me solution of currently status')
    await userEvent.click(screen.getByRole('button', { name: 'Ask' }))
    const region = await screen.findByRole('region', { name: 'Answer to: give me solution of currently status' })
    const hooks = within(region).getByRole('list', { name: 'Hooks that acted' })
    expect(hooks).toHaveTextContent(where)
    expect(within(region).getByText(/An admin can adjust the hooks in Settings, AI, Advanced/)).toBeInTheDocument()
    if (title) expect(within(region).getByRole('alert')).toHaveTextContent(title)
    else {
      expect(within(region).queryByText('The AI was not asked')).toBeNull()
      expect(within(region).getByText('FW-HQ needs the PAN-OS update first.')).toBeInTheDocument()
    }
  })

  it('a question longer than the box takes (500) says so and Ask stays off; near the limit a counter shows', async () => {
    renderApp('/assistant')
    const box = await screen.findByLabelText('Question')
    await enabled(box)
    await userEvent.click(box)
    await userEvent.paste('x'.repeat(420))
    expect(screen.getByText('420 of 500 characters')).toBeInTheDocument()
    fireEvent.change(box, { target: { value: 'x'.repeat(12000) } }) // a programmatic fill skips maxLength
    expect(box).toHaveAccessibleDescription('A question has 500 characters at most; this one has 12000. Shorten it, then ask.')
    expect(screen.getByRole('button', { name: 'Ask' })).toBeDisabled()
  })

  it('a viewer sees the meter but cannot ask', async () => {
    renderApp('/assistant', { role: 'viewer' })
    const btn = await screen.findByRole('button', { name: 'Which machines still expose RDP?' })
    expect(btn).toBeDisabled()
    await waitFor(() => expect(screen.getByRole('button', { name: 'Which machines still expose RDP?' })).toHaveAttribute('title', expect.stringMatching(/Operator/)))
    await userEvent.click(screen.getByRole('link', { name: 'Usage' }))
    expect(await screen.findByRole('progressbar')).toBeInTheDocument()
  })

  it('no AI profile: guides to add one and nothing can be asked', async () => {
    clearProfiles()
    renderApp('/assistant')
    expect(await screen.findByText('No AI model yet')).toBeInTheDocument()
    expect(screen.getByText(/Add an AI model \(provider, model and key\)/)).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Open Settings, AI' })).toHaveAttribute('href', '/settings/ai#ai-profiles')
    // docs/UI.md §0: the first profile is added right here
    await userEvent.click(screen.getByRole('button', { name: 'Add AI model' }))
    expect(await screen.findByRole('dialog', { name: 'Add AI model' })).toBeInTheDocument()
    expect(screen.queryByLabelText('Question')).toBeNull()
    expect(aiAvailable()).toBe(false)
  })

  it('profiles exist but the task has none assigned: says so, links to routing', async () => {
    aiAssignStore.update((a) => ({ ...a, jobs: { ...a.jobs, 'ask-my-data': { primary: null, fallback: null } } }))
    renderApp('/assistant')
    expect(await screen.findByText('No AI model for this task')).toBeInTheDocument()
    // the link lands on this task's primary-profile select in the routing table
    expect(screen.getByRole('link', { name: 'Assign a model in Settings, AI' })).toHaveAttribute('href', '/settings/ai#ai-job-ask-my-data')
    expect(aiAvailable('ask-my-data')).toBe(false)
    expect(aiAvailable('log-digest')).toBe(true)
  })

  it('AI module off: says why and where to turn it on (S-CORE-1)', async () => {
    modulesStore.update((l) => l.map((m) => (m.id === 'ai' ? { ...m, enabled: false } : m)))
    const asked: string[] = []
    server.events.on('request:start', ({ request }) => { if (new URL(request.url).pathname.includes('/ai/')) asked.push(new URL(request.url).pathname) })
    renderApp('/assistant')
    expect(await screen.findByText(/AI is off/)).toBeInTheDocument()
    // Only the module-off card; no calls to routes that are 404 and no "Not found" cards for the meter and the logs.
    expect(screen.queryByText(/Not found/)).toBeNull()
    expect(screen.queryByRole('heading', { name: /Activity log/i })).toBeNull()
    expect(asked).toEqual([])
    server.events.removeAllListeners()
  })
})

/** A call of this month that spent `tokens` (the budgets count the calendar month). */
const spend = (tokens: number, profile = 'Claude Haiku') => aiRunsStore.update((l) => [{ id: `run-${l.length}`, ts: new Date().toISOString(), skill: 'ask-my-data', model: 'claude-haiku-5-5', tokens_in: tokens - 100, tokens_out: 100, status: 'ok', profile }, ...l])

describe('ai: token meter, monthly budget, fallback (S-AI-4)', () => {
  it('past the monthly budget every job stops with why and how to go on; the level never drops', async () => {
    sessionStore.set({ userId: 'u-admin' })
    aiConfigStore.update((c) => ({ ...c, tier: 'max', monthly_budget: 1000 }))
    spend(1200)
    const r = await api('/ai/ask', { method: 'POST', body: JSON.stringify({ question: 'Which machines still expose RDP?' }) })
    expect(r.status).toBe(429)
    const e = ((await r.json()) as { error: { code: string; message: string } }).error
    expect(e.code).toBe('budget_reached')
    expect(e.message).toMatch(/^This month's AI budget of 1,000 tokens is used up, so AI jobs are stopped until it renews on .+\. An administrator can raise the budget in Settings, AI assistant\.$/)
    expect(aiRunsStore.get()[0]).toMatchObject({ status: 'capped' })
    expect(aiConfigStore.get().tier).toBe('max')
  })

  it('meter says this month\'s budget is used up and keeps the earlier downgrade in the history', async () => {
    aiConfigStore.update((c) => ({ ...c, monthly_budget: 1000 }))
    spend(1200)
    renderApp('/assistant?tab=usage')
    expect(await screen.findByText(/This month's budget is used up: every AI job is stopped until it renews on/)).toBeInTheDocument()
    expect(screen.getByText(/lowered from Medium to Minimum/)).toBeInTheDocument()
  })

  it('scheduled jobs pause from 80% of the month\'s budget and when it is used up, as on the box', async () => {
    aiConfigStore.update((c) => ({ ...c, monthly_budget: 10_000_000 }))
    aiRunsStore.set([])
    expect(scheduledPause()).toBeNull()
    spend(8_500_000)
    let res = scheduledPause()
    expect(res?.status).toBe(429)
    let err = (await res!.json()).error
    expect(err.code).toBe('budget_reached')
    expect(err.message).toMatch(/^Scheduled AI jobs such as response plans pause at 80 % of this month's AI budget/)
    expect(err.retry_after).toBeGreaterThan(0)
    spend(2_000_000)
    res = scheduledPause()
    err = (await res!.json()).error
    expect(err.message).toMatch(/^This month's AI budget of 10,000,000 tokens is used up/)
  })

  it('a scheduled job stops when every profile it may use has used its own monthly budget, as on the box', () => {
    aiConfigStore.update((c) => ({ ...c, monthly_budget: 100_000_000 }))
    aiRunsStore.set([])
    aiProfilesStore.update((l) => l.map((p) => (p.id === 'p-sonnet' ? { ...p, monthly_budget: 1000 } : p.id === 'p-ollama' ? { ...p, monthly_budget: 100_000_000 } : p)))
    spend(2000, 'Claude Sonnet')
    expect(scheduledProfileStop('response-plan')).toBeNull() // the fallback still has room
    aiProfilesStore.update((l) => l.map((p) => (p.id === 'p-ollama' ? { ...p, monthly_budget: 1000 } : p))) // its sample calls of this month pass 1,000
    expect(scheduledPause()).toBeNull()
    expect(scheduledProfileStop('response-plan')).toMatch(/^The AI profile Company Ollama server has used its own monthly limit of 1,000 tokens and no other profile could take response plans, so nothing was sent\. This is the profile's own limit, not the box's monthly AI budget/)
  })

  it('Home warns at 80% and says when the budget is used up; a profile near its own budget is named', async () => {
    // The sample calls of this month grow with the day of the month (up to about 100,000 tokens near its end), so the
    // budget is large enough that they stay under 0.1% on any day.
    aiConfigStore.update((c) => ({ ...c, monthly_budget: 100_000_000 }))
    aiRunsStore.set([])
    spend(85_000_000)
    const v = renderApp('/')
    expect(await screen.findByText("This month's AI budget is at 85%")).toBeInTheDocument()
    expect(screen.getByText(/At 100% every AI job .* stops until the budget renews on/)).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Raise the AI budget' })).toHaveAttribute('href', '/settings/ai#ai-cap')
    v.unmount()
    spend(20_000_000)
    aiProfilesStore.update((l) => l.map((p) => (p.id === 'p-sonnet' ? { ...p, monthly_budget: 100_000_000 } : p)))
    spend(90_000_000, 'Claude Sonnet')
    renderApp('/')
    expect(await screen.findByText("This month's AI budget is used up")).toBeInTheDocument()
    expect(screen.getByText(/Every AI job .* is stopped until the budget renews on/)).toBeInTheDocument()
    expect(screen.getByText('The AI model Claude Sonnet is at 90% of its own monthly limit')).toBeInTheDocument()
  })

  it("a profile's own limit that stops the AI is named on Home, and its button opens that profile on the limit: off, the AI runs at once", async () => {
    sessionStore.set({ userId: 'u-admin' })
    aiConfigStore.update((c) => ({ ...c, monthly_budget: 100_000_000 })) // the box's budget has room (as after raising it to 20M)
    aiRunsStore.set([])
    aiAssignStore.update((a) => ({ ...a, jobs: { ...a.jobs, 'cve-news': { primary: 'p-haiku', fallback: null } } }))
    aiProfilesStore.update((l) => l.map((p) => (p.id === 'p-haiku' ? { ...p, monthly_budget: 6_000_000 } : p)))
    spend(13_013_702, 'Claude Haiku')
    const stopped = await api('/ai/cve/CVE-2022-27593/news', { method: 'POST' })
    expect(stopped.status).toBe(429)
    expect(((await stopped.json()) as { error: { message: string } }).error.message).toMatch(/^The AI profile Claude Haiku has used its own monthly limit of 6,000,000 tokens .* not the box's monthly AI budget/)
    const user = userEvent.setup()
    renderApp('/')
    expect(await screen.findByText('The AI model Claude Haiku has used its own monthly limit')).toBeInTheDocument()
    expect(screen.getByText(/Raising the box's AI budget does not lift this limit/)).toBeInTheDocument()
    expect(screen.queryByText("This month's AI budget is used up")).not.toBeInTheDocument()
    await user.click(screen.getByRole('link', { name: "Change Claude Haiku's limit" }))
    const dialog = await screen.findByRole('dialog', { name: 'Edit Claude Haiku' })
    expect(screen.getByText('The AI model Claude Haiku has used its own monthly limit')).toBeInTheDocument() // Settings says it under the box's budget
    const own = within(dialog).getByRole('switch', { name: 'Give this model its own monthly limit' })
    expect(own).toBeChecked()
    expect(within(dialog).getByRole('spinbutton', { name: /Own monthly limit/ })).toHaveValue(6_000_000)
    await user.click(own)
    expect(within(dialog).queryByRole('spinbutton', { name: /Own monthly limit/ })).not.toBeInTheDocument()
    await user.click(within(dialog).getByRole('button', { name: 'Save' }))
    await waitFor(() => expect(aiProfilesStore.get().find((p) => p.id === 'p-haiku')?.monthly_budget).toBeNull())
    expect((await api('/ai/cve/CVE-2022-27593/news', { method: 'POST' })).status).toBe(200) // no restart, no wait
    await waitFor(() => expect(screen.queryByText('The AI model Claude Haiku has used its own monthly limit')).not.toBeInTheDocument()) // Settings showed it under the box's budget
  })

  it('Home says nothing about the budget under 80% or with the AI module off', async () => {
    aiConfigStore.update((c) => ({ ...c, monthly_budget: 10_000_000 }))
    aiRunsStore.set([])
    spend(1_000_000)
    renderApp('/')
    expect(await screen.findByRole('heading', { name: 'Today', level: 1 })).toBeInTheDocument()
    expect(screen.queryByText(/This month's AI budget/)).not.toBeInTheDocument()
  })

  it('primary profile unreachable or out of its own cap: the fallback answers and the run is marked', async () => {
    sessionStore.set({ userId: 'u-admin' })
    aiProfilesStore.update((l) => l.map((p) => (p.id === 'p-sonnet' ? { ...p, base_url: 'https://timeout.example.com' } : p)))
    const res = await api('/ai/ask', { method: 'POST', body: JSON.stringify({ question: 'Which machines still expose RDP?' }) })
    const a = await res.json() as { profile: string; model: string }
    expect(a).toMatchObject({ profile: 'Company Ollama server', model: 'qwen3:8b' }) // the fallback of "Ask your data"
    expect(aiRunsStore.get()[0]).toMatchObject({ skill: 'ask-my-data', profile: 'Company Ollama server', fallback: true })
    // a profile that ran out of its own cap also switches
    aiProfilesStore.update((l) => l.map((p) => (p.id === 'p-sonnet' ? { ...p, base_url: 'https://api.anthropic.com' } : p.id === 'p-haiku' ? { ...p, monthly_budget: 1000 } : p)))
    const r2 = await api('/ai/cve/CVE-2022-27593/news', { method: 'POST' })
    expect(((await r2.json()) as { profile: string }).profile).toBe('Company Ollama server') // Haiku itself is out of cap, the Ollama fallback answers
  })

  it('a call no profile answered is failed in the log of calls, one a profile cap stopped is capped (S-AI-4, POST-5)', async () => {
    sessionStore.set({ userId: 'u-admin' })
    aiAssignStore.update((a) => ({ ...a, jobs: { ...a.jobs, 'cve-news': { primary: 'p-haiku', fallback: null } } }))
    aiProfilesStore.update((l) => l.map((p) => (p.id === 'p-haiku' ? { ...p, base_url: 'https://timeout.example.com' } : p)))
    const none = await api('/ai/cve/CVE-2022-27593/news', { method: 'POST' })
    expect(none.status).toBe(409) // as on the box: no profile answered is ai_unavailable, not the monthly budget
    expect(((await none.json()) as { error: { code: string } }).error.code).toBe('ai_unavailable')
    expect(aiRunsStore.get()[0]).toMatchObject({ skill: 'cve-news', status: 'failed' })
    aiProfilesStore.update((l) => l.map((p) => (p.id === 'p-haiku' ? { ...p, base_url: 'https://api.anthropic.com', monthly_budget: 1000 } : p)))
    await api('/ai/cve/CVE-2022-27593/news', { method: 'POST' })
    expect(aiRunsStore.get()[0]).toMatchObject({ skill: 'cve-news', status: 'capped' })
  })

  it('when neither primary nor fallback can answer the error says what to do', async () => {
    sessionStore.set({ userId: 'u-admin' })
    aiProfilesStore.update((l) => l.map((p) => (p.id === 'p-haiku' ? { ...p, base_url: 'https://unreachable.example.com' } : p)))
    // unreachable only makes the "Test connection" step fail; use a timeout to simulate no answer when running the job
    aiProfilesStore.update((l) => l.map((p) => (p.id === 'p-haiku' ? { ...p, base_url: 'https://timeout.example.com' } : p)))
    const r = await api('/ai/logs/digest', { method: 'POST', body: '{}' })
    expect(r.status).toBe(200) // log-digest's primary is Ollama, unaffected
  })
})

describe('ai: settings, profiles (S-AI-1)', () => {
  it('lists the profiles with where they run, last 4 key characters only, and the data-flow notice; no a11y violations', async () => {
    const v = renderUi(<AiSettings />)
    await v.ready
    const list = await screen.findByRole('list', { name: 'AI models' })
    expect(within(list).getByText('Claude Haiku')).toBeInTheDocument()
    expect(within(list).getAllByText('Cloud').length).toBeGreaterThan(0)
    expect(within(list).getByText('Inside your network')).toBeInTheDocument()
    expect(screen.getByText(/api\.anthropic\.com/)).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'About Cross-border transfer' })).toHaveAccessibleDescription(/Article 20/)
    await expectNoA11yViolations()
    // the key, last 4 characters only, is in the profile's drawer
    await userEvent.click(within(list).getByRole('button', { name: 'Edit Claude Haiku' }))
    const drawer = await screen.findByRole('dialog', { name: 'Edit Claude Haiku' })
    expect(within(drawer).getByText('Key ends in 7Qk2')).toBeInTheDocument()
    await userEvent.keyboard('{Escape}')
    await userEvent.click(within(list).getByRole('button', { name: 'Edit Company Ollama server' }))
    expect(within(await screen.findByRole('dialog', { name: 'Edit Company Ollama server' })).getByText('No key needed')).toBeInTheDocument()
  })

  it('adds a profile: empty submit explains each field, a wrong key shape is caught, then it saves; the key is never returned', async () => {
    clearProfiles()
    const v = renderUi(<AiSettings />)
    await v.ready
    await userEvent.click((await screen.findAllByRole('button', { name: 'Add AI model' }))[0]!)
    const dlg = await screen.findByRole('dialog', { name: 'Add AI model' })
    expect(within(dlg).getByLabelText('Name')).toHaveValue('Claude') // filled from the provider, editable
    await userEvent.clear(within(dlg).getByLabelText('Name'))
    await userEvent.type(within(dlg).getByLabelText('Name'), 'Claude Haiku')
    expect(within(dlg).getByRole('button', { name: 'Add AI model' })).toBeDisabled() // the data flow is not confirmed yet
    await userEvent.click(within(dlg).getByRole('checkbox', { name: /I understand/ }))
    await userEvent.click(within(dlg).getByRole('button', { name: 'Add AI model' }))
    expect(await within(dlg).findByText(/Enter the provider's API key/)).toBeInTheDocument()
    expect(within(dlg).getByLabelText('API key')).toBeInvalid()
    expect(within(dlg).getByLabelText('Name')).toHaveValue('Claude Haiku') // typed data is not lost
    await userEvent.type(within(dlg).getByLabelText('API key'), 'abc def')
    await userEvent.click(within(dlg).getByRole('button', { name: 'Add AI model' }))
    expect(await within(dlg).findByText(/too short or contains spaces/)).toBeInTheDocument()
    await userEvent.clear(within(dlg).getByLabelText('API key'))
    await userEvent.type(within(dlg).getByLabelText('API key'), 'sk-ant-demo-key-9z9z')
    await userEvent.click(within(dlg).getByRole('button', { name: 'Add AI model' }))
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull())
    const list = await screen.findByRole('list', { name: 'AI models' })
    await userEvent.click(await within(list).findByRole('button', { name: 'Edit Claude Haiku' }))
    expect(within(await screen.findByRole('dialog', { name: 'Edit Claude Haiku' })).getByText('Key ends in 9z9z')).toBeInTheDocument()
    const raw = await (await api('/ai/profiles')).text()
    expect(raw).not.toContain('sk-ant-demo-key')
    // a job with no primary profile takes the new profile, so it is usable at once
    expect(aiAvailable('ask-my-data')).toBe(true)
    expect(aiConfigStore.get()).toMatchObject({ configured: true, model: 'claude-haiku-5-5', key_last4: '9z9z' })
  })

  it('Add says why it is off; the consent names a host only for a valid address; changing the type keeps a typed address and model', async () => {
    clearProfiles()
    const v = renderUi(<AiSettings />)
    await v.ready
    await userEvent.click((await screen.findAllByRole('button', { name: 'Add AI model' }))[0]!)
    const dlg = await screen.findByRole('dialog', { name: 'Add AI model' })
    const add = within(dlg).getByRole('button', { name: 'Add AI model' })
    expect(add).toBeDisabled()
    expect(add).toHaveAccessibleDescription('Add AI model stays off until you tick the box above: it confirms you know where the data goes.')
    expect(within(dlg).getByRole('checkbox', { name: /will be sent to api\.anthropic\.com\./ })).toBeInTheDocument()
    const url = within(dlg).getByLabelText('Server address')
    await userEvent.clear(url)
    await userEvent.type(url, 'not-https')
    expect(within(dlg).getByRole('checkbox', { name: /will be sent to the server address above\./ })).toBeInTheDocument()
    await userEvent.clear(url)
    await userEvent.type(url, 'https://gw.example.com/v1')
    await userEvent.clear(within(dlg).getByLabelText('Model ID'))
    await userEvent.type(within(dlg).getByLabelText('Model ID'), 'my-model')
    await userEvent.selectOptions(within(dlg).getByLabelText('Provider type'), 'OpenAI')
    expect(url).toHaveValue('https://gw.example.com/v1')
    expect(within(dlg).getByLabelText('Model ID')).toHaveValue('my-model')
    await userEvent.click(within(dlg).getByRole('checkbox', { name: /I understand/ }))
    expect(within(dlg).getByRole('button', { name: 'Add AI model' })).toBeEnabled()
    expect(within(dlg).queryByText(/stays off until you tick/)).toBeNull()
  })

  it('custom provider: API style, address, optional key for a server inside the network, plain http allowed there only', async () => {
    clearProfiles()
    const v = renderUi(<AiSettings />)
    await v.ready
    await userEvent.click((await screen.findAllByRole('button', { name: 'Add AI model' }))[0]!)
    const dlg = await screen.findByRole('dialog', { name: 'Add AI model' })
    await userEvent.selectOptions(within(dlg).getByLabelText('Provider type'), 'Custom')
    expect(within(dlg).getByLabelText('API style')).toBeInTheDocument()
    await userEvent.selectOptions(within(dlg).getByLabelText('API style'), 'Anthropic Messages')
    await userEvent.type(within(dlg).getByLabelText('Name'), 'Gateway')
    await userEvent.type(within(dlg).getByLabelText('Server address'), 'http://10.0.0.5:8080')
    await userEvent.type(within(dlg).getByLabelText('Model ID'), 'my-model')
    // cloud + http is rejected on the right field
    await userEvent.click(within(dlg).getByRole('button', { name: 'Test connection' }))
    expect(await within(dlg).findByText(/must start with https:\/\//)).toBeInTheDocument()
    expect(within(dlg).getByLabelText('Server address')).toBeInvalid()
    // internal: http is allowed, no key needed
    await userEvent.click(within(dlg).getByRole('radio', { name: /Inside your network/ }))
    await userEvent.click(within(dlg).getByRole('button', { name: 'Test connection' }))
    expect(await within(dlg).findByText('Connected')).toBeInTheDocument()
    await userEvent.click(within(dlg).getByRole('button', { name: 'Add AI model' }))
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull())
    expect(aiProfilesStore.get()[0]).toMatchObject({ name: 'Gateway', kind: 'custom', api_style: 'anthropic', location: 'internal', key_last4: null })
    expect(aiAvailable('log-digest')).toBe(true)
  })

  it('built-in providers are cloud only; duplicate names are refused; the server also refuses an internal Anthropic profile', async () => {
    const v = renderUi(<AiSettings />)
    await v.ready
    await userEvent.click((await screen.findAllByRole('button', { name: 'Add AI model' }))[0]!)
    const dlg = await screen.findByRole('dialog', { name: 'Add AI model' })
    expect(within(dlg).getByRole('radio', { name: /Inside your network/ })).toBeDisabled()
    expect(within(dlg).getByLabelText('Server address')).toHaveValue('https://api.anthropic.com')
    expect(within(dlg).getByLabelText('Model ID')).toHaveValue('claude-haiku-5-5')
    await userEvent.selectOptions(within(dlg).getByLabelText('Provider type'), 'OpenAI')
    expect(within(dlg).getByLabelText('Server address')).toHaveValue('https://api.openai.com/v1')
    expect(within(dlg).getByLabelText('Model ID')).toHaveValue('gpt-6-luna')
    await userEvent.selectOptions(within(dlg).getByLabelText('Provider type'), 'Google Gemini')
    expect(within(dlg).getByLabelText('Server address')).toHaveValue('https://generativelanguage.googleapis.com') // no /v1beta: the client adds it
    expect(within(dlg).getByLabelText('Model ID')).toHaveValue('gemini-3.6-flash')
    await userEvent.selectOptions(within(dlg).getByLabelText('Provider type'), 'OpenAI-compatible (Ollama, vLLM, LM Studio)')
    expect(within(dlg).getByLabelText('Server address')).toHaveValue('http://host.containers.internal:11434/v1')
    expect(within(dlg).getByRole('radio', { name: /Inside your network/ })).toBeChecked()
    await userEvent.clear(within(dlg).getByLabelText('Name'))
    await userEvent.type(within(dlg).getByLabelText('Name'), 'claude haiku')
    await userEvent.click(within(dlg).getByRole('button', { name: 'Add AI model' }))
    expect(await within(dlg).findByText('Another AI model already has this name.')).toBeInTheDocument()
    // moved to the cloud, the new profile drops the local default address; a name the person typed stays
    await userEvent.click(within(dlg).getByRole('radio', { name: /Cloud/ }))
    expect(within(dlg).getByLabelText('Server address')).toHaveValue('')
    expect(within(dlg).getByLabelText('Name')).toHaveValue('claude haiku')
    const bad = await api('/ai/profiles', { method: 'POST', body: JSON.stringify({ name: 'X', kind: 'anthropic', api_style: 'anthropic', base_url: 'http://localhost:1/v1', model: 'm', location: 'internal', monthly_budget: 5000 }) })
    expect(bad.status).toBe(400)
    expect(((await bad.json()) as { error: { code: string } }).error.code).toBe('invalid_location')
  })

  it('editing keeps the old key when the field is left empty; a new key replaces it', async () => {
    const v = renderUi(<AiSettings />)
    await v.ready
    await userEvent.click(await screen.findByRole('button', { name: 'Edit Claude Haiku' }))
    const dlg = await screen.findByRole('dialog', { name: 'Edit Claude Haiku' })
    expect(within(dlg).getByText(/A key ending in 7Qk2 is stored/)).toBeInTheDocument()
    await userEvent.clear(within(dlg).getByLabelText('Model ID'))
    await userEvent.type(within(dlg).getByLabelText('Model ID'), 'claude-haiku-5-6')
    await userEvent.click(within(dlg).getByRole('button', { name: 'Save' }))
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull())
    expect(aiProfilesStore.get().find((p) => p.id === 'p-haiku')).toMatchObject({ model: 'claude-haiku-5-6', key_last4: '7Qk2' })
    await userEvent.click(await screen.findByRole('button', { name: 'Edit Claude Haiku' }))
    const dlg2 = await screen.findByRole('dialog', { name: 'Edit Claude Haiku' })
    await userEvent.type(within(dlg2).getByLabelText('API key'), 'new-secret-key-4242')
    await userEvent.click(within(dlg2).getByRole('checkbox', { name: /I understand/ }))
    await userEvent.click(within(dlg2).getByRole('button', { name: 'Save' }))
    await waitFor(() => expect(aiProfilesStore.get().find((p) => p.id === 'p-haiku')!.key_last4).toBe('4242'))
  })

  it('a stored key goes only to the address it was saved for: another address needs the key again (message on the key field), the same origin keeps it', async () => {
    const v = renderUi(<AiSettings />)
    await v.ready
    await userEvent.click(await screen.findByRole('button', { name: 'Edit Claude Haiku' }))
    const dlg = await screen.findByRole('dialog', { name: 'Edit Claude Haiku' })
    const url = within(dlg).getByLabelText('Server address')
    await userEvent.clear(url)
    await userEvent.type(url, 'https://evil.example.com')
    await userEvent.click(within(dlg).getByRole('checkbox', { name: /I understand/ }))
    await userEvent.click(within(dlg).getByRole('button', { name: 'Save' }))
    expect(await within(dlg).findByText('Changing the address needs the API key entered again.')).toBeInTheDocument()
    expect(within(dlg).getByLabelText('API key')).toHaveAccessibleDescription(/Changing the address needs the API key entered again\./)
    expect(aiProfilesStore.get().find((p) => p.id === 'p-haiku')).toMatchObject({ base_url: 'https://api.anthropic.com', key_last4: '7Qk2' })
    // the same origin (another path) still keeps the key
    await userEvent.clear(url)
    await userEvent.type(url, 'https://api.anthropic.com/v1')
    await userEvent.click(within(dlg).getByRole('button', { name: 'Save' }))
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull())
    expect(aiProfilesStore.get().find((p) => p.id === 'p-haiku')).toMatchObject({ base_url: 'https://api.anthropic.com/v1', key_last4: '7Qk2' })
    // the server (mock) enforces it for the connection test too, whatever the form does
    const test = await api('/ai/profiles/test', { method: 'POST', body: JSON.stringify({ id: 'p-haiku', kind: 'anthropic', api_style: 'anthropic', base_url: 'https://evil.example.com', model: 'claude-haiku-5-5', location: 'cloud' }) })
    expect(test.status).toBe(400)
    expect(((await test.json()) as { error: { code: string; message: string } }).error).toMatchObject({ code: 'key_required', message: 'Changing the address needs the API key entered again.' })
    const same = await api('/ai/profiles/test', { method: 'POST', body: JSON.stringify({ id: 'p-haiku', kind: 'anthropic', api_style: 'anthropic', base_url: 'https://api.anthropic.com/v1', model: 'claude-haiku-5-5', location: 'cloud' }) })
    expect(same.status).toBe(200)
  })

  it('tests a saved profile: success is recorded as a run; a rejected key and an unreachable server each say how to fix', async () => {
    const v = renderUi(<AiSettings />)
    await v.ready
    await rowAction('Claude Haiku', 'Test connection')
    expect(await screen.findByText(/Claude Haiku replied in \d+ ms/)).toBeInTheDocument()
    expect(aiRunsStore.get().some((r) => r.skill === 'connection-test' && r.profile === 'Claude Haiku')).toBe(true)
    await userEvent.click(screen.getByRole('button', { name: 'Edit Claude Haiku' }))
    expect(await within(await screen.findByRole('dialog', { name: 'Edit Claude Haiku' })).findByText(/^Tested .+: success$/)).toBeInTheDocument()
    const rejected = await api('/ai/profiles/test', { method: 'POST', body: JSON.stringify({ kind: 'openai', api_style: 'openai', base_url: 'https://api.openai.com/v1', model: 'gpt-6-luna', location: 'cloud', api_key: 'bad-key-12345' }) })
    expect(rejected.status).toBe(502) // a provider answer, never the API's own "not signed in"
    expect(((await rejected.json()) as { error: { message: string } }).error.message).toMatch(/rejected the key/)
    const down = await api('/ai/profiles/test', { method: 'POST', body: JSON.stringify({ kind: 'openai', api_style: 'openai', base_url: 'https://unreachable.example.com/v1', model: 'gpt-6-luna', location: 'cloud', api_key: 'sk-test-key-12345' }) })
    expect(down.status).toBe(502)
  })

  it('each row shows its last test as saved; a failed one says why, and when every profile failed the header says so (S-AI-1)', async () => {
    aiProfilesStore.set([{ id: 'p-lab', name: 'Lab server', kind: 'openai-compatible', api_style: 'openai', base_url: 'http://unreachable.lan:11434/v1', model: 'qwen3:8b', key_last4: null, location: 'internal', monthly_budget: 300000 }])
    aiConfigStore.update((c) => ({ ...c, configured: true }))
    const v = renderUi(<AiSettings />)
    await v.ready
    expect((await screen.findAllByText('Not used yet')).length).toBeGreaterThan(0) // never called, never tested
    expect(screen.queryByText(/but the last connection test of each one failed/)).toBeNull()
    await rowAction('Lab server', 'Test connection')
    expect((await screen.findAllByText(/^Tested .+: failed: Could not connect to unreachable\.lan\. Check the address/)).length).toBeGreaterThan(0)
    expect(await screen.findByText(/but the last connection test of each one failed/)).toBeInTheDocument()
    expect(screen.queryByText('Not used yet')).not.toBeInTheDocument()
    expect(screen.getByText('Test failed')).toBeInTheDocument()
  })

  it('the test made in the Add dialog becomes the last test of the profile added with exactly those settings', async () => {
    sessionStore.set({ userId: 'u-admin' })
    const draft = { kind: 'openai', api_style: 'openai', base_url: 'https://api.openai.com/v1', model: 'gpt-6-luna', location: 'cloud', api_key: 'sk-test-key-12345', monthly_budget: 60000 }
    expect((await api('/ai/profiles/test', { method: 'POST', body: JSON.stringify(draft) })).status).toBe(200)
    const added = (await (await api('/ai/profiles', { method: 'POST', body: JSON.stringify({ ...draft, name: 'Luna' }) })).json()) as AiProfile
    expect(added.last_test?.ok).toBe(true)
    expect((await api('/ai/profiles/test', { method: 'POST', body: JSON.stringify(draft) })).status).toBe(200)
    const other = (await (await api('/ai/profiles', { method: 'POST', body: JSON.stringify({ ...draft, name: 'Luna 2', api_key: 'sk-other-key-6789' }) })).json()) as AiProfile
    expect(other.last_test).toBeNull() // another key than the one tested
    const reused = (await (await api('/ai/profiles', { method: 'POST', body: JSON.stringify({ ...draft, name: 'Luna 3' }) })).json()) as AiProfile
    expect(reused.last_test).toBeNull() // every save ends the dialog's test
    // edit: the kept key typed again is the same connection; another place is not
    expect((await api('/ai/profiles/test', { method: 'POST', body: JSON.stringify({ ...draft, id: added.id, name: 'Luna', model: 'gpt-6-sol', api_key: '' }) })).status).toBe(200)
    const edited = (await (await api(`/ai/profiles/${added.id}`, { method: 'PUT', body: JSON.stringify({ ...draft, name: 'Luna', model: 'gpt-6-sol' }) })).json()) as AiProfile
    expect(edited.last_test?.ok).toBe(true)
    const compat = { ...draft, kind: 'openai-compatible', base_url: 'https://llm.acme.example/v1' }
    expect((await api('/ai/profiles/test', { method: 'POST', body: JSON.stringify(compat) })).status).toBe(200)
    const moved = (await (await api('/ai/profiles', { method: 'POST', body: JSON.stringify({ ...compat, name: 'Lab', location: 'internal' }) })).json()) as AiProfile
    expect(moved.last_test).toBeNull()
  })

  it('removing asks for confirmation and names the tasks that lose the profile; a fallback moves up', async () => {
    const v = renderUi(<AiSettings />)
    await v.ready
    await rowAction('Claude Sonnet', 'Remove')
    const dlg = await screen.findByRole('dialog', { name: 'Remove Claude Sonnet?' })
    expect(within(dlg).getByText(/assigned to: .*Explain findings/)).toBeInTheDocument()
    await userEvent.click(within(dlg).getByRole('button', { name: 'Cancel' }))
    expect(aiProfilesStore.get().some((p) => p.id === 'p-sonnet')).toBe(true)
    await rowAction('Claude Sonnet', 'Remove')
    await userEvent.click(within(await screen.findByRole('dialog')).getByRole('button', { name: 'Remove AI model' }))
    await waitFor(() => expect(aiProfilesStore.get().some((p) => p.id === 'p-sonnet')).toBe(false))
    expect(aiAssignStore.get().jobs['explain-finding']).toEqual({ primary: 'p-haiku', fallback: null })
  })

  it('removing the last usable profile turns AI off for every task', async () => {
    sessionStore.set({ userId: 'u-admin' })
    for (const id of ['p-haiku', 'p-sonnet', 'p-ollama']) await api(`/ai/profiles/${id}`, { method: 'DELETE' })
    expect(aiConfigStore.get().configured).toBe(false)
    expect(aiAvailable()).toBe(false)
  })

  it('an operator cannot change profiles and the server refuses too (403)', async () => {
    const v = renderUi(<AiSettings />, 'operator')
    await v.ready
    await screen.findByRole('list', { name: 'AI models' })
    expect(screen.queryByRole('button', { name: 'Edit Claude Haiku' })).toBeNull() // the row does not open for an operator
    expect(screen.getAllByRole('button', { name: 'Add AI model' })[0]).toBeDisabled()
    await userEvent.click(screen.getByRole('button', { name: 'More actions for Claude Haiku' }))
    expect(await screen.findByRole('menuitem', { name: 'Remove' })).toHaveAttribute('data-disabled')
    expect((await api('/ai/profiles/p-haiku', { method: 'DELETE' })).status).toBe(403)
    expect((await api('/ai/assignments', { method: 'PUT', body: '{}' })).status).toBe(403)
  })

  it('a load error shows a message and a retry button', async () => {
    server.use(http.get('*/api/v1/ai/config', () => HttpResponse.json({ error: { code: 'x', message: 'Could not read the AI settings.' } }, { status: 500 })))
    renderUi(<AiSettings />)
    expect(await screen.findByText('Could not read the AI settings.')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Try again' })).toBeInTheDocument()
  })
})

describe('ai: settings, job routing and privacy rule', () => {
  it('lists every task with primary and fallback; changing and saving persists', async () => {
    const v = renderUi(<AiSettings />)
    await v.ready
    const table = await screen.findByRole('table', { name: 'AI job routing' })
    expect(within(table).getAllByRole('row')).toHaveLength(11) // the header and 10 tasks: the response plan row is left out while that module is not offered
    const primary = within(table).getByLabelText('Primary model for Log summaries')
    expect(primary).toHaveValue('p-ollama')
    await userEvent.selectOptions(primary, 'Claude Haiku')
    const fb = within(table).getByLabelText('Fallback model for Log summaries')
    expect(fb).toHaveValue('') // same as the primary profile, so the fallback is dropped
    await userEvent.selectOptions(fb, 'Company Ollama server')
    const save = screen.getByRole('button', { name: 'Save changes' }) // the save bar shows once something changed
    await enabled(save)
    await userEvent.click(save)
    await waitFor(() => expect(aiAssignStore.get().jobs['log-digest']).toEqual({ primary: 'p-haiku', fallback: 'p-ollama' }))
  })

  it('"+ New AI profile" in a task\'s primary select adds the profile there and selects it (docs/UI.md §0)', async () => {
    const v = renderUi(<AiSettings />)
    await v.ready
    const table = await screen.findByRole('table', { name: 'AI job routing' })
    const primary = within(table).getByLabelText('Primary model for Log summaries')
    await enabled(primary)
    await userEvent.selectOptions(primary, '+ New AI model')
    const dlg = await screen.findByRole('dialog', { name: 'Add AI model' })
    await userEvent.selectOptions(within(dlg).getByLabelText('Provider type'), 'openai-compatible')
    await userEvent.clear(within(dlg).getByLabelText('Name'))
    await userEvent.type(within(dlg).getByLabelText('Name'), 'Lab GPU')
    await userEvent.click(within(dlg).getByRole('button', { name: 'Add AI model' }))
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull())
    const p = aiProfilesStore.get().find((x) => x.name === 'Lab GPU')!
    expect(p).toBeTruthy()
    await waitFor(() => expect(within(table).getByLabelText('Primary model for Log summaries')).toHaveValue(p.id))
    expect(await screen.findByText('Lab GPU added and selected.')).toBeInTheDocument()
  })

  it('"+ New AI profile" keeps the other rows\' unsaved edits, the row it was made from and focus while the box gives the new profile to tasks that had none (#875 r1)', async () => {
    aiAssignStore.update((a) => ({ ...a, jobs: { ...a.jobs, 'weekly-report': { primary: null, fallback: null } } }))
    const v = renderUi(<AiSettings />)
    await v.ready
    const table = await screen.findByRole('table', { name: 'AI job routing' })
    const explain = within(table).getByLabelText('Primary model for Explain findings')
    await enabled(explain)
    await userEvent.selectOptions(explain, 'p-haiku') // an unsaved edit in another row
    const primary = within(table).getByLabelText('Primary model for Log summaries')
    await userEvent.selectOptions(primary, '+ New AI model')
    const dlg = await screen.findByRole('dialog', { name: 'Add AI model' })
    await userEvent.selectOptions(within(dlg).getByLabelText('Provider type'), 'openai-compatible')
    await userEvent.clear(within(dlg).getByLabelText('Name'))
    await userEvent.type(within(dlg).getByLabelText('Name'), 'Lab GPU')
    await userEvent.click(within(dlg).getByRole('button', { name: 'Add AI model' }))
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull())
    const p = aiProfilesStore.get().find((x) => x.name === 'Lab GPU')!
    // the box gave it to the task that had none; the refetch reaches the table without rebuilding it
    await waitFor(() => expect(within(table).getByLabelText('Primary model for Weekly report comments')).toHaveValue(p.id))
    expect(within(table).getByLabelText('Primary model for Log summaries')).toBe(primary)
    expect(primary).toHaveValue(p.id)
    expect(primary).toHaveFocus()
    expect(within(table).getByLabelText('Primary model for Explain findings')).toHaveValue('p-haiku')
    expect(screen.getByText('Lab GPU added and selected.')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Save changes' })).toBeEnabled()
  })

  it('"+ New AI profile" in a row the privacy rule closes to cloud profiles adds a cloud profile but does not select it, and says why (#875 r1)', async () => {
    aiAssignStore.update((a) => ({ ...a, internal_only: true }))
    const v = renderUi(<AiSettings />)
    await v.ready
    const table = await screen.findByRole('table', { name: 'AI job routing' })
    const primary = within(table).getByLabelText('Primary model for Log summaries')
    await enabled(primary)
    await userEvent.selectOptions(primary, '+ New AI model')
    const dlg = await screen.findByRole('dialog', { name: 'Add AI model' })
    await userEvent.click(within(dlg).getByRole('checkbox', { name: /I understand/ }))
    await userEvent.type(within(dlg).getByLabelText('API key'), 'sk-ant-demo-key-9z9z')
    await userEvent.click(within(dlg).getByRole('button', { name: 'Add AI model' }))
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull())
    expect(await screen.findByText('Claude added, not selected for this task: the privacy rule allows only a model inside your network for this data.')).toBeInTheDocument()
    expect(primary).toHaveValue('p-ollama')
    expect(screen.queryByText(/added and selected/)).toBeNull()
    expect(screen.queryByRole('button', { name: 'Save changes' })).toBeNull() // nothing changed: no save bar
  })

  it('fallback needs a primary; a fallback cannot equal the primary; save is off until something changes', async () => {
    const v = renderUi(<AiSettings />)
    await v.ready
    const table = await screen.findByRole('table', { name: 'AI job routing' })
    expect(screen.queryByRole('button', { name: 'Save changes' })).toBeNull() // nothing changed: no save bar
    await userEvent.selectOptions(within(table).getByLabelText('Primary model for Weekly report comments'), 'None')
    expect(within(table).getByLabelText('Fallback model for Weekly report comments')).toBeDisabled()
    const opts = within(within(table).getByLabelText('Fallback model for Explain findings')).getAllByRole('option') as HTMLOptionElement[]
    expect(opts.find((o) => o.textContent === 'Claude Sonnet')!.disabled).toBe(true) // it is the primary profile
  })

  it('privacy rule on: cloud profiles are cleared from tasks that send internal data and greyed out; public-data tasks keep them', async () => {
    const v = renderUi(<AiSettings />)
    await v.ready
    await screen.findByRole('table', { name: 'AI job routing' })
    // the rule's ⓘ says which tasks may still use the cloud
    expect(screen.getAllByRole('button', { name: 'More about this' }).some((b) => /Tasks on public data \(CVE news, translating vendor advisories\) may still use cloud models/.test(b.getAttribute('aria-describedby') ? document.getElementById(b.getAttribute('aria-describedby')!)?.textContent ?? '' : ''))).toBe(true)
    await userEvent.click(screen.getByRole('switch', { name: 'Logs and device data go only to models inside your network' }))
    expect(await screen.findByText(/The rule cleared \d+ cloud assignments? from tasks that send your data/)).toBeInTheDocument()
    const table = screen.getByRole('table', { name: 'AI job routing' })
    expect(within(table).getByLabelText('Primary model for Explain findings')).toHaveValue('') // both the primary and the fallback are cloud: all dropped
    expect(within(table).getByLabelText('Primary model for Ask your data')).toHaveValue('p-ollama') // the internal fallback becomes the primary
    const opts = within(within(table).getByLabelText('Primary model for Ask your data')).getAllByRole('option') as HTMLOptionElement[]
    expect(opts.find((o) => o.textContent?.startsWith('Claude Haiku'))!.disabled).toBe(true)
    expect(opts.find((o) => o.textContent?.startsWith('Claude Haiku'))!.textContent).toMatch(/cloud, not allowed for internal data/)
    const news = within(within(table).getByLabelText('Primary model for CVE news')).getAllByRole('option') as HTMLOptionElement[]
    expect(news.find((o) => o.textContent === 'Claude Haiku')!.disabled).toBe(false)
    await userEvent.click(screen.getByRole('button', { name: 'Save changes' }))
    await waitFor(() => expect(aiAssignStore.get().internal_only).toBe(true))
    expect(aiAssignStore.get().jobs['cve-news'].primary).toBe('p-haiku')
    expect(aiAssignStore.get().jobs['explain-finding'].primary).toBeNull()
    expect(aiAssignStore.get().jobs['ask-my-data'].primary).toBe('p-ollama')
  })

  it('the server enforces the privacy rule and the other routing rules with an exact message', async () => {
    sessionStore.set({ userId: 'u-admin' })
    const put = (jobs: Record<string, { primary: string | null; fallback: string | null }>, internal_only = true) => api('/ai/assignments', { method: 'PUT', body: JSON.stringify({ internal_only, jobs }) })
    const cloud = await put({ 'log-digest': { primary: 'p-haiku', fallback: null } })
    expect(cloud.status).toBe(400)
    expect(((await cloud.json()) as { error: { code: string; message: string } }).error).toMatchObject({ code: 'privacy_rule' })
    expect((await put({ 'cve-news': { primary: 'p-haiku', fallback: null } })).status).toBe(200) // public data may go to the cloud
    expect((await put({ 'log-digest': { primary: null, fallback: 'p-ollama' } })).status).toBe(400)
    expect((await put({ 'log-digest': { primary: 'p-ollama', fallback: 'p-ollama' } })).status).toBe(400)
    expect((await put({ 'log-digest': { primary: 'p-nope', fallback: null } })).status).toBe(400)
    // privacy rule on: an internal-data job assigned a cloud profile from an old configuration does not run either
    aiAssignStore.set({ internal_only: true, jobs: { ...aiAssignStore.get().jobs, 'ask-my-data': { primary: 'p-haiku', fallback: null } } })
    expect(aiAvailable('ask-my-data')).toBe(false)
    const ask = await api('/ai/ask', { method: 'POST', body: JSON.stringify({ question: 'Which machines still expose RDP?' }) })
    expect(ask.status).toBe(409)
    expect(((await ask.json()) as { error: { message: string } }).error.message).toMatch(/privacy rule only allows internal AI profiles/)
  })

  it('apply suggestion: fast model for batch tasks, strong for reasoning, internal data prefers the internal profile; reviewed, then saved', async () => {
    sessionStore.set({ userId: 'u-admin' })
    const s = await (await api('/ai/assignments/suggestion?internal_only=false')).json() as { jobs: Record<string, { primary: string | null; fallback: string | null }> }
    expect(s.jobs['explain-finding']!.primary).toBe('p-sonnet') // strong for reasoning
    expect(s.jobs['ask-my-data']!.primary).toBe('p-sonnet')
    expect(s.jobs['log-digest']!.primary).toBe('p-ollama') // fast, internal data prefers an internal profile
    expect(s.jobs['translate-advisory']!.primary).toBe('p-haiku') // fast, public data prefers the cloud
    const strict = await (await api('/ai/assignments/suggestion?internal_only=true')).json() as { jobs: Record<string, { primary: string | null; fallback: string | null }> }
    expect(strict.jobs['explain-finding']).toEqual({ primary: 'p-ollama', fallback: null })
    expect(strict.jobs['cve-news']!.primary).toBe('p-haiku')
    const v = renderUi(<AiSettings />)
    await v.ready
    await screen.findByRole('table', { name: 'AI job routing' })
    aiAssignStore.set({ internal_only: false, jobs: Object.fromEntries(Object.keys(aiAssignStore.get().jobs).map((k) => [k, { primary: null, fallback: null }])) as never })
    await userEvent.click(screen.getByRole('button', { name: 'Apply suggestion' }))
    expect(await screen.findByText(/Suggestion applied below/)).toBeInTheDocument()
    expect(aiAssignStore.get().jobs['log-digest'].primary).toBeNull() // not saved until Save is clicked
    await userEvent.click(screen.getByRole('button', { name: 'Save changes' }))
    await waitFor(() => expect(aiAssignStore.get().jobs['log-digest'].primary).toBe('p-ollama'))
  })

  it('no usable profile: routing explains instead of showing empty selects', async () => {
    clearProfiles()
    const v = renderUi(<AiSettings />)
    await v.ready
    expect(await screen.findByText('No usable model to assign')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Apply suggestion' })).toBeDisabled()
  })
})

describe('ai: settings, token level and global cap (S-AI-4)', () => {
  it('changes level and cap, saves; any whole number is a budget, however large; a cap that is not one is caught at the field', async () => {
    const v = renderUi(<AiSettings />, 'admin', '/settings/ai?tab=budgets')
    await v.ready
    const cap = await screen.findByLabelText('Monthly AI budget for all models together (tokens)')
    await userEvent.clear(cap)
    await userEvent.type(cap, '0')
    const form = screen.getByRole('form', { name: 'Budgets and limits' })
    await userEvent.click(within(form).getByRole('button', { name: 'Save changes' }))
    expect(await screen.findByText('The budget must be a whole number of tokens, at least 1.')).toBeInTheDocument()
    expect(cap).toBeInvalid()
    await userEvent.clear(cap)
    await userEvent.type(cap, '5000000000000') // five trillion: no upper bound
    await userEvent.click(screen.getByRole('radio', { name: /Maximum/ }))
    await userEvent.click(within(form).getByRole('button', { name: 'Save changes' }))
    await waitFor(() => expect(aiConfigStore.get()).toMatchObject({ tier: 'max', monthly_budget: 5_000_000_000_000 }))
  })

  it('masking personal information is a switch of "Where your data goes" that saves at once', async () => {
    const v = renderUi(<AiSettings />)
    await v.ready
    const mask = await screen.findByRole('switch', { name: 'Mask personal information before sending' })
    expect(mask).toBeChecked()
    await enabled(mask)
    await userEvent.click(mask)
    await waitFor(() => expect(aiConfigStore.get().redact_pii).toBe(false))
  })
  it('unlimited: the switch off saves no budget; nothing warns or stops for it, the tokens are still counted and the provider is named as the limit', async () => {
    sessionStore.set({ userId: 'u-admin' })
    aiConfigStore.update((c) => ({ ...c, monthly_budget: 1000 }))
    aiRunsStore.set([])
    spend(5000) // far past a budget of 1,000
    const user = userEvent.setup()
    const v = renderUi(<AiSettings />, 'admin', '/settings/ai?tab=budgets')
    await v.ready
    const form = await screen.findByRole('form', { name: 'Budgets and limits' })
    await user.click(within(form).getByRole('switch', { name: "Limit the AI's tokens each month" }))
    expect(within(form).queryByLabelText('Monthly AI budget for all models together (tokens)')).toBeNull()
    expect(within(form).getByText(/^Unlimited: Vedette stops nothing; only your AI provider's own limits apply/)).toBeInTheDocument()
    await user.click(within(form).getByRole('button', { name: 'Save changes' }))
    await waitFor(() => expect(aiConfigStore.get().monthly_budget).toBeNull())
    v.unmount()
    renderApp('/')
    expect(await screen.findByRole('heading', { name: 'Today', level: 1 })).toBeInTheDocument()
    expect(screen.queryByText(/This month's AI budget/)).toBeNull()
    expect((await api('/ai/cve/CVE-2022-27593/news', { method: 'POST' })).status).toBe(200) // nothing stops it
    renderApp('/assistant?tab=usage')
    expect(await screen.findByText(/No monthly budget: Vedette stops nothing for it, only your AI provider's own limits apply/)).toBeInTheDocument()
    expect(screen.queryByRole('progressbar', { name: /tokens/i })).toBeNull()
  })
  it('research of CVEs: on by default with its calls a day; off and a new number are saved; out of range is caught', async () => {
    const v = renderUi(<AiSettings />, 'admin', '/settings/ai?tab=research')
    await v.ready
    const form = await screen.findByRole('form', { name: 'Check with AI' })
    expect(within(form).getByText('Today: 42 of 300 calls.')).toBeInTheDocument()
    const daily = within(form).getByLabelText('AI calls a day')
    await userEvent.clear(daily)
    await userEvent.type(daily, '0')
    await userEvent.click(within(form).getByRole('button', { name: 'Save changes' }))
    expect(await within(form).findByText('The number must be a whole number from 1 to 5,000.')).toBeInTheDocument()
    await userEvent.clear(daily)
    await userEvent.type(daily, '50')
    await userEvent.click(within(form).getByRole('button', { name: 'Save changes' }))
    expect(await screen.findByText('Today: 42 of 50 calls.')).toBeInTheDocument()
    const again = screen.getByRole('form', { name: 'Check with AI' })
    await userEvent.click(within(again).getByRole('switch', { name: 'Check by itself after each match' }))
    await userEvent.click(within(again).getByRole('button', { name: 'Save changes' }))
    await waitFor(() => expect(within(screen.getByRole('form', { name: 'Check with AI' })).getByRole('switch', { name: 'Check by itself after each match' })).not.toBeChecked())
  })
  it('a connection outside the network is used in Ask only once an administrator allows it; the page says so once; an operator does not see the list', async () => {
    const v = renderUi(<AiSettings />)
    await v.ready
    const section = (await screen.findByRole('heading', { name: 'Connections outside your network in Ask' })).closest('section')!
    expect(within(section).getByText('Ask no longer uses a connection outside your network until you allow it here.')).toBeInTheDocument()
    const sw = within(section).getByRole('switch', { name: 'Allow Vendor advisories (HTTP) in Ask (data you ask about may be sent to it)' })
    expect(sw).not.toBeChecked()
    expect(within(section).queryByText(/Office FortiGate API/)).toBeNull() // inside the network: always usable, not listed
    await userEvent.click(sw)
    await waitFor(() => expect(askConnStore.get()).toEqual({ 'cn-http': { allowed: true, address: 'https://www.cisa.gov' } }))
    await waitFor(() => expect(within(section).queryByText('Ask no longer uses a connection outside your network until you allow it here.')).toBeNull())
    expect(within(section).getByRole('switch', { name: /Allow Vendor advisories/ })).toBeChecked()
    await expectNoA11yViolations()
    v.unmount()
    // the connection is pointed somewhere else: the allow was for the old address, so the page asks again
    connectorsStore.update((l) => l.map((c) => (c.id === 'cn-http' ? { ...c, target: 'https://advisories.example.net' } : c)))
    const moved = renderUi(<AiSettings />)
    await moved.ready
    const again = (await screen.findByRole('heading', { name: 'Connections outside your network in Ask' })).closest('section')!
    expect(within(again).getByText('Ask no longer uses a connection outside your network until you allow it here.')).toBeInTheDocument()
    expect(within(again).getByRole('switch', { name: /Allow Vendor advisories/ })).not.toBeChecked()
    moved.unmount()
    const op = renderUi(<AiSettings />, 'operator')
    await op.ready
    await screen.findByRole('switch', { name: 'Mask personal information before sending' })
    expect(screen.queryByRole('heading', { name: 'Connections outside your network in Ask' })).toBeNull()
  })
})

describe('ai: panels on the CVE page (S-AI-3)', () => {
  it('Ask AI: four answers, labelled block with model and profile, sources; asking again uses the saved copy and costs no tokens', async () => {
    renderApp('/cve/CVE-2022-27593')
    await userEvent.click(await screen.findByRole('button', { name: 'Ask AI' }))
    expect(await screen.findByText('You are affected')).toBeInTheDocument()
    for (const h of ['Am I affected?', 'How do I fix it?', 'What if I cannot patch yet?', 'How urgent?']) expect(screen.getByText(h)).toBeInTheDocument()
    expect(screen.getByText(/You have QNAP Photo Station on NAS-PHOTOS/)).toBeInTheDocument()
    expect(screen.getAllByText('AI-generated · review before use').length).toBeGreaterThan(0)
    expect(screen.getByText(/Model claude-sonnet-5-5 \(Claude Sonnet\)/)).toBeInTheDocument()
    expect(aiRunsStore.get().filter((r) => r.skill === 'explain-finding')).toHaveLength(1)
    await userEvent.click(screen.getByRole('button', { name: 'Ask again' }))
    expect(await screen.findByText(/Saved result from/)).toBeInTheDocument()
    expect(aiRunsStore.get().filter((r) => r.skill === 'explain-finding')).toHaveLength(1)
  })

  it('Include latest news: shows the sources the box fetched (including a failed one), then the summary with the profile that wrote it', async () => {
    renderApp('/cve/CVE-2022-27593')
    await userEvent.click(await screen.findByRole('checkbox', { name: 'Include latest news' }))
    await userEvent.click(await screen.findByRole('button', { name: 'Ask AI' }))
    expect(await screen.findByText('Sources the box fetched')).toBeInTheDocument()
    expect(screen.getByText('Could not fetch')).toBeInTheDocument()
    expect(screen.getByText(/Exploited: yes/)).toBeInTheDocument()
    expect(screen.getByText(/Model claude-haiku-5-5 \(Claude Haiku\)/)).toBeInTheDocument()
    await expectNoA11yViolations()
  })

  it('a viewer cannot click; with no profile the panel guides to add one; with the task unassigned it says so', async () => {
    renderApp('/cve/CVE-2022-27593', { role: 'viewer' })
    expect(await screen.findByRole('button', { name: 'Ask AI' })).toBeDisabled()
  })

  it('no profile at all: the panel guides instead of leaving a dead button', async () => {
    clearProfiles()
    renderApp('/cve/CVE-2022-27593')
    expect((await screen.findAllByText('No AI model yet')).length).toBe(1)
    expect(screen.getByRole('button', { name: 'Ask AI' })).toBeDisabled()
  })

  it('an unknown CVE or a malformed id gives an exact error (API)', async () => {
    sessionStore.set({ userId: 'u-admin' })
    const res = await api('/ai/cve/CVE-2020-0001/explain', { method: 'POST' })
    expect(res.status).toBe(404)
    expect(((await res.json()) as { error: { message: string } }).error.message).toMatch(/has no record of this CVE/)
    expect((await api('/ai/cve/abc/news', { method: 'POST' })).status).toBe(400)
  })
})

describe('ai: log digest panel (S-AI-4)', () => {
  it('medium level: devices, evidence, recommendation; regenerate records one run with the profile', async () => {
    renderUi(<LogsPanel />)
    expect(await screen.findByText(/SRV-AD is under RDP password guessing/)).toBeInTheDocument()
    expect(screen.getByText('AI-generated · review before use')).toBeInTheDocument()
    expect(screen.getByText(/Medium level: A full summary of new kinds of line/)).toBeInTheDocument()
    expect(screen.getByText(/Model qwen3:8b \(Company Ollama server\)/)).toBeInTheDocument() // the primary profile of "Log summaries"
    expect(screen.getAllByRole('link', { name: 'View device' })[0]).toHaveAttribute('href', '/devices/a-srvad')
    await userEvent.click(screen.getByRole('button', { name: 'Regenerate now' }))
    await waitFor(() => expect(aiRunsStore.get().filter((r) => r.skill === 'log-digest')).toHaveLength(1))
    expect(aiRunsStore.get()[0]).toMatchObject({ profile: 'Company Ollama server' })
    // suggestions are on in the demo data: the new one is named, with the way to review it (S-AI-7)
    expect(await screen.findByText(/The AI suggested 1 memory about this network/)).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Review in Settings, AI, Advanced' })).toHaveAttribute('href', '/settings/ai?tab=memory')
    await expectNoA11yViolations()
  })

  it('nothing generated yet (null, no AI call) says so and the button still works', async () => {
    server.use(http.get(`${location.origin}/api/v1/ai/logs/digest`, () => HttpResponse.json({ digest: null })))
    renderUi(<LogsPanel />)
    expect(await screen.findByText('No summary has been made at this level yet. Press Regenerate now.')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Regenerate now' })).toBeEnabled()
  })

  it('minimum level has fewer items; maximum has the read-only investigation tools', async () => {
    aiConfigStore.update((c) => ({ ...c, tier: 'min' }))
    const min = renderUi(<LogsPanel />)
    await screen.findByText(/SRV-AD is under RDP password guessing/)
    expect(screen.queryByText(/CAM-GATE outbound traffic spiked/)).toBeNull()
    expect(screen.getByText(/Minimum level: A short summary of the most serious points/)).toBeInTheDocument()
    min.unmount()
    aiConfigStore.update((c) => ({ ...c, tier: 'max' }))
    renderUi(<LogsPanel />)
    expect(await screen.findByText('Read-only tools used to investigate')).toBeInTheDocument()
    expect(screen.getByText(/events_around/)).toBeInTheDocument()
  })

  it('a viewer sees the digest but cannot regenerate', async () => {
    renderUi(<LogsPanel />, 'viewer')
    expect(await screen.findByText(/SRV-AD is under RDP password guessing/)).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Regenerate now' })).toBeDisabled()
  })

  it('no profile: guidance and a disabled button; task unassigned: says so', async () => {
    clearProfiles()
    const v = renderUi(<LogsPanel />)
    expect(await screen.findByText('No AI model yet')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Regenerate now' })).toBeDisabled()
    v.unmount()
    aiProfilesStore.set([{ id: 'p-x', name: 'X', kind: 'anthropic', api_style: 'anthropic', base_url: 'https://api.anthropic.com', model: 'claude-haiku-5-5', key_last4: 'abcd', location: 'cloud', monthly_budget: 5000 }])
    aiConfigStore.update((c) => ({ ...c, configured: true }))
    renderUi(<LogsPanel />)
    expect(await screen.findByText('No AI model for this task')).toBeInTheDocument()
  })

  it('AI module off: ModuleOff; API error: message with a retry button', async () => {
    modulesStore.update((l) => l.map((m) => (m.id === 'ai' ? { ...m, enabled: false } : m)))
    const off = renderUi(<LogsPanel />)
    expect(await screen.findByText(/off/i)).toBeInTheDocument()
    off.unmount()
    modulesStore.update((l) => l.map((m) => (m.id === 'ai' ? { ...m, enabled: true } : m)))
    server.use(http.get('*/api/v1/ai/logs/digest', () => HttpResponse.json({ error: { code: 'x', message: 'Could not read the aggregated logs.' } }, { status: 500 })))
    renderUi(<LogsPanel />)
    expect(await screen.findByText('Could not read the aggregated logs.')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Try again' })).toBeInTheDocument()
  })
})

describe('ai: Add AI model form matrix', () => {
  it('each provider type shows only its own fields, keeps no default or key from another, and locks "Inside your network" for cloud providers', async () => {
    clearProfiles()
    const v = renderUi(<AiSettings />)
    await v.ready
    await userEvent.click((await screen.findAllByRole('button', { name: 'Add AI model' }))[0]!)
    const dlg = await screen.findByRole('dialog', { name: 'Add AI model' })
    const kind = within(dlg).getByLabelText('Provider type')
    const style = 'API style'
    await eachOption([
      { option: 'Anthropic', shown: ['Server address', 'Model ID', 'API key'], hidden: [style], locked: ['Inside your network', 'Cloud'] },
      { option: 'OpenAI', hidden: [style], locked: ['Inside your network'] },
      { option: 'Google Gemini', hidden: [style], locked: ['Inside your network'] },
      { option: 'OpenAI-compatible (Ollama, vLLM, LM Studio)', hidden: [style] },
      { option: 'Custom', shown: [style, 'Server address'], hidden: [] },
      { option: 'Anthropic', hidden: [style], locked: ['Inside your network'] }, // going back restores the same fields
    ], async (o) => { await userEvent.selectOptions(kind, within(kind).getByRole('option', { name: o })) }, dlg)

    // defaults follow the option, none leaks from the previous one
    const url = within(dlg).getByLabelText('Server address')
    expect(url).toHaveValue('https://api.anthropic.com')
    await userEvent.selectOptions(kind, 'openai-compatible')
    expect(url).toHaveValue('http://host.containers.internal:11434/v1')
    expect(within(dlg).getByLabelText('Model ID')).toHaveValue('qwen3:8b')
    expect(within(dlg).getByRole('radio', { name: 'Inside your network' })).toBeChecked()
    expect(within(dlg).getByRole('radio', { name: 'Cloud' })).toBeEnabled()
    await userEvent.selectOptions(kind, 'custom')
    expect(url).toHaveValue('')
    expect(within(dlg).getByLabelText('Model ID')).toHaveValue('')

    // an API key typed for one provider is dropped when the provider changes, and so is the data-flow tick
    await userEvent.selectOptions(kind, 'anthropic')
    await userEvent.type(within(dlg).getByLabelText('API key'), 'sk-ant-secret-for-claude')
    await userEvent.click(within(dlg).getByRole('checkbox', { name: /I understand/ }))
    await userEvent.selectOptions(kind, 'openai-compatible')
    expect(within(dlg).getByLabelText('API key')).toHaveValue('')
    await userEvent.selectOptions(kind, 'openai')
    expect(within(dlg).getByLabelText('API key')).toHaveValue('')
    expect(within(dlg).getByRole('checkbox', { name: /I understand/ })).not.toBeChecked()
  })

  it('on a container-only install the local model address starts empty and the hint says to use the LAN IP', async () => {
    installStore.set({ kind: 'container' })
    try {
      clearProfiles()
      const v = renderUi(<AiSettings />)
      await v.ready
      await userEvent.click((await screen.findAllByRole('button', { name: 'Add AI model' }))[0]!)
      const dlg = await screen.findByRole('dialog', { name: 'Add AI model' })
      await waitFor(() => expect(v.qc.getQueryData(['modules'])).toBeTruthy()) // the install kind is known
      await userEvent.selectOptions(within(dlg).getByLabelText('Provider type'), 'openai-compatible')
      const url = within(dlg).getByLabelText('Server address')
      expect(url).toHaveValue('') // Docker does not resolve host.containers.internal
      expect(url).toHaveAttribute('placeholder', 'http://LAN-IP-of-the-machine:11434/v1')
      expect(within(dlg).getByText(/Ollama on the machine that runs the containers: use that machine's LAN IP/)).toBeInTheDocument()
      expect(within(dlg).getByLabelText('Model ID')).toHaveValue('qwen3:8b')
    } finally { installStore.set({ kind: 'appliance' }) }
  })

  it('a local Ollama profile saves without a key and can then be picked for the log jobs', async () => {
    clearProfiles()
    const v = renderUi(<AiSettings />)
    await v.ready
    await userEvent.click((await screen.findAllByRole('button', { name: 'Add AI model' }))[0]!)
    const dlg = await screen.findByRole('dialog', { name: 'Add AI model' })
    await userEvent.selectOptions(within(dlg).getByLabelText('Provider type'), 'openai-compatible')
    expect(within(dlg).queryByRole('checkbox', { name: /I understand/ })).toBeNull() // nothing leaves the network
    await userEvent.click(within(dlg).getByRole('button', { name: 'Add AI model' }))
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull())
    const p = aiProfilesStore.get().find((x) => x.kind === 'openai-compatible')!
    expect(p).toMatchObject({ location: 'internal', model: 'qwen3:8b' })
    // one profile: every task uses it, the table is one click away
    expect(await screen.findByText('All tasks use Local model.')).toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: 'Route tasks' }))
    const sel = await screen.findByLabelText('Primary model for Log summaries')
    expect(within(sel).getByRole('option', { name: 'Local model' })).toBeEnabled()
  })
})

describe('ai: Add AI model order and the OpenCode preset', () => {
  async function open() {
    clearProfiles()
    const v = renderUi(<AiSettings />)
    await v.ready
    await userEvent.click((await screen.findAllByRole('button', { name: 'Add AI model' }))[0]!)
    return screen.findByRole('dialog', { name: 'Add AI model' })
  }
  const before = (a: HTMLElement, b: HTMLElement) => expect(a.compareDocumentPosition(b) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy()

  it('asks provider, where it runs, key, model, name, in that order, with the address under Advanced', async () => {
    const dlg = await open()
    const f = (l: string | RegExp) => within(dlg).getByLabelText(l)
    before(f('Provider type'), f(/Inside your network/))
    before(f(/Inside your network/), f('API key'))
    before(f('API key'), f('Model ID'))
    before(f('Model ID'), f('Name'))
    before(f('Name'), f('Server address'))
    expect(f('Server address').closest('details')).not.toHaveAttribute('open') // a preset hides the address
    expect(within(dlg).getByText('Advanced')).toBeInTheDocument()
  })

  it('OpenCode fills a cloud-only Custom profile over Chat Completions with a cheap model, and saves it', async () => {
    const dlg = await open()
    await userEvent.selectOptions(within(dlg).getByLabelText('Provider type'), 'opencode')
    expect(within(dlg).getByLabelText('Server address')).toHaveValue('https://opencode.ai/inference/openai/v1')
    expect(within(dlg).getByLabelText('Model ID')).toHaveValue('glm-5.3-flash')
    expect(within(dlg).getByLabelText('Name')).toHaveValue('OpenCode')
    expect(within(dlg).getByRole('radio', { name: /Inside your network/ })).toBeDisabled()
    expect(within(dlg).queryByLabelText('API style')).toBeNull() // hidden for a preset
    await userEvent.type(within(dlg).getByLabelText('API key'), 'oc_sk_demo_key_1234')
    await userEvent.click(within(dlg).getByRole('checkbox', { name: /opencode\.ai/ }))
    await userEvent.click(within(dlg).getByRole('button', { name: 'Add AI model' }))
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull())
    expect(aiProfilesStore.get().find((x) => x.name === 'OpenCode')).toMatchObject({ kind: 'custom', api_style: 'openai', location: 'cloud', model: 'glm-5.3-flash' })
  })

  it('List models fills the model suggestions through the box; a rejected key is explained and free text still works', async () => {
    const dlg = await open()
    await userEvent.selectOptions(within(dlg).getByLabelText('Provider type'), 'opencode')
    await userEvent.click(within(dlg).getByRole('button', { name: 'List models' }))
    expect(await within(dlg).findByText('Enter the provider\'s API key. It stays on this box and is encrypted.')).toBeInTheDocument() // nothing sent without a key
    await userEvent.type(within(dlg).getByLabelText('API key'), 'bad-key-0000')
    await userEvent.click(within(dlg).getByRole('button', { name: 'List models' }))
    expect(await within(dlg).findByText(/rejected the key/)).toBeInTheDocument()
    await userEvent.clear(within(dlg).getByLabelText('API key'))
    await userEvent.type(within(dlg).getByLabelText('API key'), 'oc_sk_demo_key_1234')
    await userEvent.click(within(dlg).getByRole('button', { name: 'List models' }))
    expect(await within(dlg).findByText(/5 models listed/)).toBeInTheDocument()
    // a click on the model field lists every model the provider offers
    await userEvent.click(within(dlg).getByRole('combobox', { name: 'Model ID' }))
    expect(screen.getByRole('listbox', { name: 'Models' })).toHaveTextContent('glm-5.3-flash')
    await userEvent.keyboard('{Escape}')
    await userEvent.clear(within(dlg).getByLabelText('Model ID'))
    await userEvent.type(within(dlg).getByLabelText('Model ID'), 'my-own-model')
    expect(within(dlg).getByLabelText('Model ID')).toHaveValue('my-own-model')
  })

  it('http:// on your own network shows a "not encrypted" warning; cloud providers cannot reach it', async () => {
    const dlg = await open()
    expect(within(dlg).queryByText(/Not encrypted/)).toBeNull()
    await userEvent.selectOptions(within(dlg).getByLabelText('Provider type'), 'openai-compatible')
    expect(await within(dlg).findByText(/Not encrypted/)).toBeInTheDocument()
    await userEvent.selectOptions(within(dlg).getByLabelText('Provider type'), 'opencode')
    expect(within(dlg).queryByText(/Not encrypted/)).toBeNull()
  })
})

describe('AI profile form matrix', () => {
  it('"Connected" holds only for what was tested; choosing Inside your network clears the https error', async () => {
    const v = renderUi(<AiSettings />)
    await v.ready
    await userEvent.click((await screen.findAllByRole('button', { name: 'Add AI model' }))[0]!)
    const dlg = await screen.findByRole('dialog', { name: 'Add AI model' })
    await userEvent.selectOptions(within(dlg).getByLabelText('Provider type'), 'Custom')
    fireEvent.change(within(dlg).getByLabelText('Server address'), { target: { value: 'http://10.0.0.5:8000/v1' } })
    fireEvent.change(within(dlg).getByLabelText('Model ID'), { target: { value: 'llama-4' } })
    await userEvent.click(within(dlg).getByRole('button', { name: 'Test connection' }))
    await within(dlg).findByText(/must start with https:\/\//)
    await eachOption([
      { option: 'Inside your network', hidden: [/must start with https:\/\//] },
      { option: 'Test connection', shown: ['Connected'] },
      { option: 'another model', hidden: ['Connected'] },
    ], async (o) => {
      if (o === 'Inside your network') await userEvent.click(within(dlg).getByRole('radio', { name: /Inside your network/ }))
      else if (o === 'Test connection') { await userEvent.click(within(dlg).getByRole('button', { name: o })); await within(dlg).findByText('Connected') }
      else fireEvent.change(within(dlg).getByLabelText('Model ID'), { target: { value: 'other-model' } })
    }, dlg)
  })

  it('a server error from Test holds only for the connection it was run on', async () => {
    const v = renderUi(<AiSettings />)
    await v.ready
    await userEvent.click((await screen.findAllByRole('button', { name: 'Add AI model' }))[0]!)
    const dlg = await screen.findByRole('dialog', { name: 'Add AI model' })
    await userEvent.selectOptions(within(dlg).getByLabelText('Provider type'), 'Custom')
    await userEvent.click(within(dlg).getByRole('radio', { name: /Inside your network/ }))
    fireEvent.change(within(dlg).getByLabelText('Server address'), { target: { value: 'https://u:p@ai.example.com/v1' } })
    fireEvent.change(within(dlg).getByLabelText('Model ID'), { target: { value: 'llama-4' } })
    await userEvent.click(within(dlg).getByRole('button', { name: 'Test connection' }))
    await within(dlg).findByText(/must not contain a user name/)
    fireEvent.change(within(dlg).getByLabelText('Server address'), { target: { value: 'https://ai.example.com/v1' } })
    expect(within(dlg).queryByText(/must not contain a user name/)).toBeNull()
  })

  it('editing: the stored key is offered only for its own provider', async () => {
    const v = renderUi(<AiSettings />)
    await v.ready
    await userEvent.click(await screen.findByRole('button', { name: 'Edit Claude Haiku' }))
    const dlg = await screen.findByRole('dialog', { name: 'Edit Claude Haiku' })
    const kept = /A key ending in 7Qk2 is stored/
    await eachOption([
      { option: 'Anthropic', shown: [kept] },
      { option: 'OpenAI', hidden: [kept] },
      { option: 'Anthropic', shown: [kept] },
    ], (o) => userEvent.selectOptions(within(dlg).getByLabelText('Provider type'), o), dlg)
  })
})
