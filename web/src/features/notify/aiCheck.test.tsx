// The AI check on an incident of kind access (S-ALERT-3, S-AI-4): the line under the title, the block with its states, the AI's words
// kept apart from the box's, and the incident the AI opened itself.
import { act, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { http, HttpResponse } from 'msw'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { expectNoA11yViolations, renderApp } from '@/test/render'
import { server } from '@/test/server'
import { aiConfigStore, modulesStore } from '@/mocks/stores'
import { logNoticedStore, logRetryStore, logStopStore } from '@/features/ai/logMocks'
import { accessStories, seedAccessIncidents } from './mocks'

vi.setConfig({ testTimeout: 30_000 })
beforeEach(() => { seedAccessIncidents() })
afterEach(() => { server.events.removeAllListeners(); vi.useRealTimers() })

const open = async (id: string, role?: 'viewer' | 'operator') => {
  renderApp(`/incidents/${id}`, role ? { role } : undefined)
  await screen.findByRole('heading', { level: 1 })
}
const storyOfIncident = (id: string) => accessStories().find((x) => x.id === id)!.story
const block = (name = 'AI check') => screen.findByRole('region', { name })

describe('notify: the AI check of an incident', () => {
  it('says the verdict under the title and in the block, with the AI\'s words marked as the AI\'s', async () => {
    await open('in-acc-takeover')
    const c = await block()
    expect(screen.getByRole('link', { name: /^AI check at .*: attack$/ })).toHaveAttribute('href', '#ai-check')
    expect(screen.getAllByRole('button', { name: /^Log line of / })[0]).toHaveTextContent('Log line')
    expect(within(c).getByText('Attack')).toBeInTheDocument()
    expect(within(c).getByText('AI-generated · review before use')).toBeInTheDocument()
    expect(c).toHaveTextContent('Somebody guessed the password of admin')
    // the points and what was not checked open on request, each point its lines
    expect(c).not.toHaveTextContent('40 wrong passwords from the same address')
    await userEvent.click(within(c).getByRole('button', { name: 'Why the AI says this' }))
    expect(c).toHaveTextContent('after 40 wrong passwords from the same address')
    expect(c).toHaveTextContent('Who typed the password')
    await userEvent.click(within(c).getByRole('button', { name: '2 lines of point 1' }))
    expect(await within(c).findAllByLabelText('Log line')).toHaveLength(2)
    await expectNoA11yViolations()
  })

  it('cannot tell says that this proves nothing, and steps that came after grey the word', async () => {
    await open('in-acc-door')
    const c = await block()
    expect(within(c).getByText('Cannot tell')).toHaveClass('text-muted')
    expect(c).toHaveTextContent('It found nothing that shows an attack. That does not prove there was none.')
    expect(c).toHaveTextContent('2 things happened after this check.')
    expect(within(c).getByRole('button', { name: 'Check again' })).toBeEnabled()
    expect(screen.getByRole('link', { name: /^AI check at .*, before the latest steps: cannot tell$/ })).toBeInTheDocument()
  })

  it('an incident that only asks a question gets what the logs say about it, and no verdict', async () => {
    await open('in-acc-admin')
    const c = await block('What the logs say about it')
    expect(within(c).getAllByRole('listitem').filter((x) => x.closest('[aria-label="Facts"]'))).toHaveLength(3)
    expect(c).not.toHaveTextContent(/Attack|Cannot tell/)
    expect(screen.queryByRole('link', { name: /^AI check/ })).toBeNull()
  })

  it('a check that waits says when it runs', async () => {
    await open('in-acc-scan')
    expect(await block()).toHaveTextContent(/Checks at \d\d:\d\d\./)
  })

  it('a check that got no answer says why and when it is tried again, and can be started now', async () => {
    const story = storyOfIncident('in-acc-scan')
    logRetryStore.set({ checks: { [story]: { reason: 'The model could not be reached.', at: new Date(Date.now() + 10 * 60_000).toISOString() } } })
    await open('in-acc-scan')
    const c = await block()
    expect(c).toHaveTextContent(/The model could not be reached\. The box tries again at \d\d:\d\d\./)
    expect(c).not.toHaveTextContent(/Checks at|Checking/)
    await userEvent.click(within(c).getByRole('button', { name: 'Check now' }))
    await waitFor(() => expect(c).toHaveTextContent('Checking'))
    expect(c).not.toHaveTextContent('tries again')
  })

  it('a question keeps what the AI noticed and its lines, before and after its check', async () => {
    const story = storyOfIncident('in-acc-admin')
    logNoticedStore.set([story])
    await open('in-acc-admin')
    const c = await block('What the logs say about it')
    expect(c).toHaveTextContent(/What it noticed at \d\d:\d\d/)
    expect(within(c).getByRole('button', { name: /of what it noticed$/ })).toBeInTheDocument()
    expect(within(c).getAllByRole('listitem').filter((x) => x.closest('[aria-label="Facts"]'))).toHaveLength(3)
  })

  it('a check of a question that has no fact to add says so instead of an empty block', async () => {
    server.use(http.get('*/api/v1/ai/logs/checks/:story', () => HttpResponse.json({ state: 'done', stopped: null, due_at: null, reason: '', noticed: [],
      result: { at: new Date().toISOString(), verdict: null, found_nothing: false, text: '', points: [], not_checked: [], after: 0, model: 'qwen3:8b', tokens: 900 } })))
    await open('in-acc-admin')
    const c = await block('What the logs say about it')
    expect(c).toHaveTextContent(/The AI checked this at \d\d:\d\d and had no facts to add\./)
    expect(within(c).queryByText('AI-generated · review before use')).toBeNull()
  })

  it('a check that failed says why and offers to try again, to an operator only', async () => {
    await open('in-acc-no')
    const c = await block()
    expect(c).toHaveTextContent('The check did not finish. The model did not answer in time.')
    expect(within(c).getByRole('button', { name: 'Try again' })).toBeEnabled()
  })

  it('a viewer reads why it failed and who can start it again', async () => {
    await open('in-acc-no', 'viewer')
    const c = await block()
    expect(within(c).queryByRole('button', { name: 'Try again' })).toBeNull()
    expect(c).toHaveTextContent('An operator can start a check.')
  })

  it('while a check runs the page asks again every 5 seconds, and stops when it leaves', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    const wait = (ms: number) => act(async () => { await vi.advanceTimersByTimeAsync(ms) })
    let reads = 0
    server.events.on('request:start', ({ request }) => { if (request.method === 'GET' && new URL(request.url).pathname.includes('/ai/logs/checks/')) reads++ })
    const u = userEvent.setup({ advanceTimers: vi.advanceTimersByTime })
    await open('in-acc-learned')
    const c = await block()
    expect(c).toHaveTextContent('This incident was not checked.')
    await u.click(within(c).getByRole('button', { name: 'Check now' }))
    await waitFor(() => expect(c).toHaveTextContent('Checking now'))
    const before = reads
    await wait(5_100)
    await waitFor(() => expect(within(c).getByText('Cannot tell')).toBeInTheDocument())
    expect(reads).toBe(before + 1)
    await wait(12_000)
    expect(reads).toBe(before + 1) // done: nothing more to wait for
    await u.click(within(c).getByRole('button', { name: 'Why the AI says this' }))

    // a check that still runs when the person leaves is not asked about again
    await u.click(screen.getByRole('link', { name: 'Incidents', current: false }))
    await wait(12_000)
    expect(reads).toBe(before + 1)
  })

  it('leaving a page whose check waits stops the asking', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    const wait = (ms: number) => act(async () => { await vi.advanceTimersByTimeAsync(ms) })
    let reads = 0
    server.events.on('request:start', ({ request }) => { if (new URL(request.url).pathname.includes('/ai/logs/checks/')) reads++ })
    const u = userEvent.setup({ advanceTimers: vi.advanceTimersByTime })
    await open('in-acc-scan')
    await block()
    const first = reads
    await wait(5_100)
    expect(reads).toBe(first + 1)
    await u.click(within(screen.getByRole('navigation', { name: 'Breadcrumb' })).getByRole('link', { name: 'Incidents' }))
    await screen.findByRole('table', { name: 'Incidents' })
    const left = reads
    await wait(15_000)
    expect(reads).toBe(left)
  })

  it('without an AI model an administrator gets the way to Settings', async () => {
    aiConfigStore.update((c) => ({ ...c, configured: false }))
    await open('in-acc-learned')
    const c = await block()
    expect(within(c).getByRole('link', { name: 'Add an AI model in Settings, AI' })).toHaveAttribute('href', '/settings/ai#ai-profiles')
    expect(within(c).queryByRole('button', { name: 'Check now' })).toBeNull()
  })

  it('without an AI model others read who can set one up', async () => {
    aiConfigStore.update((c) => ({ ...c, configured: false }))
    await open('in-acc-learned', 'operator')
    const c = await block()
    expect(c).toHaveTextContent('An administrator can set up an AI model.')
    expect(within(c).queryByRole('link')).toBeNull()
  })

  it('a used-up budget says when it goes on, and Check now still works', async () => {
    logStopStore.set('budget')
    await open('in-acc-learned')
    const c = await block()
    expect(c).toHaveTextContent(/It goes on on \d+ \w+ \d{4}/)
    expect(within(c).getByRole('button', { name: 'Check now' })).toBeEnabled()
    expect(within(c).getByRole('link', { name: 'Raise the budget' })).toHaveAttribute('href', '/settings/ai#ai-cap')
  })

  it('a model that did not pass the test offers no check and leads to the test', async () => {
    logStopStore.set('not_good_enough')
    await open('in-acc-learned')
    const c = await block()
    expect(c).toHaveTextContent('it missed 2 of 5 break-ins')
    expect(within(c).queryByRole('button', { name: 'Check now' })).toBeNull()
    expect(within(c).getByRole('link', { name: 'See the test in Settings, AI' })).toHaveAttribute('href', '/settings/ai#ai-logs')
  })

  it('with the AI module off there is no block and nothing is asked', async () => {
    modulesStore.update((l) => l.map((m) => (m.id === 'ai' ? { ...m, enabled: false } : m)))
    let asked = 0
    server.events.on('request:start', ({ request }) => { if (new URL(request.url).pathname.includes('/ai/logs/')) asked++ })
    await open('in-acc-takeover')
    await screen.findByRole('region', { name: 'Why it matters' })
    expect(screen.queryByRole('region', { name: 'AI check' })).toBeNull()
    expect(asked).toBe(0)
  })

  it('a resolved incident nobody checked has no block: there is nothing to act on', async () => {
    seedAccessIncidents((l) => l.map((x) => (x.id === 'in-acc-learned' ? { ...x, status: 'resolved' as const } : x)))
    await open('in-acc-learned')
    await screen.findByRole('region', { name: 'Why it matters' })
    await new Promise((r) => setTimeout(r, 50))
    expect(screen.queryByRole('region', { name: 'AI check' })).toBeNull()
  })

  it('the same block is in the drawer of the list', async () => {
    renderApp('/incidents?incident=in-acc-takeover')
    const drawer = await screen.findByRole('dialog')
    expect(await within(drawer).findByRole('link', { name: /^AI check at .*: attack$/ })).toBeInTheDocument()
    expect(within(drawer).getByRole('heading', { name: 'AI check' })).toBeInTheDocument()
    expect(within(drawer).getByText('Attack')).toBeInTheDocument()
  })
})

describe('notify: an incident the AI opened', () => {
  it('says who noticed it, what to do, and asks whether it is expected', async () => {
    await open('in-acc-noticed')
    expect(screen.getByRole('heading', { level: 1 })).toHaveTextContent('jonas: files may be leaving the network (noticed by the AI)')
    expect(screen.getByRole('region', { name: 'Why it matters' })).toHaveTextContent('No rule confirms it, and it can be wrong.')
    const q = screen.getByRole('region', { name: 'Question for you' })
    expect(within(q).getByRole('heading', { name: 'Is this expected?' })).toBeInTheDocument()
    expect(q).toHaveTextContent('The AI does not bring it up again for 90 days.')
    const c = await block()
    expect(within(c).getByText('Probably an attack')).toBeInTheDocument()
    await userEvent.click(within(c).getByRole('button', { name: 'Why the AI says this' }))
    expect(c).toHaveTextContent('jonas read 412 files on SRV-FILE')
    await userEvent.click(within(c).getByRole('button', { name: /lines of what it noticed/ }))
    expect((await within(c).findAllByLabelText('Log line'))[0]).toHaveTextContent('salaries.xlsx')
    await expectNoA11yViolations()
  })

  it('yes asks nothing about what to remember: the box remembers it for 90 days', async () => {
    await open('in-acc-noticed')
    await userEvent.click(within(screen.getByRole('region', { name: 'Question for you' })).getByRole('button', { name: 'Yes, it is expected' }))
    const dialog = await screen.findByRole('dialog')
    expect(within(dialog).getByRole('heading', { name: 'Answer: it is expected' })).toBeInTheDocument()
    expect(within(dialog).queryByRole('radio')).toBeNull()
    await userEvent.click(within(dialog).getByRole('button', { name: 'Yes, it is expected' }))
    expect(await screen.findByText(/answered that this is expected/)).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Reopen' })).toBeInTheDocument()
  })

  it('Not sure gives a text for the IT provider that holds what the box says, not what the AI wrote', async () => {
    const user = userEvent.setup()
    await open('in-acc-noticed')
    await user.click(within(screen.getByRole('region', { name: 'Question for you' })).getByRole('button', { name: 'Not sure' }))
    const text = (within(await screen.findByRole('dialog')).getByRole('textbox', { name: 'Text for your IT provider' }) as HTMLTextAreaElement).value
    expect(text).toContain('jonas: files may be leaving the network (noticed by the AI)')
    expect(text).toContain('Files may be leaving the network: jonas on SRV-FILE, noticed by the AI')
    expect(text).not.toContain('412 files')
  })
})
