// Logs, "AI watch" (S-AI-4): the state of the watch in one line, its notes with the AI's words marked, "Look now", and why it does
// not watch.
import { act, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { http, HttpResponse } from 'msw'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { expectNoA11yViolations, renderApp } from '@/test/render'
import { server } from '@/test/server'
import { aiConfigStore } from '@/mocks/stores'
import { seedAccessIncidents } from '@/features/notify/mocks'
import { aiLogsStore, logHeldStore, logRetryStore, logStopStore, logWatchStore } from './logMocks'

vi.setConfig({ testTimeout: 30_000 })
beforeEach(() => { seedAccessIncidents() })
afterEach(() => { server.events.removeAllListeners(); vi.useRealTimers() })

const open = async (role?: 'viewer' | 'operator') => {
  renderApp('/logs?view=ai', role ? { role } : undefined)
  await screen.findByRole('list', { name: 'AI watch notes' })
}
const notes = () => within(screen.getByRole('list', { name: 'AI watch notes' })).getAllByRole('article')
const state = () => screen.getByTestId('watch-state')

describe('logs: AI watch', () => {
  it('says in one line when it looked last, what waits and how often it looks', async () => {
    await open()
    expect(screen.getByRole('radio', { name: 'AI watch' })).toBeChecked()
    expect(state()).toHaveTextContent(/Last look \d\d:\d\d: 6 new messages read, nobody needed\./)
    expect(state()).toHaveTextContent('2 wait for the next look.')
    expect(state()).toHaveTextContent('Looks about 6 times a day with this month\'s budget.')
    await expectNoA11yViolations()
  })

  it('lists its notes newest first, the AI\'s words marked as the AI\'s, the incident it is part of a link', async () => {
    await open()
    const times = notes().map((n) => Date.parse(n.querySelector('time')!.dateTime))
    expect(times).toEqual([...times].sort((x, y) => y - x))
    const first = notes()[0]!
    const second = notes().find((n) => n.textContent!.includes('data leaving'))
    expect(first).toHaveTextContent('Nobody needed')
    expect(within(second!).getByText('Needs you now: data leaving')).toBeInTheDocument()
    expect(within(second!).getByText('AI-generated · review before use')).toBeInTheDocument()
    expect(second).toHaveTextContent('jonas read 412 files on SRV-FILE')
    expect(second).toHaveTextContent('The harmless explanation it sees: A backup or a copy job')
    expect(second).toHaveTextContent('About jonas.')
    expect(within(second!).getByRole('link', { name: 'Part of an incident' })).toHaveAttribute('href', expect.stringMatching(/^\/incidents\/st-/))
  })

  it('a look that called nobody is one line, and says what the AI said when it is opened', async () => {
    await open()
    const first = notes()[0]!
    const line = within(first).getByRole('button', { name: /^Nobody needed: what the AI said at / })
    expect(line).toHaveAttribute('aria-expanded', 'false')
    expect(within(first).queryByText(/addresses each account used before/)).toBeNull()
    await userEvent.click(line)
    expect(await within(first).findByText(/addresses each account used before/)).toBeVisible()
    expect(within(first).getByText('AI-generated · review before use')).toBeInTheDocument()
    // what the box says about a quiet look stays in sight
    expect(notes().find((n) => n.textContent!.includes('tried to instruct the AI'))).toBeVisible()
    await expectNoA11yViolations()
  })

  it('what an earlier look said is told once: the later note is one line that names it, except in an incident', async () => {
    const at = (h: number) => new Date(Date.UTC(2026, 11, 16, h)).toISOString()
    const ref = (x: string) => ({ ref: x, at: at(1), source: 'SRV-FILE', source_id: 'ls-1' })
    const base = { state: 'done', by: null, read: 3, sources: ['SRV-FILE'], call: 'today', innocent: '', not_checked: [], who: null, outcome: null, outcome_text: 'A note only: a change to confirm does not make an incident.', story: null, tried_to_instruct: false, withheld: 0, reason: '', model: 'm', tokens: 1 }
    const mine = [
      { ...base, id: 'n4', at: at(5), what: 'takeover', says: 'fourth', lines: [ref('a')], outcome: 'told', story: 'st-1' },
      { ...base, id: 'n3', at: at(4), what: 'unconfirmed_change', says: 'third', lines: [ref('z')] },
      { ...base, id: 'n2', at: at(3), what: 'unconfirmed_change', says: 'second', lines: [ref('b'), ref('c')] },
      { ...base, id: 'n1', at: at(2), what: 'unconfirmed_change', says: 'first', lines: [ref('a'), ref('b')] },
      { ...base, id: 'n0', at: at(1), what: 'takeover', says: 'zeroth', lines: [ref('a')], outcome: 'told', story: 'st-1' },
    ]
    server.use(http.get('*/api/v1/ai/logs/watch', () => HttpResponse.json({ on: true, stopped: null, busy: false, retry: null, held_back: 0, last: { at: at(5), read: 3, called: true }, waiting: 0, next_at: null, looks_today: 5, looks_a_day: 8, tokens_a_month: 1, model: 'm', notes: mine, total: mine.length })))
    await open()
    const shown = notes().map((n) => ({ says: ['zeroth', 'first', 'second', 'third', 'fourth'].filter((x) => within(n).queryByText(x)), fold: within(n).queryByRole('button', { name: /^Look today: a change to confirm, as at / }) }))
    expect(shown.map((x) => x.says)).toEqual([['fourth'], ['third'], [], ['first'], ['zeroth']])
    expect(shown.map((x) => !!x.fold)).toEqual([false, false, true, false, false])
    await userEvent.click(shown[2]!.fold!)
    expect(await within(notes()[2]!).findByText('second')).toBeVisible()
  })

  it('opens the lines a note rests on', async () => {
    await open()
    const jonas = notes().find((n) => n.textContent!.includes('jonas read'))!
    await userEvent.click(within(jonas).getByRole('button', { name: /^5 lines of the note of / }))
    expect(await within(jonas).findAllByLabelText('Log line')).toHaveLength(5)
  })

  it('says why nothing was told, what tried to instruct the AI, what was kept from it and which look failed', async () => {
    await open()
    const all = notes().map((n) => n.textContent).join('\n')
    expect(all).toContain('a person resolved the same about backup-admin this week')
    expect(all).toContain('A line in this look tried to instruct the AI.')
    expect(all).toContain('2 lines were kept from the AI by a rule of your company.')
    expect(all).toContain('This look did not finish. The model did not answer in time.')
    // nothing on the page says that all is well
    expect(document.body.textContent).not.toMatch(/nothing unusual|all clear|is safe|no threat/i)
  })

  it('looks now on request and asks again until the look is done', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    const wait = (ms: number) => act(async () => { await vi.advanceTimersByTimeAsync(ms) })
    let reads = 0
    server.events.on('request:start', ({ request }) => { if (request.method === 'GET' && new URL(request.url).pathname.endsWith('/ai/logs/watch')) reads++ })
    const u = userEvent.setup({ advanceTimers: vi.advanceTimersByTime })
    await open()
    await u.click(screen.getByRole('button', { name: 'Look now' }))
    await waitFor(() => expect(state()).toHaveTextContent('Looking at the new lines now…'))
    const before = reads
    await wait(5_100)
    await waitFor(() => expect(state()).toHaveTextContent('2 new messages read, nobody needed.'))
    expect(reads).toBe(before + 1)
    expect(notes()[0]).toHaveTextContent('started by admin@acme.example')
    await wait(12_000)
    expect(reads).toBe(before + 1)
  })

  it('not watching says since when and why, with the way out, and offers no look', async () => {
    logStopStore.set('not_good_enough')
    await open()
    expect(state()).toHaveTextContent(/Not watching since \d\d:\d\d\. The model did not pass the test/)
    expect(within(state()).getByRole('link', { name: 'See the test in Settings, AI' })).toHaveAttribute('href', '/settings/ai#ai-logs')
    expect(screen.queryByRole('button', { name: 'Look now' })).toBeNull()
    expect(state()).not.toHaveTextContent('Looks about')
  })

  it('switched off: an administrator gets the way to switch it on, and the notes stay', async () => {
    aiLogsStore.update((s) => ({ ...s, on: false }))
    await open()
    expect(state()).toHaveTextContent('Reading log lines is switched off.')
    expect(within(state()).getByRole('link', { name: 'Turn it on in Settings, AI' })).toBeInTheDocument()
    expect(notes().length).toBeGreaterThan(3)
  })

  it('a used-up budget says when it goes on, and Look now still works', async () => {
    logStopStore.set('budget')
    await open()
    expect(state()).toHaveTextContent(/It goes on on \d+ \w+ \d{4}/)
    expect(screen.getByRole('button', { name: 'Look now' })).toBeEnabled()
  })

  it('a look that got no answer says why and when it is tried again, and can be started now', async () => {
    logRetryStore.set({ watch: { reason: 'The model could not be reached.', at: new Date(Date.now() + 10 * 60_000).toISOString() } })
    await open()
    expect(state()).toHaveTextContent(/The last look got no answer\. The model could not be reached\. The box tries again at \d\d:\d\d\./)
    expect(state()).not.toHaveTextContent(/Looking at|Next look/)
    await userEvent.click(screen.getByRole('button', { name: 'Look now' }))
    await waitFor(() => expect(state()).toHaveTextContent('Looking at the new lines now…'))
    expect(state()).not.toHaveTextContent('got no answer')
  })

  it('says how many serious things opened no incident today', async () => {
    logHeldStore.set(2)
    await open()
    expect(screen.getByText('2 serious things opened no incident today: enough were opened. Read the notes below.')).toBeInTheDocument()
  })

  it('a viewer reads and cannot start a look', async () => {
    await open('viewer')
    expect(screen.getByRole('button', { name: 'Look now' })).toBeDisabled()
  })

  it('before the first look it says so, with no notes', async () => {
    logWatchStore.set({ sample: false, busy_until: 0, added: [], looked: [] })
    renderApp('/logs?view=ai')
    expect(await screen.findByText('No notes yet')).toBeInTheDocument()
    expect(state()).toHaveTextContent('Has not looked yet.')
  })

  it('without an AI model says so with the way to add one', async () => {
    aiConfigStore.update((c) => ({ ...c, configured: false }))
    await open()
    expect(within(state()).getByRole('link', { name: 'Add an AI model in Settings, AI' })).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Look now' })).toBeNull()
  })

  it('a watch that could not be read says why, with a way to try again', async () => {
    server.use(http.get('*/api/v1/ai/logs/watch', () => HttpResponse.json({ error: { code: 'internal', message: 'Could not read the watch.' } }, { status: 500 })))
    renderApp('/logs?view=ai')
    const region = await screen.findByRole('region', { name: 'AI watch' })
    expect(await within(region).findByText('Could not read the watch.')).toBeInTheDocument()
    expect(within(region).getByRole('button', { name: 'Try again' })).toBeInTheDocument()
  })

  it('past 6 looks an hour the box says to try later', async () => {
    logWatchStore.update((w) => ({ ...w, looked: Array.from({ length: 6 }, () => Date.now()) }))
    await open()
    await userEvent.click(screen.getByRole('button', { name: 'Look now' }))
    expect(await screen.findByRole('alert')).toHaveTextContent('You can start 6 looks an hour.')
  })
})
