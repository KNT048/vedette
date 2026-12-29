// Learning to read a device the box has no reader for: what a person sees of it in the list, the drawer and the notice.
import { act, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { http, HttpResponse } from 'msw'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { logLearnStore, logStopStore } from '@/features/ai/logMocks'
import { auditStore, modulesStore } from '@/mocks/stores'
import { expectNoA11yViolations, renderApp } from '@/test/render'
import { server } from '@/test/server'
import { rows as activity } from './activityMocks'
import { learnedStore, sampleRules } from './learnedMocks'
import { learnSources, sources } from './mocks'
import type { LogLearn } from '@/features/ai/types'
import type { LearnedView } from './types'
import type { Role } from '@/lib/session'

vi.setConfig({ testTimeout: 30_000 })
beforeEach(() => { sources.set([...sources.get(), ...learnSources()]) })
afterEach(() => { vi.useRealTimers() })

async function drawer(id: string, name: string, role: Role = 'admin') {
  renderApp(`/logs?tab=sources&reads=${id}`, { role })
  const d = within(await screen.findByRole('dialog', { name: `What Vedette reads: ${name}` }))
  return d
}
const audited = (action: string) => auditStore.get().some((e) => e.action === action)

describe('logs: learning to read a device', () => {
  it('the list says what waits and what is in use', async () => {
    renderApp('/logs?tab=sources')
    expect((await screen.findAllByRole('button', { name: /Learned to read it: check it: details for GATE$/ })).length).toBeGreaterThan(0)
    expect((await screen.findAllByRole('button', { name: /Looks like FortiGate: details for EDGE$/ })).length).toBeGreaterThan(0)
    expect(screen.getAllByRole('button', { name: /Learned from its lines: details for AP-CTRL$/ }).length).toBeGreaterThan(0)
  })

  it('rules to check show a real line with who and from where marked, and Use takes only what stays ticked', async () => {
    const d = await drawer('ls-gate', 'GATE')
    expect(await d.findByText('Vedette learned how to read GATE. Is this right?')).toBeInTheDocument()
    const refused = within(d.getByRole('group', { name: 'Sign-in refused' }))
    expect(refused.getByText('14 lines like this')).toBeInTheDocument()
    expect([...d.getByRole('group', { name: 'Sign-in refused' }).querySelectorAll('mark')].map((m) => m.textContent)).toEqual(['anna', '192.168.10.105'])
    expect(refused.getByText('result=3 and result=7 also occur here. Vedette does not read lines with them.')).toBeInTheDocument()
    expect(within(d.getByRole('group', { name: 'New account' })).getByText('lea', { selector: 'span' })).toBeInTheDocument()
    await expectNoA11yViolations()

    // the keyboard alone: leave one out, then Use
    const u = userEvent.setup()
    d.getByRole('checkbox', { name: 'New account' }).focus()
    await u.keyboard(' ')
    expect(d.getByRole('checkbox', { name: 'New account' })).not.toBeChecked()
    d.getByRole('button', { name: 'Use' }).focus()
    await u.keyboard('{Enter}')
    expect(await d.findByText(/^In use since .*, confirmed by /)).toBeInTheDocument()
    expect(learnedStore.get()['ls-gate']!.used!.rules.map((r) => r.id)).toEqual(['r-refused', 'r-accepted'])
    expect(d.queryByRole('checkbox')).toBeNull()
    expect(audited('logs.learned_use')).toBe(true)
  })

  it('Use with nothing ticked says so, and Not now drops what waits', async () => {
    const u = userEvent.setup()
    const d = await drawer('ls-gate', 'GATE')
    for (const box of await d.findAllByRole('checkbox')) await u.click(box)
    await u.click(d.getByRole('button', { name: 'Use' }))
    expect(d.getByRole('alert')).toHaveTextContent('Tick at least one to use.')
    expect(audited('logs.learned_use')).toBe(false)
    await u.click(d.getByRole('button', { name: 'Not now' }))
    expect(await d.findByText(/Vedette looked on .*, and nothing is in use\./)).toBeInTheDocument()
    expect(audited('logs.learned_not_now')).toBe(true)
  })

  it('a viewer sees the lines and cannot press', async () => {
    const d = await drawer('ls-gate', 'GATE', 'viewer')
    expect(await d.findByText('Vedette learned how to read GATE. Is this right?')).toBeInTheDocument()
    expect(d.getByRole('button', { name: 'Use' })).toBeDisabled()
    expect(d.getByRole('button', { name: 'Not now' })).toBeDisabled()
    for (const box of d.getAllByRole('checkbox')) expect(box).toBeDisabled()
  })

  it('an error of the box is said', async () => {
    server.use(http.post('*/logs/sources/:id/learned', () => HttpResponse.json({ error: { code: 'nothing_ready', message: 'There is nothing waiting to be used.' } }, { status: 409 })))
    const u = userEvent.setup()
    const d = await drawer('ls-gate', 'GATE')
    await u.click(await d.findByRole('button', { name: 'Use' }))
    expect(await d.findByRole('alert')).toHaveTextContent('There is nothing waiting to be used.')
  })

  it('a device that looks like another type is read as it, or the person says it is not', async () => {
    const u = userEvent.setup()
    const d = await drawer('ls-edge', 'EDGE')
    expect(await d.findByText('These lines look like FortiGate.')).toBeInTheDocument()
    expect(d.getByRole('button', { name: 'It is another device' })).toBeEnabled()
    await u.click(d.getByRole('button', { name: 'Read them as FortiGate' }))
    await waitFor(() => expect(sources.get().find((s) => s.id === 'ls-edge')!.kind).toBe('fortigate'))
    await waitFor(() => expect(d.queryByText('These lines look like FortiGate.')).toBeNull())
  })

  it('"It is another device" drops the suggestion', async () => {
    const u = userEvent.setup()
    const d = await drawer('ls-edge', 'EDGE')
    await u.click(await d.findByRole('button', { name: 'It is another device' }))
    await waitFor(() => expect(d.queryByText('These lines look like FortiGate.')).toBeNull())
    expect(audited('logs.learned_not_like')).toBe(true)
  })

  it('rules in use say since when and by whom, and can be stopped', async () => {
    const u = userEvent.setup()
    const d = await drawer('ls-ap', 'AP-CTRL')
    expect(await d.findByText(/confirmed by admin@acme\.example\./)).toBeInTheDocument()
    await u.click(d.getByRole('button', { name: 'Stop using' }))
    expect(await d.findByText(/Vedette looks by itself once AP-CTRL/)).toBeInTheDocument()
    expect(audited('logs.learned_stop')).toBe(true)
  })

  it('nothing found says what to do, and Learn now runs it to rules to check', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    const u = userEvent.setup({ advanceTimers: (ms) => vi.advanceTimersByTime(ms) })
    const d = await drawer('ls-print', 'PRINTER')
    expect(await d.findByText(/looked at 96 lines of PRINTER and found no sign-in/)).toBeInTheDocument()
    expect(await d.findByText('To help it, sign in on PRINTER with a wrong password, then select Learn now.')).toBeInTheDocument()
    await u.click(d.getByRole('button', { name: 'Learn now' }))
    expect(await d.findByText('Vedette is looking at the lines of PRINTER. This takes a few minutes.')).toBeInTheDocument()
    await act(() => vi.advanceTimersByTimeAsync(11_000))
    expect(await d.findByText('Vedette learned how to read PRINTER. Is this right?')).toBeInTheDocument()
    expect(logLearnStore.get()['ls-print']!.done).toBe(true)
  })

  it('a device not looked at yet says when it happens; what holds the AI is said with the way out', async () => {
    logStopStore.set('no_model')
    const d = await drawer('ls-nas', 'NAS')
    expect(await d.findByText(/looks by itself once NAS has sent about 50 lines over a day, unless it already reads who signs in there/)).toBeInTheDocument()
    expect(await d.findByRole('link', { name: /model/i })).toHaveAttribute('href', '/settings/ai#ai-profiles')
    expect(d.queryByRole('button', { name: 'Learn now' })).toBeNull()
  })

  it('without the AI module it says so', async () => {
    modulesStore.update((l) => l.map((m) => (m.id === 'ai' ? { ...m, enabled: false } : m)))
    const d = await drawer('ls-nas', 'NAS')
    expect(await d.findByText('Learning needs the AI module.')).toBeInTheDocument()
    expect(d.queryByText(/looks by itself/)).toBeNull()
    expect(d.getByRole('link', { name: 'Turn it on' })).toHaveAttribute('href', '/settings/modules#module-ai')
  })

  it('a viewer cannot press Learn now', async () => {
    const d = await drawer('ls-nas', 'NAS', 'viewer')
    expect(await d.findByRole('button', { name: /Learn now/ })).toBeDisabled()
  })

  it('a device with a reader has no part about learning', async () => {
    const d = await drawer('ls-1', 'FW-HQ')
    expect(await d.findByRole('button', { name: 'Test it' })).toBeInTheDocument()
    expect(d.queryByText('Learning from its lines')).toBeNull()
  })

  it('the wrong-password test offers to learn from the lines that came, with the moment it began', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    const u = userEvent.setup({ advanceTimers: (ms) => vi.advanceTimersByTime(ms) })
    let since = ''
    server.use(
      http.get('*/logs/activity', () => HttpResponse.json({ items: [], total: 0 })),
      http.post('*/ai/logs/learn/:source', async ({ request }) => { since = ((await request.json()) as { since: string }).since; return HttpResponse.json({ state: 'running', stopped: null, due_at: null, reason: '' }) }),
    )
    const d = await drawer('ls-nas', 'NAS')
    const began = Date.now()
    await u.click(await d.findByRole('button', { name: 'Test it' }))
    await d.findByText('Now try to sign in to NAS with a wrong password.')
    // the sample NAS keeps sending lines while the test waits
    await act(() => vi.advanceTimersByTimeAsync(121_000))
    expect(await d.findByText('Lines arrive from NAS, but Vedette cannot read a refused sign-in in them.')).toBeInTheDocument()
    await u.click(d.getByRole('button', { name: /Learn from these lines/ }))
    await waitFor(() => expect(Date.parse(since)).toBeGreaterThanOrEqual(began))
    expect(await d.findByText('Vedette is looking at the lines of NAS. This takes a few minutes.')).toBeInTheDocument()
    // while the lines are looked at, only the part about learning speaks
    expect(d.queryByRole('button', { name: /Learn from these lines|Test again/ })).toBeNull()
    expect(d.queryByText(/cannot read a refused sign-in/)).toBeNull()
    expect(document.activeElement).toBe(document.getElementById('learned'))
  })

  it('one notice above the sources opens the drawer', async () => {
    const u = userEvent.setup()
    renderApp('/logs?tab=sources')
    const link = await screen.findByRole('link', { name: /Check it.*GATE/ })
    expect(screen.getByText('Vedette learned how to read GATE.')).toBeInTheDocument()
    expect(screen.getByText('2 more devices wait for you.')).toBeInTheDocument()
    link.focus()
    await u.keyboard('{Enter}')
    expect(await screen.findByRole('dialog', { name: 'What Vedette reads: GATE' })).toBeInTheDocument()
  })

  it('a viewer gets no notice', async () => {
    renderApp('/logs?tab=sources', { role: 'viewer' })
    await screen.findAllByRole('button', { name: /details for GATE$/ })
    expect(screen.queryByText('Vedette learned how to read GATE.')).toBeNull()
  })

  it('Home and an empty Activity page say it too', async () => {
    const home = renderApp('/')
    expect(await screen.findByText('Vedette learned how to read GATE.')).toBeInTheDocument()
    home.unmount()
    server.use(http.get('*/logs/activity', () => HttpResponse.json({ items: [], total: 0 })))
    renderApp('/logs?view=activity')
    expect(await screen.findByText('Vedette learned how to read GATE.')).toBeInTheDocument()
  })

  const edit = (id: string, over: Partial<LearnedView>) => learnedStore.update((m) => ({ ...m, [id]: { ...m[id]!, ...over } }))
  const inUse = () => ({ at: '2026-11-01T10:00:00Z', by: 'admin@acme.example', rules: sampleRules().slice(0, 1) })

  it.each([['ls-gate', 'GATE', 'Vedette learned how to read GATE. Is this right?'], ['ls-edge', 'EDGE', 'These lines look like FortiGate.']])(
    'what is in use stays, with Stop using, under what waits (%s)', async (id, name, waits) => {
      edit(id, { used: inUse() })
      const u = userEvent.setup()
      const d = await drawer(id, name)
      expect(await d.findByText(waits)).toBeInTheDocument()
      expect(d.getByText(/^In use since .*, confirmed by admin@acme\.example\./)).toBeInTheDocument()
      const what = d.getByRole('button', { name: 'What it reads' })
      expect(what).toHaveAttribute('aria-expanded', 'false')
      await u.click(what)
      expect(what).toHaveAttribute('aria-expanded', 'true')
      await u.click(d.getByRole('button', { name: 'Stop using' }))
      await waitFor(() => expect(d.queryByText(/^In use since/)).toBeNull())
      expect(d.getByText(waits)).toBeInTheDocument()
    })

  it('in use, a later look that brought nothing is said', async () => {
    edit('ls-ap', { used: inUse(), tried: { at: '2026-11-02T10:00:00Z', outcome: 'nothing', lines: 40 } })
    const d = await drawer('ls-ap', 'AP-CTRL')
    expect(await d.findByText(/looked at 40 lines of AP-CTRL and found no other sign-in\./)).toBeInTheDocument()
    expect(d.getByRole('button', { name: 'Stop using' })).toBeEnabled()
  })

  it('in use without refused sign-ins, it says that guessing is not seen and how to change that', async () => {
    acceptedOnly()
    const d = await drawer('ls-ap', 'AP-CTRL')
    expect(await d.findByText(/^Vedette does not know yet what a refused sign-in on AP-CTRL looks like.* Test it below\.$/)).toBeInTheDocument()
    expect(d.getByRole('button', { name: 'Test it' })).toBeEnabled()
    await userEvent.setup().click(d.getByRole('button', { name: 'Stop using' }))
    await waitFor(() => expect(d.queryByText(/refused sign-in on AP-CTRL looks like/)).toBeNull())
  })

  it('with a refused sign-in among what is read, nothing is said to be missing', async () => {
    edit('ls-ap', { used: inUse() })
    const d = await drawer('ls-ap', 'AP-CTRL')
    expect(await d.findByRole('button', { name: 'Stop using' })).toBeInTheDocument()
    expect(d.queryByText(/looks like, so it cannot see/)).toBeNull()
  })

  it('a look from before the use is not said again', async () => {
    edit('ls-ap', { used: inUse(), tried: { at: '2026-10-30T10:00:00Z', outcome: 'unproven', lines: 40 } })
    const d = await drawer('ls-ap', 'AP-CTRL')
    expect(await d.findByRole('button', { name: 'Stop using' })).toBeInTheDocument()
    expect(d.queryByText(/could not read them safely/)).toBeNull()
  })

  /** What the box answers about the run over the lines, to a look and to a press. */
  const runIs = (run: Partial<LogLearn>) => {
    const answer = () => HttpResponse.json({ state: 'none', stopped: null, due_at: null, reason: '', ...run })
    server.use(http.get('*/ai/logs/learn/:source', answer), http.post('*/ai/logs/learn/:source', answer))
  }
  const acceptedOnly = (id = 'ls-ap') => edit(id, { learnable: true, like: null, ready: null, tried: null, used: { ...inUse(), rules: sampleRules().slice(1, 2) } })

  it('in use, a run that failed is said, with a way to try again', async () => {
    runIs({ state: 'failed', reason: 'The model did not answer in time.' })
    const d = await drawer('ls-ap', 'AP-CTRL')
    expect(await d.findByText('The last try did not finish. The model did not answer in time.')).toBeInTheDocument()
    expect(d.getByRole('button', { name: 'Stop using' })).toBeEnabled()
    runIs({ state: 'waiting', due_at: new Date().toISOString() })
    await userEvent.setup().click(d.getByRole('button', { name: /Learn now/ }))
    expect(await d.findByText('Vedette is about to look at the lines of AP-CTRL.')).toBeInTheDocument()
    expect(d.queryByText(/did not finish/)).toBeNull()
  })

  it('in use, a run that waits for its turn is shown, and nothing below speaks about a test', async () => {
    acceptedOnly()
    runIs({ state: 'waiting', due_at: new Date(Date.now() + 36e5).toISOString() })
    const d = await drawer('ls-ap', 'AP-CTRL')
    expect(await d.findByText(/^Vedette looks at the lines of AP-CTRL at /)).toBeInTheDocument()
    expect(d.getByRole('button', { name: 'Stop using' })).toBeEnabled()
    expect(d.queryByText(/refused sign-in on AP-CTRL looks like/)).toBeNull()
    expect(d.queryByRole('button', { name: 'Test it' })).toBeNull()
  })

  it('in use, a run that waits for another try says why and when', async () => {
    runIs({ state: 'waiting', due_at: new Date(Date.now() + 36e5).toISOString(), reason: 'The model could not be reached.' })
    const d = await drawer('ls-ap', 'AP-CTRL')
    expect(await d.findByText(/^The model could not be reached\. Vedette tries again at /)).toBeInTheDocument()
    expect(d.getByRole('button', { name: 'Test it' })).toBeEnabled()
    expect(d.queryByRole('button', { name: /Learn now/ })).toBeNull()
  })

  it('in use without refused sign-ins, what keeps the AI from learning them is said with the way out', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    const u = userEvent.setup({ advanceTimers: (ms) => vi.advanceTimersByTime(ms) })
    logStopStore.set('no_model')
    server.use(http.get('*/logs/activity', () => HttpResponse.json({ items: [], total: 0 })))
    acceptedOnly('ls-nas')
    const d = await drawer('ls-nas', 'NAS')
    expect(await d.findByText(/refused sign-in on NAS looks like/)).toBeInTheDocument()
    expect(await d.findByRole('link', { name: /model/i })).toHaveAttribute('href', '/settings/ai#ai-profiles')
    expect(d.queryByText(/Test it below/)).toBeNull()
    // the device is not to blame for what the box cannot read
    await u.click(d.getByRole('button', { name: 'Test it' }))
    await d.findByText('Now try to sign in to NAS with a wrong password.')
    await act(() => vi.advanceTimersByTimeAsync(121_000))
    expect(await d.findByText('Lines arrive from NAS, but Vedette cannot read a refused sign-in in them.')).toBeInTheDocument()
    expect(d.queryByRole('button', { name: /Learn from these lines/ })).toBeNull()
  })

  it('in use without refused sign-ins and without the AI module, it says so', async () => {
    modulesStore.update((l) => l.map((m) => (m.id === 'ai' ? { ...m, enabled: false } : m)))
    acceptedOnly()
    const d = await drawer('ls-ap', 'AP-CTRL')
    expect(await d.findByText('Learning needs the AI module.')).toBeInTheDocument()
    expect(d.queryByText(/Test it below/)).toBeNull()
  })

  it('sign-ins read already are not called none', async () => {
    activity.set([...activity.get(), { ...activity.get()[0]!, id: 'ev-900', source_id: 'ls-print', type: 'signin', ok: true }])
    const d = await drawer('ls-print', 'PRINTER')
    expect(await d.findByText(/found no other sign-in\./)).toBeInTheDocument()
  })

  it('a decision somebody else has taken takes the card away', async () => {
    const u = userEvent.setup()
    const d = await drawer('ls-gate', 'GATE')
    const use = await d.findByRole('button', { name: 'Use' })
    edit('ls-gate', { ready: null })
    await u.click(use)
    await waitFor(() => expect(d.queryByRole('button', { name: 'Use' })).toBeNull())
  })

  it('no line about other values where the box names none', async () => {
    const d = await drawer('ls-gate', 'GATE')
    expect(within(await d.findByRole('group', { name: 'Sign-in accepted' })).queryByText(/also occur/)).toBeNull()
  })

  it('a type that takes no TCP is saved as UDP', async () => {
    sources.update((l) => l.map((s) => (s.id === 'ls-edge' ? { ...s, proto: 'tcp' } : s)))
    edit('ls-edge', { like: 'sophos' })
    const u = userEvent.setup()
    const d = await drawer('ls-edge', 'EDGE')
    await u.click(await d.findByRole('button', { name: /^Read them as Sophos/ }))
    await waitFor(() => expect(sources.get().find((s) => s.id === 'ls-edge')).toMatchObject({ kind: 'sophos', proto: 'udp' }))
  })

  it('a type that takes no TLS gets no button that would fail', async () => {
    sources.update((l) => l.map((s) => (s.id === 'ls-edge' ? { ...s, proto: 'tls' } : s)))
    edit('ls-edge', { like: 'sophos' })
    const d = await drawer('ls-edge', 'EDGE')
    expect(await d.findByRole('button', { name: 'It is another device' })).toBeInTheDocument()
    expect(d.queryByRole('button', { name: /^Read them as/ })).toBeNull()
  })
})
