// Learning to read a device the box has no reader for: what a person sees of it in the list, the drawer and the notice.
import { act, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { http, HttpResponse } from 'msw'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { logLearnStore, logStopStore } from '@/features/ai/logMocks'
import { auditStore, modulesStore } from '@/mocks/stores'
import { expectNoA11yViolations, renderApp } from '@/test/render'
import { server } from '@/test/server'
import { learnedStore } from './learnedMocks'
import { learnSources, sources } from './mocks'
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

  it('Use is locked with nothing ticked, and Not now drops what waits', async () => {
    const u = userEvent.setup()
    const d = await drawer('ls-gate', 'GATE')
    for (const box of await d.findAllByRole('checkbox')) await u.click(box)
    expect(d.getByRole('button', { name: 'Use' })).toBeDisabled()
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
    expect(await d.findByText(/Vedette looks at these lines by itself once AP-CTRL/)).toBeInTheDocument()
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
    expect(await d.findByText(/looks at these lines by itself once NAS has sent them for a day/)).toBeInTheDocument()
    expect(await d.findByRole('link', { name: /model/i })).toHaveAttribute('href', '/settings/ai#ai-profiles')
    expect(d.queryByRole('button', { name: 'Learn now' })).toBeNull()
  })

  it('without the AI module it says so', async () => {
    modulesStore.update((l) => l.map((m) => (m.id === 'ai' ? { ...m, enabled: false } : m)))
    const d = await drawer('ls-nas', 'NAS')
    expect(await d.findByText('Learning needs the AI module.')).toBeInTheDocument()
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
    // a line arrives while the test waits
    sources.update((l) => l.map((s) => (s.id === 'ls-nas' ? { ...s, last_received: new Date(Date.now() + 1000).toISOString() } : s)))
    await act(() => vi.advanceTimersByTimeAsync(121_000))
    expect(await d.findByText('Lines arrive from NAS, but Vedette cannot read a refused sign-in in them.')).toBeInTheDocument()
    await u.click(d.getByRole('button', { name: /Learn from these lines/ }))
    await waitFor(() => expect(Date.parse(since)).toBeGreaterThanOrEqual(began))
    expect(await d.findByText('Vedette is looking at the lines of NAS. This takes a few minutes.')).toBeInTheDocument()
    expect(d.queryByRole('button', { name: /Learn from these lines/ })).toBeNull()
  })

  it('one notice above the sources opens the drawer', async () => {
    const u = userEvent.setup()
    renderApp('/logs?tab=sources')
    const link = await screen.findByRole('link', { name: /Check it.*GATE/ })
    expect(screen.getByText('Vedette learned how to read GATE. Check it.')).toBeInTheDocument()
    expect(screen.getByText('1 more device waits for you.')).toBeInTheDocument()
    link.focus()
    await u.keyboard('{Enter}')
    expect(await screen.findByRole('dialog', { name: 'What Vedette reads: GATE' })).toBeInTheDocument()
  })

  it('a viewer gets no notice', async () => {
    renderApp('/logs?tab=sources', { role: 'viewer' })
    await screen.findAllByRole('button', { name: /details for GATE$/ })
    expect(screen.queryByText('Vedette learned how to read GATE. Check it.')).toBeNull()
  })

  it('Home and an empty Activity page say it too', async () => {
    const home = renderApp('/')
    expect(await screen.findByText('Vedette learned how to read GATE. Check it.')).toBeInTheDocument()
    home.unmount()
    server.use(http.get('*/logs/activity', () => HttpResponse.json({ items: [], total: 0 })))
    renderApp('/logs?view=activity')
    expect(await screen.findByText('Vedette learned how to read GATE. Check it.')).toBeInTheDocument()
  })
})
