// "Scanners now" on the Scans overview: what each engine is doing, from the box (GET /runs/engines), and the causes of steps that did not run.
import { describe, expect, it, vi } from 'vitest'
import { render, screen, within } from '@testing-library/react'
import { MemoryRouter } from 'react-router'
import { http, HttpResponse } from 'msw'
import { renderApp } from '@/test/render'
import { server } from '@/test/server'
import { sessionStore } from '@/mocks/stores'
import { enginesMock } from './mocks'
import { RunSteps } from './RunSteps'
import type { RunStep } from './types'

vi.setConfig({ testTimeout: 20_000 })
const T = { timeout: 5000 }
const board = async () => within(await screen.findByRole('heading', { name: 'Scanners now' }, T)).getByText('Scanners now').closest('section')!
const answer = (items: unknown) => server.use(http.get('*/api/v1/runs/engines', () => HttpResponse.json({ items })))
const free = (id: string) => ({ id, places: [{ kept_for: null, run: null }], waiting: { people: 0, scheduled: 0, background: 0, next: null }, background_eta_at: null })

describe('the Scanners now board', () => {
  it('a busy engine shows its places, who started each, the end time only where the box has one, and what waits and why', async () => {
    sessionStore.set({ userId: 'u-admin' })
    renderApp('/scans')
    const sec = within(await board())
    const card = (await sec.findByRole('heading', { name: 'Network scanner (nmap)' }, T)).closest('div')!.parentElement!
    const c = within(card as HTMLElement)
    // the shared place: a background check with the box's end time (hover has the exact time)
    expect(c.getByRole('link', { name: 'Check of Printer-2F' })).toHaveAttribute('href', '/runs/run-e1?from=scans')
    expect(c.getByText('Started by Vedette')).toBeInTheDocument()
    expect(c.getByText(/^about [3-4] min left$/)).toHaveAttribute('title', expect.stringMatching(/\d/))
    // the place kept for people: a person's run, its progress, and no time (the box cannot tell)
    expect(c.getByText('Kept for people')).toBeInTheDocument()
    expect(c.getByText('admin@acme.example')).toBeInTheDocument()
    expect(c.getByRole('progressbar', { name: 'Progress of Check of 10.20.0.0/22' })).toHaveAttribute('aria-valuenow', '30')
    expect(c.getAllByText(/min left/)).toHaveLength(1)
    // the line of what waits, then the next run with the box's own sentence
    expect(c.getByText('1 from people · 5 background')).toBeInTheDocument()
    expect(c.getByRole('link', { name: 'Check of BN340' })).toBeInTheDocument()
    expect(c.getByText('Queued behind “Check of Printer-2F”; it starts within about 4 minutes')).toBeInTheDocument()
    expect(c.getByText(/^Background work done in about (33|34|35) min$/)).toBeInTheDocument()
    // an idle engine is one quiet line, not a card; the words lane and slot are never shown
    expect(sec.getByText('Safe checks (Nuclei) · free')).toBeInTheDocument()
    expect(sec.queryByRole('heading', { name: /Safe checks/ })).toBeNull()
    expect(sec.queryByText(/\b(lane|slot)\b/i)).toBeNull()
  })

  it('when every engine is idle the section is one line', async () => {
    answer([free('nmap'), free('nuclei')])
    renderApp('/scans')
    const sec = within(await board())
    expect(await sec.findByText('Every scanner is free', undefined, T)).toBeInTheDocument()
    expect(sec.queryByRole('heading', { level: 3 })).toBeNull()
  })

  it('a run with no end time from the box shows none', async () => {
    const busy = enginesMock()[0]!
    answer([{ ...busy, places: [{ kept_for: null, run: { ...busy.places[0]!.run!, eta_at: null } }], waiting: { people: 0, scheduled: 0, background: 0, next: null }, background_eta_at: null }])
    renderApp('/scans')
    const sec = within(await board())
    expect(await sec.findByRole('link', { name: 'Check of Printer-2F' }, T)).toBeInTheDocument()
    expect(sec.queryByText(/left/)).toBeNull()
  })
})

describe('the cause of a step that did not run', () => {
  it('a step that was not needed is quiet and not counted; one that waited too long shows its label and the box\'s sentence', async () => {
    renderApp('/runs/run-x11-2')
    const steps = within(await screen.findByRole('list', { name: 'Steps of Scan of example.com' }, T)).getAllByRole('listitem')
    const quiet = steps[4]!
    expect(within(quiet).getByText('Not needed')).toHaveClass('text-muted')
    expect(within(quiet).getByText('Not needed: there was nothing for this step to do.')).toBeInTheDocument()
    // the two not-needed steps are not in the count: 7 of the 7 other steps ran, and the line names no step that did not run for them
    expect(screen.getByText(/^7 of 7 steps ran · 1 step did not run · 1 partly done$/)).toBeInTheDocument()
    expect(within(steps[3]!).getByText('Scanner not available')).toBeInTheDocument()
    expect(within(steps[3]!).getByText('Not run: the scanner for this step was not available.')).toBeInTheDocument()
  })

  it('a step that waited too long, and one whose scanner was away, say so; the second links to its scanner when the engine is known', () => {
    const step = (seq: number, name: string, cause: RunStep['cause'], reason: string): RunStep =>
      ({ seq, name, status: 'skipped', total: 1, done: 0, note: null, cause, reason, started_at: null, ended_at: '2026-12-09T10:00:00Z' })
    render(
      <MemoryRouter>
        <RunSteps label="Steps" engine="nuclei" steps={[step(1, 'Templates', 'waited_too_long', 'Not run: it waited 4 hours for the scanner and was given up.'),
          step(2, 'Web scan', 'engine_unavailable', 'Not run: the scanner for this step was not available.')]} />
      </MemoryRouter>,
    )
    const [a, b] = within(screen.getByRole('list', { name: 'Steps' })).getAllByRole('listitem')
    expect(within(a!).getByText('Waited over 4 hours')).toBeInTheDocument()
    expect(within(a!).getByText('Not run: it waited 4 hours for the scanner and was given up.')).toBeInTheDocument()
    expect(within(a!).queryByRole('link')).toBeNull()
    expect(within(b!).getByRole('link', { name: 'Open the scanner' })).toHaveAttribute('href', '/scans?tab=engines#nuclei')
  })
})
