import { describe, expect, it } from 'vitest'
import { screen, within } from '@testing-library/react'
import { http, HttpResponse } from 'msw'
import { renderApp } from '@/test/render'
import { server } from '@/test/server'
import { sessionStore } from '@/mocks/stores'
import { fmtTime } from '@/lib/format'
import { scanningView } from './mocks'
import type { ScanPlan } from './types'

const T = { timeout: 5000 }
const at = (hoursAhead: number) => new Date(Math.ceil(Date.now() / 3600e3) * 3600e3 + hoursAhead * 3600e3).toISOString()

describe('the device page says whether the device is being checked and when its next checks are', () => {
  const answer = (extra: Record<string, unknown>) => server.use(http.get('*/api/v1/scanning/history', () => HttpResponse.json({ items: [], now: null, next_check_at: null, next_full_ports_at: null, ...extra })))
  const open = async () => {
    sessionStore.set({ userId: 'u-admin' })
    renderApp('/devices/a-nas02?tab=checks')
    return screen.findByRole('heading', { name: 'Last checks' }, T)
  }

  it('a check running shows the time the box expects it to end and a link to the run', async () => {
    answer({ now: { run_id: 'run-9', state: 'running', ahead: 0, eta_at: new Date(Date.now() + 4 * 60_000).toISOString() } })
    await open()
    expect(await screen.findByText('Being checked now', undefined, T)).toBeInTheDocument()
    expect(screen.getByText(/^about 4 min left$/)).toBeInTheDocument()
    expect(screen.getAllByRole('link', { name: 'Open the run' }).some((l) => l.getAttribute('href')?.includes('run-9'))).toBe(true)
  })

  it('a running check the box cannot time shows no time', async () => {
    answer({ now: { run_id: 'run-9', state: 'running', ahead: 0, eta_at: null } })
    await open()
    expect(await screen.findByText('Being checked now', undefined, T)).toBeInTheDocument()
    expect(screen.queryByText(/left$/)).toBeNull()
  })

  it('a check waiting says how many runs are ahead of it', async () => {
    answer({ now: { run_id: 'run-9', state: 'waiting', ahead: 2, eta_at: null } })
    await open()
    expect(await screen.findByText('Waiting for the scanner, 2 ahead', undefined, T)).toBeInTheDocument()
  })

  it('a waiting check is told once, by the line above, and its row keeps the check before it', async () => {
    answer({
      now: { run_id: 'run-9', state: 'waiting', ahead: 3, eta_at: null },
      items: [{ id: 'run-9', kind: 'device', engine: 'nmap-versions', label: 'A device', outcome: 'running', text: 'Running', trigger: 'automatic', target_id: null, started_at: new Date(Date.now() - 3600e3).toISOString(), ended_at: null }],
    })
    await open()
    expect(await screen.findByText('Waiting for the scanner, 3 ahead', undefined, T)).toBeInTheDocument()
    expect(screen.queryByText('Running')).toBeNull()
  })

  it('a check paused for the scan window says so in the run\'s own words, and is the next check, told once', async () => {
    answer({ now: { run_id: 'run-9', state: 'waiting', ahead: 4, eta_at: null }, next_check_at: at(30) })
    server.use(http.get('*/api/v1/runs/run-9', () => HttpResponse.json({ id: 'run-9', status: 'waiting', waiting_for: 'the scan window (opens 22:00)', children: [] })))
    await open()
    expect(await screen.findByText('Waiting for the scan window (opens 22:00)', undefined, T)).toBeInTheDocument()
    expect(screen.queryByText(/^Waiting for the scanner/)).toBeNull()
    expect(screen.queryByText(/^Next check:/)).toBeNull()
  })

  it('a check that waits with nobody ahead starts next', async () => {
    answer({ now: { run_id: 'run-9', state: 'waiting', ahead: 0, eta_at: null } })
    await open()
    expect(await screen.findByText('Starts next', undefined, T)).toBeInTheDocument()
  })

  it('shows the next checks and leaves out the one the box cannot tell', async () => {
    const next = at(30)
    answer({ next_check_at: next, next_full_ports_at: null })
    await open()
    const line = (await screen.findByText(/^Next check:/, undefined, T)).closest('span')!
    expect(line).toHaveTextContent(new RegExp(`${fmtTime(next)}$`))
    expect(line.querySelector('time')).toHaveAttribute('title', expect.stringContaining(fmtTime(next)))
    expect(screen.queryByText(/^All ports:/)).toBeNull()
  })

  it('says nothing about the future when the box can tell nothing', async () => {
    answer({})
    await open()
    await screen.findByText('Device check: ports, services, software', undefined, T)
    expect(screen.queryByText(/^Next check:/)).toBeNull()
    expect(screen.queryByText(/^All ports:/)).toBeNull()
    expect(screen.queryByText(/Being checked now|Waiting for the scanner|Starts next/)).toBeNull()
  })
})

describe('Scans Overview says what the next scan window runs and roughly when', () => {
  const plan = (over: Partial<ScanPlan>): ScanPlan => ({
    window_from_at: at(30), window_to_at: at(37), overruns: false,
    items: [
      { step: 'first', devices: 2, est_start_at: at(30), est_minutes: 6, gives_way: true },
      { step: 'sweep', devices: 512, est_start_at: null, est_minutes: null, gives_way: true },
      { step: 'weekly_full', devices: 3, est_start_at: null, est_minutes: 18, gives_way: true },
    ],
    ...over,
  })
  const open = async (p: ScanPlan | null, nucleiNext?: string) => {
    sessionStore.set({ userId: 'u-admin' })
    const v = scanningView()
    const engines = nucleiNext === undefined ? v.engines : v.engines.map((e) => (e.id === 'nuclei' ? { ...e, enabled: true, next_run_at: nucleiNext } : e))
    server.use(http.get('*/api/v1/scanning', () => HttpResponse.json({ ...v, engines, plan: p })))
    renderApp('/scans')
    return within(await screen.findByRole('list', { name: 'What each scan window runs, in order' }, T))
  }

  it('shows a step\'s start, length and count, leaves out a part that is null, and tags the steps that give way', async () => {
    const p = plan({})
    const list = await open(p)
    const rows = list.getAllByRole('listitem')
    expect(rows[0]).toHaveTextContent(`≈ ${fmtTime(p.items[0]!.est_start_at)}·about 6 min·2 devices`)
    expect(rows[0]).toHaveTextContent('Gives way to your scans')
    expect(rows[2]).toHaveTextContent('512 addresses')
    expect(rows[2]).not.toHaveTextContent('≈')
    expect(rows[2]).not.toHaveTextContent('about')
    expect(rows[3]).toHaveTextContent('Weekly scan of every port: 3 devices, about 18 min')
  })

  it('a step the plan leaves out says there is nothing to do, and the rule is said once', async () => {
    const list = await open(plan({}))
    const rows = list.getAllByRole('listitem')
    // SNMP round, safe checks and public scans are not in tonight's plan
    for (const i of [1, 4, 5]) expect(rows[i]).toHaveTextContent('Nothing to do in this window')
    expect(rows[3]).not.toHaveTextContent('Nothing to do in this window')
    expect(screen.getAllByText('Scans a person starts go first; background steps give way and go on after.')).toHaveLength(1)
  })

  it('the safe checks name their next run only when it falls after the planned window', async () => {
    const p = plan({})
    const rows = (await open(p, p.window_from_at)).getAllByRole('listitem')
    // due inside the window with nothing to check: the plan already says so, a "Next" time beside it would read as work
    expect(rows[4]).toHaveTextContent('Nothing to do in this window')
    expect(rows[4]).not.toHaveTextContent('Next:')
  })

  it('the safe checks\' run after the planned window is named', async () => {
    const rows = (await open(plan({}), at(60))).getAllByRole('listitem')
    expect(rows[4]).toHaveTextContent('Next:')
  })

  it('warns when tonight\'s work does not fit, and only then', async () => {
    await open(plan({ overruns: true }))
    expect(screen.getByText('Tonight\'s work does not fit the window; what is left goes on in the next window.')).toBeInTheDocument()
  })

  it('does not warn when it fits', async () => {
    await open(plan({}))
    expect(screen.queryByText(/does not fit the window/)).toBeNull()
  })

  it('names the next window when it opens on another day', async () => {
    await open(plan({ window_from_at: at(30), window_to_at: at(37) }))
    expect(screen.getByText('Next window')).toBeInTheDocument()
  })

  it('with no plan the card is as it was: no rule, no times, no "nothing to do"', async () => {
    await open(null)
    expect(screen.queryByText(/Scans a person starts go first/)).toBeNull()
    expect(screen.queryByText('Nothing to do in this window')).toBeNull()
    expect(screen.queryByText('Next window')).toBeNull()
  })
})
