// Runs: every run of every engine on one list, each with its own page that says where it is, why, and what can be done about it.
import { describe, expect, it, vi } from 'vitest'
import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { http, HttpResponse } from 'msw'
import { renderApp } from '@/test/render'
import { server } from '@/test/server'
import { auditStore } from '@/mocks/stores'
import { runsPoll } from './api'
import { runsStore } from './mocks'
import { runs as scanRuns } from '@/features/scan/mocks'

vi.setConfig({ testTimeout: 20_000 })
const T = { timeout: 5000 }
const range = () => screen.getAllByRole('status').map((s) => s.textContent ?? '').find((x) => /^\d+–\d+ of \d+/.test(x)) ?? ''

describe('Scans › Runs', () => {
  it('lists every engine\'s runs with their state and reason; a state filter asks the box and the run opens its page', async () => {
    const asked: string[] = []
    server.events.on('request:start', ({ request }) => { const u = new URL(request.url); if (u.pathname === '/api/v1/runs') asked.push(u.search) })
    const user = userEvent.setup()
    renderApp('/scans?tab=runs')
    const table = await screen.findByRole('table', { name: 'Runs of every engine' }, T)
    const sweep = within(table).getByRole('link', { name: 'LAN sweep of 192.0.2.0/24, 10.20.0.0/16' })
    expect(sweep).toHaveAttribute('href', '/runs/run-m1?from=scans')
    // each row reads as the box's own line of words
    expect(within(table).getByText('Waiting for the scan window (opens 23:00); 6,528 of 65,792 addresses')).toBeInTheDocument()
    expect(within(table).getByText('Stopped: Vedette restarted')).toBeInTheDocument()
    expect(within(table).getByText('Queued behind “Check NAS-PHOTOS”; it starts when that run ends')).toBeInTheDocument()
    // a run that has not started shows its queue time as such, never as a start
    const queuedRow = within(table).getByRole('link', { name: 'Check WEB01' }).closest('tr')!
    expect(within(queuedRow).getByText(/^Not started \(queued .+\)$/)).toBeInTheDocument()
    await user.selectOptions(screen.getByRole('combobox', { name: 'State' }), 'queued')
    await waitFor(() => expect(asked.at(-1)).toBe('?status=queued&limit=25'), T)
    await waitFor(() => expect(within(screen.getByRole('table', { name: 'Runs of every engine' })).queryByRole('link', { name: /LAN sweep/ })).toBeNull(), T)
    expect(within(screen.getByRole('table', { name: 'Runs of every engine' })).getByRole('link', { name: 'Check WEB01' })).toHaveAttribute('href', '/runs/run-m3?from=scans')
    server.events.removeAllListeners()
  })

  it('the device filter picks one device of the inventory and asks the box for its runs only', async () => {
    const asked: string[] = []
    server.events.on('request:start', ({ request }) => { const u = new URL(request.url); if (u.pathname === '/api/v1/runs') asked.push(u.search) })
    const user = userEvent.setup()
    renderApp('/scans?tab=runs')
    await screen.findByRole('table', { name: 'Runs of every engine' }, T)
    await user.click(screen.getByRole('combobox', { name: 'Device' }))
    await user.click(await screen.findByRole('option', { name: /NAS-PHOTOS/ }, T))
    await waitFor(() => expect(asked.at(-1)).toBe('?subject_kind=device&subject_id=a-nas02&limit=25'), T)
    const table = screen.getByRole('table', { name: 'Runs of every engine' })
    await waitFor(() => expect(within(table).queryByRole('link', { name: 'Check WEB01' })).toBeNull(), T)
    expect(within(table).getByRole('link', { name: 'Check NAS-PHOTOS' })).toBeInTheDocument()
    server.events.removeAllListeners()
  })

  it('runs are listed by when they started: a run queued early that started late comes first', async () => {
    runsStore.update((l) => [...l, { ...l[3]!, id: 'run-late', title: 'Queued early, started late', status: 'done', queued_at: '2020-01-01T00:00:00.000Z', started_at: '2099-01-01T00:00:00.000Z', ended_at: '2099-01-01T00:01:00.000Z' }])
    renderApp('/scans?tab=runs')
    const table = await screen.findByRole('table', { name: 'Runs of every engine' }, T)
    expect(within(table).getAllByRole('link')[0]).toHaveTextContent('Queued early, started late')
  })

  it('a list on page 2 stays on page 2 while it is read again', async () => {
    runsPoll.waitingMs = 200
    runsStore.update((l) => [...l, ...Array.from({ length: 40 }, (_, i) => ({ ...l[3]!, id: `run-x${i}`, title: `Vulnerability checks ${i}`, queued_at: new Date(Date.UTC(2026, 10, 1, 0, i)).toISOString() }))])
    renderApp('/scans?tab=runs&runs.page=2')
    await screen.findByRole('table', { name: 'Runs of every engine' }, T)
    await waitFor(() => expect(range()).toMatch(/^26–\d+ of \d+/), T)
    const first = range()
    await new Promise((r) => setTimeout(r, 600)) // a few reads of the list
    expect(range()).toBe(first)
    runsPoll.waitingMs = 30_000
  })
})

describe('/runs/<id>: one run', () => {
  it('a waiting sweep says what it waits for, its progress per range and the devices it found; an admin resumes it', async () => {
    const user = userEvent.setup()
    renderApp('/runs/run-m1')
    expect(await screen.findByRole('heading', { level: 1, name: 'LAN sweep of 192.0.2.0/24, 10.20.0.0/16' }, T)).toBeInTheDocument()
    expect(screen.getByText('Waiting for the scan window (opens 23:00); 6,528 of 65,792 addresses')).toBeInTheDocument()
    expect(screen.getByText('About 9 more nights at 50 packets/s')).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'NAS-PHOTOS' })).toHaveAttribute('href', '/devices/a-nas02')
    expect(screen.getByText('10.20.3.17').closest('a')).toBeNull() // an address no device has yet is not a link
    expect(screen.getByRole('link', { name: 'Runs' })).toHaveAttribute('href', '/scans?tab=runs')
    await user.click(screen.getByRole('button', { name: 'Start now' })) // a waiting run has not stopped: Start now, not Resume
    await waitFor(() => expect(runsStore.get().find((r) => r.id === 'run-m1')!.status).toBe('queued'), T)
    expect(auditStore.get().some((a) => a.action === 'scanning.run_resume' && a.target === 'run-m1')).toBe(true)
  })

  it('an operator may stop it, after a question; Start now of a sweep is not offered (the box says it needs an administrator)', async () => {
    const user = userEvent.setup()
    renderApp('/runs/run-m1', { role: 'operator' })
    await user.click(await screen.findByRole('button', { name: 'Stop' }, T))
    expect(screen.queryByRole('button', { name: /^(Resume|Start now)$/ })).toBeNull()
    const dlg = await screen.findByRole('dialog', { name: 'Stop this run?' })
    await user.click(within(dlg).getByRole('button', { name: 'Stop the run' }))
    await waitFor(() => expect(runsStore.get().find((r) => r.id === 'run-m1')!.status).toBe('stopped'), T)
    expect(await screen.findByText('Stopped by it@acme.example; 6,528 of 65,792 addresses done', {}, T)).toBeInTheDocument()
  })

  it('a refused Stop says why inside the question, which stays open; asked again, it starts clean', async () => {
    server.use(http.post('*/api/v1/runs/:id/stop', () => HttpResponse.json({ error: { code: 'finishing', message: 'The run is writing its results; it can no longer be stopped.' } }, { status: 409 })))
    const user = userEvent.setup()
    renderApp('/runs/run-m1', { role: 'operator' })
    await user.click(await screen.findByRole('button', { name: 'Stop' }, T))
    let dlg = await screen.findByRole('dialog', { name: 'Stop this run?' })
    await user.click(within(dlg).getByRole('button', { name: 'Stop the run' }))
    expect(await within(dlg).findByRole('alert', undefined, T)).toHaveTextContent('The run is writing its results; it can no longer be stopped.')
    expect(screen.getByRole('dialog', { name: 'Stop this run?' })).toBe(dlg)
    expect(runsStore.get().find((r) => r.id === 'run-m1')!.status).not.toBe('stopped')
    await user.click(within(dlg).getByRole('button', { name: 'Cancel' }))
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull(), T)
    await user.click(screen.getByRole('button', { name: 'Stop' }))
    dlg = await screen.findByRole('dialog', { name: 'Stop this run?' })
    expect(within(dlg).queryByRole('alert')).toBeNull()
  })

  it('a queued run says its place and when it starts, and links the run in its way; a viewer gets no Stop', async () => {
    renderApp('/runs/run-m3', { role: 'viewer' })
    expect(await screen.findByRole('link', { name: 'Check NAS-PHOTOS' }, T)).toHaveAttribute('href', '/runs/run-m2')
    expect(screen.getByText('Queued behind “Check NAS-PHOTOS”; it starts when that run ends')).toBeInTheDocument()
    expect(screen.getByText('Running now:')).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Stop' })).toBeNull()
  })

  it('a public scan names what it checked on an address in words; its per-port items are neither listed nor counted', async () => {
    renderApp('/runs/run-m5')
    expect(await screen.findByText(/^No report for this scan/, {}, T)).toBeInTheDocument() // a run the exposure sample does not hold
    expect(await screen.findByText('1 device or address', {}, T)).toBeInTheDocument() // folded under the report
    expect(screen.getByText("common ports and nmap's 1,000 most common ports checked")).toBeInTheDocument()
    expect(screen.queryByText('checked_top')).toBeNull()
    expect(screen.queryByText('203.0.113.10:8444')).toBeNull()
  })

  it('a vulnerability check says each device\'s result in words and links the finding it confirmed; the finding is no row of its own', async () => {
    const at = new Date(Date.now() - 3_600_000).toISOString()
    const nas = { target_id: 'a-nas02', label: 'NAS-PHOTOS', ip: '192.168.10.21' }
    const hit = { ...nas, template: 'CVE-2022-27593', result: 'matched' as const, finding_id: 'f-nas-1', note: 'CVE-2022-27593: the scan template matches, the flaw is still there.' }
    const run = { id: 'scan-r-test', trigger: 'manual' as const, trigger_note: null, started_at: at, started_by: 'it@acme.example', ended_at: at, status: 'done' as const,
      total: 2, done: 2, current: null, progress: null, matched: 1, stop_reason: null, target_ids: ['a-nas02', 'a-web01'], stop_requested_at: null, identification: [],
      results: [hit, { target_id: 'a-web01', label: 'WEB01', ip: '192.168.10.30', template: null, result: 'not_applicable' as const, finding_id: null, note: 'No scan template applies to the software on this device.' }] }
    scanRuns.update((l) => [run, ...l])
    renderApp(`/runs/${run.id}`)
    const list = await screen.findByRole('region', { name: run.results.length === 1 ? '1 device or address' : `${run.results.length} devices and addresses` }, T)
    const row = within(list).getAllByRole('listitem').find((li) => li.textContent?.includes(hit.note))!
    expect(within(row).getByText('Matches, still vulnerable')).toBeInTheDocument() // not the stored word "matched"
    expect(within(row).getByRole('link', { name: 'Open finding' })).toHaveAttribute('href', `/findings/${hit.finding_id}`)
    expect(within(list).getAllByRole('listitem')).toHaveLength(run.results.length) // the finding items fold into their device's row
    expect(within(list).queryByText(/^(matched|not_matched|template|no_template)$/)).toBeNull()
  })

  it('a domain scan that reused an address\'s own deep scan links that run', async () => {
    renderApp('/runs/run-m9')
    expect(await screen.findByRole('link', { name: 'Deep scan of 203.0.113.10 at 09:20' }, T)).toHaveAttribute('href', '/runs/run-m5')
    expect(screen.getByText('Reused')).toBeInTheDocument()
  })

  it('a run that is not kept says so and leads to every run', async () => {
    renderApp('/runs/run-nope')
    expect(await screen.findByText('This run is not kept: it does not exist, or it ended more than 400 days ago.', {}, T)).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'See every run' })).toHaveAttribute('href', '/scans?tab=runs')
  })
})
