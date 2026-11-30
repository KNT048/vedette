import { afterEach, describe, expect, it } from 'vitest'
import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { http, HttpResponse } from 'msw'
import { toast } from 'sonner'
import { renderApp, expectNoA11yViolations } from '@/test/render'
import { server } from '@/test/server'
import { auditStore } from '@/mocks/stores'
import { estimate, keptNow, toDelete, type Storage } from './storage'
import { logsPausedStore } from './mocks'

afterEach(async () => {
  toast.dismiss()
  await waitFor(() => expect(document.querySelector('[data-sonner-toast]')).toBeNull())
})

const NOW = Date.parse('2026-11-30T12:00:00Z')
const ago = (days: number) => new Date(NOW - days * 86_400_000).toISOString()
const base: Storage = { retention_days: 30, max_bytes: 4e9, logs_used_bytes: 3.6e9, logs_bytes: 3.7e9, disk_free_bytes: 212e9, disk_floor_bytes: 20e9, oldest_line_at: ago(12.4), space_cut: null }

describe('logs: what the kept days are limited by (S-LOG-1)', () => {
  it('names the storage limit or the disk when a space cut fell inside the retention window', () => {
    expect(keptNow({ ...base, space_cut: { by: 'limit', at: ago(0.1) } }, NOW)).toMatchObject({ kind: 'kept', why: 'limit' })
    expect(Math.floor((keptNow(base, NOW) as { days: number }).days)).toBe(12)
    expect(keptNow({ ...base, space_cut: { by: 'disk', at: ago(2) } }, NOW)).toMatchObject({ why: 'disk' })
  })
  it('names the retention when the oldest line is as old as it, and the start when there was no cut (or only one before the window)', () => {
    expect(keptNow({ ...base, oldest_line_at: ago(29.95), space_cut: { by: 'limit', at: ago(1) } }, NOW)).toMatchObject({ why: 'retention' })
    expect(keptNow({ ...base, oldest_line_at: ago(4) }, NOW)).toMatchObject({ why: 'started' })
    expect(keptNow({ ...base, oldest_line_at: ago(4), space_cut: { by: 'limit', at: ago(45) } }, NOW)).toMatchObject({ why: 'started' })
    expect(keptNow({ ...base, oldest_line_at: null }, NOW)).toEqual({ kind: 'none' })
  })
  it('says the logs started N days ago when the oldest line is younger than the retention by more than the hourly cleanup explains', () => {
    expect(keptNow({ ...base, retention_days: 7, oldest_line_at: ago(6.3) }, NOW)).toMatchObject({ why: 'started' })
    expect(Math.floor((keptNow({ ...base, retention_days: 7, oldest_line_at: ago(6.3) }, NOW) as { days: number }).days)).toBe(6)
    expect(keptNow({ ...base, oldest_line_at: ago(29.5) }, NOW)).toMatchObject({ why: 'started' })
    expect(keptNow({ ...base, oldest_line_at: ago(30 - 1.5 / 24) }, NOW)).toMatchObject({ why: 'retention' })
    expect(keptNow({ ...base, oldest_line_at: ago(30.03) }, NOW)).toMatchObject({ why: 'retention' })
  })
  it('estimates the days of a limit from the measured rate, capped at the retention and by the disk; none before an hour of logs', () => {
    // 3.6 GB over 12.4 days: about 290 MB a day
    expect(Math.floor(estimate(base, 2e9, NOW)!.days)).toBe(6)
    expect(estimate(base, 16e9, NOW)).toEqual({ days: 30, full: true, disk: false })
    expect(estimate(base, null, NOW)).toEqual({ days: 30, full: true, disk: false })
    expect(estimate({ ...base, disk_free_bytes: 22e9 }, 8e9, NOW)).toMatchObject({ disk: true, full: false }) // room 5.7 GB < 8 GB
    expect(estimate({ ...base, oldest_line_at: new Date(NOW - 30 * 60_000).toISOString() }, 4e9, NOW)).toBeNull()
    expect(toDelete(base, 2e9)).toBeCloseTo(1.8e9)
    expect(toDelete(base, 4e9)).toBe(0)
    expect(toDelete(base, null)).toBe(0)
  })
})

describe('logs: the storage limit on the Retention tab (S-LOG-1)', () => {
  it('says how many days are kept since when and why, and the limit in use', async () => {
    renderApp('/logs?tab=retention')
    expect(await screen.findByTestId('logs-kept')).toHaveTextContent(/^Keeping 12 days of logs, since .+ \(limited by the storage limit\)\.$/)
    expect(screen.getByText('Storage limit').nextElementSibling).toHaveTextContent('4 GB')
  })

  it('the dialog shows the days each choice keeps, the free disk, and what no limit means', async () => {
    renderApp('/logs?tab=retention')
    await userEvent.click(await screen.findByRole('button', { name: 'Change the storage limit' }))
    const dlg = await screen.findByRole('dialog', { name: 'Storage limit for logs' })
    expect(within(dlg).getByText('For all log sources together. 212 GB free on the disk.')).toBeInTheDocument()
    const hint = (label: string) => within(dlg).getByLabelText(label).closest('div')!.textContent
    expect(within(dlg).getByRole('radio', { name: '4 GB' })).toBeChecked()
    expect(hint('2 GB')).toContain('About 6 days at the current rate')
    expect(hint('4 GB')).toContain('About 13 days at the current rate')
    expect(hint('8 GB')).toContain('About 27 days at the current rate')
    expect(hint('16 GB')).toContain('The full 30 days of the retention period')
    expect(hint('No limit')).toContain('Logs grow until the disk has 20 GB left, then the oldest are deleted and administrators get one alert.')
    await expectNoA11yViolations(dlg)
  })

  it('a limit under what the logs use warns before saving, and saves the bytes of a preset', async () => {
    const bodies: unknown[] = []
    server.use(http.put('*/api/v1/logs/storage-limit', async ({ request }) => {
      const b = await request.json() as { max_bytes: number | null }
      bodies.push(b)
      return HttpResponse.json(b)
    }))
    renderApp('/logs?tab=retention')
    await userEvent.click(await screen.findByRole('button', { name: 'Change the storage limit' }))
    const dlg = await screen.findByRole('dialog', { name: 'Storage limit for logs' })
    expect(within(dlg).queryByText(/of the oldest logs will be deleted/)).not.toBeInTheDocument()
    await userEvent.click(within(dlg).getByRole('radio', { name: '2 GB' }))
    expect(within(dlg).getByText('About 1.8 GB of the oldest logs will be deleted.')).toBeInTheDocument()
    await userEvent.click(within(dlg).getByRole('button', { name: 'Save and delete old logs' }))
    await waitFor(() => expect(bodies).toEqual([{ max_bytes: 2e9 }]))
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument())
  })

  it('a custom size in GB is checked, then saved in bytes; no limit is saved as null; both are audited', async () => {
    renderApp('/logs?tab=retention')
    await userEvent.click(await screen.findByRole('button', { name: 'Change the storage limit' }))
    let dlg = await screen.findByRole('dialog', { name: 'Storage limit for logs' })
    await userEvent.click(within(dlg).getByRole('radio', { name: 'Custom' }))
    const gb = within(dlg).getByLabelText('Custom storage limit in GB')
    await userEvent.type(gb, '0')
    await userEvent.click(within(dlg).getByRole('button', { name: 'Save' }))
    expect(within(dlg).getByText('Enter a whole number of GB from 1 to 100,000.')).toBeInTheDocument()
    expect(auditStore.get().some((e) => e.action === 'logs.storage_limit')).toBe(false)
    await userEvent.clear(gb)
    await userEvent.type(gb, '6')
    await userEvent.click(within(dlg).getByRole('button', { name: 'Save' }))
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument())
    expect(screen.getByText('Storage limit').nextElementSibling).toHaveTextContent('6 GB')
    await userEvent.click(screen.getByRole('button', { name: 'Change the storage limit' }))
    dlg = await screen.findByRole('dialog', { name: 'Storage limit for logs' })
    expect(within(dlg).getByRole('radio', { name: 'Custom' })).toBeChecked()
    await userEvent.click(within(dlg).getByRole('radio', { name: 'No limit' }))
    await userEvent.click(within(dlg).getByRole('button', { name: 'Save' }))
    await waitFor(() => expect(screen.getByText('Storage limit').nextElementSibling).toHaveTextContent('No limit'))
    expect(auditStore.get().filter((e) => e.action === 'logs.storage_limit').map((e) => e.detail)).toEqual(['no limit', '6 GB'])
  })

  it('a refusal stays in the dialog', async () => {
    server.use(http.put('*/api/v1/logs/storage-limit', () => HttpResponse.json({ error: { code: 'bad_storage_limit', message: 'The storage limit must be from 1 GB to 100,000 GB, or no limit.' } }, { status: 400 })))
    renderApp('/logs?tab=retention')
    await userEvent.click(await screen.findByRole('button', { name: 'Change the storage limit' }))
    const dlg = await screen.findByRole('dialog', { name: 'Storage limit for logs' })
    await userEvent.click(within(dlg).getByRole('radio', { name: '8 GB' }))
    await userEvent.click(within(dlg).getByRole('button', { name: 'Save' }))
    expect(await within(dlg).findByRole('alert')).toHaveTextContent('The storage limit must be from 1 GB to 100,000 GB, or no limit.')
  })

  it('while storing is paused, one warning line says since when and how many lines were dropped, details behind the info icon', async () => {
    expect(document.querySelector('[data-testid="logs-paused"]')).toBeNull()
    logsPausedStore.set({ since: new Date(Date.now() - 5 * 60_000).toISOString(), lines_dropped: 1204 })
    renderApp('/logs?tab=retention')
    const line = await screen.findByTestId('logs-paused')
    expect(within(line).getByText(/^Not storing new log lines since .+: the disk is nearly full \(1,204 lines dropped\)\. Free disk space to resume\.$/)).toBeInTheDocument()
    expect(within(line).getByRole('button')).toBeInTheDocument()
    await expectNoA11yViolations(line)
  })

  it('no warning line while lines are stored', async () => {
    renderApp('/logs?tab=retention')
    await screen.findByTestId('logs-kept')
    expect(screen.queryByTestId('logs-paused')).not.toBeInTheDocument()
  })

  it('a viewer sees the limit but cannot change it', async () => {
    renderApp('/logs?tab=retention', { role: 'viewer' })
    expect(await screen.findByRole('button', { name: 'Change the storage limit' })).toBeDisabled()
  })
})
