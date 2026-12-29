import { afterEach, describe, expect, it } from 'vitest'
import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { http, HttpResponse } from 'msw'
import { toast } from 'sonner'
import { renderApp, expectNoA11yViolations } from '@/test/render'
import { server } from '@/test/server'
import { auditStore } from '@/mocks/stores'
import { deletesNow, gbText, parseGB } from './storage'
import { logsPausedStore } from './mocks'

afterEach(async () => {
  toast.dismiss()
  await waitFor(() => expect(document.querySelector('[data-sonner-toast]')).toBeNull())
})

describe('logs: the arithmetic of what a source keeps (S-LOG-1)', () => {
  it('reads a size in GB: empty is no limit, a comma is a decimal point, anything else out of range is refused', () => {
    expect(parseGB('', 0.1, 100)).toBeNull()
    expect(parseGB(' 2,5 ', 0.1, 100)).toBe(2.5e9)
    expect(parseGB('0.1', 0.1, 100)).toBe(1e8)
    for (const bad of ['0', '-1', '101', 'x', '1e3']) expect(parseGB(bad, 0.1, 100), bad).toBeUndefined()
    expect([gbText(59.01e9), gbText(2.84e9)]).toEqual(['59 GB', '2.8 GB'])
  })
  it('knows when saving deletes lines: older than the new time, or more than the new limit', () => {
    const now = Date.parse('2026-12-22T12:00:00Z')
    const kept = { keep_hours: 720, max_bytes: null, kept_bytes: 3e9, oldest_line_at: '2026-12-16T12:00:00Z' }
    expect(deletesNow(kept, { keep_hours: 168, max_bytes: null }, now)).toBe(false)
    expect(deletesNow(kept, { keep_hours: 24, max_bytes: null }, now)).toBe(true)
    expect(deletesNow(kept, { keep_hours: 720, max_bytes: 2e9 }, now)).toBe(true)
    expect(deletesNow({ ...kept, keep_hours: 24, max_bytes: 2e9 }, { keep_hours: 24, max_bytes: 2e9 }, now), 'nothing changed').toBe(false)
    expect(deletesNow({ ...kept, kept_bytes: 0, oldest_line_at: null }, { keep_hours: 24, max_bytes: 1e8 }, now)).toBe(false)
  })
})

const table = () => screen.findByRole('table', { name: 'Log sources currently received' })
const row = async (name: string) => within(await table()).getByText(name).closest('tr')!
const open = async (name: string) => {
  await table()
  await userEvent.click(screen.getByRole('button', { name: `Storage for ${name}` }))
  return screen.findByRole('dialog', { name: `Saved logs: ${name}` })
}

describe('logs: what each source keeps (S-LOG-1, S-LOG-4)', () => {
  it('the mirror port is a source: not saved until someone turns it on, then time and size are asked', async () => {
    renderApp('/logs?tab=sources')
    const r = await row('Mirror port (SPAN)')
    expect(within(r).getByText('Not saved')).toBeInTheDocument()
    expect(within(r).getByText('Receiving')).toBeInTheDocument()
    expect(within(r).getByRole('link', { name: /Device setup/ })).toHaveAttribute('href', '/settings/network#span')
    const dlg = await open('Mirror port (SPAN)')
    expect(within(dlg).queryByLabelText('Keep for')).not.toBeInTheDocument()
    expect(within(dlg).getByText(/The box still reads every line for bad destinations/)).toBeInTheDocument()
    await userEvent.click(within(dlg).getByRole('switch', { name: 'Save logs' }))
    expect(within(dlg).getByLabelText('Keep for')).toHaveValue('168')
    expect(within(dlg).getByText(/Never the content of the traffic/)).toBeInTheDocument()
    await expectNoA11yViolations(dlg)
    await userEvent.selectOptions(within(dlg).getByLabelText('Keep for'), '24')
    await userEvent.type(within(dlg).getByLabelText('Storage limit'), '1.5')
    await userEvent.click(within(dlg).getByRole('button', { name: 'Save' }))
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument())
    await waitFor(async () => expect(within(await row('Mirror port (SPAN)')).getByText('24 hours, up to 1.5 GB')).toBeInTheDocument())
    expect(auditStore.get().find((e) => e.action === 'logs.source_storage')?.detail).toBe('lines saved for 24 hours, at most 1.5 GB')
  })

  it('a bad size is refused in the form; a size or time that deletes lines says so before saving', async () => {
    renderApp('/logs?tab=sources')
    const dlg = await open('FW-HQ')
    const size = within(dlg).getByLabelText('Storage limit')
    await userEvent.type(size, '0')
    await userEvent.click(within(dlg).getByRole('button', { name: 'Save' }))
    expect(within(dlg).getByText('Enter a size from 0.1 to 100,000 GB, or leave it empty.')).toBeInTheDocument()
    await userEvent.clear(size)
    expect(within(dlg).queryByText('The oldest saved lines of this source will be deleted.')).not.toBeInTheDocument()
    await userEvent.type(size, '0.5')
    expect(within(dlg).getByText('The oldest saved lines of this source will be deleted.')).toBeInTheDocument()
    await userEvent.click(within(dlg).getByRole('button', { name: 'Save and delete old lines' }))
    await waitFor(async () => expect(within(await row('FW-HQ')).getByText('30 days, up to 0.5 GB')).toBeInTheDocument())
  })

  it('turning saving off keeps what is saved until its time is up; a refusal stays in the dialog', async () => {
    server.use(http.put('*/api/v1/logs/sources/:id/storage', () => HttpResponse.json({ error: { code: 'server_busy', message: 'The box is busy.' } }, { status: 503 })))
    renderApp('/logs?tab=sources')
    const dlg = await open('FW-HQ')
    await userEvent.click(within(dlg).getByRole('switch', { name: 'Save logs' }))
    expect(within(dlg).getByText('Lines already saved stay until their time is up.')).toBeInTheDocument()
    await userEvent.click(within(dlg).getByRole('button', { name: 'Save' }))
    expect(await within(dlg).findByRole('alert')).toHaveTextContent('The box is busy.')
  })

  it('with saving off, a size that was never valid does not block Save', async () => {
    renderApp('/logs?tab=sources')
    const dlg = await open('FW-HQ')
    await userEvent.type(within(dlg).getByLabelText('Storage limit'), 'abc')
    await userEvent.click(within(dlg).getByRole('switch', { name: 'Save logs' }))
    await userEvent.click(within(dlg).getByRole('button', { name: 'Save' }))
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull())
  })

  it('a bad destination links to the log lines only when some source has any', async () => {
    const mirror = { id: 'span', name: 'Mirror port (SPAN)', iface: 'enp1s0', state: 'receiving', packets_per_s: 900, last_packet_at: null, lines_per_hour: 0, save_lines: false, keep_hours: 168, max_bytes: null, kept_bytes: 0, oldest_line_at: null }
    server.use(http.get('*/api/v1/logs/sources', () => HttpResponse.json({ box: { ip: '192.168.10.250', hostname: 'vedette-hq' }, sources: [], mirror })))
    renderApp('/logs?bad.window=24h')
    await screen.findByRole('table', { name: 'Connections to bad IPs or domains' }) // a mirror port alone is a source: the page is not "add your first source"
    await waitFor(() => expect(screen.getByText('185.220.101.47').closest('a')).toBeNull())
  })
})

describe('logs: the limit all sources share (S-LOG-1)', () => {
  it('is the last line of the page, automatic until someone sets less; more than automatic is refused', async () => {
    renderApp('/logs?tab=retention')
    const line = await screen.findByTestId('logs-shared')
    expect(line).toHaveTextContent(/All sources together: up to \d+ GB \(automatic\)/)
    expect(line).toHaveTextContent('212 GB free on the box')
    await userEvent.click(within(line).getByRole('button', { name: 'Change the shared limit' }))
    const dlg = await screen.findByRole('dialog', { name: 'Limit for all sources' })
    await expectNoA11yViolations(dlg)
    const size = within(dlg).getByLabelText('Storage limit')
    await userEvent.type(size, '5000')
    await userEvent.click(within(dlg).getByRole('button', { name: 'Save' }))
    expect(within(dlg).getByText(/^Enter a size from 1 to \d+ GB, or leave it empty\.$/)).toBeInTheDocument()
    await userEvent.clear(size)
    await userEvent.type(size, '20')
    await userEvent.click(within(dlg).getByRole('button', { name: 'Save' }))
    await waitFor(() => expect(screen.getByTestId('logs-shared')).toHaveTextContent('All sources together: up to 20 GB.'.slice(0, -1)))
    expect(auditStore.get().find((e) => e.action === 'logs.storage_limit')?.detail).toBe('20 GB')
  })

  it('while storing is paused, one warning line says since when and how many lines were dropped, details behind the info icon', async () => {
    logsPausedStore.set({ since: new Date(Date.now() - 5 * 60_000).toISOString(), lines_dropped: 1204 })
    renderApp('/logs?tab=retention')
    const line = await screen.findByTestId('logs-paused')
    expect(within(line).getByText(/^Not storing new log lines since .+: the disk is nearly full \(1,204 lines dropped\)\. Free disk space to resume\.$/)).toBeInTheDocument()
    expect(within(line).getByRole('button')).toBeInTheDocument()
    await expectNoA11yViolations(line)
  })

  it('no warning line while lines are stored; a viewer reads the settings and cannot change them', async () => {
    renderApp('/logs?tab=sources', { role: 'viewer' })
    await table()
    expect(screen.queryByTestId('logs-paused')).not.toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Change the shared limit' })).toBeDisabled()
    expect(screen.getByRole('button', { name: 'Storage for FW-HQ' })).toBeDisabled()
  })
})
