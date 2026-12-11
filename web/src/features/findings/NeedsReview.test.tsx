// CVEs the distribution has not assessed yet: one count line per (distribution, release) in Waiting for data, the exploited ones as rows
// above it, the line's header and the default chip leaving the group out.
import { describe, expect, it } from 'vitest'
import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { http, HttpResponse } from 'msw'
import { server } from '@/test/server'
import { renderApp } from '@/test/render'
import { possibleCounts } from './possibleMocks'
import type { PossibleCounts, PossibleRow } from './types'

const T = { timeout: 8000 }
const device = { id: 'a-web01', name: 'WEB-01', ip: '192.0.2.20', kind: 'server', added: true, ignored: false } as PossibleRow['device']
const row = (cve: string, over: Partial<PossibleRow> = {}): PossibleRow => ({
  id: `q-${cve}`, cve, kind: 'no_range_data', device, software: { id: 'sw-kernel', name: 'Kernel', version: '7.0.0' }, severity: { band: 'critical', score: 9.8, version: '3.1', vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' },
  exploited: false, state: 'possible', undecided: { reason: 'distro_triage' }, line: null, fixes: [], check: null, checkable: false, bulk: false,
  cause: 'distro_silent', held: null, older_build: null, distro_pending: true, deferred: null, ...over,
})
const ubuntu = (over: Partial<PossibleCounts['distro_waiting'][number]> = {}): PossibleCounts['distro_waiting'][number] => ({
  distribution: 'Ubuntu', release: '26.04', count: 603, exploited: 1, device_count: 3,
  packages: [{ name: 'linux', count: 419 }, { name: 'busybox', count: 36 }, { name: 'python3.14', count: 22 }], packages_total: 14, ...over,
})
const serve = (items: PossibleRow[], groups: PossibleCounts['distro_waiting']) => server.use(
  http.get('*/api/v1/findings/possible', () => HttpResponse.json({ items, total: items.length, counts: { ...possibleCounts(), distro_waiting: groups } })),
  http.get('*/api/v1/findings/review', () => HttpResponse.json({ items: [], total: 0 })),
)
const waitingRows = [row('CVE-2026-9001'), row('CVE-2026-9002'), row('CVE-2026-9003', { exploited: true })]
const chip = (name: RegExp) => within(screen.getByRole('radiogroup', { name: 'State' })).getByRole('radio', { name })

describe('CVEs the distribution has not assessed', () => {
  it('Waiting for data: one count line per distribution and release, its packages by count after one click, the exploited CVE as a row above it', async () => {
    serve(waitingRows, [ubuntu()])
    renderApp('/devices/a-web01?tab=findings')
    const s = await screen.findByRole('region', { name: 'Maybe affected' }, T)
    const line = await within(s).findByTestId('distro-waiting-line', {}, T)
    expect(line).toHaveTextContent("Ubuntu has not assessed 603 CVEs for 26.04 yet. Vedette checks Ubuntu's data daily.")
    // the CVEs of the count line have no row; the exploited one has, above the line, saying who is still assessing it
    expect(within(s).queryByRole('button', { name: 'Open CVE-2026-9001' })).toBeNull()
    await userEvent.click((await within(s).findByText('Kernel 7.0.0')).closest('button')!)
    const exploited = within(s).getByRole('button', { name: 'Open CVE-2026-9003' }).closest('.lt-cve')!
    expect(exploited).toHaveTextContent('Ubuntu is still assessing this exploited CVE for 26.04')
    expect(within(exploited as HTMLElement).getByRole('button', { name: /^Mark CVE-2026-9003 on WEB-01 as…/ })).toBeInTheDocument()
    expect(exploited.compareDocumentPosition(line) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy()
    // no severity, no answers on the count line; one click opens the packages
    expect(within(line).queryByRole('button', { name: /Mark|Answer/ })).toBeNull()
    expect(line).not.toHaveTextContent('Critical')
    await userEvent.click(within(line).getByRole('button'))
    expect(line).toHaveTextContent('linux 419 · busybox 36 · python3.14 22 · and 11 more')
  })

  it('the software line header takes severity and exploited counts from rows that are not waiting', async () => {
    serve(waitingRows, [ubuntu()])
    renderApp('/devices/a-web01?tab=findings')
    const s = await screen.findByRole('region', { name: 'Maybe affected' }, T)
    const header = (await within(s).findByText('Kernel 7.0.0', {}, T)).closest('button')!
    // one exploited, critical CVE is in the line, but it waits: the header does not call the line exploited or critical
    expect(header).not.toHaveTextContent(/exploited/i)
    expect(header).not.toHaveTextContent(/critical/i)
  })

  it('with only the count line in Waiting, the default chip is not Waiting: Nothing needs you, with the count line', async () => {
    serve([row('CVE-2026-9001'), row('CVE-2026-9002')], [ubuntu({ count: 2, exploited: 0, device_count: 1 })])
    renderApp('/devices/a-web01?tab=findings')
    const s = await screen.findByRole('region', { name: 'Maybe affected' }, T)
    expect(await within(s).findByText('Nothing needs you', {}, T)).toBeInTheDocument()
    expect(within(s).getByTestId('distro-waiting-line')).toHaveTextContent('Ubuntu has not assessed 2 CVEs for 26.04 yet.')
    expect(within(s).queryByRole('radio', { name: /^Waiting for data/ })).toBeNull()
  })

  it('Needs review: the default chip is Needs you, and Waiting does not count the group', async () => {
    serve([row('CVE-2026-9001'), row('CVE-2026-9004', { cause: 'version_needed', distro_pending: false, undecided: { reason: 'no_version' } })], [ubuntu({ count: 1, exploited: 0, device_count: 1 })])
    renderApp('/findings?tab=review')
    await waitFor(() => expect(chip(/^Needs you/)).toHaveAttribute('aria-checked', 'true'), T)
    expect(chip(/^Waiting for data/)).toHaveTextContent(/0$/)
  })

  it('Needs review across devices: one line per distribution and release with the devices it is on', async () => {
    serve(waitingRows, [ubuntu(), ubuntu({ distribution: 'Debian', release: '12', count: 20, exploited: 0, device_count: 1, packages: [{ name: 'openssl', count: 20 }], packages_total: 1 })])
    renderApp('/findings?tab=review&show=waiting')
    const lines = await screen.findAllByTestId('distro-waiting-line', {}, T)
    expect(lines.map((l) => l.textContent)).toEqual(['Ubuntu 26.04: 603 CVEs not assessed on 3 devices', 'Debian 12: 20 CVEs not assessed on 1 device'])
  })
})
