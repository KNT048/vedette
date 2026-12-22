// CVEs the distribution has not assessed yet: one count line per (distribution, release) in Waiting for data, the exploited ones as rows
// above it, the line's header and the default chip leaving the group out.
import { describe, expect, it } from 'vitest'
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router'
import { http, HttpResponse } from 'msw'
import { server } from '@/test/server'
import { renderApp } from '@/test/render'
import { DeviceFindingsLine } from './DevicePanel'
import { reviewRows } from './api'
import { severityOf } from './NeedsReview'
import { possibleCounts } from './possibleMocks'
import type { PossibleCounts, PossibleRow } from './types'

const T = { timeout: 8000 }
const device = { id: 'a-web01', name: 'WEB-01', ip: '192.0.2.20', kind: 'server', added: true, ignored: false } as PossibleRow['device']
const row = (cve: string, over: Partial<PossibleRow> = {}): PossibleRow => ({
  id: `q-${cve}`, cve, kind: 'no_range_data', device, software: { id: 'sw-kernel', name: 'Kernel', version: '7.0.0' }, severity: { band: 'critical', score: 9.8, version: '3.1', vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' },
  exploited: false, state: 'possible', undecided: { reason: 'distro_triage' }, line: null, fixes: [], check: null, checkable: false, bulk: false,
  cause: 'distro_silent', held: null, older_build: null, distro_pending: true, distro: { distribution: 'Ubuntu', release: '26.04' }, deferred: null, ...over,
})
const ubuntu = (over: Partial<PossibleCounts['distro_waiting'][number]> = {}): PossibleCounts['distro_waiting'][number] => {
  const g = {
  distribution: 'Ubuntu', release: '26.04', count: 603, exploited: 2, device_count: 3,
  devices: [{ id: 'a-web01', name: 'WEB-01' }, { id: 'a-web02', name: 'WEB-02' }, { id: 'a-web03', name: 'WEB-03' }], devices_more: 0,
  packages: [{ name: 'linux', count: 419, exploited: 1 }, { name: 'busybox', count: 36, exploited: 0 }, { name: 'python3.14', count: 22, exploited: 0 }, { name: 'curl', count: 1, exploited: 1 }], packages_total: 14, ...over,
  }
  return { rows: g.count - g.exploited, exploited_rows: g.exploited, ...g }
}
const serve = (items: PossibleRow[], groups: PossibleCounts['distro_waiting'], counts: Partial<PossibleCounts> = {}) => server.use(
  http.get('*/api/v1/findings/possible', () => HttpResponse.json({ items, total: items.length, counts: { ...possibleCounts(), distro_pending: groups.reduce((n, g) => n + g.count, 0), distro_waiting: groups, version_waiting: [], ...counts } })),
  http.get('*/api/v1/findings/review', () => HttpResponse.json({ items: [], total: 0 })),
)
const waitingRows = [row('CVE-2026-9001'), row('CVE-2026-9002'), row('CVE-2026-9003', { exploited: true })]
const chip = (name: RegExp) => within(screen.getByRole('radiogroup', { name: 'State' })).getByRole('radio', { name })

describe('CVEs the distribution has not assessed', () => {
  it('Waiting for data: one count line per distribution and release, its packages by count after one click, the exploited CVE as a row above it', async () => {
    serve(waitingRows, [ubuntu()])
    renderApp('/devices/a-web01?tab=possible')
    const s = await screen.findByRole('region', { name: 'Maybe affected' }, T)
    const line = await within(s).findByTestId('distro-waiting-line', {}, T)
    expect(line).toHaveTextContent("Ubuntu has not assessed 601 CVEs for 26.04 yet. Vedette downloads Ubuntu's security data once a day for as long as a device runs it.")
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
    expect(line).toHaveTextContent('linux 418 · busybox 36 · python3.14 22 · and 10 more')
  })

  it('the software line header takes severity and exploited counts from rows that are not waiting', async () => {
    serve(waitingRows, [ubuntu()])
    renderApp('/devices/a-web01?tab=possible')
    const s = await screen.findByRole('region', { name: 'Maybe affected' }, T)
    const header = (await within(s).findByText('Kernel 7.0.0', {}, T)).closest('button')!
    // one exploited, critical CVE is in the line, but it waits: the line is marked exploited (its row stays apart because it is), and a line
    // of waiting rows only takes their worst severity, never "No score"
    expect(header).toHaveTextContent(/1 exploited/i)
    expect(header).toHaveTextContent(/critical/i)
    expect(header).not.toHaveTextContent(/no score/i)
  })

  it('a group of waiting rows only takes their worst severity; a mixed one takes the severity of the rows that are not waiting', () => {
    const low = { band: 'low', score: 3.1, version: '3.1', vector: 'v' } as const
    expect(severityOf([{ r: row('CVE-1', { severity: low }), state: 'waiting' }, { r: row('CVE-2'), state: 'waiting' }])).toBe('critical')
    expect(severityOf([{ r: row('CVE-1', { severity: low }), state: 'you' }, { r: row('CVE-2'), state: 'waiting' }])).toBe('low')
  })

  it('with only the count line in Waiting, the default chip is not Waiting: Nothing needs you, with the count line', async () => {
    serve([row('CVE-2026-9001'), row('CVE-2026-9002')], [ubuntu({ count: 2, exploited: 0, device_count: 1 })])
    renderApp('/devices/a-web01?tab=possible')
    const s = await screen.findByRole('region', { name: 'Maybe affected' }, T)
    expect(await within(s).findByText('Nothing needs you', {}, T)).toBeInTheDocument()
    expect(within(s).getByTestId('distro-waiting-line')).toHaveTextContent('Ubuntu has not assessed 2 CVEs for 26.04 yet.')
    expect(within(s).queryByRole('radio', { name: /^Waiting for data/ })).toBeNull()
  })

  it('Needs review: the default chip is Needs you, and Waiting does not count the group', async () => {
    serve([row('CVE-2026-9001'), row('CVE-2026-9004', { cause: 'version_needed', distro_pending: false, undecided: { reason: 'no_version' } })], [ubuntu({ count: 1, exploited: 0, device_count: 1 })])
    renderApp('/findings?tab=review')
    await waitFor(() => expect(chip(/^Needs you/)).toHaveAttribute('aria-checked', 'true'), T)
    // the count line is one row of Waiting, so the chips add up to the tab's badge
    expect(chip(/^Waiting for data/)).toHaveTextContent(/1$/)
  })

  it('the chips add up to the badge: two devices sharing triage CVEs and one exploited CVE on both', async () => {
    const other = { ...device, id: 'a-web02', name: 'WEB-02' }
    const rows = [row('CVE-2026-9001'), row('CVE-2026-9001', { id: 'q2', device: other }), row('CVE-2026-9003', { exploited: true }), row('CVE-2026-9003', { id: 'q4', device: other, exploited: true })]
    const group = ubuntu({ count: 2, exploited: 1, device_count: 2, rows: 2, exploited_rows: 2 })
    const counts = { possible: 0, older_build: 0, deferred: 0, distro_pending: 4 }
    serve(rows, [group], counts)
    renderApp('/findings?tab=review')
    await waitFor(() => expect(chip(/^Waiting for data/)).toHaveAttribute('aria-checked', 'true'), T)
    // two exploited rows, one count line
    expect(chip(/^Waiting for data/)).toHaveTextContent(/3$/)
    expect(reviewRows({ ...possibleCounts(), ...counts, distro_waiting: [group], version_waiting: [] })).toBe(3)
  })

  it('a triage row whose distribution was not recorded yet stays a row: no count line stands for it', async () => {
    serve([row('CVE-2026-9001', { distro: null }), row('CVE-2026-9002')], [ubuntu({ count: 1, exploited: 0, device_count: 1 })])
    renderApp('/devices/a-web01?tab=possible')
    const s = await screen.findByRole('region', { name: 'Maybe affected' }, T)
    await userEvent.click((await within(s).findByText('Kernel 7.0.0', {}, T)).closest('button')!)
    expect(within(s).getByRole('button', { name: 'Open CVE-2026-9001' })).toBeInTheDocument()
    expect(within(s).queryByRole('button', { name: 'Open CVE-2026-9002' })).toBeNull()
  })

  it('Needs review across devices: one line per distribution and release with the devices it is on', async () => {
    serve(waitingRows, [ubuntu({ device_count: 5, devices_more: 2 }), ubuntu({ distribution: 'Debian', release: '12', count: 20, exploited: 0, device_count: 1, packages: [{ name: 'openssl', count: 20, exploited: 0 }], packages_total: 1 })])
    renderApp('/findings?tab=review&show=waiting')
    const lines = await screen.findAllByTestId('distro-waiting-line', {}, T)
    expect(lines.map((l) => l.textContent)).toEqual(['Ubuntu 26.04: 601 CVEs not assessed on 5 devices', 'Debian 12: 20 CVEs not assessed on 1 device'])
    // one click on the first line names its devices, each linking to its maybe-affected tab, and how many more there are
    await userEvent.click(within(lines[0]!).getByRole('button'))
    expect(within(lines[0]!).getByRole('link', { name: 'WEB-01' })).toHaveAttribute('href', '/devices/a-web01?tab=possible')
    expect(lines[0]).toHaveTextContent('and 2 more')
  })

  it('an exploited CVE names the distribution and release of its own row; the device page link says what the CVEs wait on', async () => {
    serve([row('CVE-2026-9003', { exploited: true, distro: { distribution: 'Debian', release: '12' } })], [ubuntu(), ubuntu({ distribution: 'Debian', release: '12', count: 3, exploited: 1, device_count: 1 })])
    renderApp('/findings?tab=review&show=waiting')
    await userEvent.click(await screen.findByRole('button', { name: /CVEs of WEB-01/ }, T))
    await userEvent.click((await screen.findByText('Kernel 7.0.0', {}, T)).closest('button')!)
    expect(await screen.findByText('Debian is still assessing this exploited CVE for 12', {}, T)).toBeInTheDocument()
  })

  it('the device\'s findings line says which release the CVEs wait on', () => {
    const summary = { badge: null, open: 0, counts: null, possible: 0, olderBuild: 0, distroPending: 603, distroWaitingOn: [{ distribution: 'Ubuntu', release: '26.04' }], versionWaiting: 0 }
    render(<MemoryRouter><DeviceFindingsLine summary={summary} /></MemoryRouter>)
    expect(screen.getByRole('link', { name: '603 CVEs waiting on Ubuntu 26.04' })).toBeInTheDocument()
  })

  it('the Needs review badge counts items, not CVEs: three devices sharing triage CVEs, an exploited one among them', () => {
    // 3 devices x 600 shared triage CVEs and 1 exploited CVE on all three: 603 CVEs by the group, 1803 items by distro_pending
    const g = ubuntu({ count: 601, exploited: 1, device_count: 3, rows: 1800, exploited_rows: 3 })
    const c: PossibleCounts = { ...possibleCounts(), possible: 10, older_build: 1, deferred: 2, distro_pending: 1803 + 7, distro_waiting: [g], version_waiting: [] }
    // 10 + 1 + 2, the 3 exploited rows, the 7 other waiting items, one count line
    expect(reviewRows(c)).toBe(10 + 1 + 2 + 3 + 7 + 1)
  })
})

describe('a line with no version', () => {
  const fortigate: PossibleCounts['version_waiting'][number] = {
    device: { ...device, id: 'a-fw01', name: 'FW-01' }, software: { id: 'sw-fgt', name: 'FortiGate', version: null }, reason: 'version', build: '', releases: [], count: 52, exploited: 23, skipped: false,
    every_version: ['CVE-2024-21762', 'CVE-2023-27997'],
  }

  it('Needs review: one item per line, never its CVEs one by one, with the count, the every-version CVEs and the version to add', async () => {
    serve([], [], { version_waiting: [fortigate] })
    renderApp('/findings?tab=review')
    const item = await screen.findByTestId('version-waiting-line', {}, T)
    expect(item).toHaveTextContent('FortiGate on FW-01: add its version. Vedette cannot check 52 CVEs without it; exploited ones that affect every version: CVE-2024-21762, CVE-2023-27997.')
    expect(within(item).getByRole('link', { name: 'CVE-2024-21762' })).toHaveAttribute('href', '/cve/CVE-2024-21762')
    // the item is under Needs you and the chip counts it once
    expect(chip(/^Needs you/)).toHaveAttribute('aria-checked', 'true')
    expect(chip(/^Needs you/)).toHaveTextContent(/1$/)
    expect(screen.queryByText('Nothing needs you')).toBeNull()
    await userEvent.click(within(item).getByRole('button', { name: 'Add the version of FortiGate on FW-01' }))
    expect(await screen.findByRole('dialog', {}, T)).toBeInTheDocument()
  })

  it('the device page says it for its own line, without the device name; no every-version CVE, no list', async () => {
    serve([], [], { version_waiting: [{ ...fortigate, device, count: 1, exploited: 0, every_version: [] }] })
    renderApp('/devices/a-web01?tab=possible')
    const item = await screen.findByTestId('version-waiting-line', {}, T)
    expect(item).toHaveTextContent(/^FortiGate: add its version\. Vedette cannot check 1 CVE without it\.Add versionSkip$/)
  })

  it('a skipped line leaves the list and the counts, and Show brings it in reach again', async () => {
    serve([], [], { version_waiting: [{ ...fortigate, skipped: true }] })
    renderApp('/findings?tab=review')
    await userEvent.click(await screen.findByRole('button', { name: 'Show 1 skipped' }, T))
    expect(screen.getByRole('button', { name: 'Stop skipping the version of FortiGate on FW-01' })).toBeInTheDocument()
    expect(chip(/^Needs you/)).not.toHaveTextContent(/1$/)
    expect(reviewRows({ ...possibleCounts(), version_waiting: [{ ...fortigate, skipped: true }] })).toBe(reviewRows({ ...possibleCounts(), version_waiting: [] }))
  })

  it('the device\'s findings line says how many lines need their version', () => {
    const summary = { badge: null, open: 0, counts: null, possible: 0, olderBuild: 0, distroPending: 0, distroWaitingOn: [], versionWaiting: 2 }
    render(<MemoryRouter><DeviceFindingsLine summary={summary} /></MemoryRouter>)
    expect(screen.getByRole('link', { name: '2 lines need their version' })).toBeInTheDocument()
  })

  it('a Windows build without its monthly update: the build, both releases it may be, the exploited CVEs, the agent or the full build', async () => {
    const pc: PossibleCounts['version_waiting'][number] = {
      device: { ...device, id: 'a-pc02', name: 'PC-02' }, software: { id: 'sw-win', name: 'Windows (build 26100)', version: null }, reason: 'windows_revision',
      build: '10.0.26100', releases: ['Windows 11 24H2', 'Windows Server 2025'], count: 47, exploited: 2, skipped: false, every_version: ['CVE-2025-62215', 'CVE-2025-33073'],
    }
    serve([], [], { version_waiting: [pc] })
    renderApp('/findings?tab=review')
    const item = await screen.findByTestId('version-waiting-line', {}, T)
    expect(item).toHaveTextContent('Windows (build 26100) on PC-02: Vedette knows its Windows build (10.0.26100) but not its monthly update. This build is Windows 11 24H2 or Windows Server 2025. It cannot check 47 CVEs without it, exploited ones: CVE-2025-62215, CVE-2025-33073.')
    expect(within(item).getByRole('link', { name: 'Install the agent' })).toHaveAttribute('href', '/devices/setup?tab=agents')
    await userEvent.click(within(item).getByRole('button', { name: 'Type the full Windows build of PC-02' }))
    expect(await screen.findByRole('dialog', {}, T)).toBeInTheDocument()
  })

  it('the Needs review badge counts each line once', () => {
    const base = { ...possibleCounts(), version_waiting: [] }
    expect(reviewRows({ ...base, version_waiting: [fortigate, { ...fortigate, software: { id: 'sw-2', name: 'FortiClient EMS', version: null } }] }) - reviewRows(base)).toBe(2)
  })
})
