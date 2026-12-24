// Needs review shows the server's groups: CVEs a distribution has not assessed yet (one count line per distribution and release in
// Waiting, the exploited ones as rows above it), lines with no version, programs out of support, AI answers of both verdicts, the CVEs
// checked again after an update, and bulk answers that name the rows shown.
import { describe, expect, it } from 'vitest'
import { cleanup, render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router'
import { http, HttpResponse } from 'msw'
import { server } from '@/test/server'
import { renderApp } from '@/test/render'
import { DeviceFindingsLine } from './DevicePanel'
import { needsPerson } from './api'
import { severityOf } from './NeedsReview'
import { possibleCounts } from './possibleMocks'
import type { PossibleCounts, PossibleRow } from './types'

const T = { timeout: 8000 }
const device = { id: 'a-web01', name: 'WEB-01', ip: '192.0.2.20', kind: 'server', added: true, ignored: false } as PossibleRow['device']
const row = (cve: string, over: Partial<PossibleRow> = {}): PossibleRow => ({
  id: `q-${cve}`, cve, kind: 'no_range_data', device, software: { id: 'sw-kernel', name: 'Kernel', version: '7.0.0' }, severity: { band: 'critical', score: 9.8, version: '3.1', vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' },
  exploited: false, group: 'waiting', state: 'possible', undecided: { reason: 'distro_triage' }, line: null, fixes: [], check: null, checkable: false, bulk: false,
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
const groupsOf = (items: PossibleRow[], groups: PossibleCounts['distro_waiting'], lines: number) => {
  const out = { you: lines, confirm: 0, checking: 0, waiting: groups.filter((g) => g.rows > 0).length, undecided: 0, update: 0 }
  for (const r of items) {
    const onLine = r.distro_pending && r.undecided.reason === 'distro_triage' && !r.exploited && groups.some((g) => g.distribution === r.distro?.distribution && g.release === r.distro?.release)
    if (r.group && !onLine) out[r.group]++
  }
  return out
}
const serve = (items: PossibleRow[], groups: PossibleCounts['distro_waiting'], counts: Partial<PossibleCounts> = {}, answers: PossibleRow[] = []) => server.use(
  http.get('*/api/v1/findings/possible', () => HttpResponse.json({ items, total: items.length, counts: { ...possibleCounts(), distro_pending: groups.reduce((n, g) => n + g.count, 0), distro_waiting: groups, version_waiting: [], support_ended: [],
    groups: groupsOf([...items.filter((r) => r.group !== 'confirm'), ...answers], groups, (counts.version_waiting?.filter((w) => !w.skipped).length ?? 0) + (counts.support_ended?.filter((e) => !e.skipped).length ?? 0)), ...counts } })),
  http.get('*/api/v1/findings/review', () => HttpResponse.json({ items: answers, total: answers.length, exploited: 0 })),
)
const waitingRows = [row('CVE-2026-9001'), row('CVE-2026-9002'), row('CVE-2026-9003', { exploited: true })]
const chip = (name: RegExp) => within(screen.getByRole('radiogroup', { name: 'State' })).getByRole('radio', { name })

describe('CVEs the distribution has not assessed', () => {
  it('Waiting: one count line per distribution and release, its packages by count after one click, the exploited CVE as a row above it', async () => {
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
    expect(severityOf([{ r: row('CVE-1', { severity: low }), state: 'you' }, { r: row('CVE-2'), state: 'undecided' }])).toBe('low')
  })

  it('with only the count line, the tab opens on Waiting and hides the empty groups', async () => {
    serve([row('CVE-2026-9001'), row('CVE-2026-9002')], [ubuntu({ count: 2, exploited: 0, device_count: 1 })])
    renderApp('/devices/a-web01?tab=possible')
    const s = await screen.findByRole('region', { name: 'Maybe affected' }, T)
    expect(await within(s).findByTestId('distro-waiting-line', {}, T)).toHaveTextContent('Ubuntu has not assessed 2 CVEs for 26.04 yet.')
    expect(within(s).queryByRole('radio', { name: /^Needs you/ })).toBeNull()
  })

  it('the chips are the server\'s counts, in order, the empty ones hidden; the tab counts what needs a person', async () => {
    serve([row('CVE-2026-9001', { group: 'you', cause: 'needs_person', distro_pending: false, undecided: { reason: 'no_ranges' } })], [],
      { groups: { you: 2, confirm: 0, checking: 3, waiting: 0, undecided: 7, update: 0 } })
    renderApp('/findings?tab=review')
    await waitFor(() => expect(chip(/^Needs you/)).toHaveAttribute('aria-checked', 'true'), T)
    expect(within(screen.getByRole('radiogroup', { name: 'State' })).getAllByRole('radio').map((r) => r.textContent)).toEqual(['Needs you 2', 'AI is reading 3', 'No answer yet 7'])
    expect(needsPerson({ ...possibleCounts(), groups: { you: 2, confirm: 5, checking: 3, waiting: 9, undecided: 7, update: 4 } })).toBe(7)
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
})

describe('a device with nothing open and CVEs nothing has decided', () => {
  it('says both, with the way to them, never that nothing waits', async () => {
    serve([row('CVE-2026-9001', { group: 'undecided', distro_pending: false, distro: null, undecided: { reason: 'no_ranges' } })], [])
    renderApp('/devices/a-srvfile?tab=findings')
    expect(await screen.findByRole('link', { name: '1 is not decided yet, not counted as open' }, T)).toHaveAttribute('href', expect.stringContaining('tab=possible'))
    expect(screen.getByText('No open findings on this device.')).toBeInTheDocument()
    expect(screen.queryByText('Nothing waits to be fixed on this device.')).toBeNull()
  })
})

describe('a program out of support', () => {
  const sw = { id: 'sw-dotnet', name: '.NET', version: '6.0.1' }
  const other = { ...device, id: 'a-web02', name: 'WEB-02' }
  const dotnet: PossibleCounts['support_ended'][number] = {
    software: '.NET', line: '6.0', ended: '2024-11-12', cve: null, cves: Array.from({ length: 89 }, (_, i) => `CVE-2026-${7289 - i}`), skipped: false,
    devices: [{ device, software: sw, count: 89, skipped: false }, { device: other, software: sw, count: 40, skipped: false }],
  }

  it('is one item under Needs you over its devices, and Skip sends all its lines at once', async () => {
    let sent: unknown
    serve([], [], { support_ended: [dotnet] })
    server.use(http.post('*/api/v1/findings/version-skip', async ({ request }) => { sent = await request.json(); return HttpResponse.json({ skipped: true }) }))
    renderApp('/findings?tab=review')
    const item = await screen.findByTestId('support-ended', {}, T)
    expect(item).toHaveTextContent('Out of support: move to a supported release. The vendor no longer says whether new CVEs affect these programs.')
    expect(item).toHaveTextContent(/\.NET 6\.0ended .*2024.*89 CVEs undecided/)
    expect(within(item).queryByRole('link', { name: 'WEB-02' })).toBeNull()
    const toggle = within(item).getByRole('button', { name: 'Show the 2 devices with .NET 6.0' })
    expect(toggle).toHaveAttribute('aria-expanded', 'false')
    await userEvent.click(toggle)
    expect(within(item).getByRole('link', { name: 'WEB-02' })).toHaveAttribute('href', '/devices/a-web02?tab=possible')
    await userEvent.click(within(item).getByRole('button', { name: 'Skip the end of support of .NET 6.0' }))
    await waitFor(() => expect(sent).toEqual({ lines: [{ device: 'a-web01', software: 'sw-dotnet' }, { device: 'a-web02', software: 'sw-dotnet' }], skip: true }))
  })

  it('its undecided CVEs open behind their number, and a search by one of them names it without a click', async () => {
    serve([], [], { support_ended: [dotnet, { ...dotnet, software: 'Quill', line: '2', cves: ['CVE-2025-1000'] }] })
    renderApp('/findings?tab=review')
    const item = await screen.findByTestId('support-ended', {}, T)
    expect(within(item).queryByRole('link', { name: /^CVE-/ })).toBeNull()
    await userEvent.click(within(item).getByRole('button', { name: 'Show the 89 undecided CVEs of .NET 6.0' }))
    expect(within(item).getAllByRole('link', { name: /^CVE-/ })).toHaveLength(89)
    expect(within(item).getByRole('link', { name: 'CVE-2026-7201' })).toHaveAttribute('href', '/cve/CVE-2026-7201')
    await userEvent.click(within(item).getByRole('button', { name: 'Show the 89 undecided CVEs of .NET 6.0' }))
    await userEvent.type(screen.getByLabelText('CVE, device or software'), 'cve-2026-7250')
    await waitFor(() => expect(screen.getByTestId('support-ended')).not.toHaveTextContent('Quill'))
    expect(within(screen.getByTestId('support-ended')).getAllByRole('link', { name: /^CVE-/ }).map((a) => a.textContent)).toEqual(['CVE-2026-7250'])
  })

  it('on more devices than one request takes, Skip sends them in several', async () => {
    const sent: number[] = []
    serve([], [], { support_ended: [{ ...dotnet, devices: Array.from({ length: 1001 }, (_, i) => ({ device: { ...device, id: `a-${i}`, name: `PC-${i}` }, software: { ...sw, id: `s-${i}` }, count: 89, skipped: false })) }] })
    server.use(http.post('*/api/v1/findings/version-skip', async ({ request }) => { sent.push((await request.json() as { lines: unknown[] }).lines.length); return HttpResponse.json({ skipped: true }) }))
    renderApp('/findings?tab=review')
    await userEvent.click(await screen.findByRole('button', { name: 'Skip the end of support of .NET 6.0' }, T))
    await waitFor(() => expect(sent).toEqual([500, 500, 1]))
  })

  it('several are one list that explains itself once; a name that holds its line does not say it twice, one device is named', async () => {
    const app = { ...dotnet, software: 'Microsoft.NETCore.App 6.0.25 (x64)', line: '6', devices: [{ device: other, software: sw, count: 81, skipped: false }] }
    serve([], [], { support_ended: [dotnet, app] })
    renderApp('/findings?tab=review')
    const item = await screen.findByTestId('support-ended', {}, T)
    expect(within(item).getAllByText('Out of support: move to a supported release.')).toHaveLength(1)
    expect(within(item).getByText('Microsoft.NETCore.App 6.0.25 (x64)')).toBeInTheDocument()
    expect(within(item).getByRole('link', { name: 'WEB-02' })).toBeInTheDocument()
  })

  it('is said on the program\'s card in By fix and on its row of the Software tab', async () => {
    const wp = { id: 's-web01-wp', name: 'WordPress website', version: '7.1.x' }
    const ended = { ...dotnet, software: 'WordPress', line: '7.1', devices: [{ device, software: wp, count: 89, skipped: false }] }
    serve([], [], { support_ended: [ended] })
    renderApp('/findings?status=all')
    const table = await screen.findByRole('region', { name: 'Open findings by fix' }, T)
    await userEvent.click(await within(table).findByRole('button', { name: /Update WordPress/ }, T))
    expect(await screen.findByTestId('fix-support-ended', {}, T)).toHaveTextContent(/^Support for WordPress 7\.1 ended on .+: install this update, then move to a supported release\.$/)
    cleanup()
    renderApp('/devices/a-web01?tab=software')
    expect((await screen.findAllByText(/^Support ended on .+: move to a supported release$/, {}, T)).length).toBeGreaterThan(0)
  })

  it('says it from the CVE record when no date is known, and keeps a skipped one behind Show', async () => {
    serve([], [], { support_ended: [{ ...dotnet, ended: null, cve: 'CVE-2026-1', line: '', skipped: true }] })
    renderApp('/findings?tab=review')
    await userEvent.click(await screen.findByRole('button', { name: 'Show 1 skipped' }, T))
    expect(screen.getByTestId('support-ended')).toHaveTextContent('.NETunsupported, says CVE-2026-1')
    expect(screen.getByRole('button', { name: 'Stop skipping the end of support of .NET' })).toBeInTheDocument()
  })
})

describe('CVEs checked again after an update', () => {
  const later = row('CVE-2026-9100', {
    group: 'update', distro_pending: false, distro: null, cause: null, undecided: { reason: 'no_ranges' },
    deferred: { kind: 'update', version: '7.1.5', raised: false, fix_key: 'k', anchor: 'f1', anchor_cve: 'CVE-2026-1' } as PossibleRow['deferred'],
  })

  it('are in no group: one line under the list opens them with their update and a link to By fix', async () => {
    serve([later], [])
    renderApp('/findings?tab=review')
    const toggle = await screen.findByRole('button', { name: '1 more CVE is checked again after updates that are already due' }, T)
    expect(toggle).toHaveAttribute('aria-expanded', 'false')
    await userEvent.click(toggle)
    const box = screen.getByTestId('checked-again')
    expect(box).toHaveTextContent('1 CVE. Kernel already needs an update to 7.1.5; Vedette checks again after it.')
    expect(within(box).getByRole('link', { name: 'See the updates in By fix' })).toHaveAttribute('href', '/findings?tab=open')
  })

  it('open by themselves from the link in By fix', async () => {
    serve([later], [])
    renderApp('/findings?tab=review#covered')
    expect(await screen.findByRole('button', { name: /checked again after updates/, expanded: true }, T)).toBeInTheDocument()
  })
})

describe('answers for several CVEs', () => {
  const open = (cve: string, over: Partial<PossibleRow> = {}) => row(cve, { group: 'undecided', distro_pending: false, distro: null, cause: 'vendor_silent', undecided: { reason: 'no_ranges' }, ...over })

  it('name the questions the person sees: the picked group and the search, nothing folded or elsewhere', async () => {
    let sent: { questions?: string[] } | undefined
    serve([open('CVE-2026-9201'), open('CVE-2026-9202'), open('CVE-2026-9301'), open('CVE-2026-9203', { group: 'waiting' })], [])
    server.use(http.post('*/api/v1/findings/questions/ignore', async ({ request }) => { sent = await request.json() as { questions?: string[] }; return HttpResponse.json({ answered: 2 }) }))
    renderApp('/devices/a-web01?tab=possible')
    const s = await screen.findByRole('region', { name: 'Maybe affected' }, T)
    await userEvent.click(await within(s).findByRole('radio', { name: /^No answer yet/ }, T))
    await userEvent.type(within(s).getByRole('searchbox'), '-92')
    await userEvent.click((await within(s).findByText('Kernel 7.0.0', {}, T)).closest('button')!)
    await userEvent.click(within(s).getByRole('button', { name: 'More answers for Kernel 7.0.0 on WEB-01' }))
    await userEvent.click(await screen.findByRole('menuitem', { name: 'All 2 not affected…' }))
    const d = await screen.findByRole('dialog', {}, T)
    await userEvent.type(within(d).getByRole('textbox'), 'checked by hand')
    await userEvent.click(within(d).getByRole('button', { name: 'Not affected' }))
    await waitFor(() => expect(sent?.questions).toEqual(['q-CVE-2026-9201', 'q-CVE-2026-9202']))
  })

  it('AI answers: one button per verdict on a line, the dialog with the quotes and why Vedette did not take them', async () => {
    let sent: unknown
    const answer = (cve: string, verdict: 'affected' | 'not_affected', exploited = false) => open(cve, {
      group: 'confirm', state: 'proposal', exploited,
      check: { key: 'k', decided_by: 'ai', verdict, confidence: 'likely', reason: `Why not taken ${cve}`, quote: `Quote ${cve}`, sources: [], model: 'm', checked_by: 'x', checked_at: '2026-01-01T00:00:00Z', rejected: false, reading: null },
    })
    serve([], [], {}, [answer('CVE-2026-9401', 'affected', true), answer('CVE-2026-9402', 'not_affected')])
    server.use(http.post('*/api/v1/findings/review/confirm', async ({ request }) => { sent = await request.json(); return HttpResponse.json({ confirmed: 1, findings: 1, skipped: [] }) }))
    renderApp('/devices/a-web01?tab=possible')
    const s = await screen.findByRole('region', { name: 'Maybe affected' }, T)
    await userEvent.click((await within(s).findByText('Kernel 7.0.0', {}, T)).closest('button')!)
    expect(within(s).getByRole('button', { name: 'Accept 1 as not affected: Kernel 7.0.0 on WEB-01' })).toBeInTheDocument()
    await userEvent.click(within(s).getByRole('button', { name: 'Accept 1 as affected: Kernel 7.0.0 on WEB-01' }))
    const d = await screen.findByRole('dialog', {}, T)
    expect(d).toHaveTextContent('Accept 1 AI answer as affected?')
    expect(d).toHaveTextContent('Quote CVE-2026-9401')
    expect(d).toHaveTextContent('Why not taken CVE-2026-9401')
    // an exploited CVE recorded as affected hides nothing: no extra tick
    expect(within(d).queryByRole('checkbox')).toBeNull()
    await userEvent.click(within(d).getByRole('button', { name: 'Accept 1' }))
    await waitFor(() => expect(sent).toEqual({ ids: ['q-CVE-2026-9401'] }))
  })
})
