// The Findings screen: Open (by fix, by device), Needs review and Closed (Handled, Ignored devices) on the findings model's API (the mock).
import { afterEach, describe, expect, it } from 'vitest'
import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { http, HttpResponse } from 'msw'
import { expectNoA11yViolations, mainNavLink, renderApp } from '@/test/render'
import { server } from '@/test/server'
import { auditStore } from '@/mocks/stores'
import { metaStore } from '@/features/inventory/mocks'
import { newQuery } from './FindingsPage'
import { records } from './modelMocks'
import { shortLine } from './parts'

const T = { timeout: 5000 }
const posts: { url: string; body: unknown }[] = []
server.events.on('request:start', ({ request }) => {
  if (request.method === 'POST') void request.clone().json().then((body: unknown) => posts.push({ url: new URL(request.url).pathname, body }), () => undefined)
})
afterEach(() => { posts.length = 0 })

const num = (s: string | null | undefined, re: RegExp) => Number((re.exec(s ?? '')?.[1] ?? 'NaN').replace(/,/g, ''))
const list = (by: 'fix' | 'device') => screen.findByRole('region', { name: `Open findings by ${by}` }, T)
/** The fix rows of a list (each opens onto its CVE rows), in order. */
const fixRows = (root: HTMLElement) => [...root.querySelectorAll<HTMLButtonElement>('button.lt-fix')]
const countOf = (row: Element) => num(row.querySelector('.lt-num')?.textContent, /^([\d,]+)/)
/** The chips count every open finding, the public targets' included: the rows add up to them. */
const sum = (rows: Element[]) => rows.reduce((n, r) => n + countOf(r), 0)
/** A device of By device, opened: its summary row (with its count) and its fix rows. Devices start closed. */
const deviceSection = async (name: string) => {
  const rows = await within(await list('device')).findAllByTestId('device-row', {}, T)
  const row = rows.find((r) => within(r).queryByRole('link', { name }))
  if (!row) throw new Error(`no device ${name}`)
  const toggle = within(row).getAllByRole('button', { name: new RegExp(name) }).find((b) => b.hasAttribute('aria-expanded'))!
  if (toggle.getAttribute('aria-expanded') === 'false') await userEvent.click(toggle)
  return row
}
const deviceCounts = (root: HTMLElement) => [...root.querySelectorAll('.lt-devrow')]
const chip = (name: RegExp) => within(screen.getByRole('radiogroup', { name: 'Filter by urgency' })).getByRole('radio', { name })
const open = async (root: HTMLElement, name: RegExp) => { const b = (await within(root).findAllByRole('button', { name }, T)).find((x) => x.getAttribute('aria-expanded') === 'false'); if (b) await userEvent.click(b) }

describe('Findings › Open: one list, by fix or by device, the counts agree', () => {
  it('the All chip, the fix rows and the device sections count the same open findings, with and without an urgency chip', async () => {
    renderApp('/findings?status=all')
    const all = await waitFor(() => { const n = num(chip(/^All/).textContent, /(\d[\d,]*)$/); if (Number.isNaN(n)) throw new Error('no count'); return n }, T)
    expect(all).toBeGreaterThan(5)
    await waitFor(async () => expect(sum(fixRows(await list('fix')))).toBe(all), T)
    await userEvent.click(screen.getByRole('button', { name: 'By device' }))
    await waitFor(async () => expect(sum(deviceCounts(await list('device')))).toBe(all), T)
    console.info(`open findings: all ${all}`)

    // one urgency: both groupings still agree, and match the chip's own count
    const exploited = num(chip(/^Exploited\b/).textContent, /(\d+)$/)
    await userEvent.click(chip(/^Exploited\b/))
    expect(chip(/^Exploited\b/)).toHaveAttribute('aria-checked', 'true')
    await waitFor(async () => expect(sum(deviceCounts(await list('device')))).toBe(exploited), T)
    await userEvent.click(screen.getByRole('button', { name: 'By fix' }))
    await waitFor(async () => expect(sum(fixRows(await list('fix')))).toBe(exploited), T)
  })

  it('By device lists every device with an open finding, a CVE with no known fix included; CVE rows show severity and open the drawer; no a11y violation', async () => {
    renderApp('/findings?group=device&status=all')
    const fw = await deviceSection('FW-HQ')
    expect(within(fw).getByRole('link', { name: 'FW-HQ' })).toHaveAttribute('href', '/devices/a-fw01')
    await open(fw, /Update OpenSSH to 10\.6/)
    const cve = await within(fw).findByRole('button', { name: /CVE-2026-123159/ }, T)
    expect(cve).toHaveTextContent(/High|Medium|Low/)
    // a finding with no fix yet: its device is listed, with the advisory
    const printer = await deviceSection('BROTHER-STORE')
    await open(printer, /No fix yet for Brother printer firmware/)
    expect(within(printer).getByRole('link', { name: 'Vendor advisory' })).toHaveAttribute('href', 'https://support.brother.example.com/security')
    await expectNoA11yViolations()
    await userEvent.click(cve)
    const drawer = await screen.findByRole('dialog', { name: /CVE-2026-123159/ }, T)
    expect(within(drawer).getAllByRole('link', { name: 'Open the full page' })[0]).toHaveAttribute('href', '/findings/fv-fw01-ssh-1')
  })
})

describe('By fix: most urgent first, the versions installed, one machine counted once', () => {
  it('cuts the fixes into urgency sections, names the versions the devices run now, and says when two devices may be one machine', async () => {
    const ref = (id: string, name: string) => ({ id, name, approved: true, last_seen: '2026-11-24T08:00:00Z', never_seen: false })
    server.use(http.get('*/api/v1/inventory/possible-same', () => HttpResponse.json({ items: [{ a: ref('a-fw01', 'FW-HQ'), b: ref('a-bn340', 'BN340'), why: 'Same name', reason: 'rotating_name' }] })))
    renderApp('/findings?status=all')
    const table = await list('fix')
    await waitFor(() => expect(fixRows(table).length).toBeGreaterThan(2), T)
    // the urgency is said once per section, the most urgent first
    const bands = [...table.querySelectorAll('.lt-band[data-layer]')].map((x) => x.getAttribute('data-layer'))
    expect(bands[0]).toBe('exploited')
    expect(new Set(bands).size).toBe(bands.length)
    const ssh = fixRows(table).find((r) => /^Update OpenSSH to 10\.6/.test(r.textContent ?? ''))!
    expect(ssh).toHaveTextContent(/10\.2, 10\.2p1 installed/)
    if (ssh.getAttribute('aria-expanded') === 'false') await userEvent.click(ssh)
    expect(await within(table).findByRole('link', { name: 'FW-HQ and BN340 may be the same machine' }, T)).toHaveAttribute('href', '/devices/a-fw01#possible-same')
  })

  it('a device whose line no single release fixes is one step whose row says what its release does not fix', async () => {
    const sev = { critical: 0, high: 1, medium: 0, low: 0, none: 0, unscored: 0 }
    const device = { id: 'a-sw1', name: 'core-switch', ip: '192.0.2.10', kind: 'switch', added: true, ignored: false }
    const software = { id: 's-junos', name: 'Juniper Junos OS', version: '15.1R7.9' }
    const fix = (version: string | null, kind = 'update') => ({ key: `juniper|junos os|${kind}|${version ?? ''}`, kind, product: 'Juniper Junos OS', version, ref: null, url: null })
    const rest = [{ fix: fix(null, 'unknown'), findings: 9 }, { fix: fix('15.1R7-S7'), findings: 1 }]
    const step = { fix: fix('23.2R2-S7.7'), status: 'critical_edge', cause: 'CVE-2026-94002', cause_rest: false, devices: 1, findings: 13, ai_found: 0, community_found: 0,
      severity: { ...sev, high: 13 }, items: [{ device, software, status: 'critical_edge', severity: { ...sev, high: 13 }, findings: 13, rest, line_change: true }] }
    server.use(http.get('*/api/v1/findings/fixes', () => HttpResponse.json({ items: [step], total: 1, findings: 13 })))
    renderApp('/findings')
    const table = await list('fix')
    await waitFor(() => expect(fixRows(table)).toHaveLength(1), T)
    expect(fixRows(table)[0]).toHaveTextContent('15.1R7.9 installed · another release line')
    await open(table, /Update Juniper Junos OS to 23\.2R2-S7\.7/)
    expect(await within(table).findByText('23.2R2-S7.7 is on another release line than 15.1R7.9: check that this device can run it. If it cannot, protect it another way or plan to replace it. This update clears 3 of 13. Not known to be fixed by it: 9 CVEs name no fixed release (see the vendor advisory) · 1 CVE is fixed in 15.1R7-S7.', {}, T)).toBeInTheDocument()
  })
})

describe('Findings: one CVE on two software lines of a device', () => {
  it('each row names its line, in By fix and By device, so the two rows never look the same', async () => {
    const base = records.get().find((r) => r.state === 'open' && r.software && r.asset_id === 'a-nas02')!
    records.update((all) => [...all, { ...base, id: 'fv-test-line2', software: { id: 's-test-line2', name: base.software!.name, version: '9.9.1' } }])
    renderApp(`/findings?q=${base.cve}`)
    const table = await list('fix')
    await waitFor(() => expect(fixRows(table)).toHaveLength(1), T)
    if (fixRows(table)[0]!.getAttribute('aria-expanded') === 'false') await userEvent.click(fixRows(table)[0]!)
    const rows = await within(table).findAllByRole('button', { name: new RegExp(base.cve) }, T)
    expect(rows).toHaveLength(2)
    // a short label that tells the lines apart ("QNAP 9.9.1"), the full name on hover
    const short = (v: string) => shortLine(base.software!.name, v)
    expect(rows.map((r) => r.textContent)).toEqual(expect.arrayContaining([expect.stringContaining(short('9.9.1')), expect.stringContaining(short(base.software!.version!))]))
    expect(rows.map((r) => r.querySelector('.lt-dev [title]')?.getAttribute('title'))).toEqual(expect.arrayContaining([`${base.software!.name} 9.9.1`, `${base.software!.name} ${base.software!.version}`]))
    // By device: one fix row per line, each saying the version installed
    await userEvent.click(screen.getByRole('button', { name: 'By device' }))
    const nas = await deviceSection('NAS-PHOTOS')
    expect(fixRows(nas).map((r) => r.textContent)).toEqual(expect.arrayContaining([expect.stringContaining('9.9.1 installed'), expect.stringContaining(`${base.software!.version} installed`)]))
  })
})

describe('Findings: counts read as English', () => {
  it('one fix and one finding are singular on a fix', async () => {
    renderApp('/findings?q=CVE-2022-27593')
    const table = await list('fix')
    await waitFor(() => expect(fixRows(table)).toHaveLength(1), T)
    expect(fixRows(table)[0]).toHaveTextContent(/Update Photo Station.*1 CVE$/)
  })

  it('one fix is singular in the page summary', async () => {
    server.use(http.get('*/api/v1/findings/fixes', () => HttpResponse.json({ items: [], total: 1, findings: 1 })))
    renderApp('/findings?tab=closed')
    await waitFor(() => expect(screen.getByRole("heading", { level: 1, name: "Findings" }).closest("header")).toHaveTextContent(/1 fix clears everything open on \d+ devices?/), T)
  })
})

describe('Findings: software with no fix to install waits after the updates', () => {
  it('a no-fix flaw more urgent than an update keeps its place by urgency; one nobody exploits waits after the device\'s updates', async () => {
    const base = records.get().find((r) => r.fix.key.startsWith('brother:'))!
    const kev = { layer: 2 as const, source: 'cisa-kev', name: 'CISA KEV', date: base.first_seen, url: null, detail: null, due: null }
    const line = (id: string, name: string) => ({ id: `s-test-${id}`, name, version: '1.0' })
    records.update((all) => [...all,
      { ...base, id: 'fv-test-update', cve: 'CVE-2026-990001', software: line('agent', 'Print agent'), layer: 5, reasons: [],
        fix: { key: 'test:agent|update|1.1', kind: 'update' as const, product: 'Print agent', version: '1.1', ref: null, url: null } },
      { ...base, id: 'fv-test-kev', cve: 'CVE-2026-990002', software: line('web', 'Print web panel'), layer: 2, reasons: [kev],
        fix: { key: 'test:web|none_yet|', kind: 'none_yet' as const, product: 'Print web panel', version: null, ref: null, url: null } },
      { ...base, id: 'fv-test-poc', cve: 'CVE-2026-990004', software: line('fax', 'Fax relay'), layer: 3, reasons: [{ ...kev, layer: 3 as const, source: 'github-poc', name: 'GitHub' }],
        fix: { key: 'test:fax|none_yet|', kind: 'none_yet' as const, product: 'Fax relay', version: null, ref: null, url: null } },
      { ...base, id: 'fv-test-unknown', cve: 'CVE-2026-990003', software: line('scan', 'Scan to mail'), layer: 5, reasons: [],
        fix: { key: 'test:scan|unknown|', kind: 'unknown' as const, product: 'Scan to mail', version: null, ref: null, url: null } },
    ])
    renderApp('/findings?group=device&status=all')
    const printer = await deviceSection('BROTHER-STORE')
    const titles = fixRows(printer).map((r) => r.textContent ?? '')
    expect(titles).toHaveLength(5)
    expect(titles[0]).toMatch(/Print web panel/) // exploited, no fix: first, as the server ranks it
    expect(titles[1]).toMatch(/Fax relay/) // a public exploit, no fix: above the updates nobody exploits
    expect(titles.slice(2, 4).join('|')).toMatch(/Print agent/)
    expect(titles.slice(2, 4).join('|')).toMatch(/Scan to mail/) // no fix data: the advisory may name one
    expect(titles[4]).toMatch(/Brother printer firmware/) // nothing to install and nobody exploits it: last
  })
})

describe('Findings: Close acts on one device', () => {
  it('accepting a CVE on one of two devices leaves the other open', async () => {
    renderApp('/findings?finding=fv-fw01-ssh-1')
    const drawer = await screen.findByRole('dialog', { name: /CVE-2026-123159/ }, T)
    await userEvent.click(await within(drawer).findByRole('button', { name: 'Close…' }, T))
    const dlg = await screen.findByRole('dialog', { name: 'Close CVE-2026-123159' })
    expect(dlg).toHaveTextContent('On FW-HQ.')
    await userEvent.click(within(dlg).getByRole('radio', { name: /Accept risk/ }))
    await userEvent.click(within(dlg).getByRole('button', { name: '30 days' }))
    // a note is required to accept a risk
    await userEvent.click(within(dlg).getByRole('button', { name: 'Close finding' }))
    expect(await within(dlg).findByText('Give a reason (at least 3 characters), so the next person understands.')).toBeInTheDocument()
    await userEvent.type(within(dlg).getByLabelText('Reason (required)'), 'Behind the VPN until the update window')
    await userEvent.click(within(dlg).getByRole('button', { name: 'Close finding' }))
    await waitFor(() => expect(screen.queryByRole('dialog', { name: /^Close CVE-/ })).toBeNull(), T)
    expect(posts.find((p) => p.url.endsWith('/findings/handle'))?.body).toMatchObject({ ids: ['fv-fw01-ssh-1'], resolution: 'accepted' })
    const all = records.get()
    expect(all.find((r) => r.id === 'fv-fw01-ssh-1')).toMatchObject({ state: 'handled', resolution: 'accepted' })
    expect(all.find((r) => r.id === 'fv-bn340-ssh-2')).toMatchObject({ cve: 'CVE-2026-123159', state: 'open' })
  })

  it('By fix: one device of a fix, every CVE ticked, one request by (device, fix), one audit row per finding', async () => {
    renderApp('/findings?status=all')
    const table = await list('fix')
    await open(table, /Update OpenSSH to 10\.6/)
    await userEvent.click(await within(table).findByRole('button', { name: 'Close on' }, T))
    await userEvent.click(await screen.findByRole('menuitem', { name: /^Close Update OpenSSH to 10\.6 on FW-HQ$/ }, T))
    const dlg = await screen.findByRole('dialog', { name: 'Close findings' }, T)
    const boxes = within(dlg).getAllByRole('checkbox')
    expect(boxes).toHaveLength(3)
    for (const b of boxes) expect(b).toBeChecked()
    expect(dlg).toHaveTextContent('Acts on 3 findings (3 CVEs) on one device: FW-HQ.')
    const before = auditStore.get().filter((a) => a.action === 'findings.handle').length
    // nothing is chosen for the person: these CVEs may have no fix, "Patched" is their word, not a default
    for (const r of within(dlg).getAllByRole('radio')) expect(r).not.toBeChecked()
    await userEvent.click(within(dlg).getByRole('button', { name: 'Close 3 findings' }))
    expect(within(dlg).getByRole('alert')).toHaveTextContent('Choose why you close it.')
    await userEvent.click(within(dlg).getByRole('radio', { name: /^Patched/ }))
    await userEvent.click(within(dlg).getByRole('button', { name: 'Close 3 findings' }))
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull(), T)
    expect(posts.find((p) => p.url.endsWith('/findings/handle'))?.body).toMatchObject({ device: 'a-fw01', fix: 'openbsd:openssh|update|10.6', resolution: 'patched' })
    expect(auditStore.get().filter((a) => a.action === 'findings.handle').length - before).toBe(3)
    expect(records.get().filter((r) => r.asset_id === 'a-bn340' && r.fix.product === 'OpenSSH').every((r) => r.state === 'open')).toBe(true)
  })

  it('unticking a CVE sends the ids of the rest', async () => {
    renderApp('/findings?group=device&status=all')
    const fw = await deviceSection('FW-HQ')
    await open(fw, /Update OpenSSH to 10\.6/)
    await userEvent.click(await within(fw).findByRole('button', { name: 'Close Update OpenSSH to 10.6 on FW-HQ' }, T))
    const dlg = await screen.findByRole('dialog', { name: 'Close findings' })
    await userEvent.click(within(dlg).getByRole('checkbox', { name: 'CVE-2026-123160' }))
    await userEvent.click(within(dlg).getByRole('radio', { name: /Mitigated/ }))
    // a mitigation is its measure: required, with a review day
    await userEvent.type(within(dlg).getByLabelText('What blocks the attack (required)'), 'SSH reachable from the console VLAN only')
    await userEvent.click(within(dlg).getByRole('button', { name: 'Close 2 findings' }))
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull(), T)
    const body = posts.find((p) => p.url.endsWith('/findings/handle'))?.body as { ids: string[]; review?: string }
    expect(body.ids.sort()).toEqual(['fv-fw01-ssh-1', 'fv-fw01-ssh-2'])
    expect(body.review).toMatch(/^\d{4}-\d{2}-\d{2}$/)
  })

  it('a viewer reads every list; the actions say the role they need', async () => {
    renderApp('/findings?group=device&status=all&finding=fv-fw01-ssh-1', { role: 'viewer' })
    const drawer = await screen.findByRole('dialog', { name: /CVE-2026-123159/ }, T)
    expect(await within(drawer).findByRole('button', { name: 'Close…' }, T)).toBeDisabled()
    await userEvent.keyboard('{Escape}')
    const fw = await deviceSection('FW-HQ')
    await open(fw, /Update OpenSSH to 10\.6/)
    expect(await within(fw).findByRole('button', { name: 'Close Update OpenSSH to 10.6 on FW-HQ' }, T)).toBeDisabled()
  })
})

describe('Findings: Closed, Ignored devices and the old links', () => {
  it('Closed says who and how; the resolution is a filter chip', async () => {
    renderApp('/findings?tab=handled')
    expect(await screen.findByRole('tab', { name: 'Closed', selected: true }, T)).toBeInTheDocument()
    const table = await screen.findByRole('table', { name: 'Closed findings' }, T)
    expect(await within(table).findByText('By Vedette: version moved 22631.4602 → 22631.4751 (' , { exact: false }, T)).toBeInTheDocument()
    await userEvent.click(screen.getByRole('radio', { name: 'Risk accepted' }))
    await waitFor(() => expect(within(table).getAllByRole('row')).toHaveLength(2), T)
    expect(within(table).getByText('Risk accepted', { selector: '[data-status]' })).toBeInTheDocument()
    expect(within(table).getByTestId('accepted-until')).toHaveTextContent(/^until \d{1,2} \w{3} 20\d\d$/)
  })

  it('Closed leaves out what Vedette closed by correcting its own match, says how many, and shows them on one click', async () => {
    const at = new Date().toISOString()
    const seeded = records.get().filter((r) => r.state === 'handled' && r.via === 'data_corrected' && r.resolved_by === 'system').length
    const n = seeded + 3
    const open = records.get().filter((r) => r.state === 'open').slice(0, 3).map((r) => r.id)
    records.update((all) => all.map((r) => open.includes(r.id) ? { ...r, state: 'handled' as const, resolution: 'not_relevant' as const, via: 'data_corrected' as const, resolved_by: 'system', resolved_at: at } : r))
    renderApp('/findings?tab=handled')
    const table = await screen.findByRole('table', { name: 'Closed findings' }, T)
    const line = await waitFor(() => { const e = document.querySelector('[data-count="corrections"]'); if (!e) throw new Error('no line'); return e }, T)
    expect(line).toHaveTextContent(`${n} findings Vedette closed because it corrected its own match are not listed: they were never a vulnerability on the device.`)
    const before = within(table).getAllByRole('row').length
    await userEvent.click(screen.getByRole('button', { name: 'Show them' }))
    await waitFor(() => expect(document.querySelector('[data-count="corrections"]')).toHaveTextContent(new RegExp(`^Listed with ${n} findings Vedette closed`)), T)
    await waitFor(() => expect(within(table).getAllByRole('row').length).toBe(before + n), T)
    expect(posts).toHaveLength(0)
  })

  it('Ignored devices: the explanation sits behind the info icon, and the list searches on the server', async () => {
    metaStore.update((m) => ({ ...m, 'a-fw01': { ...m['a-fw01'], ignored_at: new Date().toISOString() }, 'a-bn340': { ...m['a-bn340'], ignored_at: new Date().toISOString() } }))
    renderApp('/findings?tab=ignored')
    const table = await screen.findByRole('list', { name: 'Ignored devices with findings' }, T)
    expect(screen.getByText(/They are hidden from the other lists/)).not.toBeVisible() // only the info icon's description
    expect(screen.getByRole('button', { name: 'About Ignored devices' })).toHaveAccessibleDescription(/They are hidden from the other lists/)
    expect(await within(table).findByRole('article', { name: 'FW-HQ' }, T)).toBeInTheDocument()
    expect(within(table).getByRole('article', { name: 'BN340' })).toBeInTheDocument()
    await userEvent.type(screen.getByRole('searchbox', { name: 'Search ignored devices, software or CVEs' }), 'BN340')
    await waitFor(() => expect(within(table).queryByRole('article', { name: 'FW-HQ' })).toBeNull(), T)
    expect(within(table).getByRole('article', { name: 'BN340' })).toBeInTheDocument()
  })

  it('no Plan menu; /plan opens the update-recommended findings by device', async () => {
    renderApp('/plan')
    expect(await screen.findByRole('tab', { name: 'Open', selected: true }, T)).toBeInTheDocument()
    expect(await screen.findByRole('button', { name: 'By device', pressed: true }, T)).toBeInTheDocument()
    await waitFor(() => expect(chip(/^No known exploit/)).toHaveAttribute('aria-checked', 'true'), T)
    await mainNavLink(/^Findings/)
    expect(screen.queryByRole('link', { name: /Recommended updates/, hidden: true })).toBeNull()
  })

  it('a link of the earlier Needs your input tab opens Needs review on its first state', async () => {
    renderApp('/findings?tab=input&input.q=CVE-2026-123890')
    expect(await screen.findByRole('tab', { name: /^Needs review/, selected: true }, T)).toBeInTheDocument()
    expect(await screen.findByRole('radio', { name: /^Needs you/, checked: true }, T)).toBeInTheDocument()
    expect(await screen.findByRole('region', { name: 'Needs review' }, T)).toBeInTheDocument()
    expect(screen.queryByRole('tab', { name: /Needs your input/ })).toBeNull()
  })

  it('a link of the earlier tabs opens its place here: To fix of one device is By device, filtered', async () => {
    renderApp('/findings?tab=fix&device=a-fw01')
    expect(await screen.findByRole('tab', { name: 'Open', selected: true }, T)).toBeInTheDocument()
    expect(await screen.findByRole('button', { name: 'Show every device, not only FW-HQ' }, T)).toBeInTheDocument()
    await waitFor(async () => expect(deviceCounts(await list('device'))).toHaveLength(1), T)
  })

  it('the six tabs of before map to the three of now', () => {
    const q = (s: string) => { const n = newQuery(new URLSearchParams(s)); return n ? decodeURIComponent(n.toString()) : null }
    expect(q('tab=device')).toBe('tab=open&group=device')
    expect(q('tab=fix')).toBe('tab=open&group=fix')
    expect(q('tab=review')).toBeNull()
    expect(q('tab=proposals')).toBe('tab=review&show=ai')
    expect(q('tab=possible')).toBe('tab=review&show=undecided')
    expect(q('tab=handled&device=a-1')).toBe('tab=closed&device=a-1&show=handled')
    expect(q('tab=ignored')).toBe('tab=closed&show=ignored')
    expect(q('tab=accepted')).toBe('tab=closed&show=handled&resolution=accepted')
    expect(q('cve=cve-2024-1')).toBe('q=CVE-2024-1&tab=open')
    expect(q('tab=device&by-device.q=openssh')).toBe('tab=open&group=device&q=openssh')
    expect(q('status=public_exploit,exploited')).toBe('status=exploited,public_exploit') // every status kept, in urgency order
    expect(q('status=exploited,nonsense')).toBe('status=exploited')
    expect(q('status=under_attack,exploited')).toBeNull()
    expect(q('status=all')).toBeNull() // the All chip
  })
})

describe('Findings › Open: an alert\'s link names several statuses', () => {
  it('the digest link keeps every status it names: one pressed chip holds them, and the list counts exactly the findings at them', async () => {
    // one exploited finding is under attack now: the link names both statuses, as the mail counted both
    const hot = records.get().find((r) => r.state === 'open' && r.layer === 2)!
    records.update((all) => all.map((r) => r.id === hot.id ? { ...r, layer: 1 } : r))
    renderApp('/findings?tab=device&status=under_attack,exploited') // the link the digest and alerts build
    // the chip is drawn before the counts arrive: wait for its count
    const both = await waitFor(() => { const c = chip(/^Active attack or Exploited/); if (Number.isNaN(num(c.textContent, /(\d[\d,]*)$/))) throw new Error('no count'); return c }, T)
    expect(both).toHaveAttribute('aria-checked', 'true')
    const n = num(both.textContent, /(\d[\d,]*)$/)
    const one = (re: RegExp) => { const c = within(screen.getByRole('radiogroup', { name: 'Filter by urgency' })).queryByRole('radio', { name: re }); return c ? num(c.textContent, /(\d[\d,]*)$/) : 0 }
    expect(n).toBe(one(/^Active attack\s*\d/) + one(/^Exploited\s*\d/))
    expect(n).toBeGreaterThan(one(/^Exploited\s*\d/)) // more than the one status the link used to be cut to
    await waitFor(async () => expect(sum(deviceCounts(await list('device')))).toBe(n), T)
    // another chip ends the pair
    await userEvent.click(chip(/^Exploited\s*\d/))
    await waitFor(() => expect(screen.queryByRole('radio', { name: /^Active attack or Exploited/ })).not.toBeInTheDocument(), T)
  })
})

describe('Findings › Open: what the list starts on', () => {
  it('the most urgent chip with something in it is chosen, All comes last, and every group starts closed', async () => {
    renderApp('/findings')
    const chips = await waitFor(() => { const c = within(screen.getByRole('radiogroup', { name: 'Filter by urgency' })).getAllByRole('radio'); if (c.length < 2) throw new Error('chips'); return c }, T)
    expect(chips.at(-1)).toHaveAccessibleName(/^All/)
    await waitFor(() => expect(chip(/^Exploited\b/)).toHaveAttribute('aria-checked', 'true'), T)
    const table = await list('fix')
    await waitFor(() => expect(fixRows(table).length).toBeGreaterThan(0), T)
    expect(fixRows(table).every((r) => r.getAttribute('aria-expanded') === 'false')).toBe(true)
    // the person's choice wins, and All is a choice of its own
    await userEvent.click(chip(/^All/))
    await waitFor(() => expect(chip(/^All/)).toHaveAttribute('aria-checked', 'true'), T)
    expect(chip(/^Exploited\b/)).toHaveAttribute('aria-checked', 'false')
  })

  it('By device: each device is one closed summary row with its kind, address, urgency, fix count and first fix', async () => {
    renderApp('/findings?group=device&status=all')
    const table = await list('device')
    const rows = await within(table).findAllByTestId('device-row', {}, T)
    const fw = rows.find((r) => within(r).queryByRole('link', { name: 'FW-HQ' }))!
    expect(fw).toHaveTextContent(/Firewall/)
    expect(fw).toHaveTextContent(/192\.168\.10\.1/)
    expect(fw).toHaveTextContent(/\d+ fix(es)?(, first)?: Update /)
    expect(fixRows(fw)).toHaveLength(0) // closed until opened
    await deviceSection('FW-HQ')
    expect(fixRows(fw).length).toBeGreaterThan(0)
  })
})
