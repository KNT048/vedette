import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { cleanup, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { http, HttpResponse } from 'msw'
import { renderApp, expectNoA11yViolations } from '@/test/render'
import { server } from '@/test/server'
import { eachOption } from '@/test/formMatrix'
import { auditStore, modulesStore, sessionStore, usersStore } from '@/mocks/stores'
import { setDataMode } from '@/mocks/db'
import { scanPoll } from './api'
import { greenboneChoiceStore } from './mocks'
import { checkPause } from './useCooldown'
import { feature } from './index'

const USER = { admin: 'u-admin', operator: 'u-op', viewer: 'u-view' } as const
async function call(method: string, path: string, body?: unknown, role: keyof typeof USER = 'admin') {
  sessionStore.set({ userId: USER[role] })
  const res = await fetch(`${location.origin}/api/v1${path}`, { method, headers: { 'Content-Type': 'application/json' }, body: body === undefined ? undefined : JSON.stringify(body) })
  return { status: res.status, json: (await res.json().catch(() => null)) as any } // eslint-disable-line @typescript-eslint/no-explicit-any
}
const setEgress = (ip: string | null) => { if (ip) localStorage.setItem('vedette-mock-egress', ip); else localStorage.removeItem('vedette-mock-egress') }
scanPoll.ms = 2000 // the page reads every 5 s while a scan runs (#830); the tests' mock scan lasts 2 s
beforeEach(() => { setEgress(null); checkPause.seconds = 0 }) // the 30 s pause between two checks of a target is shown by its own test
afterEach(() => vi.useRealTimers())

describe('exposure: list (S-EXP-1)', () => {

  // A port whose certificate names a FortiGate is tied to the FortiGate of the inventory, not to the gateway (the gateway note is
  // about the other ports, or gone when every port names its appliance); a known vendor with no device says so.

  it('module off says where to turn it on and calls none of its API (modules.md)', async () => {
    const calls: string[] = []
    const seen = ({ request }: { request: Request }) => { if (new URL(request.url).pathname.startsWith('/api/v1/exposure/')) calls.push(request.url) }
    server.events.on('request:start', seen)
    modulesStore.update((l) => l.map((m) => (m.id === 'exposure' ? { ...m, enabled: false } : m)))
    const list = renderApp('/exposure?tab=targets')
    expect(await screen.findByText('External exposure module is off')).toBeInTheDocument()
    list.unmount()
    renderApp('/exposure/xt-1')
    expect(await screen.findByText('External exposure module is off')).toBeInTheDocument()
    server.events.removeListener('request:start', seen)
    expect(calls).toEqual([])
  })

  it('registers the sidebar entry in the right group', () => {
    expect(feature.nav?.[0]).toMatchObject({ to: '/exposure', group: 'assets', order: 20, module: 'exposure' })
  })
})

describe('exposure: public IP = only an IP this box uses to reach the Internet', () => {

  it.each([['10.0.0.5'], ['192.168.1.9'], ['100.64.0.1'], ['2001:4860:4860::8888']])('a typed address %s that cannot be scanned from the Internet is refused', async (v) => {
    const r = await call('POST', '/exposure/tree', { value: v, kind: 'ip' })
    expect(r.status).toBe(400)
    expect(r.json.error.code).toBe('ip_not_allowed')
  })

  it('an address typed as a domain is refused and points to Public IP', async () => {
    const r = await call('POST', '/exposure/tree', { value: '198.51.100.7', kind: 'domain' })
    expect(r.status).toBe(400)
    expect(r.json.error.code).toBe('ip_not_allowed')
    expect(r.json.error.message).toMatch(/Choose Public IP/)
  })

  it('detects the IP the box uses and verifies it for 90 days from the sighting; detecting again renews the same target', async () => {
    setEgress('198.51.100.7')
    const a = await call('POST', '/exposure/box-ip/verify')
    expect(a.status).toBe(200)
    expect(a.json.items).toHaveLength(1)
    expect(a.json.items[0]).toMatchObject({ kind: 'ip', value: '198.51.100.7', status: 'verified', method: 'box_egress', validity: 'valid', blocked_reason: 'no_commitment' })
    expect(Math.round((Date.parse(a.json.items[0].expires_at) - Date.parse(a.json.items[0].verified_at)) / 864e5)).toBe(90)
    expect(a.json.message).toMatch(/^The box reaches the Internet via 198\.51\.100\.7\. Verified until \d{1,2} [A-Z][a-z]{2} \d{4}\.$/)
    const b = await call('POST', '/exposure/box-ip/verify')
    expect(b.status).toBe(200)
    expect(b.json.items[0].id).toBe(a.json.items[0].id)
    expect(auditStore.get().some((x) => x.action === 'exposure.verify_ok' && x.target === '198.51.100.7')).toBe(true)
    expect(auditStore.get().some((x) => x.action === 'exposure.verify_renew' && x.target === '198.51.100.7')).toBe(true)
  })

  it('Detect now puts every IP the box uses in the target list as this box\'s IP, renews it there, and an ignored one stays out', async () => {
    type Node = { id: string; kind: string; value: string; origin: string; blocked: string | null; proof: { state: string; method: string | null } }
    const boxNodes = async () => ((await call('GET', '/exposure/tree')).json.items as Node[]).filter((n) => n.kind === 'ip' && n.origin === 'box')
    setEgress('198.51.100.7,198.51.100.8')
    expect((await call('POST', '/exposure/box-ip/verify')).status).toBe(200)
    const found = await boxNodes()
    const seven = found.find((n) => n.value === '198.51.100.7')!
    expect(found.map((n) => n.value)).toEqual(expect.arrayContaining(['198.51.100.7', '198.51.100.8']))
    expect(seven).toMatchObject({ proof: { state: 'proven', method: 'box_egress' }, blocked: 'no_commitment' })
    expect((await call('POST', '/exposure/box-ip/verify')).status).toBe(200)
    expect((await boxNodes()).filter((n) => n.value === '198.51.100.7').map((n) => n.id)).toEqual([seven.id]) // renewed, not added twice
    expect((await call('DELETE', `/exposure/tree/${seven.id}?ignore=true`)).status).toBe(204)
    expect((await call('POST', '/exposure/box-ip/verify')).json.message).toMatch(/Not added, on your Ignored list: 198\.51\.100\.7\./)
    expect((await boxNodes()).map((n) => n.value)).not.toContain('198.51.100.7')
    expect((await call('DELETE', `/exposure/tree/${found.find((n) => n.value === '198.51.100.8')!.id}`)).status).toBe(204)
    await call('POST', '/exposure/box-ip/verify')
    expect((await boxNodes()).map((n) => n.value)).toContain('198.51.100.8') // removed without the Ignored list: found again
  })

  it('on a clean install the first read of the target list runs the first check: the box\'s IPs are there without a click', async () => {
    setDataMode('clean')
    usersStore.set([{ id: USER.admin, name: 'admin', email: 'admin@x.example', role: 'admin', password: 'x', twofa: false, created_at: new Date().toISOString(), last_login: null }])
    const items = (await call('GET', '/exposure/tree')).json.items as { kind: string; value: string; origin: string }[]
    expect(items.filter((n) => n.origin === 'box').map((n) => n.value).sort()).toEqual(['203.0.113.10', '203.0.113.11'])
    expect(auditStore.get().some((x) => x.action === 'exposure.auto_detect' && x.user === 'system')).toBe(true)
  })

  it.each(['10.1.2.3', '192.168.0.9', '172.20.0.4', '100.64.12.5', '127.0.0.1', '169.254.1.1'])('refuses private, reserved and CGNAT result %s', async (ip) => {
    setEgress(ip)
    const r = await call('POST', '/exposure/box-ip/verify')
    expect(r.status).toBe(400)
    expect(r.json.error.code).toBe('not_public')
    expect(r.json.error.message).toMatch(/private, reserved or shared carrier/)
    expect((await call('GET', '/exposure/tree')).json.items.some((t: { value: string }) => t.value === ip)).toBe(false)
  })





})

describe('exposure: auto-detect of the box public IPs', () => {
  type State = { items: { id: string; value: string; kind: string }[]; box_ip: { auto: boolean; interval_min: number; last_run: { at: string; ok: boolean; message: string } | null } }
  const state = async () => (await call('GET', '/exposure/tree')).json as State
  const ipsOf = async () => (await state()).items.filter((t) => t.kind === 'ip').map((t) => t.value).sort()
  const clean = async () => {
    const { setDataMode } = await import('@/mocks/db')
    const { usersStore } = await import('@/mocks/stores')
    setDataMode('clean')
    usersStore.set((Object.entries(USER) as ['admin' | 'operator' | 'viewer', string][]).map(([role, id]) => ({ id, name: role, email: `${role}@x.example`, role, password: 'x', twofa: false, created_at: new Date().toISOString(), last_login: null })))
  }
  const later = (min: number) => { vi.useFakeTimers({ toFake: ['Date'] }); vi.setSystemTime(Date.now() + min * 60_000) }

  it('is on by default, every 60 minutes, and the response carries the settings and the last check', async () => {
    const s = await state()
    expect(s.box_ip).toMatchObject({ auto: true, interval_min: 60 })
    expect(s.box_ip.last_run).toMatchObject({ ok: true })
    expect(s.box_ip.last_run?.message).toMatch(/2 public IPs: 203\.0\.113\.10, 203\.0\.113\.11/)
  })

  it('first start: a clean install finds both IPs of a load balancer by itself, audited as system, without a click', async () => {
    await clean()
    setEgress('198.51.100.7,198.51.100.8')
    expect(await ipsOf()).toEqual(['198.51.100.7', '198.51.100.8'])
    const s = await state()
    expect(s.box_ip.last_run).toMatchObject({ ok: true })
    expect(s.box_ip.last_run?.message).toMatch(/2 public IPs: 198\.51\.100\.7, 198\.51\.100\.8/)
    expect(auditStore.get().find((a) => a.action === 'exposure.auto_detect')).toMatchObject({ user: 'system', target: 'box' })
    expect(auditStore.get().filter((a) => a.action === 'exposure.verify_ok' && a.user === 'system')).toHaveLength(2)
  })

  it('INV-11: a routine run that finds nothing new writes no audit row; a change writes one, once', async () => {
    await clean()
    setEgress('198.51.100.7,198.51.100.8')
    await state() // first start: both IPs added, audited
    const system = () => auditStore.get().filter((a) => a.user === 'system').map((a) => `${a.action} ${a.target}`)
    const first = system()
    expect(first.filter((a) => a.startsWith('exposure.auto_detect'))).toHaveLength(1)
    let clock = Date.now()
    const hour = () => { if (!vi.isFakeTimers()) vi.useFakeTimers({ toFake: ['Date'] }); clock += 61 * 60_000; vi.setSystemTime(clock) }
    const lastRun = async () => (await state()).box_ip.last_run!.at
    const at = await lastRun()
    hour()
    expect(await lastRun()).not.toBe(at) // it did run ...
    expect(system()).toEqual(first) // ... and said nothing: same IPs, still working
    hour(); setEgress('offline'); await state()
    expect(system()).toHaveLength(first.length + 1) // switched from working to failing: one row
    hour(); await state()
    expect(system()).toHaveLength(first.length + 1) // still failing: nothing new
    hour(); setEgress('198.51.100.7,198.51.100.8,198.51.100.9'); await state()
    expect(system()).toHaveLength(first.length + 1 + 2) // working again with a new IP: its verify_ok and one auto_detect
    expect(system().slice(0, 2).sort()).toEqual(['exposure.auto_detect box', 'exposure.verify_ok 198.51.100.9'])
  })

  it('INV-11: a person\'s click is always audited, even when nothing changed', async () => {
    const count = () => auditStore.get().filter((a) => a.action === 'exposure.verify_renew' && a.target === '203.0.113.10').length
    await call('POST', '/exposure/box-ip/verify')
    await call('POST', '/exposure/box-ip/verify')
    expect(count()).toBe(2)
  })



  it('a longer interval is respected', async () => {
    await call('PUT', '/exposure/box-ip/settings', { auto: true, interval_min: 1440 })
    later(3 * 60)
    setEgress('198.51.100.9')
    expect(await ipsOf()).not.toContain('198.51.100.9')
  })

  it('turning auto-detect on checks at once, but not when it checked in the last 5 minutes', async () => {
    await call('PUT', '/exposure/box-ip/settings', { auto: false, interval_min: 60 })
    setEgress('198.51.100.9')
    await call('PUT', '/exposure/box-ip/settings', { auto: true, interval_min: 60 }) // the last check was 40 minutes ago: runs now
    expect(await ipsOf()).toContain('198.51.100.9')
    await call('PUT', '/exposure/box-ip/settings', { auto: false, interval_min: 60 })
    setEgress('198.51.100.10')
    await call('PUT', '/exposure/box-ip/settings', { auto: true, interval_min: 60 }) // just checked: no probe spam by toggling
    expect(await ipsOf()).not.toContain('198.51.100.10')
  })




  it('refuses a result with no public address and ignores non-public ones next to public ones', async () => {
    setEgress('10.0.0.1,100.64.0.9')
    const bad = await call('POST', '/exposure/box-ip/verify')
    expect(bad.status).toBe(400)
    expect(bad.json.error.code).toBe('not_public')
    expect(bad.json.error.message).toMatch(/10\.0\.0\.1, 100\.64\.0\.9, which are private, reserved or shared carrier \(CGNAT\) addresses/)
    setEgress('10.0.0.1,198.51.100.7')
    const mixed = await call('POST', '/exposure/box-ip/verify')
    expect(mixed.status).toBe(200)
    expect(mixed.json.items.map((t: { value: string }) => t.value)).toEqual(['198.51.100.7'])
    expect(mixed.json.message).toMatch(/Ignored, not public: 10\.0\.0\.1\./)
    expect(await ipsOf()).not.toContain('10.0.0.1')
  })


  it.each([
    [{ auto: true, interval_min: 0 }, 'bad_interval'],
    [{ auto: true, interval_min: -5 }, 'bad_interval'],
    [{ auto: true, interval_min: 1441 }, 'bad_interval'],
    [{ auto: true, interval_min: 60.5 }, 'bad_interval'],
    [{ auto: true, interval_min: '60' }, 'bad_interval'],
    [{ auto: true }, 'bad_interval'],
    [{ auto: 'yes', interval_min: 60 }, 'invalid_setting'],
    [{ interval_min: 60 }, 'invalid_setting'],
  ])('settings %j are refused with %s', async (b, code) => {
    const r = await call('PUT', '/exposure/box-ip/settings', b)
    expect(r.status).toBe(400)
    expect(r.json.error.code).toBe(code)
    expect((await state()).box_ip).toMatchObject({ auto: true, interval_min: 60 })
  })

  it.each([5, 15, 60, 1440])('accepts an interval of %i minutes and audits the change', async (n) => {
    const r = await call('PUT', '/exposure/box-ip/settings', { auto: true, interval_min: n })
    expect(r.status).toBe(200)
    expect(r.json).toMatchObject({ auto: true, interval_min: n })
    expect(auditStore.get().some((a) => a.action === 'exposure.box_ip_settings' && a.detail === `auto-detect on, every ${n} minutes`)).toBe(true)
  })

  it('only an administrator changes the settings, runs Detect now or removes an IP', async () => {
    expect((await call('PUT', '/exposure/box-ip/settings', { auto: false, interval_min: 60 }, 'operator')).status).toBe(403)
    expect((await call('PUT', '/exposure/box-ip/settings', { auto: false, interval_min: 60 }, 'viewer')).status).toBe(403)
    expect((await call('POST', '/exposure/box-ip/verify', undefined, 'operator')).status).toBe(403)
    expect((await call('DELETE', '/exposure/tree/xt-6', undefined, 'operator')).status).toBe(403)
    expect((await state()).box_ip.auto).toBe(true)
  })

  it('changing the interval saves it and the first line follows', async () => {
    renderApp('/exposure?tab=settings')
    await userEvent.selectOptions(await screen.findByRole('combobox', { name: 'Check every' }), '15')
    expect(await screen.findByText('Auto-detect is on: the box checks its public IPs every 15 minutes.')).toBeInTheDocument()
    expect((await state()).box_ip.interval_min).toBe(15)
  })

  it('while Detect now runs the button is busy and a note says what the box is doing and how long it may take', async () => {
    let answer!: () => void
    const held = new Promise<void>((r) => { answer = r })
    server.use(http.post('*/api/v1/exposure/box-ip/verify', async () => { await held; return HttpResponse.json({ message: 'Done.' }) }))
    renderApp('/exposure?tab=settings')
    await userEvent.click(await screen.findByRole('button', { name: 'Detect now' }))
    expect(await screen.findByRole('button', { name: 'Detecting…' })).toHaveAttribute('aria-busy', 'true')
    expect(screen.getByText(/this can take up to 30 seconds/)).toBeInTheDocument()
    answer()
    expect(await screen.findByRole('button', { name: 'Detect now' })).not.toHaveAttribute('aria-busy')
    expect(screen.queryByText(/this can take up to 30 seconds/)).toBeNull()
  })
})

describe('exposure: the Ignored list', () => {
  const clean = async () => {
    const { setDataMode } = await import('@/mocks/db')
    const { usersStore } = await import('@/mocks/stores')
    setDataMode('clean')
    usersStore.set((Object.entries(USER) as ['admin' | 'operator' | 'viewer', string][]).map(([role, id]) => ({ id, name: role, email: `${role}@x.example`, role, password: 'x', twofa: false, created_at: new Date().toISOString(), last_login: null })))
  }
  type List = { items: { id: string; value: string; kind: string }[]; ignored: { value: string; ignored_by: string; ignored_at: string }[] }
  const list = async () => (await call('GET', '/exposure/tree')).json as List

  it('the sample shows an Ignored section with a Restore button; the list only blocks, it is never an input', async () => {
    renderApp('/exposure?tab=settings')
    const section = (await screen.findByRole('heading', { name: 'Ignored IPs' })).closest('section')!
    const table = within(section).getByRole('table', { name: 'IPs on the Ignored list' })
    expect(within(table).getByText('203.0.113.77')).toBeInTheDocument()
    expect(within(table).getByRole('button', { name: 'Restore 203.0.113.77' })).toBeEnabled()
    expect(within(section).queryByRole('textbox')).toBeNull() // an IP is never typed in, here either
    expect(within(section).getByText(/it still needs ownership proof and your confirmation/)).toBeInTheDocument()
    await expectNoA11yViolations()
  })

  // Removing an IP is done on its own page; the dialog is the same wherever it opens.

  it('automatic checks never add an ignored IP either, and a check that sees only ignored IPs says so and is not a failure', async () => {
    await clean()
    setEgress('198.51.100.8')
    const first = await list()
    const id = first.items.find((t) => t.value === '198.51.100.8')!.id
    expect((await call('DELETE', `/exposure/tree/${id}?ignore=true`)).status).toBe(204)
    vi.useFakeTimers({ toFake: ['Date'] })
    vi.setSystemTime(Date.now() + 61 * 60_000) // the next automatic check is due
    const s = (await call('GET', '/exposure/tree')).json as List & { box_ip: { last_run: { ok: boolean; message: string } } }
    expect(s.items.filter((t) => t.kind === 'ip')).toEqual([])
    expect(s.box_ip.last_run).toMatchObject({ ok: true })
    expect(s.box_ip.last_run.message).toMatch(/198\.51\.100\.8, which is on your Ignored list, so nothing was added/)
    vi.useRealTimers()
  })


  it('a viewer sees the Ignored list, but Restore is locked with a visible reason', async () => {
    renderApp('/exposure?tab=settings', { role: 'viewer' })
    expect(await screen.findByRole('button', { name: 'Restore 203.0.113.77' })).toBeDisabled()
  })
})

describe('exposure: scan-time check of an IP', () => {
  const advance = (min: number) => { if (!vi.isFakeTimers()) vi.useFakeTimers({ toFake: ['Date'] }); vi.setSystemTime(Date.now() + min * 60_000) }


  it('the commitment is asked first, without a check of the network', async () => {
    setEgress('198.51.100.50')
    await call('POST', '/exposure/box-ip/verify') // adds 198.51.100.50 as a new target, no commitment yet
    const id = (await call('GET', '/exposure/tree')).json.items.find((t: { value: string }) => t.value === '198.51.100.50').id
    setEgress('198.51.100.51')
    advance(6)
    expect((await call('POST', `/exposure/tree/${id}/scan`, undefined, 'operator')).json.error.code).toBe('commitment_required')
  })
})

describe('exposure: add target form matrix', () => {
  it('Add target asks Domain or Public IP, shows the field of the one chosen, and can be cancelled', async () => {
    renderApp('/exposure')
    await userEvent.click(await screen.findByRole('button', { name: 'Add target' }))
    const dlg = await screen.findByRole('dialog', { name: 'Add a target' })
    expect(within(dlg).getByRole('button', { name: 'Domain' })).toHaveAttribute('aria-pressed', 'true') // a domain unless the person chooses an address
    await eachOption([
      { option: 'domain', shown: ['What to add', 'Add', 'Cancel', 'For example example.com, without http:// or a path.'], hidden: ['Public IP address', 'A public IPv4 address, for example 203.0.113.10.'] },
      { option: 'ip', shown: ['What to add', 'Public IP address', 'A public IPv4 address, for example 203.0.113.10.'], hidden: ['For example example.com, without http:// or a path.'] },
    ], async (o) => { await userEvent.click(within(dlg).getByRole('button', { name: o === 'ip' ? 'Public IP' : 'Domain' })) }, dlg)
    await userEvent.click(within(dlg).getByRole('button', { name: 'Cancel' }))
    expect(screen.queryByRole('dialog')).toBeNull()
    // The box's own IP is never typed: its section has only a switch, a select and buttons.
    await userEvent.click(screen.getByRole('tab', { name: 'Settings' }))
    const section = document.getElementById('box-ip')!
    expect(within(section).queryByRole('textbox')).toBeNull()
    expect(within(section).getByRole('button', { name: 'Detect now' })).toBeInTheDocument()
  })

})

describe('exposure: QA pass fixes (IP not in use now, copy, dates, IPv6, remove dialog, rate limit)', () => {




  it.each(['2001:4860:4860::8888', '[::1]', '::ffff:203.0.113.5', '2001:DB8::1'])('7. IPv6 %s gets the same IP-specific answer as IPv4', async (v) => {
    const r = await call('POST', '/exposure/tree', { value: v })
    expect(r.status).toBe(400)
    expect(r.json.error.code).toBe('ip_not_allowed')
    expect(r.json.error.message).toMatch(/That is an IP address, not a domain/)
  })

  it('7. a domain with a colon is still a plain bad value; the dialog shows the IP message for IPv6', async () => {
    expect((await call('POST', '/exposure/tree', { value: 'acme.example:8080' })).json.error.code).toBe('bad_value')
    renderApp('/exposure')
    await userEvent.click(await screen.findByRole('button', { name: 'Add target' }))
    await userEvent.type(screen.getByRole('textbox', { name: 'Domain' }), '2001:4860:4860::8888')
    await userEvent.click(screen.getByRole('button', { name: 'Add' }))
    expect(await screen.findByText(/That is an IP address, not a domain/)).toBeInTheDocument()
  })


  it('9. with attempts left, Detect now is enabled and no wait is shown', async () => {
    renderApp('/exposure?tab=settings')
    expect(await screen.findByRole('button', { name: 'Detect now' })).toBeEnabled()
    expect(screen.queryByText(/Try again in about/)).toBeNull()
  })
})

describe('exposure: Add a domain form matrix', () => {
  it('Cancel drops the text and its error: the next opening is empty', async () => {
    renderApp('/exposure')
    const add = await screen.findByRole('button', { name: 'Add target' })
    await userEvent.click(add)
    await userEvent.type(screen.getByRole('textbox', { name: 'Domain' }), 'shop.example.com:8443')
    await userEvent.click(screen.getByRole('button', { name: 'Add' }))
    await screen.findByText(/without http:\/\/, a path/)
    await eachOption([{ option: 'Cancel, open again', shown: ['What to add'], hidden: [/without http:\/\/, a path/] }], async () => {
      await userEvent.click(screen.getByRole('button', { name: 'Cancel' }))
      await userEvent.click(within(await screen.findByRole('alertdialog')).getByRole('button', { name: 'Discard' }))
      await userEvent.click(add)
    })
    expect(screen.getByRole('textbox', { name: 'Domain' })).toHaveValue('')
  })
})

describe('exposure: optional deep scan with Greenbone (S-EXP-2, INV-25)', () => {
  afterEach(() => { for (const k of ['memory', 'swap', 'disk']) localStorage.removeItem(`vedette-mock-box-${k}`) })
  // the tests below start from an administrator's "off" (on by default has its own test)
  beforeEach(() => { greenboneChoiceStore.set({ enabled: false, changed_by: 'admin@acme.example', changed_at: '2026-11-01T00:00:00.000Z' }) })
  const section = () => screen.findByRole('region', { name: 'Optional deep scan: OpenVAS' })

  it('turned off: shows the box\'s numbers and what it needs before Enable; an administrator enables it and it starts; axe clean', async () => {
    renderApp('/exposure?tab=settings')
    const s = await section()
    expect(await within(s).findByText('Off')).toBeInTheDocument()
    expect(within(s).getByText('Needs about 30 GB of disk. Turning it on the first time takes about 15 minutes.')).toBeInTheDocument()
    expect(within(s).getByRole('button', { name: 'About What OpenVAS needs' })).toHaveAccessibleDescription('The box must have at least 6 GB of memory (under 8 GB, also 2 GB of swap) and 30 GB free.')
    expect(within(s).queryByText(/uses swap/)).toBeNull()
    expect(within(s).getByText('16.0 GB')).toBeInTheDocument()
    expect(within(s).getByText('180.0 GB')).toBeInTheDocument()
    await expectNoA11yViolations()
    await userEvent.click(within(s).getByRole('button', { name: 'Enable OpenVAS' }))
    expect(await within(s).findByText('Starting')).toBeInTheDocument()
    // a first start can take hours: the panel says so for as long as it starts or loads, with when it was turned on
    const wait = within(s).getByRole('note')
    expect(wait).toHaveTextContent('OpenVAS takes about 15 minutes to start the first time')
    expect(wait).toHaveTextContent('It downloads about 7 GB and loads tens of thousands of vulnerability tests. Please be patient: you can leave this page, and it shows Ready when it is done.')
    expect(wait).toHaveTextContent(/Turned on .+\./)
    expect(within(s).getByRole('button', { name: 'Turn off OpenVAS' })).toBeInTheDocument()
    expect(auditStore.get().some((a) => a.action === 'exposure.greenbone' && a.detail === 'enabled (memory 16.0 GB, free disk 180.0 GB)')).toBe(true)
    // The weekly feed update shows when the next one is due; T10: the tests' line shows once OpenVAS was read
    expect(within(s).queryByText('Vulnerability tests')).toBeNull()
    expect(within(s).getByText('Next feed update')).toBeInTheDocument()
  })

  it('a 7.1 GB box may enable it, with the swap note', async () => {
    localStorage.setItem('vedette-mock-box-memory', '7100000000')
    renderApp('/exposure?tab=settings')
    const s = await section()
    expect(await within(s).findByText('The first feed load uses swap on a box under 8 GB.')).toBeInTheDocument()
    expect(within(s).getByRole('button', { name: 'About Memory of this box' })).toHaveAccessibleDescription('On a 7 GB box it used about 2 GB of swap.')
    expect(within(s).queryByRole('alert')).toBeNull()
    expect(within(s).getByRole('button', { name: 'Enable OpenVAS' })).toBeEnabled()
  })

  it('under 8 GB without 2 GB of swap it is refused with both numbers; at exactly 8 GB no swap is needed and no note shows', async () => {
    localStorage.setItem('vedette-mock-box-memory', '7100000000')
    localStorage.setItem('vedette-mock-box-swap', '0')
    const { unmount } = renderApp('/exposure?tab=settings')
    let s = await section()
    expect(await within(s).findByRole('alert')).toHaveTextContent('This box has 7.1 GB of memory and 0.0 GB of swap; with less than 8.0 GB of memory OpenVAS needs at least 2.0 GB of swap for its first feed load.')
    expect(within(s).getByRole('button', { name: 'Enable OpenVAS' })).toBeDisabled()
    const r = await call('PUT', '/exposure/greenbone', { enabled: true })
    expect([r.status, r.json.error.code]).toEqual([409, 'low_memory'])
    unmount()
    localStorage.setItem('vedette-mock-box-memory', '8000000000')
    renderApp('/exposure?tab=settings')
    s = await section()
    expect(await within(s).findByText('8.0 GB')).toBeInTheDocument()
    expect(within(s).queryByText(/uses swap/)).toBeNull()
    expect(within(s).getByRole('button', { name: 'Enable OpenVAS' })).toBeEnabled()
  })

  it('the refusal shows the measured numbers: 5.9 GB of memory, then too little disk', async () => {
    localStorage.setItem('vedette-mock-box-memory', '5900000000')
    renderApp('/exposure?tab=settings')
    const s = await section()
    expect(await within(s).findByRole('alert')).toHaveTextContent('This box has 5.9 GB of memory; OpenVAS needs at least 6.0 GB.')
    expect(within(s).getByRole('button', { name: 'Enable OpenVAS' })).toBeDisabled()
    const r = await call('PUT', '/exposure/greenbone', { enabled: true })
    expect(r.status).toBe(409)
    expect(r.json.error.code).toBe('low_memory')
    localStorage.setItem('vedette-mock-box-memory', '8300000000')
    localStorage.setItem('vedette-mock-box-disk', '25300000000')
    const d = await call('PUT', '/exposure/greenbone', { enabled: true })
    expect([d.status, d.json.error.code, d.json.error.message]).toEqual([409, 'low_disk', 'This box has 25.3 GB of free disk space; OpenVAS needs at least 30.0 GB free.'])
  })

  it('loading its feed is a visible phase; only an administrator can change it', async () => {
    server.use(http.get('*/api/v1/exposure/greenbone', () => HttpResponse.json({ state: 'loading', reason: 'OpenVAS is loading its feed (first time takes about 15 minutes)', changed_by: 'admin@acme.example', changed_at: new Date().toISOString(),
      preflight: { memory_bytes: 16e9, disk_free_bytes: 120e9, ok: true, reason: null }, feed_sync: { last_at: null, ok: null, note: null, next_at: null }, feed: null, enabled: true })))
    renderApp('/exposure?tab=settings', { role: 'viewer' })
    const s = await section()
    expect(await within(s).findByText('OpenVAS is loading its feed (first time takes about 15 minutes)')).toBeInTheDocument()
    expect(within(s).getByRole('button', { name: 'Turn off OpenVAS' })).toBeDisabled()
  })

  it('on by default and waiting for a target: says when it starts; a small box says why it stays off', async () => {
    const waiting = 'OpenVAS is on by default and starts once an administrator accepts the testing terms of a target. Its first start downloads about 7 GB and loads its feed for about 15 minutes.'
    server.use(http.get('*/api/v1/exposure/greenbone', () => HttpResponse.json({ state: 'waiting', reason: waiting, changed_by: null, changed_at: null,
      preflight: { memory_bytes: 16e9, disk_free_bytes: 120e9, ok: true, reason: null }, feed_sync: { last_at: null, ok: null, note: null, next_at: null }, feed: null, enabled: true })))
    renderApp('/exposure?tab=settings')
    let s = await section()
    expect(await within(s).findByText(waiting)).toBeInTheDocument()
    expect(within(s).getByText('Not run yet')).toBeInTheDocument()
    expect(within(s).getByRole('button', { name: 'Turn off OpenVAS' })).toBeEnabled()
    cleanup()
    const small = 'OpenVAS is on by default but cannot run on this box: This box has 4.0 GB of memory; OpenVAS needs at least 6.0 GB.'
    server.use(http.get('*/api/v1/exposure/greenbone', () => HttpResponse.json({ state: 'off', reason: small, changed_by: null, changed_at: null,
      preflight: { memory_bytes: 4e9, disk_free_bytes: 120e9, ok: false, reason: 'This box has 4.0 GB of memory; OpenVAS needs at least 6.0 GB.' }, feed_sync: { last_at: null, ok: null, note: null, next_at: null }, feed: null, enabled: true })))
    renderApp('/exposure?tab=settings')
    s = await section()
    expect(await within(s).findByText(small)).toBeInTheDocument()
    cleanup()
    const starting = 'OpenVAS starts now, on by default because a target\'s testing terms are accepted: about 7 GB of images and the feed download, then about 15 minutes to load the feed.'
    server.use(http.get('*/api/v1/exposure/greenbone', () => HttpResponse.json({ state: 'starting', reason: starting, changed_by: null, changed_at: null,
      preflight: { memory_bytes: 16e9, disk_free_bytes: 120e9, ok: true, reason: null }, feed_sync: { last_at: null, ok: null, note: null, next_at: null }, feed: null, enabled: true })))
    renderApp('/exposure?tab=settings')
    s = await section()
    expect(await within(s).findByText(starting)).toBeInTheDocument() // the start nobody pressed says what it downloads
  })

  it('ready before its first weekly update: the first full feed load is done, never "not yet"', async () => {
    server.use(http.get('*/api/v1/exposure/greenbone', () => HttpResponse.json({ state: 'ready', reason: null, changed_by: 'admin@acme.example', changed_at: '2026-11-14T13:00:00Z',
      preflight: { memory_bytes: 16e9, disk_free_bytes: 120e9, ok: true, reason: null }, feed_sync: { last_at: null, ok: null, note: null, next_at: '2026-11-21T13:00:00Z' }, feed: null, enabled: true })))
    renderApp('/exposure?tab=settings')
    const s = await section()
    expect(await within(s).findByText(/^First full feed load done \(OpenVAS turned on .+\); the weekly update has not run yet$/)).toBeInTheDocument()
    expect(within(s).queryByText(/^Not yet: the first one/)).toBeNull()
  })

  it('T10: shows the date of the tests OpenVAS loaded and the next update, never "not yet" for a working feed; the version is behind ⓘ', async () => {
    server.use(http.get('*/api/v1/exposure/greenbone', () => HttpResponse.json({ state: 'ready', reason: null, changed_by: 'admin@acme.example', changed_at: '2026-11-14T12:31:49Z',
      preflight: { memory_bytes: 16e9, disk_free_bytes: 120e9, ok: true, reason: null }, feed_sync: { last_at: null, ok: null, note: null, next_at: '2026-11-21T12:31:49Z' },
      feed: { nvt_version: '202611141200', nvt_date: '2026-11-14T12:00:00.000Z', checked_at: '2026-11-16T09:00:00.000Z' }, enabled: true })))
    renderApp('/exposure?tab=settings')
    const s = await section()
    const tests = (await within(s).findByText('Vulnerability tests')).nextElementSibling as HTMLElement
    expect(tests).toHaveTextContent(/^14 Nov 2026/)
    const next = within(s).getByText('Next feed update').nextElementSibling as HTMLElement
    expect(next).toHaveTextContent(/^21 Nov 2026, \d\d:\d\d$/)
    expect(within(s).queryByText('Last feed update')).toBeNull()
    expect(s).not.toHaveTextContent(/Not yet|not run yet|Not read/)
    expect(within(tests).getByRole('button', { name: 'About Vulnerability tests' })).toHaveAccessibleDescription(/\(version 202611141200\)\..*once a week/)
  })

  it('not available on this box: says so and offers nothing', async () => {
    server.use(http.get('*/api/v1/exposure/greenbone', () => HttpResponse.json({ state: 'unavailable', reason: 'OpenVAS is not available on this box.', changed_by: null, changed_at: null,
      preflight: { memory_bytes: 16e9, disk_free_bytes: 120e9, ok: true, reason: null }, feed_sync: { last_at: null, ok: null, note: null, next_at: null }, feed: null, enabled: false })))
    renderApp('/exposure?tab=settings')
    const s = await section()
    expect(await within(s).findByText('OpenVAS is not available on this box.')).toBeInTheDocument()
    expect(within(s).queryAllByRole('button').filter((b) => !b.getAttribute('aria-label')?.startsWith('About '))).toEqual([]) // only the section's ⓘ
  })

})

describe('exposure: one page style (S-UI-1)', () => {

  it('Settings holds the public-IP auto-detect, the Ignored IPs, OpenVAS and a link to the shared scan settings', async () => {
    renderApp('/exposure?tab=settings')
    expect(await screen.findByRole('heading', { name: 'Public IP of this box' })).toBeInTheDocument()
    expect(screen.getByRole('heading', { name: 'Ignored IPs' })).toBeInTheDocument()
    expect(screen.getByRole('heading', { name: /OpenVAS/ })).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Open Scans' })).toHaveAttribute('href', '/scans')
  })

})
