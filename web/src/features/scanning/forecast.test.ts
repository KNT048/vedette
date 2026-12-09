import { describe, expect, it } from 'vitest'
import { RunForecast } from './contract'
import { assetsStore, modulesStore, sessionStore } from '@/mocks/stores'
import { BOX_ID, inventorySettingsStore } from '@/features/inventory/mocks'

// GET /runs/forecast in the mock: what a press would do now, read from the stores the presses read, with the sentence the press then answers.

const get = (query: string) => fetch(`${location.origin}/api/v1/runs/forecast?${query}`)
const press = (targets: string[]) => fetch(`${location.origin}/api/v1/scanning/engines/nmap-discovery/run`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ targets }) })
const forecastOf = async (query: string) => RunForecast.parse(await (await get(query)).json())
const devices = () => assetsStore.get().filter((a) => a.id !== BOX_ID && a.ip && a.ip !== '—' && !inventorySettingsStore.get().active.exclusions.includes(a.ip))

function asAdminWithDiscoveryOn() {
  sessionStore.set({ userId: 'u-admin' })
  modulesStore.update((l) => l.map((m) => (m.id === 'sensor-active' ? { ...m, enabled: true } : m)))
  inventorySettingsStore.update((s) => ({ ...s, active: { ...s.active, enabled: true }, scope_confirmed_at: s.scope_confirmed_at ?? '2026-11-01T00:00:00.000Z' }))
}

describe('GET /runs/forecast (mock)', () => {
  it('says now for a free scanner, and the same device waits for the check it has, in the words the press answers with', async () => {
    asAdminWithDiscoveryOn()
    const [a] = devices()
    expect(await forecastOf(`action=device_check&subject_id=${a!.id}`)).toMatchObject({ starts: 'now', reason: null, after_run: null, ahead: 0, wait_s: null, message: '' })
    const first = await (await press([a!.id])).json()
    const again = await forecastOf(`action=device_check&subject_id=${a!.id}`)
    expect(again).toMatchObject({ starts: 'after', reason: 'same_device', after_run: { id: first.id } })
    expect(again.message).toBe((await (await press([a!.id])).json()).progress.message ?? 'Running') // a running check has no queue line: its own, as the run page reads it
  })

  it('queues another device behind the run going, with a time, and the press then says the same sentence', async () => {
    asAdminWithDiscoveryOn()
    const [a, b] = devices()
    const first = await (await press([a!.id])).json()
    const f = await forecastOf(`action=device_check&subject_id=${b!.id}`)
    expect(f).toMatchObject({ starts: 'after', reason: 'engine_full', after_run: { id: first.id }, ahead: 0 })
    expect(f.wait_s).toBeGreaterThan(0)
    const second = await (await press([b!.id])).json()
    expect(second.queued).toBe(true)
    expect(second.progress.message).toBe(f.message)
    // the sweep now stands behind both
    const sweep = await forecastOf('action=lan_sweep')
    expect(sweep).toMatchObject({ starts: 'after', reason: 'engine_full', ahead: 1 })
  })

  it('refuses for the reasons the press refuses, with its words and its code, and the button can be disabled', async () => {
    asAdminWithDiscoveryOn()
    const confirmed = inventorySettingsStore.get().scope_confirmed_at
    inventorySettingsStore.update((s) => ({ ...s, scope_confirmed_at: null }))
    const refused = await forecastOf('action=lan_sweep')
    const pressed = await press([])
    const body = await pressed.json()
    expect(refused).toMatchObject({ starts: 'refused', reason: 'scope_not_confirmed', message: body.error.message, after_run: null, wait_s: null })
    expect(pressed.status).toBe(400)
    inventorySettingsStore.update((s) => ({ ...s, scope_confirmed_at: confirmed }))
    expect(await forecastOf('action=device_check&subject_id=a-nobody')).toMatchObject({ starts: 'refused', reason: 'unknown_device' })
  })

  it('answers the role that may press the action, and asks for a subject where the action has one', async () => {
    sessionStore.set({ userId: 'u-view' })
    expect((await get('action=lan_sweep')).status).toBe(403)
    sessionStore.set({ userId: 'u-op' })
    expect((await get('action=lan_sweep')).status).toBe(403)
    expect((await get('action=device_check&subject_id=a-1')).status).toBe(403)
    expect((await get('action=snmp_read&subject_id=a-1')).status).toBe(403)
    const missing = await get('action=vuln_check')
    expect(missing.status).toBe(400)
    expect((await missing.json()).error.code).toBe('invalid')
    expect((await get('action=nothing')).status).toBe(400)
    sessionStore.set({ userId: 'u-admin' })
    expect((await get('action=device_check')).status).toBe(400)
  })

  it('every action answers a body that follows the contract', async () => {
    asAdminWithDiscoveryOn()
    const [a] = devices()
    for (const q of [`action=device_check&subject_id=${a!.id}`, 'action=lan_sweep', 'action=snmp_read&subject_id=a-fw01', 'action=vuln_check&subject_id=a-web01']) {
      const res = await get(q)
      expect(res.status, q).toBe(200)
      RunForecast.parse(await res.json())
    }
  })
})
