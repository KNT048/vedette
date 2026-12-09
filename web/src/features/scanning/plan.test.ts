import { describe, expect, it } from 'vitest'
import { assetsStore, modulesStore, sessionStore } from '@/mocks/stores'
import { BOX_ID, inventorySettingsStore } from '@/features/inventory/mocks'
import { DeviceCheckNow, Scanning } from './contract'
import { scanningView } from './mocks'

const STEPS = ['first', 'snmp', 'sweep', 'checks', 'weekly_full', 'vuln', 'external']

function activeOn() {
  sessionStore.set({ userId: 'u-admin' })
  modulesStore.update((l) => l.map((m) => (m.id === 'sensor-active' ? { ...m, enabled: true } : m)))
  inventorySettingsStore.update((s) => ({ ...s, active: { ...s.active, enabled: true }, scope_confirmed_at: s.scope_confirmed_at ?? '2026-11-01T00:00:00.000Z' }))
}

describe('the plan the mock answers', () => {
  it('follows the contract: the next window in absolute times, steps in the Overview\'s order, a time null where the box has no estimate', () => {
    activeOn()
    const view = Scanning.parse(scanningView())
    const plan = view.plan!
    expect(Date.parse(plan.window_to_at)).toBeGreaterThan(Date.parse(plan.window_from_at))
    const keys = plan.items.map((i) => i.step)
    expect(keys.length).toBeGreaterThan(0)
    expect(keys).toEqual(STEPS.filter((s) => keys.includes(s as never)))
    const first = plan.items.find((i) => i.step === 'first')!
    expect(first.est_start_at).toBe(plan.window_from_at)
    expect(first.est_minutes).not.toBeNull()
    // the SNMP round has no figure on this box, so nothing after it can say when it starts
    const snmp = plan.items.findIndex((i) => i.step === 'snmp')
    if (snmp >= 0) {
      expect(plan.items[snmp]!.est_minutes).toBeNull()
      for (const later of plan.items.slice(snmp + 1).filter((i) => i.step !== 'vuln' && i.step !== 'external')) expect(later.est_start_at).toBeNull()
    }
    expect(plan.items.filter((i) => i.step === 'snmp').every((i) => !i.gives_way)).toBe(true)
  })

  it('has no plan without a window day', () => {
    activeOn()
    // a window of zero length is no window
    inventorySettingsStore.update((s) => ({ ...s, active: { ...s.active, from: '01:00', to: '01:00' } }))
    expect(Scanning.parse(scanningView()).plan).toBeNull()
  })
})

describe('a device\'s outlook in the history read', () => {
  const read = async (asset: string | null) => {
    const res = await fetch(`${location.origin}/api/v1/scanning/history${asset ? `?asset=${asset}` : ''}`)
    expect(res.status).toBe(200)
    return (await res.json()) as { now: unknown; next_check_at: string | null; next_full_ports_at: string | null }
  }

  it('gives a device its next checks, a fragile one none, and no outlook without a device', async () => {
    activeOn()
    const [device, fragile] = assetsStore.get().filter((a) => a.id !== BOX_ID && a.ip && a.ip !== '—')
    assetsStore.update((l) => l.map((a) => (a.id === fragile!.id ? { ...a, fragile: true } : a)))
    const ok = await read(device!.id)
    expect(ok.next_check_at).not.toBeNull()
    expect(ok.next_full_ports_at).not.toBeNull()
    if (ok.now) DeviceCheckNow.parse(ok.now)
    const none = await read(fragile!.id)
    expect(none.next_check_at).toBeNull()
    expect(none.next_full_ports_at).toBeNull()
    expect(await read(null)).toMatchObject({ now: null, next_check_at: null, next_full_ports_at: null })
  })
})
