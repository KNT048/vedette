import { describe, expect, it } from 'vitest'
import { api } from '@/lib/api'
import { assetsStore, findingsStore, sessionStore } from '@/mocks/stores'
import { matchAssetToKev } from '@/mocks/match'
import type { DeviceCards } from './types'

// A device added by hand is matched against the exploited list at once (S-INV-2). On the box that finding is a row of the one findings
// table, so the Findings lists show it as they show every other; the mock keeps the matcher's findings apart from the model's rows
// and must read both.
describe('a finding the matcher opened for a device added by hand', () => {
  it('is listed by device and by fix, as an unconfirmed finding read from what a person entered', async () => {
    sessionStore.set({ userId: 'u-admin' })
    const pc = assetsStore.get().find((a) => a.id === 'a-pc01')!
    const now = new Date().toISOString()
    assetsStore.update((l) => [...l, { ...pc, id: 'a-hand-fg', ip: '192.168.10.231', hostname: 'Office firewall', origin: 'manual', approved: true, services: [],
      software: [{ id: 's-hand-fg', display: 'FortiGate', vendor: 'Fortinet', product: 'FortiOS', version: '7.2.5', kev: ['fortinet|multiple products'], source: 'manual', confidence: 1, set_at: now }] }])
    expect(matchAssetToKev('a-hand-fg')).toBeGreaterThan(0)
    const stored = findingsStore.get().find((f) => f.asset_id === 'a-hand-fg')!

    const devices = await api.get<DeviceCards>('/findings/devices')
    const card = devices.items.find((d) => d.device.id === 'a-hand-fg')
    expect(card, 'the device is listed with its finding').toBeDefined()
    const row = card!.blocks.flatMap((b) => b.findings).find((f) => f.cve === stored.cve)
    expect(row, 'the CVE is in the device\'s blocks').toBeDefined()
    expect(row!.verified).toBe('no')
    // the finding page opens it by the id the list gives, as a finding of that CVE on that device that only the product matches
    const page = await api.get<{ id: string; cve: string; basis: string }>(`/findings/${row!.id}`)
    expect(page).toMatchObject({ id: row!.id, cve: stored.cve, basis: 'product' })
  })

  it('does not list the sample\'s own findings twice', async () => {
    sessionStore.set({ userId: 'u-admin' })
    const devices = await api.get<DeviceCards>('/findings/devices')
    const nas = devices.items.find((d) => d.device.id === 'a-nas02')!
    expect(nas.blocks.flatMap((b) => b.findings).filter((f) => f.cve === 'CVE-2022-27593')).toHaveLength(1)
  })
})
