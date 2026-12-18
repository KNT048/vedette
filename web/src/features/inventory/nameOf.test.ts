import { describe, expect, it } from 'vitest'
import naming from '../../../../modules/inventory/testdata/naming.json'
import { factsOf } from '@/features/scanning/canScan'
import { displayName, factoryName, makerModel, namedByApplied, observedName, osProduct } from './nameOf'
import type { AppliedValue } from './types'

const seen = (value: string, software_id?: string) => ({ value, source: 'manual' as const, confidence: 1, seen_at: '2026-11-17T08:00:00.000Z', ...(software_id ? { software_id } : {}) })

describe('displayName: one name for a device on every page', () => {
  it('leaves out a maker or model read from a declared OS row, as the backend naming rule does', () => {
    const a = { hostname: null, ip: '192.168.1.20', origin: 'discovered' as const, vendor: seen('Fortinet'), model: seen('FortiGate', 's-1') }
    expect(displayName(a)).toBe('Fortinet')
    expect(displayName({ ...a, vendor: seen('Fortinet', 's-1') })).toBe('192.168.1.20')
    expect(displayName({ ...a, model: seen('FGT60F') })).toBe('Fortinet FGT60F')
  })
})

describe('displayName: the maker of the network card is a weak name', () => {
  const by = (value: string, source: 'nmap' | 'passive' | 'snmp', basis?: 'guess' | 'stated_web') => ({ value, source, confidence: 0.6, seen_at: '2026-11-17T08:00:00.000Z', ...(basis ? { basis } : {}) })
  const found = { hostname: null, ip: '192.0.2.10', origin: 'discovered' as const, model: null }
  it('names a device after the OS it states, else "<maker> device", as the backend naming rule does', () => {
    expect(displayName({ ...found, vendor: by('Hewlett Packard', 'nmap'), os: by('VMware ESXi 8.0 Update 3 (build 24022510)', 'nmap', 'stated_web') })).toBe('VMware ESXi')
    expect(displayName({ ...found, vendor: by('Fortinet', 'nmap') })).toBe('Fortinet device')
    expect(displayName({ ...found, vendor: by('Routerboard.com', 'nmap'), os: by('MikroTik RouterOS 7.2 - 7.5 (Linux 5.6.3)', 'nmap', 'guess') })).toBe('Routerboard.com device')
    expect(displayName({ ...found, vendor: by('Juniper Networks', 'passive'), model: by('EX4200-48T', 'passive') })).toBe('Juniper Networks EX4200-48T')
    expect(displayName({ ...found, vendor: by('Fortinet', 'snmp') })).toBe('Fortinet')
    expect(displayName({ ...found, hostname: 'fw-branch', vendor: by('Fortinet', 'nmap') })).toBe('fw-branch')
  })
  it('osProduct drops the release', () => {
    expect(osProduct('MikroTik RouterOS 7.2 - 7.5 (Linux 5.6.3)')).toBe('MikroTik RouterOS')
    expect(osProduct('JUNOS 15.1R7.9')).toBe('JUNOS')
    expect(osProduct('8.0.3')).toBe('')
  })
})

describe('displayName: never a raw key on another feature\'s screen', () => {
  it('names "<maker> device" and "<product> (no device)" while the inventory words are not loaded', async () => {
    const i18n = (await import('@/lib/i18n')).default
    const bundle = i18n.getResourceBundle('en', 'inventory') as Record<string, unknown> | undefined
    i18n.removeResourceBundle('en', 'inventory')
    try {
      const card = { value: 'Fortinet', source: 'nmap' as const, confidence: 0.6, seen_at: '2026-11-17T08:00:00.000Z' }
      expect(displayName({ hostname: null, ip: '192.0.2.251', origin: 'discovered', model: null, vendor: card })).toBe('Fortinet device')
      expect(displayName({ hostname: null, ip: '', origin: 'manual', vendor: null, model: null, product: { display: 'Microsoft Office' } })).toBe('Microsoft Office (no device)')
    } finally {
      if (bundle) i18n.addResourceBundle('en', 'inventory', bundle)
    }
  })
})

type NamingCase = { group: string; name: string; user?: string; host?: string; mac?: string; vendor?: string; vendor_source?: string; model?: string
  applied_vendor?: string; applied_model?: string; os?: string; ip?: string; want: string; applied_used?: 'vendor' | 'model' }

// The backend's DisplayName runs the same cases (modules/inventory factoryname_test.go): one rule, one name on every page.
describe('displayName: the shared naming cases of the backend', () => {
  const at = '2026-12-18T08:00:00.000Z'
  const observed = (value: string | undefined, source: string) => (value ? { value, source, confidence: 0.6, seen_at: at } : null) as Parameters<typeof displayName>[0]['vendor']
  const applied = (value: string | undefined): AppliedValue | undefined => (value ? { value, source: 'recog', value_key: value.toLowerCase(), certainty: 0.9, heard_at: at } : undefined)
  const row = (c: NamingCase) => ({
    name: c.user ?? null, hostname: c.host ?? null, mac: c.mac ?? null, ip: c.ip ?? '', origin: 'discovered' as const,
    vendor: observed(c.vendor, c.vendor_source ?? 'passive'), model: observed(c.model, 'passive'),
    os: (c.os ? { value: c.os, source: 'snmp', confidence: 0.9, seen_at: at } : null) as Parameters<typeof displayName>[0]['os'],
    applied: { vendor: applied(c.applied_vendor), model: applied(c.applied_model) },
  })
  for (const c of (naming as { cases: NamingCase[] }).cases) {
    it(`${c.group}: ${c.name}`, () => {
      expect(displayName(row(c))).toBe(c.want)
      const used = c.applied_used === 'vendor' ? c.applied_vendor : c.applied_used === 'model' ? c.applied_model : undefined
      expect(namedByApplied(row(c))?.value).toBe(used)
    })
  }
  it('factoryName and makerModel', () => {
    expect(factoryName('BRN1C1BB5A2C3D4.local', '1C-1B-B5-A2-C3-D4')).toBe(true)
    expect(factoryName('shelly1-A2C3D4', '1c:1b:b5:a2:c3:d4')).toBe(true)
    expect(factoryName('printer-2f', '1c:1b:b5:a2:c3:d4')).toBe(false)
    expect(factoryName('BRW1C1BB5A2C3D4', '')).toBe(false)
    expect(makerModel('HP', 'hp LaserJet M402')).toBe('hp LaserJet M402')
    expect(makerModel('Juniper Networks', 'EX4200-48T')).toBe('Juniper Networks EX4200-48T')
  })
})

// Outside the device pages a device is named from what the sources observed, as the backend's Names and scan titles do (INV-26):
// a Devices row carries what a source applied, and those screens leave it out.
describe('observedName: every screen but the device pages', () => {
  const at = '2026-12-18T08:00:00.000Z'
  const row = {
    id: 'a-1', is_box: false, ip: '192.0.2.50', regular_scan: 'follow' as const, scan_scope: null, ignored_at: null, fragile: true, kind: 'printer', name: null, origin: 'discovered' as const, os: null,
    hostname: 'BRW1C1BB5A2C3D4', mac: '1c:1b:b5:a2:c3:d4', vendor: { value: 'Chongqing Fugui Electronics Co.,Ltd.', source: 'passive', confidence: 0.4, seen_at: at }, model: { value: 'Brother DCP-T720DW', source: 'passive', confidence: 0.4, seen_at: at },
    applied: { vendor: { value: 'Brother', source: 'recog', value_key: 'brother', certainty: 0.9, heard_at: at } as AppliedValue },
  } as unknown as Parameters<typeof factsOf>[0]
  it('leaves the applied maker out', () => {
    expect(displayName(row)).toBe('Brother DCP-T720DW') // the device pages
    expect(observedName(row, 'Printer')).toBe('BRW1C1BB5A2C3D4')
    expect(factsOf(row).label).toBe('BRW1C1BB5A2C3D4') // the scan dialogs
  })
})
