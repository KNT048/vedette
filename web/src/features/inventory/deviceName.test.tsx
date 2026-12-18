import { beforeEach, describe, expect, it, vi } from 'vitest'
import { screen, within } from '@testing-library/react'
import { renderApp } from '@/test/render'
import { assetsStore } from '@/mocks/stores'
import type { Asset } from '@/lib/types'
import { appliedStore, ensureBox } from './mocks'

// The name and the second line of a Devices row (inventory INV-26): a factory host name that holds the device's own MAC gives way to
// the maker a source applied, the name then says "not confirmed" right after it, and a maker that is only the network card's is never
// put before a model on the second line.
vi.setConfig({ testTimeout: 30_000 })
beforeEach(() => ensureBox())

const T = { timeout: 5000 }
const at = new Date(Date.now() - 864e5).toISOString()
const seen = (value: string) => ({ value, source: 'passive' as const, confidence: 0.4, seen_at: at })
const device = (p: Partial<Asset> & { id: string; ip: string }): Asset => ({
  site: 'hq', kind: 'printer', mac: null, hostname: null, vendor: null, model: null, os: null, software: [], services: [],
  first_seen: at, last_seen: at, approved: true, fragile: true, origin: 'discovered', ...p,
})

describe('a device named by what it is', () => {
  it('a printer with a factory host name is named by the applied maker and its model, not confirmed', async () => {
    assetsStore.update((l) => [...l, device({ id: 'a-brw01', ip: '192.168.10.240', hostname: 'BRW1C1BB5A2C3D4', mac: '1c:1b:b5:a2:c3:d4',
      vendor: seen('Chongqing Fugui Electronics Co.,Ltd.'), model: seen('Brother DCP-T720DW') })])
    appliedStore.set({ 'a-brw01': { vendor: { value: 'Brother', source: 'recog', value_key: 'brother', text_kind: 'mdns', certainty: 0.9, heard_at: at } } })
    renderApp('/devices?q=source:recog', { role: 'admin' })
    const link = await screen.findByRole('link', { name: 'Brother DCP-T720DW' }, T)
    const row = link.closest('tr')!
    // the marker follows the name on one line; the name's row wraps, so the marker and chips never cut the name
    const marker = within(row).getByText('not confirmed')
    expect(link.nextElementSibling).toBe(marker)
    expect(marker).toHaveAttribute('title', 'From its mDNS announcement')
    expect(marker).toHaveClass('whitespace-nowrap')
    expect(link.parentElement).toHaveClass('flex-wrap')
    expect(row).not.toHaveTextContent(/Chongqing|BRW1C1BB5A2C3D4/)
  })

  it('in Not added, "not confirmed" follows the name and the line under it does not repeat the name', async () => {
    assetsStore.update((l) => [...l, device({ id: 'a-brw02', ip: '192.168.10.242', hostname: 'BRW1C1BB5A2C3D6', mac: '1c:1b:b5:a2:c3:d6', approved: false,
      first_seen: new Date().toISOString(), vendor: seen('Chongqing Fugui Electronics Co.,Ltd.'), model: seen('Brother DCP-T720DW') })])
    appliedStore.set({ 'a-brw02': { vendor: { value: 'Brother', source: 'recog', value_key: 'brother', text_kind: 'mdns', certainty: 0.9, heard_at: at } } })
    renderApp('/devices?tab=review', { role: 'admin' })
    const link = await screen.findByRole('link', { name: 'Brother DCP-T720DW' }, T)
    expect(link.nextElementSibling).toHaveTextContent('not confirmed')
    const item = link.closest('li') ?? link.parentElement!.parentElement!.parentElement!
    expect(item.textContent?.match(/Brother DCP-T720DW/g)).toHaveLength(1)
    expect(item).toHaveTextContent('192.168.10.242, 1c:1b:b5:a2:c3:d6, Printer. First seen')
  })

  it('a card maker is never put before the OS on the second line', async () => {
    assetsStore.update((l) => [...l, device({ id: 'a-vm01', ip: '192.168.10.243', kind: 'server', fragile: false, hostname: 'web-07', mac: '00:50:56:a2:c3:d7',
      vendor: { value: 'VMware, Inc.', source: 'nmap', confidence: 0.6, seen_at: at }, os: { value: 'Ubuntu 22.04', source: 'agent', confidence: 0.9, seen_at: at } })])
    renderApp('/devices?q=web-07', { role: 'admin' })
    const link = await screen.findByRole('link', { name: 'web-07' }, T)
    const row = link.closest('tr')!
    expect(within(row).getByText('Ubuntu 22.04')).toBeVisible()
    expect(row).not.toHaveTextContent('VMware')
  })

  it('a card maker is never put before a model on the second line', async () => {
    assetsStore.update((l) => [...l, device({ id: 'a-tv01', ip: '192.168.10.241', kind: 'media_player', fragile: false, hostname: 'living-room',
      mac: '1c:1b:b5:a2:c3:d5', vendor: seen('GIGA-BYTE TECHNOLOGY CO.,LTD.'), model: seen('AppleTV5,3') })])
    renderApp('/devices?q=living-room', { role: 'admin' })
    const link = await screen.findByRole('link', { name: 'living-room' }, T)
    const row = link.closest('tr')!
    expect(within(row).getByText('AppleTV5,3')).toBeVisible()
    expect(row).not.toHaveTextContent('GIGA-BYTE')
    expect(within(row).queryByText('not confirmed')).toBeNull()
  })
})
