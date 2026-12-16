import { beforeEach, describe, expect, it, vi } from 'vitest'
import { screen, within } from '@testing-library/react'
import { http, HttpResponse, getResponse } from 'msw'
import { renderApp } from '@/test/render'
import { server } from '@/test/server'
import { assetsStore } from '@/mocks/stores'
import type { Asset } from '@/lib/types'
import { ensureBox, handlers } from './mocks'
import type { DeviceRow, DevicesResponse } from './types'

// S-INV-3: a device a sensor found without an address is still listed in To review (never hidden), and its row says why it has no
// address: the address it states on the wire that another device holds, one outside the local networks, or only its card seen.
vi.setConfig({ testTimeout: 30_000 })

const T = { timeout: 5000 }
const BASE = `${location.origin}/api/v1/inventory`
const ago = (h: number) => new Date(Date.now() - h * 3_600_000).toISOString()
const found = (p: Partial<Asset> & { id: string; mac: string }): Asset => ({
  site: 'hq', ip: '—', hostname: null, kind: 'router', vendor: null, model: null, os: null, software: [], services: [],
  first_seen: ago(30), last_seen: ago(0), approved: false, fragile: false, origin: 'discovered', ...p,
})
const PORT = found({ id: 'a-rb-port', mac: 'd0:ea:11:03:59:8a' })
const CARD = found({ id: 'a-rb-card', mac: 'd0:ea:11:03:59:90' })
const WAN = found({ id: 'a-rb-wan', mac: 'd0:ea:11:03:59:91' })

const WHY: Record<string, DeviceRow['no_address']> = {
  'a-rb-port': { reason: 'held', ip: '192.168.40.175', holder_id: 'a-fw01', holder_name: 'fw-edge' },
  'a-rb-card': { reason: 'none' },
  'a-rb-wan': { reason: 'not_local', ip: '203.0.113.7' },
}

beforeEach(() => {
  ensureBox()
  assetsStore.update((l) => [...l.filter((a) => !a.id.startsWith('a-rb-')), PORT, CARD, WAN])
  // the list as the box sends it: the mock's rows with the reason the server adds (inventory noAddresses)
  server.use(http.get(`${BASE}/devices`, async ({ request }) => {
    const res = await getResponse(handlers, request)
    const body = (await res!.json()) as DevicesResponse
    return HttpResponse.json({ ...body, items: body.items.map((r) => (WHY[r.id] ? { ...r, no_address: WHY[r.id] } : r)) })
  }))
})

/** The To review row of the device with this MAC. */
async function row(mac: string) {
  const list = await screen.findByRole('list', { name: /new devices? not added/ }, T)
  return (await within(list).findByText(new RegExp(mac), undefined, T)).closest('li') as HTMLElement
}

describe('To review: a device without an address says why', () => {
  it('names the address it states and the device that holds it, once, and keeps the row', async () => {
    renderApp('/devices?tab=review', { role: 'viewer' })
    const port = await row('d0:ea:11:03:59:8a')
    expect(within(port).getByTestId('no-address')).toHaveTextContent('No address: it states 192.168.40.175, which fw-edge holds.')
    expect(within(port).getAllByText(/192\.168\.40\.175/)).toHaveLength(1)
    expect(within(await row('d0:ea:11:03:59:90')).getByTestId('no-address')).toHaveTextContent('No address yet: only its network card was seen.')
    expect(within(await row('d0:ea:11:03:59:91')).getByTestId('no-address')).toHaveTextContent('No address: it states 203.0.113.7, outside the local networks.')
  })

  it('a device with an address has no reason line', async () => {
    renderApp('/devices?tab=review', { role: 'viewer' })
    await row('d0:ea:11:03:59:8a')
    const list = screen.getByRole('list', { name: /new devices? not added/ })
    expect(within(list).getAllByTestId('no-address')).toHaveLength(3)
  })
})
