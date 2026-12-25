// Home's devices count ("7 of 32 devices") counts what the Devices list it links to holds: the added devices, by the one state rule.
// Devices waiting in To review are the "not added" line of Needs review, and the quiet ones in Seen briefly are in neither.
import { describe, expect, it } from 'vitest'
import { screen, within } from '@testing-library/react'
import { getResponse, http, HttpResponse } from 'msw'
import { renderApp } from '@/test/render'
import { server } from '@/test/server'
import { handlers } from '@/mocks/handlers'
import { api } from '@/lib/api'
import { sessionStore } from '@/mocks/stores'
import type { DevicesResponse } from '@/features/inventory/types'
import type { Overview } from '@/features/findings/types'

describe('Home: the devices count', () => {
  it('counts the devices of the Devices list, and its To review line the devices waiting there', async () => {
    sessionStore.set({ userId: 'u-admin' })
    const list = await api.get<DevicesResponse>('/inventory/devices') // first: the sample box exists once the inventory answered
    renderApp('/')
    const posture = await screen.findByRole('region', { name: 'Your posture' })
    const watched = Number(within(posture).getByRole('link', { name: /^of \d+ devices?$/ }).textContent!.match(/\d+/)![0])
    const added = list.items.filter((d) => d.state === 'added').length
    const review = list.items.filter((d) => d.state === 'review').length
    expect(list.items.some((d) => d.state === 'seen')).toBe(true) // the sample data has devices in Seen briefly
    expect(watched).toBe(added)
    expect(watched).toBeLessThan(list.items.length)
    expect(within(screen.getByRole('list', { name: 'Needs review' })).getByRole('link', { name: `${review} devices found, not added` })).toHaveAttribute('href', '/devices?tab=review')
  })

  it('counts the affected devices of that list, and those outside it apart: "8 of 8 devices + 1 not added", never "9 of 8"', async () => {
    const affected = { under_attack: 0, exploited: 6, public_exploit: 5, critical_edge: 0, update_recommended: 0 } // 11 devices of By device
    server.use(http.get('*/api/v1/findings/overview', async ({ request }) => {
      const o = await getResponse(handlers, request.clone()).then((r) => r!.json() as Promise<Overview>)
      return HttpResponse.json({ ...o, devices: { ...o.devices, total: 8, affected, affected_not_added: 1, affected_public: 2 } })
    }))
    renderApp('/')
    const posture = await screen.findByRole('region', { name: 'Your posture' })
    expect(posture.textContent).toContain('Devices affected8of 8 devices + 1 not added + 2 public addresses')
    expect(within(posture).getByRole('link', { name: '+ 1 not added' })).toHaveAttribute('href', '/devices?tab=review')
    expect(within(posture).getByRole('link', { name: '+ 2 public addresses' })).toHaveAttribute('href', '/exposure')
  })

  it('the sample overview never counts more affected devices of the list than the list holds', async () => {
    sessionStore.set({ userId: 'u-admin' })
    const { devices: d } = await api.get<Overview>('/findings/overview')
    const all = Object.values(d.affected).reduce((a, n) => a + n, 0)
    expect(d.affected_not_added + d.affected_public).toBeGreaterThan(0) // the sample data has findings on both
    expect(all - d.affected_not_added - d.affected_public).toBeLessThanOrEqual(d.total)
  })
})
