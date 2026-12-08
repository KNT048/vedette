// Home's devices count ("7 of 32 devices") counts what the Devices list it links to holds: the added devices, by the one state rule.
// Devices waiting in To review are the "not added" line of Needs review, and the quiet ones in Seen briefly are in neither.
import { describe, expect, it } from 'vitest'
import { screen, within } from '@testing-library/react'
import { renderApp } from '@/test/render'
import { api } from '@/lib/api'
import { sessionStore } from '@/mocks/stores'
import type { DevicesResponse } from '@/features/inventory/types'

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
})
