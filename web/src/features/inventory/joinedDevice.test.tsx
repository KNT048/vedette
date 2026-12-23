import { beforeEach, describe, expect, it, vi } from 'vitest'
import { fireEvent, screen, waitFor } from '@testing-library/react'
import { http, HttpResponse } from 'msw'
import { mainNavLink, renderApp } from '@/test/render'
import { server } from '@/test/server'
import { assetsStore } from '@/mocks/stores'
import { devicePoll } from './api'
import { ensureBox, movedStore } from './mocks'

// Inventory INV-76: the id of a device joined into another one leads to the device it is now.
vi.setConfig({ testTimeout: 30_000 })
beforeEach(() => ensureBox())
const T = { timeout: 8000 }
const JOINED = 'This is the same device as the one you opened: its records were joined.'

describe('a link to a device that was joined into another one', () => {
  it('opens the device it is now, on the same tab, and says why', async () => {
    movedStore.set({ 'a-old': 'a-nas02' })
    renderApp('/devices/a-old?tab=checks')
    expect(await screen.findByText(JOINED, undefined, T)).toBeInTheDocument()
    expect(await screen.findByRole('tab', { name: /Sources and checks/, selected: true }, T)).toBeInTheDocument()
    expect(screen.queryByText('This device does not exist')).toBeNull()
  })

  it('an open page follows its device when the box joins it', async () => {
    const poll = devicePoll.ms
    devicePoll.ms = 200
    try {
      renderApp('/devices/a-pc02')
      await screen.findByRole('heading', { level: 1 }, T)
      movedStore.set({ 'a-pc02': 'a-nas02' })
      assetsStore.update((l) => l.filter((a) => a.id !== 'a-pc02'))
      expect(await screen.findByText(JOINED, undefined, T)).toBeInTheDocument()
      const nas = assetsStore.get().find((a) => a.id === 'a-nas02')!
      await waitFor(() => expect(screen.getByRole('heading', { level: 1 })).toHaveTextContent(nas.hostname!), T)
    } finally {
      devicePoll.ms = poll
    }
  })

  it('a device that is one again after a split opens itself, not where it went before', async () => {
    const poll = devicePoll.ms
    devicePoll.ms = 200
    try {
      renderApp('/devices/a-pc02')
      await screen.findByRole('heading', { level: 1 }, T)
      const pc = assetsStore.get().find((a) => a.id === 'a-pc02')!
      const nas = assetsStore.get().find((a) => a.id === 'a-nas02')!
      movedStore.set({ 'a-pc02': 'a-nas02' })
      assetsStore.update((l) => l.filter((a) => a.id !== 'a-pc02'))
      await waitFor(() => expect(screen.getByRole('heading', { level: 1 })).toHaveTextContent(nas.hostname!), T)
      movedStore.set({})
      assetsStore.update((l) => [...l, pc])
      fireEvent.click(await mainNavLink('Devices'))
      const row = await waitFor(() => { const l = document.querySelector<HTMLElement>('a[href^="/devices/a-pc02"]'); expect(l).not.toBeNull(); return l! }, T)
      fireEvent.click(row)
      await waitFor(() => expect(screen.getByRole('heading', { level: 1 })).toHaveTextContent(pc.hostname!), T)
      await new Promise((r) => setTimeout(r, 600)) // two polls: the page stays
      expect(screen.getByRole('heading', { level: 1 })).toHaveTextContent(pc.hostname!)
    } finally {
      devicePoll.ms = poll
    }
  })

  it('a device that is only gone still says so', async () => {
    server.use(http.get('*/api/v1/inventory/devices/a-gone', () => HttpResponse.json({ error: { code: 'not_found', message: 'No such device.' } }, { status: 404 })))
    renderApp('/devices/a-gone')
    expect(await screen.findByText('This device does not exist', undefined, T)).toBeInTheDocument()
    expect(screen.queryByText(JOINED)).toBeNull()
  })
})
