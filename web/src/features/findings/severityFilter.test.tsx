// Home's "By severity" opens Findings narrowed to that band, and the list holds exactly the number Home shows.
import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { describe, expect, it, vi } from 'vitest'
import { renderApp } from '@/test/render'
import { api } from '@/lib/api'
import { server } from '@/test/server'
import { sessionStore } from '@/mocks/stores'
import type { DeviceCards, FixCards, Overview } from './types'
import { SEVERITY_BANDS } from './StatusFilter'

vi.setConfig({ testTimeout: 30_000 })
const T = { timeout: 5000 }

describe('findings by severity', () => {
  it('each band lists exactly what Home counts in it, by fix and by device, page by page', async () => {
    sessionStore.set({ userId: 'u-admin' })
    const home = (await api.get<Overview>('/findings/overview')).open
    const s = home.by_severity!
    let total = 0
    for (const band of SEVERITY_BANDS) {
      const want = band === 'unscored' ? s.unscored + s.none : s[band]
      for (const path of ['/findings/fixes', '/findings/devices']) {
        const all = await api.get<FixCards | DeviceCards>(`${path}?severity=${band}&limit=100`)
        expect([path, band, all.findings]).toEqual([path, band, want])
        expect(all.items.reduce((n, c) => n + c.findings, 0)).toBe(want)
        if (all.total > 1) {
          const second = await api.get<FixCards | DeviceCards>(`${path}?severity=${band}&limit=1&offset=1`)
          expect(second.items).toEqual([all.items[1]])
          expect(second.findings).toBe(want)
        }
      }
      total += want
    }
    expect(total).toBe(home.findings)
    await expect(api.get('/findings/fixes?severity=none')).rejects.toMatchObject({ status: 400, code: 'bad_filter' })
  })

  it('a press on Home opens the list of that severity, with one filter to remove and no count that would be wrong', async () => {
    const u = userEvent.setup()
    const asked: string[] = []
    server.events.on('request:start', ({ request }) => { const url = new URL(request.url); if (/findings\/(fixes|devices)$/.test(url.pathname) && url.searchParams.get('severity')) asked.push(url.search) })
    renderApp('/')
    const high = await screen.findByRole('button', { name: /^High ?\d+$/ }, T)
    await u.click(high)
    const filters = within(await screen.findByRole('search', { name: 'Filter the open findings' }, T))
    expect(filters.getByRole('button', { name: 'Severity: High, show every severity' })).toBeInTheDocument()
    await waitFor(() => expect(asked.some((x) => x.includes('severity=high'))).toBe(true))
    // every status, none of them with a number
    expect(filters.getByRole('radio', { name: 'All' })).toBeChecked()
    for (const chip of filters.getAllByRole('radio')) expect(chip.textContent).not.toMatch(/\d/)
    await u.click(filters.getByRole('button', { name: 'Severity: High, show every severity' }))
    await waitFor(() => expect(filters.queryByRole('button', { name: /show every severity/ })).toBeNull())
    expect(filters.getByRole('radio', { name: /^All \d+$/ })).toBeInTheDocument()
    server.events.removeAllListeners()
  })

  it('a severity word the lists do not have is dropped from the address', async () => {
    renderApp('/findings?tab=open&status=all&severity=urgent')
    await screen.findByRole('search', { name: 'Filter the open findings' }, T)
    expect(screen.queryByRole('button', { name: /show every severity/ })).toBeNull()
  })
})
