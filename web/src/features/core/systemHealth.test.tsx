// Settings › System health reads the box's status for every role: the disk, the last scheduled backup and the last match pass.
import { describe, expect, it } from 'vitest'
import { screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { http, HttpResponse } from 'msw'
import { renderApp } from '@/test/render'
import { server } from '@/test/server'
import { modulesStore } from '@/mocks/stores'

const row = async (id: string) => {
  const list = await screen.findByRole('list', { name: 'System health' })
  return await within(list).findByText((_, el) => el?.getAttribute('data-health') === id) as HTMLElement
}

describe('system health rows from the box status', () => {
  it('a viewer sees the backup, matching and disk rows', async () => {
    renderApp('/settings/system', { role: 'viewer' })
    expect((await row('backup')).textContent).toMatch(/Last scheduled backup/)
    expect((await row('match')).textContent).toMatch(/Matched/)
    expect((await row('disk')).textContent).toMatch(/free of/)
  })

  it('the disk row stays when the logs module is off, and a failed backup is said', async () => {
    modulesStore.update((l) => l.map((m) => (m.id === 'logs' ? { ...m, enabled: false } : m)))
    server.use(http.get('*/api/v1/core/status', () => HttpResponse.json({
      disk: { free_bytes: 5_000_000_000, total_bytes: 100_000_000_000 },
      scheduled_backup: { last_at: new Date().toISOString(), ok: false },
      match: null,
    })))
    renderApp('/settings/system')
    expect((await row('disk')).textContent).toMatch(/free of/)
    expect((await row('backup')).textContent).toMatch(/last scheduled backup failed/)
    expect((await row('match')).textContent).toMatch(/No match pass yet/)
  })

  const status = (running: boolean) => http.get('*/api/v1/core/status', () => HttpResponse.json({
    disk: null, scheduled_backup: null, match: { last_at: new Date().toISOString(), running },
  }))

  it('an administrator rematches from the matching row; the row says Matching while it runs and still leads to diagnostics', async () => {
    let posts = 0
    server.use(status(false), http.post('*/api/v1/findings/rematch', () => { posts++; return HttpResponse.json({ running: true }) }))
    const user = userEvent.setup()
    renderApp('/settings/system')
    const r = await row('match')
    expect(r.textContent).toMatch(/Matched/)
    server.use(status(true))
    await user.click(await within(r).findByRole('button', { name: 'Rematch now' }))
    expect(posts).toBe(1)
    expect((await within(r).findAllByText('Matching…')).length).toBeGreaterThan(0)
    expect(r.querySelector('a')).not.toBeNull()
  })

  it('a pass already running disables the button', async () => {
    server.use(status(true))
    renderApp('/settings/system')
    const r = await row('match')
    await within(r).findAllByText('Matching…')
    expect(within(r).getByRole('button')).toBeDisabled()
  })

  it('a viewer sees no Rematch button', async () => {
    renderApp('/settings/system', { role: 'viewer' })
    const r = await row('match')
    expect(r.textContent).toMatch(/Matched/)
    expect(within(r).queryByRole('button')).toBeNull()
  })

  it('the card follows the pass to its end: Matched a moment ago, the button enabled, no stale error', async () => {
    let running = true
    let last = new Date(Date.now() - 2 * 3_600_000).toISOString()
    server.use(
      http.get('*/api/v1/core/status', () => HttpResponse.json({ disk: null, scheduled_backup: null, match: { last_at: last, running } })),
      http.post('*/api/v1/findings/rematch', () => HttpResponse.json({ error: { code: 'busy', message: 'Devices are being matched already.' } }, { status: 409 })),
    )
    const user = userEvent.setup()
    renderApp('/settings/system')
    const r = await row('match')
    await within(r).findAllByText('Matching…')
    expect(within(r).getByRole('button')).toBeDisabled()
    running = false // the pass ends: nobody touches the page
    last = new Date().toISOString()
    expect(await within(r).findByText(/^Matched (just now|\d+ seconds? ago)/, undefined, { timeout: 8000 })).toBeTruthy()
    expect(within(r).getByRole('button', { name: 'Rematch now' })).toBeEnabled()
    expect(r.textContent).not.toMatch(/Already matching|Could not start/)
    await user.click(within(r).getByRole('button', { name: 'Rematch now' })) // a 409 now says so, until the next pass ends
    expect(await within(r).findByText('Already matching')).toBeTruthy()
  }, 15_000)

  it('a busy answer is gone once the pass it was about has ended', async () => {
    let running = false
    const at = new Date(Date.now() - 2 * 3_600_000).toISOString()
    server.use(
      http.get('*/api/v1/core/status', () => HttpResponse.json({ disk: null, scheduled_backup: null, match: { last_at: at, running } })),
      http.post('*/api/v1/findings/rematch', () => HttpResponse.json({ error: { code: 'busy', message: 'Devices are being matched already.' } }, { status: 409 })),
    )
    const user = userEvent.setup()
    renderApp('/settings/system')
    const r = await row('match')
    await user.click(await within(r).findByRole('button', { name: 'Rematch now' }))
    expect(await within(r).findByText('Already matching')).toBeTruthy()
    running = true // the pass the person bumped into is seen running, then ends
    await user.click(within(r).getByRole('button', { name: 'Rematch now' }))
    expect((await within(r).findAllByText('Matching…', undefined, { timeout: 8000 })).length).toBeGreaterThan(0)
    running = false
    await within(r).findByText(/^Matched/, undefined, { timeout: 8000 })
    expect(within(r).queryByText('Already matching')).toBeNull()
  }, 20_000)
})
