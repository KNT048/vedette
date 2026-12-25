// Settings › System health reads the box's status for every role: the disk, the last scheduled backup and the last match pass.
import { describe, expect, it } from 'vitest'
import { screen, waitFor, within } from '@testing-library/react'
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
    disk: null, scheduled_backup: null, match: { last_at: new Date().toISOString(), running, queued: false },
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

  it('while a pass runs, Rematch queues one request: the row says so until that pass ends', async () => {
    let queued = false
    let posts = 0
    server.use(
      http.get('*/api/v1/core/status', () => HttpResponse.json({ disk: null, scheduled_backup: null, match: { last_at: new Date().toISOString(), running: true, queued } })),
      http.post('*/api/v1/findings/rematch', () => { posts++; queued = true; return HttpResponse.json({ running: true, queued: true, estimate_seconds: 150 }) }),
    )
    const user = userEvent.setup()
    renderApp('/settings/system')
    const r = await row('match')
    await within(r).findAllByText('Matching…')
    expect(within(r).getByRole('button', { name: 'Rematch now' })).toBeEnabled()
    await user.click(within(r).getByRole('button', { name: 'Rematch now' }))
    expect(await within(r).findByText('Rematch queued: runs right after this pass (about 3 min)')).toBeTruthy()
    expect(within(r).getByRole('button', { name: 'Rematch now' })).toBeDisabled()
    expect(posts).toBe(1)
    queued = false // the pass ended and the queued one started
    await waitFor(() => expect(within(r).queryByText(/Rematch queued/)).toBeNull(), { timeout: 8000 })
    expect(within(r).getAllByText('Matching…').length).toBeGreaterThan(0)
    expect(within(r).getByRole('button', { name: 'Rematch now' })).toBeEnabled()
  }, 15_000)

  it('Rematch during the first data load says it runs once the data has loaded', async () => {
    let posts = 0
    server.use(status(false), http.post('*/api/v1/findings/rematch', () => { posts++; return HttpResponse.json({ running: false, queued: false, estimate_seconds: 0, waiting_data: true }) }))
    const user = userEvent.setup()
    renderApp('/settings/system')
    const r = await row('match')
    await user.click(await within(r).findByRole('button', { name: 'Rematch now' }))
    expect(await within(r).findByText('Rematch queued: runs once the vulnerability data has loaded')).toBeTruthy()
    expect(posts).toBe(1)
  })

  it('a request queued by someone else is said too', async () => {
    server.use(http.get('*/api/v1/core/status', () => HttpResponse.json({ disk: null, scheduled_backup: null, match: { last_at: new Date().toISOString(), running: true, queued: true } })))
    renderApp('/settings/system')
    const r = await row('match')
    expect(await within(r).findByText('Rematch queued: runs right after this pass')).toBeTruthy()
    expect(within(r).getByRole('button', { name: 'Rematch now' })).toBeDisabled()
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
      http.get('*/api/v1/core/status', () => HttpResponse.json({ disk: null, scheduled_backup: null, match: { last_at: last, running, queued: false } })),
      http.post('*/api/v1/findings/rematch', () => HttpResponse.json({ error: { code: 'not_started', message: 'Matching cannot start now.' } }, { status: 409 })),
    )
    const user = userEvent.setup()
    renderApp('/settings/system')
    const r = await row('match')
    await within(r).findAllByText('Matching…')
    running = false // the pass ends: nobody touches the page
    last = new Date().toISOString()
    expect(await within(r).findByText(/^Matched (just now|\d+ seconds? ago)/, undefined, { timeout: 8000 })).toBeTruthy()
    expect(within(r).getByRole('button', { name: 'Rematch now' })).toBeEnabled()
    expect(r.textContent).not.toMatch(/Rematch queued|cannot start|Could not start/)
    await user.click(within(r).getByRole('button', { name: 'Rematch now' })) // a 409 now says so, until the next pass ends
    expect(await within(r).findByText('Matching cannot start now')).toBeTruthy()
  }, 15_000)

  it('a refusal is gone once a pass has ended', async () => {
    let running = false
    const at = new Date(Date.now() - 2 * 3_600_000).toISOString()
    server.use(
      http.get('*/api/v1/core/status', () => HttpResponse.json({ disk: null, scheduled_backup: null, match: { last_at: at, running, queued: false } })),
      http.post('*/api/v1/findings/rematch', () => HttpResponse.json({ error: { code: 'not_started', message: 'Matching cannot start now.' } }, { status: 409 })),
    )
    const user = userEvent.setup()
    renderApp('/settings/system')
    const r = await row('match')
    await user.click(await within(r).findByRole('button', { name: 'Rematch now' }))
    expect(await within(r).findByText('Matching cannot start now')).toBeTruthy()
    running = true // a pass is seen running, then ends
    await user.click(within(r).getByRole('button', { name: 'Rematch now' }))
    expect((await within(r).findAllByText('Matching…', undefined, { timeout: 8000 })).length).toBeGreaterThan(0)
    running = false
    await within(r).findByText(/^Matched/, undefined, { timeout: 8000 })
    expect(within(r).queryByText('Matching cannot start now')).toBeNull()
  }, 20_000)

  it('a low problem of the log does not take the place of a row\'s own worse warning', async () => {
    server.use(
      http.get('*/api/v1/core/status', () => HttpResponse.json({ disk: null, scheduled_backup: { last_at: new Date().toISOString(), ok: false }, match: null })),
      http.get('*/api/v1/core/health/problems', () => HttpResponse.json({
        items: [{ id: 'he_1', code: 'backup.late', area: 'backup', level: 'low', title: 'A backup is late', meaning: '', action: '', object: 'Scheduled backup', detail: '', link: '', devices: [], since: new Date().toISOString(), ended_at: null, end_reason: null, alert: true, incident_id: null, sent: null }],
        total: 1, open: { critical: 0, high: 0, medium: 0, low: 1 }, checked_at: new Date().toISOString(),
      })),
    )
    renderApp('/settings/system')
    expect(await screen.findByText('A backup is late')).toBeTruthy()
    expect((await row('backup')).textContent).toMatch(/last scheduled backup failed/)
  })
})
