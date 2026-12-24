// Settings › System log: what is wrong now first, the history below, the audit log and the technical lines as tabs; System health
// shows the same open problems.
import { describe, expect, it } from 'vitest'
import { screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { http, HttpResponse } from 'msw'
import { renderApp, expectNoA11yViolations } from '@/test/render'
import { server } from '@/test/server'
import { systemIncidents } from '@/features/notify/mocks'

const openList = () => screen.findByRole('list', { name: 'Open now' })

describe('system log', () => {
  it('opens with what is wrong now, linking to the object and the incident; what it means opens on demand', async () => {
    const user = userEvent.setup()
    renderApp('/settings/log')
    const list = await openList()
    expect(within(list).getByText('A log source went silent')).toBeInTheDocument()
    expect(within(list).getByRole('link', { name: 'Open the incident of "A log source went silent"' })).toHaveAttribute('href', '/incidents/in-sys-1')
    expect(within(list).getByRole('link', { name: 'Open what "A log source went silent" is about' })).toBeInTheDocument()
    expect(within(list).queryByRole('button', { name: /known/i })).toBeNull()
    await user.click(within(list).getByRole('button', { name: 'What "A log source went silent" means' }))
    expect(within(list).getByText('Check the device is on and still sends its logs to this box.')).toBeVisible()
    const history = await screen.findByRole('table', { name: 'History' })
    expect(within(history).getByText('The backup failed')).toBeInTheDocument()
    expect(within(history).queryByText('A log source went silent')).toBeNull()
    expect(screen.getByText(/Checks last ran/)).toBeInTheDocument()
    await expectNoA11yViolations()
  })

  it('a viewer gets the problems only: no audit log, technical lines or export', async () => {
    renderApp('/settings/log', { role: 'viewer' })
    await openList()
    expect(screen.queryByRole('tab', { name: 'Audit log' })).toBeNull()
    expect(screen.queryByRole('tab', { name: 'Technical lines' })).toBeNull()
    await screen.findByRole('table', { name: 'History' })
    expect(screen.queryByRole('button', { name: 'Export CSV' })).toBeNull()
  })

  it('an administrator reads the technical lines in their tab', async () => {
    renderApp('/settings/log?tab=lines')
    const table = await screen.findByRole('table', { name: 'Technical lines' })
    expect(await within(table).findByText('feed pull failed')).toBeInTheDocument()
    expect(within(table).getByText('context deadline exceeded')).toBeInTheDocument()
  })

  it('the old audit address opens the audit tab', async () => {
    renderApp('/settings/audit?audit.q=sign')
    expect(await screen.findByRole('tab', { name: 'Audit log', selected: true })).toBeInTheDocument()
    expect(await screen.findByLabelText('Search text')).toHaveValue('sign')
  })

  it('says nothing is wrong only once the checks have run', async () => {
    server.use(http.get('*/api/v1/core/health/problems', () => HttpResponse.json({ items: [], total: 0, open: { critical: 0, high: 0, medium: 0, low: 0 }, checked_at: null })))
    renderApp('/settings/log')
    expect(await screen.findByText('Nothing is listed until the checks have run.')).toBeInTheDocument()
    expect(screen.queryByText('Nothing is wrong.')).toBeNull()
  })

  it('System health counts the same open problems and colours the rows of each', async () => {
    renderApp('/settings/system')
    expect(await screen.findByText(/3 open problems\./)).toBeInTheDocument()
    const rows = await screen.findByRole('list', { name: 'System health' })
    for (const title of ['A log source went silent', 'An alert channel is failing', 'A security fix for Vedette is out']) {
      expect(within(rows).getByText(title).closest('[data-tone]')!.getAttribute('data-tone')).toMatch(/warn|danger/)
    }
  })

  it('each open problem of the sample has its incident, with the same words', async () => {
    renderApp('/settings/log')
    const list = await openList()
    const incidents = new Map(systemIncidents().map((i) => [`/incidents/${i.id}`, i.title]))
    const links = within(list).getAllByRole('link', { name: /^Open the incident of/ })
    expect(links).toHaveLength(incidents.size)
    for (const a of links) {
      const title = a.getAttribute('aria-label')!.match(/"(.*)"/)![1]!
      expect(incidents.get(a.getAttribute('href')!)).toContain(title)
    }
  })
})
