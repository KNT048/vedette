import { http, HttpResponse } from 'msw'
import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { describe, expect, it } from 'vitest'
import { server } from '@/test/server'
import { renderApp } from '@/test/render'
import type { InternetAccess, InternetAccessSave, InternetTest } from './types'

const direct: InternetAccess = { available: true, on: false, host: '', port: 0, username: '', password_saved: false, bypass: [], ca_pem: '', ca_certs: [], changed_at: null, changed_by: null }
const saved: InternetAccess = { ...direct, on: true, host: 'proxy.example.com', port: 3128, username: 'box', password_saved: true, bypass: ['corp.example'], changed_at: '2026-12-28T08:00:00Z', changed_by: 'install.sh' }

function box(start: InternetAccess, result: Partial<InternetTest> = {}) {
  const sent: { put: InternetAccessSave[]; test: InternetAccessSave[] } = { put: [], test: [] }
  server.use(
    http.get('*/api/v1/core/internet', () => HttpResponse.json(start)),
    http.put('*/api/v1/core/internet', async ({ request }) => { const b = (await request.json()) as InternetAccessSave; sent.put.push(b); return HttpResponse.json({ ...start, ...b, password: undefined, password_saved: !!b.password || start.password_saved }) }),
    http.post('*/api/v1/core/internet/test', async ({ request }) => { sent.test.push((await request.json()) as InternetAccessSave); return HttpResponse.json({ ok: true, cause: null, opens_encrypted: null, sites: [{ host: 'www.cisa.gov', use: 'CISA KEV', ok: true, error: null }], ...result }) }),
  )
  return sent
}

describe('Settings, Internet access', () => {
  it('a proxy is entered, tested without saving, saved, and proved at once', async () => {
    const sent = box(direct)
    renderApp('/settings/internet')
    const u = userEvent.setup()
    await u.click(await screen.findByRole('button', { name: 'Through a proxy' }))
    await u.type(screen.getByLabelText('Proxy address'), 'proxy.example.com')
    await u.type(screen.getByLabelText('Port'), '3128')
    await u.click(screen.getByRole('button', { name: 'Test' }))
    expect(await screen.findByText('Every site Vedette needs answers')).toBeVisible()
    expect(sent.put).toHaveLength(0)
    expect(sent.test[0]).toMatchObject({ on: true, host: 'proxy.example.com', port: 3128 })
    await u.click(screen.getByRole('button', { name: 'Save' }))
    await waitFor(() => expect(sent.put).toHaveLength(1))
    await waitFor(() => expect(sent.test).toHaveLength(2))
  })

  it('one cause is told once, with no list of sites', async () => {
    box(saved, { ok: false, cause: { code: 'proxy_auth_refused', message: 'The proxy did not accept the user name and password.' }, sites: [] })
    renderApp('/settings/internet')
    await userEvent.click(await screen.findByRole('button', { name: 'Test' }))
    const n = (await screen.findByText('This box cannot reach the Internet')).closest('[role=status]') as HTMLElement
    expect(within(n).getByText('The proxy did not accept the user name and password.')).toBeVisible()
    expect(within(n).queryByRole('list', { name: 'Sites Vedette needs' })).toBeNull()
  })

  it('a site the proxy blocks is named, the others are not', async () => {
    box(saved, { ok: false, sites: [{ host: 'www.cisa.gov', use: 'CISA KEV', ok: true, error: null }, { host: 'gitlab.com', use: 'Exploit-DB', ok: false, error: { code: 'site_blocked', message: 'The proxy does not let this box reach gitlab.com (HTTP 403).' } }] })
    renderApp('/settings/internet')
    await userEvent.click(await screen.findByRole('button', { name: 'Test' }))
    expect(await screen.findByText('1 site does not answer')).toBeVisible()
    expect(screen.getByText('gitlab.com: Exploit-DB')).toBeInTheDocument()
    expect(screen.queryByText('www.cisa.gov: CISA KEV')).toBeNull()
  })

  it('the saved password stays when the field is empty, and the page asks for it again for another proxy', async () => {
    const sent = box(saved)
    renderApp('/settings/internet')
    const u = userEvent.setup()
    const by = await screen.findByLabelText('One per line')
    expect(screen.getByText('Saved. Leave empty to keep it.')).toBeVisible()
    await u.type(by, '\n10.0.0.0/8')
    await u.click(screen.getByRole('button', { name: 'Save' }))
    await waitFor(() => expect(sent.put).toHaveLength(1))
    expect(sent.put[0]).not.toHaveProperty('password')
    expect(sent.put[0]!.bypass).toEqual(['corp.example', '10.0.0.0/8'])
    await u.type(screen.getByLabelText('Proxy address'), '.example')
    expect(screen.getByText(/Enter it again/)).toBeVisible()
  })
})

describe('A box that is cut off', () => {
  const cutOff = (cause: string) => server.use(http.get('*/api/v1/feeds/readiness', () => HttpResponse.json({
    ready: false, ready_at: null, total: 12, settled: 0, background: [], waiting: [{ id: 'cisa-kev', name: 'CISA KEV', state: 'retry_wait', note: cause, next_at: null }],
    recent: [{ at: '2026-12-28T08:00:00Z', feed: 'CISA KEV', ok: false, text: cause }], internet: { since: '2026-12-28T08:00:00Z', cause, feeds: ['cisa-kev'] },
  })))

  it('Threat data says it once, and the proxy is set right there', async () => {
    const cause = 'Nothing on the Internet answers this box.'
    const sent = box(direct)
    cutOff(cause)
    renderApp('/settings/feeds')
    expect(await screen.findByText('This box cannot reach the Internet')).toBeVisible()
    expect(screen.getAllByText(cause)).toHaveLength(1)
    const u = userEvent.setup()
    await u.click(await screen.findByRole('button', { name: 'Set up the proxy' }))
    const d = await screen.findByRole('dialog', { name: 'Internet access' })
    await u.type(await within(d).findByLabelText('Proxy address'), '10.0.0.5')
    await u.type(within(d).getByLabelText('Port'), '3128')
    await u.click(within(d).getByRole('button', { name: 'Save' }))
    await waitFor(() => expect(sent.put[0]).toMatchObject({ on: true, host: '10.0.0.5', port: 3128 }))
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull())
  })
})
