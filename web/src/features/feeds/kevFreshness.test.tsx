import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest'
import { screen } from '@testing-library/react'
import { http, HttpResponse } from 'msw'
import { renderApp } from '@/test/render'
import { server } from '@/test/server'
import { fmtWhen } from '@/lib/format'

// Home's "Newly exploited" board read as a list that ran once at install. A failed check says so on Home, with the age of the list
// shown (the organization's time); a fresh or never-pulled list is the top bar's watch status.
// #938 review r1: a fixed zone (Ho Chi Minh, UTC+7) and a fixed "now", so the run never straddles midnight or depends on the runner.
const ZONE = 'Asia/Ho_Chi_Minh'
const NOW = new Date('2026-11-17T05:00:00Z') // 12:00 in Ho Chi Minh
const T = { timeout: 5000 }
const SOURCES = [{ name: 'CISA KEV', url: 'https://www.cisa.gov/kev', license: 'CC0', fetched_at: '2026-11-17T03:54:00Z' }]
let zoneBefore: string | undefined

beforeAll(() => { zoneBefore = process.env.TZ; process.env.TZ = ZONE })
afterAll(() => { if (zoneBefore === undefined) delete process.env.TZ; else process.env.TZ = zoneBefore })
beforeEach(() => {
  vi.useFakeTimers({ now: NOW, toFake: ['Date'] })
  return () => vi.useRealTimers()
})

function status(kev: Record<string, unknown>, generatedAt = '2026-11-17T03:54:00Z') {
  server.use(http.get('*/api/v1/feeds/status', () => HttpResponse.json({ generated_at: generatedAt, kev_catalog_version: '2026.11.13', sources: SOURCES, inventory_on: true, kev })))
}
const latest = () => server.use(http.get('*/api/v1/feeds/hot', ({ request }) => HttpResponse.json({ window: new URL(request.url).searchParams.get('window'), rows: [], latest: { cve: 'CVE-2026-99001', date_added: '2026-11-13', display: 'Check Point Multiple Products' } })))

describe('Home: how fresh the exploited list is', () => {
  it('times are the reader\'s: the hour alone today, the date otherwise', () => {
    expect(fmtWhen('2026-11-17T03:54:00Z', NOW)).toBe('10:54') // 03:54 UTC is 10:54 in Ho Chi Minh
    expect(fmtWhen('2026-11-16T17:30:00Z', NOW)).toBe('00:30') // still today there, yesterday in UTC
    expect(fmtWhen('2026-11-13T02:05:00Z', NOW)).toBe('13 Nov 2026, 09:05')
  })

  // A fresh list says nothing on Home: the top bar's watch status says when it was checked and when the next check is (its own
  // tests), and Settings › Feeds which copy of the list answered. Home keeps the failure only.
  it('a fresh list adds no line to Home; the top bar says the threat data is fine', async () => {
    status({ state: 'loaded', error: null, interval_hours: 1, checked_at: '2026-11-17T03:54:00Z', last_success: '2026-11-17T03:54:00Z', answered_by: 'CISA', copies: copies(null, null) })
    latest()
    renderApp('/')
    expect(await screen.findByRole('button', { name: /^(Threat data up to date|\d+ alerts? not sent this week)$/ }, T)).toBeInTheDocument()
    await screen.findByRole('heading', { name: 'Newly exploited' }, T)
    expect(screen.queryByText(/Checked every hour/)).toBeNull()
    expect(screen.queryByText(/CISA's last addition/)).toBeNull()
  })

  it('a failed check says so plainly, with the age of the list shown and the way to the feed settings', async () => {
    status({ state: 'loaded', error: 'cisa.gov answered HTTP 503', interval_hours: 1, checked_at: '2026-11-17T04:54:00Z', last_success: '2026-11-13T02:05:00Z' }, '2026-11-13T02:05:00Z')
    latest()
    renderApp('/')
    const line = await screen.findByText(/^The last check of CISA's list failed: cisa\.gov answered HTTP 503\./, undefined, T)
    expect(line).toHaveTextContent('The list shown is from 13 Nov 2026, 09:05.')
    expect(line.querySelector('a')).toHaveAttribute('href', '/settings/feeds#feed-cisa-kev')
  })

  it("times are the organization's (Settings › General), not the reader's browser", async () => {
    server.use(http.get('*/api/v1/core/general', () => HttpResponse.json({ name: 'Example Co', timezone: 'America/New_York' })))
    status({ state: 'loaded', error: 'cisa.gov answered HTTP 503', interval_hours: 1, checked_at: '2026-11-17T04:54:00Z', last_success: '2026-11-17T03:54:00Z' })
    latest()
    renderApp('/')
    // 03:54 UTC is 22:54 on 16 Nov in New York, where it is already 17 Nov 00:00: not today there
    expect(await screen.findByText(/The list shown is from 16 Nov 2026, 22:54\./, undefined, T)).toBeInTheDocument()
  })

  // Both copies of the CISA list are asked every check (cisa.gov answers 403 to Vietnamese addresses)
  const copies = (cisa: string | null, mirror: string | null) => [
    { name: 'CISA', url: 'https://www.cisa.gov/kev.json', checked_at: '2026-11-17T03:54:00Z', error: cisa, catalog_version: cisa ? null : '2026.11.17' },
    { name: 'CISA GitHub mirror', url: 'https://raw.githubusercontent.com/cisagov/kev-data/develop/kev.json', checked_at: '2026-11-17T03:54:00Z', error: mirror, catalog_version: mirror ? null : '2026.11.17' },
  ]

  it('both copies failing: the failure with both reasons, and since when the list is stale', async () => {
    status({ state: 'loaded', error: 'cisa.gov refused this box (HTTP 403), and CISA\'s GitHub copy answered HTTP 502', interval_hours: 1, checked_at: '2026-11-17T04:54:00Z', last_success: '2026-11-16T21:05:00Z', answered_by: 'CISA GitHub mirror', copies: copies('cisa.gov refused this box (HTTP 403)', 'CISA\'s GitHub copy answered HTTP 502') }, '2026-11-16T21:05:00Z')
    renderApp('/')
    const line = await screen.findByText(/^The last check of CISA's list failed: cisa\.gov refused this box \(HTTP 403\), and CISA's GitHub copy answered HTTP 502\./, undefined, T)
    expect(line).toHaveTextContent('The list shown is from 04:05.')
  })

  it('never pulled: the top bar says the list is not loaded yet', async () => {
    status({ state: 'never_loaded', error: null, interval_hours: 1, checked_at: null, last_success: null }, '1970-01-01T00:00:00Z')
    renderApp('/')
    expect(await screen.findByRole('button', { name: 'Threat data not loaded yet' }, T)).toBeInTheDocument()
  })

  it('never loaded and failing: the board\'s notice says why, when it last tried and how often', async () => {
    status({ state: 'never_loaded', error: 'cisa.gov answered HTTP 403', interval_hours: 1, checked_at: '2026-11-17T04:54:00Z', last_success: null }, '1970-01-01T00:00:00Z')
    server.use(http.get('*/api/v1/feeds/hot', () => HttpResponse.json({ window: '7d', rows: [], latest: null }))) // an empty board is where the notice shows
    renderApp('/')
    expect((await screen.findAllByText(/The CISA list could not be fetched yet: cisa\.gov answered HTTP 403\. Last tried at 11:54; it is checked every hour\./, undefined, T)).length).toBeGreaterThan(0)
  })
})
