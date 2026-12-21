// Settings → Diagnostics: the decision coverage of the last match pass, for an admin. One table: what decided the pairs, by source,
// and why the rest is undecided, by reason; the shares of the whole and the software lines by how they are identified above it.
import { describe, expect, it } from 'vitest'
import { screen, within } from '@testing-library/react'
import { http, HttpResponse } from 'msw'
import { renderApp } from '@/test/render'
import { server } from '@/test/server'
import { API } from '@/mocks/http'
import userEvent from '@testing-library/user-event'
import { coverageRows, share } from './coverage'

/** The details are folded under the summary: open one by its toggle. */
const open = async (name: string | RegExp) => userEvent.click(await screen.findByRole('button', { name }, T))

const T = { timeout: 8000 }

describe('Settings → Diagnostics', () => {
  it('lists the decided pairs by source and the undecided by reason, with the shares of the whole', async () => {
    renderApp('/settings/diagnostics')
    // the summary first: the decided share of every check, the undecided ones, the installations nothing can judge
    expect(await screen.findByText('98.2%', {}, T)).toBeInTheDocument()
    expect(screen.getByText(/^Last check .*: 12 devices, 2,140 software lines/)).toBeInTheDocument()
    await open(/^Decided and [\w ]+, by source$/)
    const table = await screen.findByRole('table', { name: 'Decision coverage of the last check' }, T)
    const rows = within(table).getAllByRole('row').slice(1)
    expect(rows[0]).toHaveTextContent(/^DecidedDistribution data41239,87040,28284%$/)
    // each cause keeps the matcher's own reasons for its pairs, so the record shapes behind it stay visible
    expect(within(table).getByRole('row', { name: /^Maybe affected Version or build needed/ })).toHaveTextContent(/^Maybe affectedVersion or build neededNo version 306 · Platform unknown 163220\.7%$/)
    expect(within(table).getByRole('row', { name: /the distribution's data has no word/ })).toHaveTextContent(/^Maybe affectedUnnamed: the distribution's data has no word310\.1%$/)
    await open('How software is identified')
    const identity = screen.getByRole('region', { name: 'How software is identified' })
    expect([...identity.querySelectorAll('dt')].map((d) => `${d.textContent} ${d.nextSibling?.textContent}`)).toEqual(['Stated by the source 1,795', 'Product catalogue 61', 'Own name 23', 'Confirmed by a person 2', 'Package metadata 4', 'Identified by AI 49', 'Part of a product family (AI) 5', 'Not identified 207'])
    // the matcher's "not affected" that no statement proves is undecided, with what is missing
    expect(within(table).getByRole('row', { name: /^Maybe affected Not affected per the matcher, not proved/ })).toHaveTextContent('Release line not stated 61 · No statement says not affected 44')
    // what the pairs cannot show: the installations nothing can judge, an exploited product's name first, and the distribution's completeness
    await open('Installations nothing can judge')
    const unjudged = await screen.findByRole('table', { name: 'Installations nothing can judge' }, T)
    expect(screen.getByText('207 of 2,207 installations have no source that can decide them.')).toBeInTheDocument()
    expect(within(unjudged).getAllByRole('row').slice(1).map((r) => r.textContent)).toEqual(['Product not known1883', 'Product known, no version140', 'Package of an unknown builder50'])
    expect(screen.getByText('Named like an exploited product (a word-match hint, never a match): GrafanaOSS (Grafana Labs Grafana) 2, PHP 8.4 - Non-thread safe (PHP Group PHP) 1.')).toBeInTheDocument()
    expect(screen.getByText('Distribution data complete')).toBeInTheDocument()
  })

  it('names the distribution pairs a pass missed, and says when a pass counted before these measures', async () => {
    server.use(http.get(`${API}/findings/coverage`, () => HttpResponse.json({ at: '2026-11-20T09:00:00.000Z', devices: 1, lines: 2, pairs: 3, outside_window: 0, outside_window_pairs: 0, older_loading: false, decided: [],
      possible: [], identity: [], no_fix: [], unjudged: null,
      distro_missed: { pairs: 4, exploited: 1, packages: [{ distro: 'debian', release: '13', package: 'openssl', pairs: 3 }, { distro: 'ubuntu', release: '26.04', package: 'curl', pairs: 1 }] } })))
    renderApp('/settings/diagnostics')
    expect(await screen.findByText("4 CVEs a distribution's data states for an installed package were never checked (1 on an exploited list): openssl (debian 13) 3, curl (ubuntu 26.04) 1.", {}, T)).toBeInTheDocument()
    const section = screen.getByRole('region', { name: 'Installations nothing can judge' })
    expect(within(section).getAllByText('Counted from the next full check.').length).toBeGreaterThan(0)
  })

  it('says the older CVEs of the devices\' software are still loading while their first fill is owed', async () => {
    const body = (loading: boolean) => ({ at: '2026-11-20T09:00:00.000Z', devices: 1, lines: 2, pairs: 3, outside_window: 0, outside_window_pairs: 0, older_loading: loading, decided: [],
      possible: [], identity: [], no_fix: [], unjudged: null, distro_missed: null })
    server.use(http.get(`${API}/findings/coverage`, () => HttpResponse.json(body(true))))
    renderApp('/settings/diagnostics')
    expect(await screen.findByText(/still loading the older CVEs of the software your devices run/, {}, T)).toBeInTheDocument()
  })

  it('says nothing of a load of older CVEs once it is done', async () => {
    server.use(http.get(`${API}/findings/coverage`, () => HttpResponse.json({ at: '2026-11-20T09:00:00.000Z', devices: 1, lines: 2, pairs: 3, outside_window: 0, outside_window_pairs: 0, older_loading: false, decided: [],
      possible: [], identity: [], no_fix: [], unjudged: null, distro_missed: null })))
    renderApp('/settings/diagnostics')
    await screen.findByText(/^Last check /, {}, T)
    expect(screen.queryByText(/still loading the older CVEs/)).not.toBeInTheDocument()
  })

  it('a cause counted before the matcher named its reasons says when they come instead of a blank cell', async () => {
    server.use(http.get(`${API}/findings/coverage`, () => HttpResponse.json({ at: '2026-11-20T09:00:00.000Z', devices: 1, lines: 2, pairs: 3, outside_window: 0, outside_window_pairs: 0, older_loading: false, decided: [],
      possible: [{ cause: 'version_needed', count: 2, details: [] }, { cause: 'other_dropped', count: 1, details: [] }], identity: [], no_fix: [], unjudged: null, distro_missed: null })))
    renderApp('/settings/diagnostics')
    await open(/^Decided and [\w ]+, by source$/)
    const table = await screen.findByRole('table', { name: 'Decision coverage of the last check' }, T)
    expect(within(table).getByRole('row', { name: /^Maybe affected Version or build needed/ })).toHaveTextContent(/Reasons come with the next full/)
    expect(within(table).getByRole('row', { name: /^Maybe affected Unnamed/ })).not.toHaveTextContent('Reasons come')
  })

  it('says so before the first pass', async () => {
    server.use(http.get(`${API}/findings/coverage`, () => HttpResponse.json({ at: null, devices: 0, lines: 0, pairs: 0, decided: [], possible: [],
      identity: [{ method: 'stated', lines: 0 }, { method: 'catalogue', lines: 0 }, { method: 'record', lines: 0 }, { method: 'none', lines: 0 }] })))
    renderApp('/settings/diagnostics')
    expect(await screen.findByText(/^No check has been counted yet\./, {}, T)).toBeInTheDocument()
  })

  it('is for an admin only', async () => {
    renderApp('/settings/diagnostics', { role: 'operator' })
    expect(await screen.findByText('Diagnostics needs a higher role', {}, T)).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: /^Decided and [\w ]+, by source$/ })).toBeNull()
  })

  it('orders decided rows before undecided ones and counts a share of nothing as 0', () => {
    const rows = coverageRows({ at: null, devices: 0, lines: 0, pairs: 3, outside_window: 0, outside_window_pairs: 0, older_loading: false, decided: [{ by: 'nvd', affected: 1, not_affected: 1 }], possible: [{ cause: 'other_dropped', count: 1, details: [] }], identity: [], no_fix: [], unjudged: null, distro_missed: null })
    expect(rows.map((r) => [r.outcome, r.name, r.pairs])).toEqual([['decided', 'nvd', 2], ['undecided', 'other_dropped', 1]])
    expect(share(1, 0)).toBe('0%')
    expect(share(1, 3)).toBe('33.3%')
  })
})
