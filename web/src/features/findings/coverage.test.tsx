// Settings → Diagnostics: the decision coverage of the last match pass, for an admin. One table: what decided the pairs, by source,
// and why the rest is undecided, by reason; the shares of the whole and the software lines by how they are identified above it.
import { describe, expect, it } from 'vitest'
import { screen, within } from '@testing-library/react'
import { http, HttpResponse } from 'msw'
import { renderApp } from '@/test/render'
import { server } from '@/test/server'
import { API } from '@/mocks/http'
import { coverageRows, share } from './coverage'

const T = { timeout: 8000 }

describe('Settings → Diagnostics', () => {
  it('lists the decided pairs by source and the undecided by reason, with the shares of the whole', async () => {
    renderApp('/settings/diagnostics')
    const table = await screen.findByRole('table', { name: 'Decision coverage of the last match pass' }, T)
    const rows = within(table).getAllByRole('row').slice(1)
    expect(rows[0]).toHaveTextContent(/^DecidedDistribution data41239,87040,28284%$/)
    // each cause keeps the matcher's own reasons for its pairs, so the record shapes behind it stay visible
    expect(within(table).getByRole('row', { name: /^Undecided Version or build needed/ })).toHaveTextContent(/^UndecidedVersion or build neededNo version 306 · Platform unknown 163220\.7%$/)
    expect(within(table).getByRole('row', { name: /the distribution's data has no word/ })).toHaveTextContent(/^UndecidedUnnamed: the distribution's data has no word310\.1%$/)
    expect(screen.getByText(/^Decided 98\.2% · Undecided 1\.8% · Unnamed 0\.1%$/)).toBeInTheDocument()
    expect(screen.getByText(/^Last match pass .*: 12 devices, 2,140 software lines, 47,940 pairs\.$/)).toBeInTheDocument()
    expect(screen.getByText('Software lines by identity: stated by the source 1,795, product catalogue 61, own name 23, confirmed by a person 2, package metadata 4, identified by AI 49, part of a product family per AI 5, not identified 207.')).toBeInTheDocument()
    // the matcher's "not affected" that no statement proves is undecided, with what is missing
    expect(within(table).getByRole('row', { name: /^Undecided Not affected per the matcher, not proved/ })).toHaveTextContent('Release line not stated 61 · No statement says not affected 44')
    // what the pairs cannot show: the installations nothing can judge, an exploited product's name first, and the distribution's completeness
    const unjudged = await screen.findByRole('table', { name: 'Installations nothing can judge' }, T)
    expect(screen.getByText('207 of 2,207 installations (9.4%) have no source that can decide their CVEs.')).toBeInTheDocument()
    expect(within(unjudged).getAllByRole('row').slice(1).map((r) => r.textContent)).toEqual(['Product not known1883', 'Product known, no version140', 'Package of an unknown builder50'])
    expect(screen.getByText('Named like an exploited product (a word-match hint, never a match): GrafanaOSS (Grafana Labs Grafana) 2, PHP 8.4 - Non-thread safe (PHP Group PHP) 1.')).toBeInTheDocument()
    expect(screen.getByText('Every CVE a loaded distribution row states for an installed own-build package is a pair of the match pass.')).toBeInTheDocument()
  })

  it('names the distribution pairs a pass missed, and says when a pass counted before these measures', async () => {
    server.use(http.get(`${API}/findings/coverage`, () => HttpResponse.json({ at: '2026-11-20T09:00:00.000Z', devices: 1, lines: 2, pairs: 3, outside_window: 0, decided: [],
      possible: [], identity: [], no_fix: [], unjudged: null,
      distro_missed: { pairs: 4, exploited: 1, packages: [{ distro: 'debian', release: '13', package: 'openssl', pairs: 3 }, { distro: 'ubuntu', release: '26.04', package: 'curl', pairs: 1 }] } })))
    renderApp('/settings/diagnostics')
    expect(await screen.findByText("4 CVE pairs a distribution's data states for an installed package were never paired (1 on an exploited list): openssl (debian 13) 3, curl (ubuntu 26.04) 1.", {}, T)).toBeInTheDocument()
    const section = screen.getByRole('region', { name: 'Installations nothing can judge' })
    expect(within(section).getAllByText('Counted from the next full match pass.').length).toBeGreaterThan(0)
  })

  it('a cause counted before the matcher named its reasons says when they come instead of a blank cell', async () => {
    server.use(http.get(`${API}/findings/coverage`, () => HttpResponse.json({ at: '2026-11-20T09:00:00.000Z', devices: 1, lines: 2, pairs: 3, outside_window: 0, decided: [],
      possible: [{ cause: 'version_needed', count: 2, details: [] }, { cause: 'other_dropped', count: 1, details: [] }], identity: [], no_fix: [], unjudged: null, distro_missed: null })))
    renderApp('/settings/diagnostics')
    const table = await screen.findByRole('table', { name: 'Decision coverage of the last match pass' }, T)
    expect(within(table).getByRole('row', { name: /^Undecided Version or build needed/ })).toHaveTextContent('Reasons come with the next full match pass')
    expect(within(table).getByRole('row', { name: /^Undecided Unnamed/ })).not.toHaveTextContent('Reasons come')
  })

  it('says so before the first pass', async () => {
    server.use(http.get(`${API}/findings/coverage`, () => HttpResponse.json({ at: null, devices: 0, lines: 0, pairs: 0, decided: [], possible: [],
      identity: [{ method: 'stated', lines: 0 }, { method: 'catalogue', lines: 0 }, { method: 'record', lines: 0 }, { method: 'none', lines: 0 }] })))
    renderApp('/settings/diagnostics')
    expect(await screen.findByText(/^No match pass has been counted yet\./, {}, T)).toBeInTheDocument()
  })

  it('is for an admin only', async () => {
    renderApp('/settings/diagnostics', { role: 'operator' })
    expect(await screen.findByText('Diagnostics needs a higher role', {}, T)).toBeInTheDocument()
    expect(screen.queryByRole('table', { name: 'Decision coverage of the last match pass' })).toBeNull()
  })

  it('orders decided rows before undecided ones and counts a share of nothing as 0', () => {
    const rows = coverageRows({ at: null, devices: 0, lines: 0, pairs: 3, outside_window: 0, decided: [{ by: 'nvd', affected: 1, not_affected: 1 }], possible: [{ cause: 'other_dropped', count: 1, details: [] }], identity: [], no_fix: [], unjudged: null, distro_missed: null })
    expect(rows.map((r) => [r.outcome, r.name, r.pairs])).toEqual([['decided', 'nvd', 2], ['undecided', 'other_dropped', 1]])
    expect(share(1, 0)).toBe('0%')
    expect(share(1, 3)).toBe('33.3%')
  })
})
