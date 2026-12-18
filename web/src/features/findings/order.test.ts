// The rows of the lists come in one order, the server's (rowOrder) and the page's where it puts several blocks' rows together: the
// urgency status first, then EPSS (the highest first, none last), then the newer CVE first; severity only breaks a tie.
import { describe, expect, it } from 'vitest'
import { rowOrder, type OrderedRow } from './order'

const row = (cve: string, status: OrderedRow['status'], epss: number | null, published: string | null, score: number | null = null): OrderedRow =>
  ({ cve, status, epss, published, severity: score === null ? null : { score } })

describe('rowOrder', () => {
  it('puts a tier-5 older CVE with EPSS 0.4 below a tier-3 one and above a tier-5 one with EPSS 0.01', () => {
    const exploit = row('CVE-2026-3', 'public_exploit', 0.001, '2026-09-01')
    const oldHot = row('CVE-2022-5', 'update_recommended', 0.4, '2022-03-01')
    const cold = row('CVE-2026-6', 'update_recommended', 0.01, '2026-10-01', 9.8)
    expect([cold, oldHot, exploit].sort(rowOrder).map((r) => r.cve)).toEqual(['CVE-2026-3', 'CVE-2022-5', 'CVE-2026-6'])
  })

  it('takes the newer CVE first at the same EPSS, a row with no EPSS last, and severity only as the last word', () => {
    const newer = row('CVE-2026-1', 'update_recommended', 0.01, '2026-10-01')
    const older = row('CVE-2023-1', 'update_recommended', 0.01, '2023-10-01', 9.8)
    const none = row('CVE-2026-2', 'update_recommended', null, '2026-11-01', 10)
    const tieLow = row('CVE-2026-8', 'update_recommended', null, null, 5)
    const tieHigh = row('CVE-2026-9', 'update_recommended', null, null, 7)
    expect([tieLow, none, older, tieHigh, newer].sort(rowOrder).map((r) => r.cve)).toEqual(['CVE-2026-1', 'CVE-2023-1', 'CVE-2026-2', 'CVE-2026-9', 'CVE-2026-8'])
  })
})
