// The CVE page reads the brief for any CVE the catalogue holds: affected and fixed versions, what to do, the description, the
// tagged sources, and the facts with who scored the CVE.
import { describe, expect, it } from 'vitest'
import { screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { renderApp, expectNoA11yViolations } from '@/test/render'

describe('the CVE page of a full brief', () => {
  it('CVE-2025-22225: the sentence, what to do with the fixed releases first, the evidence, the sources by tag, the facts', async () => {
    renderApp('/cve/CVE-2025-22225')
    expect(await screen.findByRole('heading', { level: 1, name: 'CVE-2025-22225' })).toBeInTheDocument()
    expect(await screen.findByTestId('cve-sentence')).toHaveTextContent(/^VMware ESXi hypervisor has a vulnerability of type “Out-of-bounds Write” \(CWE-787\)/)
    // What to do comes first and starts with the fixed build of each release train, as VMware states it
    const affected = screen.getByRole('heading', { name: 'What to do' }).closest('section')!
    expect(within(affected).getAllByRole('row').slice(1).map((r) => [...r.querySelectorAll('td')].map((c) => c.textContent))).toEqual([
      ['8.0 U3', 'from 8.0 before 8.0 U3d (build 24585383)', '8.0 U3d (build 24585383)'],
      ['8.0 U2', 'from 8.0 before 8.0 U2d (build 24585300)', '8.0 U2d (build 24585300)'],
      ['7.0 U3', 'from 7.0 before 7.0 U3s (build 24585291)', '7.0 U3s (build 24585291)'],
    ])
    expect(within(affected).queryByText(/^The version data names no fixed release/)).toBeNull()
    await userEvent.click(within(affected).getByText('All affected versions (58 rows)'))
    expect(within(affected).getByText(/^7\.0, 7\.0 beta, 7\.0 update_1,/)).toBeInTheDocument()
    const todo = affected
    expect(within(todo).getByText('No workaround is published: install the fix.')).toBeInTheDocument()
    expect(within(todo).getByText('CISA KEV asks:')).toBeInTheDocument()
    // the exploit evidence names its source and date
    const evidence = screen.getByRole('heading', { name: 'Exploit evidence' }).closest('section')!
    expect(within(evidence).getByRole('link', { name: 'CISA KEV' })).toBeInTheDocument()
    expect(within(evidence).getByText('on 4 Mar 2025')).toBeInTheDocument()
    // the sources by tag, each a short readable label, never the raw 100-character address
    const sources = screen.getByRole('heading', { name: 'Sources' }).closest('section')!
    expect(within(sources).getByText('Vendor advisory')).toBeInTheDocument()
    expect(within(sources).getByText('Government')).toBeInTheDocument()
    expect(within(sources).getByRole('link', { name: 'support.broadcom.com › 25390' })).toHaveAttribute('href', expect.stringMatching(/^https:\/\/support\.broadcom\.com\//))
    for (const a of within(sources).getAllByRole('link')) expect(a.textContent!.length).toBeLessThan(70)
    // the severity is the header's chip; the facts say who scored it
    expect(screen.getByRole('heading', { level: 1, name: 'CVE-2025-22225' }).parentElement!.querySelector('[data-band="high"]')).not.toBeNull()
    expect(screen.getByText('CVSS 3.1 by NVD')).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'CWE-787: Out-of-bounds Write' })).toHaveAttribute('href', 'https://cwe.mitre.org/data/definitions/787.html')
    // published over a year ago, no device matched: nothing explains a finding the reader did not ask about
    expect(screen.queryByText(/name-only matches are not findings/)).toBeNull()
    await expectNoA11yViolations()
  })
})
