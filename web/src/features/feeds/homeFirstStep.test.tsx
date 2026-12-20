// Home's headline names one step per device line. When that step is first because of a CVE it does not fix, the headline says so
// and what that CVE needs, and when the step's release is on another release line it says to check the device can run it.
import { describe, expect, it } from 'vitest'
import { screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { getResponse, http, HttpResponse } from 'msw'
import { renderApp } from '@/test/render'
import { server } from '@/test/server'
import { handlers } from '@/mocks/handlers'
import type { Fix, Overview } from '@/features/findings/types'

const fix = (version: string | null, kind: Fix['kind'] = 'update'): Fix => ({
  channel: 'public', key: `juniper|junos os|${kind}|${version ?? ''}`, kind, product: 'Juniper Junos OS', ref: null, url: null, version,
})

/** The sample box's overview, its first step (or, `at` 1, its first After that row) made a Junos release on another line whose cause
 *  is a CVE of the rest. */
function junosFirst(rest: Fix | null, lineChange: boolean, at = 0) {
  server.use(http.get('*/api/v1/findings/overview', async ({ request }) => {
    const o = await getResponse(handlers, request.clone()).then((r) => r!.json() as Promise<Overview>)
    const lead = o.first[at]!
    const [cause, ...own] = lead.block.findings
    const block = {
      ...lead.block, fix: fix('23.2R2-S7.7'), software: { ...lead.block.software!, name: 'Juniper Junos OS', version: '15.1R7.9' },
      cause: 'CVE-2020-1631', cause_rest: true, line_change: lineChange,
      findings: [{ ...cause!, cve: 'CVE-2020-1631', rest_fix: rest }, ...own.map((f) => ({ ...f, rest_fix: null }))],
    }
    return HttpResponse.json({ ...o, first: [...o.first.slice(0, at), { ...lead, block }, ...o.first.slice(at + 1)] })
  }))
}

describe('home headline when the step does not fix its cause', () => {
  it('says the cause is not fixed and what it needs, and that the release is on another line', async () => {
    junosFirst(fix('15.1R7-S7'), true)
    renderApp('/')
    const summary = await screen.findByText(/^Do this first\./)
    expect(summary.textContent).toContain('It is not known to fix CVE-2020-1631, the reason it comes first: it is fixed in 15.1R7-S7.')
    expect(summary.textContent).toContain('23.2R2-S7.7 is on another release line than 15.1R7.9: check that this device can run it.')
    expect(summary.textContent).not.toMatch(/\. [a-z]/) // every sentence starts with a capital
    expect(summary.textContent).not.toContain('is installed now') // the line notice already names the installed version
  })

  it('names a cause with no fixed release, on the same line, with the installed version', async () => {
    junosFirst(fix(null, 'unknown'), false)
    renderApp('/')
    const summary = await screen.findByText(/^Do this first\./)
    expect(summary.textContent).toContain('It is not known to fix CVE-2020-1631, the reason it comes first: no fixed release is named for it (see the vendor advisory).')
    expect(summary.textContent).toContain('Version 15.1R7.9 is installed now.')
    expect(summary.textContent).not.toContain('another release line')
  })

  it('counts what it clears of all its CVEs, with thousands separators, so it agrees with the After that rows and the report', async () => {
    junosFirst(fix(null, 'unknown'), false)
    renderApp('/')
    const summary = await screen.findByText(/^Do this first\./)
    expect(summary.textContent).toMatch(/It clears [\d,]+ of its [\d,]+ CVEs?, the worst/)
  })
})

describe('Home After that, a step that does not fix its cause', () => {
  it('the row names the CVE and what it needs, and its notes say the sentence the headline and the report say', async () => {
    junosFirst(fix(null, 'unknown'), true, 1)
    renderApp('/')
    const after = await screen.findByRole('region', { name: 'After that' })
    const row = within(within(after).getByRole('region', { name: 'The next fixes' })).getAllByRole('button', { expanded: false })[0]!
    expect(row).toHaveTextContent(/15\.1R7\.9 installed · CVE-2020-1631 · No fixed release named/)
    await userEvent.click(row)
    const notes = within(after).getByRole('group')
    expect(notes).toHaveTextContent('It is not known to fix CVE-2020-1631, the reason it comes first: no fixed release is named for it (see the vendor advisory). 23.2R2-S7.7 is on another release line than 15.1R7.9')
  })
})
