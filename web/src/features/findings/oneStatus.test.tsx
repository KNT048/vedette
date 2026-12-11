// One finding, one story: the status lines every screen draws for a finding, exact counts on tabs and pagers, and a "not affected"
// answer to a possible CVE that can be taken back.
import { describe, expect, it } from 'vitest'
import { fireEvent, render, renderHook, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import '@/lib/i18n'
import { renderApp } from '@/test/render'
import { modulesStore } from '@/mocks/stores'
import { Counter } from '@/components/common/Counter'
import { pageSizes } from '@/components/common/Pager'
import { ReopenedLine } from '@/components/common/status/ReopenedLine'
import { questions, records } from './modelMocks'
import { useFixTitle } from './parts'
import type { Fix } from './types'

const T = { timeout: 5000 }

describe('a finding reads the same in every list', () => {
  it('Open: each CVE row says the source and day of its urgency; its drawer says every reason and how Vedette knows, as the finding page does', async () => {
    const r = records.get().find((x) => x.state === 'open' && x.reasons.some((y) => y.source === 'cisa-kev'))!
    renderApp(`/findings?group=device&q=${r.cve}`)
    const table = await screen.findByRole('region', { name: 'Open findings by device' }, T)
    // devices and fixes start closed: open the device, then its fixes
    await userEvent.click(await within(table).findByRole('button', { name: /^Show or hide the findings of /, expanded: false }, T))
    for (const b of within(table).queryAllByRole('button', { expanded: false }).filter((x) => !x.hasAttribute('aria-haspopup'))) await userEvent.click(b)
    const row = await within(table).findByRole('button', { name: new RegExp(r.cve) }, T)
    expect(row).toHaveTextContent(/CISA KEV/)
    await userEvent.click(row)
    const drawer = await screen.findByRole('dialog', { name: new RegExp(`^${r.cve}`) }, T)
    expect(await within(drawer).findByTestId('why-timeline', {}, T)).toHaveTextContent(/Exploited, says CISA KEV/)
    expect(drawer).toHaveTextContent(/Confirmed|Unconfirmed/)
  })

  it('Home: the first fix says its cause\'s status and why now; each CVE of the next fixes says its evidence', async () => {
    // External exposure off: a proved issue of the sample's public addresses would lead Home (homePublic.test.tsx covers that headline)
    modulesStore.update((l) => l.map((m) => (m.id === 'exposure' ? { ...m, enabled: false } : m)))
    renderApp('/')
    const h1 = await screen.findByRole('heading', { level: 1, name: /^Today: / }, T)
    // the marker and the reason sit in the headline's lead line, above the title
    const lead = [...h1.closest('header')!.children].find((c) => c.querySelector('[data-status]'))!
    expect(lead.querySelector('[data-status]')).toHaveTextContent(/^(Active attack|Exploited|Public exploit|Critical on edge|No known exploit)$/)
    expect(lead).toHaveTextContent(/reported it|since|Seen on your network|Exploit code|Critical, no login needed|No sign of attacks yet/)
    const after = screen.getByRole('region', { name: 'After that' })
    await userEvent.click(within(within(after).getByRole('region', { name: 'The next fixes' })).getAllByRole('button', { expanded: false })[0]!)
    // a CVE row's note: the source and when it said so (its confirmation is on the finding, one click away)
    expect(within(after).getByRole('group').textContent).toMatch(/(CISA KEV|Rapid7|Microsoft|[A-Z][\w ]+), (\d{1,2} [A-Z][a-z]{2,3} \d{4}|today|yesterday|\d+ days ago)/)
  })

  it('a fix with no release names no empty slot: "Update the Linux kernel package"', () => {
    const title = renderHook(() => useFixTitle()).result.current
    const f = (kind: Fix['kind'], version: string | null = null): Fix => ({ key: 'k', kind, product: 'Linux kernel', version, ref: null, channel: 'public', url: null })
    const out = [f('distro_update'), f('update'), f('os_update'), f('feature_update'), f('distro_update', '6.8.0-90.91')].map((x) => title(x))
    expect(out).toEqual([
      'Update the Linux kernel package', 'Update Linux kernel to a fixed release', 'Install the latest Linux kernel update',
      'Upgrade Linux kernel to a later release', 'Update the Linux kernel package to 6.8.0-90.91',
    ])
    for (const s of out) expect(s).not.toMatch(/ {2}|package or later|to $/)
  })

  it('a patched mark a newer reading reopens says when only Ubuntu Pro has the fixed package', () => {
    const r = { why: 'still_detected' as const, at: '2026-11-26T08:51:00.000Z', by: null }
    const pro = render(<ReopenedLine reopened={r} proOnly />)
    expect(pro.getByTestId('reopened-line')).toHaveTextContent(/only Ubuntu Pro \(ESM\) has the fixed package/)
    pro.unmount()
    const plain = render(<ReopenedLine reopened={r} />)
    expect(plain.getByTestId('reopened-line')).not.toHaveTextContent(/Ubuntu Pro/)
    plain.unmount()
  })

  it('a fix only Ubuntu Pro or Windows ESU carries says so, with a short marker after the line', () => {
    const title = renderHook(() => useFixTitle()).result.current
    const pro: Fix = { key: 'k', kind: 'distro_update', product: 'python3-pip', version: '25.1.1+dfsg-1ubuntu2+esm3', ref: null, channel: 'ubuntu_pro', url: null }
    const esu: Fix = { key: 'k', kind: 'os_update', product: 'Windows 10 22H2', version: '10.0.19045.6575', ref: 'KB5066791', channel: 'esu', url: null }
    expect(title(pro)).toBe('Update the python3-pip package to 25.1.1+dfsg-1ubuntu2+esm3 · Needs Ubuntu Pro')
    expect(title(esu)).toBe('Install KB5066791 on Windows 10 22H2 · Needs ESU')
  })
})

describe('Exact counts and answers that can be taken back', () => {
  it('a tab says the exact count, not "99+"', () => {
    const { container } = render(<Counter count={196} label="waiting" />)
    expect(container).toHaveTextContent('196')
    expect(container).not.toHaveTextContent('99+')
  })

  it('no page size is offered that the server does not send ("200" that showed "1–100 of 196")', () => {
    expect(pageSizes(20, 100)).toEqual([20, 25, 50, 100])
    expect(pageSizes(25)).toEqual([25, 50, 100, 200])
  })

  it('"Not affected" on a possible CVE can be undone from its toast', async () => {
    renderApp('/devices/a-nas01?tab=possible')
    const section = await screen.findByRole('region', { name: 'Maybe affected' }, T)
    // the software line opens onto its CVEs; a CVE opens its drawer, which holds the answer
    for (const b of await within(section).findAllByRole('button', { expanded: false }, T)) await userEvent.click(b)
    await userEvent.click(await within(section).findByRole('button', { name: 'Open CVE-2026-118204' }, T))
    await userEvent.click(await within(await screen.findByRole('dialog', {}, T)).findByRole('button', { name: 'Mark CVE-2026-118204 on NAS-BACKUP as…' }, T))
    await userEvent.click(await screen.findByRole('menuitem', { name: 'Not affected…' }))
    const dlg = await screen.findByRole('dialog', { name: "CVE-2026-118204 doesn't affect NAS-BACKUP" }, T)
    await userEvent.type(within(dlg).getByRole('textbox'), 'not on this build')
    await userEvent.click(within(dlg).getByRole('button', { name: 'Not affected' }))
    // the toast offers Undo: one click makes it possible again
    const undo = await screen.findByRole('button', { name: 'Undo' }, T)
    await waitFor(() => expect(questions.get().find((q) => q.id === 'fq-nas01-range')?.answered).toBeTruthy())
    fireEvent.click(undo) // the toast's own button (a pointer event would start its swipe)
    await waitFor(() => expect(questions.get().find((q) => q.id === 'fq-nas01-range')?.answered).toBeFalsy(), T)
  })

  it('an answered CVE is listed under Closed; Ask again takes the answer back', async () => {
    questions.update((l) => l.map((q) => (q.id === 'fq-nas01-range' ? { ...q, answered: { by: 'admin@acme.example', at: new Date().toISOString() } } : q)))
    renderApp('/findings?tab=handled&device=a-nas01')
    await userEvent.click(await screen.findByRole('button', { name: 'Marked not affected: 1' }, T))
    expect(await screen.findByText(/^Marked not affected by admin@acme\.example on /, {}, T)).toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: /^Ask again: CVE-2026-118204/ }))
    await waitFor(() => expect(questions.get().find((q) => q.id === 'fq-nas01-range')?.answered).toBeFalsy(), T)
  })
})
