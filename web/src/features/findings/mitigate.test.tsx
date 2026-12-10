// "Mitigated" (S-MIT-1): the attack path blocked while the flaw stays is an answer of its own on a Maybe affected CVE and on a software
// line whose input nobody can give, beside the Close dialog's choice. It needs the measure, has a review day, records the CVE as
// affecting the device and is never counted as closed; the lists, the finding page and Home say when a scan still reached the service
// and when the review day came.
import { describe, expect, it } from 'vitest'
import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { renderApp } from '@/test/render'
import { fmtDate } from '@/lib/format'
import { dayAfter } from './accept'
import { records, questions } from './modelMocks'

const T = { timeout: 8000 }
const section = () => screen.findByRole('region', { name: 'Maybe affected' }, T)
const in90 = () => dayAfter(new Date(), 90)

async function onNeedsYou(s: HTMLElement) {
  const chip = await within(s).findByRole('radio', { name: /^Needs you/ }, T)
  if (chip.getAttribute('aria-checked') !== 'true') await userEvent.click(chip)
  for (let i = 0; i < 4; i++) {
    const closed = within(s).queryAllByRole('button').filter((b) => b.getAttribute('aria-expanded') === 'false' && !b.hasAttribute('aria-haspopup'))
    if (!closed.length) return
    for (const b of closed) await userEvent.click(b)
  }
}

describe('Mitigated on a Maybe affected CVE (S-MIT-1)', () => {
  it('a line waiting on the system the device runs: Mitigated… records its CVE as affected and mitigated, with the measure and a review day', async () => {
    renderApp('/devices/a-bn340?tab=findings')
    const s = await section()
    await onNeedsYou(s)
    await userEvent.click(await within(s).findByRole('button', { name: /^Mark the CVEs of OpenSSH.* on BN340 mitigated$/ }, T))
    const dlg = await screen.findByRole('dialog', { name: /^Mitigated: OpenSSH.* on BN340$/ }, T)
    const openNow = records.get().filter((r) => r.asset_id === 'a-bn340' && r.software?.id === 's-bn340-ssh' && r.state === 'open').length
    expect(await within(dlg).findByText(new RegExp(`It stays affected, not closed\\. Its ${openNow} open findings? gets? the same measure\\.`), {}, T)).toBeInTheDocument()
    // the review day is set for the person: 90 days ahead, a preset away from 30 or 180
    expect(within(dlg).getByLabelText('Review on')).toHaveValue(fmtDate(in90()))
    // the line's open OpenSSH findings take the same measure: the CVE asked about and those
    const n = records.get().filter((r) => r.asset_id === 'a-bn340' && r.software?.id === 's-bn340-ssh' && r.state === 'open').length + 1
    expect(n).toBeGreaterThan(1)
    // the measure is required, and the error says what to write
    await userEvent.click(within(dlg).getByRole('button', { name: 'Mark mitigated' }))
    expect(await within(dlg).findByText('Write the measure that blocks the attack (at least 3 characters).')).toBeInTheDocument()
    expect(within(dlg).getByLabelText('What blocks the attack (required)')).toHaveFocus()
    await userEvent.type(within(dlg).getByLabelText('What blocks the attack (required)'), 'SSH turned off, managed from the console only')
    await userEvent.click(within(dlg).getByRole('button', { name: 'Mark mitigated' }))
    // what came of it, from the box's answer, then what the match did: in the dialog, or in a toast once the line left the list under it
    const said = `Marked mitigated: ${n} findings on BN340, still affected. Review on ${fmtDate(in90())}.`.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
    await waitFor(() => expect(screen.getByText(new RegExp(`^${said}`))).toBeInTheDocument(), T)
    const f = records.get().find((r) => r.asset_id === 'a-bn340' && r.cve === 'CVE-2026-123158')!
    expect(f).toMatchObject({ state: 'handled', resolution: 'mitigated', verified: 'person', note: 'SSH turned off, managed from the console only', review_at: in90(), mitigation_seen: null })
    expect(questions.get().some((q) => q.id === 'fq-bn340-platform')).toBe(false)
  })

  it('one CVE row: Mitigated… is in its answer menu, an admin\'s like Affected', async () => {
    renderApp('/devices/a-rt02?tab=findings', { role: 'operator' })
    const s = await section()
    await onNeedsYou(s)
    const menu = (await within(s).findAllByRole('button', { name: /^Mark CVE-.* on RT-BACKUP as…$/ }, T))[0]!
    await userEvent.click(menu)
    expect(await screen.findByRole('menuitem', { name: 'Mitigated…' })).toHaveAttribute('data-disabled')
    expect(screen.getByRole('menuitem', { name: 'Not affected…' })).not.toHaveAttribute('data-disabled')
  })

  it('the API refuses a missing measure and a bad review day', async () => {
    renderApp('/findings')
    const post = (b: unknown) => fetch(`${location.origin}/api/v1/findings/questions/mitigate`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(b) })
    const code = async (r: Response) => ((await r.json()) as { error: { code: string } }).error.code
    const line = { device: 'a-bn340', software: 's-bn340-ssh' }
    expect(await code(await post({ ...line, note: ' ' }))).toBe('measure_required')
    expect(await code(await post({ ...line, note: 'SSH off', review: dayAfter(new Date(), -1) }))).toBe('bad_review')
    expect(await code(await post({ device: 'a-bn340', note: 'SSH off' }))).toBe('invalid') // a whole device: one measure blocks one service
    expect(await code(await post({ device: 'a-nope', software: 's-nope', note: 'SSH off' }))).toBe('not_found')
  })
})

describe('a mitigation is checked, not closed (S-MIT-1)', () => {
  it('the Closed list says a scan still reached the service and the review day came, under the handled line', async () => {
    renderApp('/findings?tab=closed&resolution=mitigated')
    const line = await screen.findByTestId('mitigation-not-seen', {}, T)
    expect(line).toHaveTextContent(/^Mitigation not seen: after it was marked, a network scan still saw Microsoft SQL Server 2019 answering on port 1433 \(/)
    // said once: the measure is the handled line's, never repeated in the mark
    expect(line).not.toHaveTextContent('Port 1433 closed')
    expect(screen.getByText(/^1 mitigated finding: still affected, not closed$/)).toBeInTheDocument()
    expect(screen.getByTestId('mitigation-review')).toHaveTextContent(/^Review due since .*: check that the measure still holds$/)
  })

  it('Home lists the mitigations to check, apart from what is closed', async () => {
    renderApp('/')
    const item = await screen.findByTestId('home-mitigations', {}, T)
    expect(item).toHaveTextContent('1 mitigation to check')
    expect(item.closest('a') ?? item.querySelector('a')).toHaveAttribute('href', '/findings?tab=closed&resolution=mitigated')
  })

  it('the finding page: still affected, not closed; Still mitigated… renews the measure and clears both marks', async () => {
    renderApp('/findings/fv-srvacc-sql-1')
    const n = await screen.findByTestId('closed-notice', {}, T)
    expect(n).toHaveTextContent(/^Mitigated by it@acme\.example on .*: still affected, not closed\./)
    expect(await within(n).findByTestId('mitigation-not-seen', {}, T)).toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: 'Still mitigated…' }))
    const dlg = await screen.findByRole('dialog', { name: 'Check the mitigation of CVE-2024-49112' }, T)
    // it starts from the measure written before; the review day is 90 days ahead again
    expect(within(dlg).getByLabelText('What blocks the attack (required)')).toHaveValue('Port 1433 closed at the firewall until the update window')
    expect(within(dlg).getByLabelText('Review on')).toHaveValue(fmtDate(in90()))
    await userEvent.clear(within(dlg).getByLabelText('What blocks the attack (required)'))
    await userEvent.type(within(dlg).getByLabelText('What blocks the attack (required)'), 'Port 1433 blocked on the host firewall too')
    await userEvent.click(within(dlg).getByRole('button', { name: 'Still mitigated' }))
    expect(await screen.findByText(`Marked 1 finding mitigated, still affected. Review on ${fmtDate(in90())}. Vedette will tell you if port 1433 answers again.`, {}, T)).toBeInTheDocument()
    await waitFor(() => expect(records.get().find((r) => r.id === 'fv-srvacc-sql-1')).toMatchObject({ resolution: 'mitigated', review_told: false, mitigation_seen: null, review_at: in90() }), T)
    await waitFor(() => expect(screen.queryByTestId('mitigation-not-seen')).toBeNull(), T)
  })

  it('the Close dialog: Mitigated needs the measure and asks for the review day', async () => {
    renderApp('/findings/f-2')
    await userEvent.click(await screen.findByRole('button', { name: 'Close…' }))
    const dlg = await screen.findByRole('dialog', { name: /^Close CVE-/ })
    await userEvent.click(within(dlg).getByRole('radio', { name: /Mitigated/ }))
    expect(within(dlg).getByRole('group', { name: 'The attack is blocked, the flaw stays' })).toBeInTheDocument()
    expect(within(dlg).getByLabelText('Review on')).toHaveValue(fmtDate(in90()))
    await userEvent.click(within(dlg).getByRole('button', { name: 'Close finding' }))
    expect(await within(dlg).findByText('Write the measure that blocks the attack (at least 3 characters).')).toBeInTheDocument()
  })
})
