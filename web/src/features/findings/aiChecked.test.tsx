// A finding or an answer a person confirmed from an AI proposal says "AI checked", with the AI's check (its pages and model) behind
// the info icon; a finding the AI's reading of the vendor's statement opened says "AI read <host>" and has its Reject.
import { describe, expect, it } from 'vitest'
import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { renderApp } from '@/test/render'
import { rowOf, suggestions } from './reviewKit'
import { checkKeyOf } from '@/mocks/seed/findings'
import { questions, records } from './modelMocks'
import { checks, openByReading } from './possibleMocks'
import type { PossibleCheck } from './types'

const T = { timeout: 8000 }

describe('AI checked', () => {
  it('a finding confirmed from an AI proposal says so on its page, with the pages and the model', async () => {
    renderApp('/devices/a-srvacc?tab=possible')
    const section = await screen.findByRole('region', { name: 'Maybe affected' }, T)
    await userEvent.click(await within(section).findByRole('radio', { name: /^AI answers/ }, T))
    for (const b of await within(section).findAllByRole('button', { expanded: false }, T)) if (!b.hasAttribute('aria-haspopup')) await userEvent.click(b) // the software line opens onto its CVEs
    await userEvent.click(await within(section).findByRole('button', { name: 'Accept: CVE-2026-245501 affects SRV-ACCOUNTS' }, T))
    const dlg = await screen.findByRole('dialog', {}, T)
    await userEvent.click(within(dlg).getByRole('button', { name: 'Accept 1' }))
    await userEvent.click(await within(dlg).findByRole('button', { name: 'Done' }, T))
    const id = await waitFor(() => { const r = records.get().find((x) => x.cve === 'CVE-2026-245501'); if (!r) throw new Error('no finding'); return r.id }, T)
    renderApp(`/findings/${id}?tab=evidence`)
    const badge = await screen.findByTestId('ai-checked', {}, T)
    expect(badge).toHaveTextContent('Checked with AI')
    await userEvent.click(within(badge).getByRole('button', { name: /How your AI checked it/ }))
    expect((await screen.findAllByText(/Model: qwen3:8b/, {}, T)).length).toBeGreaterThan(0)
    expect(screen.getAllByRole('link', { name: /MikroTik security advisory/ }).length).toBeGreaterThan(0)
  })

  it('an answer confirmed from an AI proposal is marked in the Answered list; a person\'s own answer is not', async () => {
    renderApp('/findings?tab=review&show=confirm')
    const s = await suggestions()
    await waitFor(() => expect(rowOf(s, 'CVE-2026-240102')).toBeDefined(), T)
    await userEvent.click(within(rowOf(s, 'CVE-2026-240102')!).getByRole('button', { name: "Accept: CVE-2026-240102 doesn't affect RT-BACKUP" }))
    const dlg = await screen.findByRole('dialog', {}, T)
    await userEvent.click(within(dlg).getByRole('button', { name: 'Accept 1' }))
    // the dialog stays on what the confirmation did, with Done
    expect(await within(dlg).findByTestId('dialog-result', {}, T)).toHaveTextContent(/^Accepted 1 suggestion\. It's under Closed\./)
    await userEvent.click(within(dlg).getByRole('button', { name: 'Done' }))
    await waitFor(() => expect(rowOf(s, 'CVE-2026-240102')).toBeUndefined(), T)
    renderApp('/findings?tab=handled&device=a-rt02')
    await userEvent.click(await screen.findByRole('button', { name: 'Marked not affected: 1' }, T))
    const item = (await screen.findByRole('button', { name: /^Ask again: CVE-2026-240102/ }, T)).closest('li')!
    expect(within(item).getByTestId('ai-checked')).toHaveTextContent('Checked with AI')
  })
})

describe('Read by AI', () => {
  it('a finding the AI\'s reading of the vendor\'s statement opened says where it was read, and a person rejects it in one click', async () => {
    const q = questions.get().find((x) => x.cve === 'CVE-2026-240103')!
    const key = checkKeyOf(q, q.cve!)
    const check: PossibleCheck = {
      key, decided_by: 'ai', verdict: 'affected', confidence: 'confident', reason: 'The vendor states the fix of the 7 line.', quote: 'All RouterOS 7 releases before 7.15.3 are affected.',
      sources: [{ url: 'https://mikrotik.example.com/security/advisories/routeros-2026-07', status: 'ok', cited: true }], model: 'qwen3:8b', checked_by: 'system',
      checked_at: new Date().toISOString(), rejected: false,
      reading: { status: 'fixed', line: '7.14', stated_line: '7', introduced: null, fixed_in: '7.15.3', last_affected: null, host: 'mikrotik.example.com', vendor_page: true, quote_found: true, research: null },
    }
    checks.update((m) => ({ ...m, [key]: check }))
    openByReading(key, check)
    const id = records.get().find((r) => r.cve === 'CVE-2026-240103' && r.state === 'open')!.id
    renderApp(`/findings/${id}?tab=evidence`)
    const badge = await screen.findByTestId('ai-read', {}, T)
    expect(badge).toHaveTextContent('AI read mikrotik.example.com')
    // the evidence names the vendor's page the AI read, not NVD's data
    const source = await screen.findByTestId('ai-read-source', {}, T)
    expect(source).toHaveTextContent('The vendor\'s page your AI read')
    expect(within(source).getByRole('link', { name: /mikrotik\.example\.com/ })).toHaveAttribute('href', 'https://mikrotik.example.com/security/advisories/routeros-2026-07')
    expect(screen.queryByText(/NVD vulnerability data/)).toBeNull()
    // the Summary's fix line names the release the quote states as the fix, its source the vendor's page with the sentence
    await userEvent.click(screen.getByRole('tab', { name: 'Summary' }))
    const fix = await screen.findByTestId('stored-fix', {}, T)
    expect(fix).toHaveTextContent(/^Fixed in 7\.15\.3: update .* to 7\.15\.3 or later\./)
    const cited = within(fix).getByTestId('ai-read-fix-source')
    expect(cited).toHaveTextContent('Source: the vendor\'s page your AI read, mikrotik.example.com: “All RouterOS 7 releases before 7.15.3 are affected.”')
    expect(within(cited).getByRole('link', { name: /mikrotik\.example\.com/ })).toHaveAttribute('href', 'https://mikrotik.example.com/security/advisories/routeros-2026-07')
    await userEvent.click(screen.getByRole('tab', { name: 'Fix' }))
    expect(await screen.findByText('The vendor\'s fix, as your AI read it')).toBeInTheDocument()
    expect(screen.queryByText('No Vedette-reviewed recommendation yet')).toBeNull()
    await userEvent.click(screen.getByRole('tab', { name: 'Evidence' }))
    await userEvent.click(screen.getByRole('button', { name: 'Reject what your AI read on mikrotik.example.com' }))
    await waitFor(() => expect(records.get().find((r) => r.id === id)?.state).toBe('handled'), T)
    expect(questions.get().some((x) => x.cve === 'CVE-2026-240103' && !x.answered)).toBe(true)
  })
})
