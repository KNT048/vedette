// AI suggestions, maybe-affected CVEs and the AI's findings in the lists: what the customer's AI researched about CVEs Vedette could not decide,
// and the person's quick, safe way to confirm or reject its "not affected" answers. Tokens are counted, never money.
import { describe, expect, it } from 'vitest'
import { cleanup, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { renderApp } from '@/test/render'
import { cveRows, drawerOf, openAll, review, rowOf, suggestions } from './reviewKit'
import { server } from '@/test/server'
import { questions, records } from './modelMocks'
import { reviewCount } from './possibleMocks'
import { API } from '@/mocks/http'

const T = { timeout: 8000 }
const answered = (cve: string) => !!questions.get().find((q) => q.cve === cve)?.answered
/** The AI suggestions, every device and line open, once the row of `cve` is there. */
const ready = async (cve = 'CVE-2026-250201') => {
  renderApp('/findings?tab=review&show=confirm')
  const s = await suggestions()
  await waitFor(() => expect(rowOf(s, cve)).toBeDefined(), T)
  return s
}
/** The evidence line of a suggestion, in its drawer under "How it decided". */
const evidenceOf = async (s: HTMLElement, cve: string) => {
  const d = await drawerOf(s, cve)
  const line = within(d).queryByTestId('review-evidence')
  await userEvent.keyboard('{Escape}')
  return line
}
const close = () => userEvent.keyboard('{Escape}')

describe('AI suggestions', () => {
  it('lists the AI\'s not-affected answers; the evidence line (pages read, quote checked, tokens, model) is in the drawer', async () => {
    const s = await ready()
    expect(within(rowOf(s, 'CVE-2026-250201')!).queryByTestId('review-evidence')).toBeNull()
    expect(await evidenceOf(s, 'CVE-2026-250201')).toHaveTextContent('1 page read · quote checked · 8,200 tokens · qwen3:8b')
    // a suggestion with no quote says so; one whose quote the box did not find says that
    let d = await drawerOf(s, 'CVE-2026-250208')
    expect(d).toHaveTextContent('no quote')
    await close()
    d = await drawerOf(s, 'CVE-2026-250205')
    expect(d).toHaveTextContent('quote not found on the page')
    await close()
    expect(await evidenceOf(s, 'CVE-2026-250202')).toHaveTextContent('2 pages read')
  })

  it('"How it decided" shows the steps and pages in the drawer', async () => {
    const s = await ready('CVE-2026-250206')
    const d = await drawerOf(s, 'CVE-2026-250206')
    expect(within(d).getByRole('list', { name: 'Steps of the research' })).toHaveTextContent('Step 2: Strong model, claude-sonnet-5')
    expect(within(d).getAllByRole('link', { name: /^https:\/\// }).length).toBeGreaterThan(1)
  })

  it('"How it decided" says in one muted line which addresses the box refused to open', async () => {
    const s = await ready('CVE-2026-240107')
    const d = await drawerOf(s, 'CVE-2026-240107')
    expect(within(d).getByTestId('review-refused')).toHaveTextContent("Not opened (not in this CVE's data): cdn.example.net/mirror/routeros-advisory.html, paste.example.org/raw/7f3a")
    await close()
    expect(within(await drawerOf(s, 'CVE-2026-250206')).queryByTestId('review-refused')).toBeNull()
  })

  it('a suggestion inferred from a product sharing its code says "inferred"', async () => {
    const s = await ready('CVE-2026-250207')
    expect(within(await drawerOf(s, 'CVE-2026-250207')).getByText('Inferred')).toBeInTheDocument()
    await close()
    expect(within(await drawerOf(s, 'CVE-2026-250201')).queryByText('Inferred')).toBeNull()
  })

  it('a suggestion shared by other boxes says "Community"; the box\'s own do not', async () => {
    const s = await ready('CVE-2026-250210')
    expect(within(await drawerOf(s, 'CVE-2026-250210')).getByText('Community')).toBeInTheDocument()
    await close()
    expect(within(await drawerOf(s, 'CVE-2026-250201')).queryByText('Community')).toBeNull()
  })

  it('a line released after every fix says why in plain words, with the vendor\'s quote, the dated sentence and both pages', async () => {
    const s = await ready('CVE-2026-250211')
    const d = await drawerOf(s, 'CVE-2026-250211')
    expect(within(d).getByTestId('review-later')).toHaveTextContent('Java SE 21 was first released on 19 Sep 2023, as the release sentence below says: after this CVE was published on 16 Oct 2018')
    expect(within(d).getByText('Newer line')).toBeInTheDocument()
    expect(within(d).queryByText('Inferred')).toBeNull()
    expect(within(d).getByText('“Java SE 8u181, 10.0.2 and earlier are affected; fixed in 8u191 and 11.0.1.”')).toBeInTheDocument()
    expect(within(d).getByText('“Java SE 21 (LTS) | General availability: 19 September 2023”')).toBeInTheDocument()
    expect(within(d).getByRole('link', { name: 'Release date page' })).toHaveAttribute('href', 'https://vendor.example.com/java/release-history')
    expect(within(d).getByRole('link', { name: 'Source page' })).toBeInTheDocument()
    expect(within(d).getByTestId('review-later')).toHaveTextContent('after the fix shipped on 16 Oct 2018')
    expect(within(d).getByText('“Java SE 11.0.1 and 8u191 were released on October 16, 2018 with the October Critical Patch Update.”')).toBeInTheDocument()
    expect(within(d).getByRole('link', { name: 'Fix date page' })).toHaveAttribute('href', 'https://vendor.example.com/security-alerts/cpuoct2018')
    expect(within(d).getByText(/inferred from the day the line was first released/)).toBeInTheDocument()
  })

  it('"Accept all" leaves the exploited suggestions out unless the person ticks that they checked them', async () => {
    const s = await ready()
    await userEvent.click(screen.getByRole('button', { name: /^Accept all \d+ suggestions$/ }))
    const dlg = await screen.findByRole('dialog', {}, T)
    const box = within(dlg).getByRole('checkbox')
    expect(box).not.toBeChecked()
    await userEvent.click(within(dlg).getByRole('button', { name: /^Accept \d+$/ }))
    await waitFor(() => expect(answered('CVE-2026-250201')).toBe(true), T)
    expect(answered('CVE-2026-250218')).toBe(false)
    expect(answered('CVE-2026-250219')).toBe(false)
    expect(answered('CVE-2026-240107')).toBe(false)
    void s
  })

  it('a viewer sees the suggestions but cannot accept them: "Accept all" and each device\'s Accept are disabled and say the role needed', async () => {
    renderApp('/findings?tab=review&show=confirm', { role: 'viewer' })
    const s = await suggestions()
    await waitFor(() => expect(rowOf(s, 'CVE-2026-250201')).toBeDefined(), T)
    const all = screen.getByRole('button', { name: /^Accept all \d+ suggestions$/ })
    expect(all).toBeDisabled()
    expect(all).toHaveAttribute('title', 'Requires Operator role')
    const rows = await within(s).findAllByTestId('device-row', {}, T)
    for (const b of rows.flatMap((r) => within(r).queryAllByRole('button', { name: /^Accept \d+ suggestions?$/ }))) expect(b).toBeDisabled()
  })

  it('ticking "I checked the evidence myself" accepts the exploited ones too', async () => {
    await ready()
    await userEvent.click(screen.getByRole('button', { name: /^Accept all \d+ suggestions$/ }))
    const dlg = await screen.findByRole('dialog', {}, T)
    const before = within(dlg).getByRole('button', { name: /^Accept \d+$/ }).textContent
    await userEvent.click(within(dlg).getByRole('checkbox'))
    expect(within(dlg).getByRole('button', { name: /^Accept \d+$/ }).textContent).not.toBe(before)
    await userEvent.click(within(dlg).getByRole('button', { name: /^Accept \d+$/ }))
    await waitFor(() => expect(answered('CVE-2026-250218')).toBe(true), T)
    expect(answered('CVE-2026-250219')).toBe(true)
  })

  it('a device accepts its own suggestions at once', async () => {
    renderApp('/findings?tab=review&show=confirm')
    const s = await review()
    const rows = await within(s).findAllByTestId('device-row', {}, T)
    const rt = rows.find((r) => within(r).queryByRole('link', { name: 'RT-BACKUP' }))!
    await userEvent.click(within(rt).getByRole('button', { name: /^Accept \d+ suggestions?$/ }))
    const dlg = await screen.findByRole('dialog', {}, T)
    await userEvent.click(within(dlg).getByRole('checkbox'))
    await userEvent.click(within(dlg).getByRole('button', { name: /^Accept \d+$/ }))
    await waitFor(() => expect(answered('CVE-2026-240102')).toBe(true), T)
    expect(answered('CVE-2026-250201')).toBe(false) // another device's
  })

  it('under another state a device never accepts suggestions it does not show: its button leads to them', async () => {
    renderApp('/findings?tab=review&show=you')
    const s = await review()
    const rows = await within(s).findAllByTestId('device-row', {}, T)
    for (const r of rows) expect(within(r).queryByRole('button', { name: /^Accept \d+ suggestions?$/ })).toBeNull()
    const row = rows.find((r) => within(r).queryByRole('button', { name: /^See \d+ AI suggestions?$/ }))!
    const name = within(row).getAllByRole('link')[0]!.textContent!
    await userEvent.click(within(row).getByRole('button', { name: /^See \d+ AI suggestions?$/ }))
    expect(await screen.findByRole('radio', { name: /^AI suggestions/, checked: true }, T)).toBeInTheDocument()
    const now = (await within(s).findAllByTestId('device-row', {}, T)).find((r) => within(r).queryByRole('link', { name }))!
    // the device is open on the suggestions the button now accepts
    expect(within(now).getByRole('button', { name: /^Accept \d+ suggestions?$/ })).toBeInTheDocument()
    expect(within(now).getAllByRole('button', { name: /^Open CVE-/ }).length).toBeGreaterThan(0)
  })

  it('the confirmation names what it accepts', async () => {
    renderApp('/findings?tab=review&show=confirm')
    const s = await review()
    const rows = await within(s).findAllByTestId('device-row', {}, T)
    const rt = rows.find((r) => within(r).queryByRole('link', { name: 'RT-BACKUP' }))!
    await userEvent.click(within(rt).getByRole('button', { name: /^Accept \d+ suggestions?$/ }))
    const dlg = await screen.findByRole('dialog', {}, T)
    const list = within(dlg).getByRole('list', { name: 'What you accept' })
    expect(within(list).getByText('CVE-2026-240102')).toBeInTheDocument()
  })

  it('an exploited suggestion accepted on its own needs the extra tick: "I checked the evidence myself"', async () => {
    const s = await ready('CVE-2026-250218')
    await userEvent.click(within(rowOf(s, 'CVE-2026-250218')!).getByRole('button', { name: "Accept: CVE-2026-250218 doesn't affect PC-ACCOUNTS-01" }))
    const dlg = await screen.findByRole('dialog', {}, T)
    const submit = within(dlg).getByRole('button', { name: 'Accept 1' })
    expect(dlg).toHaveTextContent('Attackers are using this CVE in real attacks. I checked the evidence myself.')
    expect(submit).toBeDisabled()
    await userEvent.click(within(dlg).getByRole('checkbox'))
    expect(submit).toBeEnabled()
    await userEvent.click(submit)
    await waitFor(() => expect(answered('CVE-2026-250218')).toBe(true), T)
  })

  it('a CVE that is not exploited is accepted without the extra tick', async () => {
    const s = await ready('CVE-2026-250202')
    await userEvent.click(within(rowOf(s, 'CVE-2026-250202')!).getByRole('button', { name: /^Accept: CVE-2026-250202/ }))
    const dlg = await screen.findByRole('dialog', {}, T)
    expect(within(dlg).queryByRole('checkbox')).toBeNull()
    await userEvent.click(within(dlg).getByRole('button', { name: 'Accept 1' }))
    await waitFor(() => expect(answered('CVE-2026-250202')).toBe(true), T)
  })

  it('Reject makes the CVE undecided again', async () => {
    const s = await ready('CVE-2026-250202')
    await userEvent.click(within(rowOf(s, 'CVE-2026-250202')!).getByRole('button', { name: /^Reject: CVE-2026-250202|Reject the AI/ }))
    await waitFor(() => expect(rowOf(s, 'CVE-2026-250202')).toBeUndefined(), T)
    expect(answered('CVE-2026-250202')).toBe(false)
  })

  it('an accepted suggestion is listed under Closed, where it can be asked again', async () => {
    const s = await ready()
    await userEvent.click(within(rowOf(s, 'CVE-2026-250201')!).getByRole('button', { name: /^Accept: CVE-2026-250201/ }))
    const dlg = await screen.findByRole('dialog', {}, T)
    await userEvent.click(within(dlg).getByRole('button', { name: 'Accept 1' }))
    await waitFor(() => expect(answered('CVE-2026-250201')).toBe(true), T)
    await userEvent.click(await within(dlg).findByRole('button', { name: 'Done' }, T))
    renderApp('/findings?tab=handled')
    await userEvent.click(await screen.findByRole('button', { name: /^Marked not affected: \d+$/ }, T))
    expect(await screen.findByRole('button', { name: /^Ask again: CVE-2026-250201/ }, T)).toBeInTheDocument()
  })

  it('the search reads the confidence: "low" narrows to the low-confidence suggestions', async () => {
    const s = await ready()
    const before = cveRows(s).length
    await userEvent.type(screen.getByRole('searchbox', { name: 'CVE, device or software' }), 'low')
    await waitFor(() => expect(cveRows(s).length).toBeLessThan(before), T)
    expect(cveRows(s).length).toBeGreaterThan(0)
  })
})

describe('Maybe affected, by state', () => {
  it('says what the AI tried, offers no button to research a CVE again, and shows no money', async () => {
    renderApp('/findings?tab=review&show=waiting')
    const s = await suggestions()
    await waitFor(() => expect(rowOf(s, 'CVE-2026-240109')).toBeDefined(), T)
    expect(rowOf(s, 'CVE-2026-240109')).toHaveTextContent(/couldn't tell/)
    const d = await drawerOf(s, 'CVE-2026-240109')
    expect(d).toHaveTextContent(/Step 1|pages? read/)
    expect(within(s).queryAllByRole('button', { name: /deeper/i })).toHaveLength(0)
    expect(document.body.textContent).not.toMatch(/Research deeper/)
    expect(document.body.textContent).not.toMatch(/[$€£¥₫]|\b(USD|EUR|GBP|VND)\b/)
  })

  it('keeps AI suggestions out of the other states', async () => {
    renderApp('/findings?tab=review&show=you')
    const s = await suggestions()
    expect(rowOf(s, 'CVE-2026-250201')).toBeUndefined()
    await userEvent.click(screen.getByRole('radio', { name: /^Waiting for data/ }))
    await openAll(s)
    expect(rowOf(s, 'CVE-2026-250201')).toBeUndefined()
  })
})

describe('Findings the AI opened, in the lists', () => {
  /** The device page's open findings, All, with the JDK 21 fix rows opened; `row(cve)` finds a CVE row. */
  async function deviceJdkRows() {
    renderApp('/devices/a-pc01?tab=findings&status=all')
    const list = await screen.findByRole('region', { name: 'Open findings by device' }, T)
    for (const b of await within(list).findAllByRole('button', { name: /Update Java 21 to 21\.0\.9/, expanded: false }, T)) await userEvent.click(b)
    return { list, row: (cve: string) => within(list).queryAllByRole('button').find((b) => b.textContent?.startsWith(cve)) }
  }

  it('a fix of the device page and of the Open list say how many findings the AI found; the rows say which', async () => {
    // the fix the AI's reading names also lists a finding the AI did not find
    const ai = records.get().find((r) => r.id === 'fv-pc01-ai-15')!
    const plain = records.get().find((r) => r.id === 'fv-pc01-java21-2')!
    records.update((all) => [...all, { ...plain, id: 'fv-pc01-plain-1', cve: 'CVE-2026-990010', fix: ai.fix, ai_check: undefined }])
    const views: string[] = [] // a finding's own view is read only when its drawer opens
    const seen = ({ request }: { request: Request }) => { const u = new URL(request.url); if (request.method === 'GET' && /^\/api\/v1\/findings\/[^/]+\/view$/.test(u.pathname)) views.push(decodeURIComponent(u.pathname.split('/')[4]!)) }
    server.events.on('request:start', seen)
    const { list, row } = await deviceJdkRows()
    await waitFor(() => { if (!row('CVE-2026-990010') || !row('CVE-2026-250215')) throw new Error('rows') }, T)
    expect(row('CVE-2026-250215')).toHaveTextContent('Found by AI')
    expect(row('CVE-2026-990010')).not.toHaveTextContent('Found by AI') // a mixed fix
    const fix = within(list).getByRole('group', { name: 'Update Java 21 to 21.0.9' })
    expect(within(fix).getAllByText(/^(Found by AI|\d+ found by AI)$/).length).toBeGreaterThanOrEqual(2) // the row's tag and the fix's count
    expect(views).toEqual([])
    server.events.removeListener('request:start', seen)
    cleanup()
    renderApp('/findings?status=all')
    const table = await screen.findByRole('region', { name: 'Open findings by fix' }, T)
    for (const b of await within(table).findAllByRole('button', { name: /Update Java 21 to 21\.0\.9/ }, T)) if (b.getAttribute('aria-expanded') === 'false') await userEvent.click(b)
    const groups = await within(table).findAllByRole('group', { name: /Update Java 21 to 21\.0\.9/ }, T)
    // the fix's own count, under its rows, before any CVE's view is read
    await waitFor(() => expect(groups.some((g) => within(g).queryByText(/^(Found by AI|\d+ found by AI)$/, { selector: '.lt-more *' }))).toBe(true), T)
  })

  it('a reading no longer stored or rejected: the drawer still opens and offers no Reject', async () => {
    const check = (id: string) => records.get().find((r) => r.id === id)!.ai_check!
    records.update((all) => all.map((r) => r.id === 'fv-pc01-ai-15' ? { ...r, ai_check: { ...check('fv-pc01-ai-15'), reading: null } }
      : r.id === 'fv-pc01-ai-16' ? { ...r, ai_check: { ...check('fv-pc01-ai-16'), rejected: true, reading: null } } : r))
    const { row } = await deviceJdkRows()
    await waitFor(() => { if (!row('CVE-2026-250216')) throw new Error('rows') }, T)
    await userEvent.click(row('CVE-2026-250216')!)
    const dlg = await screen.findByRole('dialog', {}, T)
    await within(dlg).findByText('CVE-2026-250216', {}, T)
    await waitFor(() => expect(within(dlg).queryByRole('button', { name: /^Reject/ })).toBeNull(), T)
  })

  it('By device says "Found by AI" on the rows; the drawer links the page the AI read and offers "Reject"', async () => {
    const { row } = await deviceJdkRows()
    await waitFor(() => { if (!row('CVE-2026-250215') || !row('CVE-2026-250216')) throw new Error('rows') }, T)
    for (const cve of ['CVE-2026-250215', 'CVE-2026-250216']) expect(row(cve)).toHaveTextContent('Found by AI')
    await userEvent.click(row('CVE-2026-250215')!)
    const dlg = await screen.findByRole('dialog', {}, T)
    expect(await within(dlg).findByRole('button', { name: /^Reject what your AI read on / }, T)).toHaveAttribute('title', expect.stringMatching(/^Rejects what your AI read/))
    expect(within(dlg).getByText('AI read mikrotik.example.com')).toBeInTheDocument() // the page the AI read
    expect(dlg.querySelector('a[href^="https://mikrotik.example.com"]')).not.toBeNull()
  })

  it('By fix lists an AI finding under the fix its quote names; one that names none is in the same step, tagged as naming no fixed release', async () => {
    renderApp('/findings?status=all')
    const table = await screen.findByRole('region', { name: 'Open findings by fix' }, T)
    await userEvent.click(await within(table).findByRole('button', { name: /Update Java 21 to 21\.0\.9/ }, T))
    expect(within(table).queryByRole('button', { name: /to a fixed release/ })).toBeNull() // one software line, one step
    const row = await within(table).findByRole('button', { name: /CVE-2026-250216/ }, T)
    expect(row).toHaveTextContent('No fixed release named')
  })
})

describe('Home', () => {
  it('Needs review says the AI suggestions to review and the maybe-affected CVEs, each leading to its list', async () => {
    renderApp('/')
    const waiting = await screen.findByRole('list', { name: 'Needs review' }, T)
    const overview = await (await fetch(`${API}/findings/overview`)).json() as { possible: { possible: number; proposals: number; researched: number } }
    // the AI figure is the proposals a person still has to confirm
    expect(within(waiting).getByRole('link', { name: `${overview.possible.proposals} AI suggestions to review` })).toHaveAttribute('href', '/findings?tab=review&show=confirm')
    // the unknown figure is the Maybe affected list's own headline
    const unknown = overview.possible.possible - reviewCount()
    expect(await within(waiting).findByRole('link', { name: `${unknown} maybe-affected CVEs` }, T)).toHaveAttribute('href', '/findings?tab=possible')
  })
})
