// Possible findings: the CVEs Vedette cannot decide, counted apart from the open findings, shown after them in By device and By fix
// and on the device page, each with why it is undecided and the one input or answer that decides it; a check of their advisories
// and the AI proposals a person confirms or rejects.
import { describe, expect, it, onTestFinished, vi } from 'vitest'
import { act, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { renderApp } from '@/test/render'
import { suggestions } from './reviewKit'
import { modulesStore } from '@/mocks/stores'
import { records } from './modelMocks'
import { isWeak } from './publicMocks'
import { possibleCounts, reviewCount } from './possibleMocks'

const T = { timeout: 8000 }
const section = () => screen.findByRole('region', { name: 'Maybe affected' }, T)
/** The device page's Maybe affected section on one state, every line open. */
const onState = async (s: HTMLElement, state: RegExp) => {
  const chip = await within(s).findByRole('radio', { name: state }, T)
  if (chip.getAttribute('aria-checked') !== 'true') await userEvent.click(chip)
  // the state's lines are there, closed or already open onto their CVEs
  await waitFor(() => expect(closedIn(s).length + cveRows(s).length).toBeGreaterThan(0), T)
  await openAll(s)
  await openAll(s)
}
/** The CVE rows of the device page that say `text` in their short reason. */
const saying = (s: HTMLElement, text: string) => cveRows(s).filter((r) => r.textContent?.includes(text))
/** Findings › Needs review, on one state. */
const review = () => screen.findByRole('region', { name: 'Needs review' }, T)
const stateChip = (name: RegExp) => within(screen.getByRole('radiogroup', { name: 'State' })).getByRole('radio', { name })
const countOf = (el: Element) => Number(/(\d[\d,]*)$/.exec(el.textContent ?? '')?.[1]?.replace(/,/g, '') ?? 'NaN')
/** The closed devices and lines in `root`, and its "Show all" buttons. */
const closedIn = (root: HTMLElement) => within(root).queryAllByRole('button').filter((b) => (b.getAttribute('aria-expanded') === 'false' && !b.hasAttribute('aria-haspopup')) || /^Show all /.test(b.textContent ?? ''))
/** Opens every closed device and line in `root`, and every "Show all". */
async function openAll(root: HTMLElement) {
  for (let i = 0; i < 6; i++) {
    const closed = closedIn(root)
    if (!closed.length) return
    for (const b of closed) await userEvent.click(b)
  }
}
/** The CVE rows shown, by CVE: the row's text holds its short reason. */
const cveRows = (root: HTMLElement) => within(root).queryAllByRole('button', { name: /^Open CVE-/ }).map((b) => b.closest('.lt-cve') as HTMLElement)
const rowOf = (root: HTMLElement, cve: string) => cveRows(root).find((r) => r.textContent?.includes(cve))
const drawerOf = async (root: HTMLElement, cve: string) => {
  await userEvent.click(within(root).getByRole('button', { name: `Open ${cve}` }))
  return screen.findByRole('dialog', { name: cve }, T)
}

describe('Possible findings under Needs review', () => {
  it('each CVE is in exactly one group, counted on its chip; the tab counts what needs a person, the open total unchanged', async () => {
    const c = possibleCounts()
    expect(c.possible - reviewCount()).toBeGreaterThan(30)
    expect(c.deferred + c.distro_pending + c.older_build).toBeGreaterThan(0) // rows waiting for data the possible count leaves out
    renderApp('/findings?tab=review')
    // with no group asked for, the tab opens on Needs you
    await waitFor(() => expect(stateChip(/^Needs you/)).toHaveAttribute('aria-checked', 'true'), T)
    await waitFor(() => expect(countOf(stateChip(/^AI answers/))).toBe(c.groups.confirm), T)
    const chips = ['Needs you', 'AI answers', 'AI is reading', 'Waiting', 'No answer yet'].map((c) => countOf(stateChip(new RegExp(`^${c}`))))
    for (const c of chips) expect(c).toBeGreaterThan(0)
    // every CVE of the list is in one group, or checked again after an update: the counts add up to the rows the box lists, once each
    const listed = new Set<string>()
    for (let offset = 0; ; offset += 100) {
      const page = await (await fetch(`${location.origin}/api/v1/findings/possible?offset=${offset}&limit=100`)).json() as { items: { id: string; cve: string; group: string | null }[]; total: number }
      for (const r of page.items) if (r.group && r.group !== 'update') listed.add(`${r.id}|${r.cve}`)
      if (offset + 100 >= page.total) break
    }
    const rows = chips.reduce((a, b) => a + b, 0)
    // a line with no version and a program out of support are one item of Needs you each, never their CVEs one by one: none is a listed row
    expect(c.version_waiting.length).toBeGreaterThan(0)
    expect(c.support_ended).toEqual([expect.objectContaining({ software: '.NET Runtime', line: '6' })])
    expect(c.support_ended[0]!.cves).toHaveLength(4)
    expect(rows).toBe(listed.size + c.version_waiting.length + c.support_ended.length)
    // the tab's count is what needs a person, and the public targets' CVEs not proved
    const unproved = records.get().filter((r) => r.state === 'open' && isWeak(r.id)).length
    expect(await screen.findByRole('tab', { name: new RegExp(`^Needs review ${c.groups.you + c.groups.confirm + unproved}`) }, T)).toBeInTheDocument()
    const open = records.get().filter((r) => r.state === 'open').length - unproved
    await userEvent.click(screen.getByRole('tab', { name: 'Open' }))
    expect(await screen.findByRole('radio', { name: new RegExp(`^All ${open}$`) }, T)).toBeInTheDocument()
  })

  it('a device page counts on its Needs review tab what needs a person there', async () => {
    renderApp('/devices/a-web01?tab=possible')
    const s = await section()
    const chips = await waitFor(() => {
      const all = within(within(s).getByRole('radiogroup', { name: 'State' })).getAllByRole('radio')
      if (!all.some((c) => /^Waiting/.test(c.textContent ?? ''))) throw new Error('chips')
      return all.map(countOf)
    }, T)
    const g = possibleCounts('a-web01').groups
    expect(chips.reduce((a, b) => a + b, 0)).toBe(g.you + g.confirm + g.checking + g.waiting + g.undecided)
    const tab = screen.getByRole('tab', { name: /^Needs review/ })
    expect(Number(/(\d+)/.exec(tab.textContent ?? '')?.[1])).toBe(g.you + g.confirm)
  })

  it('a device is one closed row with its states, Check with AI and Accept N suggestions; it opens onto its lines, a line onto its CVEs', async () => {
    renderApp('/findings?tab=review&show=confirm')
    const s = await review()
    const rows = await within(s).findAllByTestId('device-row', {}, T)
    const pc = rows.find((r) => within(r).queryByRole('link', { name: 'PC-ACCOUNTS-01' }))!
    expect(within(pc).getByRole('button', { name: /^Accept \d+ as not affected/ })).toBeInTheDocument()
    expect(pc.querySelector('[title*="AI answers"]')).not.toBeNull() // the bar of its states says them on hover
    expect(cveRows(pc)).toHaveLength(0)
    await openAll(pc)
    expect(cveRows(pc).length).toBeGreaterThan(0)
  })

  it('every CVE says its reason in a few words, and its drawer in one sentence: a third party, an unsure reading, a page that cannot be read', async () => {
    renderApp('/findings?tab=review&show=undecided')
    const s = await suggestions()
    await waitFor(() => expect(rowOf(s, 'CVE-2026-240108')).toBeDefined(), T)
    expect(rowOf(s, 'CVE-2026-240108')).toHaveTextContent('The vendor states nothing more')
    const notes = cveRows(s).map((r) => r.textContent ?? '').join('\n')
    for (const why of ["couldn't tell", "The vendor's page could not be read"]) expect(notes).toContain(why)
    const d = await drawerOf(s, 'CVE-2026-240108')
    expect(d).toHaveTextContent('Third-party page: blog.example.net')
    expect(within(d).getByTestId('possible-cause')).toHaveTextContent('No page from the vendor states more than the CVE record for this release line.')
    const counts = possibleCounts().causes
    expect(Object.values(counts).reduce((a, b) => a + b, 0)).toBe(possibleCounts().possible)
  })

  it('a CVE the automatic AI reading leaves for now is "AI is reading": until when in the row, and why in its drawer', async () => {
    renderApp('/findings?tab=review&show=checking')
    const s = await suggestions()
    await waitFor(() => expect(rowOf(s, 'CVE-2026-240104')).toHaveTextContent(/Reads it again after /), T)
    // nothing to do: no answer in the row; the drawer can still check it now or answer it
    expect(within(rowOf(s, 'CVE-2026-240104')!).queryByRole('button', { name: /^Mark CVE-/ })).toBeNull()
    const d = await drawerOf(s, 'CVE-2026-240104')
    const held = within(d).getByTestId('possible-held')
    expect(held).toHaveAttribute('data-reason', 'answer_unusable')
    expect(held.textContent).toMatch(/^The AI reads this again after .+: its last answer was not in the format Vedette needs or was cut off\.$/)
    expect(d).not.toHaveTextContent('With an AI provider set up')
    expect(within(d).getByRole('button', { name: /^Mark CVE-2026-240104 on .* as…$/ })).toBeInTheDocument()
  })

  it('a line lists the first 8 CVEs, exploited first, then "Show all"', async () => {
    renderApp('/findings?tab=review&show=checking')
    const s = await review()
    const rows = await within(s).findAllByTestId('device-row', {}, T)
    const rt = rows.find((r) => within(r).queryByRole('link', { name: 'RT-BACKUP' }))!
    const closed = () => within(rt).getAllByRole('button').filter((x) => x.getAttribute('aria-expanded') === 'false' && !x.hasAttribute('aria-haspopup'))
    for (const b of closed()) await userEvent.click(b)
    for (const b of closed()) await userEvent.click(b)
    expect(cveRows(rt)).toHaveLength(8)
    expect(cveRows(rt)[0]!.querySelector('[data-status="exploited"], [aria-label="Exploited"], svg')).not.toBeNull()
    await userEvent.click(within(rt).getByRole('button', { name: /^Show all \d+/ }))
    expect(cveRows(rt).length).toBeGreaterThan(8)
  })

  it('CVEs reported only for an older build say so in their row, each saying in its drawer what was tested, when, and what runs', async () => {
    const c = possibleCounts()
    expect(c.older_build).toBe(5)
    expect(Object.values(c.causes).reduce((a, b) => a + b, 0)).toBe(c.possible)
    renderApp('/findings?tab=review&show=checking') // the AI has yet to read the vendor's page for them
    const s = await suggestions()
    await waitFor(() => expect(rowOf(s, 'CVE-2025-900103')).toHaveTextContent('Older-build only: tested on 4.0.3, 5.9.1'), T)
    const d = await drawerOf(s, 'CVE-2025-900103')
    // still possible: its drawer answers it like any other row
    expect(within(d).getByRole('button', { name: /^Mark CVE-2025-900103 on SRV-ACCOUNTS as…/ })).toBeInTheDocument()
    expect(within(d).getByTestId('possible-older-build')).toHaveTextContent('A third party tested 4.0.3, 5.9.1 (reported 2025); this device runs 6.4.2.')
  })

  it('CVEs a distribution says nothing about have no answer yet, each with the distribution\'s own reason in its drawer', async () => {
    const c = possibleCounts()
    expect([c.distro_pending, c.distro_pending_exploited]).toEqual([3, 1])
    expect(c.causes.distro_silent).toBe(0)
    renderApp('/findings?tab=review&show=you') // exploited, and nothing under way: a person looks
    const s = await suggestions()
    await waitFor(() => expect(rowOf(s, 'CVE-2023-900203')).toHaveTextContent('Ubuntu has no word on this package'), T)
    const d = await drawerOf(s, 'CVE-2023-900203')
    expect(d).toHaveTextContent('The distribution lists this CVE for curl in other releases only, not the one this device runs.')
  })

  it('the device page: a line with no version is one item that asks only the version, in one field; its CVEs are no rows of their own', async () => {
    renderApp('/devices/a-srvfile?tab=possible')
    const s = await section()
    expect(await within(s).findByTestId('version-waiting-line', {}, T)).toHaveTextContent('Microsoft SQL Server: add its version. Vedette cannot check 4 CVEs without it.')
    expect(cveRows(s)).toHaveLength(0)
    await userEvent.click(await within(s).findByRole('button', { name: 'Add the version of Microsoft SQL Server on SRV-FILE' }, T))
    const dlg = await screen.findByRole('dialog', {}, T)
    expect(within(dlg).getAllByRole('textbox')).toHaveLength(1)
  })

  it('the device page: an AI proposal is accepted or rejected in its row; the settled CVEs keep "Affected" with the vendor\'s evidence', async () => {
    renderApp('/devices/a-rt02?tab=possible')
    const s = await section()
    await onState(s, /^AI answers/)
    await waitFor(() => expect(rowOf(s, 'CVE-2026-240101')).toBeDefined(), T)
    expect(within(rowOf(s, 'CVE-2026-240101')!).getByRole('button', { name: 'Accept: CVE-2026-240101 affects RT-BACKUP' })).toBeInTheDocument()
    // one line per CVE: its reason in a few words, the rest in its drawer
    for (const r of cveRows(s)) expect(r.querySelectorAll('.lt-note')).toHaveLength(1)
    // the settled ones are under "Not affected (vendor)", 1 of them exploited; Affected there shows the vendor's evidence
    const settled = within(s).getByRole('button', { name: /^Not affected \(vendor\): 2 CVEs, 1 exploited/ })
    if (settled.getAttribute('aria-expanded') !== 'true') await userEvent.click(settled)
    await userEvent.click(within(s).getByRole('button', { name: 'Affected: CVE-2026-240131 on RT-BACKUP' }))
    const dlg = await screen.findByRole('dialog', { name: 'CVE-2026-240131 affects RT-BACKUP' }, T)
    expect(within(dlg).getByRole('note')).toHaveTextContent("The vendor's advisory says this version is not affected")
    await userEvent.type(within(dlg).getByRole('textbox'), 'The device runs the affected build')
    await userEvent.click(within(dlg).getByRole('button', { name: 'Affected' }))
    await waitFor(() => expect(records.get().some((r) => r.asset_id === 'a-rt02' && r.cve === 'CVE-2026-240131' && r.verified === 'person')).toBe(true), T)
  })

  it('the device page: an operator may answer Not affected but not Affected or Accept the risk', async () => {
    renderApp('/devices/a-nas01?tab=possible', { role: 'operator' })
    const s = await section()
    // CVE-2026-118204 waits for the AI: nothing to do in its row; its drawer still offers the answers
    await onState(s, /^AI is reading/)
    await waitFor(() => expect(rowOf(s, 'CVE-2026-118204')).toBeDefined(), T)
    await userEvent.click(within(s).getByRole('button', { name: 'Open CVE-2026-118204' }))
    const d = await screen.findByRole('dialog', { name: 'CVE-2026-118204' }, T)
    await userEvent.click(within(d).getByRole('button', { name: 'Mark CVE-2026-118204 on NAS-BACKUP as…' }))
    expect(await screen.findByRole('menuitem', { name: 'Affected…' })).toHaveAttribute('data-disabled')
    expect(screen.getByRole('menuitem', { name: /^Accept/ })).toHaveAttribute('data-disabled')
    expect(screen.getByRole('menuitem', { name: 'Not affected…' })).not.toHaveAttribute('data-disabled')
  })

  it('the device page: a distribution is named as waited for only when it works on the CVE', async () => {
    renderApp('/devices/a-web01?tab=possible')
    const s = await section()
    await onState(s, /^Waiting/)
    await waitFor(() => expect(saying(s, 'Ubuntu has not listed this CVE yet')).toHaveLength(2), T)
    expect(saying(s, 'has no word')).toHaveLength(0)
  })

  it('the device page: CVEs of both kinds are counted on the chips; older-build ones say so in their row', async () => {
    renderApp('/devices/a-srvacc?tab=possible')
    const s = await section()
    await onState(s, /^AI is reading/)
    await waitFor(() => expect(saying(s, 'Older-build only')).toHaveLength(4), T)
  })

  it('a device whose only possible CVEs were reported for an older build keeps a badge, and the check starts from the header', async () => {
    renderApp('/devices/a-nvr01?tab=possible')
    const s = await section()
    // the first state with something in it is chosen by itself
    expect(await within(s).findByRole('radio', { name: /^AI is reading \d+$/, checked: true }, T)).toBeInTheDocument()
    await onState(s, /^AI is reading/)
    expect(saying(s, 'Older-build only')).toHaveLength(1)
    // the check is started once, from the device header
    expect(await screen.findByRole('button', { name: /^Check with AI/ }, T)).toBeInTheDocument()
    expect(within(s).queryByRole('button', { name: /with AI/ })).toBeNull()
    // the device's badge in its header and the findings line's link
    expect((await screen.findAllByText('1 older-build only', {}, T)).length).toBeGreaterThan(0)
    expect(document.querySelector('[data-status="possible"]')).toHaveTextContent('1 older-build only')
  })

  it('AI calls that fail are told: the pause with its time and reason, the last failure and where to fix the model, not "checking"', async () => {
    const { server } = await import('@/test/server')
    const { http, HttpResponse } = await import('msw')
    const stopped = 'The AI failed on 3 calls in a row (The AI provider returned an error for researching CVEs (Gateway model: provider server error (HTTP 524))); the research goes on later.'
    const run = { running: false, total: 200, done: 0, lines_total: 903, lines_done: 0, advisory: 0, proposals: 0, readings: 0, undecided: 0, failed: 3, stopped, by: 'system', started_at: '2026-12-18T02:39:00Z', finished_at: '2026-12-18T02:45:00Z' }
    server.use(http.get('*/api/v1/findings/possible/check', () => HttpResponse.json({ ready: true, reason: null, run,
      last_failure: { at: '2026-12-18T02:44:59Z', reason: 'The AI provider returned an error for researching CVEs (Gateway model: provider server error (HTTP 524))' },
      paused_until: '2026-12-18T03:45:00Z' })))
    renderApp('/findings?tab=review')
    await review()
    const status = await screen.findByTestId('ai-status', {}, T)
    expect(await within(status).findByText(/^Paused until .*: The AI failed on 3 calls in a row/, {}, T)).toBeInTheDocument()
    expect(within(status).queryByText(/Your AI is checking/)).toBeNull()
    const fail = within(status).getByTestId('ai-last-failure')
    expect(fail).toHaveAttribute('title', expect.stringContaining('HTTP 524'))
    expect(within(fail).getByRole('link', { name: 'Check the AI model' })).toHaveAttribute('href', '/settings/ai')
  })

  it('a person\'s check that runs while the automatic research rests reads as running, not paused', async () => {
    const { server } = await import('@/test/server')
    const { http, HttpResponse } = await import('msw')
    const run = { running: true, total: 40, done: 5, lines_total: 40, lines_done: 5, advisory: 0, proposals: 0, readings: 0, undecided: 0, failed: 0, stopped: null, by: 'admin', started_at: '2026-12-18T03:00:00Z', finished_at: null }
    server.use(http.get('*/api/v1/findings/possible/check', () => HttpResponse.json({ ready: true, reason: null, run, last_failure: null, paused_until: '2026-12-18T03:45:00Z' })))
    renderApp('/findings?tab=review')
    await review()
    const status = await screen.findByTestId('ai-status', {}, T)
    expect(await within(status).findByText('Your AI is checking 5 of 40', {}, T)).toBeInTheDocument()
    expect(within(status).queryByText(/Paused/)).toBeNull()
  })

  it('the last check says only what it decided: no line of zeros', async () => {
    const { server } = await import('@/test/server')
    const { http, HttpResponse } = await import('msw')
    const run = { running: false, total: 3, done: 3, lines_total: 0, lines_done: 0, advisory: 0, proposals: 0, undecided: 0, failed: 0, stopped: null, by: 'admin', started_at: '2026-12-08T01:00:00Z', finished_at: '2026-12-08T01:05:00Z' }
    server.use(http.get('*/api/v1/findings/possible/check', () => HttpResponse.json({ ready: true, reason: null, run })))
    const view = renderApp('/devices/a-rt02?tab=possible')
    await section()
    expect(screen.queryByTestId('check-run-line')).toBeNull()
    view.unmount()
    server.use(http.get('*/api/v1/findings/possible/check', () => HttpResponse.json({ ready: true, reason: null, run: { ...run, advisory: 2, undecided: 1 } })))
    renderApp('/devices/a-rt02?tab=possible')
    const line = await screen.findByTestId('check-run-line', {}, T)
    expect(line).toHaveTextContent(/2 decided from vendor advisories · 1 still maybe affected$/)
    expect(line.textContent).not.toMatch(/\b0 /)
  })
})

describe('Checking possible findings and the AI proposals', () => {
  it('"Check N with AI" runs in the background, the status line says how far it is, and the end says when suggestions wait', async () => {
    // The page reads the run every 2 s while it runs, and the box checks a few more at each read: the clock of those reads is fake and
    // jumps from one read to the next, so the test waits for what the page says, not for 2 s at a time.
    vi.useFakeTimers({ toFake: ['setInterval', 'clearInterval'] })
    onTestFinished(() => { vi.useRealTimers() })
    const before = possibleCounts()
    renderApp('/findings?tab=review')
    await review()
    const status = await screen.findByTestId('ai-status', {}, T)
    await userEvent.click(await within(status).findByRole('button', { name: `Check ${before.unchecked} with AI` }, T))
    expect(await within(status).findByText(/^Your AI is checking \d+ of \d+$/, {}, T)).toBeInTheDocument()
    for (let i = 0; i < 100 && !screen.queryByText(/^Check finished: /); i++) {
      await act(async () => { vi.advanceTimersByTime(2000); await new Promise((r) => setTimeout(r, 20)) })
    }
    expect(await screen.findByText(/^Check finished: /, {}, T)).toBeInTheDocument()
    vi.useRealTimers()
    await waitFor(() => expect(possibleCounts().unchecked).toBe(0), T)
    // nothing left to check: no "Check 0 with AI"
    await waitFor(() => expect(within(status).queryByRole('button', { name: /with AI$/ })).toBeNull(), T)
    expect(possibleCounts().proposals).toBeGreaterThan(before.proposals)
  })

  it('one device is checked on its own, from its row', async () => {
    const posts: unknown[] = []
    const { server } = await import('@/test/server')
    const seen = ({ request }: { request: Request }) => { if (request.method === 'POST' && request.url.endsWith('/findings/possible/check')) void request.clone().json().then((b: unknown) => posts.push(b)) }
    server.events.on('request:start', seen)
    renderApp('/findings?tab=review&show=checking')
    const s = await review()
    const rows = await within(s).findAllByTestId('device-row', {}, T)
    const rt = rows.find((r) => within(r).queryByRole('link', { name: 'RT-BACKUP' }))!
    await userEvent.click(within(rt).getByRole('button', { name: 'Check with AI' }))
    await waitFor(() => expect(posts).toEqual([{ device: 'a-rt02' }]), T)
    server.events.removeListener('request:start', seen)
  })

  it('without the AI assistant the status line says why and where to set it up', async () => {
    modulesStore.update((l) => l.map((m) => (m.id === 'ai' ? { ...m, enabled: false } : m)))
    renderApp('/findings?tab=review')
    const status = await screen.findByTestId('ai-status', {}, T)
    expect(await within(status).findByText(/needs the AI assistant on/, {}, T)).toBeInTheDocument()
    expect(within(status).getByRole('link', { name: 'Set up AI' })).toHaveAttribute('href', '/settings/ai')
    expect(within(status).queryByRole('button', { name: /^Check \d+/ })).toBeNull()
  })
})
