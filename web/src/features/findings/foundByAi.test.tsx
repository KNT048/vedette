// A finding or an answer that rests on research other Vedette boxes shared says "Community" in every list, on the finding's page
// and in Review AI answers, never "Found by AI": the fix's chips count it apart.
import { describe, expect, it } from 'vitest'
import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { delay, http } from 'msw'
import { renderApp } from '@/test/render'
import { drawerOf, rowOf, suggestions } from './reviewKit'
import { server } from '@/test/server'
import { API } from '@/mocks/http'
import { aiFoundCheck } from '@/mocks/seed/findings'
import { records } from './modelMocks'
import type { PossibleCheck } from './types'

const T = { timeout: 8000 }
const COMMUNITY_ID = 'fv-pc01-community-1'
const COMMUNITY_CVE = 'CVE-2026-990020'

/** The check of a reading other boxes shared: the own reading of CVE n with the research marked community. */
function sharedCheck(): PossibleCheck {
  const own = aiFoundCheck(15)
  const reading = own.reading!
  const research = reading.research!
  return { ...own, key: 'k-community-1', model: null, reading: { ...reading, research: { ...research, tokens: 0,
    detail: { ...research.detail, mode: 'community', confidence: '', steps: [], community: { contributors: 3, vendor_domain: true } } } } }
}

/** A finding on PC-ACCOUNTS-01 the shared research opened, in the same fix block as the box's own AI finding fv-pc01-ai-15. */
function addCommunityFinding() {
  const own = records.get().find((r) => r.id === 'fv-pc01-ai-15')!
  records.update((all) => [...all, { ...own, id: COMMUNITY_ID, cve: COMMUNITY_CVE, ai_check: sharedCheck() }])
}

/** The device page's open findings, All, with the JDK 21 fix rows opened: the CVE rows of the box's own and the community's finding. */
async function jdkRows(extra = '') {
  renderApp(`/devices/a-pc01?tab=findings&status=all${extra}`)
  const list = await screen.findByRole('region', { name: 'Open findings by device' }, T)
  for (const b of await within(list).findAllByRole('button', { name: /Update Java 21 to 21\.0\.9/, expanded: false }, T)) await userEvent.click(b)
  const row = (cve: string) => within(list).getAllByRole('button').find((b) => b.textContent?.startsWith(cve))
  await waitFor(() => { if (!row(COMMUNITY_CVE) || !row('CVE-2026-250215')) throw new Error('rows') }, T)
  return { own: row('CVE-2026-250215')!, community: row(COMMUNITY_CVE)! }
}

describe('Community, in the lists', () => {
  it('on the device page a community row says "Community" and the box\'s own "Found by AI"; its drawer rejects the shared research', async () => {
    addCommunityFinding()
    const { own, community } = await jdkRows()
    expect(community).toHaveTextContent('Community')
    expect(community).not.toHaveTextContent('Found by AI')
    expect(own).toHaveTextContent('Found by AI')
    expect(own).not.toHaveTextContent('Community')
    // the row opens the finding's drawer: the reading's source and Reject
    await userEvent.click(community)
    const dlg = await screen.findByRole('dialog', {}, T)
    expect(await within(dlg).findByRole('button', { name: /^Reject/ }, T)).toBeInTheDocument()
  })

  it('while the finding\'s view loads, a community row already says "Community", never "Found by AI"', async () => {
    addCommunityFinding()
    server.use(http.get(`${API}/findings/${COMMUNITY_ID}/view`, async () => { await delay('infinite') }))
    const { community } = await jdkRows()
    expect(community).toHaveTextContent('Community')
    expect(community).not.toHaveTextContent('Found by AI')
  })

  it('the By fix card says "Community" beside the box\'s own count', async () => {
    addCommunityFinding()
    renderApp('/findings?status=all')
    const table = await screen.findByRole('region', { name: 'Open findings by fix' }, T)
    await userEvent.click(await within(table).findByRole('button', { name: /Update Java 21 to 21\.0\.9/ }, T))
    const card = (await within(table).findByRole('group', { name: 'Update Java 21 to 21.0.9' }, T))
    // the fix's own counts, beside its advisory, before any CVE row is read
    const actions = card.querySelector('.lt-more:last-child') as HTMLElement
    expect(await within(actions).findByText('Community', {}, T)).toBeInTheDocument()
    expect(within(actions).getByText(/^(Found by AI|\d+ found by AI)$/)).toBeInTheDocument() // the box's own: the no-fix AI finding is in this step too
  })
})

describe('Community, on the finding page', () => {
  it('says who shared it and where its quote is, and its reject names the shared research', async () => {
    addCommunityFinding()
    renderApp(`/findings/${COMMUNITY_ID}?tab=evidence`)
    const badge = await screen.findByTestId('ai-read', {}, T)
    expect(badge).toHaveTextContent('Community')
    expect(badge).not.toHaveTextContent(/AI read/)
    expect(within(badge).getByTestId('community-meta')).toHaveTextContent("Researched by 3 other Vedette boxes · Quote on the vendor's own site")
    expect(screen.getByRole('button', { name: 'Reject the shared research from mikrotik.example.com' })).toBeInTheDocument()
    // the evidence and What to do name the shared research, never "read by AI"
    const source = await screen.findByTestId('ai-read-source', {}, T)
    expect(source).toHaveTextContent("The vendor's page, from research other Vedette boxes shared")
    await userEvent.click(screen.getByRole('tab', { name: 'Summary' }))
    const fix = await screen.findByTestId('stored-fix', {}, T)
    expect(within(fix).getByTestId('ai-read-fix-source')).toHaveTextContent("Source: the vendor's page, from research other Vedette boxes shared, mikrotik.example.com")
    await userEvent.click(screen.getByRole('tab', { name: 'Fix' }))
    expect(await screen.findByText("The vendor's fix, from research other Vedette boxes shared")).toBeInTheDocument()
    expect(screen.queryByText(/read by AI/i)).toBeNull()
  })

  it('the box\'s own AI reading keeps "AI read" and no community line', async () => {
    renderApp('/findings/fv-pc01-ai-15?tab=evidence')
    const badge = await screen.findByTestId('ai-read', {}, T)
    expect(badge).toHaveTextContent('AI read mikrotik.example.com')
    expect(within(badge).queryByTestId('community-meta')).toBeNull()
  })
})

describe('Community, in the AI suggestions', () => {
  it('a shared answer says how many boxes shared it, in its drawer', async () => {
    renderApp('/findings?tab=review&show=confirm')
    const s = await suggestions()
    await waitFor(() => expect(rowOf(s, 'CVE-2026-250210')).toBeDefined(), T)
    const d = await drawerOf(s, 'CVE-2026-250210')
    expect(within(d).getByTestId('community-meta')).toHaveTextContent('Researched by 3 other Vedette boxes')
    await userEvent.keyboard('{Escape}')
    const own = await drawerOf(s, 'CVE-2026-250201')
    expect(within(own).queryByTestId('community-meta')).toBeNull()
  })
})
