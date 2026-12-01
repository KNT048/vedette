// A finding or an answer that rests on research other Vedette boxes shared says "From the community" in every list, on the finding's page
// and in Review AI answers, never "Found by your AI": the fix's chips count it apart, and an answer whose shared research was withdrawn
// cannot be ticked or confirmed.
import { describe, expect, it } from 'vitest'
import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { delay, http } from 'msw'
import { renderApp } from '@/test/render'
import { server } from '@/test/server'
import { API } from '@/mocks/http'
import { aiFoundCheck } from '@/mocks/seed/findings'
import { records } from './modelMocks'
import { checks } from './possibleMocks'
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
    detail: { ...research.detail, mode: 'community', confidence: '', steps: [], community: { contributors: 3, vendor_domain: true, withdrawn: null } } } } }
}

/** A finding on PC-ACCOUNTS-01 the shared research opened, in the same fix block as the box's own AI finding fv-pc01-ai-15. */
function addCommunityFinding() {
  const own = records.get().find((r) => r.id === 'fv-pc01-ai-15')!
  records.update((all) => [...all, { ...own, id: COMMUNITY_ID, cve: COMMUNITY_CVE, ai_check: sharedCheck() }])
}

const jdkBlock = async () => {
  const toggles = await screen.findAllByRole('button', { name: /^Show or hide the CVEs of Update Eclipse Temurin JDK 21 21\.0\.7 → 21\.0\.9/ }, T)
  return toggles[0]!.closest('article')!
}

describe('From the community, in the lists', () => {
  it('the fix block counts the box\'s own AI findings and the community\'s apart, and each row says which', async () => {
    addCommunityFinding()
    renderApp('/devices/a-pc01?tab=findings')
    const block = await jdkBlock()
    expect(within(block).getByText('Found by your AI')).toBeInTheDocument() // one of the box's own
    const chip = within(block).getByText('From the community')
    expect(chip.closest('[title]')).toHaveAttribute('title', expect.stringMatching(/^Research shared by other Vedette boxes is behind one of these findings/))
    expect(within(block).queryByText(/^2 found by your AI$/)).toBeNull()
    await userEvent.click(within(block).getAllByRole('button', { name: /^Show or hide the CVEs of/ })[0]!)
    await waitFor(() => expect(within(block).getAllByTestId('found-by-ai')).toHaveLength(2), T)
    const mark = await waitFor(() => {
      const m = within(block).getAllByTestId('found-by-ai').find((x) => within(x).queryByRole('button', { name: `Not right: ${COMMUNITY_CVE} from the community` }))
      if (!m) throw new Error('no community mark yet')
      return m
    }, T)
    expect(mark).toHaveTextContent('From the community')
    expect(mark).not.toHaveTextContent('Found by your AI')
    expect(within(mark).getByRole('link', { name: /Source page/ })).toHaveAttribute('href', expect.stringMatching(/^https:/))
    expect(within(mark).getByRole('button', { name: /^Not right: / })).toHaveAttribute('title', expect.stringMatching(/^Rejects this shared research on this box/))
    // the box's own finding keeps its chip
    const own = within(block).getAllByTestId('found-by-ai').find((x) => x !== mark)!
    expect(own).toHaveTextContent('Found by your AI')
    expect(own).not.toHaveTextContent('From the community')
  })

  it('while the finding\'s view loads, a community row already says "From the community", never "Found by your AI"', async () => {
    addCommunityFinding()
    server.use(http.get(`${API}/findings/${COMMUNITY_ID}/view`, async () => { await delay('infinite') }))
    renderApp('/devices/a-pc01?tab=findings')
    const block = await jdkBlock()
    await userEvent.click(within(block).getAllByRole('button', { name: /^Show or hide the CVEs of/ })[0]!)
    const marks = await waitFor(() => { const m = within(block).getAllByTestId('found-by-ai'); if (m.length < 2) throw new Error('marks'); return m }, T)
    expect(marks.filter((m) => m.textContent === 'From the community')).toHaveLength(1)
    expect(marks.filter((m) => /Found by your AI/.test(m.textContent ?? ''))).toHaveLength(1)
  })

  it('the By fix card says "From the community" beside the box\'s own count', async () => {
    addCommunityFinding()
    renderApp('/findings?tab=fix')
    const card = await screen.findByRole('article', { name: /Update Eclipse Temurin JDK 21 21\.0\.7 → 21\.0\.9$/ }, T)
    expect(within(card).getByText('From the community')).toBeInTheDocument()
    expect(within(card).getByText('Found by your AI')).toBeInTheDocument()
  })
})

describe('From the community, on the finding page', () => {
  it('says who shared it and where its quote is, and its reject names the shared research', async () => {
    addCommunityFinding()
    renderApp(`/findings/${COMMUNITY_ID}`)
    const badge = await screen.findByTestId('ai-read', {}, T)
    expect(badge).toHaveTextContent('From the community')
    expect(badge).not.toHaveTextContent(/Read by AI/)
    expect(within(badge).getByTestId('community-meta')).toHaveTextContent("Researched by 3 other Vedette boxes · Quote on the vendor's own site")
    expect(screen.getByRole('button', { name: 'Reject the shared research from mikrotik.example.com' })).toBeInTheDocument()
  })

  it('the box\'s own AI reading keeps "Read by AI" and no community line', async () => {
    renderApp('/findings/fv-pc01-ai-15')
    const badge = await screen.findByTestId('ai-read', {}, T)
    expect(badge).toHaveTextContent('Read by AI from mikrotik.example.com')
    expect(within(badge).queryByTestId('community-meta')).toBeNull()
  })
})

describe('From the community, in Review AI answers', () => {
  const sharedKey = () => Object.values(checks.get()).find((c) => c.reading?.research?.detail.mode === 'community')!.key
  const rowOf = async (cve: string) => (await screen.findAllByTestId('review-row', {}, T)).find((r) => r.textContent?.includes(cve))!

  it('a shared answer says how many boxes shared it', async () => {
    renderApp('/findings?tab=review')
    const row = await rowOf('CVE-2026-250210')
    expect(within(row).getByTestId('community-meta')).toHaveTextContent('Researched by 3 other Vedette boxes')
    expect(within(await rowOf('CVE-2026-250201')).queryByTestId('community-meta')).toBeNull()
  })

  it('an answer whose shared research was withdrawn says so and cannot be ticked or confirmed', async () => {
    const key = sharedKey()
    checks.update((all) => {
      const c = all[key]!
      const r = c.reading!.research!
      return { ...all, [key]: { ...c, reading: { ...c.reading!, research: { ...r, detail: { ...r.detail, community: { ...r.detail.community!, withdrawn: '2026-11-30T08:00:00Z' } } } } } }
    })
    renderApp('/findings?tab=review')
    const row = await rowOf('CVE-2026-250210')
    expect(within(row).getByTestId('review-withdrawn')).toHaveTextContent(/^Withdrawn from the shared feed/)
    expect(within(row).getByRole('button', { name: /^Confirm: CVE-2026-250210/ })).toBeDisabled()
    expect(within(row).getByRole('button', { name: /^Not right: CVE-2026-250210/ })).toBeEnabled()
    const tick = screen.getByRole('checkbox', { name: /^Select CVE-2026-250210 on / })
    expect(tick).toBeDisabled()
    // "Select all" leaves it out
    await userEvent.click(screen.getByRole('checkbox', { name: /^Select all \d+$/ }))
    expect(tick).not.toBeChecked()
  })
})
