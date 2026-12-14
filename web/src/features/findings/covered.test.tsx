// CVEs an update their line already needs covers: kept out of the Maybe affected list and out of "still unknown", shown as one closed
// row per device and software that says what the update is, and listed under that update in By fix. Each CVE is still answered.
import { describe, expect, it } from 'vitest'
import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { renderApp } from '@/test/render'
import { suggestions } from './reviewKit'
import { possibleCounts, reviewCount } from './possibleMocks'

const T = { timeout: 8000 }
const section = () => screen.findByRole('region', { name: 'Maybe affected' }, T)
async function openAll(root: HTMLElement) {
  for (let i = 0; i < 6; i++) {
    const closed = within(root).queryAllByRole('button').filter((b) => (b.getAttribute('aria-expanded') === 'false' && !b.hasAttribute('aria-haspopup')) || /^Show all /.test(b.textContent ?? ''))
    if (!closed.length) return
    for (const b of closed) await userEvent.click(b)
  }
}
const rowOf = (root: HTMLElement, cve: string) => within(root).queryAllByRole('button', { name: /^Open CVE-/ }).map((b) => b.closest('.lt-cve') as HTMLElement).find((r) => r.textContent?.includes(cve))

describe('CVEs an update covers', () => {
  it('are counted apart: they wait for data, never in Needs you', async () => {
    expect(possibleCounts().deferred).toBe(8)
    renderApp('/findings?tab=review&show=you')
    const s = await suggestions()
    expect(rowOf(s, 'CVE-2026-900301')).toBeUndefined()
    await userEvent.click(screen.getByRole('radio', { name: /^Waiting for data/ }))
    await openAll(s)
    await waitFor(() => expect(rowOf(s, 'CVE-2026-900301')).toBeDefined(), T)
  })

  it('a CVE with an update target says what it is, in its row and its drawer, with its answers and no button to research it again', async () => {
    renderApp('/findings?tab=review&show=waiting')
    const s = await suggestions()
    const wp = await waitFor(() => { const r = within(s).queryAllByRole('button', { name: /^Open CVE-/ }).map((b) => b.closest('.lt-cve') as HTMLElement).filter((x) => x.textContent?.includes('Covered by the update to 7.1.5')); if (!r.length) throw new Error('rows'); return r }, T)
    expect(wp).toHaveLength(5)
    expect(within(wp[0]!).getByRole('button', { name: /^Mark / })).toBeInTheDocument()
    expect(within(wp[0]!).queryByRole('button', { name: /deeper/i })).toBeNull()
    await userEvent.click(within(wp[0]!).getByRole('button', { name: /^Open CVE-/ }))
    const d = await screen.findByRole('dialog', {}, T)
    expect(within(d).getByTestId('possible-covered')).toHaveTextContent('WordPress website already needs an update to 7.1.5; Vedette checks again after it.')
  })

  it('a CVE with no fix on its release line says to move to a supported release', async () => {
    renderApp('/findings?tab=review&show=waiting')
    const s = await suggestions()
    const row = await waitFor(() => { const r = within(s).queryAllByRole('button', { name: /^Open CVE-/ }).map((b) => b.closest('.lt-cve') as HTMLElement).find((x) => x.textContent?.includes('Needs a supported release')); if (!r) throw new Error('row'); return r }, T)
    await userEvent.click(within(row).getByRole('button', { name: /^Open CVE-/ }))
    const d = await screen.findByRole('dialog', {}, T)
    expect(within(d).getByTestId('possible-covered')).toHaveTextContent('Video Recorder Firmware has no fix on this release line: move to a supported release.')
  })

  it('are listed under their update in By fix, not as a number of their own', async () => {
    renderApp('/findings?status=all')
    const table = await screen.findByRole('region', { name: 'Open findings by fix' }, T)
    await userEvent.click(await within(table).findByRole('button', { name: /Update WordPress/ }, T))
    const covered = await screen.findByTestId('fix-covered', {}, T)
    expect(covered).toHaveTextContent('+ 5 CVEs covered by an update')
    await userEvent.click(covered) // they wait for data, under Needs review
    expect(await screen.findByRole('radio', { name: /^Waiting for data/, checked: true }, T)).toBeInTheDocument()
  })

  it('stay out of Home\'s "CVEs to check by hand"', async () => {
    const c = possibleCounts()
    renderApp('/')
    const unknown = c.possible - reviewCount() // the Maybe affected tab's own headline
    expect(await screen.findByRole('link', { name: `${unknown} maybe-affected CVEs` }, T)).toHaveAttribute('href', '/findings?tab=possible')
  })

  it('a device page lists its covered CVEs as waiting for data, each with the update in a few words', async () => {
    renderApp('/devices/a-web01?tab=possible')
    const s = await section()
    await userEvent.click(await within(s).findByRole('radio', { name: /^Waiting for data/ }, T))
    await openAll(s)
    await waitFor(() => expect(within(s).queryAllByRole('button', { name: /^Open CVE-/ }).filter((b) => b.closest('.lt-cve')?.textContent?.includes('Covered by the update to'))).toHaveLength(5), T)
  })
})
