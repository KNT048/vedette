// CVEs checked again after an update their line already needs: in no group of Needs review, one folded line under the list opens them per
// device and software with the update they wait for, and By fix links there. Each CVE is still answered.
import { describe, expect, it } from 'vitest'
import { screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { renderApp } from '@/test/render'
import { suggestions } from './reviewKit'
import { possibleCounts } from './possibleMocks'

const T = { timeout: 8000 }
const section = () => screen.findByRole('region', { name: 'Maybe affected' }, T)
const fold = async (root: HTMLElement) => within(root).findByTestId('checked-again', {}, T)
async function openFold(root: HTMLElement) {
  const box = await fold(root)
  await userEvent.click(within(box).getByRole('button', { name: /checked again after updates/ }))
  return box
}
const lines = (box: HTMLElement) => within(box).getAllByTestId('covered-line')

describe('CVEs an update covers', () => {
  it('are in no group: folded under the list, and never an item that needs a person', async () => {
    expect(possibleCounts().deferred).toBe(8)
    expect(possibleCounts().groups.update).toBe(8)
    renderApp('/findings?tab=review&show=you')
    const s = await suggestions()
    const box = await fold(s)
    // the helper that opens every device and line opened it too
    expect(within(box).getByRole('button', { name: '8 more CVEs are checked again after updates that are already due' })).toHaveAttribute('aria-expanded', 'true')
    expect(within(s).queryByText(/covered by/i)).toBeNull()
    expect(box).toHaveTextContent('WordPress website already needs an update to 7.1.5; Vedette checks again after it.')
    expect(box).toHaveTextContent('Video Recorder Firmware has no fix on this release line: move to a supported release.')
  })

  it('each CVE keeps its answers and has no button to research it again', async () => {
    renderApp('/findings?tab=review')
    const s = await suggestions()
    const box = await fold(s)
    const wp = lines(box).find((l) => l.textContent?.includes('7.1.5'))!
    expect(within(wp).getAllByRole('button', { name: /^Mark / })).toHaveLength(5)
    expect(within(wp).queryByRole('button', { name: /deeper/i })).toBeNull()
  })

  it('are reached from their update in By fix, which opens them', async () => {
    renderApp('/findings?status=all')
    const table = await screen.findByRole('region', { name: 'Open findings by fix' }, T)
    await userEvent.click(await within(table).findByRole('button', { name: /Update WordPress/ }, T))
    const covered = await screen.findByTestId('fix-covered', {}, T)
    expect(covered).toHaveTextContent('+ 5 checked again after it')
    await userEvent.click(covered)
    expect(await screen.findByRole('button', { name: /checked again after updates/, expanded: true }, T)).toBeInTheDocument()
  })

  it('stay out of Home\'s items for a person', async () => {
    const c = possibleCounts()
    renderApp('/')
    expect(await screen.findByRole('link', { name: `${c.groups.you} items only you can settle` }, T)).toHaveAttribute('href', '/findings?tab=review&show=you')
    expect(screen.queryByRole('link', { name: /maybe-affected CVE/ })).toBeNull()
  })

  it('a device page folds its own under its list', async () => {
    renderApp('/devices/a-web01?tab=possible')
    const s = await section()
    const box = await openFold(s)
    expect(lines(box).some((l) => l.textContent?.includes('7.1.5'))).toBe(true)
    expect(within(box).getByRole('link', { name: 'See the updates in By fix' })).toHaveAttribute('href', '/devices/a-web01?tab=findings')
  })
})
