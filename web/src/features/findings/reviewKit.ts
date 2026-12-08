// Test helpers for Findings › Needs review: its devices and lines start closed, a CVE's detail is its drawer.
import { screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

const T = { timeout: 8000 }

export const review = () => screen.findByRole('region', { name: 'Needs review' }, T)

/** Opens every closed device and line in `root`, and every "Show all" (menus stay closed). */
export async function openAll(root: HTMLElement) {
  for (let i = 0; i < 6; i++) {
    const closed = within(root).queryAllByRole('button').filter((b) => (b.getAttribute('aria-expanded') === 'false' && !b.hasAttribute('aria-haspopup')) || /^Show all /.test(b.textContent ?? ''))
    if (!closed.length) return
    for (const b of closed) await userEvent.click(b)
  }
}

/** The CVE rows shown in `root`. */
export const cveRows = (root: HTMLElement) => within(root).queryAllByRole('button', { name: /^Open CVE-/ }).map((b) => b.closest('.lt-cve') as HTMLElement)
export const rowOf = (root: HTMLElement, cve: string) => cveRows(root).find((r) => r.textContent?.includes(cve))

/** A CVE's drawer. */
export async function drawerOf(root: HTMLElement, cve: string) {
  await userEvent.click(within(root).getByRole('button', { name: `Open ${cve}` }))
  return screen.findByRole('dialog', { name: cve }, T)
}

/** The AI suggestions, every device and line open. */
export async function suggestions() {
  const s = await review()
  await screen.findAllByTestId('device-row', {}, T)
  await openAll(s)
  return s
}
