// An older CVE with no evidence of exploitation (CveRow.older) says so on its row ("Older CVE", never "possible": the version is
// affected), and the fix it is listed under counts them, on the device page and By fix alike.
import { describe, expect, it } from 'vitest'
import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { render } from '@testing-library/react'
import { MemoryRouter } from 'react-router'
import { renderApp } from '@/test/render'
import { CveList } from '@/components/common/status'
import { records } from './modelMocks'

const T = { timeout: 8000 }
const ID = 'fv-web01-mongo-1'
const CVE = 'CVE-2026-127310'

function markOlder() {
  records.update((all) => all.map((r) => (r.id === ID ? { ...r, older: true } : r)))
}

describe('Older CVEs in the lists', () => {
  it('on the device page the row says "Older CVE" and its fix counts it', async () => {
    markOlder()
    renderApp('/devices/a-web01?tab=findings&status=all')
    const list = await screen.findByRole('region', { name: 'Open findings by device' }, T)
    await userEvent.click(await within(list).findByRole('button', { name: /MongoDB/, expanded: false }, T))
    const row = () => within(list).getAllByRole('button').find((b) => b.textContent?.startsWith(CVE))
    await waitFor(() => { if (!row()) throw new Error('row') }, T)
    expect(row()).toHaveTextContent('Older CVE')
    expect(row()).not.toHaveTextContent(/possible/i)
    expect(within(list).getByTestId('older-count')).toHaveTextContent(/^1 of these is an older CVE, published before /)
    // the fix's most urgent CVE is named as such, never a bare "because of" that reads as the reason the CVEs are older
    expect(within(list).getByTestId('older-count').parentElement!.textContent).not.toMatch(/because of/)
  })

  it('a row of a CVE that is not older carries no tag, and its fix no count', async () => {
    renderApp('/devices/a-web01?tab=findings&status=all')
    const list = await screen.findByRole('region', { name: 'Open findings by device' }, T)
    await userEvent.click(await within(list).findByRole('button', { name: /MongoDB/, expanded: false }, T))
    const row = () => within(list).getAllByRole('button').find((b) => b.textContent?.startsWith(CVE))
    await waitFor(() => { if (!row()) throw new Error('row') }, T)
    expect(row()).not.toHaveTextContent('Older CVE')
    expect(within(list).queryByTestId('older-count')).toBeNull()
  })

  it('the By fix card counts the older CVEs of every device', async () => {
    markOlder()
    renderApp('/findings?status=all')
    const table = await screen.findByRole('region', { name: 'Open findings by fix' }, T)
    await userEvent.click(await within(table).findByRole('button', { name: /MongoDB/ }, T))
    expect(await within(table).findByTestId('older-count', {}, T)).toHaveTextContent(/^1 of these is an older CVE, published before /)
  })
})

// The device page's fix block keeps the server's order of its rows (urgency, EPSS, the newer CVE, then severity): an older tier-5 CVE
// with EPSS 0.4 above a tier-5 one with EPSS 0.01 even when that one is critical.
describe('CveList, ordered', () => {
  it('keeps the order it is given instead of the most severe first', () => {
    const items = [
      { cve: 'CVE-2026-3', status: 'public_exploit' as const, severity: { score: 5.0, band: 'medium' as const } },
      { cve: 'CVE-2022-5', status: 'update_recommended' as const, severity: { score: 6.0, band: 'medium' as const } },
      { cve: 'CVE-2026-6', status: 'update_recommended' as const, severity: { score: 9.8, band: 'critical' as const } },
    ]
    const { container } = render(<MemoryRouter><CveList rows ordered all label="CVEs" items={items} /></MemoryRouter>)
    const shown = [...container.querySelectorAll('li')].map((li) => li.textContent?.match(/CVE-\d+-\d+/)?.[0])
    expect(shown).toEqual(['CVE-2026-3', 'CVE-2022-5', 'CVE-2026-6'])
  })
})
