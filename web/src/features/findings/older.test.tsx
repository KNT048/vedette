// An older CVE with no evidence of exploitation (CveRow.older) says so on its row ("Older CVE", never "possible": the version is
// affected), and the fix it is listed under counts them, on the device page and By fix alike.
import { describe, expect, it } from 'vitest'
import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { renderApp } from '@/test/render'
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
