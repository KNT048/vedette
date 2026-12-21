import { describe, expect, it } from 'vitest'
import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { PairsLine, type DevicePairsValue } from './PairsLine'

// The device page says how many CVEs name the device's software, how many are not decided (a click lists the reasons, with the
// coverage page's labels), how many of those are exploited, how many are older than the reporting window, and when the last full check
// stored them. Never an "affected" count, and nothing when no CVE names it.
const asOf = new Date(Date.now() - 3600_000).toISOString()
const pairs = (p: Partial<DevicePairsValue> = {}): DevicePairsValue => ({
  named: 12, undecided: 3, undecided_exploited: 1, outside_window: 4, as_of: asOf,
  causes: [{ cause: 'rows_name_other_release', count: 2 }, { cause: 'list_incomplete', count: 1 }], ...p,
})

describe('the pairs line', () => {
  it('counts the CVEs and lists the reasons the undecided ones have', async () => {
    render(<PairsLine pairs={pairs()} />)
    const line = screen.getByTestId('pairs-line')
    expect(line.textContent).toContain("12 CVEs name this device's software.")
    expect(line.textContent).toContain('1 of them is exploited.')
    expect(line.textContent).toContain('4 are older than the reporting window.')
    expect(line.textContent).toContain('As of the last full check')
    expect(line.textContent).not.toMatch(/affected/i)
    await userEvent.click(within(line).getByRole('button', { name: '3 not decided.' }))
    const causes = await screen.findByTestId('pairs-causes')
    expect(causes.textContent).toContain('Data names other releases only2')
    expect(causes.textContent).toContain('Outside a list that is not complete1')
  })
  it('says nothing when no CVE names the software', () => {
    const { container } = render(<PairsLine pairs={pairs({ named: 0, undecided: 0, undecided_exploited: 0, outside_window: 0, causes: [] })} />)
    expect(container.textContent).toBe('')
  })
  it('has no button when every CVE is decided', () => {
    render(<PairsLine pairs={pairs({ undecided: 0, undecided_exploited: 0, causes: [] })} />)
    expect(screen.getByTestId('pairs-line').textContent).toContain('All decided.')
    expect(screen.queryByRole('button')).toBeNull()
  })
})
