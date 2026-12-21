import { describe, expect, it } from 'vitest'
import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { PairsLine, type DevicePairsValue } from './PairsLine'

// The device page says how many CVEs name the device's software, in parts that add up to it (decided, not decided with a click that
// lists the reasons with the coverage page's labels, older than the reporting window), each only when there is one, and when the last
// full check counted them. Never an "affected" or "exploited" count, never "all decided" beside CVEs older than the window, and
// nothing when no CVE names it.
const asOf = new Date(Date.now() - 3600_000).toISOString()
const pairs = (p: Partial<DevicePairsValue> = {}): DevicePairsValue => ({
  named: 12, undecided: 3, outside_window: 4, as_of: asOf,
  causes: [{ cause: 'rows_name_other_release', count: 2 }, { cause: 'exact_version_row', count: 1 }], ...p,
})

describe('the pairs line', () => {
  it('splits the CVEs into parts that add up and lists the reasons the undecided ones have', async () => {
    render(<PairsLine pairs={pairs()} />)
    const line = screen.getByTestId('pairs-line')
    expect(line.textContent).toContain("12 CVEs name this device's software: 5 decided, 3 not decided, 4 older than the reporting window, not checked.")
    expect(line.textContent).toContain('As of the last full check')
    expect(line.textContent).not.toMatch(/affected|exploited|all decided/i)
    await userEvent.click(within(line).getByRole('button', { name: '3 not decided' }))
    const causes = await screen.findByTestId('pairs-causes')
    expect(causes.textContent).toContain('Data names other releases only2')
    expect(causes.textContent).toContain('The data lists exactly this version; no fixed release is known1')
  })
  it('names only the parts there are: a printer whose CVEs are all older than the window', () => {
    render(<PairsLine pairs={pairs({ named: 3, undecided: 0, outside_window: 3, causes: [] })} />)
    expect(screen.getByTestId('pairs-line').textContent).toContain("3 CVEs name this device's software: 3 older than the reporting window, not checked.")
    expect(screen.getByTestId('pairs-line').textContent).not.toMatch(/decided/)
    expect(screen.queryByRole('button')).toBeNull()
  })
  it('says nothing when no CVE names the software', () => {
    const { container } = render(<PairsLine pairs={pairs({ named: 0, undecided: 0, outside_window: 0, causes: [] })} />)
    expect(container.textContent).toBe('')
  })
})
