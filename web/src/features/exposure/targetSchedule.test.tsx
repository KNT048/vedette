// A target's schedule is easy to find: the next scan under the header on every tab, leading to the Scans tab's own Schedule section.
import { describe, expect, it } from 'vitest'
import { screen } from '@testing-library/react'
import { renderApp } from '@/test/render'

const T = { timeout: 4000 }

describe('a target\'s schedule', () => {
  it('the header says when the next scheduled scan starts and leads to the schedule', async () => {
    renderApp('/exposure/xt-14')
    expect(await screen.findByText(/^Next scan: /, undefined, T)).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Schedule' })).toHaveAttribute('href', expect.stringContaining('tab=scans#schedule'))
  })

  it('the Scans tab opens with a Schedule section above the scan history, and the header does not repeat the next scan', async () => {
    renderApp('/exposure/xt-14?tab=scans')
    expect(await screen.findByRole('heading', { name: 'Schedule' }, T)).toBeInTheDocument()
    expect(screen.getByRole('heading', { name: 'Scan history' })).toBeInTheDocument()
    expect(screen.queryByText(/^Next scan: /)).toBeNull()
    expect(await screen.findByText(/Next start: /, undefined, T)).toBeInTheDocument()
  })
})
