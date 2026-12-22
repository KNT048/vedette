// S-LOG-1: an address listed as "syslog from an address that is not a source" can be ignored and shown again.
import { describe, expect, it } from 'vitest'
import { screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { renderApp } from '@/test/render'

const TITLE = 'Syslog from an address that is not a source'
const T = { timeout: 8000 }

describe('ignoring a syslog address', () => {
  it('Ignore takes it out of the notice, Undo ignore brings it back', async () => {
    renderApp('/logs?tab=sources')
    await userEvent.click(await screen.findByRole('button', { name: 'Ignore 192.168.10.3' }, T))
    await waitFor(() => expect(screen.queryByText(TITLE)).toBeNull())
    await userEvent.click(screen.getByRole('button', { name: 'Show 1 ignored address' }))
    await userEvent.click(screen.getByRole('button', { name: 'Stop ignoring 192.168.10.3' }))
    expect(await screen.findByText(TITLE)).toBeInTheDocument()
  })
})
