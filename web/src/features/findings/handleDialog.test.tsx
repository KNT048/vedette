// "Close…": a press with nothing ticked says so beside the list; the button is never greyed for it.
import { describe, expect, it } from 'vitest'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { QueryClientProvider } from '@tanstack/react-query'
import { MemoryRouter } from 'react-router'
import { makeQueryClient } from '@/app/App'
import { HandleDialog } from './HandleDialog'

describe('HandleDialog', () => {
  it('pressing with no finding ticked says what is missing', async () => {
    const u = userEvent.setup()
    render(
      <QueryClientProvider client={makeQueryClient()}>
        <MemoryRouter>
          <HandleDialog device={{ id: 'a-1', name: 'NAS', ip: null, kind: 'nas', added: false, ignored: false, public: null }} rows={[{ id: 'f-1', cve: 'CVE-2022-27593' }, { id: 'f-2', cve: 'CVE-2024-21762' }]} onClose={() => {}} />
        </MemoryRouter>
      </QueryClientProvider>,
    )
    for (const box of screen.getAllByRole('checkbox')) await u.click(box)
    await u.click(screen.getByRole('button', { name: 'Close finding' }))
    expect(screen.getByText('Tick at least one finding.')).toBeInTheDocument()
  })
})
