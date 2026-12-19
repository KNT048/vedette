import { describe, expect, it } from 'vitest'
import { render, screen } from '@testing-library/react'
import { http, HttpResponse } from 'msw'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { server } from '@/test/server'
import { FirstMatchNote } from './CheckState'
import type { FirstMatchCheck } from '@/features/findings/types'

// The device page says, under its empty Findings tab, where the one AI check of a line whose first match found no CVE stands: in plain
// words, with what became of each CVE the AI named, and that the AI never adds a finding itself. Nothing when there is no such check.
const at = new Date().toISOString()
const show = (checks: FirstMatchCheck[]) => {
  server.use(http.get('*/api/v1/findings/devices/:id/first-match', () => HttpResponse.json({ checks })))
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  return render(<QueryClientProvider client={qc}><FirstMatchNote device="a-fm" /></QueryClientProvider>)
}

describe('the first-match note', () => {
  it('says what the AI linked and what became of the CVEs it named', async () => {
    show([{ line: 'Grandstream Desk Phone Firmware', version: '1.0.4.152', state: 'linked', name: 'grandstream:gxp1610_firmware', said: null, at,
      cves: [{ cve: 'CVE-2026-2329', state: 'listed' }, { cve: 'CVE-2026-90011', state: 'not_held' }] }])
    const note = await screen.findByTestId('first-match')
    expect(note.textContent).toContain("Your AI linked it to NVD's grandstream:gxp1610_firmware")
    expect(note.textContent).toContain('CVE-2026-2329 (checked against this version)')
    expect(note.textContent).toContain("CVE-2026-90011 (not in Vedette's data yet)")
    expect(note.textContent).toContain('never adds a finding by itself')
  })

  it('says a name NVD does not list was not kept, and that the AI will be asked while it waits', async () => {
    show([
      { line: 'Acme Panel', version: '2.1', state: 'not_in_dictionary', name: null, said: 'acme:panel_x', at, cves: [] },
      { line: 'Acme Gate', version: '7.0', state: 'waiting', name: null, said: null, at: null, cves: [] },
    ])
    const note = await screen.findByTestId('first-match')
    expect(note.textContent).toContain('Your AI named acme:panel_x, but NVD lists no such product, so nothing was kept.')
    expect(note.textContent).toContain('Vedette will ask your AI once')
  })

  it('says a later name for another version is not the one kept', async () => {
    show([{ line: 'Acme Cam', version: '2.0', state: 'already_linked', name: 'acme:cam_x_firmware', said: 'acme:cam_y_firmware', at, cves: [] }])
    const note = await screen.findByTestId('first-match')
    expect(note.textContent).toContain("Your AI named acme:cam_y_firmware for this version, but Vedette keeps NVD's acme:cam_x_firmware")
  })

  it('shows nothing when no line waits for or had the check', async () => {
    show([])
    await new Promise((r) => setTimeout(r, 50))
    expect(screen.queryByTestId('first-match')).toBeNull()
  })
})
