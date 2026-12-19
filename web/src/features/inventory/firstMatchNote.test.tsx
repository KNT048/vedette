import { describe, expect, it } from 'vitest'
import { render, screen } from '@testing-library/react'
import { http, HttpResponse } from 'msw'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { server } from '@/test/server'
import { FirstMatchNote } from './CheckState'
import type { FirstMatchCheck } from '@/features/findings/types'
import { fmtDateTime } from '@/lib/format'

// The device page says, under its empty Findings tab, where the one AI check of a line whose first match found no CVE stands: in plain
// words, with what became of each CVE the AI named, and that the AI never adds a finding itself. Nothing when there is no such check.
const at = new Date().toISOString()
type Check = Omit<FirstMatchCheck, 'why' | 'wait' | 'next_at' | 'final'> & Partial<Pick<FirstMatchCheck, 'why' | 'wait' | 'next_at' | 'final'>>
const show = (list: Check[]) => {
  const checks: FirstMatchCheck[] = list.map((c) => ({ why: null, wait: null, next_at: null, final: false, ...c }))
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

  // A provider that refused the request gave no answer: the line says so (never "a usable answer from your AI"), speaks of the
  // product (the question is shared by every device with the line), and says when Vedette asks again.
  it('says the provider refused the request and when Vedette asks again', async () => {
    const next = '2026-12-21T00:00:00Z'
    show([
      { line: 'TP-Link Archer AX53', version: '1.9.0', state: 'failed', name: null, said: null, at: null, cves: [], why: 'request_refused', wait: 'reads_used', next_at: next },
      { line: 'Acme Gate', version: '7.0', state: 'failed', name: null, said: null, at: null, cves: [], why: 'request_refused', final: true },
      { line: 'Acme Panel', version: '2.1', state: 'failed', name: null, said: null, at: null, cves: [], why: 'bad_format', next_at: next },
      { line: 'Acme Cam', version: '3.0', state: 'failed', name: null, said: null, at: null, cves: [], why: 'ai_failed' },
    ])
    const note = await screen.findByTestId('first-match')
    const lines = [...note.querySelectorAll('p')].map((p) => p.textContent ?? '')
    expect(lines[0]).toBe(`No CVE matched TP-Link Archer AX53 1.9.0. Your AI provider refused the request Vedette sent about this product; today's AI reads are used up, so Vedette asks again after ${fmtDateTime(next)}.`)
    expect(lines[1]).toContain('refused the request Vedette sent about this product; Vedette asks again after the next Vedette update, or when an administrator saves the AI profile the Explain findings task runs on or routes that task to another profile.')
    expect(lines[2]).toContain(`was not in the format Vedette needs; Vedette asks again after ${fmtDateTime(next)}.`)
    expect(lines[3]).toContain('did not answer the question about this product in time, or failed; Vedette asks again at its next check.')
    expect(note.textContent).not.toContain('usable answer')
  })

  it('says what holds a line not asked yet, and until when', async () => {
    const next = '2026-12-20T18:15:00Z'
    show([
      { line: 'Acme Gate', version: '7.0', state: 'waiting', name: null, said: null, at: null, cves: [], wait: 'provider_held', next_at: next },
      { line: 'Acme Panel', version: '2.1', state: 'waiting', name: null, said: null, at: null, cves: [], wait: 'budget_paused' },
      { line: 'Acme Cam', version: '3.0', state: 'waiting', name: null, said: null, at: null, cves: [], wait: 'share_used', next_at: next },
    ])
    const note = await screen.findByTestId('first-match')
    expect(note.textContent).toContain(`which product NVD lists it as, after ${fmtDateTime(next)}: your AI provider turned away its last background request.`)
    expect(note.textContent).toContain("once this month's AI budget allows.")
    // only the identification share is spent: never "today's AI reads are used up" while Settings, AI shows reads left
    expect(note.textContent).toContain('the AI reads set aside for identifying products today are used up.')
    expect(note.textContent).not.toContain("today's AI reads are used up")
  })

  it('says a call runs now, and a stop on the box side never blames the provider', async () => {
    show([
      { line: 'Acme Gate', version: '7.0', state: 'asking', name: null, said: null, at: null, cves: [] },
      { line: 'Acme Panel', version: '2.1', state: 'failed', name: null, said: null, at: null, cves: [], why: 'repeat_limit', next_at: '2026-12-21T00:00:00Z' },
    ])
    const note = await screen.findByTestId('first-match')
    const lines = [...note.querySelectorAll('p')].map((p) => p.textContent ?? '')
    expect(lines[0]).toBe('No CVE matched Acme Gate 7.0. Vedette is asking your AI now which product NVD lists it as.')
    expect(lines[1]).toContain('Vedette stopped its own question about this product after asking it too often today, and sent nothing;')
    expect(lines[1]).not.toMatch(/provider/)
  })

  it('shows nothing when no line waits for or had the check', async () => {
    show([])
    await new Promise((r) => setTimeout(r, 50))
    expect(screen.queryByTestId('first-match')).toBeNull()
  })
})
