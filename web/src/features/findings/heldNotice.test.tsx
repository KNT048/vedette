// A held finding says why it stays open where it is read (S-MIT-1): after an update, the version the device runs now, the fix the vendor
// states and the line it names, with "Confirm patched…" for this one finding (a person's handling through the Close dialog); any other
// hold says its cause, with no offer of its own (Close… in the header handles it).
import { describe, expect, it } from 'vitest'
import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { renderApp } from '@/test/render'
import { server } from '@/test/server'
import type { FindingRecord } from '@/mocks/seed/findings'
import type { Held } from './types'
import { records, unhandled } from './modelMocks'

const T = { timeout: 8000 }
const AT = '2026-12-01T08:00:00.000Z'
const MOVED = 'The device now runs FRRouting 10.5.7, past 10.5.6, the release the CVE record states fixes the 10.5 line (Vedette found 10.5.3 affected). The record lists one range per release line, not every affected release, so Vedette does not take it as proof and keeps the finding open until you confirm it is patched.'

/** An open finding on RT-BACKUP the data no longer detects, held by `held`. */
function finding(n: number, held: Held): FindingRecord {
  return {
    id: `fv-hn-${n}`, asset_id: 'a-rt02', cve: `CVE-2026-1701${n}`, software: { id: `s-hn-${n}`, name: 'FRRouting', version: '10.5.7' },
    verified: 'device', basis: 'device_version', verified_by: null, verified_at: AT,
    fix: { key: `hn|${n}`, kind: 'update', product: 'FRRouting', version: '10.5.6', ref: null, url: null },
    ...unhandled, layer: 5, urgency_at: AT, reasons: [], internet: null, first_seen: AT, last_seen: AT, reopened: null, events: [], other_hardware: null, held,
  }
}

/** The bodies of POST /findings/handle sent while it listens. */
function handleBodies() {
  const sent: Promise<Record<string, unknown>>[] = []
  const on = ({ request }: { request: Request }) => { if (request.method === 'POST' && new URL(request.url).pathname.endsWith('/findings/handle')) sent.push(request.clone().json()) }
  server.events.on('request:start', on)
  return { all: () => Promise.all(sent), stop: () => server.events.removeListener('request:start', on) }
}

describe('a held finding says why it stays open', () => {
  it('after an update: what the device runs now and the vendor\'s line, with Confirm patched for this finding', async () => {
    records.update((l) => [...l, finding(1, { cause: 'no_proof', at: AT, note: MOVED, version: '10.5.7' })])
    renderApp('/findings/fv-hn-1')
    const notice = await screen.findByTestId('held-notice', {}, T)
    expect(notice).toHaveTextContent('Kept open after the update to 10.5.7')
    expect(notice).toHaveTextContent(MOVED)
    await userEvent.click(within(notice).getByRole('button', { name: 'Confirm patched: CVE-2026-17011 on RT-BACKUP' }))
    const dlg = await screen.findByRole('dialog', { name: 'Confirm CVE-2026-17011 patched' }, T)
    expect(within(dlg).getByRole('radio', { name: /Patched/ })).toBeChecked()
    const sent = handleBodies()
    try {
      await userEvent.click(within(dlg).getByRole('button', { name: 'Close as patched' }))
      expect(await sent.all()).toEqual([expect.objectContaining({ ids: ['fv-hn-1'], resolution: 'patched' })])
      await expect.poll(() => records.get().find((r) => r.id === 'fv-hn-1')?.resolution, T).toBe('patched')
    } finally { sent.stop() }
    await waitFor(() => expect(screen.queryByTestId('held-notice')).toBeNull(), T)
  })

  it('any other hold says its cause and offers nothing of its own', async () => {
    records.update((l) => [...l, finding(2, { cause: 'line_not_stated', at: AT, note: null, version: null })])
    renderApp('/findings/fv-hn-2')
    const notice = await screen.findByTestId('held-notice', {}, T)
    expect(notice).toHaveTextContent('Kept open: no longer seen, not proven fixed')
    expect(notice).toHaveTextContent('Vedette no longer detects it, but no fix is stated for this release line')
    expect(within(notice).queryByRole('button', { name: /Confirm/ })).toBeNull()
  })
})
