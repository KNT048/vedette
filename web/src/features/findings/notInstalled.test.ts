import { createElement, type ReactNode } from 'react'
import { describe, expect, it } from 'vitest'
import type { TFunction } from 'i18next'
import { act, renderHook } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { http, HttpResponse } from 'msw'
import { server } from '@/test/server'
import { sessionStore } from '@/mocks/stores'
import { keptBy, keptText, useNotInstalled, type NotInstalledOutcome } from './notInstalled'

// Inventory INV-41 (6), findings INV-6c: after "Not installed" the box's answer says what closed, and the dialog names why a finding stayed open.
const t = ((k: string, o?: { count?: number }) => (o?.count === undefined ? k : `${k}:${o.count}`)) as unknown as TFunction
const at = '2026-11-17T10:00:00.000Z'
const KEPT = 'op said OpenSSH 10.2 (nmap) is not installed on 17 Nov 2026. This finding stays open because a person reopened it or accepted its risk after that; close it yourself if the software is not there.'

const none = { count: 0, cves: [] }
const outcome = { state: 'settled', since: at, devices: ['a-1'], opened: none, closed: { count: 1, cves: ['CVE-2026-1'] }, handled: none, reopened: none,
  questions: { open: 0, added: 0, removed: 0, asked_again: 0, reason: '' }, other_changes: false } as const

describe('Not installed: what came of it', () => {
  it('names each reason a finding stayed open', () => {
    expect(keptText(t, { scanned: 1, reopened: 1, accepted: 1, other: 1 })).toBe(
      'findings:notInstalled.keptScan:1 findings:notInstalled.keptReopened:1 findings:notInstalled.keptAccepted:1 findings:notInstalled.keptOther:1')
    expect(keptText(t, { scanned: 0, reopened: 0, accepted: 0, other: 0 })).toBe('')
  })

  it('a finding a person kept open is told by its history: the newest reopen or acceptance; otherwise another source', () => {
    const kept = { ts: at, user: 'system', action: 'no_longer_matches', note: KEPT }
    expect(keptBy({ history: [{ ts: at, user: 'kim@example.com', action: 'reopened' }, kept] })).toBe('reopened')
    expect(keptBy({ history: [{ ts: at, user: 'kim@example.com', action: 'reopened' }, { ts: at, user: 'kim@example.com', action: 'risk_accepted' }, { ts: at, user: 'system', action: 'reopened' }, kept] })).toBe('accepted')
    expect(keptBy({ history: [{ ts: at, user: 'system', action: 'created' }] })).toBe('other')
  })

  it('what closed is the box\'s answer; a finding still open says why; a failed read afterwards says no reason, never a count', async () => {
    sessionStore.set({ userId: 'u-op' })
    const wrapper = ({ children }: { children: ReactNode }) => createElement(QueryClientProvider, { client: new QueryClient() }, children)
    const run = async (read: () => Response): Promise<NotInstalledOutcome> => {
      server.use(
        http.get('*/api/v1/findings', read),
        http.patch('*/api/v1/inventory/devices/:id/software/:sid', () => HttpResponse.json({ ok: true, outcome })),
      )
      const { result } = renderHook(() => useNotInstalled('a-1'), { wrapper })
      let out: NotInstalledOutcome | undefined
      await act(async () => { out = await result.current.mark({ id: 'sw-1', kev_cves: ['CVE-2026-1', 'CVE-2026-2'] }) })
      return out!
    }
    const scanned = { id: 'f-2', cve: 'CVE-2026-2', status: 'confirmed', basis: 'scan', history: [] }
    const other = { id: 'f-3', cve: 'CVE-2026-9', status: 'confirmed', basis: 'product', history: [] }
    expect(await run(() => HttpResponse.json({ items: [scanned, other] }))).toEqual({ outcome, scanned: 1, reopened: 0, accepted: 0, other: 0 })
    expect(await run(() => HttpResponse.json({ error: { code: 'x', message: 'The findings are not available.' } }, { status: 503 })))
      .toEqual({ outcome, scanned: 0, reopened: 0, accepted: 0, other: 0 })
  })
})
