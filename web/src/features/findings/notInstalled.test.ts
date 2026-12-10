import { createElement, type ReactNode } from 'react'
import { describe, expect, it } from 'vitest'
import type { TFunction } from 'i18next'
import { act, renderHook } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { http, HttpResponse } from 'msw'
import { server } from '@/test/server'
import { sessionStore } from '@/mocks/stores'
import { keptBy, notInstalledText, useNotInstalled, type NotInstalledOutcome } from './notInstalled'

// Inventory INV-41 (6), findings INV-6c: the message after "Not installed" says what happened, and names why a finding stayed open.
const t = ((k: string, o?: { count?: number }) => (o?.count === undefined ? k : `${k}:${o.count}`)) as unknown as TFunction
const at = '2026-11-17T10:00:00.000Z'
const KEPT = 'op said OpenSSH 10.2 (nmap) is not installed on 17 Nov 2026. This finding stays open because a person reopened it or accepted its risk after that; close it yourself if the software is not there.'

describe('Not installed: the outcome message', () => {
  it('names each reason a finding stayed open', () => {
    expect(notInstalledText(t, 'OpenSSH', 'router-1', { closed: 2, scanned: 1, reopened: 1, accepted: 1, other: 1 })).toBe(
      'findings:notInstalled.done findings:notInstalled.closed:2 findings:notInstalled.keptScan:1 findings:notInstalled.keptReopened:1 findings:notInstalled.keptAccepted:1 findings:notInstalled.keptOther:1')
    expect(notInstalledText(t, 'OpenSSH', 'router-1', { closed: 0, scanned: 0, reopened: 0, accepted: 0, other: 0 })).toBe('findings:notInstalled.done findings:notInstalled.none')
  })

  it('a finding a person kept open is told by its history: the newest reopen or acceptance; otherwise another source', () => {
    const kept = { ts: at, user: 'system', action: 'no_longer_matches', note: KEPT }
    expect(keptBy({ history: [{ ts: at, user: 'kim@example.com', action: 'reopened' }, kept] })).toBe('reopened')
    expect(keptBy({ history: [{ ts: at, user: 'kim@example.com', action: 'reopened' }, { ts: at, user: 'kim@example.com', action: 'risk_accepted' }, { ts: at, user: 'system', action: 'reopened' }, kept] })).toBe('accepted')
    expect(keptBy({ history: [{ ts: at, user: 'system', action: 'created' }] })).toBe('other')
  })

  it('a read of the findings that failed before or after the mark says Vedette could not tell, never a count', async () => {
    sessionStore.set({ userId: 'u-op' })
    const wrapper = ({ children }: { children: ReactNode }) => createElement(QueryClientProvider, { client: new QueryClient() }, children)
    const finding = { id: 'f-1', cve: 'CVE-2026-1', status: 'confirmed', basis: 'product', history: [] }
    const run = async (reads: (() => Response)[]): Promise<NotInstalledOutcome> => {
      let n = 0
      server.use(
        http.get('*/api/v1/findings', () => reads[Math.min(n++, reads.length - 1)]!()),
        http.patch('*/api/v1/inventory/devices/:id/software/:sid', () => HttpResponse.json({ ok: true })),
      )
      const { result } = renderHook(() => useNotInstalled('a-1'), { wrapper })
      let out: NotInstalledOutcome | undefined
      await act(async () => { out = await result.current.mark({ id: 'sw-1', kev_cves: ['CVE-2026-1'] }) })
      return out!
    }
    const ok = (items: unknown[]) => () => HttpResponse.json({ items })
    const down = () => HttpResponse.json({ error: { code: 'x', message: 'The findings are not available.' } }, { status: 503 })
    // the read after failed: an empty list would have counted the open finding closed
    expect(await run([ok([finding]), down])).toMatchObject({ closed: 0, unknown: true })
    expect(await run([down, ok([])])).toMatchObject({ closed: 0, unknown: true })
    expect(await run([ok([finding]), ok([])])).toEqual({ closed: 1, scanned: 0, reopened: 0, accepted: 0, other: 0 })
    expect(notInstalledText(t, 'OpenSSH', 'router-1', { closed: 0, scanned: 0, reopened: 0, accepted: 0, other: 0, unknown: true })).toBe('findings:notInstalled.done findings:notInstalled.unknown')
  })
})
