import { describe, expect, it, vi } from 'vitest'
import { QueryClient, QueryClientProvider, hashKey } from '@tanstack/react-query'
import { renderHook } from '@testing-library/react'
import { createElement, type ReactNode } from 'react'
import type { ModuleState } from '@/lib/modules'
import { useOverview as useDetection } from '@/features/detection/api'
import { useTree } from '@/features/exposure/api'
import { useDeviceCards, useFinding, useFixCards, useFixPages, useOverview } from '@/features/findings/api'
import { useDevice, useDevices } from '@/features/inventory/api'
import { useDigest, useSources } from '@/features/logs/api'
import { useIncidents } from '@/features/notify/api'
import { api } from '@/lib/api'
import { innerPath, openListKey, readsOf, warm } from './warm'

const mod = (id: ModuleState['id'], enabled: boolean): ModuleState => ({ id, enabled, tier: 'standard', depends: [], enabled_at: null, available: true })
const link = (html: string) => { document.body.innerHTML = html; return document.querySelector('span') }

describe('reading a page before it is opened', () => {
  it('reads a device by its id', () => {
    expect(readsOf('/devices/a-1', undefined).map((r) => r.path)).toEqual(['/inventory/devices/a-1', '/findings/devices?device=a-1&offset=0&limit=1'])
  })
  it('asks nothing of a module that is off', () => {
    expect(readsOf('/devices/a-1', [mod('inventory', true), mod('findings', false)]).map((r) => r.path)).toEqual(['/inventory/devices/a-1'])
    expect(readsOf('/devices', [mod('inventory', false)])).toEqual([])
  })
  it('reads under the very keys the pages use, or the page would read again', () => {
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false, queryFn: () => null } } })
    renderHook(() => {
      useOverview(); useFixCards({}, { offset: 0, limit: 1 }); useFinding('f-1'); useDevices(); useDevice('a-1'); useDeviceCards({ device: 'a-1' }, { offset: 0, limit: 1 })
      useIncidents(); useDetection(); useTree(); useSources(); useDigest(); useFixPages({ q: '', status: 'exploited' }, 30)
    }, { wrapper: ({ children }: { children: ReactNode }) => createElement(QueryClientProvider, { client: qc }, children) })
    const used = new Set(qc.getQueryCache().getAll().map((q) => q.queryHash))
    const keys = ['/', '/findings', '/findings/f-1', '/devices', '/devices/a-1', '/incidents', '/detection', '/exposure', '/logs'].flatMap((p) => readsOf(p, undefined)).map((r) => r.key)
    expect(keys.length).toBeGreaterThan(9)
    for (const k of [...keys, openListKey('exploited')]) expect(used, JSON.stringify(k)).toContain(hashKey(k))
    qc.clear()
  })
  it('leaves a list of several pages as it is', async () => {
    const get = vi.spyOn(api, 'get').mockResolvedValue({ items: [], total: 0 })
    const qc = new QueryClient()
    const key = openListKey('exploited')
    qc.setQueryData(['findings', 'model', 'overview'], { open: { by_status: { exploited: 40 } } })
    qc.setQueryData(key, { pages: [{ items: [1], total: 2 }, { items: [2], total: 2 }], pageParams: [0, 30] }, { updatedAt: 1 })
    warm(qc, '/findings')
    await vi.waitFor(() => expect(get).toHaveBeenCalled())
    await vi.waitFor(() => expect(qc.isFetching()).toBe(0))
    expect(qc.getQueryState(key)?.status).toBe('success')
    expect(qc.getQueryData<{ pages: unknown[] }>(key)?.pages).toHaveLength(2)
    get.mockRestore()
    qc.clear()
  })
  it('leaves the report alone: it is dear to the box', () => {
    expect(readsOf('/reports', undefined)).toEqual([])
  })
  it('takes a link of this app only', () => {
    expect(innerPath(link('<a href="/devices"><span>x</span></a>'))).toBe('/devices')
    expect(innerPath(link('<a href="https://example.com/devices"><span>x</span></a>'))).toBeNull()
    expect(innerPath(link('<a href="/api/v1/x"><span>x</span></a>'))).toBeNull()
    expect(innerPath(link('<a href="/devices" target="_blank"><span>x</span></a>'))).toBeNull()
    expect(innerPath(link('<span>x</span>'))).toBeNull()
  })
})
