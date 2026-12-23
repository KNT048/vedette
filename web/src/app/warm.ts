// Reading a page before it is asked for: when the pointer rests on a link of this app (or the keyboard focuses it), the page's file and
// its first answers are read, so the click finds them here. One listener for the whole shell; a link needs nothing of its own.
import { useEffect } from 'react'
import { matchRoutes, type RouteObject } from 'react-router'
import { hashKey, useQueryClient, type QueryClient } from '@tanstack/react-query'
import { api } from '@/lib/api'
import type { ModuleId, ModuleState } from '@/lib/modules'
import { OPEN_FINDING_STATUSES } from '@/lib/statusCodes'
import { features, settingsSections } from './feature'
import { navItemOf, type NavSummary } from './nav'

/** The pointer must rest this long: passing over the menu on the way to something else reads nothing. */
export const REST_MS = 65
/** An answer read ahead this recently is not read again, neither by the next hover nor by the page that opens on it. */
export const WARM_MS = 5_000
/** The answers read ahead, by query hash. Every other read keeps the default: a page that opens reads its data again. */
const ahead = new Set<string>()
export const warmFor = (q: { queryHash: string }) => (ahead.has(q.queryHash) ? WARM_MS : 0)
const mark = (key: readonly unknown[]) => {
  const hash = hashKey(key)
  ahead.add(hash)
  window.setTimeout(() => ahead.delete(hash), WARM_MS)
}

type Read = { key: readonly unknown[]; path: string; module?: ModuleId }
const one = (key: readonly unknown[], path: string, module?: ModuleId): Read => ({ key, path, module })
const deviceCards = (q: string): Read => one(['findings', 'model', 'devices', `/findings/devices?${q}`], `/findings/devices?${q}`, 'findings')

/** The first answers of each page, under the query keys its own hooks use. Slow or rarely opened ones (the report) are left out: their
 *  cost on the box is paid only when the page opens. */
const PAGES: [pattern: string, reads: (id: string) => Read[]][] = [
  ['/', () => [one(['findings', 'model', 'overview'], '/findings/overview', 'findings')]],
  ['/findings', () => [one(['findings', 'model', 'overview'], '/findings/overview', 'findings'),
    one(['findings', 'model', 'fixes', '/findings/fixes?offset=0&limit=1'], '/findings/fixes?offset=0&limit=1')]],
  ['/findings/:id', (id) => (id.startsWith('ext:') ? [] : [one(['findings', 'detail', id], `/findings/${encodeURIComponent(id)}`)])],
  ['/devices', () => [one(['inventory', 'devices'], '/inventory/devices')]],
  ['/devices/:id', (id) => [one(['inventory', 'device', id], `/inventory/devices/${encodeURIComponent(id)}`), deviceCards(`device=${encodeURIComponent(id)}&offset=0&limit=1`)]],
  ['/incidents', () => [one(['notify', 'incidents'], '/notify/incidents')]],
  ['/detection', () => [one(['detection', 'overview'], '/detection/overview')]],
  ['/exposure', () => [one(['exposure', 'tree'], '/exposure/tree')]],
  ['/logs', () => [one(['logs', 'sources'], '/logs/sources'), one(['logs', 'digest'], '/logs/digest')]],
]
const PAGE_ROUTES: RouteObject[] = PAGES.map(([path]) => ({ path }))
const ROUTES: RouteObject[] = features.flatMap((f) => f.routes)

/** The reads of a path, the ones a module that is off would refuse left out. */
export function readsOf(pathname: string, modules: ModuleState[] | undefined): Read[] {
  const on = (id: ModuleId | undefined) => !id || !modules || modules.some((m) => m.id === id && m.enabled)
  const hit = matchRoutes(PAGE_ROUTES, pathname)?.[0]
  if (!hit || !on(navItemOf(pathname)?.module)) return []
  return (PAGES.find(([p]) => p === hit.route.path)?.[1](hit.params.id ?? '') ?? []).filter((r) => on(r.module))
}

const openListPath = (status: string, offset: number) => `/findings/fixes?status=${status}&offset=${offset}&limit=30`
export const openListKey = (status: string) => ['findings', 'model', 'fixes', 'paged', openListPath(status, 0)]

/** The Findings page's list opens on the most urgent status that has something in it, so its read follows the overview's. */
async function warmOpenList(qc: QueryClient) {
  const by = qc.getQueryData<NavSummary>(['findings', 'model', 'overview'])?.open?.by_status
  if (!by) return
  const status = OPEN_FINDING_STATUSES.find((s) => (by[s] ?? 0) > 0)
  if (!status) return
  const queryKey = openListKey(status)
  // A list already here shows its rows at once, and the page reads it again itself. It may hold several pages ("Show more"), which only the
  // page's own hook knows how to follow: read ahead without that, it would end in an error.
  if (qc.getQueryData(queryKey)) return
  mark(queryKey)
  await qc.prefetchInfiniteQuery({ queryKey, initialPageParam: 0, queryFn: ({ pageParam }) => api.get(openListPath(status, pageParam)), staleTime: WARM_MS, retry: false })
}

/** Reads the page's file and first answers. A failure is silent: the page reads them again and says what is wrong. */
export function warm(qc: QueryClient, pathname: string) {
  for (const m of matchRoutes(ROUTES, pathname) ?? []) {
    const { lazy } = m.route
    if (typeof lazy === 'function') void lazy().catch(() => undefined)
  }
  const section = /^\/settings\/([^/]+)/.exec(pathname)?.[1]
  if (section) void settingsSections.find((s) => s.id === section)?.load?.().catch(() => undefined)
  const modules = qc.getQueryData<{ modules: ModuleState[] }>(['modules'])?.modules
  if (pathname === '/findings') void warmOpenList(qc)
  for (const r of readsOf(pathname, modules)) {
    mark(r.key)
    void qc.prefetchQuery({ queryKey: r.key, queryFn: () => api.get(r.path), staleTime: WARM_MS, retry: false })
  }
}

/** The path of a link that opens a page of this app in this tab, or null. */
export function innerPath(target: EventTarget | null): string | null {
  const a = target instanceof Element ? target.closest<HTMLAnchorElement>('a[href]') : null
  if (!a || a.target === '_blank' || a.hasAttribute('download') || a.origin !== window.location.origin) return null
  const base = import.meta.env.BASE_URL.replace(/\/$/, '')
  const path = a.pathname.startsWith(base) ? a.pathname.slice(base.length) || '/' : null
  return path === null || path.startsWith('/api/') || a.pathname === window.location.pathname ? null : path
}

export function useWarmLinks() {
  const qc = useQueryClient()
  useEffect(() => {
    let timer = 0
    let over: string | null = null
    const at = (e: Event, wait: number) => {
      const path = innerPath(e.target)
      if (path === over) return
      over = path
      window.clearTimeout(timer)
      if (path) timer = window.setTimeout(() => warm(qc, path), wait)
    }
    const onOver = (e: Event) => at(e, REST_MS)
    // a press (a finger never rests) and the keyboard's focus mean it: read at once
    const onNow = (e: Event) => { over = null; at(e, 0) }
    document.addEventListener('pointerover', onOver, { passive: true })
    document.addEventListener('pointerdown', onNow, { passive: true })
    document.addEventListener('focusin', onOver)
    return () => {
      window.clearTimeout(timer)
      document.removeEventListener('pointerover', onOver)
      document.removeEventListener('pointerdown', onNow)
      document.removeEventListener('focusin', onOver)
    }
  }, [qc])
}
