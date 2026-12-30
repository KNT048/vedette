// The placement of the nav entries and their "new" marks (docs/UI.md §2, #842), in one table. Features declare their entries (feature.ts); the shell decides where they sit.
import { useEffect, useState } from 'react'
import { useLocation } from 'react-router'
import { useQuery } from '@tanstack/react-query'
import { Boxes, Eye, Sparkles, type LucideIcon } from 'lucide-react'
import { api } from '@/lib/api'
import { useMe } from '@/lib/session'
import { useCurrentNavPlace } from '@/lib/navPlace'
import { navItems, type NavGroup } from './feature'

/** The collapsible groups, in order. Each entry names its place (`group`) in its feature's index.tsx; `pinned` entries (Home,
 *  Findings, Incidents) are always visible and never in a group. Incidents is pinned (UI.md §2, decided 2026-11-16): "the alert
 *  arrives" is the core journey, as Wiz and CrowdStrike keep Issues and Detections top-level. */
export type ShellGroup = Exclude<NavGroup, 'pinned'>
export const GROUPS: ShellGroup[] = ['assets', 'detect', 'assist']
/** A group's own icon, one no entry uses. */
export const GROUP_ICON: Record<ShellGroup, LucideIcon> = { assets: Boxes, detect: Eye, assist: Sparkles }

/** The part of GET /findings/overview the nav reads: when the newest urgent finding and incident came. Optional fields: an older box
 *  shows no mark. */
type Layers = Partial<Record<'under_attack' | 'exploited' | 'public_exploit' | 'critical_edge' | 'update_recommended', number>>
export type NavSummary = { open?: { by_status?: Layers; news_at?: string | null }; incidents?: { news_at?: string | null } | null; stale?: boolean }

/** The entries that can carry the "new" mark: when their newest came, and the words read after the entry's name. A mark, never a number:
 *  how much is open is on the page and on Home; the menu says only that something came since the person last looked. */
const NEWS: Record<string, { at: (s: NavSummary) => string | null | undefined; key: string }> = {
  '/findings': { at: (s) => s.open?.news_at, key: 'layout.news.findings' },
  '/incidents': { at: (s) => s.incidents?.news_at, key: 'layout.news.incidents' },
}

type Seen = Record<string, string>
function readSeen(key: string): Seen {
  try {
    const v: unknown = JSON.parse(localStorage.getItem(key) ?? 'null')
    return v && typeof v === 'object' ? (v as Seen) : {}
  } catch {
    return {}
  }
}

/** The words of an entry's "new" mark, or null. An entry is marked while its newest is later than the one the person last had in front of
 *  them, and opening its list clears it (a detail page does not: the list may hold others). The box's own times are compared, so the
 *  browser's clock does not matter. Kept per user in localStorage, as the menu's state is; another tab follows. */
export function useNavNews(summary: NavSummary | undefined): (to: string) => string | null {
  const { data: me } = useMe()
  const { pathname } = useLocation()
  const key = me ? `vedette.nav-seen.${me.id}` : null
  const [held, setHeld] = useState<{ key: string | null; v: Seen }>(() => ({ key, v: key ? readSeen(key) : {} }))
  if (held.key !== key) setHeld({ key, v: key ? readSeen(key) : {} })
  const at = (to: string) => (summary && NEWS[to]?.at(summary)) || null
  const here = at(pathname)
  useEffect(() => {
    if (!key || !here) return
    const v = readSeen(key)
    if ((v[pathname] ?? '') >= here) return
    const next = { ...v, [pathname]: here }
    try { localStorage.setItem(key, JSON.stringify(next)) } catch { /* private window or blocked storage: keep it for this visit */ }
    setHeld({ key, v: next })
  }, [key, pathname, here])
  useEffect(() => {
    if (!key) return
    const follow = (e: StorageEvent) => { if (e.key === key) setHeld({ key, v: readSeen(key) }) }
    window.addEventListener('storage', follow)
    return () => window.removeEventListener('storage', follow)
  }, [key])
  return (to) => {
    const news = at(to)
    return key && news && to !== pathname && news > (held.v[to] ?? '') ? NEWS[to]!.key : null
  }
}

/** One cheap read for every mark: the overview Home reads too (same query key, so one request serves both). Only while the
 *  findings module is on; a failure shows no marks and is not retried in a loop. */
export function useNavSummary(enabled: boolean) {
  return useQuery({
    queryKey: ['findings', 'model', 'overview'],
    queryFn: () => api.get<NavSummary>('/findings/overview'),
    enabled,
    staleTime: 60_000,
    // An error (a box without the endpoint yet, a 5xx) stops the polling instead of asking every minute. A kept answer while the box
    // counts a newer one (stale: after a person's own action too) is asked again every few seconds, as Home does.
    refetchInterval: (q) => (q.state.status === 'error' ? false : q.state.data?.stale ? 3_000 : 60_000),
    refetchIntervalInBackground: false,
    retry: false,
  }).data
}

type Saved = { rail: boolean; open: ShellGroup[] }
const EMPTY: Saved = { rail: false, open: [] }

function read(key: string): Saved {
  try {
    const v = JSON.parse(localStorage.getItem(key) ?? 'null') as Partial<Saved> | null
    return { rail: v?.rail === true, open: Array.isArray(v?.open) ? v.open.filter((g): g is ShellGroup => (GROUPS as string[]).includes(g)) : [] }
  } catch {
    return EMPTY
  }
}

/** The nav entry a path belongs to (the longest match), none under /settings. */
const byLength = [...navItems].sort((a, b) => b.to.length - a.to.length)
export function navItemOf(p: string) {
  return p.startsWith('/settings') ? undefined : byLength.find((n) => (n.to === '/' ? p === '/' : p === n.to || p.startsWith(`${n.to}/`)))
}

/** The group of the page shown, or null for a pinned page, Settings and Help. `place`: a page whose path is not under its entry (useNavPlace). */
const groupOf = (pathname: string, place: string | null): ShellGroup | null => {
  const g = navItemOf(place ?? pathname)?.group
  return !g || g === 'pinned' ? null : g
}

/** The rail choice and the one open group. One group is open at a time, so the menu stays short and every press on a header answers.
 *  The page shown opens its group when the person arrives in it; a page outside the groups leaves the menu as it is. What the person
 *  opens or closes is saved per user in localStorage (try/catch: a blocked storage gives the first-visit default). */
export function useNavState() {
  const { data: me } = useMe()
  const { pathname } = useLocation()
  const here = groupOf(pathname, useCurrentNavPlace())
  const key = `vedette.nav.${me?.id ?? 'anon'}`
  // Keyed by user: when the session loads (anon → id) the saved state of that user is read during render, not in an effect.
  const [held, setHeld] = useState<{ key: string; v: Saved }>(() => ({ key, v: read(key) }))
  const state = held.key === key ? held.v : read(key)
  // An earlier version saved several open groups: the last one opened counts.
  const [shown, setShown] = useState<ShellGroup | null>(here ?? state.open.at(-1) ?? null)
  const [was, setWas] = useState(here)
  if (held.key !== key) { setHeld({ key, v: state }); setShown(here ?? state.open.at(-1) ?? null) }
  if (was !== here) { setWas(here); if (here) setShown(here) }
  const save = (next: Saved) => {
    setHeld({ key, v: next })
    try { localStorage.setItem(key, JSON.stringify(next)) } catch { /* private window or blocked storage: keep it for this visit */ }
  }
  return {
    here,
    rail: state.rail,
    setRail: (rail: boolean) => save({ ...state, rail }),
    isOpen: (g: ShellGroup) => shown === g,
    toggle: (g: ShellGroup) => { const next = shown === g ? null : g; setShown(next); save({ ...state, open: next ? [next] : [] }) },
  }
}
export type NavState = ReturnType<typeof useNavState>
