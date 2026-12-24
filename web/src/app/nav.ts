// The placement of the nav entries and their badges (docs/UI.md §2, #842), in one table. Features declare their entries (feature.ts); the shell decides where they sit.
import { useState } from 'react'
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

/** The part of GET /findings/overview the nav reads. Optional fields: an older box, or one whose overview lacks a count, shows no badge. */
type Layers = Partial<Record<'under_attack' | 'exploited' | 'public_exploit' | 'critical_edge' | 'update_recommended', number>>
export type NavSummary = { open?: { by_status?: Layers }; devices?: { affected?: Layers }; incidents?: { open?: number; urgent?: number } | null; stale?: boolean }

/** The badge of one entry: count and the words read after it. `urgent`: work waits for the user (a dot, and summed on a closed
 *  group); `hot`: something is exploited or under attack (the dot is crimson). */
export type NavBadge = { count: number; key: string; urgent: boolean; hot?: boolean }

/** The devices with an open finding, the "on N devices" of the Findings screen's By device tab: one count a person can act on, instead
 *  of a sum of findings. Red when one of them is in the first four urgency layers (under attack, exploited, public exploit, critical on
 *  an edge device); "No known exploit" alone can wait. */
const urgentLayers = (b: Layers) => (b.under_attack ?? 0) + (b.exploited ?? 0) + (b.public_exploit ?? 0) + (b.critical_edge ?? 0)
const devicesToHandle = (s: NavSummary) => {
  const b = s.devices?.affected
  return b ? { count: urgentLayers(b) + (b.update_recommended ?? 0), urgent: urgentLayers(b) > 0, hot: (b.under_attack ?? 0) + (b.exploited ?? 0) > 0 } : { count: 0, urgent: false, hot: false }
}

const BADGES: Record<string, (s: NavSummary) => NavBadge | null> = {
  '/findings': (s) => { const d = devicesToHandle(s); return d.count ? { count: d.count, key: 'layout.badge.findings', urgent: d.urgent, hot: d.hot } : null },
  // The open high and critical incidents: an attack seen on this network.
  '/incidents': (s) => (s.incidents?.urgent ? { count: s.incidents.urgent, key: 'layout.badge.incidents', urgent: true, hot: true } : null),
}

export function badgeOf(to: string, s: NavSummary | undefined): NavBadge | null {
  return s ? (BADGES[to]?.(s) ?? null) : null
}

/** One cheap read for every badge: the overview Home reads too (same query key, so one request serves both). Only while the
 *  findings module is on; a failure shows no badges and is not retried in a loop. */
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
