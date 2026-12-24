// What the top bar's search can open besides a lookup: the pages of the menu, the settings sections and a few things to do. Only what
// this person may open on this box. Nothing here changes anything: an action opens the page or the dialog where the person does it.
import { useMemo } from 'react'
import { useTranslation } from 'react-i18next'
import { Archive, Cable, CircleHelp, Plus, ScanSearch, Settings, type LucideIcon } from 'lucide-react'
import { useMe } from '@/lib/session'
import { useModules, type ModuleId } from '@/lib/modules'
import { scopeOf } from '@/lib/v1'
import { navItems, type NavItem } from './feature'
import { RANK, useAllowedSettings } from './allowed'

export interface Command {
  to: string
  label: string
  /** Where it sits ("Assets", "Settings"), at the end of its line. */
  place: string
  icon: LucideIcon
  kind: 'action' | 'page'
  /** Other words people use for it, lower case. */
  words: string
}

const ACTIONS: { id: string; to: string; icon: LucideIcon; module: ModuleId; min: 'viewer' | 'operator' | 'admin' }[] = [
  { id: 'addDevice', to: '/devices?add=manual', icon: Plus, module: 'inventory', min: 'operator' },
  { id: 'scan', to: '/scans', icon: ScanSearch, module: 'inventory', min: 'operator' },
  { id: 'addLogSource', to: '/logs?tab=sources&add=source', icon: Cable, module: 'logs', min: 'admin' },
  { id: 'backup', to: '/settings/data#backup', icon: Archive, module: 'core', min: 'admin' },
]

export function useCommands(): Command[] {
  const { t } = useTranslation(['common', 'core'])
  const me = useMe().data
  const mods = useModules().data
  const settings = useAllowedSettings()
  return useMemo(() => {
    if (!me || !mods || !settings.ready) return []
    const on = new Set(mods.modules.filter((m) => m.enabled).map((m) => m.id))
    const shown = (n: NavItem) => !n.hidden && on.has(n.module) && scopeOf(n.module, on.has(n.module)) !== 'hidden'
    return [
      ...ACTIONS.filter((a) => on.has(a.module) && RANK[me.role] >= RANK[a.min]).map((a): Command => (
        { to: a.to, icon: a.icon, kind: 'action', label: t(`layout.search.do.${a.id}`), place: '', words: t(`layout.search.doWords.${a.id}`) })),
      ...navItems.filter(shown).map((n): Command => (
        { to: n.to, icon: n.icon, kind: 'page', label: t(n.label), place: n.group === 'pinned' ? '' : t(`layout.group.${n.group}`), words: '' })),
      ...settings.list.filter((s) => !s.to).map((s): Command => (
        { to: `/settings/${s.id}`, icon: Settings, kind: 'page', label: t(s.label), place: t('layout.settings'), words: t(`core:settings.keywords.${s.id}`, { defaultValue: '' }).toLowerCase() })),
      { to: '/help', icon: CircleHelp, kind: 'page', label: t('layout.help'), place: '', words: '' },
    ]
    // settings is a new object each time; its list follows me and mods
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [me, mods, t])
}

const flat = (s: string) => s.toLowerCase().replace(/[\s/-]+/g, '')

/** `sure`: what was typed begins the command's name or one of its words ("dev" → Devices, "backup" → Back up now), so it comes before
 *  the lookup. `maybe`: only its other words begin with it ("smtp" → Alert channels), so it comes after. */
export function matchCommands(list: readonly Command[], typed: string): { sure: Command[]; maybe: Command[] } {
  const words = typed.toLowerCase().split(/\s+/).filter(Boolean)
  const q = flat(typed)
  if (q.length < 2) return { sure: [], maybe: [] }
  const begins = (hay: string) => { const h = hay.toLowerCase().split(/[\s/-]+/); return words.every((w) => h.some((x) => x.startsWith(w))) }
  // the name itself first ("dev" → Devices), then a name that holds the word ("Add a device")
  const named = list.filter((c) => flat(c.label).startsWith(q))
  const sure = [...named, ...list.filter((c) => !named.includes(c) && begins(c.label))]
  return { sure, maybe: list.filter((c) => !sure.includes(c) && begins(`${c.label} ${c.words}`)) }
}

// ---- the pages opened last, per user, in this browser

const KEPT = 5
const key = (user: string | undefined) => `vedette.recent.${user ?? 'anon'}`

export function recentPages(user: string | undefined): string[] {
  try {
    const v: unknown = JSON.parse(localStorage.getItem(key(user)) ?? '[]')
    return Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string').slice(0, KEPT) : []
  } catch { return [] }
}

export function rememberPage(user: string | undefined, to: string) {
  try { localStorage.setItem(key(user), JSON.stringify([to, ...recentPages(user).filter((x) => x !== to)].slice(0, KEPT))) } catch { /* private window or blocked storage: no recent pages */ }
}
