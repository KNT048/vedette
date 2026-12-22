// The contract between the app shell and the FE modules (docs/FRONTEND.md §7). Each features/<m>/index.tsx exports `feature`.
// The shell gathers them with import.meta.glob: adding a module does NOT need a change to any file in src/app.
import type { ComponentType, ReactNode } from 'react'
import type { RouteObject } from 'react-router'
import type { LucideIcon } from 'lucide-react'
import type { ModuleId } from '@/lib/modules'
import type { Role } from '@/lib/session'
import { loadNamespaces, nsOfKey } from '@/lib/i18n'

/** Where an entry sits in the sidebar: `pinned` is the always-visible block at the top, the others are the collapsible groups. */
export type NavGroup = 'pinned' | 'assets' | 'detect' | 'assist'

export interface NavItem {
  to: string
  label: string // i18n key in the form "ns:key"
  icon: LucideIcon
  module: ModuleId // module off → hidden from the sidebar (the route still shows ModuleOff)
  group: NavGroup
  order: number
  end?: boolean
  /** A page the shell knows (its tab title, its module) but does not draw in the sidebar: Search, reached from the top bar's search
   *  and ⌘K on every page. */
  hidden?: boolean
}

/** The labelled groups of the Settings nav, in this order. */
export const SETTINGS_GROUPS = ['organization', 'detection', 'alerts', 'integrations', 'system'] as const
export type SettingsGroupId = (typeof SETTINGS_GROUPS)[number]

export interface SettingsSection {
  id: string // path /settings/<id>
  label: string // i18n key "ns:key"
  /** The group of the Settings nav the section sits in; `order` sorts it inside its group. */
  group: SettingsGroupId
  module: ModuleId
  /** The module whose own switch this section holds while the section stays under `module` (MCP under core): the
   *  section is hidden with that module when the GUI does not offer it. */
  switchOf?: ModuleId
  minRole: Role
  order: number
  /** The section's page, a file of its own. The settings route reads it, with the feature's words, before the section opens (as a
   *  page's route `lazy` does), so a section never draws a skeleton for its own code. */
  load?: () => Promise<{ default: ComponentType }>
  /** Only for a section that is not a file of its own; a React.lazy inside it brings the skeleton back (src/test/lazyGuard.test.ts). */
  element?: ReactNode
  /** A page that lives outside Settings (Scans, in the main menu): the settings search still finds it by its name and words and
   *  opens it there; the settings nav lists it only while a search matches it. It has no `load`. */
  to?: string
}

export interface Feature {
  id: string
  /** Locale namespaces the routes need, loaded with the route chunk. Default: the feature's own id. */
  namespaces?: string[]
  routes: RouteObject[] // children of the signed-in layout
  publicRoutes?: RouteObject[] // outside the layout, no sign-in needed (sign-in, initial setup)
  nav?: NavItem[]
  settings?: SettingsSection[]
  /** UI plug-in points on another module's page (for example the AI panel on the CVE page). */
  slots?: Record<string, ComponentType<Record<string, unknown>>>
}

const mods = import.meta.glob<{ feature: Feature }>('../features/*/index.tsx', { eager: true })

/** A route's chunk and its feature's locale namespaces load together, so the page renders with its words and never shows a key. */
function withNamespaces(routes: RouteObject[] | undefined, ns: string[]): RouteObject[] | undefined {
  return routes?.map((r) => {
    const { lazy, children } = r
    return {
      ...r,
      ...(typeof lazy === 'function' ? { lazy: () => Promise.all([lazy(), loadNamespaces(ns)]).then(([m]) => m) } : {}),
      ...(children ? { children: withNamespaces(children, ns) } : {}),
    } as RouteObject
  })
}
/** The same for a Settings section: its file and its feature's words. */
function sectionWithNamespaces(s: SettingsSection, ns: string[]): SettingsSection {
  const { load } = s
  return load ? { ...s, load: () => Promise.all([load(), loadNamespaces(ns)]).then(([m]) => m) } : s
}
export const features: Feature[] = Object.values(mods).map((m) => {
  const f = m.feature
  const ns = f.namespaces ?? [f.id]
  return { ...f, routes: withNamespaces(f.routes, ns) ?? [], publicRoutes: withNamespaces(f.publicRoutes, ns), settings: f.settings?.map((s) => sectionWithNamespaces(s, ns)) }
})
export const navItems = features.flatMap((f) => f.nav ?? []).sort((a, b) => a.order - b.order)
export const settingsSections = features.flatMap((f) => f.settings ?? []).sort((a, b) => SETTINGS_GROUPS.indexOf(a.group) - SETTINGS_GROUPS.indexOf(b.group) || a.order - b.order)

/** Every component registered for a slot, in module order. */
export function slotComponents(name: string) {
  return features.flatMap((f) => (f.slots?.[name] ? [f.slots[name]] : []))
}

/** The namespaces the shell itself reads labels from (sidebar entries, settings tabs, the page title): every feature that has an entry. */
export const shellNamespaces: string[] = [...new Set([...navItems.map((n) => n.label), ...settingsSections.map((s) => s.label)].map(nsOfKey).filter((n): n is string => !!n))]
