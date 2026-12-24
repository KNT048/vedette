// What this person may open on this box, for the menu, the settings list and the command search: one rule, so none of them offers a
// page another one hides.
import { useMe, type Role } from '@/lib/session'
import { useModules } from '@/lib/modules'
import { scopeOf } from '@/lib/v1'
import { settingsSections, type SettingsSection } from './feature'

export const RANK: Record<Role, number> = { viewer: 0, operator: 1, admin: 2 }

/** The module a section belongs to for the v1 scope: the one whose switch it holds (switchOf), else its own. */
export const ownerOf = (s: SettingsSection) => s.switchOf ?? s.module

/** The settings sections this person may see: the role is enough, the section's module is on, and it does not belong to a module this release does not offer. */
export function useAllowedSettings() {
  const me = useMe()
  const mods = useModules()
  if (!me.data || !mods.data) return { ready: false as const, list: [] }
  const on = new Set(mods.data.modules.filter((m) => m.enabled).map((m) => m.id))
  const hidden = (s: SettingsSection) => scopeOf(ownerOf(s), on.has(ownerOf(s))) === 'hidden'
  return { ready: true as const, role: me.data.role, list: settingsSections.filter((s) => RANK[me.data!.role] >= RANK[s.minRole] && on.has(s.module) && !hidden(s)), on, hidden }
}
