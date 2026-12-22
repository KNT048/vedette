import { useMemo, useState, useSyncExternalStore, type ComponentType, type KeyboardEvent } from 'react'
import { Link, Navigate, NavLink, Outlet, useLoaderData, useLocation, useNavigate, useParams, type LoaderFunctionArgs, type ShouldRevalidateFunctionArgs } from 'react-router'
import { useTranslation } from 'react-i18next'
import { ArrowUpRight, ChevronLeft, ChevronRight, Search, X } from 'lucide-react'
import { SETTINGS_GROUPS, settingsSections, type SettingsGroupId, type SettingsSection } from '@/app/feature'
import { EmptyState, Loading, ModuleOff } from '@/components/common/States'
import { Input } from '@/components/ui/input'
import { useModules } from '@/lib/modules'
import { PageModule, scopeOf } from '@/lib/v1'
import { useMe, type Role } from '@/lib/session'
import { cn } from '@/lib/utils'

// Settings: five labelled groups (Organization, Detection and data, Alerts and response, Integrations, System), a search that
// filters them by name, description and the words people use for a setting ("backup", "2FA", "SPAN"), and one page per section.
// From lg the groups are a sticky nav beside the page; on a phone /settings is an index of rows and a section page leads back to it.

const RANK: Record<Role, number> = { viewer: 0, operator: 1, admin: 2 }
const WIDE = '(min-width: 64rem)'

/** The module a section belongs to for the v1 scope: the one whose switch it holds (switchOf), else its own. */
const ownerOf = (s: SettingsSection) => s.switchOf ?? s.module

/** The settings sections this person may see: the role is enough, the section's module is on, and it does not belong to a module this release does not offer. */
function useAllowed() {
  const me = useMe()
  const mods = useModules()
  if (!me.data || !mods.data) return { ready: false as const, list: [] }
  const on = new Set(mods.data.modules.filter((m) => m.enabled).map((m) => m.id))
  const hidden = (s: SettingsSection) => scopeOf(ownerOf(s), on.has(ownerOf(s))) === 'hidden'
  return { ready: true as const, role: me.data.role, list: settingsSections.filter((s) => RANK[me.data!.role] >= RANK[s.minRole] && on.has(s.module) && !hidden(s)), on, hidden }
}

/** True from lg (the nav beside the page); true where the browser cannot tell (tests), so /settings keeps opening the first section. */
function useWide() {
  return useSyncExternalStore(
    (l) => { if (typeof matchMedia === 'undefined') return () => {}; const m = matchMedia(WIDE); m.addEventListener('change', l); return () => m.removeEventListener('change', l) },
    () => typeof matchMedia === 'undefined' || matchMedia(WIDE).matches,
    () => true,
  )
}

type Entry = { s: SettingsSection; label: string; desc: string; hay: string }

/** Where an entry opens: its section, or the page outside Settings it stands for (Scans). */
const hrefOf = (s: SettingsSection) => s.to ?? `/settings/${s.id}`

/** The allowed sections with their words, grouped in nav order; `q` keeps the ones whose name, group, description or keywords hold
 *  every word typed. An entry for a page outside Settings (`to`) is listed only while a search matches it. */
function useEntries(list: SettingsSection[], q: string) {
  const { t } = useTranslation(['core', 'common'])
  return useMemo(() => {
    const words = q.trim().toLowerCase().split(/\s+/).filter(Boolean)
    const groups: { id: SettingsGroupId; label: string; items: Entry[] }[] = []
    for (const g of SETTINGS_GROUPS) {
      const gl = t(`core:settings.group.${g}`)
      const items = list.filter((s) => s.group === g).map((s) => {
        const label = t(s.label)
        const desc = t(`core:settings.desc.${s.id}`, { defaultValue: '' })
        return { s, label, desc, hay: [label, gl, desc, t(`core:settings.keywords.${s.id}`, { defaultValue: '' })].join(' ').toLowerCase() }
      }).filter((e) => (words.length || !e.s.to) && words.every((w) => e.hay.includes(w)))
      if (items.length) groups.push({ id: g, label: gl, items })
    }
    return groups
  }, [list, q, t])
}

/** The search over the sections: filters as you type, Enter opens the first match, ↓ moves into the list, Esc clears. */
function SettingsSearch({ q, setQ, first, listId, className }: { q: string; setQ: (v: string) => void; first?: SettingsSection; listId: string; className?: string }) {
  const { t } = useTranslation('core')
  const navigate = useNavigate()
  const onKey = (e: KeyboardEvent<HTMLInputElement>) => {
    if (e.key === 'Enter' && first && q.trim()) { e.preventDefault(); navigate(hrefOf(first)); setQ('') }
    if (e.key === 'Escape' && q) { e.preventDefault(); setQ('') }
    if (e.key === 'ArrowDown') { e.preventDefault(); document.getElementById(listId)?.querySelector<HTMLElement>('a')?.focus() }
  }
  return (
    <div role="search" className={cn('relative', className)}>
      <Search aria-hidden className="pointer-events-none absolute top-1/2 left-2.5 size-3.5 -translate-y-1/2 text-faint" />
      <Input type="search" value={q} onChange={(e) => setQ(e.target.value)} onKeyDown={onKey} maxLength={60}
        aria-label={t('settings.search.label')} aria-controls={listId} placeholder={t('settings.search.placeholder')}
        className="pr-8 pl-8 [&::-webkit-search-cancel-button]:hidden" />
      {q ? (
        <button type="button" aria-label={t('settings.search.clear')} onClick={() => setQ('')}
          className="absolute top-1/2 right-1.5 grid size-6 -translate-y-1/2 place-items-center rounded-sm text-faint hover:bg-sunken hover:text-ink [&_svg]:size-3.5"><X /></button>
      ) : null}
    </div>
  )
}

/** An entry that opens a page of the main menu, not a section here: an arrow says it leaves Settings, and its name says so. */
function Elsewhere() {
  const { t } = useTranslation('core')
  return <><ArrowUpRight aria-hidden className="size-3.5 shrink-0 text-faint" />{' '}<span className="sr-only">{t('settings.search.elsewhere')}</span></>
}

/** Nothing matches the search: say so and offer to clear it. */
function NoMatch({ q, clear }: { q: string; clear: () => void }) {
  const { t } = useTranslation('core')
  return (
    <div role="status" className="grid gap-1 px-2.5 py-3 text-meta text-muted">
      <p>{t('settings.search.none', { q: q.trim() })}</p>
      <button type="button" className="link-action w-fit" onClick={clear}>{t('settings.search.clearAll')}</button>
    </div>
  )
}

/** The nav beside the page (from lg): the search, then each group's name over its sections. */
function SettingsNav({ list }: { list: SettingsSection[] }) {
  const { t } = useTranslation('core')
  const [q, setQ] = useState('')
  const groups = useEntries(list, q)
  const first = groups[0]?.items[0]?.s
  return (
    <div className="sticky top-20 grid max-h-[calc(100dvh-6rem)] content-start gap-3 overflow-y-auto overscroll-contain pb-6 [scrollbar-width:thin]">
      <SettingsSearch q={q} setQ={setQ} first={first} listId="settings-nav" />
      <nav id="settings-nav" aria-label={t('settings.nav')} className="grid gap-3.5">
        {groups.map((g) => (
          <div key={g.id} role="group" aria-labelledby={`settings-group-${g.id}`} className="grid gap-0.5">
            <p id={`settings-group-${g.id}`} className="px-2.5 pb-1 text-caption font-medium text-faint">{g.label}</p>
            {g.items.map(({ s, label }) => (
              <NavLink key={s.id} to={hrefOf(s)} onClick={() => setQ('')}
                className={({ isActive }) => cn('flex h-7.5 items-center gap-1.5 rounded-md px-2.5 text-sm font-medium text-muted transition-colors duration-100 hover:bg-sunken hover:text-ink focus-visible:-outline-offset-2',
                  isActive && 'bg-sunken text-ink nav-current')}>
                <span className="truncate">{label}</span>
                {s.to ? <Elsewhere /> : null}
              </NavLink>
            ))}
          </div>
        ))}
        {!groups.length ? <NoMatch q={q} clear={() => setQ('')} /> : null}
      </nav>
    </div>
  )
}

/** The settings index on a phone (and a narrow window): the title, the search and every group as a list of rows. */
function SettingsHome({ list }: { list: SettingsSection[] }) {
  const { t } = useTranslation('core')
  const [q, setQ] = useState('')
  const groups = useEntries(list, q)
  return (
    <div className="grid gap-5">
      <header className="grid gap-1">
        <h1 className="page-title">{t('settings.title')}</h1>
        <p className="text-sm text-muted">{t('settings.lead')}</p>
      </header>
      <SettingsSearch q={q} setQ={setQ} first={groups[0]?.items[0]?.s} listId="settings-index" />
      <nav id="settings-index" aria-label={t('settings.nav')} className="grid gap-5">
        {groups.map((g) => (
          <section key={g.id} aria-labelledby={`settings-index-${g.id}`} className="grid gap-2">
            <h2 id={`settings-index-${g.id}`} className="px-1 text-caption font-medium text-faint">{g.label}</h2>
            <ul className="grid divide-y divide-rule overflow-hidden rounded-lg border border-rule bg-surface">
              {g.items.map(({ s, label, desc }) => (
                <li key={s.id}>
                  <Link to={hrefOf(s)} className="flex min-h-13 no-underline items-center gap-3 px-4 py-2.5 transition-colors duration-100 hover:bg-sunken focus-visible:-outline-offset-2">
                    <span className="grid min-w-0 flex-1 gap-0.5">
                      <span className="flex items-center gap-1.5 text-sm font-medium text-ink">{label}{s.to ? <Elsewhere /> : null}</span>
                      {desc ? <span className="text-meta text-muted">{desc}</span> : null}
                    </span>
                    <ChevronRight aria-hidden className="size-4 shrink-0 text-faint" />
                  </Link>
                </li>
              ))}
            </ul>
          </section>
        ))}
        {!groups.length ? <NoMatch q={q} clear={() => setQ('')} /> : null}
      </nav>
    </div>
  )
}

export function SettingsLayout() {
  const { t } = useTranslation('core')
  const a = useAllowed()
  const wide = useWide()
  const { section } = useParams()
  return (
    <div className="grid grid-cols-[minmax(0,1fr)] gap-5 lg:grid-cols-[13.5rem_minmax(0,1fr)] lg:gap-10">
      {wide ? <aside className="hidden min-w-0 lg:block"><SettingsNav list={a.list} /></aside> : null}
      <div className="min-w-0">
        {/* A phone has no nav beside the page: a section leads back to the index. */}
        {section && !wide ? (
          <Link to="/settings" className="mb-3 -ml-1 inline-flex h-8 items-center gap-1 rounded-md pr-2 pl-1 text-meta font-medium text-muted hover:bg-sunken hover:text-ink [&_svg]:size-4">
            <ChevronLeft aria-hidden />{t('settings.title')}
          </Link>
        ) : null}
        <Outlet />
      </div>
    </div>
  )
}

export function SettingsIndex() {
  const a = useAllowed()
  const wide = useWide()
  if (!a.ready) return <Loading />
  const first = a.list.find((s) => !s.to)
  if (!first) return <SettingsNotFound />
  return wide ? <Navigate to={`/settings/${first.id}`} replace /> : <SettingsHome list={a.list} />
}

function SettingsNotFound() {
  const { t } = useTranslation('core')
  const a = useAllowed()
  const first = a.list.find((s) => !s.to)
  return (
    <EmptyState title={t('settings.notFound.title')} action={first ? <Link className="link" to={`/settings/${first.id}`}>{t('settings.notFound.back', { name: t(first.label) })}</Link> : undefined}>
      {t('settings.notFound.body')}
    </EmptyState>
  )
}

/** The loader of /settings/:section: the section's file is here before the section opens, so the page never shows a skeleton for it. */
export async function loadSection({ params }: LoaderFunctionArgs): Promise<ComponentType | null> {
  return (await settingsSections.find((s) => s.id === params.section)?.load?.())?.default ?? null
}
/** A tab or a filter of the section (?tab=) changes nothing the loader reads. */
export const sameSection = ({ currentParams, nextParams }: ShouldRevalidateFunctionArgs) => currentParams.section !== nextParams.section

export function SettingsRoute() {
  const { t } = useTranslation('core')
  const { section } = useParams()
  const Page = useLoaderData<typeof loadSection>()
  const a = useAllowed()
  if (!a.ready) return <Loading />
  const s = settingsSections.find((x) => x.id === section)
  if (!s) return <SettingsNotFound />
  if (s.to) return <Navigate to={s.to} replace />
  if (RANK[a.role] < RANK[s.minRole]) {
    return <EmptyState title={t('settings.needRole.title', { name: t(s.label) })}>{t('settings.needRole.body', { role: t(`common:role.${s.minRole}`) })}</EmptyState>
  }
  if (!a.on.has(s.module)) return <ModuleOff module={s.module} page />
  if (a.hidden(s)) return <ModuleOff module={ownerOf(s)} page />
  return <PageModule.Provider value={ownerOf(s)}>{Page ? <Page /> : s.element}</PageModule.Provider>
}

/** My account is the user menu's page now; the old /settings/account (links, bookmarks, SSO `next`) lands there with its ?query and #anchor. */
export function AccountMoved() {
  const l = useLocation()
  return <Navigate to={{ pathname: '/account', search: l.search, hash: l.hash }} replace />
}
