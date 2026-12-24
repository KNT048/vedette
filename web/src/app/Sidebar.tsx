// The lean sidebar (docs/UI.md §2): the brand, an always-visible block, groups that open and close and remember it per user, then
// Settings and Help, and the account at the foot. An icon rail from lg, the same list in the phone drawer. Every number lives once,
// on its page: an entry with work waiting shows a dot (crimson when something is exploited or under attack) and says the count to a
// screen reader and on hover. Lives in app/ (one caller: Layout).
import { useState, type ComponentProps, type ReactNode } from 'react'
import { Link, NavLink, useLocation, useNavigate } from 'react-router'
import { useTranslation } from 'react-i18next'
import { useQueryClient } from '@tanstack/react-query'
import { Bug, ChevronRight, ChevronsUpDown, CircleHelp, LogOut, PanelLeft, Settings, Tag as TagIcon, UserCog } from 'lucide-react'
import { BugReportDialog } from '@/features/core/BugReportDialog'
import { useUpdatesBanner } from '@/features/core/api'
import { navItems, type NavItem } from './feature'
import { GROUPS, GROUP_ICON, badgeOf, navItemOf, useNavSummary, type NavBadge, type NavState, type NavSummary, type ShellGroup } from './nav'
import { useModules } from '@/lib/modules'
import { useCurrentNavPlace } from '@/lib/navPlace'
import { scopeOf, type Scope } from '@/lib/v1'
import { ScopeBadge } from '@/components/common/V1Scope'
import { useMe } from '@/lib/session'
import { api } from '@/lib/api'
import { setTheme, useTheme, type ThemePref } from '@/lib/theme'
import { setMotion, useMotion, type MotionPref } from '@/lib/motion'
import { Logo } from '@/components/brand/Logo'
import { Tooltip } from '@/components/ui/tooltip'
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuLabel, DropdownMenuRadioGroup, DropdownMenuRadioItem, DropdownMenuSeparator, DropdownMenuTrigger } from '@/components/ui/dropdown-menu'
import { fmtNumber } from '@/lib/format'
import { cn } from '@/lib/utils'

type Entry = { item: NavItem; scope: Scope; badge: NavBadge | null }

function useEntries(): { pinned: Entry[]; groups: { id: ShellGroup; entries: Entry[] }[]; ready: boolean } {
  const { data } = useModules()
  const enabled = new Set(data?.modules.filter((m) => m.enabled).map((m) => m.id))
  const summary: NavSummary | undefined = useNavSummary(!!data && enabled.has('findings'))
  // A module left out of v1 has no entry unless this box has it on (#819); while loading, it is not shown either.
  const scope = (n: NavItem) => scopeOf(n.module, data ? enabled.has(n.module) : undefined)
  const all = navItems.filter((n) => !n.hidden && (!data || enabled.has(n.module)) && scope(n) !== 'hidden').map((item) => ({ item, scope: scope(item), badge: badgeOf(item.to, summary) }))
  const pinned = all.filter((e) => e.item.group === 'pinned')
  return { pinned, ready: !!data, groups: GROUPS.map((id) => ({ id, entries: all.filter((e) => e.item.group === id) })) }
}

const itemClass = (rail: boolean, drawer: boolean) => ({ isActive }: { isActive: boolean }) => cn(
  // -outline-offset-2: the ring is drawn inside, so a group's overflow (its open/close animation) never clips it (as PageTabs).
  'relative flex items-center rounded-md text-sm font-medium text-muted transition-colors duration-100 hover:bg-sunken hover:text-ink focus-visible:-outline-offset-2 [&_svg]:size-4 [&_svg]:shrink-0 [&_svg]:text-faint',
  rail ? 'size-9 justify-center' : cn('gap-2.5 px-2', drawer ? 'min-h-10' : 'min-h-7.5'),
  // The current entry: the surface lifted from the sidebar, a vivid bar at its edge (nav-current) and aria-current (NavLink).
  isActive && 'nav-current bg-surface text-ink hover:bg-surface dark:bg-sunken [&_svg]:text-accent',
)

/** The class of an entry that is current by its path, or because the page shown belongs to it (`here`, useNavPlace: a run's page). */
const entryClass = (rail: boolean, drawer: boolean, here: boolean) => ({ isActive }: { isActive: boolean }) => itemClass(rail, drawer)({ isActive: isActive || here })

/** A rail link under a Tooltip trigger. Radix's Slot joins a child's className as a string, and NavLink's className is a function, so
 *  the trigger wraps this component (string-free props) and the function stays inside. */
function RailLink({ to, end, here = false, children, ...rest }: Omit<ComponentProps<typeof NavLink>, 'className' | 'children'> & { here?: boolean; children: ReactNode }) {
  return <NavLink to={to} end={end} {...rest} className={entryClass(true, false, here)}>{children}</NavLink>
}

/** Work waiting behind an entry of the rail, where a number has no room: a dot on its icon, crimson when something is exploited or under
 *  attack (or a high or critical incident is open), ink when other urgent work waits. The count is in the words. */
function BadgeDot({ badge }: { badge: NavBadge }) {
  if (!badge.urgent) return null
  return <i aria-hidden className={cn('absolute -top-0.5 -right-0.75 size-1.75 rounded-full ring-2 ring-side', badge.hot ? 'bg-exploited' : 'bg-muted')} />
}

/** How much waits, at the end of the entry's line; crimson as the dot is. The words after it are for a screen reader and the title. */
function Count({ n, hot }: { n: number; hot?: boolean }) {
  return <span className={cn('ml-auto shrink-0 rounded-full px-1.5 text-caption leading-4.5 font-semibold tabular-nums', hot ? 'bg-exploited-deep text-on-exploited' : 'bg-sunken text-muted')}>{fmtNumber(n)}</span>
}

function EntryLink({ e, rail, drawer, onNavigate, here = false }: { e: Entry; rail: boolean; drawer: boolean; onNavigate?: () => void; here?: boolean }) {
  const { t } = useTranslation()
  const label = t(e.item.label)
  const words = e.badge ? `${e.badge.count} ${t(e.badge.key)}` : null
  const preview = e.scope === 'leaving' ? t(`scope.${e.scope}`) : null
  // The name is the visible label, then the count and its meaning ("Findings 9 devices to handle", WCAG 2.5.3)
  const sr = words ? <>{' '}<span className="sr-only">{words}</span></> : null
  const count = e.badge ? <>{' '}<Count n={e.badge.count} hot={e.badge.hot} />{' '}<span className="sr-only">{t(e.badge.key)}</span></> : null
  if (rail) {
    return (
      <Tooltip describe={false} content={[label, words, preview].filter(Boolean).join(', ')}>
        <RailLink to={e.item.to} end={e.item.end} here={here} onClick={onNavigate}>
          <span className="relative grid shrink-0 place-items-center"><e.item.icon aria-hidden />{e.badge ? <BadgeDot badge={e.badge} /> : null}</span><span className="sr-only">{label}{preview ? ` ${preview}` : ''}</span>{sr}
        </RailLink>
      </Tooltip>
    )
  }
  return (
    <NavLink to={e.item.to} end={e.item.end} onClick={onNavigate} title={words ?? undefined} className={entryClass(false, drawer, here)}>
      <e.item.icon aria-hidden /><span className="min-w-0 truncate">{label}</span>{count}
      {/* the space keeps the badge a word of the link's name ("Response Not in release") */}{e.scope === 'leaving' ? ' ' : null}<ScopeBadge short scope={e.scope === 'preview' ? 'v1' : e.scope} className="-mr-0.5 ml-auto h-5 shrink-0 px-1" />
    </NavLink>
  )
}

/** A group: its header opens it and closes the one that was open. The entries are in place at once and their words fade in after them,
 *  so the menu answers the press in the same frame and still reads as opening. */
function Group({ id, entries, nav, drawer, onNavigate, here }: { id: ShellGroup; entries: Entry[]; nav: NavState; drawer: boolean; onNavigate?: () => void; here?: string }) {
  const { t } = useTranslation()
  const name = t(`layout.group.${id}`)
  const open = nav.isOpen(id)
  const current = nav.here === id
  const [was, setWas] = useState(open)
  const [moved, setMoved] = useState(false) // a group open when the menu arrives is simply there
  if (open !== was) { setWas(open); setMoved(true) }
  const Icon = GROUP_ICON[id]
  const urgent = entries.filter((e) => e.badge?.urgent)
  const total = urgent.reduce((n, e) => n + e.badge!.count, 0)
  const parts = urgent.map((e) => `${t(e.item.label)} ${e.badge!.count} ${t(e.badge!.key)}`).join(', ')
  const region = `nav-group-${id}${drawer ? '-drawer' : ''}`
  return (
    <div className="grid grid-cols-[minmax(0,1fr)]">
      <button
        type="button"
        aria-expanded={open}
        aria-controls={region}
        onClick={() => nav.toggle(id)}
        className={cn('flex items-center gap-2.5 rounded-md px-2 text-left text-sm font-semibold text-muted transition-colors duration-100 hover:bg-sunken hover:text-ink focus-visible:-outline-offset-2 [&_svg]:shrink-0', drawer ? 'min-h-10' : 'min-h-8',
          // closed over the page shown: the header carries the mark its entry would
          current && !open && 'nav-current text-ink')}
      >
        <Icon aria-hidden className={cn('size-4', current ? 'text-accent' : 'text-faint')} />
        <span className="min-w-0 truncate">{name}{current ? <span className="sr-only">, {t('layout.groupHere')}</span> : null}</span>
        {/* No aria-label: the name is the visible text (WCAG 2.5.3) plus sr-only words after it: "Assets 2 waiting: Devices 2 to review". */}
        {!open && total ? <>{' '}<Count n={total} hot={urgent.some((e) => e.badge!.hot)} />{' '}<span className="sr-only">{t('layout.groupWaiting', { parts })}</span></> : null}
        <ChevronRight aria-hidden className={cn('size-3.5 text-faint', !(!open && total) && 'ml-auto', open && 'rotate-90')} />
      </button>
      {/* The closed links stay in the page but `hidden`: out of the tab order, the accessibility tree and every role query, while the
          header still controls something. A div, not a ul: many page tests query the one list or listitem of their page. */}
      <div id={region} role="group" aria-label={name} hidden={!open} className={cn('mt-0.5 grid-cols-[minmax(0,1fr)] gap-px pl-2', open && 'grid', moved && 'nav-reveal')}>
        {entries.map((e) => <EntryLink key={e.item.to} e={e} rail={false} drawer={drawer} onNavigate={onNavigate} here={here === e.item.to} />)}
      </div>
    </div>
  )
}

/** The list: pinned entries, then each group (one visible entry: a plain item; none: nothing), then Settings and Help at the foot. */
export function NavList({ nav, rail = false, drawer = false, onNavigate }: { nav: NavState; rail?: boolean; drawer?: boolean; onNavigate?: () => void }) {
  const { t } = useTranslation()
  const { pathname } = useLocation()
  const { pinned, groups, ready } = useEntries()
  const place = useCurrentNavPlace() // a page whose path is not under its entry (a run's page) says where it belongs
  const here = navItemOf(place ?? pathname)
  const placed = place ? here?.to : undefined
  const inSettings = !!place?.startsWith('/settings')
  const list = (entries: Entry[], label?: string) => (
    <div role={label ? 'group' : undefined} aria-label={label} className={cn('grid gap-px', rail ? 'justify-items-center' : 'grid-cols-[minmax(0,1fr)]')}>
      {entries.map((e) => <EntryLink key={e.item.to} e={e} rail={rail} drawer={drawer} onNavigate={onNavigate} here={placed === e.item.to} />)}
    </div>
  )
  return (
    // The entries move under the pointer when a group opens, so the second press of a double click would open a page nobody chose.
    <nav aria-label={t('layout.nav')} onClickCapture={(e) => { if (e.detail > 1 && (e.target as Element).closest('a')) { e.preventDefault(); e.stopPropagation() } }} className="flex min-h-full flex-col gap-2">
      {list(pinned)}
      {/* The groups wait for /modules: before it, every entry would show and a one-entry group would flip from header to item. */}
      {(ready ? groups : []).filter((g) => g.entries.length).map((g) => (
        <div key={g.id} className={cn(rail && 'mx-1.5 border-t border-rule pt-3')}>
          {rail || g.entries.length === 1
            ? list(g.entries, rail ? t(`layout.group.${g.id}`) : undefined)
            : <Group id={g.id} entries={g.entries} nav={nav} drawer={drawer} onNavigate={onNavigate} here={placed} />}
        </div>
      ))}
      <div className={cn('mt-auto grid gap-px pt-2', rail ? 'justify-items-center' : 'grid-cols-[minmax(0,1fr)]')}>
        {rail ? (
          <>
            <Tooltip describe={false} content={t('layout.settings')}>
              <RailLink to="/settings" here={inSettings} onClick={onNavigate}><Settings aria-hidden /><span className="sr-only">{t('layout.settings')}</span></RailLink>
            </Tooltip>
            {/* Help: the user cookbook (docs/cookbook), bundled in the build so it works offline. */}
            <Tooltip describe={false} content={t('layout.help')}>
              <RailLink to="/help" onClick={onNavigate}><CircleHelp aria-hidden /><span className="sr-only">{t('layout.help')}</span></RailLink>
            </Tooltip>
          </>
        ) : (
          <>
            <NavLink to="/settings" onClick={onNavigate} className={entryClass(false, drawer, inSettings)}><Settings aria-hidden />{t('layout.settings')}</NavLink>
            <NavLink to="/help" onClick={onNavigate} className={itemClass(false, drawer)}><CircleHelp aria-hidden />{t('layout.help')}</NavLink>
          </>
        )}
      </div>
    </nav>
  )
}

const initials = (n: string | undefined) => (n ?? '').split(/[\s@.]+/).filter(Boolean).slice(0, 2).map((w) => w[0]!.toUpperCase()).join('') || '·'

/** The account at the foot of the sidebar: initials, name and role; a menu with the email, the theme, My account, Report a problem,
 *  the running version (it leads to Updates) and Sign out. `onNavigate`: the drawer closes when an entry leaves the page. */
export function UserMenu({ rail = false, onNavigate }: { rail?: boolean; onNavigate?: () => void }) {
  const { t } = useTranslation()
  const { data: me } = useMe()
  const theme = useTheme()
  const motion = useMotion()
  const qc = useQueryClient()
  const navigate = useNavigate()
  const version = useUpdatesBanner().data?.components.find((c) => c.id === 'software')?.version
  const [bug, setBug] = useState(false)
  async function logout() {
    await api.post('/auth/logout')
    qc.clear()
    navigate('/login')
  }
  const avatar = <span aria-hidden className="grid size-6.5 shrink-0 place-items-center rounded-full bg-selected text-caption font-semibold text-muted ring-1 ring-inset ring-rule-strong">{initials(me?.name)}</span>
  const trigger = rail ? (
    <button type="button" aria-label={`${t('layout.account')}: ${me?.name ?? ''}`} className="grid size-9 place-items-center rounded-md hover:bg-sunken">{avatar}</button>
  ) : (
    <button type="button" className="flex w-full items-center gap-2.5 rounded-md px-1.5 py-1.5 text-left hover:bg-sunken aria-expanded:bg-sunken">
      {avatar}
      <span className="sr-only">{t('layout.account')}:</span>{' '}
      <span className="grid min-w-0 flex-1 leading-4">
        <span className="truncate text-sm font-medium text-ink">{me?.name}</span>
        <span className="truncate text-caption text-faint">{me ? t(`role.${me.role}`) : ''}</span>
      </span>
      <ChevronsUpDown aria-hidden className="size-3.5 shrink-0 text-faint" />
    </button>
  )
  return (
    <>
      <BugReportDialog open={bug} onOpenChange={setBug} />
      <DropdownMenu>
        {rail ? <Tooltip describe={false} content={me?.name ?? t('layout.account')}><DropdownMenuTrigger asChild>{trigger}</DropdownMenuTrigger></Tooltip> : <DropdownMenuTrigger asChild>{trigger}</DropdownMenuTrigger>}
        <DropdownMenuContent align="start" side={rail ? 'right' : 'top'} className="w-60">
          <DropdownMenuLabel className="truncate">{me?.email}</DropdownMenuLabel>
          <DropdownMenuSeparator />
          <DropdownMenuLabel>{t('layout.theme')}</DropdownMenuLabel>
          <DropdownMenuRadioGroup value={theme} onValueChange={(v) => setTheme(v as ThemePref)}>
            <DropdownMenuRadioItem value="system">{t('layout.themeSystem')}</DropdownMenuRadioItem>
            <DropdownMenuRadioItem value="light">{t('layout.themeLight')}</DropdownMenuRadioItem>
            <DropdownMenuRadioItem value="dark">{t('layout.themeDark')}</DropdownMenuRadioItem>
          </DropdownMenuRadioGroup>
          <DropdownMenuSeparator />
          <DropdownMenuLabel>{t('layout.motion')}</DropdownMenuLabel>
          <DropdownMenuRadioGroup value={motion} onValueChange={(v) => setMotion(v as MotionPref)}>
            <DropdownMenuRadioItem value="system">{t('layout.motionSystem')}</DropdownMenuRadioItem>
            <DropdownMenuRadioItem value="full">{t('layout.motionFull')}</DropdownMenuRadioItem>
          </DropdownMenuRadioGroup>
          <DropdownMenuSeparator />
          <DropdownMenuItem onSelect={() => { onNavigate?.(); navigate('/account') }}><UserCog />{t('layout.myAccount')}</DropdownMenuItem>
          {/* Not onNavigate: the bug dialog lives in this menu, so closing the drawer would close it too; it opens over the drawer. */}
          <DropdownMenuItem onSelect={() => setBug(true)}><Bug />{t('layout.reportProblem')}</DropdownMenuItem>
          {/* The running version: one entry here, leading to Updates (as Grafana and Home Assistant show theirs). */}
          {version ? <DropdownMenuItem onSelect={() => { onNavigate?.(); navigate('/settings/updates') }}><TagIcon />{t('core:updates.footerVersion', { version })}</DropdownMenuItem> : null}
          <DropdownMenuSeparator />
          <DropdownMenuItem onSelect={() => { onNavigate?.(); void logout() }}><LogOut />{t('layout.logout')}</DropdownMenuItem>
        </DropdownMenuContent>
      </DropdownMenu>
    </>
  )
}

/** The product's logo, and the organisation this box watches. */
export function Brand({ rail = false, onNavigate }: { rail?: boolean; onNavigate?: () => void }) {
  const { data: me } = useMe()
  if (rail) return <HomeLink className="grid h-9 justify-items-center content-center px-1.5"><Logo variant="mark" className="h-5.5" /></HomeLink>
  // The logo, never the name typed out (docs/brand); the organisation this box watches under it.
  return (
    <HomeLink onClick={onNavigate} className="grid h-9 min-w-0 content-center gap-1 px-2">
      <Logo className="h-5" />
      <span className="truncate text-caption leading-none text-faint">{me?.org}</span>
    </HomeLink>
  )
}

/** The logo leads Home from every other page, as people expect of a logo. */
export function HomeLink({ className, children, onClick }: { className?: string; children: ReactNode; onClick?: () => void }) {
  const { t } = useTranslation()
  if (useLocation().pathname === '/') return <div className={className}>{children}</div> // Home already: no link to itself
  return <Link to="/" onClick={onClick} className={cn('rounded-md no-underline', className)}>{children}{' '}<span className="sr-only">{t('layout.logoHome')}</span></Link>
}

/** The desktop column (from lg): the brand with the button that folds the menu at its right end (under the logo in the rail), the list,
 *  and the account at the foot. The button is one element in both, so it keeps the focus when it is pressed. */
export function Sidebar({ nav }: { nav: NavState }) {
  const { t } = useTranslation()
  const rail = nav.rail
  const fold = rail ? t('layout.expand') : t('layout.collapse')
  return (
    <div className={cn('sticky top-0 flex h-dvh flex-col gap-4 py-3', rail ? 'items-center px-1.5' : 'px-2.5')}>
      <div className={cn('flex shrink-0 items-center', rail ? 'flex-col gap-2' : 'justify-between gap-2')}>
        <Brand rail={rail} />
        <Tooltip content={fold} side={rail ? 'right' : 'bottom'} describe={false}>
          <button type="button" aria-label={fold} onClick={() => nav.setRail(!rail)} className={cn('grid shrink-0 place-items-center rounded-md text-faint transition-colors duration-100 hover:bg-sunken hover:text-ink [&_svg]:size-4', rail ? 'size-9' : 'size-8')}><PanelLeft aria-hidden /></button>
        </Tooltip>
      </div>
      <div className={cn('min-h-0 flex-1 overflow-y-auto', rail ? 'w-full' : '-mx-2.5 px-2.5')}><NavList nav={nav} rail={rail} /></div>
      <div className={cn('border-t border-rule pt-2', rail ? 'grid w-full justify-items-center' : '')}>
        <UserMenu rail={rail} />
      </div>
    </div>
  )
}
