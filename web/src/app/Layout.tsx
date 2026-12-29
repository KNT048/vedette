import { Suspense, useEffect, useRef, useState, type ReactNode } from 'react'
import { Outlet, ScrollRestoration, useLocation } from 'react-router'
import { useTranslation } from 'react-i18next'
import { Menu } from 'lucide-react'
import { RevokedBanner } from '@/features/core/UpdateSignals'
import { TwoStepAsk } from '@/features/core/TwoStepPrompt'
import { PageModule } from '@/lib/v1'
import { Logo } from '@/components/brand/Logo'
import { Loading } from '@/components/common/States'
import { UnsavedGuard } from '@/components/common/UnsavedGuard'
import { OutcomeFollower } from '@/components/common/OutcomeFollower'
import { Slot } from '@/components/common/Slot'
import { SampleDataNote } from '@/components/common/SampleDataNote'
import { useDeepLinkTarget } from '@/components/common/DependencyLink'
import { Dialog, DialogTrigger, DrawerContent } from '@/components/ui/dialog'
import { shellNamespaces } from './feature'
import { PipelineStatus } from './PipelineStatus'
import { rememberPage } from './commands'
import { settingsSections } from './feature'
import { Brand, HomeLink, NavList, Sidebar, UserMenu } from './Sidebar'
import { ShellSearch } from './ShellSearch'
import { navItemOf, useNavState } from './nav'
import { useWarmLinks } from './warm'
import { useViewMotion } from './viewMotion'
import { PageIcon } from '@/lib/pageIcon'
import { useCurrentNavPlace } from '@/lib/navPlace'
import { useMe } from '@/lib/session'
import { cn } from '@/lib/utils'
import { DEMO } from '@/demo/demo'

/** Browser tab title per page (WCAG 2.4.2) and focus on the content when the page changes (a screen reader reads the new page). */
function usePageChrome() {
  const { t, i18n } = useTranslation(['common', ...shellNamespaces])
  const loc = useLocation()
  const first = useRef(true)
  useEffect(() => {
    const p = loc.pathname
    const item = navItemOf(p)
    const label = item ? t(item.label) : p === '/account' || p.startsWith('/settings/account') ? t('layout.myAccount') : p.startsWith('/settings') ? t('layout.settings') : null
    document.title = label ? `${label} | Vedette` : 'Vedette'
  }, [loc.pathname, t, i18n.language])
  // Focus moves only when the page changes: not when its words arrive (t changes) nor on a tab or filter of the same page (?tab=),
  // which would take a keyboard user's focus off the tab they just moved to.
  useEffect(() => {
    if (first.current) { first.current = false; return }
    document.getElementById('main')?.focus({ preventScroll: true })
  }, [loc.pathname])
}

const iconButton = 'grid size-8 shrink-0 place-items-center rounded-md text-faint transition-colors duration-100 hover:bg-sunken hover:text-ink [&_svg]:size-4'

/** `loading`: the first load of a lazy page opened straight from its URL (the router's hydrate fallback): the shell is drawn at
 *  once, with a loading state where the page goes, so the sidebar and top bar never give way to a full-page skeleton. */
export function Layout({ loading = false }: { loading?: boolean }) {
  const { t } = useTranslation(['common', ...shellNamespaces])
  const [open, setOpen] = useState(false)
  // A link in the drawer closes it and the page change moves focus to #main; Esc or the close button return it to "Open menu".
  const byLink = useRef(false)
  const nav = useNavState()
  const loc = useLocation()
  usePageChrome()
  useWarmLinks()
  useDeepLinkTarget() // docs/UI.md §0: a deep link's #field is focused once its page has drawn it
  const closeByLink = () => { byLink.current = true; setOpen(false) }
  const item = navItemOf(loc.pathname)
  return (
    <div className={cn('min-h-dvh lg:grid', nav.rail ? 'lg:grid-cols-[60px_minmax(0,1fr)]' : 'lg:grid-cols-[228px_minmax(0,1fr)]')}>
      <a href="#main" className="sr-only focus:not-sr-only focus:fixed focus:left-2 focus:top-2 focus:z-50 focus:rounded-md focus:bg-surface focus:px-3 focus:py-2">{t('layout.skip')}</a>
      {/* The column paints the background and the rule down the whole page (it stretches with the grid row); only its content is sticky. */}
      <div className="hidden border-r border-rule bg-side lg:block">
        <Sidebar nav={nav} />
      </div>
      <div className="flex min-w-0 flex-col">
        {/* The menu button is the Dialog's trigger, so Esc and ✕ give focus back to it (WCAG 2.4.3); a link gives it to #main. */}
        <Dialog open={open} onOpenChange={(v) => { if (v) byLink.current = false; setOpen(v) }}>
          <header className="sticky top-0 z-30 flex h-13 items-center gap-2 border-b border-rule bg-topbar px-3 backdrop-blur-md backdrop-saturate-150 sm:gap-2.5 lg:px-5">
            <DialogTrigger asChild><button type="button" className={cn(iconButton, 'lg:hidden')} aria-label={t('layout.openMenu')}><Menu /></button></DialogTrigger>
            <HomeLink className="shrink-0 lg:hidden"><Logo variant="mark" className="h-5" /></HomeLink>
            <Place />
            <ShellSearch />
            <div className="ml-auto flex shrink-0 items-center gap-2 sm:gap-3">
              {/* S-CORE-3: an admin without two-step sign-in is asked on every page, once; not in the read-only demo, where it cannot be turned on */}
              {DEMO ? null : <TwoStepAsk />}
              {/* docs/UI.md §2: the shell.status slot (#850 "1 scan running") */}
              <Slot name="shell.status" props={{ compact: true }} />
              <span className="hidden sm:contents"><SampleDataNote /></span>
              <PipelineStatus />
            </div>
          </header>
          <DrawerContent title={t('layout.nav')} returnFocus={() => !byLink.current}>
            {/* Header row: brand and org, the ✕ on its right, so the ✕ never sits over an entry. */}
            <div className="flex min-h-9 items-center pr-10"><Brand onNavigate={closeByLink} /></div>
            <div className="flex-1"><NavList nav={nav} drawer onNavigate={closeByLink} /></div>
            <div className="border-t border-rule pt-2">
              <UserMenu onNavigate={closeByLink} />
            </div>
          </DrawerContent>
        </Dialog>
        <RevokedBanner />
        <OutcomeFollower />
        <UnsavedGuard />
        <Page key={pageOf(loc.pathname)} path={loc.pathname}>
          <PageModule.Provider value={item?.module ?? null}>
            <PageIcon.Provider value={item?.to === loc.pathname ? item.icon : null}>
              {loading ? <Loading /> : <Suspense fallback={<Loading />}><Outlet /></Suspense>}
            </PageIcon.Provider>
          </PageModule.Provider>
        </Page>
      </div>
      <ScrollRestoration />
    </div>
  )
}

/** Where the person is, in the menu's own words ("Assets / Devices"), always in sight in the top bar. Words, not links: a page
 *  below another has its own way back above its title. Only where the bar has room beside the search and the notices; and it remembers
 *  the page for the search. */
function Place() {
  const { t } = useTranslation(['common', ...shellNamespaces])
  const { pathname } = useLocation()
  const place = useCurrentNavPlace()
  const me = useMe().data
  const item = navItemOf(place ?? pathname)
  const section = settingsSections.find((s) => !s.to && pathname === `/settings/${s.id}`)
  const at = section ? `/settings/${section.id}` : pathname === '/help' ? '/help' : item && !item.hidden && item.to === pathname ? item.to : null
  useEffect(() => { if (at && me) rememberPage(me.id, at) }, [at, me])
  const parts = section ? [t('layout.settings'), t(section.label)]
    : item && !item.hidden ? [...(item.group === 'pinned' ? [] : [t(`layout.group.${item.group}`)]), t(item.label)] : []
  if (!parts.length) return null
  return (
    <p className="mr-1 hidden max-w-72 shrink-0 items-center gap-1.5 text-sm whitespace-nowrap text-faint xl:flex">
      {parts.map((p, i) => (
        <span key={p} className="flex min-w-0 items-center gap-1.5">
          {i ? <span aria-hidden>/</span> : null}
          <span className={cn('truncate', i === parts.length - 1 && 'font-medium text-ink')}>{p}</span>
        </span>
      ))}
    </p>
  )
}

/** How long a page counts as just opened: its parts, and the answers that arrive in this time, rise into place (index.css, page-enter). */
const ENTER_MS = 1000

/** The sections of Settings are one page: its menu stays where it is, and only the section comes in (viewMotion.ts). */
const pageOf = (path: string) => (path.startsWith('/settings') ? '/settings' : path)

/** The page's place, new for each path. Its blocks rise one after the other from the top, once: a tab, a filter or a list that reads
 *  itself again later moves nothing. */
function Page({ path, children }: { path: string; children: ReactNode }) {
  const main = useRef<HTMLElement>(null)
  useViewMotion(main, path)
  const [entering, setEntering] = useState(true)
  useEffect(() => {
    const id = window.setTimeout(() => setEntering(false), ENTER_MS)
    return () => window.clearTimeout(id)
  }, [])
  return <main ref={main} id="main" tabIndex={-1} className={cn('mx-auto w-full max-w-[1240px] px-4 pt-5 pb-24 outline-none sm:px-6 lg:px-10 lg:pt-8', entering && 'page-enter')}>{children}</main>
}
