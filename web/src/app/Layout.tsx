import { Suspense, useEffect, useRef, useState, type FormEvent, type ReactNode } from 'react'
import { Outlet, ScrollRestoration, useLocation, useNavigate } from 'react-router'
import { useTranslation } from 'react-i18next'
import { Menu, PanelLeft, Search } from 'lucide-react'
import { RevokedBanner } from '@/features/core/UpdateSignals'
import { TwoStepAsk } from '@/features/core/TwoStepPrompt'
import { PageModule } from '@/lib/v1'
import { Logo } from '@/components/brand/Logo'
import { Loading } from '@/components/common/States'
import { OutcomeFollower } from '@/components/common/OutcomeFollower'
import { Slot } from '@/components/common/Slot'
import { SampleDataNote } from '@/components/common/SampleDataNote'
import { useDeepLinkTarget } from '@/components/common/DependencyLink'
import { Tooltip } from '@/components/ui/tooltip'
import { Dialog, DialogTrigger, DrawerContent } from '@/components/ui/dialog'
import { shellNamespaces } from './feature'
import { PipelineStatus } from './PipelineStatus'
import { Brand, NavList, Sidebar, UserMenu } from './Sidebar'
import { navItemOf, useNavState } from './nav'
import { useWarmLinks } from './warm'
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
  const collapse = nav.rail ? t('layout.expand') : t('layout.collapse')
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
          <header className="sticky top-0 z-30 flex h-13 items-center gap-2 border-b border-rule bg-topbar px-3 backdrop-blur-md backdrop-saturate-150 sm:gap-2.5 lg:pr-5">
            <DialogTrigger asChild><button type="button" className={cn(iconButton, 'lg:hidden')} aria-label={t('layout.openMenu')}><Menu /></button></DialogTrigger>
            <Logo variant="mark" className="h-5 shrink-0 lg:hidden" />
            <Tooltip content={collapse} side="bottom" describe={false}>
              <button type="button" className={cn(iconButton, 'hidden lg:grid')} aria-label={collapse} onClick={() => nav.setRail(!nav.rail)}><PanelLeft /></button>
            </Tooltip>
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
            <div className="flex min-h-9 items-center pr-10"><Brand /></div>
            <div className="flex-1"><NavList nav={nav} drawer onNavigate={closeByLink} /></div>
            <div className="border-t border-rule pt-2">
              <UserMenu onNavigate={closeByLink} />
            </div>
          </DrawerContent>
        </Dialog>
        <RevokedBanner />
        <OutcomeFollower />
        <Page key={loc.pathname}>
          <PageModule.Provider value={navItemOf(loc.pathname)?.module ?? null}>{loading ? <Loading /> : <Suspense fallback={<Loading />}><Outlet /></Suspense>}</PageModule.Provider>
        </Page>
      </div>
      <ScrollRestoration />
    </div>
  )
}

/** How long a page counts as just opened: its parts, and the answers that arrive in this time, rise into place (index.css, page-enter). */
const ENTER_MS = 1000

/** The page's place, new for each path. Its blocks rise one after the other from the top, once: a tab, a filter or a list that reads
 *  itself again later moves nothing. */
function Page({ children }: { children: ReactNode }) {
  const [entering, setEntering] = useState(true)
  useEffect(() => {
    const id = window.setTimeout(() => setEntering(false), ENTER_MS)
    return () => window.clearTimeout(id)
  }, [])
  return <main id="main" tabIndex={-1} className={cn('mx-auto w-full max-w-[1240px] px-4 pt-5 pb-24 outline-none sm:px-6 lg:px-10 lg:pt-8', entering && 'page-enter')}>{children}</main>
}

const CVE = /^CVE-\d{4}-\d{4,}$/i

/** The one search of the shell: a CVE id opens its page, anything else (a product, an address, a domain) is looked up on this box.
 *  ⌘K or Ctrl+K focuses it from anywhere; Esc leaves it. */
function ShellSearch() {
  const { t } = useTranslation()
  const navigate = useNavigate()
  const box = useRef<HTMLInputElement>(null)
  const [q, setQ] = useState('')
  const mac = typeof navigator !== 'undefined' && /Mac|iPhone|iPad/.test(navigator.platform)
  useEffect(() => {
    const on = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') { e.preventDefault(); box.current?.focus(); box.current?.select() }
    }
    window.addEventListener('keydown', on)
    return () => window.removeEventListener('keydown', on)
  }, [])
  const submit = (e: FormEvent) => {
    e.preventDefault()
    const v = q.trim()
    if (!v) return
    navigate(CVE.test(v) ? `/cve/${v.toUpperCase()}` : `/lookup?q=${encodeURIComponent(v)}`)
    setQ('')
    box.current?.blur()
  }
  return (
    <form role="search" aria-label={t('layout.search.label')} onSubmit={submit}
      className="group flex h-8 min-w-0 flex-1 items-center gap-2 rounded-md bg-surface pr-1.5 pl-2.5 text-faint ring-1 ring-inset ring-rule transition-shadow duration-100 hover:ring-rule-strong focus-within:ring-accent focus-within:outline-3 focus-within:outline-accent-soft sm:max-w-90">
      <Search aria-hidden className="size-3.5 shrink-0" />
      <input ref={box} type="search" value={q} onChange={(e) => setQ(e.target.value)} maxLength={200}
        onKeyDown={(e) => { if (e.key === 'Escape') { setQ(''); e.currentTarget.blur() } }}
        placeholder={t('layout.search.placeholder')} aria-label={t('layout.search.label')}
        className="h-full min-w-0 flex-1 bg-transparent text-input text-ink outline-none placeholder:text-faint focus-visible:outline-none [&::-webkit-search-cancel-button]:hidden" />
      <kbd aria-hidden className="hidden h-4.5 items-center gap-0.5 rounded-xs bg-paper px-1 font-sans text-caption leading-none font-medium text-faint ring-1 ring-inset ring-rule-strong group-focus-within:hidden sm:inline-flex">{mac ? '⌘' : 'Ctrl'} K</kbd>
    </form>
  )
}
