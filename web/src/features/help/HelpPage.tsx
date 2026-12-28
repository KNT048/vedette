import { useEffect } from 'react'
import { Link, useLocation, useParams, useSearchParams } from 'react-router'
import { useTranslation } from 'react-i18next'
import { ArrowLeft, ArrowRight, Bell, BookOpen, Clock, FileText, Globe, MonitorSmartphone, Radar, RefreshCw, Rocket, SearchX, ShieldCheck, Sparkles, type LucideIcon } from 'lucide-react'
import { PageHeader } from '@/components/common/PageHeader'
import { EmptyState } from '@/components/common/States'
import { ListToolbar } from '@/components/common/ListParts'
import { TextAction, TextLink } from '@/components/common/TextLink'
import { cn } from '@/lib/utils'
import { Markdown } from './Markdown'
import { RECIPES, recipeBySlug, searchRecipes, type Recipe } from './cookbook'

type Group = 'start' | 'daily' | 'protect' | 'maintain' | 'more'
/** Each guide's icon, its group on the Help page and the key of its short title; a guide added later falls into "More". */
const GUIDE: Record<string, { icon: LucideIcon; group: Group }> = {
  '01-install-and-setup': { icon: Rocket, group: 'start' },
  '02-add-devices-and-agents': { icon: MonitorSmartphone, group: 'start' },
  '03-read-and-fix-a-finding': { icon: ShieldCheck, group: 'daily' },
  '04-alerts-email-telegram-zalo': { icon: Bell, group: 'daily' },
  '07-periodic-report': { icon: FileText, group: 'daily' },
  '05-external-exposure-scan': { icon: Globe, group: 'protect' },
  '06-honeypot-decoys': { icon: Radar, group: 'protect' },
  '11-ai-log-watch': { icon: Sparkles, group: 'protect' },
  '08-updates-backup-restore': { icon: RefreshCw, group: 'maintain' },
}
const GROUPS: Group[] = ['start', 'daily', 'protect', 'maintain', 'more']
const metaOf = (slug: string) => GUIDE[slug] ?? { icon: BookOpen, group: 'more' as const }

/** A goal as a sentence: the recipes write it after "Goal:" in lower case. */
const sentence = (s: string) => (s ? `${s[0]!.toUpperCase()}${s.slice(1)}${/[.!?]$/.test(s) ? '' : '.'}` : s)

function useShort() {
  const { t } = useTranslation('help')
  return (r: Recipe) => t(`guide.${r.slug}`, { defaultValue: r.title })
}

/** /help: the guides of docs/cookbook as a searchable list, grouped by when you need them, each with its icon, short title, goal and time. */
export function HelpIndex() {
  const { t } = useTranslation('help')
  const [params, setParams] = useSearchParams()
  const q = params.get('q') ?? ''
  const hits = searchRecipes(q)
  const search = (v: string) => setParams((p) => { if (v) p.set('q', v); else p.delete('q'); return p }, { replace: true })
  return (
    <>
      <PageHeader title={t('title')} summary={t('meta')} />
      <div className="grid max-w-5xl gap-6">
        <ListToolbar label={t('searchLabel')} search={{ value: q, onChange: search, label: t('search'), placeholder: t('searchPlaceholder') }}>
          {q && hits.length ? <span role="status" className="text-meta text-faint">{t('matches', { count: hits.length })}</span> : null}
        </ListToolbar>
        {hits.length === 0 ? (
          <EmptyState icon={SearchX} title={t('noMatch', { q })} action={<TextAction onClick={() => search('')}>{t('clear')}</TextAction>}>{t('noMatchBody')}</EmptyState>
        ) : q ? (
          <GuideGrid label={t('listLabel')} items={hits} />
        ) : (
          GROUPS.map((g) => {
            const items = RECIPES.filter((r) => metaOf(r.slug).group === g)
            if (!items.length) return null
            return (
              <section key={g} aria-labelledby={`help-${g}`} className="grid gap-2.5">
                <h2 id={`help-${g}`} className="text-caption font-semibold tracking-wide text-faint uppercase">{t(`group.${g}`)}</h2>
                <GuideGrid label={t(`group.${g}`)} items={items} />
              </section>
            )
          })
        )}
      </div>
    </>
  )
}

function GuideGrid({ label, items }: { label: string; items: Recipe[] }) {
  return (
    <ul aria-label={label} className="grid gap-3 md:grid-cols-2">
      {items.map((r) => <li key={r.slug} className="min-w-0"><GuideCard r={r} /></li>)}
    </ul>
  )
}

function GuideCard({ r }: { r: Recipe }) {
  const short = useShort()
  const { icon: I } = metaOf(r.slug)
  return (
    <Link to={`/help/${r.slug}`} aria-label={r.title} title={r.title}
      className="group grid h-full grid-cols-[auto_minmax(0,1fr)] gap-3.5 rounded-lg border border-rule bg-surface p-4 no-underline transition-colors duration-(--motion-fast) hover:border-rule-strong hover:bg-subtle focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-accent">
      <span aria-hidden className="grid size-9 place-items-center rounded-md bg-accent-soft text-accent"><I className="size-4.5" strokeWidth={1.9} /></span>
      <span className="grid min-w-0 content-start gap-1">
        <span className="flex items-center gap-1.5 text-base font-semibold text-ink">
          {short(r)}
          <ArrowRight aria-hidden className="size-3.5 text-faint opacity-0 transition-opacity duration-(--motion-fast) group-hover:opacity-100" />
        </span>
        <span className="text-meta text-muted">{sentence(r.goal)}</span>
        {r.time ? <span className="mt-1 inline-flex items-center gap-1 text-caption text-faint"><Clock aria-hidden className="size-3" />{sentence(r.time).replace(/\.$/, '')}</span> : null}
      </span>
    </Link>
  )
}

/** /help/:slug: one guide, readable: its goal and time under the title, the steps in a column of reading width, "On this page" beside
 *  it on a wide screen, and the previous and next guides at the end. A link to `#<section>` opens on that section. */
export function HelpRecipe() {
  const { t } = useTranslation('help')
  const short = useShort()
  const { slug } = useParams()
  const { hash } = useLocation()
  const recipe = recipeBySlug(slug)
  useEffect(() => {
    if (!hash) return
    document.getElementById(decodeURIComponent(hash.slice(1)))?.scrollIntoView({ block: 'start' })
  }, [hash, recipe])
  if (!recipe) {
    return <EmptyState icon={SearchX} title={t('notFound.title')} action={<TextLink to="/help">{t('notFound.back')}</TextLink>}>{t('notFound.body')}</EmptyState>
  }
  const at = RECIPES.indexOf(recipe)
  const prev = RECIPES[at - 1]
  const next = RECIPES[at + 1]
  const toc = recipe.anchors.filter((a) => a.level === 2)
  return (
    <>
      <PageHeader breadcrumbs={[{ label: t('title'), to: '/help' }]} title={recipe.title}
        summary={<span className="flex flex-wrap items-center gap-x-3 gap-y-1">
          <span>{sentence(recipe.goal)}</span>
          {recipe.time ? <span className="inline-flex items-center gap-1 text-faint"><Clock aria-hidden className="size-3.5" />{sentence(recipe.time).replace(/\.$/, '')}</span> : null}
        </span>} />
      <div className="grid max-w-6xl gap-10 xl:grid-cols-[minmax(0,46rem)_13rem]">
        <article aria-label={recipe.title} className="min-w-0">
          <Markdown blocks={recipe.blocks} />
          <nav aria-label={t('moreGuides')} className="mt-12 grid gap-3 border-t border-rule pt-6 sm:grid-cols-2">
            {prev ? <Neighbour r={prev} dir="prev" label={short(prev)} /> : <span />}
            {next ? <Neighbour r={next} dir="next" label={short(next)} /> : null}
          </nav>
        </article>
        {toc.length > 1 ? (
          <nav aria-label={t('onThisPage')} className="hidden xl:block">
            <div className="sticky top-20 grid gap-2 border-l border-rule pl-4">
              <p className="text-caption font-semibold tracking-wide text-faint uppercase">{t('onThisPage')}</p>
              <ul className="grid gap-1.5 text-meta">
                {toc.map((a) => <li key={a.id}><a href={`#${a.id}`} className="text-muted no-underline hover:text-ink">{a.text}</a></li>)}
              </ul>
            </div>
          </nav>
        ) : null}
      </div>
    </>
  )
}

function Neighbour({ r, dir, label }: { r: Recipe; dir: 'prev' | 'next'; label: string }) {
  const { t } = useTranslation('help')
  const I = dir === 'prev' ? ArrowLeft : ArrowRight
  return (
    <Link to={`/help/${r.slug}`} className={cn('grid gap-0.5 rounded-lg border border-rule px-4 py-3 no-underline transition-colors duration-(--motion-fast) hover:border-rule-strong hover:bg-subtle', dir === 'next' && 'text-right sm:col-start-2')}>
      <span className={cn('inline-flex items-center gap-1 text-caption text-faint', dir === 'next' && 'justify-end')}>
        {dir === 'prev' ? <I aria-hidden className="size-3" /> : null}{t(dir)}{dir === 'next' ? <I aria-hidden className="size-3" /> : null}
      </span>
      <span className="text-sm font-medium text-ink">{label}</span>
    </Link>
  )
}
