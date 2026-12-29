// The CVE brief as sections, the same on the CVE page and on a finding (page or drawer): what to do (the fixed releases first), the
// exploit evidence with its sources and dates, the description and the references under short, readable labels. Each reads the brief
// only (GET /feeds/cve/{id}); the page around it adds what it knows (a device, its version).
import type { ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import { AiBlock } from '@/components/common/AiBlock'
import { Card } from '@/components/common/Card'
import { DrawerSection } from '@/components/common/Drawer'
import { Section } from '@/components/common/PageHeader'
import { TextLink } from '@/components/common/TextLink'
import { UrgencyGlyph } from '@/components/common/status'
import { fmtDate } from '@/lib/format'
import { OPEN_FINDING_STATUSES } from '@/lib/statusCodes'
import { briefReasons, briefSources, fixLink, fixRows } from './brief'
import { AffectedAll, BriefFacts, BriefRemedy, BriefSources, FixTable, type FixMark } from './BriefParts'
import { whenOf } from './when'
import type { CveBrief } from './types'

/** A part of the brief: a page section (h2) or, in a drawer, the drawer's quiet heading. */
function Part({ id, title, variant, children }: { id: string; title: string; variant: 'page' | 'drawer'; children: ReactNode }) {
  return variant === 'drawer' ? <DrawerSection title={title}>{children}</DrawerSection> : <Section id={id} title={title}>{children}</Section>
}

/** One of the reader's devices with the CVE open: the device, the fix in words ("Update Thunderbird 115.9.0 → 115.16.1"), its finding. */
export type YourFix = { id: string; device: string; fix: string }

/** The reader's devices that have the CVE open, each with its own fix, which opens its finding. */
function YourFixes({ yours }: { yours: YourFix[] }) {
  const { t } = useTranslation('feeds')
  return (
    <ul className="grid overflow-hidden rounded-lg border border-accent/30 bg-accent-soft [&>li+li]:border-t [&>li+li]:border-accent/20">
      {yours.map((y) => (
        <li key={y.id} className="flex flex-wrap items-baseline gap-x-2 px-3.5 py-2">
          <span className="font-medium text-ink">{t('brief.todo.yours', { device: y.device })}</span>
          <TextLink to={`/findings/${encodeURIComponent(y.id)}`}>{y.fix}</TextLink>
        </li>
      ))}
    </ul>
  )
}

/** What to do: install a fixed release, the vendor's solution or the workaround, and what each exploited list asks with its date.
 *  With `yours` (the reader's devices that have the CVE open) the step leads with their own fix, each opening its finding, and the
 *  full table of fixed releases folds in with every affected version; without, the table of fixed releases per train leads.
 *  `waiting`: how many devices that lead is still being read for; their place is held, so the sections under it do not move.
 *  `late`: they were read after the general step was drawn, so they go under it instead of taking its place. */
export function BriefTodo({ b, mark, known, yours = [], waiting = 0, late = false }: { b: CveBrief; mark?: FixMark | null; known?: string | null; yours?: YourFix[]; waiting?: number; late?: boolean }) {
  const { t } = useTranslation('feeds')
  const advisory = fixLink(b)
  const product = b.display ?? b.products[0] ?? known ?? t('brief.theProduct')
  const rows = fixRows(b).length > 0
  const own = yours.length > 0 && !late
  const held = !own && waiting > 0
  return (
    <ol className="grid max-w-[80ch] list-decimal gap-2.5 pl-5 text-sm marker:text-faint">
      <li className="pl-1">
        <div className="grid gap-2.5">
          <p>
            {held ? <span aria-hidden className="skeleton inline-block h-2.5 w-52 max-w-full rounded-xs" /> : own ? t('brief.todo.yoursLead', { count: yours.length }) : rows ? t('brief.todo.install') : advisory ? t('brief.todo.fix') : t('brief.todo.search', { product, cve: b.cve })}
            {advisory ? <>{' '}<TextLink href={advisory} title={advisory}>{t('brief.advisory')}</TextLink></> : null}
          </p>
          {own ? <YourFixes yours={yours} /> : held ? (
            <div role="status" aria-label={t('common:loading')} className="grid overflow-hidden rounded-lg border border-rule [&>span+span]:border-t [&>span+span]:border-rule">
              {Array.from({ length: waiting }, (_, i) => <span key={i} aria-hidden className="flex h-9 items-center px-3.5"><span className="skeleton h-2.5 w-3/5 rounded-xs" /></span>)}
            </div>
          ) : rows ? <FixTable b={b} mark={mark} /> : advisory ? null : <p className="text-meta text-faint">{t('brief.affected.noFix')}</p>}
          <AffectedAll b={b} fixes={(own || held) && rows ? <FixTable b={b} mark={mark} /> : undefined} />
          {late && yours.length > 0 ? <><p>{t('brief.todo.yoursLead', { count: yours.length })}</p><YourFixes yours={yours} /></> : null}
        </div>
      </li>
      <BriefRemedy b={b} />
      {b.lists.map((l) => (
        <li key={l.source} className="pl-1"><span className="font-medium">{t('brief.todo.required', { source: l.source_name })}</span> <span lang="en">{l.required_action}</span>{l.due_date ? ` ${t('brief.todo.due', { date: fmtDate(l.due_date) })}` : ''}</li>
      ))}
    </ol>
  )
}

/** Why the CVE is urgent: each list or source that says it is exploited or that exploit code is public, with its date (relative
 *  while recent) and its link; a plain line when no source says either. (The list's due date is in What to do.) */
export function BriefEvidence({ b }: { b: CveBrief }) {
  const { t } = useTranslation('feeds')
  const reasons = briefReasons(b)
  if (!reasons.length) return <p className="text-sm text-muted">{t('brief.evidence.none')}</p>
  return (
    <ul className="grid overflow-hidden rounded-lg border border-rule bg-surface text-sm [&>li+li]:border-t [&>li+li]:border-rule">
      {reasons.map((r) => {
        const status = OPEN_FINDING_STATUSES[r.layer - 1]!
        const w = whenOf(r.date)
        return (
          <li key={`${r.source}-${r.layer}`} className="flex flex-wrap items-center gap-x-2.5 gap-y-1 px-3.5 py-2.5">
            <UrgencyGlyph status={status} />
            <span className="min-w-0 font-medium text-ink">{r.url ? <TextLink href={r.url} title={r.url}>{r.name}</TextLink> : r.name}</span>
            <span className="text-muted">{t(`brief.evidence.${r.layer === 2 ? 'exploited' : 'public'}`)}</span>
            {r.detail ? <span className="text-faint">{r.detail}</span> : null}
            <span className="ml-auto flex items-center gap-2.5 text-meta tabular-nums text-faint">
              <time dateTime={r.date}>{w.recent ? w.text : t('brief.evidence.since', { date: w.text })}</time>
            </span>
          </li>
        )
      })}
    </ul>
  )
}

/** The affected versions a model read in the record's text, where NVD and the record give none: the AI label, who read it and when. */
export function BriefReadByAi({ b }: { b: CveBrief }) {
  const { t } = useTranslation('feeds')
  const read = b.read_by_ai
  if (!read) return null
  return (
    <AiBlock origin="project">
      <p>{t(read.page ? 'brief.readByAi.leadPage' : 'brief.readByAi.lead', { model: read.model, date: fmtDate(read.day) })}</p>
      {read.page ? <p className="[overflow-wrap:anywhere]"><TextLink href={read.page} title={read.page}>{read.page}</TextLink></p> : null}
      <ul className="grid gap-1">
        {read.ranges.map((r) => (
          <li key={`${r.vendor}-${r.product}-${r.versions}`} className="[overflow-wrap:anywhere]"><span className="font-medium">{r.vendor} {r.product}</span>: <span lang="en">{r.versions}</span></li>
        ))}
      </ul>
      <p className="text-meta text-muted">{t('brief.readByAi.only')}</p>
    </AiBlock>
  )
}

/** The record's own words: the CNA's title, then NVD's (else the CNA's, else the list's) description. */
export function BriefDescription({ b }: { b: CveBrief }) {
  const text = b.description || b.lists[0]?.description
  if (!text && !b.title) return null
  return (
    <div className="grid max-w-[80ch] gap-1.5">
      {b.title ? <p lang="en" className="text-sm font-medium text-ink">{b.title}</p> : null}
      {text ? <p lang="en" className="text-sm leading-relaxed text-muted">{text}</p> : null}
    </div>
  )
}

/**
 * The brief's sections in their order: What to do, Exploit evidence, Description, References (and, in a drawer, the facts). The
 * CVE page draws them as page sections; a finding's drawer as drawer sections (`variant="drawer"`). `todo={false}` leaves out
 * What to do for a page that says it with the device's own version; `mark` marks the device's own row in the fixed releases;
 * `known` names the product when the brief does not; `yours` leads What to do with the reader's own devices and their fix
 * (`waiting`: how many of them are still being read; `late`: read after the general step was drawn).
 */
export function CveBriefSections({ b, variant = 'page', todo = true, facts = false, mark, known, yours, waiting, late }: {
  b: CveBrief; variant?: 'page' | 'drawer'; todo?: boolean; facts?: boolean; mark?: FixMark | null; known?: string | null; yours?: YourFix[]; waiting?: number; late?: boolean
}) {
  const { t } = useTranslation('feeds')
  const refs = briefSources(b).length > 0
  const described = !!(b.description || b.title || b.lists[0]?.description)
  return (
    <>
      {todo ? <Part id="todo" title={t('brief.todo.title')} variant={variant}><BriefTodo b={b} mark={mark} known={known} yours={yours} waiting={waiting} late={late} /></Part> : null}
      {b.read_by_ai ? <Part id="read-by-ai" title={t(b.read_by_ai.page ? 'brief.readByAi.titlePage' : 'brief.readByAi.title')} variant={variant}><BriefReadByAi b={b} /></Part> : null}
      <Part id="evidence" title={t('brief.evidence.title')} variant={variant}><BriefEvidence b={b} /></Part>
      {described ? <Part id="description" title={t('cve.description')} variant={variant}><BriefDescription b={b} /></Part> : null}
      {refs ? <Part id="sources" title={t('brief.sources')} variant={variant}><BriefSources b={b} /></Part> : null}
      {facts ? <Part id="facts" title={t('cve.facts')} variant={variant}>{variant === 'drawer' ? <BriefFacts b={b} product /> : <Card><BriefFacts b={b} product /></Card>}</Part> : null}
    </>
  )
}
