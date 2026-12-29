import { useState, type ReactNode } from 'react'
import { Link, useNavigate } from 'react-router'
import { useTranslation } from 'react-i18next'
import { AiBlock } from '@/components/common/AiBlock'
import { Section } from '@/components/common/PageHeader'
import { Chip } from '@/components/common/StatusChip'
import { Tag } from '@/components/common/Tag'
import { DistributionBar, Legend, Meter, Stat, StatGroup, type Part } from '@/components/common/Stat'
import { StateDot } from '@/components/common/StateDot'
import { StaticRow, StaticTable } from '@/components/common/StaticTable'
import { CveRow, FixRow, ListHead, ListTable } from '@/components/common/ListTable'
import { HandledLine, SeverityBadge, StatusBadge, severityRank, useStatusLabel } from '@/components/common/status'
import { Logo } from '@/components/brand/Logo'
import { NotAddedChip, NotAddedMark } from '@/features/findings/NotAdded'
import { CauseNote, RestTag, useFixTitle, ReadByAiTag } from '@/features/findings/parts'
import { useStepWords } from '@/features/findings/rest'
import { fmtDate, fmtDateTime, fmtNumber, fmtPeriodEnd } from '@/lib/format'
import { FINDING_RESOLUTIONS, OPEN_FINDING_STATUSES } from '@/lib/statusCodes'
import { cn } from '@/lib/utils'
import { BarList } from './charts'
import { ManagementPage, type BriefEditor } from './ManagementPage'
import { WorkPlan } from './WorkPlan'
import type {
  DeviceRef, ExposureService, ExposureTarget, HandledItem, HandledStatus, OpenStatus, ReportCoverage, ReportDetections, ReportDocument, ReportExposure,
  ReportFinding, ReportHandled, ReportNew, ReportOpen, ReportSummary,
} from './types'

// The periodic security report as one document: the Report tab, a sent report in History and the printed copy (A4) all draw it,
// so what a manager reads on paper is what the page shows. It is built from the app's own parts (the stat block, the hairline list
// of Findings, the status and severity chips), so a finding looks the same here as on every page. Sections follow the order a
// manager asks: where do we stand, what was done, what is left, what is new, what the Internet sees, what happened, and what
// Vedette cannot see. A section switched off in Settings is absent from the document. A document with a management page opens with it and
// the work plan (ManagementPage, WorkPlan) in place of Summary, Still open and New; one sent before they existed shows those three.

export const SECTION_KEYS = ['summary', 'handled', 'open', 'new', 'exposure', 'detections', 'coverage'] as const
export type SectionKey = (typeof SECTION_KEYS)[number]
/** The anchor of a section, for the index beside the report. */
export const sectionId = (k: SectionKey) => `sr-${k}`

/** The sections the document holds, for the index beside it (names only: each section says its own count). */
export function sectionsOf(doc: ReportDocument): { key: SectionKey }[] {
  return (newForm(doc) ? NEW_ORDER : SECTION_KEYS).filter((k) => doc[k] !== undefined && !(k === 'new' && newForm(doc))).map((key) => ({ key }))
}

/** The order of a document with a management page: what to do comes before what was done. */
const NEW_ORDER: readonly SectionKey[] = ['summary', 'open', 'handled', 'exposure', 'detections', 'coverage']

/** The document has the management page or the work plan, so what is new is said there and not as a section of its own. */
export const newForm = (doc: ReportDocument) => !!doc.brief || !!doc.plan

/** The name of a section in this document: Summary and Still open are the management page and the work plan where it has them. */
export function sectionTitle(k: SectionKey, doc: ReportDocument, t: (k: string) => string) {
  return k === 'summary' && doc.brief ? t('brief.title') : k === 'open' && doc.plan ? t('plan.title') : t(`sr.section.${k}`)
}

/** How many groups a list shows before "and N more": a briefing, not the full list (Findings holds that). */
export const TOP = 10
/** A table this short stays on one sheet of paper; a longer one may break between its rows. */
const SHORT = 6

const LAYER_TONE: Record<OpenStatus, string> = {
  under_attack: 'bg-exploited-deep', exploited: 'bg-exploited', public_exploit: 'bg-heat-3', critical_edge: 'bg-heat-4', update_recommended: 'bg-heat-5',
}
const CLOSED_TONE: Record<HandledStatus, string> = {
  patched: 'bg-ok-vivid', mitigated: 'bg-ok-vivid/55', accepted: 'bg-heat-3', not_relevant: 'bg-heat-4', false_positive: 'bg-heat-5',
}
const fmt = (n: number) => fmtNumber(n)

/** The period as people say it: its first and last day (a period that ends at midnight ends on the day before). */
export function periodText(p: ReportDocument['period'], t: (k: string, o?: Record<string, unknown>) => string) {
  return t('sr.period', { kind: t(`sr.kind.${p.kind}`), from: fmtDate(p.from), to: fmtPeriodEnd(p.to) })
}

/** A section of the report: the shared section heading, its count on the right, and its body. */
function ReportSection({ k, title, aside, page = false, children }: { k: SectionKey; title?: string; aside?: ReactNode; page?: boolean; children: ReactNode }) {
  const { t } = useTranslation('reports')
  return (
    <div className={cn('scroll-mt-20 [&>section]:mb-0', page && 'report-page')}>
      <Section id={sectionId(k)} title={title ?? t(`sr.section.${k}`)} actions={aside ? <span className="text-meta text-faint tabular-nums">{aside}</span> : undefined}>
        {children}
      </Section>
    </div>
  )
}

function DeviceName({ device }: { device: DeviceRef }) {
  return <span className="inline-flex flex-wrap items-center gap-2"><span className="font-medium text-ink">{device.name}</span><NotAddedChip asset={{ approved: device.added }} /></span>
}

/** The document of one period; its masthead names the organisation as it was when the report was made. `management` shows the management
 *  page alone, as those who get only it do; `editor` is what a person may still change. */
export function SecurityReport({ doc: whole, management = false, editor }: { doc: ReportDocument; management?: boolean; editor?: BriefEditor }) {
  const { t } = useTranslation('reports')
  const o = whole.options
  const doc: ReportDocument = management && whole.brief ? { ...whole, plan: undefined, summary: undefined, handled: undefined, open: undefined, new: undefined, exposure: undefined, detections: undefined, coverage: undefined } : whole
  const s = doc.brief ? undefined : doc.summary
  return (
    // every name in a report comes from the network (a signature, a device, a product): an unbroken one wraps rather than widening
    // the page past a phone's width
    <article aria-label={doc.title} className="grid grid-cols-[minmax(0,1fr)] gap-10 text-sm [overflow-wrap:anywhere]">
      <header className="report-block flex items-start justify-between gap-6 border-b border-rule pb-5">
        <div className="grid gap-1">
          {doc.org ? <p className="text-meta font-medium text-faint">{doc.org}</p> : null}
          {doc.brief ? <p className="font-semibold text-ink">{doc.title}</p> : <h2 className="text-lg font-semibold text-ink">{doc.title}</h2>}
          <p className="text-meta text-muted">{periodText(doc.period, t)}</p>
        </div>
        <Logo decorative className="mt-1 h-5 w-auto shrink-0" />
      </header>

      {doc.brief ? <section id={sectionId('summary')} aria-labelledby="sr-summary-title" className="scroll-mt-20"><ManagementPage b={doc.brief} charts={o.charts} growth={o.sections.new} editor={editor} /></section> : null}
      {s ? <Summary s={s} handled={doc.handled} charts={o.charts} /> : null}
      {doc.plan ? <ReportSection k="open" title={t('plan.title')} page={!!doc.brief}><WorkPlan plan={doc.plan} /><Mitigated items={doc.open?.mitigated} /></ReportSection> : null}
      {doc.handled ? <Handled h={doc.handled} charts={o.charts} /> : null}
      {doc.open && !doc.plan ? <Open open={doc.open} since={doc.period.from} /> : null}
      {doc.new && !newForm(doc) ? <New fresh={doc.new} /> : null}
      {doc.exposure ? <Exposure e={doc.exposure} at={doc.generated_at} /> : null}
      {doc.detections ? <Detections d={doc.detections} charts={o.charts} /> : null}
      {doc.coverage ? <Coverage c={doc.brief ? { ...doc.coverage, cannot_check: doc.brief.unchecked || undefined } : doc.coverage} charts={o.charts} short={newForm(doc)} /> : null}

      {doc.ai_summary ? (
        <AiBlock model={doc.ai_summary.profile ? `${doc.ai_summary.model} (${doc.ai_summary.profile})` : doc.ai_summary.model} tokens={doc.ai_summary.tokens}>
          {doc.ai_summary.paragraphs.map((p, i) => <p key={i}>{p}</p>)}
        </AiBlock>
      ) : null}

      <footer className="grid gap-0.5 border-t border-rule pt-3 text-caption text-faint">
        <p>{[t(o.include_not_added ? 'sr.options.notAddedIn' : 'sr.options.notAddedOut'), t(o.include_not_relevant ? 'sr.options.nrIn' : 'sr.options.nrOut')].filter(Boolean).join(' ')}</p>
        <p>{t('sr.footer', { time: fmtDateTime(doc.generated_at), tz: doc.period.tz })}</p>
      </footer>
    </article>
  )
}

function Summary({ s, handled, charts }: { s: ReportSummary; handled?: ReportHandled; charts: boolean }) {
  const { t } = useTranslation('reports')
  const label = useStatusLabel()
  const delta = s.open_now - s.open_before
  const days = handled?.median_days
  const parts: Part[] = OPEN_FINDING_STATUSES.flatMap((st) => {
    const r = s.open_by_status.find((x) => x.status === st)
    return r ? [{ key: st, label: label(st), value: r.n, tone: LAYER_TONE[st] }] : []
  })
  // How the open findings moved is said once, by the figures: open now (against the start, and how many opened again), new, handled.
  // A box that began keeping findings in the period had none before: "4,598 more than at the start" would read as a week of new flaws.
  const change = [s.kept_since ? t('sr.kpi.began', { day: fmtDate(s.kept_since) }) : delta > 0 ? t('sr.kpi.up', { count: delta }) : delta < 0 ? t('sr.kpi.down', { count: -delta }) : t('sr.kpi.same'),
    s.reopened ? t('sr.kpi.reopened', { count: s.reopened }) : null].filter(Boolean).join(' · ')
  return (
    <ReportSection k="summary">
      <div className="grid gap-6">
        <StatGroup label={t('sr.kpi.label')} className="report-block max-sm:grid-cols-2 max-sm:[&>*+*]:border-t-0 max-sm:[&>*:nth-child(even)]:border-l max-sm:[&>*:nth-child(n+3)]:border-t sm:auto-cols-fr sm:grid-flow-col sm:[&>*+*]:border-t-0 sm:[&>*+*]:border-l">
          <Stat label={t('sr.kpi.open')} value={fmt(s.open_now)} tone={delta > 0 ? 'danger' : undefined} foot={change} />
          <Stat label={t('sr.kpi.new')} value={fmt(s.new)} />
          <Stat label={t('sr.kpi.handled')} value={fmt(s.handled)} tone={s.handled > 0 ? 'ok' : undefined} />
          {/* a mitigation is not a close: still affected, its own figure (findings M-3c) */}
          {s.still_mitigated ? <Stat label={t('sr.kpi.mitigated')} value={fmt(s.still_mitigated)}
            foot={s.mitigated ? t('sr.kpi.mitigatedNew', { count: s.mitigated }) : undefined} /> : null}
          {handled ? <Stat label={t('sr.kpi.days')} value={days === null || days === undefined ? t('sr.kpi.daysNone') : t('sr.kpi.daysValue', { count: Math.round(days * 10) / 10 })} /> : null}
        </StatGroup>
        {parts.length ? (
          <div className="report-block grid content-start gap-3">
            <p className="text-meta font-medium text-muted">{t('sr.byStatus')}</p>
            {charts ? <DistributionBar parts={parts} label={t('sr.byStatus')} /> : null}
            <div role="group" aria-label={t('sr.byStatus')}><Legend parts={parts} hot={(k) => k === 'under_attack' || k === 'exploited'} /></div>
          </div>
        ) : null}
        <First items={s.first} />
      </div>
    </ReportSection>
  )
}

/** The three things to do first, Home's Fix first in Home's order (one device's update of one software line each): the order, its
 *  glyph, the update in words with the CVE behind it, the worst severity (once), where, and how many findings it covers. A row opens
 *  the finding. When the update is not known to fix that CVE, the row tags what it needs and a numbered note under the list says both,
 *  as Home's headline does; the same note says when the update is on another release line than the one installed. */
function First({ items }: { items: ReportSummary['first'] }) {
  const { t } = useTranslation('reports')
  const fixTitle = useFixTitle()
  const navigate = useNavigate()
  const words = useStepWords()
  const notes = items.map((f, i) => ({ rank: i + 1, text: [
    f.cause_fix ? words.notFixed(f.fix, f.cve, f.cause_fix) : '',
    f.line_change ? words.lineChange(f.fix, f.version) : '',
  ].filter(Boolean).join(' ') })).filter((n) => n.text)
  return (
    <div className="grid gap-3">
      <h3 className="text-sm font-semibold text-ink">{t('sr.first')}</h3>
      {items.length ? (
        <>
          <ListTable label={t('sr.firstList')} className="report-block">
            <ListHead first={t('sr.col.fix')} count={t('sr.col.findings')} />
            {items.map((f, i) => (
              <FixRow key={f.finding_id} rank={i + 1} title={fixTitle(f.fix)} status={f.status} severity={f.severity}
                note={<CauseNote step={f.fix} cve={f.cve} fix={f.cause_fix ?? null} />}
                devices={f.devices.map((d) => d.name).concat(f.device_count > f.devices.length ? [t('sr.moreDevices', { count: f.device_count - f.devices.length })] : [])}
                deviceMark={<NotAddedMark devices={f.devices} />} count={f.finding_count} countWord={t('sr.findingsWord', { count: f.finding_count })} onOpen={() => void navigate(`/findings/${encodeURIComponent(f.finding_id)}`)} />
            ))}
          </ListTable>
          {notes.length ? (
            <ol aria-label={t('sr.firstNotes')} className="grid gap-1 text-caption text-muted">
              {notes.map((n) => <li key={n.rank} className="[overflow-wrap:anywhere]"><span className="font-semibold tabular-nums text-faint">{n.rank}.</span> {n.text}</li>)}
            </ol>
          ) : null}
        </>
      ) : <p className="text-muted">{t('sr.firstNone')}</p>}
    </div>
  )
}

/** The words of how a resolution came about, at most a few ways: "Vedette saw the software removed", "3 marked by a person, 1 updated". */
function useHow() {
  const { t } = useTranslation('reports')
  return (via: { via: string; n: number }[]) => via.length === 1 ? t(`sr.how.${via[0]!.via}`, { defaultValue: t(`sr.via.${via[0]!.via}`, { count: via[0]!.n }) })
    : via.map((v) => t(`sr.via.${v.via}`, { count: v.n })).join(', ')
}

/** One thing that happened in the period: the same handling of the same software on one device, with the findings it closed. */
type HandledGroup = { key: string; device: DeviceRef; first: HandledItem; items: HandledItem[]; reopened: number }

function groupHandled(h: ReportHandled): HandledGroup[] {
  const out = new Map<string, HandledGroup>()
  for (const g of h.devices) {
    for (const i of g.items) {
      const x = i.handled
      // removed or updated software: one event per product; a person's or a rule's handling: one per who, why and when (day)
      const what = x.via === 'person' ? `${x.by}|${x.note ?? ''}|${x.at.slice(0, 10)}|${x.accepted_until ?? ''}` : `${i.product}|${x.from_version ?? ''}|${x.to_version ?? ''}`
      const key = `${g.device.id}|${x.resolution}|${x.via}|${what}`
      const had = out.get(key)
      if (had) { had.items.push(i); if (i.reopened_at) had.reopened++ } else out.set(key, { key, device: g.device, first: i, items: [i], reopened: i.reopened_at ? 1 : 0 })
    }
  }
  return [...out.values()].sort((a, b) => b.items.length - a.items.length || Date.parse(b.first.handled.at) - Date.parse(a.first.handled.at))
}

/** A few CVE ids of a group, then how many more. */
function CveIds({ ids }: { ids: string[] }) {
  const { t } = useTranslation('reports')
  const shown = ids.slice(0, 3)
  return <span className="font-mono">{shown.join(', ')}{ids.length > shown.length ? <span className="font-sans"> {t('sr.moreCves', { count: ids.length - shown.length })}</span> : null}</span>
}

function Handled({ h, charts }: { h: ReportHandled; charts: boolean }) {
  const { t } = useTranslation('reports')
  const label = useStatusLabel()
  const how = useHow()
  const total = h.totals.reduce((a, x) => a + x.n, 0)
  const byRes = FINDING_RESOLUTIONS.map((r) => ({ r, n: h.totals.filter((x) => x.resolution === r).reduce((a, x) => a + x.n, 0), via: h.totals.filter((x) => x.resolution === r) })).filter((x) => x.n > 0)
  const parts: Part[] = byRes.map((x) => ({ key: x.r, label: label(x.r), value: x.n, tone: CLOSED_TONE[x.r] }))
  const groups = groupHandled(h)
  const shown = groups.slice(0, TOP)
  const restFindings = total - shown.reduce((n, g) => n + g.items.length, 0)
  return (
    <ReportSection k="handled" aside={total ? t('sr.groupCount', { count: total }) : undefined}>
      {/* Findings › Closed lists every closure; the report leaves out what was found not relevant unless asked: it says how many */}
      {h.not_relevant_left_out ? <p className="mb-3 text-meta text-faint" data-testid="not-relevant-left-out">{t('sr.notRelevantLeftOut', { count: h.not_relevant_left_out })}</p> : null}
      {total === 0 ? <p className="text-muted">{t('sr.handledNone')}</p> : (
        <div className="grid gap-4">
          <div className="report-block grid gap-2.5">
            {charts ? <DistributionBar parts={parts} label={t('sr.handledTotals')} /> : null}
            {/* the key of the bar and the words of each outcome in one line each: "421 patched (Vedette saw the software removed)" */}
            <ul aria-label={t('sr.handledTotals')} className="grid gap-1 text-meta text-muted">
              {byRes.map((x) => (
                <li key={x.r} className="flex items-baseline gap-2">
                  <i aria-hidden className={cn('size-2 shrink-0 translate-y-px rounded-xs', CLOSED_TONE[x.r])} />
                  <span><span className="font-semibold text-ink tabular-nums">{fmt(x.n)}</span> <span className="font-medium text-ink">{label(x.r).toLowerCase()}</span> ({how(x.via.map((v) => ({ via: v.via, n: v.n })))})</span>
                </li>
              ))}
            </ul>
          </div>
          <StaticTable caption={t('sr.section.handled')} className={cn(shown.length <= SHORT && 'report-block')} columns={[{ label: t('sr.col.happened') }, { label: t('sr.col.closed'), className: 'w-24 text-right' }]}>
            <tbody>
              {shown.map((g) => (
                <StaticRow key={g.key} cells={[
                  { content: <>
                    <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1"><StatusBadge code={g.first.handled.resolution} until={g.first.handled.accepted_until} /><HandledLine underBadge handled={g.first.handled} software={g.first.product} className="text-ink" /></div>
                    <div className="mt-1 flex flex-wrap items-center gap-x-2 gap-y-0.5 text-meta text-faint"><DeviceName device={g.device} /><span>·</span><CveIds ids={g.items.map((i) => i.cve)} /></div>
                    {g.reopened ? <span className="mt-1 block text-meta font-medium text-warn">{t('sr.reopenedSince', { day: fmtDate(g.items.find((i) => i.reopened_at)!.reopened_at!), count: g.reopened })}</span> : null}
                  </> },
                  { content: fmt(g.items.length), className: 'text-right font-medium tabular-nums text-ink' },
                ]} />
              ))}
            </tbody>
          </StaticTable>
          {restFindings > 0 ? <More to="/findings?tab=handled">{t('sr.moreHandledGroups', { count: restFindings, groups: Math.max(0, groups.length - shown.length) + (h.more ? 1 : 0) })}</More> : null}
        </div>
      )}
    </ReportSection>
  )
}

/** The line under a short list: how much more there is, and where the whole list is (a link on screen, words on paper). */
function More({ to, all, children }: { to: string; all?: string; children: ReactNode }) {
  const { t } = useTranslation('reports')
  return <p className="text-meta text-faint">{children} <Link to={to} className="link no-print">{all ?? t('sr.seeAll')}</Link></p>
}

/** The fixes of a list of findings, as Findings › By fix groups them: one per fix, its most urgent status and worst severity, the
 *  devices and the CVEs; the most urgent first, then the most severe, then the most findings. */
type FixGroup = { key: string; first: ReportFinding; status: OpenStatus; severity: ReportFinding['severity']; devices: string[]; refs: ReportFinding['device'][]; cves: string[]; items: ReportFinding[] }

function byFix(items: ReportFinding[]): FixGroup[] {
  const out = new Map<string, FixGroup>()
  for (const f of items) {
    if (!(OPEN_FINDING_STATUSES as readonly string[]).includes(f.status)) continue
    const g = out.get(f.fix.key)
    if (!g) { out.set(f.fix.key, { key: f.fix.key, first: f, status: f.status as OpenStatus, severity: f.severity, devices: [f.device.name], refs: [f.device], cves: [f.cve], items: [f] }); continue }
    g.items.push(f)
    if (OPEN_FINDING_STATUSES.indexOf(f.status as OpenStatus) < OPEN_FINDING_STATUSES.indexOf(g.status)) g.status = f.status as OpenStatus
    if (severityRank(f.severity) > severityRank(g.severity)) g.severity = f.severity
    if (!g.devices.includes(f.device.name)) { g.devices.push(f.device.name); g.refs.push(f.device) }
    if (!g.cves.includes(f.cve)) g.cves.push(f.cve)
  }
  return [...out.values()].sort((a, b) => OPEN_FINDING_STATUSES.indexOf(a.status) - OPEN_FINDING_STATUSES.indexOf(b.status)
    || severityRank(b.severity) - severityRank(a.severity) || b.items.length - a.items.length)
}

/** The top fixes of a list, each opening onto its CVE rows (the device on each row); the rest as a count with the way to Findings. */
function FixList({ label, groups, rest, restFixes, since }: { label: string; groups: FixGroup[]; rest: number; restFixes: number | null; since: string }) {
  const { t } = useTranslation('reports')
  // found in this period: a small "New" on the finding, and on its fix (with how many when only some are)
  const isNew = (f: ReportFinding) => Date.parse(f.first_seen) >= Date.parse(since)
  const fixTitle = useFixTitle()
  const words = useStepWords()
  const navigate = useNavigate()
  const [open, setOpen] = useState<Set<string>>(new Set())
  const toggle = (k: string) => setOpen((c) => { const n = new Set(c); if (n.has(k)) n.delete(k); else n.add(k); return n })
  return (
    <div className="grid gap-2">
      <ListTable label={label} className="report-block">
        <ListHead first={t('sr.col.fix')} devices={t('sr.col.devices')} count={t('sr.col.cves')} />
        {groups.map((g) => {
          const due = g.items.flatMap((f) => f.reasons.map((r) => r.due)).filter((d): d is string => !!d).sort()[0]
          const fresh = g.items.filter(isNew).length
          // the CVEs the step's release is not known to fix, said once on the step: what each needs, as Home says it
          const restBy = new Map<string, { fix: NonNullable<ReportFinding['rest_fix']>; findings: number }>()
          for (const f of g.items) if (f.rest_fix) restBy.set(f.rest_fix.key, { fix: f.rest_fix, findings: (restBy.get(f.rest_fix.key)?.findings ?? 0) + 1 })
          const restLine = words.line(g.first.fix, [...restBy.values()], g.items.length)
          const note = fresh || due || restLine ? (
            <span className="inline-flex min-w-0 items-center gap-2">
              {restLine ? <span className="truncate">{restLine}</span> : null}
              {fresh ? <Tag tone="accent">{fresh === g.items.length ? t('sr.newTag') : t('sr.newSome', { count: fresh })}</Tag> : null}
              {due ? <span className="truncate">{t('sr.due', { date: fmtDate(due) })}</span> : null}
            </span>
          ) : undefined
          return (
            <FixRow key={g.key} title={fixTitle(g.first.fix, g.first.version ? { id: '', name: g.first.product, version: g.first.version } : null)}
              note={note} status={g.status} severity={g.severity} devices={g.devices} deviceMark={<NotAddedMark devices={g.refs} />} count={g.cves.length}
              open={open.has(g.key)} onToggle={() => toggle(g.key)}>
              {open.has(g.key) ? g.items.map((f) => (
                <CveRow key={f.finding_id} cve={f.cve} status={f.status as OpenStatus} severity={f.severity} device={f.device.name}
                  onOpen={() => void navigate(`/findings/${encodeURIComponent(f.finding_id)}`)}>{f.rest_fix ? <RestTag step={f.fix} fix={f.rest_fix} /> : null}{isNew(f) ? <Tag tone="accent">{t('sr.newTag')}</Tag> : null}{f.verification.read_by_ai ? <ReadByAiTag /> : null}</CveRow>
              )) : null}
            </FixRow>
          )
        })}
      </ListTable>
      {rest > 0 ? <More to="/findings">{restFixes ? t('sr.moreFixes', { count: rest, fixes: restFixes }) : t('sr.moreOpen', { count: rest })}</More> : null}
    </div>
  )
}

/** The flaws a measure blocks: still affected, so listed apart from what is open and never left out. */
function Mitigated({ items }: { items: ReportOpen['mitigated'] }) {
  const { t } = useTranslation('reports')
  if (!items?.length) return null
  return (
        <div className="report-block mt-4 grid gap-2" data-testid="report-mitigated">
          <p className="text-meta font-medium text-muted">{t('sr.mitigatedTitle', { count: items.length })}</p>
          <ul className="grid gap-1 text-sm">
            {items.map((f) => (
              <li key={f.finding_id} className="flex flex-wrap items-center gap-x-2 gap-y-1">
                <StatusBadge code="mitigated" />
                <span className="font-medium">{f.cve}</span>
                <span className="text-muted">{t('sr.mitigatedOn', { product: f.product, device: f.device.name })}</span>
              </li>
            ))}
          </ul>
        </div>
  )
}

/** Still open, by fix: the ten most urgent fixes (what was found in this period marked New), then how many findings are left and where
 *  they are. The number of fixes left is said only when the report lists every open finding (else it is not known). */
function Open({ open, since }: { open: ReportOpen; since: string }) {
  const { t } = useTranslation('reports')
  const groups = byFix(open.groups.flatMap((g) => g.items))
  const shown = groups.slice(0, TOP)
  const rest = open.total - shown.reduce((n, g) => n + g.items.length, 0)
  const restFixes = open.more || groups.length === shown.length ? null : groups.length - shown.length
  return (
    <ReportSection k="open" aside={open.total ? t('sr.groupCount', { count: open.total }) : undefined}>
      {open.total === 0 ? <p className="text-muted">{t('sr.openNone')}</p> : <FixList label={t('sr.openList')} groups={shown} rest={rest} restFixes={restFixes} since={since} />}
      <Mitigated items={open.mitigated} />
    </ReportSection>
  )
}

/** New this period, in one line: how many were found, how many are still open (marked New under Still open) and how many were already
 *  closed (under Handled). Its own list would repeat Still open, where nearly everything open is new on a busy box. */
function New({ fresh }: { fresh: ReportNew }) {
  const { t } = useTranslation('reports')
  // still open of all the new findings, not of the rows listed (a report sent before the count was kept counts the listed rows)
  const still = fresh.open ?? fresh.items.filter((f) => (OPEN_FINDING_STATUSES as readonly string[]).includes(f.status)).length
  const closed = fresh.total - still
  return (
    <ReportSection k="new" aside={fresh.total ? t('sr.groupCount', { count: fresh.total }) : undefined}>
      {fresh.total === 0 ? <p className="text-muted">{t('sr.newNone')}</p> : (
        <ul className="report-block grid gap-1 text-sm text-muted">
          <li><span className="font-semibold text-ink tabular-nums">{fmt(still)}</span> {t('sr.newStillOpen', { count: still })}</li>
          {closed > 0 ? <li><span className="font-semibold text-ink tabular-nums">{fmt(closed)}</span> {t('sr.newClosedLine', { count: closed })}</li> : null}
        </ul>
      )}
    </ReportSection>
  )
}

const DAY = 864e5

function Cert({ svc, at }: { svc: ExposureService; at: string }) {
  const { t } = useTranslation('reports')
  if (!svc.cert_expires_at) return <span className="text-faint">–</span>
  const left = Date.parse(svc.cert_expires_at) - Date.parse(at)
  const date = fmtDate(svc.cert_expires_at)
  if (left <= 0) return <span className="font-medium text-danger">{t('sr.certExpired', { date })}</span>
  if (left < 30 * DAY) return <span className="font-medium text-warn">{t('sr.certSoon', { date })}</span>
  return <span className="text-muted">{t('sr.certOk', { date })}</span>
}

function Target({ x, at }: { x: ExposureTarget; at: string }) {
  const { t } = useTranslation('reports')
  const open = x.services.filter((s) => s.change !== 'closed')
  const closed = x.services.length - open.length
  const issues = x.issues.filter((i) => i.open > 0)
  // never scanned and nothing found: no count of ports or issues to claim, only that it was not scanned yet
  const unchecked = !x.last_scan_at && !x.services.length && !issues.length
  const proven = x.proof === 'proven' || x.proof === 'covered'
  return (
    <div className="report-block overflow-hidden rounded-lg border border-rule bg-surface">
      <div className="flex flex-wrap items-start justify-between gap-x-4 gap-y-2 px-4 py-3">
        <div className="grid min-w-0 gap-0.5">
          <p className="flex flex-wrap items-baseline gap-2"><span className="font-mono text-sm font-semibold text-ink">{x.value}</span>{x.parent ? <span className="text-meta text-faint">{t('sr.under', { parent: x.parent })}</span> : null}</p>
          <p className="text-meta text-muted">
            {x.last_scan_at ? t('sr.lastScan', { time: fmtDateTime(x.last_scan_at) }) : t('sr.neverScanned')}
            {unchecked ? null : <>{' · '}{open.length ? t('sr.ports', { count: open.length }) : t('sr.portsNone')}</>}
            {closed ? ` · ${t('sr.closedCount', { count: closed })}` : ''}
          </p>
        </div>
        <StateDot tone={proven ? 'ok' : 'warn'}>{t(proven ? 'sr.proof.proven' : 'sr.proof.notProven')}</StateDot>
      </div>
      {unchecked ? null : (
        <div className="flex flex-wrap items-center gap-x-4 gap-y-1.5 border-t border-rule bg-subtle px-4 py-2 text-meta">
          <span className="font-medium text-muted">{t('sr.issues')}</span>
          {issues.length ? issues.map((i) => (
            <span key={`${i.engine}-${i.severity}`} className="inline-flex flex-wrap items-center gap-1.5">
              <span className="text-ink">{t(`sr.engine.${i.engine}`)}</span>
              <SeverityBadge severity={i.severity} compact />
              <span className="font-medium tabular-nums text-ink">{fmt(i.open)}</span>
              {i.new ? <span className="text-warn">({t('sr.issueNew', { count: i.new })})</span> : null}
            </span>
          )) : <span className="text-faint">{t('sr.issuesNone')}</span>}
        </div>
      )}
      {x.top_issues?.length ? (
        <ul aria-label={t('sr.topIssues')} className="grid gap-1 border-t border-rule px-4 py-2.5">
          {x.top_issues.map((i, n) => <li key={n} className="flex flex-wrap items-center gap-2"><SeverityBadge severity={i.severity} compact /><span className="font-medium text-ink">{i.title}</span></li>)}
        </ul>
      ) : null}
      {x.services.length ? (
        <StaticTable caption={x.value} className="rounded-none border-x-0 border-b-0" columns={[{ label: t('sr.svc.port') }, { label: t('sr.svc.software'), className: 'hidden sm:table-cell' }, { label: t('sr.svc.change') }, { label: t('sr.svc.cert') }]}>
          <tbody>
            {x.services.map((s) => (
              <StaticRow key={`${s.ip}-${s.port}-${s.proto}`} muted={s.change === 'closed'} cells={[
                { content: <><span className={cn('font-mono text-meta', s.change === 'closed' && 'line-through')}>{s.port}/{s.proto}</span>{s.name ? <span className="ml-1.5 text-meta text-faint">{s.name}</span> : null}<span className="block text-meta text-faint sm:hidden">{[s.product, s.version].filter(Boolean).join(' ')}</span></>, className: 'whitespace-nowrap' },
                { content: [s.product, s.version].filter(Boolean).join(' ') || '–', className: 'hidden text-meta sm:table-cell' },
                { content: s.change === 'new' ? <Chip tone="warn">{t('sr.change.new')}</Chip> : s.change === 'closed' ? <Chip tone="off">{t('sr.change.closed')}</Chip> : <span className="text-faint">–</span> },
                { content: <Cert svc={s} at={at} />, className: 'whitespace-nowrap text-meta' },
              ]} />
            ))}
          </tbody>
        </StaticTable>
      ) : null}
    </div>
  )
}

function Exposure({ e, at }: { e: ReportExposure; at: string }) {
  const { t } = useTranslation('reports')
  return (
    <ReportSection k="exposure" aside={e.module_on && e.targets.length ? t('sr.targets', { count: e.targets.length }) : undefined}>
      {!e.module_on ? <p className="text-muted">{t('sr.exposureOff')}</p>
        : e.targets.length === 0 ? <p className="text-muted">{t('sr.exposureNone')}</p>
        : <div className="grid gap-3">{e.targets.map((x) => <Target key={x.target_id} x={x} at={at} />)}</div>}
    </ReportSection>
  )
}

function Detections({ d, charts }: { d: ReportDetections; charts: boolean }) {
  const { t } = useTranslation('reports')
  const total = d.by_kind.reduce((a, k) => a + k.n, 0)
  return (
    <ReportSection k="detections" aside={total ? t('sr.times', { count: total }) : undefined}>
      {!d.module_on ? <p className="text-muted">{t('sr.detectionsOff')}</p>
        : total === 0 ? <p className="text-muted">{t('sr.detectionsNone')}</p> : d.groups?.length ? <Alerts d={d} total={total} /> : (
          <div className="grid gap-4 sm:grid-cols-2 sm:gap-8">
            {charts ? (
              <div className="report-block rounded-lg border border-rule bg-surface p-4">
                <BarList label={t('sr.section.detections')} rows={[...d.by_kind].sort((a, b) => b.n - a.n).map((k) => ({ key: k.kind, label: t(`sr.dkind.${k.kind}`), n: k.n, bar: k.kind === 'intrusion' || k.kind === 'trap' || k.kind === 'access' ? 'bg-exploited' : 'bg-heat-4' }))} />
              </div>
            ) : (
              <StaticTable caption={t('sr.section.detections')} columns={[{ label: t('sr.kindCol') }, { label: t('sr.countCol'), className: 'text-right' }, { label: t('sr.lastCol') }]}>
                <tbody>{d.by_kind.map((k) => <StaticRow key={k.kind} cells={[{ content: t(`sr.dkind.${k.kind}`) }, { content: fmt(k.n), className: 'text-right tabular-nums' }, { content: fmtDateTime(k.last_at), className: 'text-meta text-muted' }]} />)}</tbody>
              </StaticTable>
            )}
            {d.top.length ? (
              <div className="grid content-start gap-2">
                <p className="text-meta font-medium text-muted">{t('sr.notable')}</p>
                <ul className="grid divide-y divide-rule rounded-lg border border-rule bg-surface">
                  {d.top.map((x, i) => (
                    <li key={i} className="report-block grid gap-0.5 px-4 py-2.5">
                      <span className="flex min-w-0 flex-wrap items-center gap-2"><SeverityBadge severity={x.severity} compact /><span className="min-w-0 font-medium text-ink">{x.title}</span></span>
                      <span className="text-meta text-faint">{[t(`sr.dkind.${x.kind}`), x.device_count ? t('sr.devicesN', { count: x.device_count }) : x.device?.name, fmtDateTime(x.at)].filter(Boolean).join(' · ')}</span>
                    </li>
                  ))}
                </ul>
              </div>
            ) : null}
          </div>
        )}
    </ReportSection>
  )
}

/** The serious alerts, one row per device and kind however often it happened, and how many less serious ones there were. */
function Alerts({ d, total }: { d: ReportDetections; total: number }) {
  const { t } = useTranslation('reports')
  const groups = d.groups ?? []
  const rest = total - groups.reduce((n, g) => n + g.incidents, 0)
  const num = 'w-20 text-right tabular-nums max-sm:hidden' // a phone has the times and the day under the alert
  return (
    <div className="grid gap-2">
      <StaticTable caption={t('sr.alerts.list')} className={cn(groups.length <= SHORT && 'report-block')} columns={[{ label: t('sr.alerts.what') }, { label: t('sr.alerts.times'), className: num }, { label: t('sr.alerts.when'), className: 'w-32 max-sm:hidden' }, { label: t('sr.alerts.state'), className: 'w-24' }]}>
        <tbody>
          {groups.map((g, i) => (
            <StaticRow key={i} cells={[
              { content: <><span className="flex flex-wrap items-center gap-2"><SeverityBadge severity={g.severity} compact /><span className="font-medium text-ink">{g.title}</span></span>
                <span className="text-meta text-faint">{[t(`sr.dkind.${g.kind}`), g.device?.name].filter(Boolean).join(' · ')}<span className="sm:hidden"> · {fmt(g.hits)}× · {fmtDate(g.last_at)}</span></span></> },
              { content: fmt(g.hits), className: num },
              { content: fmtDate(g.last_at), className: 'whitespace-nowrap text-muted max-sm:hidden' },
              { content: g.open ? <Chip tone="warn">{t('sr.alerts.open')}</Chip> : <Chip tone="ok">{t('sr.alerts.closed')}</Chip> },
            ]} />
          ))}
        </tbody>
      </StaticTable>
      {rest > 0 ? <More to="/incidents" all={t('sr.alerts.all')}>{t('sr.alerts.rest', { count: rest })}</More> : null}
    </div>
  )
}

/** Where a feed stands: up to date, out of date, never updated, or not needed (a distribution feed no device runs: not updated on
 *  purpose, so never shown as a failure). */
function FeedStateDot({ f }: { f: ReportCoverage['feeds'][number] }) {
  const { t } = useTranslation('reports')
  if (f.not_needed) return <StateDot tone="off" className="font-normal text-muted">{t('sr.cov.feedNotNeeded')}</StateDot>
  if (!f.last_ok_at) return <StateDot tone="off" className="font-normal">{t('sr.cov.feedNever')}</StateDot>
  return <StateDot tone={f.stale ? 'warn' : 'ok'} className="font-normal">{f.stale ? t('sr.cov.feedStale', { time: fmtDateTime(f.last_ok_at) }) : t('sr.cov.feedOk', { time: fmtDateTime(f.last_ok_at) })}</StateDot>
}

function Coverage({ c, charts, short }: { c: ReportCoverage; charts: boolean; short: boolean }) {
  const { t } = useTranslation('reports')
  // the management page's report names only the sources that are late: thirty lines of "up to date" tell a manager nothing
  const needed = c.feeds.filter((f) => !f.not_needed)
  const late = needed.filter((f) => f.stale || !f.last_ok_at)
  const feeds = short ? late : c.feeds
  const noAgent = c.devices - c.with_agent
  return (
    <ReportSection k="coverage">
      <div className="grid gap-5">
        <StatGroup label={t('sr.cov.figures')} className="report-block sm:auto-cols-fr sm:grid-flow-col sm:[&>*+*]:border-t-0 sm:[&>*+*]:border-l">
          <Stat label={t('sr.cov.devices')} value={fmt(c.devices)} foot={c.cannot_check ? t('sr.cov.cannotCheck', { count: c.cannot_check }) : undefined} />
          <Stat label={t('sr.cov.agents')} value={fmt(c.with_agent)} unit={t('sr.cov.ofDevices', { total: fmt(c.devices) })} foot={noAgent > 0 ? t('sr.cov.noAgent', { count: noAgent }) : undefined}>
            {charts && c.devices ? <Meter value={c.with_agent} max={c.devices} /> : null}
          </Stat>
          <Stat label={t('sr.cov.notAdded')} value={fmt(c.not_added)} />
        </StatGroup>
        <div className="report-block grid gap-6 sm:grid-cols-2 sm:gap-8">
          <div className="grid content-start gap-2">
            <p className="text-meta font-medium text-muted">{t('sr.cov.sources')}</p>
            {short && !c.sources.some((s) => !s.on) ? <p className="text-meta text-ink">{t('sr.cov.allOn')}</p> : <ul className="grid divide-y divide-rule rounded-lg border border-rule bg-surface text-meta">
              {c.sources.map((s) => (
                <li key={s.id} className="flex items-center justify-between gap-3 px-4 py-2">
                  <span className="text-ink">{t(`sr.source.${s.id}`)}</span>
                  <StateDot tone={s.on ? 'ok' : 'off'}>{s.on ? t('sr.cov.on') : t('sr.cov.off')}</StateDot>
                </li>
              ))}
            </ul>}
          </div>
          <div className="grid content-start gap-2">
            <p className="text-meta font-medium text-muted">{t('sr.cov.feeds')}</p>
            {short && needed.length ? <p className="text-meta text-ink">{late.length ? t('sr.cov.feedsLate', { count: late.length, total: needed.length }) : t('sr.cov.feedsOk', { count: needed.length })}</p> : null}
            {feeds.length ? <ul className="grid divide-y divide-rule rounded-lg border border-rule bg-surface text-meta">
              {feeds.map((f) => (
                <li key={f.id} className="flex flex-wrap items-center justify-between gap-x-3 gap-y-0.5 px-4 py-2">
                  <span className="font-medium text-ink">{f.name}</span>
                  <FeedStateDot f={f} />
                </li>
              ))}
            </ul> : null}
          </div>
        </div>
      </div>
    </ReportSection>
  )
}
