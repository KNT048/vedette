import { useState, type ReactNode } from 'react'
import { Link, useNavigate, useParams, useSearchParams } from 'react-router'
import { useTranslation } from 'react-i18next'
import { toast } from 'sonner'
import { OctagonX, Play, RotateCcw } from 'lucide-react'
import { Card } from '@/components/common/Card'
import { KeyValue, PageHeader, Section } from '@/components/common/PageHeader'
import { EmptyState, ErrorState, Loading } from '@/components/common/States'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogFooter } from '@/components/ui/dialog'
import type { Crumb } from '@/components/common/Breadcrumbs'
import { ApiError } from '@/lib/api'
import { fmtDateTime, fmtNumber } from '@/lib/format'
import { useNavPlace } from '@/lib/navPlace'
import { useForecast, useRun, useRunAction } from './api'
import { ForecastLine, isRefused } from './ForecastLine'
import { useScanNode, useScanReport } from '@/features/exposure/api'
import { useCan } from '@/lib/session'
import { fromScans, laneEngine, runHref, runPlace, runsHref, SCANS, type RunPlace } from './places'
import { RunBar, RunStateChip, leftOutBySettings, tallySteps, useKindLabel, useStartedBy, useStepsLine } from './RunParts'
import { RunSteps } from './RunSteps'
import { runMoves, runWaits } from './api'
import type { Run, RunDetail, RunItem } from './types'
import { RowTitle } from '@/components/common/ListParts'
import { ScanReport } from '@/features/exposure/ScanReport'
import { errorText } from '@/lib/errorText'

const link = 'link [overflow-wrap:anywhere]'

/** A part of a run page: its own section, or, under a report, folded (closed until opened) so the report leads the page. */
function Part({ id, title, description, fold, children }: { id: string; title: string; description?: string; fold: boolean; children: ReactNode }) {
  if (!fold) return <Section id={id} title={title} description={description}>{children}</Section>
  return (
    <details id={id} className="group mb-4 rounded-md border border-rule bg-surface">
      <summary className="cursor-pointer px-4 py-3 text-sm font-medium"><span>{title}</span>{description ? <span className="ml-2 font-normal text-muted">{description}</span> : null}</summary>
      <div className="border-t border-rule">{children}</div>
    </details>
  )
}

/** Where a subject of a run (a device, a public target) has its own page; null for what has none (an address no device has yet). */
function subjectHref(kind: string, id: string | null): string | null {
  if (!id) return null
  if (kind === 'device') return `/devices/${encodeURIComponent(id)}`
  if (kind === 'target') return `/exposure/${encodeURIComponent(id)}`
  if (kind === 'run') return runHref(id) // a run this one reused (an address's own deep scan)
  return null
}

/** The breadcrumb of a run's page and the menu entry it keeps lit (useNavPlace): back to the target's Scans tab, to the device, or to
 *  Scans › Runs. */
function usePlace(place: RunPlace): { crumbs: Crumb[]; nav: string } {
  const { t } = useTranslation('scanning')
  const enc = encodeURIComponent
  if (place.kind === 'target') {
    return { nav: '/exposure', crumbs: [{ label: t('common:shell.exposure'), to: '/exposure' }, { label: place.label, to: `/exposure/${enc(place.id)}` },
      { label: t('runs.place.scans'), to: `/exposure/${enc(place.id)}?tab=scans` }] }
  }
  if (place.kind === 'device') {
    return { nav: '/devices', crumbs: [{ label: t('common:shell.devices'), to: '/devices' }, { label: place.label, to: `/devices/${enc(place.id)}` }] }
  }
  return { nav: SCANS, crumbs: [{ label: t('common:shell.scans'), to: SCANS }, { label: t('page.tab.runs'), to: runsHref() }] }
}

/** A queued run waits for the run that holds its lane (blocked_by, from the box): the summary above says its place in line and when it
 *  starts; this line opens the run in its way. */
function Blocker({ r }: { r: Run }) {
  const { t } = useTranslation('scanning')
  if (r.status !== 'queued' || !r.blocked_by) return null
  return <p className="text-meta">{t('runs.inItsWay')} <Link to={runHref(r.blocked_by.id)} className={link}>{r.blocked_by.title}</Link></p>
}

/** Stop and Resume, as the box says the person asking may use them (can_stop, can_resume). Stop asks first: work not reached yet is
 *  not done. */
function Actions({ r }: { r: RunDetail }) {
  const { t } = useTranslation('scanning')
  const act = useRunAction()
  const [asking, setAsking] = useState(false)
  const ok = (action: 'stop' | 'resume') => () => { setAsking(false); toast.success(t(action === 'stop' ? 'runs.stopped' : 'runs.resumed')) }
  // Resume is a button: a refusal toasts. Stop is confirmed in a dialog, which shows a refusal and stays open.
  const resume = () => act.mutate({ id: r.id, action: 'resume' }, { onSuccess: ok('resume'), onError: (e) => toast.error(errorText(e)) })
  const stop = () => act.mutate({ id: r.id, action: 'stop' }, { onSuccess: ok('stop') })
  const again = r.kind === 'exposure_scan' && r.status === 'partial' && !r.can_resume && r.subject?.kind === 'target'
  if (!r.can_stop && !r.can_resume && !again) return null
  return (
    <div className="flex flex-wrap items-start gap-2">
      {again && r.subject ? <ScanAgain targetId={r.subject.id} value={r.subject.label} /> : null}
      {r.can_resume ? (
        <Button busy={act.isPending && act.variables?.action === 'resume'} busyLabel={t('common:busy.starting')} onClick={resume}>
          {/* a run that waits has not stopped: the button starts it now instead of at its turn; a run with steps that did not run names what
              the button does, once for the whole run; "Resume" is for a stopped run */}
          <Play />{t(r.status === 'waiting' ? 'runs.startNow' : r.steps_not_run > 0 ? 'runs.runRemaining' : 'runs.resume')}
        </Button>
      ) : null}
      {r.can_stop ? (
        <Button variant="danger" onClick={() => setAsking(true)}><OctagonX />{t('runs.stop')}</Button>
      ) : null}
      <Dialog open={asking} onOpenChange={setAsking}>
        <DialogContent title={t('runs.stopTitle')} description={t('runs.stopBody')}>
          <DialogFooter error={act}>
            <Button onClick={() => setAsking(false)}>{t('common:cancel')}</Button>
            <Button variant="danger" busy={act.isPending && act.variables?.action === 'stop'} busyLabel={t('common:busy.stopping')} onClick={stop}>{t('runs.stopConfirm')}</Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  )
}

/** A public scan that ended partly done and cannot go on: a new scan of the same target through the press the target page uses (the box
 *  starts a whole new run; single steps are not run again). The box's forecast of that press shows under the button. */
function ScanAgain({ targetId, value }: { targetId: string; value: string }) {
  const { t } = useTranslation('scanning')
  const { t: te } = useTranslation('exposure')
  const navigate = useNavigate()
  const operator = useCan('operator')
  const scan = useScanNode()
  const forecast = useForecast('external_scan', targetId, !scan.isPending).data
  return (
    <div className="grid min-w-0 gap-1.5">
      <Button disabled={!operator || isRefused(forecast)} busy={scan.isPending} busyLabel={t('common:busy.starting')} title={operator ? undefined : t('common:needRole', { role: t('common:role.operator') })}
        onClick={() => scan.mutate({ id: targetId }, {
          onSuccess: (s) => toast.success(te(s.status === 'queued' ? 'run.queuedToast' : 'run.startedToast', { value }), { action: { label: t('runs.openNewRun'), onClick: () => navigate(runHref(s.run_id)) } }),
          onError: (e) => toast.error(errorText(e)),
        })}>
        <RotateCcw />{t('runs.scanAgain')}
      </Button>
      <ForecastLine forecast={forecast} />
    </div>
  )
}

function Body({ r, crumbs }: { r: RunDetail; crumbs: Crumb[] }) {
  const { t } = useTranslation('scanning')
  const { t: ts } = useTranslation('scan')
  const kindLabel = useKindLabel()
  const startedBy = useStartedBy()
  const stepsLine = useStepsLine()
  // the subject's page is linked once: by the breadcrumb when the run's page sits under it, by About otherwise
  const href = r.subject ? subjectHref(r.subject.kind, r.subject.id) : null
  const subject = href && !crumbs.some((c) => c.to === href) ? href : null
  // A public scan's items of kind "port" record which ports its service step checked, for the next scan; they are not devices or
  // addresses, so they are neither listed nor counted (the count can only leave out the ones among the items read).
  // A vulnerability check stores the finding a device's check confirmed as an item of kind "finding" right after the device's own
  // (modules/scan runrows.go): it is the "Open finding" link of that device's row, not a row of its own, and not counted either.
  const items: (RunItem & { finding?: string })[] = []
  for (const it of r.items) {
    if (it.subject_kind === 'port') continue
    if (it.subject_kind === 'finding') {
      const dev = items.at(-1)
      if (dev && it.subject_id) dev.finding = it.subject_id
      continue
    }
    items.push({ ...it })
  }
  const itemsTotal = r.items_total - (r.items.length - items.length)
  // a vulnerability check's device rows carry the check's result (matched, not_matched, …), in the words of its results everywhere
  const outcome = (o: string) => (r.module === 'scan' ? ts(`result.${o}`, { defaultValue: '' }) : '') || t(`runs.outcome.${o}`, { defaultValue: o })
  // an external scan's report leads its page (#1516); the steps, items and log fold below it. Read again when the run's state changes.
  const report = r.kind === 'exposure_scan'
  // the steps the run's own settings left out: named under the steps line, and each links to where those settings are changed (the
  // target's automatic scan settings, or its scan settings; the report says which set the run used)
  const leftOut = r.steps.filter(leftOutBySettings)
  const set = useScanReport(r.id, report && leftOut.length > 0).data?.set
  const target = r.subject?.kind === 'target' ? r.subject.id : null
  const settings = target && leftOut.length > 0
    ? set === 'automatic' ? { to: `/exposure/${encodeURIComponent(target)}?tab=scans#auto-scan`, text: t('runs.changeAutoSettings') }
    : { to: `/exposure/${encodeURIComponent(target)}?tab=scans`, text: t('runs.changeScanSettings') }
    : null
  // a run that ended and has steps is told by its steps (tallySteps); a run that goes on, waits, or counts no steps by the box's line
  const ended = !runMoves(r.status) && !runWaits(r.status)
  // a run that ended partly done because steps did not run is told by its steps too: each says why, so the box's line would repeat it
  const toldBySteps = tallySteps(r.steps).count > 0 && (r.status === 'done' || (r.status === 'partial' && r.steps_not_run > 0))
  const showSummary = !toldBySteps
  return (
    <>
      <PageHeader breadcrumbs={crumbs} title={r.title} meta={`${kindLabel(r.kind)} · ${startedBy(r)}`} actions={<Actions r={r} />} stories={['S-SCAN-4']} />
      {report ? <ScanReport key={r.status} runId={r.id} /> : null}
      <Card className="mb-6 grid gap-3">
        <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
          <RunStateChip status={r.status} steps={r.steps} />
          {/* the box's line while the run goes on or waits (its place in line, when it starts); once it ended with steps, the steps
              say what ran, so a "Done" never covers a step that did not run */}
          <span className="text-meta">{showSummary ? r.summary : stepsLine(r.steps, r.steps_not_run, true)}</span>
        </div>
        {ended && leftOut.length > 0 ? <p className="text-meta text-muted">{t('runs.stepsLeftOut', { list: leftOut.map((s) => s.name).join(', ') })}</p> : null}
        {ended && !showSummary && r.status === 'done' && r.error ? <p className="text-meta text-warn">{r.error}</p> : null}
        {/* a run that ended otherwise keeps the box's line (why it stopped or failed) and adds what its steps did */}
        {ended && showSummary && r.steps.length > 1 ? <p className="text-meta text-muted">{stepsLine(r.steps, r.steps_not_run)}</p> : null}
        <Blocker r={r} />
        {r.total > 0 && !ended ? (
          <div className="grid max-w-xl gap-1 text-meta">
            <RunBar done={r.done} total={r.total} label={t('runs.progressOf', { title: r.title })} />
          </div>
        ) : null}
        <KeyValue items={[
          ...(r.subject ? [{ label: t('runs.about'), value: subject ? <Link to={subject} className={link}>{r.subject.label}</Link> : r.subject.label }] : []),
          ...(r.parent_id ? [{ label: t('runs.partOf'), value: <Link to={runHref(r.parent_id)} className={link}>{t('runs.parentRun')}</Link> }] : []),
          { label: t('runs.queued'), value: fmtDateTime(r.queued_at) },
          ...(r.started_at ? [{ label: t('runs.started'), value: fmtDateTime(r.started_at) }] : []),
          ...(r.ended_at ? [{ label: t('runs.ended'), value: fmtDateTime(r.ended_at) }] : []),
        ]} />
      </Card>
      {r.steps.length > 1 || r.steps.some((s) => s.note) ? (
        <Part id="run-steps" title={report ? t('runs.stepsCount', { count: r.steps.length }) : t('runs.steps')} fold={report}>
          <Card flush>
            <RunSteps steps={r.steps} engine={laneEngine(r.lane)} settings={settings} label={t('runs.stepsOf', { title: r.title })} />
          </Card>
        </Part>
      ) : null}
      {r.children.length ? (
        <Part id="run-children" title={t('runs.children')} fold={report}>
          <Card flush>
            <ul className="divide-y divide-rule">
              {r.children.map((c) => (
                <li key={c.id} className="flex flex-wrap items-center gap-x-3 gap-y-1 px-4 py-3 text-meta">
                  <RowTitle to={runHref(c.id)}>{c.title}</RowTitle>
                  <RunStateChip status={c.status} />
                </li>
              ))}
            </ul>
          </Card>
        </Part>
      ) : null}
      {items.length ? (
        <Part id="run-items" title={t('runs.items', { count: itemsTotal })} fold={report}>
          <Card flush>
            <ul className="divide-y divide-rule">
              {items.map((it) => {
                const to = subjectHref(it.subject_kind, it.subject_id)
                return (
                  <li key={it.seq} className="grid gap-0.5 px-4 py-2 text-meta">
                    <span className="flex flex-wrap items-center gap-x-2">
                      <RowTitle to={to ?? undefined}>{it.label}</RowTitle>
                      <span className="text-muted" title={t(`runs.outcomeInfo.${it.outcome}`, { defaultValue: '' }) || undefined}>{outcome(it.outcome)}</span>
                    </span>
                    {it.note ? <span className="text-muted">{it.note}</span> : null}
                    {it.finding ? <Link to={`/findings/${encodeURIComponent(it.finding)}`} className="link justify-self-start">{ts('res.openFinding')}</Link> : null}
                  </li>
                )
              })}
            </ul>
          </Card>
          {itemsTotal > items.length ? <p className="mt-2 text-meta text-muted">{t('runs.itemsFirst', { shown: fmtNumber(items.length), total: fmtNumber(itemsTotal) })}</p> : null}
        </Part>
      ) : null}
      {r.log.length ? (
        <details className="group rounded-md border border-rule bg-surface">
          <summary className="cursor-pointer px-4 py-3 text-sm font-medium">{t('runs.log', { count: r.log.length })}</summary>
          <ol className="grid gap-0.5 border-t border-rule px-4 py-3 font-mono text-caption">
            {r.log.map((l, i) => (
              <li key={i} className={l.level === 'error' ? 'text-danger' : l.level === 'warn' ? 'text-warn' : undefined}>
                <span className="text-muted">{fmtDateTime(l.ts)}</span> {l.text}
              </li>
            ))}
          </ol>
        </details>
      ) : null}
    </>
  )
}

/**
 * /runs/<id>: one run of any engine. What it is and who or what started it, its state with the reason when it waits or stopped,
 * its progress per step, the devices it touched (each a link), the runs under it and the tail of its log; Stop and Resume where they
 * apply. Every "Open the run" of the app comes here. Read again while the run moves or waits.
 */
export default function RunPage() {
  const { t } = useTranslation('scanning')
  const { id = '' } = useParams()
  const [params] = useSearchParams()
  const q = useRun(id)
  const from = params.get('from')
  // Its place is the run's subject (a target, a device) or Scans when opened from there; until the run is read, only a link from
  // Scans says where it belongs.
  const known = !!q.data || fromScans(from) || !!q.error
  const { crumbs, nav } = usePlace(runPlace(q.data?.subject ?? null, q.data || q.error ? from : 'scans'))
  useNavPlace(known ? nav : null)
  if (q.error instanceof ApiError && q.error.status === 404) {
    return (
      <>
        <PageHeader breadcrumbs={crumbs} title={t('runs.goneTitle')} />
        <EmptyState title={t('runs.gone')} action={<Link to={runsHref()} className={link}>{t('runs.seeAll')}</Link>} />
      </>
    )
  }
  if (q.error) return <><PageHeader breadcrumbs={crumbs} title={t('runs.pageTitle')} /><ErrorState error={q.error} onRetry={() => void q.refetch()} /></>
  if (q.isPending) return <><PageHeader breadcrumbs={known ? crumbs : []} title={t('runs.pageTitle')} /><Loading /></>
  return <Body r={q.data} crumbs={crumbs} />
}
