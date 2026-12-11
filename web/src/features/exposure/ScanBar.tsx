import { useState } from 'react'
import { Link, useSearchParams } from 'react-router'
import { useTranslation } from 'react-i18next'
import { toast } from 'sonner'
import { Square } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { StateDot } from '@/components/common/StateDot'
import { useForecast } from '@/features/scanning/api'
import { ForecastLine, isRefused, useRefusalText } from '@/features/scanning/ForecastLine'
import { ScanNowButton } from '@/features/scanning/ScanNow'
import { fmtDateTime, fmtRelative } from '@/lib/format'
import { useCan } from '@/lib/session'
import { isLive, useScanNode, useStopRun } from './api'
import { AutoState } from './AutoScanCard'
import { fmtStart, runHref } from './node'
import { RunState } from './NodeParts'
import { errorText } from '@/lib/errorText'
import type { TargetNode } from './types'


/**
 * Scan now of one node, shared by its header button, the Scan drawer and the line under the header. An administrator's first Scan now
 * is the scan confirmation: the sentence (version and text) comes from the API, is shown in the drawer as received, and is sent back.
 */
export function useScanFlow(node: TargetNode) {
  const { t } = useTranslation('exposure')
  const admin = useCan('admin')
  const operator = useCan('operator')
  const scan = useScanNode()
  const notice = node.blocked === 'no_commitment' && admin ? node.commitment_notice : null
  const blocked = notice ? null : node.blocked ? t(`blocked.long.${node.blocked}`, { value: node.value }) : null
  // What the box says a press would do now (GET /runs/forecast). Asked only when nothing here already says no and no scan of this node goes on
  // (the button and its progress say that); a refusal of the box disables the button with its words, as the local reasons do.
  const live = isLive(node.last_scan)
  const forecast = useForecast('external_scan', node.id, !blocked && !live).data
  const refusal = useRefusalText()
  const refused = !blocked && isRefused(forecast) ? refusal(forecast!) : null
  const roleReason = operator ? null : t('common:needRole', { role: t('common:role.operator') })
  // Deep scan now opens the Scan drawer: the scope, the load warning, the confirmation sentence when the press records it, and the checks
  // the scan runs (the last used). Nothing starts before the person presses Start scan there.
  const [open, setOpen] = useState(false)
  return { scan, notice, blocked, forecast: blocked || live ? undefined : forecast, refused, roleReason, start: () => setOpen(true), open, setOpen, live }
}
export type Flow = ReturnType<typeof useScanFlow>

/** The header's Deep scan now (it opens the Scan drawer), locked with the reason while it cannot run; while a scan of the node goes on,
 *  it reads Scanning… and Stop sits beside it. */
export function ScanButton({ node, flow }: { node: TargetNode; flow: Flow }) {
  const { t } = useTranslation('exposure')
  // held here, not in Stop: Stop goes away when the run ends, and its answer must still be said
  const stop = useStopRun()
  return (
    <span className="flex flex-wrap items-start gap-2">
      <ScanNowButton label={node.deep ? t('scan.deepButton') : t('scan.button')} onStart={flow.start} running={flow.live} pending={flow.live} runningLabel={t('scan.running')}
        blocked={flow.live ? null : flow.blocked ?? flow.refused ?? flow.roleReason} describedBy={!flow.live && (flow.blocked || flow.refused) ? 'scan-reason' : undefined} />
      {flow.live && node.last_scan ? <StopButton node={node} stop={stop} /> : null}
    </span>
  )
}

/** Stop the node's live scan through the shared runs; the toast says what the box answered (stopped at once, or stopping after its step). */
function StopButton({ node, stop }: { node: TargetNode; stop: ReturnType<typeof useStopRun> }) {
  const { t } = useTranslation('exposure')
  const operator = useCan('operator')
  const s = node.last_scan!
  const stopping = s.status === 'stopping'
  const go = () => stop.mutate(s.run_id, {
    onSuccess: (r) => toast.success(t(r.status === 'stopping' ? 'run.stoppingToast' : 'run.stoppedToast', { value: node.value })),
    onError: (e) => toast.error(errorText(e)),
  })
  return (
    <Button onClick={go} disabled={!operator || stopping} busy={stop.isPending} busyLabel={t('common:busy.stopping')} title={operator ? undefined : t('common:needRole', { role: t('common:role.operator') })}>
      <Square />{stopping ? t('run.stopping') : t('run.stop')}
    </Button>
  )
}

/** What Scan now does on this node, in one line: every scan is a deep scan, and `risky` says whether the chosen checks include the
 *  risky ones. */
export function scopeText(t: (k: string) => string, node: TargetNode, risky: boolean): string {
  const base = t(`scan.deep${node.kind === 'domain' ? 'Domain' : 'Ip'}`)
  return risky ? `${base} ${t('scan.deepDisruptive')}` : base
}

/** Under the header, muted lines: why Scan now is refused (with the way to turn scanning back on), how the last scan ended, and the
 *  node's automatic scans (left out on the Scans tab, which shows them). The scope of a deep scan is said in its drawer; a scan that
 *  is not deep says it here. */
export function ScanBar({ node, flow }: { node: TargetNode; flow: Flow }) {
  const { t } = useTranslation('exposure')
  const admin = useCan('admin')
  return (
    <div className="-mt-3 mb-6 grid max-w-4xl gap-1.5 text-meta">
      {flow.blocked ? (
        <p id="scan-reason" className="text-warn">{flow.blocked}{node.blocked === 'disabled' && admin ? <> <Link className="link" to="?tab=ownership#danger-zone">{t('blocked.turnOn')}</Link></> : null}</p>
      ) : !node.deep ? <p className="text-muted">{scopeText(t, node, false)}</p> : null}
      <ForecastLine forecast={flow.forecast} id="scan-reason" />
      {flow.notice ? <p className="text-muted">{t('scan.noticeFirst')}</p> : null}
      <LastScan node={node} />
      <AutoLine node={node} />
    </div>
  )
}

/** The node's newest run in one line: how it ended (Done says nothing more; Partly done, Failed, Stopped say so in their words, never
 *  as done), what it left, and its run, where the steps say which ran and which did not. A running scan is the Scans tab. */
function LastScan({ node }: { node: TargetNode }) {
  const { t } = useTranslation('exposure')
  const s = node.last_scan
  if (!s || isLive(s)) return null
  const when = s.started_at ?? s.queued_at
  const c = s.counts
  // what the scan changed only: the totals are the tabs' counts
  const changed = c ? [c.new_issues ? t('run.newIssues', { count: c.new_issues }) : '', c.new_services ? t('run.newServices', { count: c.new_services }) : '', c.closed_services ? t('run.goneServices', { count: c.closed_services }) : ''].filter(Boolean) : []
  const result = c ? (changed.length ? changed.join(', ') : t('run.nothingNew')) : null
  const why = s.error ?? s.stop_reason
  return (
    <p className="flex flex-wrap items-center gap-x-2 gap-y-1 text-muted">
      <span title={fmtDateTime(when)}>{t('run.last', { time: fmtRelative(when) })}{s.set === 'automatic' ? ` · ${t('scans.set.automatic')}` : ''}</span>
      {s.status !== 'done' ? <RunState scan={s} /> : null}
      {why ? <span className={s.status === 'failed' ? 'text-danger' : undefined}>{why}</span> : result ? <span>{result}</span> : null}
      <Link className="link" to={runHref(s.run_id)}>{t('run.open')}</Link>
    </p>
  )
}

/** The node's automatic scans in one line on every tab but Scans (which shows their card): the light with its word, the next start or
 *  why it will not run, and the way to the card. */
function AutoLine({ node }: { node: TargetNode }) {
  const { t } = useTranslation('exposure')
  const [params] = useSearchParams()
  if (params.get('tab') === 'scans') return null
  const a = node.auto_scan
  const detail = a.light === 'ok' && a.next_at ? <span>{t('auto.nextShort', { time: fmtStart(a.next_at) })}</span>
    : a.light === 'warn' && a.reason ? <span className="text-warn">{a.reason}</span> : null
  return (
    <p className="flex flex-wrap items-center gap-x-2 gap-y-1 text-muted" data-testid="auto-line">
      {a.state === 'none' ? <StateDot tone="off" className="font-normal text-muted">{t('auto.lineNone')}</StateDot> : <><span>{t('auto.title')}:</span><AutoState auto={a} /></>}
      {detail}
      <Link className="link" to="?tab=scans#auto-scan">{t(a.state === 'none' ? 'auto.setUpShort' : 'auto.open')}</Link>
    </p>
  )
}
