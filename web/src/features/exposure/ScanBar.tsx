import { useState } from 'react'
import { Link, useSearchParams } from 'react-router'
import { useTranslation } from 'react-i18next'
import { toast } from 'sonner'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogFooter } from '@/components/ui/dialog'
import { useForecast } from '@/features/scanning/api'
import { ForecastLine, isRefused, useRefusalText } from '@/features/scanning/ForecastLine'
import { ScanNowButton } from '@/features/scanning/ScanNow'
import { useSchedule } from '@/components/schedule/api'
import { fmtInZone } from '@/components/schedule/ScheduleFields'
import { fmtDateTime, fmtRelative } from '@/lib/format'
import { useCan } from '@/lib/session'
import { isLive, useScanNode } from './api'
import { deepSummary, runHref } from './node'
import { RunState } from './NodeParts'
import type { TargetNode } from './types'

const errMsg = (e: unknown) => (e instanceof Error ? e.message : String(e))
const link = 'link'

/**
 * Scan now of one node, shared by its button and the line under the header. An administrator's first Scan now is the scan
 * confirmation: the sentence (version and text) comes from the API, is shown beside the button as received, and is sent back.
 */
export function useScanFlow(node: TargetNode) {
  const { t } = useTranslation('exposure')
  const admin = useCan('admin')
  const operator = useCan('operator')
  const scan = useScanNode()
  const notice = node.blocked === 'no_commitment' && admin ? node.commitment_notice : null
  // The page cannot tell an SSO sign-in (the identity provider owns MFA) from no two-step, so the server decides and the refusal is shown with the way out.
  const needTwoStep = !!notice && scan.isError && (scan.error as { code?: string }).code === 'twofa_required'
  const blocked = notice ? null : node.blocked ? t(`blocked.long.${node.blocked}`, { value: node.value }) : null
  // What the box says a press would do now (GET /runs/forecast). Asked only when nothing here already says no and no scan of this node goes on
  // (the button and its progress say that); a refusal of the box disables the button with its words, as the local reasons do.
  const live = isLive(node.last_scan)
  const forecast = useForecast('external_scan', node.id, !blocked && !live).data
  const refusal = useRefusalText()
  const refused = !blocked && isRefused(forecast) ? refusal(forecast!) : null
  const roleReason = operator ? null : t('common:needRole', { role: t('common:role.operator') })
  // The scan that records the confirmation asks first, in a dialog that shows the sentence and the scope: Scan now never records a
  // confirmation the person has not seen in front of the button they press. A deep scan asks first too, once, with the one warning
  // of what it can do to the network in front of the target (the same dialog when it also records the confirmation).
  const [confirming, setConfirming] = useState(false)
  const [settingsOpen, setSettingsOpen] = useState(false) // the Deep scan settings dialog, opened by its button and by Change in the confirmation
  function run() {
    const fromDialog = confirming // a confirmation dialog shows a refusal in its footer and stays open
    scan.mutate({ id: node.id, noticeVersion: notice?.version }, {
      onSuccess: (s) => { setConfirming(false); toast.success(t(s.status === 'queued' ? 'run.queuedToast' : 'run.startedToast', { value: node.value })) },
      onError: (e) => {
        if ((e as { code?: string }).code === 'twofa_required') setConfirming(false) // the line under the header says it, with the way out
        // dialog-toast: Scan now pressed without a confirmation dialog
        else if (!fromDialog) toast.error(errMsg(e))
      },
    })
  }
  const start = () => (notice || node.deep ? setConfirming(true) : run())
  return { scan, notice, needTwoStep, blocked, forecast: blocked || live ? undefined : forecast, refused, roleReason, run, start, confirming, setConfirming, settingsOpen, setSettingsOpen, live }
}
type Flow = ReturnType<typeof useScanFlow>

/** The header's Scan now: "Deep scan now" once the testing terms are accepted; locked with the reason while it cannot run. */
export function ScanButton({ node, flow }: { node: TargetNode; flow: Flow }) {
  const { t } = useTranslation('exposure')
  const { scope } = useScope(node)
  const summary = <DeepSummary node={node} onChange={() => { flow.setConfirming(false); flow.setSettingsOpen(true) }} />
  return (
    <>
      <ScanNowButton label={node.deep ? t('scan.deepButton') : t('scan.button')} onStart={flow.start} running={flow.live} pending={flow.scan.isPending && !flow.confirming} runningLabel={t('scan.running')}
        blocked={flow.blocked ?? flow.refused ?? flow.roleReason} describedBy={flow.blocked || flow.refused ? 'scan-reason' : undefined} />
      {flow.notice || node.deep ? (
        <Dialog open={flow.confirming} onOpenChange={(o) => { if (!o && !flow.scan.isPending) flow.setConfirming(false) }}>
          {flow.confirming && flow.notice ? (
            <DialogContent title={t('scan.confirmTitle', { value: node.value })} description={scope} info={<><p>{t('scan.noticeWho')}</p>{node.commitment ? <p>{t('scan.noticeChangedInfo')}</p> : null}{node.deep ? <><p>{t(`scan.deep${node.kind === 'domain' ? 'Domain' : 'Ip'}Info`)}</p><p>{t('scan.deepDisruptiveInfo')}</p></> : null}</>}>
              {node.commitment ? <p className="text-meta text-muted">{t('scan.noticeChanged')}</p> : null}
              <p className="rounded-md border border-rule p-3 text-sm">{flow.notice.text}</p>
              {node.deep ? <p className="text-sm text-warn">{t('scan.deepLoad')}</p> : null}
              {node.deep ? summary : null}
              <DialogFooter error={flow.scan}>
                <Button disabled={flow.scan.isPending} onClick={() => flow.setConfirming(false)}>{t('common:cancel')}</Button>
                <Button variant="primary" busy={flow.scan.isPending} busyLabel={t('common:busy.starting')} onClick={flow.run}>{t('scan.confirmButton')}</Button>
              </DialogFooter>
            </DialogContent>
          ) : flow.confirming ? (
            <DialogContent title={t('scan.deepConfirmTitle', { value: node.value })} description={scope} info={<><p>{t(`scan.deep${node.kind === 'domain' ? 'Domain' : 'Ip'}Info`)}</p><p>{t('scan.deepDisruptiveInfo')}</p></>}>
              <p className="text-sm text-warn">{t('scan.deepLoad')}</p>
              {summary}
              <DialogFooter error={flow.scan}>
                <Button disabled={flow.scan.isPending} onClick={() => flow.setConfirming(false)}>{t('common:cancel')}</Button>
                <Button variant="primary" busy={flow.scan.isPending} busyLabel={t('common:busy.starting')} onClick={flow.run}>{t('scan.deepConfirmButton')}</Button>
              </DialogFooter>
            </DialogContent>
          ) : null}
        </Dialog>
      ) : null}
    </>
  )
}

/** What a deep scan of the node will run, in one line (the saved settings), with a link to change it. */
function DeepSummary({ node, onChange }: { node: TargetNode; onChange: () => void }) {
  const { t } = useTranslation('exposure')
  return (
    <p className="text-sm" data-testid="deep-summary">
      <span>{deepSummary(t, node.deep_settings)}</span>{' '}
      <button type="button" className={link} onClick={onChange}>{t('deepSettings.change')}</button>
    </p>
  )
}

/** What Scan now does on this node, in one line: every scan is a deep scan, and a scan a person starts includes the disruptive checks on
 *  every address. */
export function useScope(node: TargetNode): { scope: string } {
  const { t } = useTranslation('exposure')
  return { scope: `${t(`scan.deep${node.kind === 'domain' ? 'Domain' : 'Ip'}`)} ${t('scan.deepDisruptive')}` }
}

/** Under the header, one muted line: why Scan now is refused, or how the last scan ended (its state as the run reports it, what it left,
 *  its run). The scope of a deep scan is said in the dialog that asks before it starts; a scan that is not deep says it here. */
export function ScanBar({ node, flow }: { node: TargetNode; flow: Flow }) {
  const { t } = useTranslation('exposure')
  const { scope } = useScope(node)
  return (
    <div className="-mt-3 mb-6 grid max-w-4xl gap-1.5 text-meta">
      {flow.needTwoStep ? <p role="alert" className="text-warn">{t('scan.needTwoStep', { value: node.value })} <Link to="/settings/account?tab=sign-in#two-step" className="link">{t('scan.needTwoStepLink')}</Link></p> : null}
      {flow.blocked ? <p id="scan-reason" className="text-warn">{flow.blocked}</p> : !node.deep ? <p className="text-muted">{scope}</p> : null}
      <ForecastLine forecast={flow.forecast} id="scan-reason" />
      {flow.notice ? <p className="text-muted">{t('scan.noticeFirst')}</p> : null}
      <LastScan node={node} />
      <NextScan node={node} />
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
      <span title={fmtDateTime(when)}>{t('run.last', { time: fmtRelative(when) })}</span>
      {s.status !== 'done' ? <RunState scan={s} /> : null}
      {why ? <span className={s.status === 'failed' ? 'text-danger' : undefined}>{why}</span> : result ? <span>{result}</span> : null}
      <Link className="link" to={runHref(s.run_id)}>{t('run.open')}</Link>
    </p>
  )
}

/** When the box scans the target next by itself, on every tab, and the way to its schedule (the Scans tab's first section). The Scans
 *  tab shows the schedule itself, so the line is left out there. */
function NextScan({ node }: { node: TargetNode }) {
  const { t } = useTranslation('exposure')
  const [params] = useSearchParams()
  const onScans = params.get('tab') === 'scans'
  const q = useSchedule(node.schedule_key, !onScans)
  const s = q.data
  if (onScans || !s) return null
  const paused = !!s.paused_until && Date.parse(s.paused_until) > Date.now()
  const text = !s.enabled ? t('schedule.off')
    : paused ? t('schedule.pausedUntil', { date: fmtInZone(s.paused_until!, s.zone) })
      : s.waiting_for ? t('schedule.waiting', { what: s.waiting_for })
        : s.upcoming[0] ? t('schedule.next', { time: fmtInZone(s.upcoming[0], s.zone) }) : t('schedule.noNext')
  return (
    <p className="flex flex-wrap items-center gap-x-2 gap-y-1 text-muted">
      <span>{text}</span>
      <Link className="link" to={`?tab=scans#schedule`}>{t(s.enabled ? 'schedule.open' : 'schedule.set')}</Link>
    </p>
  )
}
