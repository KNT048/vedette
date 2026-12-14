import { useTranslation } from 'react-i18next'
import { Chip, type Tone } from '@/components/common/StatusChip'
import { fmtNumber } from '@/lib/format'
import type { Run, RunStatus, RunStep } from './types'

/** The eight run states, one word and one colour each for every engine: moving is accent, waiting is neutral, a run that ended with
 *  work not done is amber, a failure is red. */
const tone: Record<RunStatus, Tone> = { queued: 'off', waiting: 'off', running: 'accent', stopping: 'accent', done: 'ok', partial: 'warn', failed: 'danger', stopped: 'warn' }

/** `steps`, when the run's steps are known: a run the box calls done whose steps did not all run (one skipped, failed or partly
 *  done) is never green; its chip turns neutral and the steps line says what did not run. */
export function RunStateChip({ status, steps }: { status: RunStatus; steps?: RunStep[] }) {
  const { t } = useTranslation('scanning')
  const gaps = status === 'done' && !!steps && hasGaps(tallySteps(steps))
  return <Chip tone={gaps ? 'off' : tone[status]}>{t(`runs.status.${status}`)}</Chip>
}

/** A step the run's own settings left out, by a person's choice (an exposure scan's: the box says so in the step's note, naming the
 *  settings: "Turned off in this target's automatic scan settings.", "Turned off for this scan.", or "Turned off while this scan ran: …"
 *  when they changed during the run). Such a step is not a problem of the run, and the page names it instead of counting it. */
export const leftOutBySettings = (s: RunStep): boolean => s.cause === 'not_needed' && /\bTurned off (in this target's automatic scan settings|for this scan|while this scan ran)/.test(s.note ?? '')

/** The steps of a run counted by what really happened: ran (ended after it started, whatever its outcome), skipped (did not run),
 *  going now, waiting their turn, and of those that ran, how many failed, ended partly or were stopped. */
export type StepTally = { count: number; ran: number; skipped: RunStep[]; live: number; waiting: number; failed: number; partial: number; stopped: number }
export function tallySteps(all: RunStep[]): StepTally {
  // a step the box calls not needed (nothing for it to do) is neither run nor missing: it is not counted at all
  const steps = all.filter((s) => s.cause !== 'not_needed')
  const by = (...st: RunStep['status'][]) => steps.filter((s) => st.includes(s.status))
  return {
    count: steps.length,
    ran: by('done', 'partial', 'failed').length + by('stopped').filter((s) => s.started_at).length,
    skipped: [...by('skipped'), ...by('stopped').filter((s) => !s.started_at)],
    live: by('running', 'stopping').length, waiting: by('queued', 'waiting').length,
    failed: by('failed').length, partial: by('partial').length, stopped: by('stopped').filter((s) => s.started_at).length,
  }
}
export const hasGaps = (x: StepTally) => x.skipped.length + x.failed + x.partial + x.stopped > 0

/** "7 of 9 steps ran · 2 steps did not run: OpenVAS, ZAP · 1 failed": never "finished" for a step that did not run. `notRun` is the box's
 *  own count (Run.steps_not_run); one step that did not run says why (the first sentence of its note, else the box's sentence); several
 *  are named, and each row says why. Steps that were not needed are not counted. */
export function useStepsLine() {
  const { t } = useTranslation('scanning')
  // `named`: the page lists the steps with their causes, so the line names the steps that did not run instead of repeating why
  return (steps: RunStep[], notRun?: number, named = false): string => {
    const x = tallySteps(steps)
    const why = (s: RunStep) => { const w = s.note ?? s.reason; return w ? w.split(/(?<=\.)\s/)[0]!.replace(/\.$/, '') : s.name }
    const parts = [t('runs.stepsRan', { ran: x.ran, count: x.count })]
    if (x.live) parts.push(t('runs.stepsLive', { count: x.live }))
    if (x.waiting) parts.push(t('runs.stepsWaiting', { count: x.waiting }))
    const missing = notRun ?? x.skipped.length
    if (missing === 1 && x.skipped.length === 1 && !named) parts.push(t('runs.stepsNotRunWhy', { count: 1, why: why(x.skipped[0]!) }))
    else if (missing && missing === x.skipped.length) parts.push(t('runs.stepsNotRunList', { count: missing, list: x.skipped.map((s) => s.name).join(', ') }))
    else if (missing) parts.push(t('runs.stepsNotRun', { count: missing }))
    if (x.failed) parts.push(t('runs.stepsFailed', { count: x.failed }))
    if (x.partial) parts.push(t('runs.stepsPartial', { count: x.partial }))
    if (x.stopped) parts.push(t('runs.stepsStopped', { count: x.stopped }))
    return parts.join(' · ')
  }
}

/** What a run is, in words: "LAN sweep", "Device check", …; a kind this page does not know yet reads as its name. */
export function useKindLabel() {
  const { t } = useTranslation('scanning')
  return (kind: string) => t(`runs.kind.${kind}`, { defaultValue: kind.replaceAll('_', ' ') })
}

/** "6,528 of 65,792", or null when the run does not count its work. */
export function useRunCount() {
  const { t } = useTranslation('scanning')
  return (r: { done: number; total: number }): string | null => (r.total > 0 ? t('runs.count', { done: fmtNumber(r.done), total: fmtNumber(r.total) }) : null)
}

/** Who or what started it: a person's address, "Schedule", or the event that started it. */
export function useStartedBy() {
  const { t } = useTranslation('scanning')
  return (r: Run): string => r.trigger === 'manual' ? r.requested_by
    : r.trigger === 'schedule' ? t('runs.bySchedule')
    : r.trigger_note ? t('runs.byEvent', { what: r.trigger_note }) : t('runs.byBox')
}

/** A plain bar of done over total, for a run or a step that counts its work. */
export function RunBar({ done, total, label }: { done: number; total: number; label: string }) {
  if (total <= 0) return null
  const pct = Math.min(100, Math.round((done / total) * 100))
  return (
    <div role="progressbar" aria-label={label} aria-valuemin={0} aria-valuemax={100} aria-valuenow={pct} className="h-1.5 w-full overflow-hidden rounded-full bg-sunken">
      <div className="h-full bg-accent" style={{ width: `${pct}%` }} />
    </div>
  )
}
