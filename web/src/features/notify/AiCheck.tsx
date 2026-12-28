// The AI check of an incident of kind access: one line under the title, and a block after the steps with what the AI made of the
// lines. The AI's words are drawn as plain text inside the block that marks them as the AI's; what the box says about the check
// stands outside it. Nothing here says that something is safe.
import { useEffect, useRef, useState, type MouseEvent } from 'react'
import { useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { AiBlock } from '@/components/common/AiBlock'
import { BusyNote } from '@/components/common/BusyNote'
import { ExpandToggle } from '@/components/common/ListParts'
import { ErrorState } from '@/components/common/States'
import { Button } from '@/components/ui/button'
import { Collapse } from '@/components/ui/collapse'
import { errorText } from '@/lib/errorText'
import { useCan } from '@/lib/session'
import { cn } from '@/lib/utils'
import { useCheckNow } from '@/features/ai/api'
import { StopNote } from '@/features/ai/logParts'
import { canStart, when } from '@/features/ai/logReads'
import type { LogCheck, LogCheckResult, LogRef } from '@/features/ai/types'
import { StoredLines } from '@/features/logs/StoredLines'
import type { Part } from './incidentParts'
import type { IncidentDetail } from './types'
import type { AiCheckRead as Check } from './useAiCheck'

const TONE = { attack: 'text-danger', likely: 'text-warn', unclear: 'text-ink' } as const

/** Under the title: what the check made of it and when, with the way down to the block. */
export function AiCheckLine({ check }: { check: Check }) {
  const { t } = useTranslation('notify')
  const r = check.q.data?.result
  if (!r?.verdict) return null
  const old = r.after > 0
  const down = (e: MouseEvent) => {
    e.preventDefault()
    const el = document.getElementById('ai-check')
    el?.scrollIntoView({ block: 'start' })
    el?.focus({ preventScroll: true })
  }
  return (
    <p className="mb-4 text-sm">
      <a href="#ai-check" onClick={down} className={cn('link', old && 'text-muted')}>{t(old ? 'access.ai.lineOld' : 'access.ai.line', { time: when(r.at), verdict: t(`access.ai.inLine.${r.verdict}`) })}</a>
    </p>
  )
}

export function AiCheck({ d, check: { on, story, q }, Part }: { d: IncidentDetail; check: Check; Part: Part }) {
  const { t } = useTranslation('notify')
  const c = q.data
  // a finished check may have added steps to the incident
  const qc = useQueryClient()
  const before = useRef(c?.state)
  useEffect(() => {
    if ((before.current === 'running' || before.current === 'waiting') && c?.state === 'done') void qc.invalidateQueries({ queryKey: ['notify', 'incident', d.incident.id] })
    before.current = c?.state
  }, [c?.state, d.incident.id, qc])
  if (!on) return null
  if (!c) return q.error ? <Part id="ai" title={t('access.ai.title')}><ErrorState error={q.error} onRetry={() => void q.refetch()} /></Part> : null
  const r = c.result
  const resolved = d.incident.status === 'resolved'
  if (resolved && !r && !c.noticed.length) return null
  return (
    <Part id="ai" title={t(r && r.verdict === null ? 'access.ai.titleQuestion' : 'access.ai.title')}>
      <div id="ai-check" tabIndex={-1} className="grid scroll-mt-4 gap-3 text-sm outline-none">
        {r && r.after > 0 ? <p className="font-medium text-ink">{t('access.ai.after', { count: r.after })}</p> : null}
        {r ? <Result r={r} noticed={c.noticed} /> : c.noticed.length ? <AiBlock><Noticed noticed={c.noticed} /></AiBlock> : null}
        {r?.found_nothing ? <p className="text-ink">{t('access.ai.nothing')}</p> : null}
        <State c={c} story={story} resolved={resolved} />
      </div>
    </Part>
  )
}

/** The AI's words: the verdict and two sentences, the rest behind "Why"; for a question, the facts that help to answer it. */
function Result({ r, noticed }: { r: LogCheckResult; noticed: LogCheck['noticed'] }) {
  const { t } = useTranslation('notify')
  const [open, setOpen] = useState(false)
  const question = r.verdict === null
  const more = r.not_checked.length > 0 || (!question && (r.points.length > 0 || noticed.length > 0))
  // a question's check can be left with nothing of the AI's to show: the box says so rather than draw an empty block
  if (!r.verdict && !r.text && !r.points.length && !noticed.length && !r.not_checked.length) return <p>{t('access.ai.noFacts', { time: when(r.at) })}</p>
  return (
    <AiBlock model={r.model}>
      {r.verdict ? <p className={cn('text-base font-semibold', r.after > 0 ? 'text-muted' : TONE[r.verdict])}>{t(`access.ai.verdict.${r.verdict}`)}</p> : null}
      {r.text && (r.verdict || !r.points.length) ? <p className="[overflow-wrap:anywhere]">{r.text}</p> : null}
      {/* a question is answered from what was noticed, so it stays in sight */}
      {question ? <Noticed noticed={noticed} /> : null}
      {question ? <Points points={r.points.slice(0, 3)} label={t('access.ai.facts')} /> : null}
      {more ? (
        <div>
          <ExpandToggle open={open} onToggle={() => setOpen((v) => !v)} controls="ai-check-why">{t(question ? 'access.ai.notChecked' : 'access.ai.why')}</ExpandToggle>
          <Collapse id="ai-check-why" open={open} className="grid gap-3 pt-2">
            {question ? null : <Noticed noticed={noticed} />}
            {question ? null : <Points points={r.points} label={t('access.ai.points')} />}
            {r.not_checked.length ? (
              <div className="grid gap-1">
                {question ? null : <p className="font-medium">{t('access.ai.notChecked')}</p>}
                <ul className="grid list-disc gap-0.5 pl-5">{r.not_checked.map((x, i) => <li key={i} className="[overflow-wrap:anywhere]">{x}</li>)}</ul>
              </div>
            ) : null}
          </Collapse>
        </div>
      ) : null}
    </AiBlock>
  )
}

function Points({ points, label }: { points: LogCheckResult['points']; label: string }) {
  const { t } = useTranslation('notify')
  if (!points.length) return null
  return (
    <ul aria-label={label} className="grid gap-2">
      {points.map((p, i) => (
        <li key={i} className="grid justify-items-start gap-1 border-l-2 border-rule pl-3">
          <p className="[overflow-wrap:anywhere]">{p.text}</p>
          <Lines refs={p.lines} label={t('access.ai.linesOfPoint', { count: p.lines.length, n: i + 1 })} />
        </li>
      ))}
    </ul>
  )
}

/** What the AI thought at the steps it noticed itself. */
function Noticed({ noticed }: { noticed: LogCheck['noticed'] }) {
  const { t } = useTranslation('notify')
  return noticed.map((n) => (
    <div key={`${n.key} ${n.at}`} className="grid justify-items-start gap-1">
      <p className="font-medium">{t('access.ai.noticed', { time: when(n.at) })}</p>
      <p className="[overflow-wrap:anywhere]">{n.says}</p>
      <Lines refs={n.lines} label={t('access.ai.linesOfNoticed', { count: n.lines.length })} />
    </div>
  ))
}

/** "3 lines": the stored lines a statement rests on. */
function Lines({ refs, label }: { refs: LogRef[]; label: string }) {
  const { t } = useTranslation('notify')
  const [open, setOpen] = useState(false)
  if (!refs.length) return null
  return (
    <>
      <ExpandToggle open={open} onToggle={() => setOpen((v) => !v)} label={label}>{t('access.ai.lines', { count: refs.length })}</ExpandToggle>
      {open ? <StoredLines refs={refs.map((x) => x.ref)} heads /> : null}
    </>
  )
}

/** What the box says about the check: when it runs, that it runs, why it failed or does not run, and the one thing to press. */
function State({ c, story, resolved }: { c: LogCheck; story: string; resolved: boolean }) {
  const { t } = useTranslation('notify')
  const can = useCan('operator')
  const check = useCheckNow(story)
  const running = c.state === 'running'
  const old = (c.result?.after ?? 0) > 0
  // tried, got no answer and waits for another try
  const tried = c.state === 'waiting' && !!c.due_at && !!c.reason && canStart(c.stopped)
  const press = running || resolved ? null
    : c.state === 'failed' ? 'retry' : c.state === 'waiting' ? 'now' : c.state === 'done' ? (old ? 'again' : null) : c.result ? null : 'now'
  return (
    <>
      {running ? <BusyNote busy>{t(c.result ? 'access.ai.rerunning' : 'access.ai.running')}</BusyNote> : null}
      {tried ? <p className="text-warn [overflow-wrap:anywhere]">{c.stopped?.code === 'model_failing' ? t('access.ai.tries', { time: when(c.due_at!) }) : t('access.ai.retryAt', { reason: c.reason, time: when(c.due_at!) })}</p> : null}
      {c.state === 'waiting' && c.due_at && !c.reason && !c.stopped ? <p>{t('access.ai.waiting', { time: when(c.due_at) })}</p> : null}
      {c.state === 'failed' ? <p>{t('access.ai.failed', { reason: c.reason })}</p> : null}
      {c.state === 'none' && !c.result && !c.stopped ? <p className="text-muted">{t('access.ai.none')}</p> : null}
      {c.stopped && !running && (c.state !== 'done' || old) ? <div className="text-muted"><StopNote stopped={c.stopped} /></div> : null}
      {check.error ? <p role="alert" className="text-danger">{errorText(check.error)}</p> : null}
      {press && canStart(c.stopped) ? (
        can ? <Button ai size="sm" className="justify-self-start" busy={check.isPending} busyLabel={t('access.ai.starting')} onClick={() => check.mutate()}>{t(`access.ai.${press}`)}</Button>
          : <p className="text-meta text-muted">{t('access.ai.operator')}</p>
      ) : null}
    </>
  )
}
