// What the box learned about reading a device it has no reader for, as the first part of "What Vedette reads": one state at a time,
// with what is already in use always under it.
// The person sees a real line of their own device with who and from where marked in it, and says whether that is right. Lines,
// names and addresses are written by strangers: they are drawn as text only.
import { useEffect, useRef, useState, type ReactNode } from 'react'
import { useQueryClient } from '@tanstack/react-query'
import { Link } from 'react-router'
import { useTranslation } from 'react-i18next'
import { BusyNote } from '@/components/common/BusyNote'
import { DrawerFacts, DrawerSection } from '@/components/common/Drawer'
import { ExpandToggle } from '@/components/common/ListParts'
import { ErrorState } from '@/components/common/States'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import { Collapse } from '@/components/ui/collapse'
import { errorText } from '@/lib/errorText'
import { fmtDate, fmtDateTime, fmtNumber } from '@/lib/format'
import { useModuleEnabled } from '@/lib/modules'
import { useCan } from '@/lib/session'
import { cn } from '@/lib/utils'
import { useLearnNow, useLogLearn } from '@/features/ai/api'
import { StopNote } from '@/features/ai/logParts'
import { canStart, isAhead, when } from '@/features/ai/logReads'
import type { LogLearn } from '@/features/ai/types'
import { useDecideLearned, useEditSource, useLearned } from './api'
import { CATALOG, shortName } from './catalog'
import type { LearnedRule, LearnedView, LogSource, SourceKind } from './types'

/** The element "Learn from these lines" moves to: the part that says what happens next. */
export const LEARNED_ID = 'learned'
const values = new Intl.ListFormat('en', { type: 'conjunction' })

/** What is learned about a source, the run that learns it, and whether the AI is there to run it. */
export function useLearning(source: LogSource) {
  const q = useLearned(source.id)
  const aiOn = useModuleEnabled('ai')
  const view = q.data
  const run = useLogLearn(source.id, aiOn === true && !!view?.learnable)
  // a run that ended has something new to say
  const qc = useQueryClient()
  const state = run.data?.state
  const before = useRef(state)
  useEffect(() => {
    if ((before.current === 'running' || before.current === 'waiting') && (state === 'done' || state === 'failed')) void qc.invalidateQueries({ queryKey: ['logs'] })
    before.current = state
  }, [state, qc])
  return { q, view, run: run.data, runError: run.error, aiOn }
}
type Learning = ReturnType<typeof useLearning>

/** A run that runs or waits for its turn; one that waits only for another try does not count beside what is in use. */
export const underWay = (run: LogLearn | undefined, view: LearnedView) => run?.state === 'running' || (run?.state === 'waiting' && (!view.used || !run.reason))

/** Whether no refused sign-in of this source is read, and none is among what waits: guessing is seen by them. */
export const missesRefused = (source: LogSource, view: LearnedView | undefined) =>
  !source.coverage.refused_at && ![...(view?.used?.rules ?? []), ...(view?.ready?.rules ?? [])].some((r) => r.type === 'signin' && !r.ok)

/** Whether this source has anything to show about learning. */
export const learns = (v: LearnedView | undefined) => !!v && (v.learnable || !!v.like || !!v.ready || !!v.used)

export function LearnedSection({ source, learning }: { source: LogSource; learning: Learning }) {
  const { t } = useTranslation('logs')
  const { q, view, run } = learning
  if (q.isError && !view) return <DrawerSection title={t('learned.title')}><ErrorState error={q.error} onRetry={() => void q.refetch()} /></DrawerSection>
  if (!view || !learns(view)) return null
  const busy = underWay(run, view)
  const main = view.like ? <Like source={source} kind={view.like} />
    : view.ready ? <Ready key={view.ready.at} source={source} rules={view.ready.rules} />
      : busy ? <Running source={source} run={run!} />
        : null
  return (
    <DrawerSection title={t('learned.title')}>
      <div id={LEARNED_ID} tabIndex={-1} className="grid gap-3 text-sm outline-none">
        {main}
        {view.used ? <Used source={source} view={view} learning={learning} brief={!!main} />
          : main ? null : <NotYet source={source} view={view} learning={learning} />}
      </div>
    </DrawerSection>
  )
}

/** What an administrator can press, and what another sees: the same buttons, locked, with who can. */
function useAdminOnly() {
  const { t } = useTranslation()
  const admin = useCan('admin')
  return { admin, need: admin ? undefined : t('common:needRole', { role: t('common:role.admin') }) }
}
const Failed = ({ error }: { error: unknown }) => (error ? <p role="alert" className="text-danger">{errorText(error)}</p> : null)

/** "These lines look like FortiGate.": the source is saved with that type, or the person says it is another device. */
function Like({ source, kind }: { source: LogSource; kind: SourceKind }) {
  const { t } = useTranslation('logs')
  const { admin, need } = useAdminOnly()
  const edit = useEditSource()
  const decide = useDecideLearned(source.id)
  const name = shortName(kind)
  const { id, name: sourceName, sender_ip, proto: now, port, client_cert_sha256 } = source
  // a type that does not take TCP is saved as UDP, which also takes TCP from the address; TLS is never weakened by itself
  const takes = CATALOG[kind].protos
  const proto = takes.includes(now) ? now : now === 'tcp' && takes.includes('udp') ? 'udp' : null
  return (
    <>
      <p className="[overflow-wrap:anywhere]"><span className="font-medium">{t('learned.like.title', { kind: name })}</span> {t('learned.like.why')}</p>
      <div className="flex flex-wrap gap-2">
        {proto ? (
          <Button variant="primary" disabled={!admin || decide.isPending} title={need} busy={edit.isPending} busyLabel={t('common:busy.saving')}
            onClick={() => edit.mutate({ id, kind, name: sourceName, sender_ip, proto, port, client_cert_sha256 })}>{t('learned.like.use', { kind: name })}</Button>
        ) : null}
        <Button disabled={!admin || edit.isPending} title={need} busy={decide.isPending} busyLabel={t('common:busy.saving')}
          onClick={() => decide.mutate({ do: 'not_like' })}>{t('learned.like.other')}</Button>
      </div>
      <Failed error={edit.error ?? decide.error} />
    </>
  )
}

function Ready({ source, rules }: { source: LogSource; rules: LearnedRule[] }) {
  const { t } = useTranslation('logs')
  const { admin, need } = useAdminOnly()
  const decide = useDecideLearned(source.id)
  const [off, setOff] = useState<ReadonlySet<string>>(new Set())
  const ticked = rules.filter((r) => !off.has(r.id)).map((r) => r.id)
  const [pressedEmpty, setPressedEmpty] = useState(false)
  const tick = (id: string, on: boolean) => setOff((prev) => { const next = new Set(prev); if (on) next.delete(id); else next.add(id); return next })
  return (
    <>
      <p className="[overflow-wrap:anywhere]"><span className="font-medium">{t('learned.ready.title', { name: source.name })}</span> {t('learned.ready.then', { name: source.name })}</p>
      {rules.map((r) => <Card key={r.id} rule={r} ticked={!off.has(r.id)} onTick={(on) => tick(r.id, on)} locked={!admin || decide.isPending} />)}
      <div className="flex flex-wrap gap-2">
        <Button variant="primary" disabled={!admin || (decide.isPending && decide.variables?.do !== 'use')} title={need}
          busy={decide.isPending && decide.variables?.do === 'use'} busyLabel={t('common:busy.saving')} onClick={() => { setPressedEmpty(!ticked.length); if (ticked.length) decide.mutate({ do: 'use', rules: ticked }) }}>{t('learned.ready.use')}</Button>
        <Button disabled={!admin || (decide.isPending && decide.variables?.do !== 'not_now')} title={need}
          busy={decide.isPending && decide.variables?.do === 'not_now'} busyLabel={t('common:busy.saving')} onClick={() => decide.mutate({ do: 'not_now' })}>{t('learned.ready.notNow')}</Button>
      </div>
      {pressedEmpty && !ticked.length ? <p role="alert" className="text-meta text-danger">{t('learned.ready.pickOne')}</p> : null}
      <Failed error={decide.error} />
    </>
  )
}

/** What the lines are read by now, with the way to stop. brief: under something that waits, so the lines are behind a click. */
function Used({ source, view, learning, brief }: { source: LogSource; view: LearnedView; learning: Learning; brief: boolean }) {
  const { t } = useTranslation('logs')
  const { admin, need } = useAdminOnly()
  const decide = useDecideLearned(source.id)
  const [open, setOpen] = useState(false)
  const { run, aiOn } = learning
  const used = view.used!
  // a later try that brought nothing is said; one that found something shows it above
  const later = view.tried && view.tried.outcome !== 'ready' && Date.parse(view.tried.at) > Date.parse(used.at) ? view.tried : null
  const cards = used.rules.map((r) => <Card key={r.id} rule={r} />)
  const busy = underWay(run, view)
  const retries = run?.state === 'waiting' && !!run.reason
  // where refused sign-ins cannot be read yet, the test below is the way to them, or what keeps the AI from it is said
  const unseen = !busy && missesRefused(source, view)
  const can = aiOn === true && !!run && canStart(run.stopped)
  return (
    <div className={cn('grid gap-3', brief && 'border-t border-rule pt-3')}>
      <p className="font-medium [overflow-wrap:anywhere]">{t('learned.used.since', { date: fmtDate(used.at), by: used.by })}</p>
      {retries ? <p role="status" className="[overflow-wrap:anywhere]">{t(run.due_at ? 'learned.retry' : 'learned.failed', { reason: run.reason, time: run.due_at ? when(run.due_at) : '' })}</p>
        : run?.state === 'failed' ? <p className="[overflow-wrap:anywhere]">{t('learned.failed', { reason: run.reason })}</p>
          : later ? <p className="[overflow-wrap:anywhere]"><Tried source={source} view={view} tried={later} /></p> : null}
      {unseen ? <p className="[overflow-wrap:anywhere]">{t('learned.used.noRefused', { name: source.name })}{can ? ` ${t('learned.used.test')}` : ''}</p> : null}
      {unseen || retries ? <HeldUp learning={learning} /> : null}
      {!retries && !busy && (run?.state === 'failed' || later) ? <LearnNow source={source} learning={learning} /> : null}
      {brief ? (
        <div>
          <ExpandToggle open={open} onToggle={() => setOpen((v) => !v)} controls="learned-used">{t('learned.used.what')}</ExpandToggle>
          <Collapse id="learned-used" open={open} className="grid gap-3 pt-2">{cards}</Collapse>
        </div>
      ) : cards}
      <Button className="justify-self-start" disabled={!admin} title={need} busy={decide.isPending} busyLabel={t('common:busy.saving')} onClick={() => decide.mutate({ do: 'stop' })}>{t('learned.used.stop')}</Button>
      <Failed error={decide.error} />
    </div>
  )
}

/** What the last look ended with. "No sign-in" is "no other" where sign-ins of this source are read already. */
function Tried({ source, view, tried }: { source: LogSource; view: LearnedView; tried: NonNullable<LearnedView['tried']> }) {
  const { t } = useTranslation('logs')
  const read = !!source.coverage.signin_at || !!source.coverage.refused_at || !!view.used?.rules.some((r) => r.type !== 'account_added')
  const outcome = tried.outcome === 'nothing' && read ? 'nothingMore' : tried.outcome
  return <>{t(`learned.tried.${outcome}`, { name: source.name, count: tried.lines, n: fmtNumber(tried.lines), date: fmtDate(tried.at) })}</>
}

/** One kind of line: what it is, how often, one real line with who and from where marked in it. With onTick it can be left out. */
function Card({ rule, ticked, onTick, locked }: { rule: LearnedRule; ticked?: boolean; onTick?: (on: boolean) => void; locked?: boolean }) {
  const { t } = useTranslation('logs')
  const what = t(rule.type === 'signin' ? (rule.ok ? 'learned.kind.accepted' : 'learned.kind.refused') : `learned.kind.${rule.type}`)
  const e = rule.example
  const id = `learned-${rule.id}`
  const facts: { label: string; value: ReactNode }[] = e ? [
    ...(e.account ? [{ label: t('learned.who'), value: <span className="[overflow-wrap:anywhere]">{e.account}</span> }] : []),
    ...(e.from ? [{ label: t('learned.from'), value: <span className="[overflow-wrap:anywhere]">{e.from}</span> }] : []),
    ...(e.object && rule.type === 'account_added' ? [{ label: t('learned.newAccount'), value: <span className="[overflow-wrap:anywhere]">{e.object}</span> }] : []),
  ] : []
  return (
    <div role="group" aria-label={what} className="grid gap-2 rounded-md border border-rule p-3">
      <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5">
        {onTick ? <Checkbox id={id} checked={ticked} disabled={locked} onCheckedChange={(v) => onTick(v === true)} /> : null}
        {onTick ? <label htmlFor={id} className="font-medium">{what}</label> : <span className="font-medium">{what}</span>}
        <span className="text-meta text-muted">{t('learned.lines', { count: rule.lines, n: fmtNumber(rule.lines) })}</span>
      </div>
      {e ? (
        <>
          <p className="rounded-sm bg-sunken px-2.5 py-2 font-mono text-caption [overflow-wrap:anywhere]"><Marked text={e.text} values={[e.account, e.from, e.object]} /></p>
          <p className="text-caption text-muted tabular-nums">{fmtDateTime(e.at)}</p>
          {facts.length ? <DrawerFacts items={facts} /> : null}
        </>
      ) : <p className="text-muted">{t('learned.lineGone')}</p>}
      {rule.others.length ? <p className="text-meta text-muted [overflow-wrap:anywhere]">{t('learned.others', { count: rule.others.length, values: values.format(rule.others) })}</p> : null}
    </div>
  )
}

const word = /[\p{L}\p{N}]/u
/** Where a value stands in a line: the first place where it is not part of a longer word, else the first place. */
function placeOf(text: string, value: string) {
  for (let i = text.indexOf(value); i >= 0; i = text.indexOf(value, i + 1)) {
    if (!word.test(text[i - 1] ?? '') && !word.test(text[i + value.length] ?? '')) return i
  }
  return text.indexOf(value)
}

/** The line with the values read from it marked. */
export function Marked({ text, values: read }: { text: string; values: string[] }) {
  const spans = read.filter(Boolean).map((v) => ({ at: placeOf(text, v), len: v.length })).filter((s) => s.at >= 0).sort((a, b) => a.at - b.at)
  const out: ReactNode[] = []
  let done = 0
  for (const s of spans) {
    if (s.at < done) continue
    out.push(text.slice(done, s.at), <mark key={s.at} className="rounded-xs bg-accent-soft px-0.5 font-semibold text-ink">{text.slice(s.at, s.at + s.len)}</mark>)
    done = s.at + s.len
  }
  return <>{out}{text.slice(done)}</>
}

function Running({ source, run }: { source: LogSource; run: LogLearn }) {
  const { t } = useTranslation('logs')
  if (run.state === 'running') return <BusyNote busy>{t('learned.running', { name: source.name })}</BusyNote>
  return (
    <>
      <p role="status" className="[overflow-wrap:anywhere]">
        {run.due_at && run.reason ? t('learned.retry', { reason: run.reason, time: when(run.due_at) })
          : run.due_at && isAhead(run.due_at) ? t('learned.waiting', { name: source.name, time: when(run.due_at) }) : t('learned.soon', { name: source.name })}
      </p>
      {run.stopped ? <StopNote stopped={run.stopped} /> : null}
    </>
  )
}

/** What keeps the AI from looking: its module is off, or what stops the model. */
function HeldUp({ learning: { run, aiOn } }: { learning: Learning }) {
  const { t } = useTranslation('logs')
  return (
    <>
      {aiOn === false ? <p>{t('learned.noAi')} <Link to="/settings/modules#module-ai" className="link">{t('learned.modules')}</Link></p> : null}
      {run?.stopped ? <div className="text-muted"><StopNote stopped={run.stopped} /></div> : null}
    </>
  )
}

/** Has the box look at the lines now, where it can. */
function LearnNow({ source, learning: { run, aiOn }, why }: { source: LogSource; learning: Learning; why?: string }) {
  const { t } = useTranslation('logs')
  const { admin, need } = useAdminOnly()
  const learn = useLearnNow(source.id)
  if (aiOn !== true || !run || !canStart(run.stopped)) return null
  return (
    <>
      <Failed error={learn.error} />
      {why ? <p>{why}</p> : null}
      <Button ai className="justify-self-start" disabled={!admin} title={need} busy={learn.isPending} busyLabel={t('common:busy.starting')} onClick={() => learn.mutate(null)}>{t('learned.now')}</Button>
    </>
  )
}

/** Nothing is learned yet, or the last look found nothing: when it happens, what holds it up, and what to do. */
function NotYet({ source, view, learning }: { source: LogSource; view: LearnedView; learning: Learning }) {
  const { t } = useTranslation('logs')
  const { run, runError, aiOn } = learning
  const tried = view.tried
  return (
    <>
      {/* with no AI module nothing is promised: the line below says what is missing */}
      {tried ? <p className="[overflow-wrap:anywhere]"><Tried source={source} view={view} tried={tried} /></p>
        : aiOn === false ? null : <p className="[overflow-wrap:anywhere]">{t('learned.notYet', { name: source.name })}</p>}
      {run?.state === 'failed' ? <p className="[overflow-wrap:anywhere]">{t('learned.failed', { reason: run.reason })}</p> : null}
      <HeldUp learning={learning} />
      <Failed error={runError} />
      <LearnNow source={source} learning={learning} why={t('learned.todo', { name: source.name })} />
    </>
  )
}
