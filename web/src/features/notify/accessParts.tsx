// The parts of an incident of kind access, what one person or device did: the question it asks, what to do, why it matters and the
// steps in order. Texts of steps and accounts were written by strangers: they are drawn as plain text.
import { useState } from 'react'
import { Link } from 'react-router'
import { useTranslation } from 'react-i18next'
import { toast } from 'sonner'
import { Copy } from 'lucide-react'
import { Notice } from '@/components/common/PageHeader'
import { ExpandToggle } from '@/components/common/ListParts'
import { SeverityChip } from '@/components/common/status'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogFooter } from '@/components/ui/dialog'
import { copyText, Field, Textarea } from '@/components/ui/input'
import { dayOf, fmtDate, fmtDateTime, fmtTime } from '@/lib/format'
import { ApiError } from '@/lib/api'
import { errorText } from '@/lib/errorText'
import { useCan } from '@/lib/session'
import { cn } from '@/lib/utils'
import { NotUs } from '@/features/logs/NotUs'
import { useAnswerIncident, useLogLine } from './api'
import { mainSteps, newSince, providerText, serious } from './access'
import type { Part } from './incidentParts'
import type { AnswerValue, IncidentDetail, IncidentStep } from './types'

export function AccessSections({ d, Part }: { d: IncidentDetail; Part: Part }) {
  const { t } = useTranslation('notify')
  const a = d.incident
  const denied = a.question?.answer === 'no' && a.status !== 'resolved'
  const todo = a.action.split('\n').filter(Boolean)
  // the open question of a learned source is what to do: the card says it
  const asked = a.question?.kind === 'learned' && a.question.answer !== 'yes' && a.question.answer !== 'no'
  const list = todo.length > 1
    ? <ol className="grid list-decimal gap-1 pl-5">{todo.map((x) => <li key={x}>{x}</li>)}</ol>
    : <p>{a.action}</p>
  return (
    <>
      {a.question ? <QuestionCard key={a.id} d={d} /> : null}
      {a.status !== 'resolved' && !asked ? (
        <Part id="todo" title={t(denied ? 'access.doNow' : 'access.do')}>
          {denied ? <div className="rounded-md bg-danger-soft px-3 py-2 text-sm text-ink ring-1 ring-inset ring-exploited-line">{list}</div> : <div className="text-sm text-ink">{list}</div>}
        </Part>
      ) : null}
      <Part id="why" title={t('access.why')}><p className="whitespace-pre-line text-sm text-ink">{a.what}</p></Part>
      <Part id="steps" title={t('access.steps')}><Steps key={a.id} d={d} /></Part>
    </>
  )
}

/** Which question was answered, in words. */
const suffix = { signin: '', scan: 'Scan', learned: 'Learned' } as const

/** Why a yes leaves the incident open, in words; null when it closes it. The box decides (question.keeps_open). */
function useStays(q: NonNullable<IncidentDetail['incident']['question']>) {
  const { t } = useTranslation('notify')
  if (!q.keeps_open) return null
  // The other serious thing may be somebody else's sign-in: say whose the question is.
  if (q.keeps_open === 'steps' && q.kind === 'signin' && q.account && q.address) return t('access.q.stays.stepsSignin', { account: q.account, address: q.address })
  return t(`access.q.stays.${q.keeps_open === 'severity' && q.kind === 'scan' ? 'severityScan' : q.keeps_open}`)
}

/** The one question of the incident: what each answer does, and what came of it. */
function QuestionCard({ d }: { d: IncidentDetail }) {
  const { t } = useTranslation('notify')
  const a = d.incident
  const q = a.question!
  const can = useCan('operator')
  const answer = useAnswerIncident(a.id)
  const [asking, setAsking] = useState<{ value: AnswerValue; rev: number; seen: Map<string, number> } | null>(null)
  // the steps as they were when an answer was refused because more had happened
  const [before, setBefore] = useState<Map<string, number> | null>(null)
  const open = a.status !== 'resolved' && q.answer !== 'yes' && q.answer !== 'no'
  const who = { user: q.answered_by ?? '', time: fmtDateTime(q.answered_at) }
  const news = before ? newSince(before, d.steps) : []
  const stays = useStays(q)

  const send = (value: AnswerValue, rev: number, seen: Map<string, number>, remember?: 'address' | 'account') => {
    answer.mutate({ answer: value, seen_rev: rev, ...(remember ? { remember } : {}) }, {
      onSuccess: () => { setBefore(null); if (value !== 'unsure') { setAsking(null); toast.success(t('access.q.done')) } },
      // Another state than the person saw: they read what is new first. Any other failure is said in the dialog.
      onError: (e) => { if (e instanceof ApiError && e.code === 'changed') { setBefore(seen); setAsking(null) } },
    })
  }
  const ask = (value: AnswerValue) => () => {
    answer.reset()
    const seen = new Map(d.steps.map((s) => [s.key, s.count]))
    setAsking({ value, rev: a.rev, seen })
    if (value === 'unsure' && q.answer !== 'unsure') send('unsure', a.rev, seen)
  }

  if (!open) {
    if (q.answer !== 'yes' && q.answer !== 'no') return null
    return (
      <div className="mb-5 mt-4">
        <Notice tone={q.answer === 'no' ? 'danger' : 'off'} className="mb-0" title={t(`access.q.answered${q.answer === 'yes' ? 'Yes' : 'No'}${suffix[q.kind]}`, who)}>
          {q.answer === 'yes' && a.status !== 'resolved' ? stays : null}
        </Notice>
      </div>
    )
  }
  const choice = (value: AnswerValue, label: string, does: string) => (
    <li className="flex flex-col items-start gap-1.5 sm:flex-row sm:items-center sm:gap-3">
      <Button className="w-full sm:w-52 sm:shrink-0" disabled={answer.isPending} busy={answer.isPending && answer.variables?.answer === value} busyLabel={t('access.q.sending')} onClick={ask(value)}>{label}</Button>
      <span className="text-meta text-muted">{does}</span>
    </li>
  )
  return (
    <section aria-label={t('access.q.region')} className="mb-5 mt-4 grid gap-3 rounded-lg bg-accent-soft p-4 ring-1 ring-inset ring-accent/30">
      <h2 className="text-base font-semibold text-ink">{t(`access.q.${q.kind}.ask`)}</h2>
      {before ? (
        <div role="alert" className="grid gap-1 rounded-md bg-surface px-3 py-2 text-sm ring-1 ring-inset ring-warn/40">
          <p className="font-medium text-ink">{t('access.q.changedTitle')}</p>
          <ul className="grid gap-0.5 text-ink">{news.slice(-5).map((s) => <li key={s.key} className="[overflow-wrap:anywhere]">{s.text}</li>)}</ul>
          {news.length > 5 ? <p className="text-muted">{t('access.q.changedMore', { count: news.length - 5 })}</p> : null}
          <p className="text-muted">{t('access.q.changedBody')}</p>
        </div>
      ) : null}
      {q.answer === 'unsure' ? <p className="text-meta text-ink">{t('access.q.markedUnsure', who)}</p> : null}
      {can ? (
        <ul className="grid gap-2">
          {choice('yes', t(`access.q.${q.kind}.yes`), (q.kind !== 'learned' && stays) || t(`access.q.${q.kind}.yesDoes`))}
          {q.kind === 'learned' ? null : choice('no', t(`access.q.${q.kind}.no`), t(`access.q.${q.kind}.noDoes`))}
          {choice('unsure', t('access.q.unsure'), t('access.q.unsureDoes'))}
        </ul>
      ) : <p className="text-meta text-muted">{t('access.q.viewer')}</p>}
      {q.kind === 'learned' && can ? <p className="text-meta text-muted">{t('access.q.learned.one')}</p> : null}
      <Dialog open={!!asking} onOpenChange={(o) => { if (!o) setAsking(null) }}>
        {asking?.value === 'unsure' ? (
          <ProviderDialog d={d} error={answer} />
        ) : asking ? (
          <AnswerDialog d={d} value={asking.value} mutation={answer} onClose={() => setAsking(null)} onSend={(remember) => send(asking.value, asking.rev, asking.seen, remember)} />
        ) : null}
      </Dialog>
    </section>
  )
}

/** Confirms yes or no; with yes, what not to ask about again. The list of a learned source has no "no": a person points at the one that is not theirs. */
function AnswerDialog({ d, value, mutation, onClose, onSend }: {
  d: IncidentDetail; value: 'yes' | 'no'; mutation: ReturnType<typeof useAnswerIncident>; onClose: () => void; onSend: (remember?: 'address' | 'account') => void
}) {
  const { t } = useTranslation('notify')
  const q = d.incident.question!
  const who = { account: q.account ?? '', address: q.address ?? '' }
  const stays = useStays(q)
  const options: { value: 'address' | 'account' | ''; label: string }[] = value !== 'yes' || !q.can_remember ? []
    : q.kind === 'scan' ? [{ value: 'address', label: t('access.q.rememberScan') }, { value: '', label: t('access.q.rememberNone') }]
      : [
          ...(q.account && q.address ? [{ value: 'address' as const, label: t('access.q.rememberAddress', who) }] : []),
          ...(q.account ? [{ value: 'account' as const, label: t('access.q.rememberAccount', who) }] : []),
          { value: '', label: t('access.q.rememberNone') },
        ]
  const [remember, setRemember] = useState(options[0]?.value ?? '')
  const title = t(`access.q.${value}Title${suffix[q.kind]}`)
  return (
    <DialogContent title={title} description={value === 'no' ? t('access.q.noBody') : (q.kind !== 'learned' && stays) || t(`access.q.${q.kind}.yesDoes`)}>
      {options.length ? (
        <fieldset className="grid gap-2">
          <legend className="mb-1 text-sm font-medium text-ink">{t('access.q.remember')}</legend>
          {options.map((o) => (
            <label key={o.value} className="flex items-start gap-2 py-1 text-sm text-ink">
              <input type="radio" name="remember" className="mt-0.75 size-4 shrink-0 accent-(--accent)" checked={remember === o.value} onChange={() => setRemember(o.value)} />
              <span className="[overflow-wrap:anywhere]">{o.label}</span>
            </label>
          ))}
        </fieldset>
      ) : null}
      <DialogFooter error={mutation}>
        <Button onClick={onClose}>{t('common:cancel')}</Button>
        <Button variant={value === 'no' ? 'danger' : 'primary'} busy={mutation.isPending} busyLabel={t('access.q.sending')} onClick={() => onSend(remember || undefined)}>{value === 'no' && q.kind !== 'learned' ? t(`access.q.${q.kind}.no`) : t(`access.q.${q.kind}.yes`)}</Button>
      </DialogFooter>
    </DialogContent>
  )
}

function ProviderDialog({ d, error }: { d: IncidentDetail; error: ReturnType<typeof useAnswerIncident> }) {
  const { t } = useTranslation('notify')
  const text = providerText(t, d, `${window.location.origin}/incidents/${encodeURIComponent(d.incident.id)}`)
  return (
    <DialogContent title={t('access.q.unsureTitle')} description={t('access.q.unsureBody')}>
      <Field label={t('access.q.textLabel')} htmlFor="provider-text"><Textarea id="provider-text" readOnly rows={10} value={text} /></Field>
      <DialogFooter error={error}>
        <CopyText text={text} />
      </DialogFooter>
    </DialogContent>
  )
}

/** Copies the text and says whether it did. */
function CopyText({ text }: { text: string }) {
  const { t } = useTranslation('notify')
  const [copied, setCopied] = useState<boolean | null>(null)
  return (
    <>
      <span role="status" className={cn('self-center text-meta', copied === false ? 'text-danger' : 'text-muted')}>{copied === null ? '' : t(copied ? 'common:copied' : 'common:form.copyFailed')}</span>
      <Button variant="primary" onClick={() => void copyText(text).then(setCopied)}><Copy />{t('access.q.copy')}</Button>
    </>
  )
}

/** The steps in order, a heading per day. Serious ones carry their level; the line behind a step opens on a click. */
function Steps({ d }: { d: IncidentDetail }) {
  const { t } = useTranslation('notify')
  const [all, setAll] = useState(false)
  const main = mainSteps(d.steps)
  const shown = all ? d.steps : main.shown
  const sources = new Set(d.steps.map((s) => s.source).filter(Boolean)).size
  const operator = useCan('operator')
  const [meant, setMeant] = useState<IncidentStep | null>(null)
  const q = d.incident.question
  // each address of a learned source can be pointed at while the list is still a question
  const points = operator && q?.kind === 'learned' && q.answer !== 'yes' && q.answer !== 'no' && d.incident.status !== 'resolved'
  return (
    <div className="grid gap-2 text-sm">
      <ol aria-label={t('access.stepsList')} className="grid">
        {shown.map((s, i) => (
          <Step key={s.key} s={s} plain={q?.kind === 'learned'} showSource={sources > 1} day={i === 0 || dayOf(shown[i - 1]!.at) !== dayOf(s.at) ? fmtDate(s.at) : null}
            gap={!all && main.gap === i ? main.hidden : 0} onNotUs={points && s.activity ? () => setMeant(s) : undefined} />
        ))}
      </ol>
      {main.hidden > 0 && d.steps.length > 0 ? <Button size="sm" variant="link" className="justify-self-start" aria-expanded={all} onClick={() => setAll((v) => !v)}>{all ? t('access.showMain') : t('access.showAll', { count: d.steps.length })}</Button> : null}
      {d.steps_left_out ? <p className="text-meta text-muted">{t('access.leftOut', { count: d.steps_left_out })}</p> : null}
      <p><Link to={d.incident.link} className="link">{t('detail.open.access')}</Link></p>
      {meant?.activity ? <NotUs row={{ id: meant.activity, source_id: meant.source_id ?? '', account: meant.account, address: meant.address, text: meant.text, story: null }} onClose={() => setMeant(null)} /> : null}
    </div>
  )
}

/** `plain`: a list of sign-ins to go through, none of them worse than the others. */
function Step({ s, plain, day, gap, showSource, onNotUs }: { s: IncidentStep; plain: boolean; day: string | null; gap: number; showSource: boolean; onNotUs?: () => void }) {
  const { t } = useTranslation(['notify', 'logs'])
  const [open, setOpen] = useState(false)
  const strong = serious(s) && !plain
  const meta = [
    s.until ? t('access.until', { time: fmtTime(s.until) }) : '',
    showSource ? s.source : '',
  ].filter(Boolean).join(' · ')
  return (
    <li className="grid gap-1 border-t border-rule py-2 first:border-t-0">
      {gap ? <p className="pb-1 text-meta text-faint">{t('access.gap', { count: gap })}</p> : null}
      {day ? <p className="text-caption font-medium text-faint">{day}</p> : null}
      <div className="grid grid-cols-[auto_minmax(0,1fr)] gap-x-3 sm:grid-cols-[auto_minmax(0,1fr)_auto]">
        <time dateTime={s.at} title={fmtDateTime(s.at)} className="pt-px text-meta tabular-nums text-faint">{fmtTime(s.at)}</time>
        <div className="grid justify-items-start gap-0.5">
          {strong ? <SeverityChip severity={s.level} /> : null}
          <p className={cn('[overflow-wrap:anywhere]', strong ? 'font-medium text-ink' : plain ? 'text-ink' : 'text-muted')}>{s.text}</p>
          {s.detail ? <p className="font-mono text-meta text-muted [overflow-wrap:anywhere]"><span className="sr-only">{t('access.detail')} </span>{s.detail}</p> : null}
          {meta ? <p className="text-meta text-faint">{meta}</p> : null}
        </div>
        {s.line || onNotUs ? (
          <div className="col-start-2 flex flex-wrap items-center gap-2 sm:col-start-3 sm:-my-1 sm:self-start">
            {s.line ? <ExpandToggle open={open} onToggle={() => setOpen((v) => !v)} label={t('access.line.of', { time: fmtTime(s.at) })}>{t('access.line.label')}</ExpandToggle> : null}
            {onNotUs ? <Button size="sm" aria-label={t('logs:activity.notUs.buttonFor', { text: s.text })} onClick={onNotUs}>{t('logs:activity.notUs.button')}</Button> : null}
          </div>
        ) : null}
        {s.line && open ? <div className="col-start-2 mt-1 sm:col-span-2"><Line line={s.line} /></div> : null}
      </div>
    </li>
  )
}

function Line({ line }: { line: string }) {
  const { t } = useTranslation(['notify', 'logs'])
  const q = useLogLine(line, true)
  if (q.isError) {
    return (
      <div role="alert" className="flex flex-wrap items-center gap-2 text-meta text-danger">
        <span>{errorText(q.error)}</span>
        <Button size="sm" variant="link" onClick={() => void q.refetch()}>{t('common:retry')}</Button>
      </div>
    )
  }
  if (!q.data) return <p role="status" className="text-meta text-faint">{t('access.line.loading')}</p>
  if (!q.data.items.length) return <p role="status" className="text-meta text-muted">{t('access.line.gone')}</p>
  return (
    <>
      {q.data.items.map((x) => (
        <pre key={x.id} aria-label={t('access.line.label')} tabIndex={0} className="w-full whitespace-pre-wrap rounded-md border border-rule bg-sunken p-2 font-mono text-meta [overflow-wrap:anywhere]">{x.line}</pre>
      ))}
    </>
  )
}
