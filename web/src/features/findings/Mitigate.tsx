// "Mitigated" (S-MIT-1): the attack path is blocked while the flaw stays (a device that cannot be updated, its SSH turned off and
// managed from the console). It is an answer of its own on a Maybe affected CVE and a software line's questions, beside the Close
// dialog's choice: the CVEs are recorded as affecting the device, with the measure that blocks the attack and a day to review it. It is
// not a close: Vedette says when a scan still reaches the service and reminds on the review day; nothing reopens or closes by itself.
import { useId, useState, type FormEvent } from 'react'
import { useTranslation } from 'react-i18next'
import { toast } from 'sonner'
import { useDialogResult, useOutcomeWords } from '@/components/common/ActionResult'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import { DateField } from '@/components/ui/date-field'
import { Dialog, DialogClose, DialogContent, DialogFooter } from '@/components/ui/dialog'
import { Field, Textarea } from '@/components/ui/input'
import { Segmented } from '@/components/ui/segmented'
import { InfoTip } from '@/components/common/InfoTip'
import { Tag } from '@/components/common/Tag'
import { fmtAgo, fmtDate, fmtDateTime } from '@/lib/format'
import { dayAfter, defaultReview, untilBounds, untilOk } from './accept'
import { useDeviceCards, useMitigateQuestions, type MarkPort } from './api'

const PRESETS = ['30', '90', '180'] as const

/** The review day of a mitigation: 30 / 90 / 180 days, or a day in the date field (tomorrow up to a year). */
export function ReviewOn({ id, value, onChange, error }: { id: string; value: string; onChange: (v: string) => void; error?: string }) {
  const { t } = useTranslation('findings')
  const [today] = useState(() => new Date())
  const { min, max } = untilBounds(today)
  const preset = PRESETS.find((d) => dayAfter(today, Number(d)) === value) ?? ''
  return (
    <div className="grid gap-2">
      <Segmented<string> label={t('mitigate.presets')} value={preset} onChange={(v) => onChange(dayAfter(today, Number(v)))}
        options={PRESETS.map((d) => ({ value: d, label: t('accept.days', { count: Number(d) }) }))} />
      <Field htmlFor={id} label={t('mitigate.review')} hint={t('mitigate.reviewHint')} error={error}>
        <DateField id={id} min={min} max={max} value={value} onChange={onChange} required
          aria-invalid={!!error} aria-describedby={error ? `${id}-error` : `${id}-hint`} />
      </Field>
    </div>
  )
}

/** Mark one CVE row (`question`), a software line (`line`) or a whole device mitigated. `what` names it in the title; `count` is how many
 *  CVEs it records. An admin's action, as answering affected. */
export function MitigateDialog({ device, line, question, what, count, onClose }: {
  device: { id: string; name: string }; line?: { id: string } | null; question?: string; what: string; count: number; onClose: () => void
}) {
  const { t } = useTranslation('findings')
  const id = useId()
  const mitigate = useMitigateQuestions()
  const say = useOutcomeWords()
  // what marking did, said here with Done (the questions left the list under the dialog)
  const { result, show, clear } = useDialogResult()
  const close = () => { clear(); onClose() }
  // a line's open findings take the same measure: how many, from the box's own list of the device's open findings
  const card = useDeviceCards({ device: device.id }, { offset: 0, limit: 1 }, !question && !!line).data?.items[0]
  const open = !question && line && card ? card.blocks.filter((b) => b.software?.id === line.id).reduce((n, b) => n + b.findings.length, 0) : 0
  const [note, setNote] = useState('')
  const [review, setReview] = useState(defaultReview)
  const [noteError, setNoteError] = useState<string | undefined>()
  const [reviewError, setReviewError] = useState<string | undefined>()
  function send(e: FormEvent) {
    e.preventDefault()
    if (result) return
    const n = note.trim()
    const badNote = n.length < 3 ? t('mitigate.measureRequired') : undefined
    const badReview = untilOk(review) ? undefined : t('mitigate.reviewRequired')
    setNoteError(badNote)
    setReviewError(badReview)
    if (badNote) document.getElementById(`${id}-note`)?.focus()
    else if (badReview) document.getElementById(`${id}-review`)?.focus()
    if (badNote || badReview) return
    mitigate.mutate({ device: device.id, software: line?.id, question, note: n, review }, {
      // what came of it, from the box's answer: how many findings, on which device, the review day it stored, then what the match did
      // a refusal (the measure, the day, nothing open any more) is said above the buttons: DialogFooter reads the mutation
      onSuccess: (r) => {
        const said = t('mitigate.done', { count: r.findings, device: device.name, date: fmtDate(r.review) })
        if (!r.outcome) { toast.success(said); close(); return }
        show(say.result(r.outcome, { said, device, own: { answered: r.questions, handled: r.findings } }))
      },
    })
  }
  return (
    <Dialog open onOpenChange={(v) => { if (!v) close() }}>
      <DialogContent dirty={!result && note !== ''} title={t('mitigate.title', { what, device: device.name })} description={`${t('mitigate.body', { count })}${open ? ` ${t('mitigate.openToo', { count: open })}` : ''}`} info={t('mitigate.bodyInfo')}>
        <form onSubmit={send} noValidate className="grid gap-4">
          <Field htmlFor={`${id}-note`} label={t('mitigate.measure')} hint={t('mitigate.measureHint')} error={noteError}>
            <Textarea id={`${id}-note`} value={note} maxLength={500} placeholder={t('mitigate.measurePlaceholder')}
              aria-invalid={!!noteError} aria-describedby={noteError ? `${id}-note-error` : `${id}-note-hint`}
              onChange={(e) => { setNote(e.target.value); setNoteError(undefined) }} />
          </Field>
          <ReviewOn id={`${id}-review`} value={review} onChange={(v) => { setReview(v); setReviewError(undefined) }} error={reviewError} />
          <DialogFooter error={mitigate} result={result}>
            {result ? <Button variant="primary" autoFocus onClick={close}>{t('common:done')}</Button> : (
              <>
                <DialogClose asChild><Button>{t('common:cancel')}</Button></DialogClose>
                <Button type="submit" variant="primary" busy={mitigate.isPending} busyLabel={t('common:busy.saving')}>{t('mitigate.submit')}</Button>
              </>
            )}
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}

/** A port's newest reading older than this is said ("read 6 days ago"): a port only the weekly full scan reads is checked as often. */
const OLD_READ_MS = 2 * 86400e3

/** Mitigated's ports: the open TCP ports the findings' lines answer on, for the person to keep the ones the measure closes: all
 *  ticked, or, marking a mitigation again (`remark`), the ones its mark watches, a port opened since tagged New (`ticked`). Vedette then
 *  says when one of them answers a scan again; none ticked, any scan that sees the software counts. `ports` null while they are read;
 *  `read` false when the device could not be read (the mark then takes no port); `failed` when the list could not be read (the box
 *  then takes every open port of each line). */
export function MarkPorts({ id, ports, read, failed = false, remark = false, ticked, onToggle }: {
  id: string; ports: readonly MarkPort[] | null; read: boolean; failed?: boolean; remark?: boolean; ticked: (p: MarkPort) => boolean
  onToggle: (port: number, on: boolean) => void
}) {
  const { t } = useTranslation('findings')
  const [now] = useState(Date.now) // when the dialog opened: a port's reading is old against it
  if (failed) return <p className="text-meta text-muted">{t('mitigate.portsFailed')}</p>
  if (ports === null) return <p className="text-meta text-muted" role="status">{t('mitigate.portsReading')}</p>
  if (!read || ports.length === 0) return <p className="text-meta text-muted">{t(read ? 'mitigate.portsNone' : 'mitigate.portsUnread')}</p>
  return (
    <fieldset className="grid gap-1.5">
      <legend className="mb-1 text-sm font-medium">{t('mitigate.portsLabel')}</legend>
      <ul className="grid gap-1">
        {ports.map((p) => (
          <li key={p.port} className="flex flex-wrap items-center gap-x-2 gap-y-1">
            <Checkbox id={`${id}-port-${p.port}`} checked={ticked(p)} onCheckedChange={(v) => onToggle(p.port, v === true)} />
            <label htmlFor={`${id}-port-${p.port}`} className="text-sm"><span className="font-medium tabular-nums">{t('mitigate.port', { port: p.port })}</span>
              <span className="text-meta text-muted"> · {p.software}</span>
              {now - new Date(p.seen_at).getTime() > OLD_READ_MS
                ? <span className="text-meta text-muted" title={fmtDateTime(p.seen_at)}> · {t('mitigate.portRead', { ago: fmtAgo(p.seen_at, now) })}</span> : null}
            </label>
            {remark && !p.marked ? <Tag tone="accent" title={t('mitigate.portNewTitle')}>{t('mitigate.portNew')}</Tag> : null}
          </li>
        ))}
      </ul>
      <p className="flex items-center gap-1 text-meta text-muted">{t('mitigate.portsHint')}<InfoTip topic={t('mitigate.portsLabel')}>{t('mitigate.portsInfo')}</InfoTip></p>
    </fieldset>
  )
}
