// "Mitigated" (S-MIT-1): the attack path is blocked while the flaw stays (a device that cannot be updated, its SSH turned off and
// managed from the console). It is an answer of its own on a Maybe affected CVE and a software line's questions, beside the Close
// dialog's choice: the CVEs are recorded as affecting the device, with the measure that blocks the attack and a day to review it. It is
// not a close: Vedette says when a scan still reaches the service and reminds on the review day; nothing reopens or closes by itself.
import { useId, useState, type FormEvent } from 'react'
import { useTranslation } from 'react-i18next'
import { toast } from 'sonner'
import { Button } from '@/components/ui/button'
import { DateField } from '@/components/ui/date-field'
import { Dialog, DialogContent, DialogFooter } from '@/components/ui/dialog'
import { Field, Textarea } from '@/components/ui/input'
import { Segmented } from '@/components/ui/segmented'
import { fmtDate } from '@/lib/format'
import { dayAfter, defaultReview, untilBounds, untilOk } from './accept'
import { useDeviceCards, useMitigateQuestions } from './api'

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
  // a line's open findings take the same measure: how many, from the box's own list of the device's open findings
  const card = useDeviceCards({ device: device.id }, { offset: 0, limit: 1 }, !question && !!line).data?.items[0]
  const open = !question && line && card ? card.blocks.filter((b) => b.software?.id === line.id).reduce((n, b) => n + b.findings.length, 0) : 0
  const [note, setNote] = useState('')
  const [review, setReview] = useState(defaultReview)
  const [noteError, setNoteError] = useState<string | undefined>()
  const [reviewError, setReviewError] = useState<string | undefined>()
  function send(e: FormEvent) {
    e.preventDefault()
    const n = note.trim()
    const badNote = n.length < 3 ? t('mitigate.measureRequired') : undefined
    const badReview = untilOk(review) ? undefined : t('mitigate.reviewRequired')
    setNoteError(badNote)
    setReviewError(badReview)
    if (badNote) document.getElementById(`${id}-note`)?.focus()
    else if (badReview) document.getElementById(`${id}-review`)?.focus()
    if (badNote || badReview) return
    mitigate.mutate({ device: device.id, software: line?.id, question, note: n, review }, {
      // what came of it, from the box's answer: how many findings, on which device, and the review day it stored
      // a refusal (the measure, the day, nothing open any more) is said above the buttons: DialogFooter reads the mutation
      onSuccess: (r) => { toast.success(t('mitigate.done', { count: r.findings, device: device.name, date: fmtDate(r.review) })); onClose() },
    })
  }
  return (
    <Dialog open onOpenChange={(v) => { if (!v) onClose() }}>
      <DialogContent title={t('mitigate.title', { what, device: device.name })} description={`${t('mitigate.body', { count })}${open ? ` ${t('mitigate.openToo', { count: open })}` : ''}`} info={t('mitigate.bodyInfo')}>
        <form onSubmit={send} noValidate className="grid gap-4">
          <Field htmlFor={`${id}-note`} label={t('mitigate.measure')} hint={t('mitigate.measureHint')} error={noteError}>
            <Textarea id={`${id}-note`} value={note} maxLength={500} placeholder={t('mitigate.measurePlaceholder')}
              aria-invalid={!!noteError} aria-describedby={noteError ? `${id}-note-error` : `${id}-note-hint`}
              onChange={(e) => { setNote(e.target.value); setNoteError(undefined) }} />
          </Field>
          <ReviewOn id={`${id}-review`} value={review} onChange={(v) => { setReview(v); setReviewError(undefined) }} error={reviewError} />
          <DialogFooter error={mitigate}>
            <Button onClick={onClose}>{t('common:cancel')}</Button>
            <Button type="submit" variant="primary" busy={mitigate.isPending} busyLabel={t('common:busy.saving')}>{t('mitigate.submit')}</Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}
