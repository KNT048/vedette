// Accept the risk of a device, a software line or one possible CVE of a line: "I know it may affect this and I live with
// it until a day". It is not "Not affected": the CVEs are recorded as affected and accepted, and they come back after the day.
import { useId, useState, type FormEvent } from 'react'
import { useTranslation } from 'react-i18next'
import { toast } from 'sonner'
import { useDialogResult, useOutcomeWords } from '@/components/common/ActionResult'
import { Button } from '@/components/ui/button'
import { Dialog, DialogClose, DialogContent, DialogFooter } from '@/components/ui/dialog'
import { Field, Textarea } from '@/components/ui/input'
import { fmtDate } from '@/lib/format'
import { dayAfter, untilOk } from './accept'
import { AcceptUntil } from './AcceptRisk'
import { useAcceptRiskQuestions } from './api'
import { errorText } from '@/lib/errorText'

const DEFAULT_DAYS = 90

/** The CVE rows the person sees (`questions`), of a software line (`line`) or of the whole device. `what` names it in the title. */
export function AcceptRiskDialog({ device, line, questions, what, count, onClose }: {
  device: { id: string; name: string }; line?: { id: string } | null; questions: string[]; what: string; count: number; onClose: () => void
}) {
  const { t } = useTranslation('findings')
  const id = useId()
  const accept = useAcceptRiskQuestions()
  const say = useOutcomeWords()
  // what accepting did, said here with Done (the questions left the list under the dialog)
  const { result, show, clear } = useDialogResult()
  const close = () => { clear(); onClose() }
  const [note, setNote] = useState('')
  const [until, setUntil] = useState(() => dayAfter(new Date(), DEFAULT_DAYS))
  const [noteError, setNoteError] = useState<string | undefined>()
  const [untilError, setUntilError] = useState<string | undefined>()
  const [error, setError] = useState<string | undefined>()
  function send(e: FormEvent) {
    e.preventDefault()
    const n = note.trim()
    const badNote = n.length < 3 ? t('accept.noteRequired') : undefined
    const badUntil = untilOk(until) ? undefined : t('accept.untilRequired')
    if (result) return
    setNoteError(badNote)
    setUntilError(badUntil)
    if (badNote || badUntil) return
    accept.mutate({ device: device.id, software: line?.id, questions, note: n, until }, {
      onSuccess: (r) => {
        const said = t('acceptRisk.done', { date: fmtDate(until), count: r.findings, device: device.name })
        if (!r.outcome) { toast.success(said); close(); return }
        show(say.result(r.outcome, { said, device, own: { answered: r.questions, handled: r.findings } }))
      },
      onError: (er) => setError(errorText(er)),
    })
  }
  return (
    <Dialog open onOpenChange={(v) => { if (!v) close() }}>
      <DialogContent dirty={!result && note !== ''} title={t('acceptRisk.title', { what, device: device.name })} description={t('acceptRisk.body', { count })}>
        <form onSubmit={send} noValidate className="grid gap-4">
          <Field htmlFor={`${id}-note`} label={t('acceptRisk.note')} error={noteError}>
            <Textarea id={`${id}-note`} value={note} maxLength={500} onChange={(e) => { setNote(e.target.value); setNoteError(undefined); setError(undefined) }} />
          </Field>
          <AcceptUntil id={`${id}-until`} value={until} onChange={(v) => { setUntil(v); setUntilError(undefined); setError(undefined) }} error={untilError} />
          <p className="text-meta text-muted">{t('acceptRisk.newOnes')}</p>
          {error ? <p role="alert" className="text-meta text-danger">{error}</p> : null}
          <DialogFooter result={result}>
            {result ? <Button variant="primary" autoFocus onClick={close}>{t('common:done')}</Button> : (
              <>
                <DialogClose asChild><Button>{t('common:cancel')}</Button></DialogClose>
                <Button type="submit" variant="primary" busy={accept.isPending} busyLabel={t('common:busy.saving')}>{t('acceptRisk.submit')}</Button>
              </>
            )}
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}
