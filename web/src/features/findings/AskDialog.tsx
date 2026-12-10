// A short dialog that asks for a few words or values and sends them: Confirm affected, the answer to a question, Reopen, the
// version of a software line. Forms of the Findings screen open here, never inside a row.
import { useEffect, useId, useRef, useState, type FormEvent, type ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import { toast } from 'sonner'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogFooter, type DialogResult } from '@/components/ui/dialog'
import { Field, Input, Textarea } from '@/components/ui/input'
import { errorText } from '@/lib/errorText'

/** One value the dialog asks for. `min`: the fewest characters (a note's 3); `long`: a note (a text area); `value`: what the field
 *  holds when the dialog opens (a note written from the evidence, for the person to check or change). */
export type Ask = { name: string; label: string; hint?: string; placeholder?: string; min?: number; max: number; long?: boolean; required?: boolean; value?: string; check?: (v: string) => string | undefined }

/** What the dialog says once the server answered: a sentence in a toast as the dialog closes, or a result the dialog stays open to
 *  show above its buttons (part of it done, nothing changed and why), with Done to close it. */
export type AskDone = string | DialogResult

/** Says a result as a toast of its tone (a result the dialog could not stay open to show). */
export function toastResult(said: AskDone) {
  if (typeof said === 'string') toast.success(said)
  else if (said.tone === 'ok') toast.success(said.text)
  else if (said.tone === 'warn') toast.warning(said.text)
  else toast.error(said.text)
}

/** `done`: what to say once sent, written from what the server answered (`done(result)`), or one sentence when the answer holds
 *  nothing more to say. `undo`: the toast after sending offers to take it back (an answer that leaves the list and no finding
 *  records); its `done` is written from what the undo answered. `notice`: what the person should read before sending, above the
 *  fields (the evidence an answer contradicts). A result left on screen when the dialog goes away without Done (the row it was
 *  opened from left the list) is said as a toast, so it is never lost. */
export function AskDialog<R = unknown, U = unknown>({ title, description, info, notice, fields, submit, busyLabel, done, undo, onSend, onClose }: {
  title: string; description?: string; info?: ReactNode; notice?: ReactNode; fields: Ask[]; submit: string; busyLabel?: string
  done: string | ((result: R) => AskDone)
  undo?: { label: string; run: () => Promise<U>; done: string | ((result: U) => AskDone) }
  onSend: (values: Record<string, string>) => Promise<R>; onClose: () => void
}) {
  const { t } = useTranslation('findings')
  const id = useId()
  const [values, setValues] = useState<Record<string, string>>(() => Object.fromEntries(fields.map((f) => [f.name, f.value ?? ''])))
  const [errors, setErrors] = useState<Record<string, string | undefined>>({})
  const [busy, setBusy] = useState(false)
  const [result, setResult] = useState<DialogResult | null>(null)
  // the result on screen that the person has not closed yet: said as a toast if the dialog goes away under it
  const unread = useRef<DialogResult | null>(null)
  useEffect(() => () => { if (unread.current) toastResult(unread.current) }, [])
  const close = () => { unread.current = null; onClose() }
  function send(e: FormEvent) {
    e.preventDefault()
    const errs = Object.fromEntries(fields.map((f) => {
      const v = (values[f.name] ?? '').trim()
      const err = !v && f.required !== false ? t('ask.required', { field: f.label })
        : f.min && v.length < f.min ? t('ask.tooShort', { count: f.min })
        : v ? f.check?.(v) : undefined
      return [f.name, err]
    }))
    setErrors(errs)
    if (Object.values(errs).some(Boolean)) return
    setBusy(true)
    onSend(Object.fromEntries(Object.entries(values).map(([k, v]) => [k, v.trim()])))
      .then((res) => {
        const said = typeof done === 'function' ? done(res) : done
        // a result the person must read where they chose: the dialog stays open on it, the form done
        if (typeof said !== 'string') { unread.current = said; setResult(said); return }
        const undone = (r: U) => toastResult(typeof undo!.done === 'function' ? undo!.done(r) : undo!.done)
        // dialog-toast: Undo in the success toast runs after the dialog has closed
        toast.success(said, undo ? { action: { label: undo.label, onClick: () => { undo.run().then(undone, (er: unknown) => toast.error(errorText(er))) } } } : undefined)
        close()
      }, (er: unknown) => setErrors({ [fields.at(-1)!.name]: errorText(er) }))
      .finally(() => setBusy(false))
  }
  return (
    <Dialog open onOpenChange={(v) => { if (!v) close() }}>
      <DialogContent title={title} description={description} info={info}>
        <form onSubmit={send} noValidate className="grid gap-4">
          {notice}
          {fields.map((f) => (
            <Field key={f.name} htmlFor={`${id}-${f.name}`} label={f.label} hint={f.hint} error={errors[f.name]}>
              {f.long ? (
                <Textarea id={`${id}-${f.name}`} value={values[f.name]} maxLength={f.max} placeholder={f.placeholder} readOnly={!!result}
                  onChange={(e) => { setValues((s) => ({ ...s, [f.name]: e.target.value })); setErrors((s) => ({ ...s, [f.name]: undefined })) }} />
              ) : (
                <Input id={`${id}-${f.name}`} value={values[f.name]} maxLength={f.max} placeholder={f.placeholder} readOnly={!!result}
                  onChange={(e) => { setValues((s) => ({ ...s, [f.name]: e.target.value })); setErrors((s) => ({ ...s, [f.name]: undefined })) }} />
              )}
            </Field>
          ))}
          <DialogFooter result={result}>
            {result ? <Button variant="primary" autoFocus onClick={close}>{t('common:done')}</Button> : (
              <>
                <Button onClick={close}>{t('common:cancel')}</Button>
                <Button type="submit" variant="primary" busy={busy} busyLabel={busyLabel ?? t('common:busy.saving')}>{submit}</Button>
              </>
            )}
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}
