import { useId, useState, type FormEvent } from 'react'
import { useTranslation } from 'react-i18next'
import { useMutation } from '@tanstack/react-query'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogFooter } from '@/components/ui/dialog'
import { Field, Input } from '@/components/ui/input'
import { api } from '@/lib/api'
import { follow, type WithOutcome } from '@/lib/outcomeFollow'
import type { DeviceDetail } from './types'
import type { IdentityOutcome } from './identityOutcome'
import { changedFindings } from './identityOutcome'
import { useAppliedSource } from './AppliedLine'
import { useOutcomeWords } from '@/components/common/ActionResult'
import { TextLink } from '@/components/common/TextLink'
import type { DialogResult } from '@/components/ui/dialog'

export type TextField = 'vendor' | 'model'

/** What the dialog says once the save is done: what the box answered the match in the request did to the findings (the shared words of
 *  every identity change), else "Saved". */
function useSaved(out: IdentityOutcome) {
  const { t } = useTranslation('inventory')
  const say = useOutcomeWords()
  const [seq, setSeq] = useState<number | null>(null)
  const r = seq !== null && out.result?.seq === seq ? out.result : null
  const said = r ? say.result(r.outcome, { said: r.lead, device: out.device, here: true }) : null
  const result: DialogResult | null = seq === null ? null : !r || !said ? { text: t('identity.saved'), tone: 'ok' } : {
    text: <>{said.text}{changedFindings(r) ? <> <TextLink to="?tab=findings">{t('identity.result.see')}</TextLink></> : null}</>,
    tone: said.tone,
  }
  return { saved: seq !== null, result, onSaved: setSeq }
}

const bad = (v: string) => v.length > 100 || /[<>\p{Cc}\p{Cf}]/u.test(v)

/** Edit the maker or the model (INV-66): a person's statement that wins over every source, what the device shows and what its rules and
 *  matching read, until they go back to what the sources read (an empty value). A trusted source that reads another value is shown as a
 *  difference to use or keep (INV-47); the dialog says what the sources read now. `suggested`: Edit first on a suggestion. */
export function IdentityTextDialog({ d, out, field, open, onOpenChange, suggested }: { d: DeviceDetail; out: IdentityOutcome; field: TextField; open: boolean; onOpenChange: (v: boolean) => void; suggested?: string }) {
  return <Dialog open={open} onOpenChange={onOpenChange}>{open ? <Form d={d} out={out} field={field} suggested={suggested} onClose={() => onOpenChange(false)} /> : null}</Dialog>
}

function Form({ d, out, field, suggested, onClose }: { d: DeviceDetail; out: IdentityOutcome; field: TextField; suggested?: string; onClose: () => void }) {
  const { t } = useTranslation('inventory')
  const id = useId()
  const a = d.asset
  const now = a[field]
  const mine = now?.source === 'manual'
  const applied = mine ? undefined : d.applied?.[field] // what the page shows from an applying source, not confirmed
  const source = useAppliedSource()
  const [text, setText] = useState(suggested ?? (mine ? now.value : ''))
  const [tried, setTried] = useState(false)
  const done = useSaved(out)
  const path = `/inventory/devices/${encodeURIComponent(a.id)}`
  const save = useMutation({
    mutationFn: (v: string) => out.run({ field, lead: v ? t(`identity.${field}.saved`, { value: v }) : t(`identity.${field}.cleared`), write: () => api.patch<WithOutcome>(path, { [field]: v }).then(follow) }),
    onSuccess: done.onSaved,
  })
  const v = text.trim()
  const error = bad(v) ? t('identity.text.bad') : ''
  function submit(e: FormEvent) {
    e.preventDefault()
    setTried(true)
    if (save.isPending || done.saved) return
    if (error) { document.getElementById(`${id}-text`)?.focus(); return }
    if (v === (mine ? now.value : '')) { onClose(); return } // nothing changes
    save.mutate(v)
  }
  return (
    <DialogContent title={t(`identity.${field}.title`)} description={t(`identity.${field}.description`)}>
      <form onSubmit={submit} noValidate className="grid gap-4">
        <Field label={t(`identity.${field}.label`)} htmlFor={`${id}-text`} error={tried ? error : ''}>
          <Input id={`${id}-text`} value={text} maxLength={100} disabled={done.saved} onChange={(e) => setText(e.target.value)} autoFocus />
        </Field>
        <p className="text-meta text-muted [overflow-wrap:anywhere]">{applied ? t('applied.nowRead', { value: applied.value, source: source(applied) })
          : now && !mine ? t('identity.text.nowRead', { value: now.value }) : mine ? t('identity.text.nowMine') : t('identity.text.nowNone')}</p>
        {!done.saved ? <p className="text-meta text-muted">{t('identity.text.clear')}</p> : null}
        <DialogFooter error={save} result={done.result}>
          {done.saved ? <Button variant="primary" autoFocus onClick={onClose}>{t('common:done')}</Button> : <>
            <Button type="button" onClick={onClose}>{t('common:cancel')}</Button>
            <Button type="submit" variant="primary" busy={save.isPending} busyLabel={t('common:busy.saving')}>{t('identity.save')}</Button>
          </>}
        </DialogFooter>
      </form>
    </DialogContent>
  )
}
