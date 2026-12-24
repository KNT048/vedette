import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Button } from '@/components/ui/button'
import { Dialog, DialogClose, DialogContent, DialogFooter } from '@/components/ui/dialog'
import { Field, Textarea } from '@/components/ui/input'
import { useSaveDraft } from './api'
import { ActionError } from './parts'
import type { ReportDraft } from './types'

const MAX = 1000

/** The note to management on the next report, written in a dialog. */
export function NoteButton({ draft }: { draft: ReportDraft }) {
  const { t } = useTranslation('reports')
  const [open, setOpen] = useState(false)
  const [note, setNote] = useState('')
  const save = useSaveDraft()
  const long = note.trim().length > MAX
  return (
    <>
      <button type="button" className="no-print link w-fit text-meta" onClick={() => { save.reset(); setNote(draft.note); setOpen(true) }}>{t(draft.note ? 'brief.note.edit' : 'brief.note.add')}</button>
      <Dialog open={open} onOpenChange={setOpen}>
        <DialogContent dirty={note !== draft.note} title={t('brief.note.title')} description={t('brief.note.body')}>
          <form noValidate className="grid gap-4" onSubmit={(e) => { e.preventDefault(); e.stopPropagation(); if (!long) save.mutate({ ...draft, note: note.trim() }, { onSuccess: () => setOpen(false) }) }}>
            <Field label={t('brief.note.field')} htmlFor="rep-note" error={long ? t('brief.note.tooLong', { max: MAX, count: note.trim().length }) : undefined}>
              <Textarea id="rep-note" rows={5} value={note} aria-invalid={long || undefined} aria-describedby={long ? 'rep-note-error' : undefined} onChange={(e) => setNote(e.target.value)} />
            </Field>
            <ActionError error={save.error} />
            <DialogFooter>
              <DialogClose asChild><Button>{t('common:cancel')}</Button></DialogClose>
              <Button type="submit" variant="primary" disabled={long} busy={save.isPending} busyLabel={t('common:busy.saving')}>{t('brief.note.save')}</Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>
    </>
  )
}
