import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { toast } from 'sonner'
import { SettingsGroup } from '@/components/common/SettingsLayout'
import { QueryState } from '@/components/common/States'
import { Chip } from '@/components/common/StatusChip'
import { Button } from '@/components/ui/button'
import { Dialog, DialogClose, DialogContent, DialogFooter } from '@/components/ui/dialog'
import { Field, Label, Textarea } from '@/components/ui/input'
import { Switch } from '@/components/ui/switch'
import { ListRow } from '@/components/common/ListParts'
import { fmtDate, fmtRelative } from '@/lib/format'
import { useAddMemory, useAnswerSuggestion, useMemory, useMemorySettings, usePatchMemory, useRemoveMemory } from '../harness-api'
import { ActionError } from '../parts'
import type { MemoryEntry } from '../types'
import { ConfirmDelete, List, SubHead, Toggle } from './shared'
import { errorText } from '@/lib/errorText'

/** What the AI remembers about this infrastructure. View, edit, turn off, delete; the AI only proposes, a person approves. */
export default function MemoryTab() {
  const { t } = useTranslation('ai')
  const mem = useMemory()
  const settings = useMemorySettings()
  const answer = useAnswerSuggestion()
  const patch = usePatchMemory()
  const remove = useRemoveMemory()
  const [edit, setEdit] = useState<MemoryEntry | 'new' | null>(null)
  const [del, setDel] = useState<MemoryEntry | null>(null)
  const fail = (e: unknown) => toast.error(errorText(e))
  const add = <Button size="sm" onClick={() => setEdit('new')}>{t('harness.memory.add')}</Button>
  return (
    <SettingsGroup id="ai-memory" title={t('harness.tabs.memory')} description={t('harness.memory.body')} info={t('harness.memory.bodyInfo')}>
      <QueryState query={mem}>
        {(m) => (
          <>
            <div className="flex items-start gap-3">
              <Switch id="mem-suggest" checked={m.suggest_enabled} onCheckedChange={(v) => settings.mutate(v, { onError: fail })} pending={settings.isPending} failed={settings.isError} className="mt-0.5" />
              <div className="grid gap-0.5"><Label htmlFor="mem-suggest">{t('harness.memory.suggestSwitch')}</Label><p className="text-meta text-muted">{t('harness.memory.suggestHint')}</p></div>
            </div>
            {m.suggestions.length > 0 ? (
              <div className="grid gap-2">
                <SubHead>{t('harness.memory.queueTitle', { n: m.suggestions.length })}</SubHead>
                <List label={t('harness.memory.queueTitle', { n: m.suggestions.length })}>
                  {m.suggestions.map((s) => (
                    <ListRow key={s.id} title={s.text} meta={[t('harness.memory.noticed', { evidence: s.evidence, when: fmtRelative(s.created_at) })]} actions={<>
                      <Button size="sm" variant="primary" disabled={answer.isPending} busy={answer.isPending && answer.variables?.id === s.id && answer.variables.accept} busyLabel={t('common:busy.saving')} onClick={() => answer.mutate({ id: s.id, accept: true }, { onSuccess: () => toast.success(t('harness.memory.accepted')), onError: fail })} aria-label={t('harness.memory.acceptNamed', { text: s.text.slice(0, 40) })}>{t('harness.memory.accept')}</Button>
                      <Button size="sm" disabled={answer.isPending} busy={answer.isPending && answer.variables?.id === s.id && !answer.variables.accept} busyLabel={t('common:busy.rejecting')} onClick={() => answer.mutate({ id: s.id, accept: false }, { onError: fail })} aria-label={t('harness.memory.rejectNamed', { text: s.text.slice(0, 40) })}>{t('harness.memory.reject')}</Button>
                    </>} />
                  ))}
                </List>
              </div>
            ) : null}
            <div className="grid gap-2">
              <SubHead count={m.items.length} actions={add}>{t('harness.memory.title')}</SubHead>
              {m.items.length === 0 ? <p className="text-meta text-muted">{t('harness.memory.emptyBody')}</p> : (
                <List label={t('harness.memory.title')}>
                  {m.items.map((x) => (
                    <ListRow key={x.id} off={!x.enabled} title={x.text} badges={<Chip tone={x.source === 'ai' ? 'accent' : 'off'}>{t(`harness.memory.source.${x.source}`)}</Chip>}
                      meta={[<>
                        <span>{t('harness.memory.created', { date: fmtDate(x.created_at) })}</span>
                        <span>{x.last_used_at ? t('harness.memory.used', { when: fmtRelative(x.last_used_at) }) : t('harness.memory.neverUsed')}</span>
                        {!x.enabled ? <span>{t('harness.off')}</span> : null}
                      </>]}
                      actions={<>
                        <Toggle saving={patch} checked={x.enabled} label={t('harness.memory.enable', { text: x.text.slice(0, 40) })} onChange={(enabled) => patch.mutate({ id: x.id, enabled }, { onError: fail })} />
                        <Button size="sm" variant="ghost" onClick={() => setEdit(x)} aria-label={t('harness.editNamed', { name: x.text.slice(0, 40) })}>{t('harness.edit')}</Button>
                        <Button size="sm" variant="ghost" onClick={() => setDel(x)} aria-label={t('harness.deleteNamed', { name: x.text.slice(0, 40) })}>{t('harness.delete')}</Button>
                      </>} />
                  ))}
                </List>
              )}
            </div>
            {edit ? <MemoryDialog entry={edit === 'new' ? null : edit} onClose={() => setEdit(null)} /> : null}
            {del ? <ConfirmDelete title={t('harness.memory.deleteTitle')} body={del.text} pending={remove.isPending} error={remove} onClose={() => setDel(null)} onConfirm={() => remove.mutate(del.id, { onSuccess: () => { setDel(null); toast.success(t('harness.memory.deleted')) } })} /> : null}
          </>
        )}
      </QueryState>
    </SettingsGroup>
  )
}

function MemoryDialog({ entry, onClose }: { entry: MemoryEntry | null; onClose: () => void }) {
  const { t } = useTranslation('ai')
  const add = useAddMemory()
  const patch = usePatchMemory()
  const [text, setText] = useState(entry?.text ?? '')
  const [err, setErr] = useState('')
  const q = entry ? patch : add
  function submit(e: React.FormEvent) {
    e.preventDefault()
    if (text.trim().length < 3) { setErr(t('harness.memory.errText')); return }
    const done = { onSuccess: () => { toast.success(t('harness.memory.saved')); onClose() } }
    if (entry) patch.mutate({ id: entry.id, text: text.trim() }, done); else add.mutate({ text: text.trim() }, done)
  }
  return (
    <Dialog open onOpenChange={(o) => { if (!o) onClose() }}>
      <DialogContent dirty={text !== (entry?.text ?? '')} title={entry ? t('harness.memory.editTitle') : t('harness.memory.addTitle')} description={t('harness.memory.dialogBody')}>
        <form noValidate onSubmit={submit} className="grid gap-4" aria-label={entry ? t('harness.memory.editTitle') : t('harness.memory.addTitle')}>
          <Field label={t('harness.memory.text')} htmlFor="mem-text" hint={t('harness.memory.textHint')} error={err || undefined}>
            <Textarea id="mem-text" value={text} maxLength={300} onChange={(e) => { setText(e.target.value); setErr('') }} aria-invalid={err ? true : undefined} aria-describedby={err ? 'mem-text-error' : 'mem-text-hint'} />
          </Field>
          <ActionError error={q.error} />
          <DialogFooter>
            <DialogClose asChild><Button type="button">{t('common:cancel')}</Button></DialogClose>
            <Button type="submit" variant="primary" busy={q.isPending} busyLabel={t('common:busy.saving')}>{t('common:save')}</Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}
