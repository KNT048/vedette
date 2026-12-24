import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { toast } from 'sonner'
import { Collapse } from '@/components/ui/collapse'
import { SettingsGroup } from '@/components/common/SettingsLayout'
import { QueryState } from '@/components/common/States'
import { Chip } from '@/components/common/StatusChip'
import { Button } from '@/components/ui/button'
import { Dialog, DialogClose, DialogContent, DialogFooter, useChanged } from '@/components/ui/dialog'
import { Field, Textarea } from '@/components/ui/input'
import { useRemoveRule, useRules, useSaveRule } from '../harness-api'
import { ActionError } from '../parts'
import type { Rule } from '../types'
import { ConfirmDelete, JobPicker, jobNames, List, SubHead, Toggle } from './shared'
import { Switch } from '@/components/ui/switch'
import { Label } from '@/components/ui/input'
import { ExpandToggle, ListRow } from '@/components/common/ListParts'
import { errorText } from '@/lib/errorText'

/** Rules put into every AI call. Built-in rules are read-only; the customer's own rules can be added/edited/deleted/turned off. */
export default function RulesTab() {
  const { t } = useTranslation('ai')
  const rules = useRules()
  const save = useSaveRule()
  const remove = useRemoveRule()
  const [edit, setEdit] = useState<Rule | 'new' | null>(null)
  const [del, setDel] = useState<Rule | null>(null)
  const [builtinOpen, setBuiltinOpen] = useState(false)
  const add = <Button size="sm" onClick={() => setEdit('new')}>{t('harness.rules.add')}</Button>
  return (
    <SettingsGroup id="ai-rules" title={t('harness.tabs.rules')} description={t('harness.rules.groupLine')} info={<><p>{t('harness.rules.builtinInfo')}</p><p>{t('harness.rules.customInfo')}</p></>}>
      <QueryState query={rules}>
        {(r) => (
          <>
            <div className="grid gap-2">
              <SubHead count={r.custom.length} actions={add}>{t('harness.rules.customTitle')}</SubHead>
              {r.custom.length === 0 ? <p className="text-meta text-muted">{t('harness.rules.emptyBody')}</p> : (
                <List label={t('harness.rules.customTitle')}>
                  {r.custom.map((x) => (
                    <ListRow key={x.id} off={!x.enabled} title={x.text} meta={[`${t('harness.appliesTo', { jobs: jobNames(t, x.jobs) })}${x.enabled ? '' : ` · ${t('harness.off')}`}`]}
                      actions={<>
                        <Toggle saving={save} checked={x.enabled} label={t('harness.rules.enable', { text: x.text.slice(0, 40) })} onChange={(enabled) => save.mutate({ ...x, enabled }, { onError: (e) => toast.error(errorText(e)) })} />
                        <Button size="sm" variant="ghost" onClick={() => setEdit(x)} aria-label={t('harness.editNamed', { name: x.text.slice(0, 40) })}>{t('harness.edit')}</Button>
                        <Button size="sm" variant="ghost" onClick={() => setDel(x)} aria-label={t('harness.deleteNamed', { name: x.text.slice(0, 40) })}>{t('harness.delete')}</Button>
                      </>} />
                  ))}
                </List>
              )}
            </div>
            {/* read-only and always the same: folded, one click away */}
            <div>
              <ExpandToggle open={builtinOpen} onToggle={() => setBuiltinOpen((o) => !o)} controls="ai-rules-builtin">{t('harness.rules.builtinShow', { count: r.builtin.length })}</ExpandToggle>
              <Collapse id="ai-rules-builtin" open={builtinOpen} className="pt-2">
                <List label={t('harness.rules.builtinTitle')}>
                  {r.builtin.map((b) => <ListRow key={b.id} title={b.text} actions={<Chip tone="off">{t('harness.builtIn')}</Chip>} />)}
                </List>
              </Collapse>
            </div>
            {edit ? <RuleDialog rule={edit === 'new' ? null : edit} onClose={() => setEdit(null)} /> : null}
            {del ? <ConfirmDelete title={t('harness.rules.deleteTitle')} body={del.text} pending={remove.isPending} error={remove} onClose={() => setDel(null)} onConfirm={() => remove.mutate(del.id, { onSuccess: () => { setDel(null); toast.success(t('harness.rules.deleted')) } })} /> : null}
          </>
        )}
      </QueryState>
    </SettingsGroup>
  )
}

function RuleDialog({ rule, onClose }: { rule: Rule | null; onClose: () => void }) {
  const { t } = useTranslation('ai')
  const save = useSaveRule()
  const [text, setText] = useState(rule?.text ?? '')
  const [jobs, setJobs] = useState(rule?.jobs ?? [])
  const [enabled, setEnabled] = useState(rule?.enabled ?? true)
  const [err, setErr] = useState('')
  const changed = useChanged(...(rule ? [text, jobs, enabled] : [text]))
  function submit(e: React.FormEvent) {
    e.preventDefault()
    if (text.trim().length < 3) { setErr(t('harness.rules.errText')); return }
    save.mutate({ id: rule?.id, text: text.trim(), jobs, enabled }, { onSuccess: () => { toast.success(t('harness.rules.saved')); onClose() } })
  }
  return (
    <Dialog open onOpenChange={(o) => { if (!o) onClose() }}>
      <DialogContent dirty={changed} title={rule ? t('harness.rules.editTitle') : t('harness.rules.addTitle')} description={t('harness.rules.dialogBody')}>
        <form noValidate onSubmit={submit} className="grid gap-4" aria-label={rule ? t('harness.rules.editTitle') : t('harness.rules.addTitle')}>
          <Field label={t('harness.rules.text')} htmlFor="rule-text" hint={t('harness.rules.textHint')} error={err || undefined}>
            <Textarea id="rule-text" value={text} maxLength={300} onChange={(e) => { setText(e.target.value); setErr('') }} aria-invalid={err ? true : undefined} aria-describedby={err ? 'rule-text-error' : 'rule-text-hint'} />
          </Field>
          <JobPicker value={jobs} onChange={setJobs} idPrefix="rule-job" legend={t('harness.rules.jobs')} />
          <div className="flex items-center gap-3"><Switch id="rule-enabled" checked={enabled} onCheckedChange={setEnabled} /><Label htmlFor="rule-enabled" className="font-normal">{t('harness.enabled')}</Label></div>
          <ActionError error={save.error} />
          <DialogFooter>
            <DialogClose asChild><Button type="button">{t('common:cancel')}</Button></DialogClose>
            <Button type="submit" variant="primary" busy={save.isPending} busyLabel={t('common:busy.saving')}>{t('common:save')}</Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}
