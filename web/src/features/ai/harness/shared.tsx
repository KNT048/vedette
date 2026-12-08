import { useTranslation } from 'react-i18next'
import { Button } from '@/components/ui/button'
import { Checkbox, RadioGroup, RadioItem } from '@/components/ui/checkbox'
import { Dialog, DialogClose, DialogContent, DialogFooter, type DialogFailure } from '@/components/ui/dialog'
import { Label } from '@/components/ui/input'
import { Switch } from '@/components/ui/switch'
import { RowList } from '@/components/common/ListParts'
import { AiJob } from '../contract'
import type { AiJob as Job } from '../types'

export const ALL_JOBS = AiJob.options as Job[]

/** A management list (rules, memory, skills, knowledge, hooks): its rows are ListRows, in a bordered list of its own. */
export const List = ({ label, children }: { label: string; children: React.ReactNode }) => <RowList boxed label={label}>{children}</RowList>

/** A small heading over one list of a settings group ("Built in", "Yours"), with a quiet count. */
export function SubHead({ children, count, actions }: { children: React.ReactNode; count?: number; actions?: React.ReactNode }) {
  return (
    <div className="flex min-h-7 flex-wrap items-center justify-between gap-2">
      <h3 className="text-meta font-medium text-muted">{children}{count !== undefined ? <span className="ml-1.5 font-normal text-faint tabular-nums">{count}</span> : null}</h3>
      {actions ? <div className="flex items-center gap-2">{actions}</div> : null}
    </div>
  )
}

/** A row's switch that saves at once: `saving` is the mutation it runs (its pending and failed state drive the switch). */
export function Toggle({ checked, onChange, label, disabled, title, saving }: { checked: boolean; onChange: (v: boolean) => void; label: string; disabled?: boolean; title?: string; saving?: { isPending: boolean; isError: boolean } }) {
  return <Switch checked={checked} onCheckedChange={onChange} aria-label={label} disabled={disabled} title={title} pending={saving?.isPending} failed={saving?.isError} />
}

export function jobNames(t: (k: string) => string, jobs: Job[]) { return jobs.length ? jobs.map((j) => t(`jobs.${j}.name`)).join(', ') : t('harness.allJobs') }

/** "Every job" or pick individual jobs. An empty `value` = every job. */
export function JobPicker({ value, onChange, idPrefix, legend, allLabel }: { value: Job[]; onChange: (v: Job[]) => void; idPrefix: string; legend: string; allLabel?: string }) {
  const { t } = useTranslation('ai')
  const all = value.length === 0
  return (
    <fieldset className="grid gap-2">
      <legend className="mb-1 text-sm font-medium">{legend}</legend>
      <RadioGroup value={all ? 'all' : 'some'} onValueChange={(v) => onChange(v === 'all' ? [] : [ALL_JOBS[0]!])} aria-label={legend}>
        <div className="flex items-center gap-2"><RadioItem id={`${idPrefix}-all`} value="all" /><Label htmlFor={`${idPrefix}-all`} className="font-normal">{allLabel ?? t('harness.allJobs')}</Label></div>
        <div className="flex items-center gap-2"><RadioItem id={`${idPrefix}-some`} value="some" /><Label htmlFor={`${idPrefix}-some`} className="font-normal">{t('harness.chosenJobs')}</Label></div>
      </RadioGroup>
      {!all ? (
        <div className="grid gap-1.5 rounded-md border border-rule p-3 sm:grid-cols-2">
          {ALL_JOBS.map((j) => (
            <div key={j} className="flex items-center gap-2">
              <Checkbox id={`${idPrefix}-${j}`} checked={value.includes(j)} onCheckedChange={(c) => { const next = c === true ? [...value, j] : value.filter((x) => x !== j); onChange(next.length ? next : value) }} />
              <Label htmlFor={`${idPrefix}-${j}`} className="font-normal">{t(`jobs.${j}.name`)}</Label>
            </div>
          ))}
          <p className="text-meta text-muted sm:col-span-2">{t('harness.atLeastOne')}</p>
        </div>
      ) : null}
    </fieldset>
  )
}

/** `error`: the delete mutation; a refusal shows above the buttons, and one left from an earlier opening does not come back. */
export function ConfirmDelete({ title, body, onConfirm, onClose, pending, error }: { title: string; body: string; onConfirm: () => void; onClose: () => void; pending: boolean; error: DialogFailure }) {
  const { t } = useTranslation('ai')
  return (
    <Dialog open onOpenChange={(o) => { if (!o) onClose() }}>
      <DialogContent title={title} description={body}>
        <DialogFooter error={error}>
          <DialogClose asChild><Button>{t('common:cancel')}</Button></DialogClose>
          <Button variant="danger" busy={pending} busyLabel={t('common:busy.deleting')} onClick={onConfirm}>{t('harness.delete')}</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
