// S-LOG-1: what each source keeps of its lines (saved or only read, for how long, in how much space) and the limit every source shares.
// The mirror port has the same settings as a device that sends syslog.
import { useState, type FormEvent, type ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import { toast } from 'sonner'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogFooter } from '@/components/ui/dialog'
import { Field, Input, Label, Select } from '@/components/ui/input'
import { Switch } from '@/components/ui/switch'
import { InfoTip } from '@/components/common/InfoTip'
import { Notice } from '@/components/common/PageHeader'
import { fmtDate, fmtNumber, fmtWhen } from '@/lib/format'
import { useCan } from '@/lib/session'
import { useSetSourceStorage, useSetStorageLimit } from './api'
import { KEEP_HOURS } from './contract'
import { GB, deletesNow, gbInput, gbText, parseGB } from './storage'
import type { LogMirror, LogSource, SourcesResponse, SourceStorage } from './types'

type Row = Pick<LogSource | LogMirror, 'id' | 'name' | 'save_lines' | 'keep_hours' | 'max_bytes' | 'kept_bytes' | 'oldest_line_at'>
const MAX_GB = 100_000

/** "Not storing new log lines since 14:05: the disk is nearly full (1,204 lines dropped). Free disk space to resume." Shown while the box
 *  pauses storing because the disk is nearly full for reasons other than the logs; the details are behind the info icon. */
export function PausedNotice({ s }: { s: Partial<Pick<SourcesResponse, 'paused'>> }) {
  const { t } = useTranslation('logs')
  if (!s.paused) return null
  const p = s.paused
  return <Notice tone="warn" role="status" className="max-w-xl" data-testid="logs-paused" title={t('storage.paused', { time: fmtWhen(p.since), count: p.lines_dropped, n: fmtNumber(p.lines_dropped) })} info={t('storage.pausedInfo')} />
}

const useKeepText = () => {
  const { t } = useTranslation('logs')
  return (h: number) => (h === 24 ? t('storage.hours24') : t('storage.days', { n: h / 24 }))
}

/** "30 days, up to 5 GB" and its Change button over "2.8 GB since 16 Dec 2026"; "Not saved" for a source that is only read. */
export function KeptCell({ r, children }: { r: Row; children: ReactNode }) {
  const { t } = useTranslation('logs')
  const keep = useKeepText()
  const rule = !r.save_lines ? t('storage.off') : r.max_bytes === null ? keep(r.keep_hours) : t('storage.rule', { time: keep(r.keep_hours), size: gbText(r.max_bytes) })
  return (
    <span className="grid">
      <span className="flex items-center gap-1 whitespace-nowrap"><span className={r.save_lines ? undefined : 'text-muted'}>{rule}</span>{children}</span>
      {r.oldest_line_at ? <span className="text-caption text-muted">{t(r.kept_bytes >= GB / 20 ? 'storage.kept' : 'storage.keptSmall', { size: gbText(r.kept_bytes), date: fmtDate(r.oldest_line_at) })}</span> : null}
    </span>
  )
}

/** A size in GB; empty means what `empty` says. */
function SizeField({ id, label, hint, info, error, empty, value, onChange }: { id: string; label: string; hint: string; info?: string; error?: string; empty: string; value: string; onChange: (v: string) => void }) {
  return (
    <Field label={label} htmlFor={id} hint={hint} info={info} error={error}>
      <div className="relative max-w-48">
        <Input id={id} inputMode="decimal" autoComplete="off" value={value} placeholder={empty} className="pr-10" onChange={(e) => onChange(e.target.value)} />
        <span aria-hidden className="pointer-events-none absolute inset-y-0 right-3 flex items-center text-muted">GB</span>
      </div>
    </Field>
  )
}

export function SourceStorageDialog({ source, onClose }: { source: Row | null; onClose: () => void }) {
  return <Dialog open={!!source} onOpenChange={(o) => { if (!o) onClose() }}>{source ? <SourceForm key={source.id} r={source} onDone={onClose} /> : null}</Dialog>
}

function SourceForm({ r, onDone }: { r: Row; onDone: () => void }) {
  const { t } = useTranslation('logs')
  const keep = useKeepText()
  const set = useSetSourceStorage()
  const [save, setSave] = useState(r.save_lines)
  const [hours, setHours] = useState(r.keep_hours)
  const [size, setSize] = useState(gbInput(r.max_bytes))
  const [error, setError] = useState<string | undefined>()
  const span = r.id === 'span'
  // with saving off the time and size fields are hidden: the stored ones are kept, and what was typed there cannot block Save
  const limit = save ? parseGB(size, 0.1, MAX_GB) : r.max_bytes
  const keepHours = save ? hours : r.keep_hours
  const cut = save && limit !== undefined && deletesNow(r, { keep_hours: hours, max_bytes: limit })
  const submit = (e: FormEvent) => {
    e.preventDefault()
    if (limit === undefined) { setError(t('storage.sizeError')); return }
    set.mutate({ id: r.id, save_lines: save, keep_hours: keepHours, max_bytes: limit }, { onSuccess: () => { toast.success(t('storage.saved', { name: r.name })); onDone() } })
  }
  return (
    <DialogContent title={t('storage.title', { name: r.name })} description={t('storage.description')}>
      <form onSubmit={submit} noValidate className="grid gap-4">
        <div className="flex items-start justify-between gap-4">
          <div className="grid gap-0.5">
            <Label htmlFor="log-save">{t('storage.save')}</Label>
            <p id="log-save-hint" className="text-meta text-muted">{save ? t(span ? 'storage.onHintSpan' : 'storage.onHint') : t('storage.offHint')}</p>
          </div>
          <Switch id="log-save" checked={save} onCheckedChange={setSave} aria-describedby="log-save-hint" />
        </div>
        {save ? (
          <>
            <Field label={t('storage.keepFor')} htmlFor="log-keep">
              <Select id="log-keep" className="max-w-48" value={hours} onChange={(e) => setHours(Number(e.target.value) as SourceStorage['keep_hours'])}>
                {KEEP_HOURS.map((h) => <option key={h} value={h}>{keep(h)}</option>)}
              </Select>
            </Field>
            <SizeField id="log-max" label={t('storage.limit')} hint={t('storage.limitHint')} info={t('storage.limitInfo')} error={error} empty={t('storage.none')} value={size} onChange={(v) => { setSize(v); setError(undefined) }} />
          </>
        ) : r.oldest_line_at ? <p className="text-meta text-muted">{t('storage.staysHint')}</p> : null}
        {cut ? <Notice tone="warn" role="status" className="mb-0" title={t('storage.deleteWarning')} /> : null}
        <DialogFooter error={set}>
          <Button type="button" disabled={set.isPending} onClick={onDone}>{t('common:cancel')}</Button>
          <Button type="submit" variant={cut ? 'danger' : 'primary'} busy={set.isPending} busyLabel={t('common:busy.saving')}>{t(cut ? 'storage.submitDelete' : 'storage.submit')}</Button>
        </DialogFooter>
      </form>
    </DialogContent>
  )
}

/** The last line under the sources: "All sources together: up to 59 GB (automatic). 2.8 GB used, 82 GB free on the box.  Change" */
export function SharedLimit({ s }: { s: SourcesResponse }) {
  const { t } = useTranslation('logs')
  const isAdmin = useCan('admin')
  const [open, setOpen] = useState(false)
  if (s.shared_bytes == null) return null
  const size = gbText(s.shared_bytes)
  return (
    <div data-testid="logs-shared" className="mt-4 flex flex-wrap items-center gap-x-2 gap-y-1 border-t border-rule pt-3 text-sm">
      <span className="font-medium">{t(s.max_bytes == null || (s.auto_bytes != null && s.max_bytes >= s.auto_bytes) ? 'shared.auto' : 'shared.chosen', { size })}</span>
      <InfoTip topic={t('shared.title')}>{t('shared.info')}</InfoTip>
      <span className="text-muted">{t(s.disk_free_bytes == null ? 'shared.used' : 'shared.usedFree', { used: gbText(s.logs_used_bytes ?? 0), free: gbText(s.disk_free_bytes ?? 0) })}</span>
      <Button size="sm" variant="ghost" disabled={!isAdmin} title={isAdmin ? undefined : t('common:needRole', { role: t('common:role.admin') })} aria-label={t('shared.change')} onClick={() => setOpen(true)}>{t('shared.changeShort')}</Button>
      <Dialog open={open} onOpenChange={setOpen}>{open ? <SharedForm s={s} onDone={() => setOpen(false)} /> : null}</Dialog>
    </div>
  )
}

function SharedForm({ s, onDone }: { s: SourcesResponse; onDone: () => void }) {
  const { t } = useTranslation('logs')
  const set = useSetStorageLimit()
  const auto = s.auto_bytes ?? null
  const top = auto === null ? MAX_GB : Math.max(1, Math.floor(auto / GB))
  const [size, setSize] = useState(gbInput(s.max_bytes))
  const [error, setError] = useState<string | undefined>()
  const limit = parseGB(size, 1, top)
  const cut = !!limit && (s.logs_used_bytes ?? 0) > limit
  const submit = (e: FormEvent) => {
    e.preventDefault()
    if (limit === undefined) { setError(t('shared.error', { max: fmtNumber(top) })); return }
    set.mutate(limit, { onSuccess: () => { toast.success(t('shared.saved')); onDone() } })
  }
  return (
    <DialogContent title={t('shared.title')} description={t('shared.description')} info={t('shared.info')}>
      <form onSubmit={submit} noValidate className="grid gap-4">
        <SizeField id="log-shared" label={t('storage.limit')} hint={auto === null ? t('shared.hintNoDisk') : t('shared.hint', { size: gbText(auto) })} error={error} empty={t('shared.automatic')} value={size} onChange={(v) => { setSize(v); setError(undefined) }} />
        {cut ? <Notice tone="warn" role="status" className="mb-0" title={t('shared.deleteWarning')} /> : null}
        <DialogFooter error={set}>
          <Button type="button" disabled={set.isPending} onClick={onDone}>{t('common:cancel')}</Button>
          <Button type="submit" variant={cut ? 'danger' : 'primary'} busy={set.isPending} busyLabel={t('common:busy.saving')}>{t(cut ? 'storage.submitDelete' : 'storage.submit')}</Button>
        </DialogFooter>
      </form>
    </DialogContent>
  )
}
