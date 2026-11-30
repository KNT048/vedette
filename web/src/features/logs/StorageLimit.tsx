// S-LOG-1: how much disk space the kept logs may take (every sender together), and what really limits the days kept. The numbers come from
// GET /logs/sources: the storage limit, the space the logs use, the oldest line kept, the last time lines were deleted for space, the
// disk's free space and its floor (what the logs always leave free, whatever the limit).
import { useState, type FormEvent } from 'react'
import { useTranslation } from 'react-i18next'
import { toast } from 'sonner'
import { Button } from '@/components/ui/button'
import { RadioGroup, RadioItem } from '@/components/ui/checkbox'
import { Dialog, DialogContent, DialogFooter } from '@/components/ui/dialog'
import { Input, Label } from '@/components/ui/input'
import { Notice } from '@/components/common/PageHeader'
import { InfoLine } from '@/components/common/InfoLine'
import { fmtDate, fmtNumber, fmtWhen } from '@/lib/format'
import { useCan } from '@/lib/session'
import { useSetStorageLimit } from './api'
import { GB, PRESETS, estimate, gbText, keptNow, toDelete, type Storage } from './storage'

/** "Keeping 13 days of logs, since 17 Nov 2026 (limited by the storage limit)." */
export function KeptLine({ s }: { s: Storage }) {
  const { t } = useTranslation('logs')
  const k = keptNow(s)
  if (k.kind === 'none') return <p className="mt-3 text-sm">{t('storage.keptNone')}</p>
  const n = Math.floor(k.days)
  const kept = n < 1 ? t('storage.keptUnderADay', { date: fmtDate(k.since) }) : t('storage.kept', { count: n, date: fmtDate(k.since) })
  const why = k.why === 'started' ? t('storage.why.started', { count: Math.max(1, n) }) : t(`storage.why.${k.why}`)
  return (
    <InfoLine className="mt-3 text-sm" topic={t('storage.keptTopic')} info={t('storage.keptInfo')}>
      <span data-testid="logs-kept">{t('storage.keptLine', { kept, why })}</span>
    </InfoLine>
  )
}

/** "Not storing new log lines since 14:05: the disk is nearly full (1,204 lines dropped). Free disk space to resume." Shown while the box
 *  pauses storing because the disk is nearly full for reasons other than the logs; the details are behind the info icon. */
export function PausedNotice({ s }: { s: Storage }) {
  const { t } = useTranslation('logs')
  if (!s.paused) return null
  const p = s.paused
  return <Notice tone="warn" role="status" className="max-w-xl" data-testid="logs-paused" title={t('storage.paused', { time: fmtWhen(p.since), count: p.lines_dropped, n: fmtNumber(p.lines_dropped) })} info={t('storage.pausedInfo')} />
}

/** The row "Storage limit  4 GB  Change"; Change opens the dialog (an admin's). */
export function StorageLimitRow({ s }: { s: Storage }) {
  const { t } = useTranslation('logs')
  const isAdmin = useCan('admin')
  const [open, setOpen] = useState(false)
  const max = s.max_bytes ?? null
  return (
    <>
      <dt className="text-muted">{t('storage.label')}</dt>
      <dd className="flex items-center justify-end gap-2">
        <span>{max === null ? t('storage.none') : gbText(max)}</span>
        <Button size="sm" variant="ghost" disabled={!isAdmin} title={isAdmin ? undefined : t('common:needRole', { role: t('common:role.admin') })}
          aria-label={t('storage.change')} onClick={() => setOpen(true)}>{t('storage.changeShort')}</Button>
      </dd>
      <Dialog open={open} onOpenChange={setOpen}>
        {open ? <StorageLimitDialog s={s} onDone={() => setOpen(false)} /> : null}
      </Dialog>
    </>
  )
}

type Choice = `${(typeof PRESETS)[number]}` | 'custom' | 'none'

function initialChoice(max: number | null): { choice: Choice; custom: string } {
  if (max === null) return { choice: 'none', custom: '' }
  const preset = PRESETS.find((p) => p * GB === max)
  return preset ? { choice: `${preset}`, custom: '' } : { choice: 'custom', custom: String(Math.round((max / GB) * 1000) / 1000) }
}

function StorageLimitDialog({ s, onDone }: { s: Storage; onDone: () => void }) {
  const { t } = useTranslation('logs')
  const set = useSetStorageLimit()
  const start = initialChoice(s.max_bytes ?? null)
  const [choice, setChoice] = useState<Choice>(start.choice)
  const [custom, setCustom] = useState(start.custom)
  const [error, setError] = useState<string | undefined>()
  const customGB = Number(custom)
  const customOk = custom.trim() !== '' && Number.isInteger(customGB) && customGB >= 1 && customGB <= 100_000
  const bytes = (c: Choice): number | null | undefined => (c === 'none' ? null : c === 'custom' ? (customOk ? customGB * GB : undefined) : Number(c) * GB)
  const chosen = bytes(choice)
  const cut = chosen === undefined ? 0 : toDelete(s, chosen)
  const days = (c: Choice) => {
    const b = bytes(c)
    if (b === undefined) return null
    const e = estimate(s, b)
    if (!e) return null
    if (e.full) return t('storage.estimateFull', { count: s.retention_days })
    const n = Math.floor(e.days)
    const text = n < 1 ? t('storage.estimateUnderADay') : t('storage.estimate', { count: n })
    return e.disk ? t('storage.estimateDisk', { text }) : text
  }
  const submit = (e: FormEvent) => {
    e.preventDefault()
    if (chosen === undefined) {
      setError(t('storage.customError'))
      return
    }
    set.mutate(chosen, { onSuccess: () => { toast.success(t('storage.saved')); onDone() } })
  }
  const options: { value: Choice; label: string }[] = [...PRESETS.map((p) => ({ value: `${p}` as Choice, label: `${p} GB` })), { value: 'custom', label: t('storage.custom') }, { value: 'none', label: t('storage.none') }]
  const free = s.disk_free_bytes ?? null
  return (
    <DialogContent title={t('storage.title')} description={free === null ? t('storage.descriptionNoDisk') : t('storage.description', { free: gbText(free) })} info={t('storage.info')}>
      <form onSubmit={submit} noValidate className="grid gap-4">
        <RadioGroup value={choice} onValueChange={(v) => { setChoice(v as Choice); setError(undefined) }} aria-label={t('storage.label')}>
          {options.map((o) => {
            const id = `logs-limit-${o.value}`
            const est = days(o.value)
            return (
              <div key={o.value} className="flex items-start gap-3">
                <RadioItem id={id} value={o.value} className="mt-1" />
                <div className="grid min-w-0 flex-1 gap-0.5">
                  <Label htmlFor={id}>{o.label}</Label>
                  {o.value === 'none' ? (
                    <p className="text-meta text-muted">{s.disk_floor_bytes == null ? t('storage.noneHintNoDisk') : t('storage.noneHint', { floor: gbText(s.disk_floor_bytes) })}</p>
                  ) : est ? <p className="text-meta text-muted">{est}</p> : null}
                  {o.value === 'custom' && choice === 'custom' ? (
                    <div className="mt-1 grid max-w-48 gap-1">
                      <div className="relative">
                        <Input id="logs-limit-gb" type="number" inputMode="numeric" min={1} max={100_000} step={1} value={custom} aria-label={t('storage.customLabel')}
                          aria-invalid={error ? true : undefined} aria-describedby={error ? 'logs-limit-gb-error' : undefined} className="pr-10"
                          onChange={(ev) => { setCustom(ev.target.value); setError(undefined) }} />
                        <span aria-hidden className="pointer-events-none absolute inset-y-0 right-3 flex items-center text-muted">GB</span>
                      </div>
                      {error ? <p id="logs-limit-gb-error" className="text-meta text-danger">{error}</p> : null}
                    </div>
                  ) : null}
                </div>
              </div>
            )
          })}
        </RadioGroup>
        {cut > 0 ? <Notice tone="warn" role="status" className="mb-0" title={t('storage.deleteWarning', { size: gbText(cut) })} /> : null}
        <DialogFooter error={set}>
          <Button type="button" disabled={set.isPending} onClick={onDone}>{t('common:cancel')}</Button>
          <Button type="submit" variant={cut > 0 ? 'danger' : 'primary'} busy={set.isPending} busyLabel={t('common:busy.saving')}>{cut > 0 ? t('storage.saveDelete') : t('storage.save')}</Button>
        </DialogFooter>
      </form>
    </DialogContent>
  )
}
