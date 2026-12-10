// The device's identity in the side rail, as a person corrects it (INV-41, INV-47): each value with where it comes from, a line when
// a person's value and what a source reads disagree, and one Edit dialog per field the API lets a person set (the OS and the type):
// pick a value a source read, or type or choose another, or go back to what Vedette detects where the API can. The result of the save
// shows under the field (identityOutcome.ts): what the match that followed closed and opened, never a sentence written in advance.
import { useId, useState, type FormEvent, type ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import { useMutation } from '@tanstack/react-query'
import { Pencil } from 'lucide-react'
import { toast } from 'sonner'
import { SourceBadge } from '@/components/common/SourceBadge'
import { TextLink } from '@/components/common/TextLink'
import { Button } from '@/components/ui/button'
import { RadioGroup, RadioItem } from '@/components/ui/checkbox'
import { Dialog, DialogContent, DialogFooter } from '@/components/ui/dialog'
import { Field, Input, Select } from '@/components/ui/input'
import { api } from '@/lib/api'
import { fmtDate, fmtRelative } from '@/lib/format'
import { kindLabel, TYPES_BY_CATEGORY } from '@/lib/deviceTypes'
import type { AssetKind } from '@/lib/types'
import type { DeviceDetail, Observation } from './types'
import { osMoved, type IdentityOutcome } from './identityOutcome'
import { errorText } from '@/lib/errorText'

type Observed = NonNullable<DeviceDetail['asset']['os']>
type OsCorrection = NonNullable<DeviceDetail['asset']['os_correction']>

/** Maker, model or OS as Vedette uses it everywhere (title, list, Software, matching: one ranking), with where it came from and how
 *  sure: a network scan's OS fingerprint reads as a guess, an OS the device announces over LLDP says so. */
export function Identity({ v }: { v: Observed | null }) {
  const { t } = useTranslation('inventory')
  if (!v) return <span className="text-muted">{t('detail.notKnown')}</span>
  return (
    <span className="inline-flex flex-wrap items-center gap-x-2 gap-y-1">
      <span className="[overflow-wrap:anywhere]">{v.value}</span>
      <SourceBadge source={v.source} confidence={v.confidence} basis={v.basis} />
    </span>
  )
}

/** How the sources state a value, as the end of "You set X; …": the device over SNMP, its agent, its own LLDP frame, a scan's guess. */
function statedBy(t: (k: string, o?: Record<string, unknown>) => string, o: Observed): string {
  const key = o.basis ?? o.source
  return t(`identity.states.${key}`, { value: o.value, defaultValue: t('identity.states.other', { value: o.value }) })
}

/** The Edit button of a row: operators and admins only (a viewer has nothing to do with it, so it is not shown). */
export function EditButton({ label, onClick }: { label: string; onClick: () => void }) {
  const { t } = useTranslation('inventory')
  return <Button size="sm" variant="ghost" className="-my-1 h-7 px-2" aria-label={label} onClick={onClick}><Pencil />{t('identity.edit')}</Button>
}

/** The result of the last change of the block, under the field it concerns: what was saved, then what the match did. */
export function OutcomeLine({ out, field, device }: { out: IdentityOutcome; field: string; device: string }) {
  const { t } = useTranslation('inventory')
  const r = out.result
  if (!r || r.field !== field) return null
  let tail = ''
  let changed = false
  if (r.state === 'checking') tail = t('identity.result.checking', { device })
  else if (r.state === 'late') tail = t('identity.result.late', { device })
  else if (r.state === 'done' && r.change) {
    const { closed, opened } = r.change
    changed = closed + opened > 0
    tail = !changed ? t('identity.result.none')
      : `${[closed ? t('identity.result.closed', { count: closed }) : '', opened ? t(closed ? 'identity.result.openedToo' : 'identity.result.opened', { count: opened }) : ''].filter(Boolean).join(', ')}.`
  }
  return (
    <p role="status" data-testid={`result-${field}`} className="mt-1 text-meta [overflow-wrap:anywhere]">
      <span className={r.state === 'checking' || r.state === 'late' ? 'text-muted' : undefined}>{[r.lead, tail].filter(Boolean).join(' ')}</span>
      {changed ? <> <TextLink to="?tab=findings">{t('identity.result.see')}</TextLink></> : null}
    </p>
  )
}

/** "SNMP · seen 2 hours ago": where a value comes from and when it was read, in words (a scan's OS fingerprint reads as a guess). */
function seenText(t: (k: string, o?: Record<string, unknown>) => string, o: { source: string; basis?: Observation['basis']; seen_at: string }): string {
  const from = o.basis ? t(`common:basis.${o.basis}`) : t(`common:source.${o.source}`, { defaultValue: o.source })
  return `${from} · ${t('identity.seen', { when: fmtRelative(o.seen_at) })}`
}

/** One radio of an Edit dialog: the value as its name, where it comes from and when as its description. */
function Choice({ id, value, label, sub }: { id: string; value: string; label: ReactNode; sub: string | null }) {
  return (
    <div className="flex items-start gap-2.5">
      <RadioItem id={id} value={value} className="mt-0.5" aria-describedby={sub ? `${id}-sub` : undefined} />
      <div className="grid min-w-0 gap-0.5">
        <label htmlFor={id} className="cursor-pointer text-sm [overflow-wrap:anywhere]">{label}</label>
        {sub ? <span id={`${id}-sub`} className="text-caption text-muted [overflow-wrap:anywhere]">{sub}</span> : null}
      </div>
    </div>
  )
}

const same = (a: string, b: string) => a.trim().toLowerCase() === b.trim().toLowerCase()

/** The distinct values the sources read of a field (a person's own entries left out), the newest reading of each, newest first. */
function readingsOf(list: Observation[], field: Observation['field']): Observation[] {
  const out: Observation[] = []
  const sorted = list.filter((o) => o.field === field && o.source !== 'manual' && o.source !== 'declared' && !o.contradicts_type)
    .sort((a, b) => Date.parse(b.seen_at) - Date.parse(a.seen_at))
  for (const o of sorted) if (!out.some((x) => same(x.value, o.value))) out.push(o)
  return out
}

/** The OS row: the OS in use and where it comes from (a person's, with the day it was set), and when a source reads another one,
 *  the two side by side with a way back to what the device states. */
export function OsValue({ d, out, can }: { d: DeviceDetail; out: IdentityOutcome; can: boolean }) {
  const { t } = useTranslation('inventory')
  const c = d.asset.os_correction
  const path = `/inventory/devices/${encodeURIComponent(d.asset.id)}`
  const back = useMutation({
    mutationFn: (detected: string) => out.run({ field: 'os', lead: t('detectedNotice.used', { field: t('detectedNotice.field.os'), value: detected }), write: () => api.patch(path, { os: '' }), rematch: true }),
    onError: (e) => toast.error(errorText(e)),
  })
  return (
    <>
      {c ? (
        <span className="inline-flex flex-wrap items-center gap-x-2 gap-y-1">
          <span className="[overflow-wrap:anywhere]" data-testid="device-os">{c.value}</span>
          <span className="text-caption text-muted">{t('identity.setByHand', { date: fmtDate(c.set_at) })}</span>
        </span>
      ) : <span data-testid="device-os"><Identity v={d.asset.os} /></span>}
      {c?.disagrees && c.detected ? (
        <div data-testid="os-conflict" className="mt-1 grid gap-1.5">
          <p className="text-meta text-warn [overflow-wrap:anywhere]">{t('identity.conflict', { mine: c.value, theirs: statedBy(t, c.detected) })}</p>
          {can ? (
            <span>
              <Button size="sm" busy={back.isPending} busyLabel={t('common:busy.saving')} onClick={() => back.mutate(c.detected!.value)}>{t('detectedNotice.use')}</Button>
            </span>
          ) : null}
        </div>
      ) : null}
    </>
  )
}

type OsChoice = 'detected' | 'mine' | 'other' | `read:${number}`

/** Edit the OS: what Vedette detects (the person's value goes, the sources decide again), one of the values a source read, or
 *  another one typed. The value a person sets is used on every page and to match vulnerabilities until they go back. */
export function OsDialog({ d, out, open, onOpenChange }: { d: DeviceDetail; out: IdentityOutcome; open: boolean; onOpenChange: (v: boolean) => void }) {
  return <Dialog open={open} onOpenChange={onOpenChange}>{open ? <OsForm d={d} out={out} onClose={() => onOpenChange(false)} /> : null}</Dialog>
}

const badOs = (v: string) => v.length > 200 || /[<>\p{Cc}\p{Cf}]/u.test(v)

function OsForm({ d, out, onClose }: { d: DeviceDetail; out: IdentityOutcome; onClose: () => void }) {
  const { t } = useTranslation('inventory')
  const id = useId()
  const c: OsCorrection | undefined = d.asset.os_correction
  const detected = c ? c.detected : d.asset.os
  const reads = readingsOf(d.observations, 'os').filter((o) => !detected || !same(o.value, detected.value))
  const mineAt = c ? reads.findIndex((o) => same(o.value, c.value)) : -1
  const [choice, setChoice] = useState<OsChoice>(!c ? 'detected' : mineAt >= 0 ? `read:${mineAt}` : 'mine')
  const [text, setText] = useState('')
  const [tried, setTried] = useState(false)
  const path = `/inventory/devices/${encodeURIComponent(d.asset.id)}`
  const save = useMutation({
    mutationFn: (os: string) => out.run({ field: 'os', lead: t('identity.saved'), write: () => api.patch(path, { os }), rematch: true }),
    onSuccess: onClose,
  })
  const typed = text.trim()
  const textError = choice !== 'other' ? '' : !typed ? (tried ? t('identity.os.otherEmpty') : '') : badOs(typed) ? t('identity.os.otherBad') : ''
  /** What PATCH sends for the choice: "" goes back to what Vedette detects; null changes nothing. */
  const value = (): string | null => {
    if (choice === 'detected') return c ? '' : null
    if (choice === 'mine') return null
    const v = choice === 'other' ? typed : reads[Number(choice.slice(5))]!.value
    return c && c.value === v ? null : v
  }
  function submit(e: FormEvent) {
    e.preventDefault()
    setTried(true)
    if (save.isPending) return
    if (choice === 'other' && (!typed || badOs(typed))) { document.getElementById(`${id}-typed`)?.focus(); return }
    const v = value()
    if (v === null) { onClose(); return }
    save.mutate(v)
  }
  const option = (key: OsChoice, label: ReactNode, sub: string | null) => <Choice key={key} id={`${id}-${key.replace(':', '-')}`} value={key} label={label} sub={sub} />
  return (
    <DialogContent title={t('identity.os.title')} description={t('identity.os.description')}>
      <form onSubmit={submit} noValidate className="grid gap-4">
        <div className="grid gap-2">
          <p id={`${id}-legend`} className="text-sm font-medium">{t('identity.os.legend')}</p>
          <RadioGroup value={choice} aria-labelledby={`${id}-legend`} onValueChange={(v) => setChoice(v as OsChoice)} className="gap-2.5">
            {option('detected', t('identity.os.detected'), detected ? `${detected.value} · ${seenText(t, detected)}` : t('identity.os.detectedNone'))}
            {reads.map((o, i) => option(`read:${i}`, o.value, seenText(t, o)))}
            {c && mineAt < 0 ? option('mine', c.value, t('identity.setByHand', { date: fmtDate(c.set_at) })) : null}
            {option('other', t('identity.os.other'), null)}
          </RadioGroup>
        </div>
        {choice === 'other' ? (
          <Field label={t('identity.os.otherLabel')} htmlFor={`${id}-typed`} hint={t('identity.os.otherHint')} error={textError || undefined}>
            <Input id={`${id}-typed`} autoFocus value={text} maxLength={200} onChange={(e) => setText(e.target.value)} />
          </Field>
        ) : null}
        {choice !== 'detected' ? <p className="text-meta text-warn">{t('identity.os.everywhere')}</p> : null}
        <DialogFooter error={save}>
          <Button type="button" onClick={onClose}>{t('common:cancel')}</Button>
          <Button type="submit" variant="primary" busy={save.isPending} busyLabel={t('common:busy.saving')}>{t('identity.save')}</Button>
        </DialogFooter>
      </form>
    </DialogContent>
  )
}

type KindChoice = 'detected' | 'other' | `read:${number}`

/** Edit the type: a type a source read, or another from the list; "What Vedette detects" only where the API can drop the person's type
 *  (a trusted source reads another one, INV-47). Otherwise a type a person picks stays until they pick another, and the dialog says so. */
export function KindDialog({ d, out, open, onOpenChange }: { d: DeviceDetail; out: IdentityOutcome; open: boolean; onOpenChange: (v: boolean) => void }) {
  return <Dialog open={open} onOpenChange={onOpenChange}>{open ? <KindForm d={d} out={out} onClose={() => onOpenChange(false)} /> : null}</Dialog>
}

function KindForm({ d, out, onClose }: { d: DeviceDetail; out: IdentityOutcome; onClose: () => void }) {
  const { t } = useTranslation('inventory')
  const id = useId()
  const a = d.asset
  const diff = d.detected_differs.find((x) => x.field === 'kind')
  const reads = readingsOf(d.observations, 'kind').filter((o) => o.value !== 'unknown' && (!diff || o.value !== diff.detected))
  const fromSource = a.kind_source !== 'manual' ? reads.findIndex((o) => o.value === a.kind) : -1
  const [choice, setChoice] = useState<KindChoice>(fromSource >= 0 ? `read:${fromSource}` : 'other')
  const [kind, setKind] = useState<AssetKind>(a.kind)
  const path = `/inventory/devices/${encodeURIComponent(a.id)}`
  const save = useMutation({
    mutationFn: (c: { use: true; detected: string } | { kind: AssetKind }) => 'use' in c
      ? out.run({ field: 'kind', lead: t('detail.kindSaved', { kind: kindLabel(c.detected) }), write: () => api.post(`${path}/differs/kind/use`, { detected: c.detected }), rematch: osMoved(d) })
      : out.run({ field: 'kind', lead: t('detail.kindSaved', { kind: kindLabel(c.kind) }), write: () => api.patch(path, { kind: c.kind }), rematch: osMoved(d) }),
    onSuccess: onClose,
  })
  function submit(e: FormEvent) {
    e.preventDefault()
    if (save.isPending) return
    if (choice === 'detected' && diff) { save.mutate({ use: true, detected: diff.detected }); return }
    const next = choice === 'other' ? kind : reads[Number(choice.slice(5))]!.value as AssetKind
    // the same type again from a source still records it as the person's (it vouches for it); the person's own type again changes nothing
    if (next === a.kind && a.kind_source === 'manual') { onClose(); return }
    save.mutate({ kind: next })
  }
  const option = (key: KindChoice, label: ReactNode, sub: string | null) => <Choice key={key} id={`${id}-${key.replace(':', '-')}`} value={key} label={label} sub={sub} />
  return (
    <DialogContent title={t('identity.kind.title')} description={t('identity.kind.description')}>
      <form onSubmit={submit} noValidate className="grid gap-4">
        <div className="grid gap-2">
          <p id={`${id}-legend`} className="text-sm font-medium">{t('identity.kind.legend')}</p>
          <RadioGroup value={choice} aria-labelledby={`${id}-legend`} onValueChange={(v) => setChoice(v as KindChoice)} className="gap-2.5">
            {diff ? option('detected', t('identity.kind.detected'), `${kindLabel(diff.detected)} · ${seenText(t, diff)}`) : null}
            {reads.map((o, i) => option(`read:${i}`, kindLabel(o.value), seenText(t, o)))}
            {option('other', t('identity.kind.other'), null)}
          </RadioGroup>
        </div>
        {choice === 'other' ? (
          <Field label={t('identity.kind.otherLabel')} htmlFor={`${id}-type`}>
            <Select id={`${id}-type`} className="w-full" value={kind} onChange={(e) => setKind(e.target.value as AssetKind)}>
              {TYPES_BY_CATEGORY.map(({ category, types }) => {
                const listed = types.filter((ty) => d.kinds.includes(ty.id))
                return listed.length ? <optgroup key={category.id} label={category.label}>{listed.map((ty) => <option key={ty.id} value={ty.id}>{ty.label}</option>)}</optgroup> : null
              })}
            </Select>
          </Field>
        ) : null}
        {!diff && choice !== 'detected' ? <p className="text-meta text-muted">{t('identity.kind.stays')}</p> : null}
        <DialogFooter error={save}>
          <Button type="button" onClick={onClose}>{t('common:cancel')}</Button>
          <Button type="submit" variant="primary" busy={save.isPending} busyLabel={t('common:busy.saving')}>{t('identity.save')}</Button>
        </DialogFooter>
      </form>
    </DialogContent>
  )
}
