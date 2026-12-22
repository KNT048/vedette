// The device's identity in the side rail, as a person corrects it (INV-41, INV-47): each value with where it comes from, a line when
// a person's value and what a source reads disagree, and one Edit dialog per field the API lets a person set (the OS and the type):
// pick a value a source read, or type or choose another, or go back to what Vedette detects where the API can. A dialog stays open on
// what its save did (DialogFooter result, then Done); a one-click action on a field says it in the status line under the field
// (identityOutcome.ts): what the box answered the match in the request did, never a sentence written in advance.
import { useId, useState, type FormEvent, type ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import { useMutation } from '@tanstack/react-query'
import { Pencil } from 'lucide-react'
import { toast } from 'sonner'
import { SourceBadge, type SourceId } from '@/components/common/SourceBadge'
import { TextLink } from '@/components/common/TextLink'
import { Button } from '@/components/ui/button'
import { RadioGroup, RadioItem } from '@/components/ui/checkbox'
import { Dialog, DialogContent, DialogFooter, type DialogResult } from '@/components/ui/dialog'
import { Field, Input, Select } from '@/components/ui/input'
import { api } from '@/lib/api'
import { cn } from '@/lib/utils'
import { fmtDate, fmtRelative } from '@/lib/format'
import { kindLabel, TYPES_BY_CATEGORY } from '@/lib/deviceTypes'
import { errorText } from '@/lib/errorText'
import type { AssetKind } from '@/lib/types'
import type { DeviceDetail, Observation } from './types'
import { changedFindings, focusResult, useIdentityWords, type IdentityOutcome } from './identityOutcome'
import { follow, type WithOutcome } from '@/lib/outcomeFollow'
import { OS_FAMILIES, otherSystem, pickOf, RELEASE_RE, namesComputerOs, windowsProductName } from './osChoices'

type Observed = NonNullable<DeviceDetail['asset']['os']>
type OsCorrection = NonNullable<DeviceDetail['asset']['os_correction']>
type T = (k: string, o?: Record<string, unknown>) => string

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
function statedBy(t: T, o: Observed): string {
  const key = o.basis ?? o.source
  return t(`identity.states.${key}`, { value: o.value, defaultValue: t('identity.states.other', { value: o.value }) })
}

/** The Edit button of a row: operators and admins only (a viewer has nothing to do with it, so it is not shown). 36 px high, 40 on a
 *  phone (docs/UI.md §11). */
export function EditButton({ field, label, onClick }: { field: string; label: string; onClick: () => void }) {
  const { t } = useTranslation('inventory')
  return <Button id={`identity-edit-${field}`} size="sm" variant="ghost" className="px-2 sm:h-9 max-sm:min-h-10" aria-label={label} onClick={onClick}><Pencil />{t('identity.edit')}</Button>
}

/** The status line under a field: always there (so a reader announces its changes), empty until a change of this field says what
 *  came of it; empty too while the field's dialog is open, which says it itself. */
export function ResultLine({ out, field, hidden = false }: { out: IdentityOutcome; field: string; hidden?: boolean }) {
  const { t } = useTranslation('inventory')
  const words = useIdentityWords(out)
  const r = out.result && out.result.field === field && !hidden ? out.result : null
  const said = r ? words(r) : null
  return (
    <p role="status" id={`identity-result-${field}`} tabIndex={-1} data-testid={`result-${field}`} data-tone={said?.tone}
      className={r ? cn('mt-1 text-meta outline-none [overflow-wrap:anywhere]', said?.tone === 'warn' && 'text-warn') : 'sr-only'}>
      {r && said ? <>
        {said.text}
        {changedFindings(r) ? <> <TextLink to="?tab=findings">{t('identity.result.see')}</TextLink></> : null}
      </> : null}
    </p>
  )
}

/** "SNMP · seen 2 hours ago": where a value comes from and when it was read, in words (a scan's OS fingerprint reads as a guess). */
function seenText(t: T, o: { source: SourceId; basis?: Observation['basis']; seen_at: string }): string {
  const from = o.basis ? t(`common:basis.${o.basis}`) : t(`common:source.${o.source}`)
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

/** The OS row: the OS in use and where it comes from (a person's, with the day it was set), and when a source reads another one that
 *  the person has not kept theirs against, the two side by side with Use detected and Keep mine. */
export function OsValue({ d, out, can }: { d: DeviceDetail; out: IdentityOutcome; can: boolean }) {
  const { t } = useTranslation('inventory')
  const c = d.asset.os_correction
  const path = `/inventory/devices/${encodeURIComponent(d.asset.id)}`
  const fail = (e: unknown) => toast.error(errorText(e))
  const back = useMutation({
    mutationFn: (detected: string) => out.run({ field: 'os', lead: t('detectedNotice.used', { field: t('detectedNotice.field.os'), value: detected }), write: () => api.patch<WithOutcome>(path, { os: '' }).then(follow) }),
    onSuccess: () => focusResult('os'), onError: fail,
  })
  const keep = useMutation({
    mutationFn: (detected: string) => out.run({ field: 'os', lead: t('detectedNotice.kept'), write: () => api.post(`${path}/differs/os/keep`, { detected }) }),
    onSuccess: () => focusResult('os'), onError: fail,
  })
  const busy = back.isPending || keep.isPending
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
            <span className="flex flex-wrap gap-2">
              <Button size="sm" disabled={busy} busy={back.isPending} busyLabel={t('common:busy.saving')} onClick={() => back.mutate(c.detected!.value)}>{t('detectedNotice.use')}</Button>
              <Button size="sm" variant="ghost" disabled={busy} busy={keep.isPending} busyLabel={t('common:busy.saving')} onClick={() => keep.mutate(c.detected!.value)}>{t('detectedNotice.keep')}</Button>
            </span>
          ) : null}
        </div>
      ) : null}
    </>
  )
}

/** The result of this dialog's save, for its footer: what the box answered the save did. */
function useSaved(out: IdentityOutcome) {
  const { t } = useTranslation('inventory')
  const words = useIdentityWords(out)
  const [seq, setSeq] = useState<number | null>(null)
  const r = seq !== null && out.result?.seq === seq ? out.result : null
  const said = r ? words(r) : null
  const result: DialogResult | null = seq === null ? null : !r || !said ? { text: t('identity.saved'), tone: 'ok' } : {
    text: <>{said.text}{changedFindings(r) ? <> <TextLink to="?tab=findings">{t('identity.result.see')}</TextLink></> : null}</>,
    tone: said.tone,
  }
  return { saved: seq !== null, result, onSaved: setSeq }
}

type OsChoice = 'detected' | 'mine' | 'list' | 'other' | `read:${string}`

/** The release Select's option for a release the list does not hold (typed). */
const TYPED = '\u0000typed'

/** Edit the OS: what Vedette detects (the person's value goes, the sources decide again), one of the values a source read, a system
 *  picked from the list (family, then release), or, last, one not in the list typed. The value a person sets is used on every page
 *  and for every finding of the device until they go back; when the device itself states another system, the dialog says so before
 *  the save. */
/** `suggested`: Edit first on a suggestion (INV-65): the dialog opens on "another system" with the suggested text typed in. */
export function OsDialog({ d, out, open, onOpenChange, suggested }: { d: DeviceDetail; out: IdentityOutcome; open: boolean; onOpenChange: (v: boolean) => void; suggested?: string }) {
  return <Dialog open={open} onOpenChange={onOpenChange}>{open ? <OsForm d={d} out={out} suggested={suggested} onClose={() => onOpenChange(false)} /> : null}</Dialog>
}

const badOs = (v: string) => v.length > 200 || /[<>\p{Cc}\p{Cf}]/u.test(v)

/** A source that is the device's own word about its OS: its agent, its SNMP answer, a statement it makes about itself (LLDP, its web
 *  page, its SIP answer). A scan's fingerprint or a passive hint is not. */
const ownWord = (o: Observed) => o.source === 'agent' || o.source === 'snmp' || (!!o.basis && o.basis.startsWith('stated'))

function OsForm({ d, out, onClose, suggested }: { d: DeviceDetail; out: IdentityOutcome; onClose: () => void; suggested?: string }) {
  const { t } = useTranslation('inventory')
  const id = useId()
  // what the dialog offers is read once, when it opens: a read of the device while it is open does not move the choices under the person
  const [c] = useState<OsCorrection | undefined>(d.asset.os_correction)
  const [detected] = useState(() => (c ? c.detected : d.asset.os))
  const [reads] = useState(() => readingsOf(d.observations, 'os').filter((o) => !detected || !same(o.value, detected.value)))
  const mine = c ? reads.find((o) => same(o.value, c.value)) : undefined
  const [choice, setChoice] = useState<OsChoice>(suggested ? 'other' : !c ? 'detected' : mine ? `read:${mine.value}` : 'mine')
  // the list starts on the system in use (a person's, else what is detected), so a new release is one pick
  const [start] = useState(() => pickOf(c?.value ?? detected?.value ?? ''))
  const [family, setFamily] = useState(start?.family.id ?? '')
  const [release, setRelease] = useState(start?.family.releases ? start.release : '')
  const [typedRelease, setTypedRelease] = useState(start && !start.family.releases ? start.release : '')
  const [text, setText] = useState(suggested ?? '')
  const [tried, setTried] = useState(false)
  const done = useSaved(out)
  const path = `/inventory/devices/${encodeURIComponent(d.asset.id)}`
  const save = useMutation({
    mutationFn: (os: string) => out.run({ field: 'os', lead: t('identity.saved'), write: () => api.patch<WithOutcome>(path, { os }).then(follow) }),
    onSuccess: done.onSaved,
  })
  const fam = OS_FAMILIES.find((f) => f.id === family)
  const typing = !!fam && (!fam.releases || release === TYPED)
  const rel = typing ? typedRelease.trim() : release
  const typed = text.trim()
  const textError = choice !== 'other' ? '' : !typed ? (tried ? t('identity.os.otherEmpty') : '') : badOs(typed) ? t('identity.os.otherBad') : ''
  const familyError = choice === 'list' && tried && !fam ? t('identity.os.listFamilyEmpty') : ''
  const releaseError = choice !== 'list' || !fam ? '' : !rel ? (tried ? t(typing ? 'identity.os.listReleaseType' : 'identity.os.listReleaseEmpty', { example: fam.example ?? '' }) : '')
    : typing && !RELEASE_RE.test(rel) ? t('identity.os.listReleaseBad') : ''
  /** The OS name the choice stands for; null while it is not complete. */
  const chosen = (): string | null => {
    if (choice === 'detected') return detected?.value ?? null
    if (choice === 'mine') return c?.value ?? null
    if (choice === 'other') return typed && !badOs(typed) ? typed : null
    if (choice === 'list') return fam && rel && (!typing || RELEASE_RE.test(rel)) ? fam.format(rel) : null
    return choice.slice(5)
  }
  /** What PATCH sends for the choice: "" goes back to what Vedette detects; null changes nothing. */
  const value = (): string | null => {
    if (choice === 'detected') return c ? '' : null
    if (choice === 'mine') return null
    const v = chosen()
    if (v === null || (c && c.value === v)) return null
    // what the sources detect, picked from the list or typed: no person's OS to pin (it would hide a later release they read)
    if (detected && same(v, detected.value)) return c ? '' : null
    return v
  }
  function submit(e: FormEvent) {
    e.preventDefault()
    setTried(true)
    if (save.isPending || done.saved) return
    if (choice === 'other' && (!typed || badOs(typed))) { document.getElementById(`${id}-typed`)?.focus(); return }
    if (choice === 'list' && chosen() === null) { document.getElementById(!fam ? `${id}-family` : typing ? `${id}-release-typed` : `${id}-release`)?.focus(); return }
    const v = value()
    if (v === null) { onClose(); return }
    save.mutate(v)
  }
  // the device's own word about its OS, when what is chosen names another system: said before the save, not after
  const own = detected && ownWord(detected) ? detected : null
  const next = choice === 'detected' ? null : chosen()
  const overrides = own && next && otherSystem(next, own.value) ? statedBy(t, own) : null
  // the choice is what the sources detect: nothing is pinned, so nothing is used "until you go back"
  const followsSources = !!next && !!detected && same(next, detected.value)
  // the device cannot be checked and nothing on it is read: a computer's system name will not change that, said before the save
  const picking = chosen()
  const needsMore = d.check?.state === 'cannot_check' && !d.asset.software.some((s) => !s.not_installed) && !!picking && namesComputerOs(picking)
  const now = c ? `${c.value} · ${t('identity.setByHand', { date: fmtDate(c.set_at) })}` : d.asset.os ? `${d.asset.os.value} · ${seenText(t, d.asset.os)}` : null
  const option = (key: OsChoice, n: string, label: ReactNode, sub: string | null) => <Choice key={key} id={`${id}-${n}`} value={key} label={label} sub={sub} />
  return (
    <DialogContent title={t('identity.os.title')} description={t('identity.os.description')}>
      <form onSubmit={submit} noValidate className="grid gap-4">
        <p className="text-sm [overflow-wrap:anywhere]" data-testid="os-now">
          <span className="font-medium">{t('identity.os.now')}</span> {now ?? <span className="text-muted">{t('identity.os.detectedNone')}</span>}
        </p>
        <div className="grid gap-2">
          <p id={`${id}-legend`} className="text-sm font-medium">{t('identity.os.legend')}</p>
          <RadioGroup value={choice} aria-labelledby={`${id}-legend`} disabled={done.saved} onValueChange={(v) => { setChoice(v as OsChoice); setTried(false) }} className="gap-2.5">
            {option('detected', 'detected', t('identity.os.detected'), detected ? `${detected.value} · ${seenText(t, detected)}` : t('identity.os.detectedNone'))}
            {reads.map((o, i) => option(`read:${o.value}`, `read-${i}`, o.value, seenText(t, o)))}
            {c && !mine ? option('mine', 'mine', c.value, t('identity.setByHand', { date: fmtDate(c.set_at) })) : null}
            {option('list', 'list', t('identity.os.list'), null)}
            {option('other', 'other', t('identity.os.other'), null)}
          </RadioGroup>
        </div>
        {choice === 'list' ? (
          <div className="grid gap-3 md:grid-cols-2">
            <Field label={t('identity.os.listFamily')} htmlFor={`${id}-family`} error={familyError || undefined}>
              <Select id={`${id}-family`} className="w-full" value={family} disabled={done.saved}
                onChange={(e) => { setFamily(e.target.value); setRelease(''); setTypedRelease(''); setTried(false) }}>
                {!fam ? <option value="" disabled>{t('identity.os.listChoose')}</option> : null}
                {OS_FAMILIES.map((f) => <option key={f.id} value={f.id}>{f.name}</option>)}
              </Select>
            </Field>
            {fam?.releases ? (
              <Field label={t('identity.os.listRelease')} htmlFor={`${id}-release`} error={(!typing && releaseError) || undefined}>
                <Select id={`${id}-release`} className="w-full" value={release} disabled={done.saved} onChange={(e) => { setRelease(e.target.value); setTried(false) }}>
                  {!release ? <option value="" disabled>{t('identity.os.listChoose')}</option> : null}
                  {fam.releases.map((r) => <option key={r} value={r}>{r}</option>)}
                  <option value={TYPED}>{t('identity.os.listAnother')}</option>
                </Select>
              </Field>
            ) : null}
            {typing ? (
              <Field label={fam.releases ? t('identity.os.listReleaseTyped') : t('identity.os.listRelease')} htmlFor={`${id}-release-typed`} hint={fam.example ? t('identity.os.listReleaseHint', { example: fam.example }) : undefined} error={releaseError || undefined}>
                <Input id={`${id}-release-typed`} value={typedRelease} maxLength={40} readOnly={done.saved} onChange={(e) => { setTypedRelease(e.target.value); setTried(false) }} />
              </Field>
            ) : null}
          </div>
        ) : null}
        {choice === 'other' ? (
          <Field label={t('identity.os.otherLabel')} htmlFor={`${id}-typed`} hint={t('identity.os.otherHint')} error={textError || undefined}>
            <Input id={`${id}-typed`} autoFocus value={text} maxLength={200} readOnly={done.saved} onChange={(e) => setText(e.target.value)} />
          </Field>
        ) : null}
        {choice === 'list' && next && !done.saved ? (
          <p className="text-meta [overflow-wrap:anywhere]" data-testid="os-will-be">
            {detected && same(next, detected.value) ? t(c ? 'identity.os.isDetectedBack' : 'identity.os.isDetected', { os: next }) : t('identity.os.willBe', { os: next })}
          </p>
        ) : null}
        {needsMore && !done.saved ? <p className="text-meta text-muted" data-testid="os-needs-more">{t(windowsProductName(picking) ? 'identity.os.needsBuild' : 'identity.os.needsSoftware')}</p> : null}
        {overrides && !done.saved ? <p className="text-meta text-warn [overflow-wrap:anywhere]" data-testid="os-overrides">{t('identity.os.overrides', { theirs: upperFirst(overrides) })}</p>
          : choice !== 'detected' && !followsSources && !done.saved ? <p className="text-meta text-warn">{t('identity.os.everywhere')}</p> : null}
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

const upperFirst = (s: string) => (s ? s[0]!.toUpperCase() + s.slice(1) : s)

type KindChoice = 'detected' | 'other' | `read:${string}`

/** Edit the type: a type a source read, or another from the list; "What Vedette detects" only where the API can drop the person's type
 *  (a trusted source reads another one, INV-47). Otherwise a type a person picks stays until they pick another, and the dialog says so.
 *  Saving the type in use sends nothing, and "unknown" is never a person's type. */
/** `suggested`: Edit first on a suggestion (INV-65): the dialog opens on another type with the suggested one picked. */
export function KindDialog({ d, out, open, onOpenChange, suggested }: { d: DeviceDetail; out: IdentityOutcome; open: boolean; onOpenChange: (v: boolean) => void; suggested?: string }) {
  return <Dialog open={open} onOpenChange={onOpenChange}>{open ? <KindForm d={d} out={out} suggested={suggested} onClose={() => onOpenChange(false)} /> : null}</Dialog>
}

function KindForm({ d, out, onClose, suggested }: { d: DeviceDetail; out: IdentityOutcome; onClose: () => void; suggested?: string }) {
  const { t } = useTranslation('inventory')
  const id = useId()
  const a = d.asset
  const [diff] = useState(() => d.detected_differs.find((x) => x.field === 'kind'))
  const [reads] = useState(() => readingsOf(d.observations, 'kind').filter((o) => o.value !== 'unknown' && (!diff || o.value !== diff.detected)))
  const fromSource = a.kind_source !== 'manual' && reads.some((o) => o.value === a.kind)
  const [choice, setChoice] = useState<KindChoice>(!suggested && fromSource ? `read:${a.kind}` : 'other')
  const [kind, setKind] = useState<AssetKind | ''>(suggested && d.kinds.includes(suggested as AssetKind) ? (suggested as AssetKind) : a.kind === 'unknown' ? '' : a.kind)
  const done = useSaved(out)
  const path = `/inventory/devices/${encodeURIComponent(a.id)}`
  const save = useMutation({
    mutationFn: (c: { use: true; detected: string } | { kind: AssetKind }) => 'use' in c
      ? out.run({ field: 'kind', lead: t('detail.kindSaved', { kind: kindLabel(c.detected) }), write: () => api.post<WithOutcome>(`${path}/differs/kind/use`, { detected: c.detected }).then(follow) })
      : out.run({ field: 'kind', lead: t('detail.kindSaved', { kind: kindLabel(c.kind) }), write: () => api.patch<WithOutcome>(path, { kind: c.kind }).then(follow) }),
    onSuccess: done.onSaved,
  })
  function submit(e: FormEvent) {
    e.preventDefault()
    if (save.isPending || done.saved) return
    if (choice === 'detected' && diff) { save.mutate({ use: true, detected: diff.detected }); return }
    const next = choice === 'other' ? kind : choice.slice(5) as AssetKind
    if (!next || next === 'unknown' || next === a.kind) { onClose(); return } // nothing picked, or the type in use: nothing changes
    save.mutate({ kind: next })
  }
  const option = (key: KindChoice, n: string, label: ReactNode, sub: string | null) => <Choice key={key} id={`${id}-${n}`} value={key} label={label} sub={sub} />
  return (
    <DialogContent title={t('identity.kind.title')} description={t('identity.kind.description')}>
      <form onSubmit={submit} noValidate className="grid gap-4">
        <div className="grid gap-2">
          <p id={`${id}-legend`} className="text-sm font-medium">{t('identity.kind.legend')}</p>
          <RadioGroup value={choice} aria-labelledby={`${id}-legend`} disabled={done.saved} onValueChange={(v) => setChoice(v as KindChoice)} className="gap-2.5">
            {diff ? option('detected', 'detected', t('identity.kind.detected'), `${kindLabel(diff.detected)} · ${seenText(t, diff)}`) : null}
            {reads.map((o, i) => option(`read:${o.value}`, `read-${i}`, kindLabel(o.value), seenText(t, o)))}
            {option('other', 'other', t('identity.kind.other'), null)}
          </RadioGroup>
        </div>
        {choice === 'other' ? (
          <Field label={t('identity.kind.otherLabel')} htmlFor={`${id}-type`}>
            <Select id={`${id}-type`} className="w-full" value={kind} disabled={done.saved} onChange={(e) => setKind(e.target.value as AssetKind)}>
              {kind === '' ? <option value="" disabled>{t('identity.kind.choose')}</option> : null}
              {TYPES_BY_CATEGORY.map(({ category, types }) => {
                const listed = types.filter((ty) => ty.id !== 'unknown' && d.kinds.includes(ty.id))
                return listed.length ? <optgroup key={category.id} label={category.label}>{listed.map((ty) => <option key={ty.id} value={ty.id}>{ty.label}</option>)}</optgroup> : null
              })}
            </Select>
          </Field>
        ) : null}
        {!diff && choice !== 'detected' && !done.saved ? <p className="text-meta text-muted">{t('identity.kind.stays')}</p> : null}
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
