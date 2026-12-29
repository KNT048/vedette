// The parts an incident is drawn with, in the list's drawer and on its own page: one row anatomy, one status flow (New →
// Acknowledged → Resolved) and one set of sections (what happened, what to do first, timeline, alert). Repeats of one kind on one
// device are one case in the list ("sales-laptop-07 touched 6 traps, 21 times"); a case opens onto its incidents.
import { useRef, useState, type MouseEvent, type ReactNode, type RefObject } from 'react'
import { Link } from 'react-router'
import { useTranslation } from 'react-i18next'
import { toast } from 'sonner'
import { RotateCcw } from 'lucide-react'
import { Collapse } from '@/components/ui/collapse'
import { StateDot } from '@/components/common/StateDot'
import { ExpandToggle } from '@/components/common/ListParts'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogFooter } from '@/components/ui/dialog'
import { Field, Textarea } from '@/components/ui/input'
import { fmtAgo, fmtDateTime } from '@/lib/format'
import { useCan } from '@/lib/session'
import { useBulkIncidents, useSetStatus } from './api'
import { AccessSections } from './accessParts'
import { MessagePreview, NotSentFix, kindKey, needsFix, waitingReason } from './shared'
import { knownKind, type Incident, type IncidentDetail, type IncidentStatus, type NotSent, type SendRecord } from './types'
import { errorText } from '@/lib/errorText'

const SEVERITIES = ['info', 'low', 'medium', 'high', 'critical'] as const
export const severityRank = (s: string) => SEVERITIES.indexOf(s as (typeof SEVERITIES)[number])

/** Repeats of one kind on the same devices: one row of the list. A case of one is the incident itself. */
export type Case = {
  key: string
  kind: string
  /** The most that was seen (known-bad addresses only): attempts, or attempts and lookups, that reached nothing; or lookups only. */
  attempt: boolean
  looked_up: boolean
  devices: Incident['devices']
  items: Incident[]
  severity: Incident['severity']
  status: IncidentStatus
  first_seen: string
  last_seen: string
  count: number
}

/** A serious log incident is never one of several "log anomalies", and an access incident is one person's story: each keeps its own
 *  row and its own title. */
const standsAlone = (i: Incident) => i.kind === 'access' || (i.kind === 'log_anomaly' && severityRank(i.severity) >= severityRank('high'))

/** Groups the incidents of a list into cases: the same kind on the same devices. Incidents with no device, serious log incidents and
 *  access incidents stay on their own. */
export function toCases(rows: Incident[]): Case[] {
  const by = new Map<string, Incident[]>()
  for (const r of rows) {
    const key = r.devices.length && !standsAlone(r) ? `${r.kind}~${r.devices.map((d) => d.id).sort().join('+')}` : `i~${r.id}`
    const l = by.get(key)
    if (l) l.push(r)
    else by.set(key, [r])
  }
  return [...by.entries()].map(([key, items]) => {
    const one = items.length === 1
    const sorted = [...items].sort((a, b) => b.last_seen.localeCompare(a.last_seen))
    const status: IncidentStatus = items.some((i) => i.status === 'new') ? 'new' : items.some((i) => i.status === 'acknowledged') ? 'acknowledged' : 'resolved'
    return {
      key: one ? items[0]!.id : key,
      kind: items[0]!.kind,
      attempt: items.every((i) => i.attempt || i.looked_up) && items.some((i) => i.attempt),
      looked_up: items.every((i) => i.looked_up),
      devices: items[0]!.devices,
      items: sorted,
      severity: items.reduce((w, i) => (severityRank(i.severity) > severityRank(w) ? i.severity : w), items[0]!.severity),
      status,
      first_seen: items.map((i) => i.first_seen).sort()[0]!,
      last_seen: sorted[0]!.last_seen,
      count: items.reduce((n, i) => n + i.count, 0),
    }
  })
}

export const isGroup = (c: Case) => c.items.length > 1

/** The device part of a case title: the first device, "and N more" when there are several. */
function deviceText(t: ReturnType<typeof useTranslation>['t'], devices: Incident['devices']) {
  if (!devices.length) return ''
  return devices.length > 1 ? t('cases.devices', { name: devices[0]!.name, count: devices.length - 1 }) : devices[0]!.name
}

/** A case's one line: the incident's own sentence, or what the repeats add up to. */
export function useCaseTitle() {
  const { t } = useTranslation('notify')
  return (c: Case) => {
    if (!isGroup(c)) return c.items[0]!.title
    const v = { device: deviceText(t, c.devices), count: c.items.length, times: c.count }
    // A blocked attempt and a lookup reached nothing: neither is ever counted as a connection.
    if (c.attempt) return t(c.items.every((i) => i.attempt) ? 'cases.title.bad_address_attempt' : 'cases.title.bad_address_attempt_some_lookups', v)
    if (c.looked_up) return t('cases.title.bad_address_lookup', v)
    if (c.items.some((i) => i.attempt)) return t('cases.title.bad_address_mixed', v)
    if (c.items.some((i) => i.looked_up)) return t('cases.title.bad_address_some_lookups', v)
    return t(`cases.title.${knownKind(c.kind)}`, v)
  }
}

/** How many devices of an incident are named before "and N more". */
const NAMED_DEVICES = 5

export const namedDevices = (devices: Incident['devices']) => ({ named: devices.slice(0, NAMED_DEVICES), more: Math.max(devices.length - NAMED_DEVICES, 0) })

/** The devices of an incident on its page: the first 5 and "and N more", which shows the rest. */
export function DeviceLinks({ devices }: { devices: Incident['devices'] }) {
  const { t } = useTranslation('notify')
  const [all, setAll] = useState(false)
  const { named, more } = namedDevices(devices)
  if (!devices.length) return '–'
  return (
    <span className="flex flex-wrap items-baseline gap-x-3">
      {(all ? devices : named).map((x) => <Link key={x.id} to={`/devices/${x.id}`} className="link">{x.name}</Link>)}
      {more ? <Button size="sm" variant="link" aria-expanded={all} onClick={() => setAll((v) => !v)}>{all ? t('devices.fewer') : t('devices.andMore', { count: more })}</Button> : null}
    </span>
  )
}

/** The last result of each channel, newest first. */
function lastPerChannel(sends: SendRecord[]) {
  const last = new Map<string, SendRecord>()
  for (const s of [...sends].sort((a, b) => a.at.localeCompare(b.at))) last.set(s.channel, s)
  return [...last.values()]
}

/** An open incident no channel has, that will not go out by itself, and whose failure nobody marked as seen: the header's "not sent". */
export const unsent = (i: Incident) => needsFix(i.not_sent) && !(i.not_sent?.reason === 'failed' && lastPerChannel(i.sends).every((s) => s.ok || s.delayed || s.seen_at))

/** The alert of a row in a few words: "Sent" (the channels on hover), "Email failed", "Waiting" or "Not sent" (the box's reason on
 *  hover). The fixes and the exact messages are in the incident. */
export function DeliveryLine({ items }: { items: Incident[] }) {
  const { t } = useTranslation('notify')
  const sends = items.flatMap((i) => i.sends)
  const last = lastPerChannel(sends)
  const failed = last.filter((s) => !s.ok && !s.delayed)
  const known = failed.length > 0 && failed.every((s) => s.seen_at) // a person said they know
  if (failed.length) return <StateDot tone={known ? 'off' : 'warn'} title={failed.map((s) => s.error).filter(Boolean).join('\n')}>{t('incidents.sentFailed', { channel: failed.map((s) => t(`ch.${s.channel}`)).join(', ') })}{known ? `, ${t('history.seen.word')}` : ''}</StateDot>
  if (last.some((s) => s.delayed)) return <StateDot tone="accent">{t('incidents.delayed')}</StateDot>
  if (last.length) return <span className="text-meta text-muted" title={last.map((s) => t('incidents.sentAt', { channel: t(`ch.${s.channel}`), time: fmtDateTime(s.at) })).join('\n')}>{t('incidents.sent')}</span>
  const why: NotSent | null = items.map((i) => i.not_sent).find(Boolean) ?? null
  const waiting = waitingReason(why)
  return (
    <span className="whitespace-nowrap text-meta text-faint" title={why?.text}>
      {t(waiting ? 'incidents.waiting' : 'incidents.notSent')}
      {why ? <span className="sr-only">: {why.text}</span> : null}
    </span>
  )
}

/** One status, one note for many incidents (INV-25): each keeps its own audit line; a resolved one keeps its state. */
export function BulkDialog({ ids, status, onOpenChange, opener, onDone }: { ids: string[]; status: 'acknowledged' | 'resolved' | null; onOpenChange: (v: boolean) => void; opener: RefObject<HTMLButtonElement | null>; onDone: () => void }) {
  const { t } = useTranslation('notify')
  const bulk = useBulkIncidents()
  const [note, setNote] = useState('')
  const [error, setError] = useState<string | undefined>()
  const [was, setWas] = useState(status)
  if (status !== was) { setWas(status); if (status) { setNote(''); setError(undefined) } }
  function submit() {
    if (!status) return
    bulk.mutate({ ids, status, ...(note.trim() ? { note: note.trim() } : {}) }, {
      onSuccess: (r) => {
        const parts = [t(`bulk.done.${status}`, { count: r.updated })]
        if (r.already_resolved > 0) parts.push(t('bulk.alreadyResolved', { count: r.already_resolved }))
        if (r.already_acknowledged > 0) parts.push(t('bulk.alreadyAcknowledged', { count: r.already_acknowledged }))
        toast.success(parts.join('. '))
        onOpenChange(false)
        onDone()
      },
      onError: (e) => setError(errorText(e)),
    })
  }
  return (
    <Dialog open={status !== null} onOpenChange={onOpenChange}>
      <DialogContent title={status ? t(`bulk.title.${status}`, { count: ids.length }) : ''} description={t('bulk.description')} info={t('bulk.descriptionInfo')} onCloseAutoFocus={(e) => { e.preventDefault(); opener.current?.focus() }}>
        <Field htmlFor="bulk-inc-note" label={t('detail.note')} hint={t('bulk.noteHint')} error={error}>
          <Textarea id="bulk-inc-note" value={note} maxLength={500} onChange={(e) => setNote(e.target.value)} placeholder={t('detail.notePlaceholder')} />
        </Field>
        <DialogFooter>
          <Button onClick={() => onOpenChange(false)}>{t('common:cancel')}</Button>
          {/* empty-guard: the bulk dialog opens only from a selection or a case, both of which have incidents */}
          <Button variant="primary" busy={bulk.isPending} busyLabel={t('common:busy.updating')} onClick={submit}>{status ? t(`bulk.submit.${status}`, { count: ids.length }) : null}</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

/** Acknowledge (new) and Resolve, each with an optional note in a dialog, or Reopen: the actions on one incident (operator). */
export function HandleActions({ a, respond }: { a: Incident; respond: boolean }) {
  const { t } = useTranslation('notify')
  const can = useCan('operator')
  const set = useSetStatus()
  const [asking, setAsking] = useState<'acknowledged' | 'resolved' | null>(null)
  const opener = useRef<HTMLButtonElement | null>(null)
  const need = can ? undefined : t('common:needRole', { role: t('common:role.operator') })
  const ask = (s: 'acknowledged' | 'resolved') => (e: MouseEvent<HTMLButtonElement>) => { opener.current = e.currentTarget; setAsking(s) }
  const reopen = () => set.mutate({ id: a.id, status: 'new', note: '' }, { onSuccess: () => toast.success(t('detail.updated')), onError: (e) => toast.error(errorText(e)) })
  const reopenButton = <Button disabled={!can || set.isPending} busy={set.isPending && set.variables?.status === 'new'} busyLabel={t('detail.reopening')} title={need} onClick={reopen}><RotateCcw />{t('detail.reopen')}</Button>
  return (
    <>
      {a.status === 'resolved' ? reopenButton : (
        <>
          {respond ? <Button asChild><Link to={`/response?incident=${encodeURIComponent(a.id)}`}>{t('detail.respond')}</Link></Button> : null}
          {a.status === 'acknowledged' ? reopenButton : null}
          {a.status === 'new' ? <Button disabled={!can} title={need} onClick={ask('acknowledged')}>{t('detail.acknowledge')}</Button> : null}
          <Button variant="primary" disabled={!can} title={need} onClick={ask('resolved')}>{t('detail.resolve')}</Button>
        </>
      )}
      <HandleDialog id={a.id} kind={a.kind} status={asking} onClose={() => setAsking(null)} opener={opener} />
    </>
  )
}

function HandleDialog({ id, kind, status, onClose, opener }: { id: string; kind: string; status: 'acknowledged' | 'resolved' | null; onClose: () => void; opener: RefObject<HTMLButtonElement | null> }) {
  const { t } = useTranslation('notify')
  const set = useSetStatus()
  const [note, setNote] = useState('')
  const [was, setWas] = useState(status)
  if (status !== was) { setWas(status); if (status) setNote('') }
  const go = () => {
    if (!status) return
    set.mutate({ id, status, note }, { onSuccess: () => { onClose(); toast.success(t('detail.updated')) } })
  }
  return (
    <Dialog open={status !== null} onOpenChange={(o) => { if (!o) onClose() }}>
      <DialogContent title={status ? t(`detail.dialog.${status}`) : ''} description={t(kind === 'system' && status === 'acknowledged' ? 'detail.dialog.acknowledgedSystem' : 'detail.dialog.description')} onCloseAutoFocus={(e) => { e.preventDefault(); opener.current?.focus() }}>
        <Field label={t('detail.note')} htmlFor="al-note"><Textarea id="al-note" value={note} maxLength={500} onChange={(e) => setNote(e.target.value)} placeholder={t('detail.notePlaceholder')} /></Field>
        <DialogFooter error={set}>
          <Button onClick={onClose}>{t('common:cancel')}</Button>
          <Button variant="primary" busy={set.isPending} busyLabel={t(status === 'resolved' ? 'detail.resolving' : 'detail.acknowledging')} onClick={go}>{status ? t(status === 'resolved' ? 'detail.resolve' : 'detail.acknowledge') : null}</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

/** Who handled it, when, and the note; or why Vedette closed it by itself. Null while nobody did. */
export function handledText(t: ReturnType<typeof useTranslation>['t'], a: Incident): string | null {
  if (a.status === 'new' && !a.handled_by) return null
  const who = a.status === 'resolved' && a.resolved_reason
    ? t('detail.closedBy', { reason: a.resolved_reason, time: fmtDateTime(a.handled_at) })
    : a.handled_by ? t('detail.handledBy', { status: t(`incidents.status.${a.status}`), user: a.handled_by, time: fmtDateTime(a.handled_at) }) : null
  if (!who) return null
  return a.note ? `${who} ${t('detail.noteShown', { note: a.note })}` : who
}

/** How one section of an incident is drawn: a drawer section or a page section. A component of its own, never made while rendering:
 *  what a section holds (an open log line, a question being answered) must outlive a re-read. */
export type Part = (p: { id: string; title: string; children: ReactNode }) => ReactNode

/** The sections of one incident, in order. */
export function IncidentSections({ d, Part, admin, onSetupChannel, facts = true }: {
  d: IncidentDetail; Part: Part; admin: boolean; onSetupChannel?: ReactNode; facts?: boolean
}) {
  const { t } = useTranslation('notify')
  const a = d.incident
  const handled = handledText(t, a)
  if (a.kind === 'access') {
    return (
      <>
        <AccessSections d={d} Part={Part} />
        {facts ? <Part id="details" title={t('access.details')}><Facts items={accessFacts(t, d)} /></Part> : null}
        <Part id="sent" title={t('detail.alertTitle')}><Deliveries d={d} admin={admin} onSetupChannel={onSetupChannel} /></Part>
      </>
    )
  }
  return (
    <>
      <Part id="what" title={t('detail.what')}>
        <div className="grid gap-2 text-sm">
          <p className="whitespace-pre-line text-ink">{a.what}</p>
          <p><Link to={a.link} className="link">{t(`detail.open.${knownKind(a.kind)}`)}</Link></p>
        </div>
      </Part>
      <Part id="todo" title={t('detail.action')}>
        <p className="text-sm text-ink">{a.action}</p>
      </Part>
      {facts ? (
        <Part id="timeline" title={t('detail.timeline')}>
          <Facts items={[
            { label: t('detail.firstSeen'), value: fmtDateTime(a.first_seen) },
            ...(a.last_seen !== a.first_seen ? [{ label: t('detail.lastSeen'), value: fmtDateTime(a.last_seen) }] : []),
            { label: t('detail.count'), value: <span className="tabular-nums">{t('incidents.times', { count: a.count })}</span> },
            ...(handled ? [{ label: t('detail.handled'), value: handled }] : []),
          ]} />
        </Part>
      ) : null}
      <Part id="sent" title={t('detail.alertTitle')}>
        <Deliveries d={d} admin={admin} onSetupChannel={onSetupChannel} />
      </Part>
    </>
  )
}

/** The facts of an access incident: who, from where, which log source saw it, when, and who handled it. */
export function accessFacts(t: ReturnType<typeof useTranslation>['t'], d: IncidentDetail) {
  const a = d.incident
  const handled = handledText(t, a)
  const sources = [...new Set(d.steps.map((s) => s.source).filter(Boolean))].join(', ')
  return [
    ...(a.account ? [{ label: t('access.account'), value: a.account }] : []),
    ...(a.address ? [{ label: t('access.from'), value: a.address }] : []),
    ...(sources ? [{ label: t('access.seenBy'), value: sources }] : []),
    { label: t('detail.firstSeen'), value: fmtDateTime(a.first_seen) },
    ...(a.last_seen !== a.first_seen ? [{ label: t('detail.lastSeen'), value: fmtDateTime(a.last_seen) }] : []),
    ...(handled ? [{ label: t('detail.handled'), value: handled }] : []),
  ]
}

/** Label and value pairs on hairlines (the drawer's facts, used on the page too). */
export function Facts({ items }: { items: { label: string; value: ReactNode }[] }) {
  return (
    <dl className="grid text-sm">
      {items.map((it) => (
        <div key={it.label} className="grid grid-cols-[112px_minmax(0,1fr)] gap-3 py-1.75 [&+&]:border-t [&+&]:border-rule">
          <dt className="text-faint">{it.label}</dt>
          <dd className="min-w-0 text-ink [overflow-wrap:anywhere]">{it.value}</dd>
        </div>
      ))}
    </dl>
  )
}

/** What each channel did with the incident (newest first, the error under a failure), why none has it, and the exact words sent. */
function Deliveries({ d, admin, onSetupChannel }: { d: IncidentDetail; admin: boolean; onSetupChannel?: ReactNode }) {
  const { t } = useTranslation('notify')
  const [shown, setShown] = useState(false)
  const a = d.incident
  const sends = [...a.sends].sort((x, y) => y.at.localeCompare(x.at))
  return (
    <div className="grid gap-3 text-sm">
      {a.not_sent ? (
        <div className="grid gap-1">
          <p className="text-ink">{a.not_sent.reason === 'queued' || a.not_sent.reason === 'quiet_hours' ? t('detail.notYetTitle') : a.sends.length ? a.not_sent.text : t('detail.noSendsTitle')}</p>
          {a.sends.length && a.not_sent.reason !== 'failed' ? null : <p className="text-meta text-muted">{a.not_sent.text}</p>}
          <NotSentFix notSent={a.not_sent} admin={admin} />
        </div>
      ) : !sends.length ? (
        <div className="grid gap-1"><p className="text-ink">{t('detail.noSendsTitle')}</p><p className="text-meta text-muted">{t('detail.noSendsBody')}</p>{onSetupChannel ? <div className="mt-1">{onSetupChannel}</div> : null}</div>
      ) : null}
      {sends.length ? (
        <ul aria-label={t('detail.logTitle')} className="grid divide-y divide-rule rounded-md border border-rule">
          {sends.map((s) => (
            <li key={s.id} className="grid gap-0.5 px-3 py-2">
              <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
                {s.ok ? <StateDot tone="ok">{t('detail.ok')}</StateDot> : s.delayed ? <StateDot tone="accent">{t('history.delayed')}</StateDot> : <StateDot tone="warn">{t('detail.failed')}</StateDot>}
                <span className="font-medium text-ink">{t(`ch.${s.channel}`)}</span>
                <span className="min-w-0 truncate text-meta text-muted" title={s.to}>{s.to}</span>
                <span className="ml-auto text-meta text-faint tabular-nums" title={fmtDateTime(s.at)}>{fmtAgo(s.at)}</span>
              </div>
              {s.error ? <p className="text-meta text-muted">{s.error}</p> : null}
            </li>
          ))}
        </ul>
      ) : null}
      {d.previews.length ? (
        <div>
          <ExpandToggle open={shown} onToggle={() => setShown((v) => !v)} controls="incident-messages">{t('detail.showMessages', { count: d.previews.length })}</ExpandToggle>
          <Collapse id="incident-messages" open={shown} className="grid gap-3 pt-2">
            {d.previews.map((p) => (
              <div key={p.channel} className="grid gap-1">
                <p className="text-meta font-medium text-faint">{t(`ch.${p.channel}`)}</p>
                <MessagePreview preview={p} label={t(`ch.${p.channel}`)} />
              </div>
            ))}
          </Collapse>
        </div>
      ) : null}
    </div>
  )
}

/** The kind of an incident in words ("Internal trap touched"). */
export function useKindLabel() {
  const { t } = useTranslation('notify')
  return (c: Pick<Incident, 'kind' | 'attempt' | 'looked_up'>) => t(kindKey(c))
}
