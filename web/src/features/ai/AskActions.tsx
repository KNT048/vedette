import { useId, useState } from 'react'
import { loadedPart } from '@/components/common/loadedPart'
import { Link } from 'react-router'
import { useMutation } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { Button } from '@/components/ui/button'
import { Dialog, DialogClose, DialogContent, DialogFooter } from '@/components/ui/dialog'
import { Field, Textarea } from '@/components/ui/input'
import { api } from '@/lib/api'
import { useCan } from '@/lib/session'
import { useFinding } from '@/features/findings/api'
import { deviceName, hasIp, isOpen } from '@/features/findings/basis'
import { useDeviceAction } from '@/features/inventory/api'
import { useSetStatus } from '@/features/notify/api'
import type { IncidentDetail } from '@/features/notify/types'
import type { DeviceDetail } from '@/features/inventory/types'
import { ScanNowButton } from '@/features/scanning/ScanNow'
import { ActionError } from './parts'
import type { AskAction } from './types'

// The findings dialog is loaded only when a person opens it from a card.
const HandleDialog = loadedPart(async () => ({ default: (await import('@/features/findings/HandleDialog')).HandleDialog }), null)

/** A box path only: the link of a card never leaves the box. */
const local = (href: string) => (/^\/(?!\/)/.test(href) ? href : '/')

/** "Check now" for one device: the device page's own button, so a device that needs consent, a queued run and a box that cannot scan are said the same way. */
const CheckNow = ({ id }: { id: string }) => {
  const { t } = useTranslation('ai')
  return <ScanNowButton targets={[id]} label={t('act.check_device.button')} variant="secondary" size="sm" />
}

/** Reads what a card is about on the press, never from the cache: an answer can be days old, and pressing must not undo what someone did since. */
function useFresh<T>(path: string) {
  return useMutation({ mutationFn: () => api.get<T>(path) })
}

/** Under a command block for one device: after the person ran it, have the box look again. Nothing for a person who cannot. */
export function AskApplied({ device }: { device: { id: string; name: string } }) {
  const { t } = useTranslation('ai')
  const admin = useCan('admin')
  if (!admin) return null
  return (
    <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-meta text-muted">
      <span>{t('act.applied', { device: device.name, interpolation: { escapeValue: false } })}</span>
      <CheckNow id={device.id} />
    </div>
  )
}

function Approve({ action }: { action: AskAction }) {
  const { t } = useTranslation('ai')
  const { approve } = useDeviceAction(action.id)
  const now = useFresh<DeviceDetail>(`/inventory/devices/${encodeURIComponent(action.id)}`)
  if (approve.isSuccess || now.data?.asset.approved) return <p role="status" className="text-meta text-ok">{t('act.approve_device.done')}</p>
  return (
    <div className="grid justify-items-start gap-2">
      <Button size="sm" busy={now.isPending || approve.isPending} busyLabel={t('common:busy.adding')} onClick={() => now.mutate(undefined, { onSuccess: (d) => { if (!d.asset.approved) approve.mutate() } })}>{t('act.approve_device.button')}</Button>
      <ActionError error={now.error ?? approve.error} />
    </div>
  )
}

/** Opens the findings dialog for one finding. The finding is read on the press, so an old card says when it was already handled. */
function Handle({ action }: { action: AskAction }) {
  const { t } = useTranslation(['ai', 'findings'])
  const [open, setOpen] = useState(false)
  const [asked, setAsked] = useState(false)
  const finding = useFinding(action.id, asked)
  const f = finding.data
  if (f && !isOpen(f.status)) return <p role="status" className="text-meta text-ok">{t('act.handle_finding.done')}</p>
  return (
    <div className="grid justify-items-start gap-2">
      <Button size="sm" busy={open && finding.isFetching && !f} busyLabel={t('common:busy.working')} onClick={() => { setAsked(true); setOpen(true); if (finding.isError) void finding.refetch() }}>{t('act.handle_finding.button')}</Button>
      <ActionError error={finding.error} />
      {open && f ? (
        <HandleDialog decide title={t('findings:decide.title', { cve: f.cve })} rows={[{ id: f.id, cve: f.cve }]} onClose={() => setOpen(false)}
          device={{ id: f.asset?.id ?? f.asset_id, name: deviceName(f.asset, t('findings:removedDevice')), ip: f.asset && hasIp(f.asset) ? f.asset.ip : null, kind: f.asset?.kind ?? 'unknown', added: f.asset?.approved ?? true, ignored: f.asset?.ignored ?? false, public: null }} />
      ) : null}
    </div>
  )
}

function Resolve({ action }: { action: AskAction }) {
  const { t } = useTranslation('ai')
  const [open, setOpen] = useState(false)
  const [note, setNote] = useState('')
  const set = useSetStatus()
  const now = useFresh<IncidentDetail>(`/notify/incidents/${encodeURIComponent(action.id)}`)
  const noteId = useId()
  if (set.isSuccess || now.data?.incident.status === 'resolved') return <p role="status" className="text-meta text-ok">{t('act.resolve_incident.done')}</p>
  return (
    <>
      <Button size="sm" className="justify-self-start" busy={now.isPending} busyLabel={t('common:busy.working')} onClick={() => now.mutate(undefined, { onSuccess: (i) => { if (i.incident.status !== 'resolved') { set.reset(); setOpen(true) } } })}>{t('act.resolve_incident.button')}</Button>
      <ActionError error={now.error} />
      <Dialog open={open} onOpenChange={setOpen}>
        <DialogContent dirty={false} title={t('act.resolve_incident.title')} description={action.name}>
          <Field label={t('act.resolve_incident.note')} htmlFor={noteId}><Textarea id={noteId} rows={3} maxLength={500} value={note} onChange={(e) => setNote(e.target.value)} /></Field>
          <ActionError error={set.error} />
          <DialogFooter>
            <DialogClose asChild><Button>{t('common:cancel')}</Button></DialogClose>
            <Button variant="primary" busy={set.isPending} busyLabel={t('common:busy.saving')} onClick={() => set.mutate({ id: action.id, status: 'resolved', note: note.trim() || undefined }, { onSuccess: () => setOpen(false) })}>{t('act.resolve_incident.button')}</Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </>
  )
}

/** What the person may do next, one card each. The box does nothing until the person presses, with their own role. */
export function AskActions({ actions }: { actions: AskAction[] }) {
  const { t } = useTranslation('ai')
  const admin = useCan('admin')
  const operator = useCan('operator')
  return (
    <>
      {actions.map((a) => (
        <section key={`${a.kind}:${a.id}`} aria-label={`${t(`act.${a.kind}.what`)} ${a.name}`} className="grid gap-2 rounded-lg border border-rule bg-surface px-3 py-2.5 [overflow-wrap:anywhere]">
          <p className="text-sm text-ink">{t(`act.${a.kind}.what`)} <Link to={local(a.href)} className="link font-medium">{a.name}</Link></p>
          {a.kind === 'check_device' ? (admin ? <CheckNow id={a.id} /> : null)
            : !operator ? null
              : a.kind === 'approve_device' ? <Approve action={a} />
                : a.kind === 'handle_finding' ? <Handle action={a} />
                  : <Resolve action={a} />}
        </section>
      ))}
    </>
  )
}
