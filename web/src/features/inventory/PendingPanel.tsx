import { useState, type ReactNode } from 'react'
import { ApiError } from '@/lib/api'
import { Link, useNavigate } from 'react-router'
import { useTranslation } from 'react-i18next'
import { toast } from 'sonner'
import { useOutcomeWords } from '@/components/common/ActionResult'
import { Button } from '@/components/ui/button'
import { Switch } from '@/components/ui/switch'
import { Chip } from '@/components/common/StatusChip'
import { Card } from '@/components/common/Card'
import { fmtRelative } from '@/lib/format'
import { useCan } from '@/lib/session'
import { useApproveAll, useDeviceAction, useNotifyNew } from './api'
import { Dialog, DialogContent, DialogFooter, DialogClose } from '@/components/ui/dialog'
import { TurnOnModule } from './Inline'
import { IgnoreDialog } from './IgnoreDevice'
import { makerModel, namedByApplied, nameOf } from './nameOf'
import { NotConfirmed } from './AppliedLine'
import { shownKind } from './kinds'
import type { DeviceRow } from './types'
import { kindLabel } from '@/lib/deviceTypes'
import { InfoTip } from '@/components/common/InfoTip'
import { InfoLine } from '@/components/common/InfoLine'
import { ListRow, ListSummary, RowList } from '@/components/common/ListParts'
import { SameHint } from './SameDevice'
import { TextAction } from '@/components/common/TextLink'
import { RiskMarker } from './RiskMarker'
import { errorText } from '@/lib/errorText'

/** Why a device a sensor found has no address yet (contract NoAddress, inventory INV-63): the address it states that another device
 *  holds, one outside the local networks, or only its network card seen. The row has no address to show, so this is said once. */
export function NoAddressLine({ n }: { n: NonNullable<DeviceRow['no_address']> }) {
  const { t } = useTranslation('inventory')
  switch (n.reason) {
    case 'held':
      return <span data-testid="no-address">{t('pending.noAddressHeld', { ip: n.ip, name: n.holder_name })}</span>
    case 'not_local':
      return <span data-testid="no-address">{t('pending.noAddressNotLocal', { ip: n.ip })}</span>
    default:
      return <span data-testid="no-address">{t('pending.noAddressNone')}</span>
  }
}

function PendingItem({ d, sameAs }: { d: DeviceRow; sameAs: string[] }) {
  const { t } = useTranslation('inventory')
  const can = useCan('operator')
  const act = useDeviceAction(d.id)
  const say = useOutcomeWords()
  const navigate = useNavigate()
  const [ign, setIgn] = useState(false)
  const name = nameOf(d, kindLabel(d.kind))
  const nameApplied = namedByApplied(d) // the name rests on a maker or model a source applied: "not confirmed" right after it
  const shown = shownKind(d)
  // what a source applied that the name does not already say: its maker and model, and its type
  const appliedHw = makerModel(d.applied?.vendor?.value ?? '', d.applied?.model?.value ?? '')
  const hw = appliedHw && !name.toLowerCase().includes(appliedHw.toLowerCase()) ? appliedHw : ''
  const title = can ? undefined : t('common:needRole', { role: t('common:role.operator') })
  const busy = act.approve.isPending || act.ignore.isPending
  const fail = (e: unknown) => toast.error(errorText(e))
  return (
    <>
    <ListRow title={name} to={`/devices/${d.id}`}
      badges={<>{nameApplied ? <NotConfirmed v={nameApplied} /> : null}<RiskMarker id={d.id} risk={d.risk} />{d.suspicious ? <Chip tone="warn">{t('chip.suspicious')}</Chip> : null}</>}
      meta={[
        // the type, or one an applying source gave (INV-67, not confirmed), with the maker and model it gave when the name does not say them
        `${[d.ip, d.mac, kindLabel(shown.applied ? shown.kind : d.kind), hw].filter((x) => x && x !== '—').join(', ')}${shown.applied || hw ? ` (${t('applied.marker')})` : ''}. ${t('pending.firstSeen', { when: fmtRelative(d.first_seen) })}`,
        d.no_address || sameAs.length ? <span key="why" className="contents">{d.no_address ? <NoAddressLine n={d.no_address} /> : null}<SameHint id={d.id} others={sameAs} /></span> : null,
      ]}
      // mutateAsync: the row leaves this list when the list reloads, which would drop a mutate() callback and its toast (the toast links the device).
      actions={<>
        <Button size="sm" disabled={!can || busy} busy={act.approve.isPending} busyLabel={t('inventory:pending.adding')} title={title ?? t('pending.approveLabel', { name })}
          aria-label={t('pending.approveLabel', { name })} onClick={() => void act.approve.mutateAsync().then(() => toast.success(t('pending.approved', { name }), { description: t('pending.findLater'), action: { label: t('add.openDevice'), onClick: () => void navigate(`/devices/${d.id}`) } }), fail)}>{t('pending.approve')}</Button>
        {/* Ignore replaces "Remove unknown mark" here; marking stays on the device page. */}
        <Button size="sm" variant="ghost" disabled={!can || busy} busy={act.ignore.isPending} busyLabel={t('common:busy.saving')} title={title} onClick={() => setIgn(true)}>{t('pending.ignore')}</Button>
      </>} />
      {/* mutateAsync: the row leaves this list when the list reloads (as Approve) */}
      <IgnoreDialog open={ign} onOpenChange={setIgn} name={name} mac={d.mac} findings={d.findings_count} pending={act.ignore.isPending} error={act.ignore}
        onConfirm={() => void act.ignore.mutateAsync(true).then((r) => { setIgn(false); say.toast(r.outcome, { said: t('pending.ignored', { name }), device: { id: d.id, name } }, { description: t('pending.ignoredLater') }) }, () => {})} />
    </>
  )
}

/** A device found and not added that shows nothing to look at (state seen: a private Wi-Fi address, no open service, less than a day):
 *  To review's collapsed Seen briefly group, outside its count and the new-device notice (INV-49). Closed by default, as endpoint
 *  tools keep discovered devices apart from the ones people manage; each row can still be added or ignored. */
function SeenBriefly({ items, sameAs, open, onToggle }: { items: DeviceRow[]; sameAs?: ReadonlyMap<string, string[]>; open: boolean; onToggle: (open: boolean) => void }) {
  const { t } = useTranslation('inventory')
  if (!items.length) return null
  const rows = [...items].sort((a, b) => b.last_seen.localeCompare(a.last_seen))
  return (
    <details id="seen-briefly" data-testid="seen-briefly" className="rounded-md border border-rule p-3" open={open} onToggle={(e) => onToggle(e.currentTarget.open)}>
      <summary className="cursor-pointer text-sm font-medium">{t('pending.seenTitle', { count: rows.length })}</summary>
      <InfoLine className="mt-2 text-meta text-muted" topic={t('pending.seenTitle', { count: rows.length })} info={t('pending.seenBody')}>{t('pending.seenLine')}</InfoLine>
      <div className="mt-3">
        <RowList boxed label={t('pending.seenTitle', { count: rows.length })}>
          {rows.map((d) => <PendingItem key={d.id} d={d} sameAs={sameAs?.get(d.id) ?? []} />)}
        </RowList>
      </div>
    </details>
  )
}

/** S-INV-3, #849 "To review": devices found by a scan or by listening and not approved yet; approve, ignore or remove. Under them the
 *  collapsed Seen briefly group (`seen`). The switch "notify me about new devices". `items` is the
 *  list after the search; `total` before it. */
export function PendingPanel({ items, seen = [], seenTotal = seen.length, total, notifyNew, notifyAvailable, search, filtered, onClear, none, sameAs }: {
  items: DeviceRow[]; seen?: DeviceRow[]; total: number
  /** The Seen briefly devices before the search, as `total` counts the others: the header counts both the same way. */
  seenTotal?: number; notifyNew: boolean; notifyAvailable: boolean; search?: ReactNode; filtered?: boolean; onClear?: () => void
  /** What an empty filtered list says instead of "No devices match." (the search's software answer not in yet, or failed). */
  none?: ReactNode
  /** The names of the devices each row may be the same machine as (GET /inventory/possible-same). */
  sameAs?: ReadonlyMap<string, string[]>
}) {
  const { t } = useTranslation('inventory')
  const can = useCan('operator')
  const admin = useCan('admin')
  const notify = useNotifyNew()
  const pending = [...items].sort((a, b) => b.first_seen.localeCompare(a.first_seen))
  const approveAll = useApproveAll()
  const [confirmAll, setConfirmAll] = useState(false)
  // the header names the Seen briefly group under the list, so those devices are counted where the tab opens; its link opens the group
  const [seenOpen, setSeenOpen] = useState(false)
  const showSeen = () => { setSeenOpen(true); requestAnimationFrame(() => document.getElementById('seen-briefly')?.scrollIntoView?.({ block: 'start' })) }
  // Devices marked unknown are left for a person to look at one by one
  const ready = pending.filter((d) => !d.suspicious)
  // a stop part-way says how many were added before it, in the dialog, which stays open so the rest can be tried again
  const allFailed = { submittedAt: approveAll.submittedAt, error: approveAll.error && (t('pending.approveAllFailed', { done: (approveAll.error as { done?: number }).done ?? 0, count: approveAll.variables?.length ?? 0, error: approveAll.error instanceof ApiError ? approveAll.error.message : t('common:error.unknown') })) }
  return (
    <section aria-labelledby="pending-title" className="mb-8 grid min-w-0 gap-3">
      {total ? search : null}
      <ListSummary id="review" actions={
        <>
          {ready.length > 1 ? <Button size="sm" disabled={!can || approveAll.isPending} busy={approveAll.isPending} busyLabel={t('inventory:pending.adding')}
            title={can ? undefined : t('common:needRole', { role: t('common:role.operator') })} onClick={() => setConfirmAll(true)}>{t('pending.approveAll', { count: ready.length })}</Button> : null}
          <span className="inline-flex items-center gap-2">
            <Switch id="notify-new" checked={notifyNew} disabled={!can} pending={notify.isPending} failed={notify.isError} title={can ? undefined : t('common:needRole', { role: t('common:role.operator') })}
              saved={(v) => (v ? t('pending.notifyOn') : t('pending.notifyOff'))}
              onCheckedChange={(v) => notify.mutate(v, { onError: (e) => toast.error(errorText(e)) })} />
            <label htmlFor="notify-new" className="text-sm">{t('pending.notify')}</label>
          </span>
        </>
      }>
        <span id="pending-title">{total ? t('pending.title', { count: total }) : t('pending.titleNone')}</span>
        {seenTotal ? <> · <TextAction onClick={showSeen}>{t('pending.seenCount', { count: seenTotal })}</TextAction></> : null}
        <InfoTip topic={t('tabs.review')}><p>{t('pending.description')} {t('pending.choiceHint')}</p><p>{t('pending.descriptionInfo')}</p></InfoTip>
      </ListSummary>
      <Dialog open={confirmAll} onOpenChange={setConfirmAll}>
        <DialogContent title={t('pending.approveAllTitle', { count: ready.length })} description={t('pending.approveAllBody', { count: ready.length })}>
          <DialogFooter error={allFailed}>
            <DialogClose asChild><Button>{t('common:cancel')}</Button></DialogClose>
            <Button variant="primary" busy={approveAll.isPending} busyLabel={t('inventory:pending.adding')}
              onClick={() => approveAll.mutate(ready.map((d) => d.id), {
                onSuccess: (n) => { setConfirmAll(false); toast.success(t('pending.approveAllDone', { count: n })) },
              })}>{t('pending.approveAllConfirm', { count: ready.length })}</Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
      {notifyNew && !notifyAvailable ? <TurnOnModule id="notify" reason={t('pending.notifyOff2')} /> : null}
      {/* The channels page is an admin's: others get the sentence without a link they cannot open */}
      {notifyNew && notifyAvailable ? <p className="text-meta text-muted">{t('pending.notifyVia')}{admin ? <> <Link className="link" to="/settings/channels">{t('pending.openChannels')}</Link></> : null}</p> : null}
      {pending.length ? (
        <Card flush>
          <RowList flush label={t('pending.title', { count: pending.length })}>
            {pending.map((d) => <PendingItem key={d.id} d={d} sameAs={sameAs?.get(d.id) ?? []} />)}
          </RowList>
        </Card>
      ) : filtered && !seen.length ? (
        <Card className="py-6 text-center text-muted">
          <span className="inline-flex flex-wrap items-center justify-center gap-x-2">{none ?? t('search.none')}{onClear ? <TextAction onClick={onClear}>{t('search.clear')}</TextAction> : null}</span>
        </Card>
      ) : null}
      <SeenBriefly items={seen} sameAs={sameAs} open={seenOpen} onToggle={setSeenOpen} />
    </section>
  )
}
