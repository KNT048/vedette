// One finding's verdict controls, the same in its drawer and on its page: "Close…" opens the one dialog that closes it (fixed, does not
// apply, accept the risk until a day); "Confirm affected" is its own button beside it (an admin, an unconfirmed finding of layers 1–4),
// since confirming is not a way to close; a closed finding offers "Reopen" instead. What an AI decided about it (the vendor's statement
// it read, the product it chose for the software) is shown once, with the one way to take it back: "Reject" (a menu when both the
// reading and the product could be wrong).
import { useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { toast } from 'sonner'
import { useOutcomeWords, type OutcomeDevice } from '@/components/common/ActionResult'
import { ChevronDown } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuTrigger } from '@/components/ui/dropdown-menu'
import { useCan } from '@/lib/session'
import { useRejectIdentity, useRejectProposal, useReopen } from './api'
import { deviceName, hasIp, isOpen } from './basis'
import { canConfirm, canUndo, ConfirmButton, ConfirmDialog, UndoButton } from './Confirm'
import { HandleDialog } from './HandleDialog'
import { AiCheckedBadge, AiIdentityBadge, AiIdentityConfirm } from './Possible'
import { isCommunity } from './research'
import type { FindingDetail, View } from './types'
import { errorText } from '@/lib/errorText'

/** "Close…" (an open finding) or "Reopen" (a closed one): the surface's one primary action; "Confirm affected" beside it when a
 *  person may confirm it. */
export function DecideAction({ f, size }: { f: FindingDetail; size?: 'sm' }) {
  const { t } = useTranslation('findings')
  const can = useCan('operator')
  const reopen = useReopen()
  const [open, setOpen] = useState(false)
  const [confirming, setConfirming] = useState(false)
  const opener = useRef<HTMLButtonElement>(null)
  const confirmer = useRef<HTMLButtonElement>(null)
  const need = can ? undefined : t('common:needRole', { role: t('common:role.operator') })
  const name = deviceName(f.asset, t('removedDevice'))
  const device = { id: f.asset?.id ?? f.asset_id, name, ip: f.asset && hasIp(f.asset) ? f.asset.ip : null, kind: f.asset?.kind ?? 'unknown', added: f.asset?.approved ?? true, ignored: f.asset?.ignored ?? false, public: null }
  if (!isOpen(f.status)) {
    return (
      <>
        {/* a mitigation is checked, not closed: the person who looked again says it still holds (a new review day, the marks cleared) */}
        {f.status === 'mitigated' ? (
          <Button ref={opener} size={size} disabled={!can} title={need} onClick={() => setOpen(true)}>{t('mitigate.still')}</Button>
        ) : null}
        <Button size={size} variant="primary" disabled={!can} title={need} busy={reopen.isPending} busyLabel={t('status.reopening')}
          onClick={() => reopen.mutate({ id: f.id, note: '' }, { onSuccess: () => toast.success(t('status.reopened')), onError: (e) => toast.error(errorText(e)) })}>{t('status.reopen')}</Button>
        {open ? (
          <HandleDialog decide resolutions={['mitigated']} note={f.resolution_note ?? ''} title={t('mitigate.stillTitle', { cve: f.cve })} submit={t('mitigate.stillSubmit')} device={device}
            rows={[{ id: f.id, cve: f.cve }]} onClose={() => { setOpen(false); opener.current?.focus() }} />
        ) : null}
      </>
    )
  }
  return (
    <>
      {canConfirm(f) ? <ConfirmButton f={f} size={size} buttonRef={confirmer} onClick={() => setConfirming(true)} /> : null}
      <Button ref={opener} size={size} variant="primary" disabled={!can} title={need} onClick={() => setOpen(true)}>{t('decide.button')}</Button>
      {confirming ? <ConfirmDialog f={f} opener={confirmer} onClose={() => setConfirming(false)} /> : null}
      {open ? (
        <HandleDialog decide title={t('decide.title', { cve: f.cve })} onClose={() => { setOpen(false); opener.current?.focus() }} rows={[{ id: f.id, cve: f.cve }]} device={device} />
      ) : null}
    </>
  )
}

/** A person's confirmation can be taken back (an admin): beside the verification it changed. */
export function UndoConfirm({ f }: { f: FindingDetail }) {
  return canUndo(f) ? <UndoButton f={f} size="sm" /> : null
}

/** What an AI decided about this finding, once: its label (the reading's source or the product it chose, details behind the ⓘ), then
 *  "Reject" and, for a product its package metadata named, "Confirm product". Nothing for a finding no AI touched. */
export function AiDecision({ f, view }: { f: Pick<FindingDetail, 'id' | 'status'> & Partial<Pick<FindingDetail, 'asset'>>; view: View | undefined }) {
  const check = view?.ai_check ?? null
  // the device the finding is on: what a decision here did is said of it
  const device = f.asset ? { id: f.asset.id, name: f.asset.name } : undefined
  const identity = view?.identity ?? null
  if (!check && !identity) return null
  const open = isOpen(f.status)
  return (
    <div className="flex flex-wrap items-center gap-x-3 gap-y-2" data-testid="ai-decision">
      {check ? <AiCheckedBadge check={check} /> : null}
      {identity ? <AiIdentityBadge identity={identity} /> : null}
      <span className="flex flex-wrap items-center gap-2">
        {identity && (open || identity.confirmed) ? <AiIdentityConfirm findingId={f.id} identity={identity} device={device} /> : null}
        <NotRight findingId={f.id} view={view} open={open} device={device} />
      </span>
    </div>
  )
}

/** The one way to take back an AI decision: the reading (the finding closes on every device of the line, the CVE is maybe affected again)
 *  or the product it chose (the findings resting on it close; never offered for this software again). */
function NotRight({ findingId, view, open, device }: { findingId: string; view: View | undefined; open: boolean; device?: OutcomeDevice }) {
  const { t } = useTranslation('findings')
  const can = useCan('operator')
  const reject = useRejectProposal()
  const rejectId = useRejectIdentity()
  const say = useOutcomeWords()
  const check = view?.ai_check
  const identity = view?.identity
  const reading = check?.reading && !check.rejected ? check : null
  const product = identity && (open || identity.confirmed) ? identity : null
  if (!reading && !product) return null
  const need = can ? undefined : t('common:needRole', { role: t('common:role.operator') })
  const host = reading?.reading?.host ?? t('possible.chip.theRecord')
  const community = reading ? isCommunity(reading) : false
  const rejectReading = () => reading && reject.mutate({ key: reading.key }, { onSuccess: (r) => say.toast(r.outcome, { said: t('possible.aiReadRejected'), device }), onError: (e) => toast.error(errorText(e)) })
  const rejectProduct = () => product && rejectId.mutate({ id: findingId }, { onSuccess: (r) => say.toast(r.outcome, { said: t('identity.rejected', { title: product.title }), device }), onError: (e) => toast.error(errorText(e)) })
  const busy = reject.isPending || rejectId.isPending
  if (reading && product) {
    return (
      <DropdownMenu>
        <DropdownMenuTrigger asChild>
          <Button size="sm" disabled={!can} title={need} busy={busy} busyLabel={t('common:busy.saving')}>{t('foundByAi.notRight')}<ChevronDown aria-hidden /></Button>
        </DropdownMenuTrigger>
        <DropdownMenuContent align="end">
          {/* busy-guard: the trigger above shows the wait */}
          <DropdownMenuItem onSelect={rejectReading}>{t(community ? 'notRight.community' : 'notRight.reading', { host })}</DropdownMenuItem>
          {/* busy-guard: the trigger above shows the wait */}
          <DropdownMenuItem onSelect={rejectProduct}>{t('notRight.product', { title: product.title })}</DropdownMenuItem>
        </DropdownMenuContent>
      </DropdownMenu>
    )
  }
  return (
    <Button size="sm" disabled={!can} busy={busy} busyLabel={t('common:busy.saving')}
      title={need ?? (reading ? t(community ? 'foundByAi.communityNotRightHow' : 'foundByAi.notRightHow') : t('notRight.productHow', { title: product!.title }))}
      aria-label={reading ? t(community ? 'possible.communityReject' : 'possible.aiReadReject', { host }) : t('identity.rejectOf', { title: product!.title })}
      onClick={reading ? rejectReading : rejectProduct}>{t('foundByAi.notRight')}</Button>
  )
}
