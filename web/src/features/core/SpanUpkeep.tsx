import { useState, type ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import { toast } from 'sonner'
import { Notice } from '@/components/common/PageHeader'
import { InfoTip } from '@/components/common/InfoTip'
import { Button } from '@/components/ui/button'
import { Dialog, DialogClose, DialogContent, DialogFooter } from '@/components/ui/dialog'
import { Field, Select } from '@/components/ui/input'
import { errorText } from '@/lib/errorText'
import { fmtRelative } from '@/lib/format'
import { useNetworkActions } from './api'
import { useGate } from './parts'
import type { NetworkState, SpanOS } from './types'

/** Which words say what the box does about its SPAN port (the keys under network.span.upkeep). */
const BLOCKED_KINDS = ['not_applied', 'host_error', 'edited', 'newer_file', 'consent', 'no_reference', 'needs_choice', 'owner_unknown', 'rule_ineffective', 'configured', 'no_hw_address', 'management'] as const
type Kind = 'restoring' | 'card_missing' | 'contested' | 'has_address' | 'released' | 'role' | 'card_blocked' | (typeof BLOCKED_KINDS)[number]
function kindOf(os: SpanOS): Kind {
  if (os.status === 'blocked') {
    if (os.reason === 'role_vm' || os.reason === 'role_container') return 'role'
    return BLOCKED_KINDS.find((k) => k === os.reason) ?? 'card_blocked'
  }
  return os.status === 'restoring' || os.status === 'card_missing' || os.status === 'contested' || os.status === 'has_address' || os.status === 'released' ? os.status : 'restoring'
}

/** Is there something to say instead of the traffic numbers: the box is setting the saved card up again, or cannot. */
export const upkeepProblem = (os: SpanOS | null): os is SpanOS => !!os && os.status !== 'ok' && os.status !== 'healed'

/**
 * The one SPAN status block. While the box keeps the saved card in order it shows the traffic verdict (children), with a line under it
 * when the box put the setting back by itself; while it does not, it shows what is wrong, one sentence, at most one button, and the
 * detail behind the info mark, and the traffic numbers stay away (they would describe a card that is not set up).
 */
export function SpanStatusBlock({ d, children }: { d: NetworkState; children: ReactNode }) {
  const { t } = useTranslation('core')
  const gate = useGate('admin')
  const { reapply } = useNetworkActions()
  const [choose, setChoose] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const os = d.span_os
  if (!os) return <>{children}</>
  const card = os.card ?? d.span.interface ?? ''
  if (os.status === 'healed' && os.since) {
    return (
      <>
        {children}
        <div className="-mt-3 flex items-center gap-1" data-testid="span-healed">
          <p className="text-meta text-muted">{t('network.span.upkeep.healed.text', { card, when: fmtRelative(os.since) })}</p>
          <InfoTip topic={t('network.span.verdict.ok.title')}>{t('network.span.upkeep.healed.info')}</InfoTip>
        </div>
      </>
    )
  }
  if (!upkeepProblem(os)) return <>{children}</>
  const kind = kindOf(os)
  const blockText = d.interfaces.find((i) => i.name === card)?.span_block ?? ''
  const title = t(`network.span.upkeep.${kind}.title`, { card })
  const role = os.reason === 'role_container' ? t('network.span.upkeep.role.container') : t('network.span.upkeep.role.vm')
  const text = kind === 'card_blocked' ? blockText : t(`network.span.upkeep.${kind}.text`, { card, role })
  const infoKey = `network.span.upkeep.${kind}.info`
  const info = t(infoKey, { card, mac: os.mac ?? '', defaultValue: '' })
  const act = os.action
  const run = (anyway = false) => {
    setError(null)
    reapply.mutate(anyway ? { anyway: true } : undefined, { onSuccess: () => toast.success(t('network.span.upkeep.reapplied', { card })), onError: (er) => setError(String((er as Error).message ?? er)) })
  }
  return (
    <>
      <Notice tone={kind === 'restoring' ? 'off' : 'warn'} role="status" className="mb-0" title={title} data-testid="span-upkeep" info={info || undefined}
        actions={act === 'reapply' || act === 'take_back' || act === 'manage_again'
          ? <Button disabled={gate.disabled} busy={reapply.isPending} busyLabel={t('common:busy.applying')} title={gate.title} onClick={() => run()}>{t(act === 'reapply' ? 'network.span.upkeep.reapply' : act === 'manage_again' ? 'network.span.upkeep.manageAgain' : 'network.span.upkeep.takeBack')}</Button>
          : act === 'use_anyway'
            ? <>
              <Button disabled={gate.disabled} busy={reapply.isPending} busyLabel={t('common:busy.applying')} title={gate.title} onClick={() => run(true)}>{t('network.span.upkeep.useAnyway')}</Button>
              <Button variant="link" disabled={gate.disabled} title={gate.title} onClick={() => setChoose(true)}>{t('network.span.upkeep.choose')}</Button>
            </>
            : act === 'choose_card'
              ? <Button disabled={gate.disabled} title={gate.title} onClick={() => setChoose(true)}>{t('network.span.upkeep.choose')}</Button>
              : undefined}>
        {text}
      </Notice>
      {error ? <Notice tone="danger" role="alert" className="mb-0" title={error} /> : null}
      {choose ? <ChooseCardDialog d={d} current={card} onClose={() => setChoose(false)} /> : null}
    </>
  )
}

/**
 * Stop managing, behind the info mark of the status line: a text button that opens a confirmation dialog (never inline). Shown only while
 * the box keeps the card set up on a box whose network is set outside Vedette.
 */
export function StopManaging({ d }: { d: NetworkState }) {
  const { t } = useTranslation('core')
  const gate = useGate('admin')
  const { release } = useNetworkActions()
  const [open, setOpen] = useState(false)
  const os = d.span_os
  if (!d.unmanaged || !os || (os.status !== 'ok' && os.status !== 'healed')) return null
  const card = os.card ?? d.span.interface ?? ''
  return (
    <>
      <InfoTip topic={t('network.span.upkeep.stop.topic')}>
        <span>{t('network.span.upkeep.stop.info', { card })}</span>
        <Button variant="link" size="sm" disabled={gate.disabled} title={gate.title} onClick={() => setOpen(true)}>{t('network.span.upkeep.stop.button')}</Button>
      </InfoTip>
      {open ? (
        <Dialog open onOpenChange={(o) => { if (!o) setOpen(false) }}>
          <DialogContent title={t('network.span.upkeep.stop.title', { card })} description={t('network.span.upkeep.stop.text')}>
            <DialogFooter error={release}>
              <DialogClose asChild><Button>{t('network.span.upkeep.dialog.cancel')}</Button></DialogClose>
              <Button variant="primary" busy={release.isPending} busyLabel={t('common:busy.applying')}
                onClick={() => release.mutate(undefined, { onSuccess: () => { toast.success(t('network.span.upkeep.stop.done', { card })); setOpen(false) } })}>{t('network.span.upkeep.stop.confirm')}</Button>
            </DialogFooter>
          </DialogContent>
        </Dialog>
      ) : null}
    </>
  )
}

/** The one-time notice that an update made the box keep its network cards set up; dismissing it is stored on the box. */
export function UpdateNotice({ d }: { d: NetworkState }) {
  const { t } = useTranslation('core')
  const gate = useGate('admin')
  const { dismissNotice } = useNetworkActions()
  if (!d.update_notice) return null
  return (
    <Notice tone="accent" role="status" className="mb-0" title={t('network.span.notice.title')} data-testid="network-update-notice"
      actions={<Button disabled={gate.disabled} busy={dismissNotice.isPending} busyLabel={t('common:busy.saving')} title={gate.title} onClick={() => dismissNotice.mutate(undefined, { onError: (e) => toast.error(errorText(e)) })}>{t('network.span.notice.dismiss')}</Button>}>
      {t('network.span.notice.text')}
    </Notice>
  )
}

/** Another card for the SPAN port: the form's own rules (the management card and a card with a span_block are shown and disabled). */
export function ChooseCardDialog({ d, current, onClose }: { d: NetworkState; current: string; onClose: () => void }) {
  const { t } = useTranslation('core')
  const { span } = useNetworkActions()
  const others = d.interfaces.filter((i) => i.name !== current)
  const usable = others.filter((i) => i.role !== 'management' && !i.span_block)
  const [pick, setPick] = useState(usable[0]?.name ?? '')
  return (
    <Dialog open onOpenChange={(o) => { if (!o) onClose() }}>
      <DialogContent title={t('network.span.upkeep.dialog.title')} description={t('network.span.upkeep.dialog.text')}>
        {usable.length ? (
          <Field label={t('network.span.upkeep.dialog.label')} htmlFor="span-choose">
            <Select id="span-choose" value={pick} onChange={(e) => setPick(e.target.value)}>
              {others.map((i) => (
                <option key={i.name} value={i.name} disabled={i.role === 'management' || !!i.span_block}>{i.name}{i.role === 'management' ? ` ${t('network.span.isManagement')}` : i.span_block ? ` (${i.span_block})` : ''}</option>
              ))}
            </Select>
          </Field>
        ) : <p className="text-sm text-muted">{t('network.span.upkeep.dialog.none')}</p>}
        <DialogFooter error={span}>
          <DialogClose asChild><Button>{t('network.span.upkeep.dialog.cancel')}</Button></DialogClose>
          <Button variant="primary" disabled={!pick || !usable.length} busy={span.isPending} busyLabel={t('common:busy.saving')}
            onClick={() => span.mutate({ ...d.span, enabled: true, interface: pick }, { onSuccess: () => { toast.success(t('network.span.saved')); onClose() } })}>{t('network.span.upkeep.dialog.use')}</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
