import { useState, type ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import { toast } from 'sonner'
import { Notice } from '@/components/common/PageHeader'
import { InfoTip } from '@/components/common/InfoTip'
import { Button } from '@/components/ui/button'
import { Dialog, DialogClose, DialogContent, DialogFooter } from '@/components/ui/dialog'
import { Field, Select } from '@/components/ui/input'
import { fmtRelative } from '@/lib/format'
import { useNetworkActions } from './api'
import { useGate } from './parts'
import type { NetworkState, SpanOS } from './types'

/** Which words say what the box does about its SPAN port (the keys under network.span.upkeep). */
function kindOf(os: SpanOS): 'restoring' | 'card_missing' | 'not_applied' | 'host_error' | 'edited' | 'newer_file' | 'contested' | 'has_address' | 'card_blocked' {
  if (os.status === 'blocked') return os.reason === 'not_applied' || os.reason === 'host_error' || os.reason === 'edited' || os.reason === 'newer_file' ? os.reason : 'card_blocked'
  return os.status === 'restoring' || os.status === 'card_missing' || os.status === 'contested' || os.status === 'has_address' ? os.status : 'restoring'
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
  const text = kind === 'card_blocked' ? blockText : t(`network.span.upkeep.${kind}.text`, { card })
  const infoKey = `network.span.upkeep.${kind}.info`
  const info = t(infoKey, { card, mac: os.mac ?? '', defaultValue: '' })
  const act = os.action
  const run = () => {
    setError(null)
    reapply.mutate(undefined, { onSuccess: () => toast.success(t('network.span.upkeep.reapplied', { card })), onError: (er) => setError(String((er as Error).message ?? er)) })
  }
  return (
    <>
      <Notice tone={kind === 'restoring' ? 'off' : 'warn'} role="status" className="mb-0" title={title} data-testid="span-upkeep" info={info || undefined}
        actions={act === 'reapply' || act === 'take_back'
          ? <Button disabled={gate.disabled} busy={reapply.isPending} busyLabel={t('common:busy.applying')} title={gate.title} onClick={run}>{t(act === 'reapply' ? 'network.span.upkeep.reapply' : 'network.span.upkeep.takeBack')}</Button>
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
