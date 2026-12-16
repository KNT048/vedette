import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Dialog, DialogContent, DialogFooter, DialogClose, type DialogFailure } from '@/components/ui/dialog'
import { Button } from '@/components/ui/button'
import { RadioGroup, RadioItem } from '@/components/ui/checkbox'
import { useCan } from '@/lib/session'
import { fmtRelative } from '@/lib/format'

type AgentChoice = 'keep' | 'stop'

/** A device seen within this long is one a person most likely still wants to know about: the dialog steers to Ignore. */
const RECENT_MS = 24 * 3600 * 1000

/** When a sensor last saw the device: null for one added by hand that nothing has bound a card to (its last_seen is when it was added). */
export const seenAtOf = (a: { origin: string; mac: string | null; last_seen: string }) => (a.origin === 'discovered' || a.mac ? a.last_seen : null)

/** Confirm removing a device from the inventory (nothing is deleted on the real network). Removing deletes it and everything known
 *  about it; nothing keeps it out: seen again it is a new device under To review. `seenAt`: when a sensor or agent last saw it (null
 *  for a device nobody saw); within 24 hours the primary button is Ignore (known, not watched) and removing is "Remove anyway".
 *  `noMac`: a device with no card address (a routed network) comes back at every network sweep. `agent`: an osquery agent is bound to
 *  the device, so the person chooses whether to stop it too (an administrator's choice) or remove the device only, and the dialog
 *  says what each does. `error`: the mutation `onConfirm` runs; a refusal shows in the dialog, which the caller closes only on success. */
export function DeleteDialog({ open, onOpenChange, name, findings, pending, onConfirm, onIgnore, error, agent = false, noMac = false, seenAt = null, returns = true }: {
  open: boolean; onOpenChange: (o: boolean) => void; name: string; findings: number; pending: boolean; onConfirm: (agent?: AgentChoice) => void
  onIgnore?: () => void; error?: DialogFailure; agent?: boolean; noMac?: boolean; seenAt?: string | null
  /** false for a device that is only a declared software list: nothing senses it, so nothing brings it back. */
  returns?: boolean
}) {
  const { t } = useTranslation('inventory')
  const admin = useCan('admin')
  const [choice, setChoice] = useState<AgentChoice>(admin ? 'stop' : 'keep')
  const recent = !!onIgnore && !!seenAt && Date.now() - new Date(seenAt).getTime() < RECENT_MS
  const comes = !returns ? null : recent ? t('delete.seenRecently', { when: fmtRelative(seenAt) }) : noMac ? t('delete.comesBackSweep') : t('delete.comesBack')
  const removeLabel = agent && choice === 'stop' ? t('delete.agentStop') : recent ? t('delete.removeAnyway') : t('delete.confirm')
  const remove = <Button variant={recent ? 'secondary' : 'danger'} busy={pending} busyLabel={t('common:busy.deleting')} onClick={() => onConfirm(agent ? choice : undefined)}>{removeLabel}</Button>
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent title={t('delete.title', { name })} description={<>{t('delete.body')} {comes}{findings > 0 ? <strong className="mt-2 block font-medium text-ink">{t('delete.findings', { count: findings })}</strong> : null}</>}
        info={<><p>{t('delete.bodyInfo')}</p>{findings > 0 ? <p>{t('delete.findingsInfo')}</p> : null}</>}>
        {agent ? (
          <fieldset className="grid gap-2" data-testid="delete-agent-choice">
            <legend className="mb-1 text-sm font-medium">{t('delete.agentTitle')}</legend>
            <RadioGroup value={choice} onValueChange={(v) => setChoice(v as AgentChoice)} aria-label={t('delete.agentTitle')}>
              {(['stop', 'keep'] as const).map((c) => (
                <div key={c} className="flex items-start gap-2.5">
                  <RadioItem id={`delete-agent-${c}`} value={c} className="mt-1" disabled={c === 'stop' && !admin} />
                  <label htmlFor={`delete-agent-${c}`} className="grid text-sm">
                    <span className="font-medium">{t(c === 'stop' ? 'delete.agentStop' : 'delete.agentKeep')}</span>
                    <span className="text-meta text-muted">{c === 'stop' && !admin ? t('delete.agentStopAdmin') : t(c === 'stop' ? 'delete.agentStopBody' : 'delete.agentKeepBody')}</span>
                  </label>
                </div>
              ))}
            </RadioGroup>
          </fieldset>
        ) : null}
        <DialogFooter error={error}>
          <DialogClose asChild><Button>{t('common:cancel')}</Button></DialogClose>
          {recent ? <>{remove}<Button variant="primary" onClick={onIgnore}>{t('pending.ignore')}</Button></> : remove}
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
