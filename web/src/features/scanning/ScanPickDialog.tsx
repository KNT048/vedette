import { useId, useState } from 'react'
import { Link } from 'react-router'
import { useTranslation } from 'react-i18next'
import { Notice } from '@/components/common/PageHeader'
import { InfoTip } from '@/components/common/InfoTip'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import { Dialog, DialogContent, DialogFooter, type DialogFailure } from '@/components/ui/dialog'
import { Label } from '@/components/ui/input'
import { useConfirmScope } from './api'
import type { Safety } from './types'

/** One device the dialog names: its name, address and, for a device that needs consent or will not be scanned, why. */
export type PickEntry = { id: string; label: string; ip?: string; why?: string; /** Where the person changes what keeps it out (a device set to never scan: its page). */ link?: string }

/** What the person chose: whether the devices that need consent go (with override), whether they are included in the automatic scans
 *  too, and (vulnerability checks) the devices checked only on a person's own pick that were ticked here. */
export type PickChoice = { consent: boolean; include: boolean; picked: string[] }

type Pressed = 'once' | 'include' | 'skip' | 'rest'

/**
 * The one consent dialog of a person's pick (S-INV-1, S-SCAN-1): "Check this device now", "Scan selected (N)", the finding page's and
 * the Sources row's check, and the vulnerability checks of a selection or of one device. It opens only when something needs a word:
 * devices outside the automatic scans (each with why: outside your networks, added by hand, turned off, paused), devices that will not
 * be scanned whatever is said (the box, no address, excluded, ignored, never scan, not local), and the commitment when it is not given
 * (its tick, here). Scan once sends the devices with the person's consent for this run only; Scan and include also turns their network
 * scan on afterwards; Don't scan these sends the rest. Closing it cancels. A run takes at most `max` devices: the dialog says so
 * instead of cutting the list. Failures show in the dialog (DialogFooter), never only in a toast.
 */
export function ScanPickDialog({ open, onOpenChange, mode, count, go, consent, blocked, pick = [], gentle, max, safety, discoveryOff = false, canConsent = true, failures = [], onRun }: {
  open: boolean
  onOpenChange: (v: boolean) => void
  mode: 'nmap' | 'vuln'
  /** Every device the person ticked (the button's count). */
  count: number
  /** Devices scanned as they are. */
  go: string[]
  consent: PickEntry[]
  blocked: PickEntry[]
  /** Vulnerability checks of a selection: devices checked only when a person ticks them by name (fragile, not classified, the box). */
  pick?: PickEntry[]
  /** A device that needs consent is fragile or of unknown kind: it gets the gentle scan, and stays gentle once included. */
  gentle: boolean
  max: number
  /** The block as read when the commitment is not given: the tick shows here and is saved before the run. */
  safety?: Safety | null
  /** Network discovery is off: nothing can run from here; the dialog points at the switch. */
  discoveryOff?: boolean
  /** The person may consent (an administrator): otherwise the devices that need it are named for an admin, with no button for them,
   *  and the rest still runs. */
  canConsent?: boolean
  failures?: DialogFailure[]
  /** Starts the run (and the inclusion); resolves when it is queued, rejects with the failure the footer shows. */
  onRun: (c: PickChoice) => Promise<unknown>
}) {
  const { t } = useTranslation(['scanning', 'inventory'])
  const id = useId()
  const confirm = useConfirmScope()
  const [ticked, setTicked] = useState(false)
  const [picked, setPicked] = useState<Set<string>>(new Set())
  const [pressed, setPressed] = useState<Pressed | null>(null)
  const needsTick = !!safety && !safety.scope.confirmed_at
  const chosen = pick.filter((p) => picked.has(p.id)).map((p) => p.id)
  const rest = go.length + chosen.length
  const offer = canConsent && consent.length > 0 // the consent buttons: an administrator's
  const all = rest + (offer ? consent.length : 0)
  const tooMany = (n: number) => n > max
  const stopped = discoveryOff || (needsTick && !ticked)
  async function press(which: Pressed) {
    setPressed(which)
    try {
      if (needsTick && safety) await confirm.mutateAsync(safety)
      await onRun({ consent: which === 'once' || which === 'include', include: which === 'include', picked: chosen })
    } catch {
      // the footer shows the failure (the confirmation's or the run's); the dialog stays open on the person's choice
    } finally {
      setPressed(null)
    }
  }
  const busy = pressed !== null
  const limit = tooMany(offer ? all : rest) ? t('pick.tooMany', { max, count: offer ? all : rest }) : null
  return (
    <Dialog open={open} onOpenChange={(v) => { if (!busy) onOpenChange(v) }}>
      <DialogContent wide title={mode === 'vuln' ? t('pick.titleVuln') : t('pick.titleNmap', { count })}
        description={consent.length ? t('pick.description') : blocked.length ? t('pick.descriptionBlocked') : t('pick.descriptionBox')}>
        <div className="grid gap-4">
          {consent.length ? (
            <Group title={t('pick.consentTitle', { count: consent.length })} info={canConsent ? t('pick.consentInfo') : t('pick.consentAdmin')} entries={consent} testId="pick-consent" />
          ) : null}
          {blocked.length ? (
            <Group title={t('pick.blockedTitle', { count: blocked.length })} entries={blocked} testId="pick-blocked" />
          ) : null}
          {pick.length ? (
            <fieldset className="grid gap-1.5" data-testid="pick-own">
              <legend className="mb-1 text-sm font-medium">{t('pick.ownTitle', { count: pick.length })}</legend>
              {pick.map((p) => (
                <span key={p.id} className="inline-flex items-center gap-2">
                  <Checkbox id={`${id}-${p.id}`} checked={picked.has(p.id)} onCheckedChange={(v) => setPicked((s) => { const n = new Set(s); if (v === true) n.add(p.id); else n.delete(p.id); return n })} />
                  <Label htmlFor={`${id}-${p.id}`} className="font-normal">{p.label}{p.ip ? <span className="text-muted tabular-nums"> · {p.ip}</span> : null}</Label>
                </span>
              ))}
            </fieldset>
          ) : null}
          {go.length && (consent.length || blocked.length || pick.length) ? <p className="text-meta text-muted" data-testid="pick-go">{t('pick.goLine', { count: go.length })}</p> : null}
          {offer && gentle ? <p className="text-meta text-muted">{t('pick.gentle')}</p> : null}
          {needsTick ? (
            <div className="grid gap-1.5 rounded-md bg-subtle px-3 py-2.5" data-testid="pick-scope">
              <p className="text-sm font-medium">{t('pick.scopeTitle')}</p>
              <div className="flex items-start gap-3">
                <Checkbox id={`${id}-tick`} className="mt-0.5" checked={ticked} onCheckedChange={(v) => setTicked(v === true)} />
                <Label htmlFor={`${id}-tick`} className="font-normal">{t('inventory:scope.confirm')}</Label>
                <InfoTip topic={t('inventory:scope.title')}>{t('inventory:scope.asIs')}</InfoTip>
              </div>
            </div>
          ) : null}
          {discoveryOff ? (
            <Notice tone="warn" className="mb-0" title={t('pick.discoveryOff')}
              actions={<Link to="/scans?tab=engines#engine-nmap-discovery-switch" className="link" onClick={() => onOpenChange(false)}>{t('scanNow.turnOnDiscovery')}</Link>} />
          ) : null}
          {limit ? <p role="status" className="text-meta text-warn">{limit}</p> : null}
          {all === 0 ? <p className="text-meta text-muted">{t('pick.none')}</p> : null}
          <DialogFooter error={[confirm, ...failures]}>
            {offer && rest > 0 ? (
              <Button disabled={busy || stopped || tooMany(rest)} busy={pressed === 'skip'} busyLabel={t('common:busy.starting')} onClick={() => void press('skip')}>{t('pick.skip')}</Button>
            ) : null}
            {offer ? (
              <>
                <Button disabled={busy || stopped || tooMany(all)} busy={pressed === 'include'} busyLabel={t('common:busy.starting')} onClick={() => void press('include')}>{t('pick.include')}</Button>
                <Button variant="primary" disabled={busy || stopped || tooMany(all)} busy={pressed === 'once'} busyLabel={t('common:busy.starting')} onClick={() => void press('once')}>{t('pick.once')}</Button>
              </>
            ) : rest > 0 ? (
              <Button variant="primary" disabled={busy || stopped || tooMany(rest)} busy={pressed === 'rest'} busyLabel={t('common:busy.starting')} onClick={() => void press('rest')}>
                {blocked.length || consent.length ? t('pick.rest', { count: rest }) : t('pick.scan', { count: rest })}
              </Button>
            ) : null}
          </DialogFooter>
        </div>
      </DialogContent>
    </Dialog>
  )
}

function Group({ title, info, entries, testId }: { title: string; info?: string; entries: PickEntry[]; testId: string }) {
  const { t } = useTranslation('scanning')
  return (
    <section className="grid gap-1.5" data-testid={testId}>
      <h3 className="flex items-center gap-1 text-sm font-medium">{title}{info ? <InfoTip topic={title}>{info}</InfoTip> : null}</h3>
      <ul className="grid max-h-64 gap-1 overflow-y-auto rounded-md border border-rule p-2">
        {entries.map((e) => (
          <li key={e.id} className="flex flex-wrap items-baseline gap-x-2 text-sm">
            <span className="font-medium">{e.label}</span>
            {e.ip ? <span className="text-meta text-muted tabular-nums">{e.ip}</span> : null}
            {e.why ? <span className="text-meta text-muted">{e.why}</span> : null}
            {e.link ? <Link to={e.link} className="text-meta link">{t('pick.neverLink')}</Link> : null}
          </li>
        ))}
      </ul>
    </section>
  )
}
