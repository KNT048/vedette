import { useEffect, useRef, useState } from 'react'
import { Link } from 'react-router'
import { useTranslation } from 'react-i18next'
import { toast } from 'sonner'
import { Trash2 } from 'lucide-react'
import { Drawer } from '@/components/common/Drawer'
import { ErrorState } from '@/components/common/States'
import { useSchedule } from '@/components/schedule/api'
import { intervalProblem, toDraft, toRule, toSave, type Draft } from '@/components/schedule/rule'
import { fieldError, orgZoneOf, ScheduleFields } from '@/components/schedule/ScheduleFields'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogFooter } from '@/components/ui/dialog'
import { Label } from '@/components/ui/input'
import { Switch } from '@/components/ui/switch'
import { useCan } from '@/lib/session'
import { useRemoveAutoScan, useSaveAutoScan, useSaveDeepSettings } from './api'
import { fmtStart } from './node'
import { FailureLine, useFailureOf, type Failure } from './ScanDrawer'
import { ackNeeded, checksOf, fromAuto, fromDeep, ScanSetup, targetChanged, useSetupForm } from './ScanSetup'
import type { AutoScanEdit, TargetNode } from './types'

/** When new automatic scans start: weekly on Monday at 02:30, inside the box's scan window. */
const FIRST_WHEN: Partial<Draft> = { freq: 'weekly', weekdays: [1], at: '02:30', window: 'global' }

/**
 * "Automatic scans for {value}". The first setup is two steps (1 Checks: every risky group off, OpenVAS on; 2 When: weekly on Monday at
 * 02:30 in the scan window, with the next start times the box works out) ending in Turn on automatic scans; a change is the same drawer
 * on one page, with On/Off at the top and Remove automatic scans at the bottom. Turning denial of service, password guessing or
 * data-changing checks on asks for the sentence to be ticked first. The success line uses the box's answer (the next start, or why it
 * will not run); a refusal stays in the drawer above its buttons.
 */
export function AutoScanDrawer({ node, open, onClose }: { node: TargetNode; open: boolean; onClose: () => void }) {
  return open ? <AutoScanBody node={node} onClose={onClose} /> : null
}

function AutoScanBody({ node, onClose }: { node: TargetNode; onClose: () => void }) {
  const { t } = useTranslation('exposure')
  const admin = useCan('admin')
  // fixed for this opening: the answer of a save or a removal changes the node before the drawer closes
  const [first] = useState(() => node.auto_scan.state === 'none')
  const q = useSchedule(node.schedule_key)
  const save = useSaveAutoScan(node.id)
  const saveDeep = useSaveDeepSettings(node.id)
  const remove = useRemoveAutoScan(node.id)
  const failureOf = useFailureOf()
  const form = useSetupForm(() => fromAuto(node))
  const [enabled, setEnabled] = useState(node.auto_scan.state !== 'off')
  const [ticked, setTicked] = useState(false)
  const [step, setStep] = useState<1 | 2>(1)
  const [draft, setDraft] = useState<Draft | null>(null)
  const [failure, setFailure] = useState<Failure | null>(null)
  const [ruleError, setRuleError] = useState<unknown>(null)
  const [removing, setRemoving] = useState(false)
  const s = q.data
  const zone = s ? orgZoneOf(s) : ''
  if (s && draft === null) setDraft(first ? { ...toDraft(s, zone), ...FIRST_WHEN } : toDraft(s, zone))
  const needAck = ackNeeded(form.value, node)
  const waitAck = needAck && !ticked && (first || enabled) // turning automatic scans off runs nothing: it never waits for the tick
  const busy = save.isPending || saveDeep.isPending
  const close = () => { if (!busy) onClose() }
  const title = t('auto.drawerTitle', { value: node.value })
  // each step's heading takes focus when it shows, so a screen reader hears where the person is
  const moved = useRef(false)
  useEffect(() => { if (moved.current) document.getElementById(step === 1 ? 'auto-setup-checks' : 'auto-when-title')?.focus(); moved.current = true }, [step])

  function next() {
    setFailure(null)
    if (form.commit()) setStep(2)
  }
  function savedText(n: TargetNode): { ok: boolean; text: string } {
    const a = n.auto_scan
    if (a.state === 'off') return { ok: true, text: t('auto.toast.off', { value: n.value }) }
    if (a.light === 'ok' && a.next_at) return { ok: true, text: t(first ? 'auto.toast.on' : 'auto.toast.saved', { value: n.value, time: fmtStart(a.next_at) }) }
    return { ok: false, text: t('auto.toast.held', { value: n.value, reason: a.reason ?? '' }) }
  }
  async function submit() {
    setFailure(null)
    setRuleError(null)
    const v = form.commit()
    if (!v) { setStep(1); return } // a typed port or path is refused under its field
    if (!s || !draft || waitAck) return
    if (intervalProblem(draft, s.limits)) return // the field says why; nothing is sent
    let saved = false
    // the target's own settings are saved first when they changed, or when the stored ones cannot be read (every scan waits for that)
    if (targetChanged(v, node.deep_settings) || node.deep_settings.problem) {
      const d = fromDeep(node.deep_settings)
      try { await saveDeep.mutateAsync({ ...d, speed: v.speed, skip_ports: v.skip_ports, skip_paths: v.skip_paths, report_email: v.report_email }); saved = true } catch (e) { setFailure(failureOf(e)); return }
    }
    const body: AutoScanEdit = {
      enabled: first || enabled, paused_until: toSave(draft, zone).paused_until ?? null, rule: toRule(draft, zone), checks: checksOf(v),
      ...(needAck && ticked ? { risk_ack_version: node.risk_ack_notice.version } : {}),
    }
    save.mutate(body, {
      onSuccess: (n) => { const r = savedText(n); if (r.ok) toast.success(r.text); else toast.warning(r.text); onClose() },
      onError: (e) => {
        const f = failureOf(e)
        if (fieldError(e)) setRuleError(e) // said at the field of the When part
        if (saved) setFailure({ ...f, message: t('auto.targetSavedNot', { reason: f.message }) })
        else if (!fieldError(e)) setFailure(f)
      },
    })
  }

  const checks = <ScanSetup form={form} mode="automatic" readOnly={!admin} node={node} idPrefix="auto-setup" ack={{ ticked, onTick: setTicked }} />
  const when = (
    <section className="grid gap-4" aria-labelledby="auto-when-title">
      <h3 id="auto-when-title" tabIndex={-1} className="text-sm font-semibold outline-none">{t('auto.stepWhen')}</h3>
      {draft?.window === 'global' ? <p className="text-meta text-muted">{t('auto.window')} <Link className="link" to="/scans?tab=policy#window">{t('auto.windowLink')}</Link></p> : null}
      {q.error ? <ErrorState error={q.error} onRetry={() => void q.refetch()} />
        : s && draft ? <ScheduleFields schedule={s} draft={draft} onChange={(d) => { setDraft(d); setRuleError(null) }} error={ruleError} idPrefix="auto-when" onOff={false} disabled={!admin || (!first && !enabled)} />
          : <p role="status" className="text-meta text-muted">{t('common:loading')}</p>}
    </section>
  )
  const blocked = node.blocked ? <p className="text-meta text-warn">{t(`auto.blocked.${node.blocked}`, { value: node.value })}</p> : null

  return (
    <Drawer open onOpenChange={(o) => { if (!o) close() }} title={title} label={title} wide
      meta={first ? <span className="text-meta text-muted" aria-live="polite">{t('auto.step', { n: step })}</span> : null}
      footer={<>
        <FailureLine failure={failure} />
        {waitAck ? <p id="auto-ack-why" className="basis-full text-meta text-muted">{t('setup.ack.hint')}</p> : null}
        {first && step === 2 ? <Button disabled={busy} onClick={() => setStep(1)}>{t('common:back')}</Button> : <Button disabled={busy} onClick={close}>{t('common:cancel')}</Button>}
        {first && step === 1
          ? <Button variant="primary" disabled={waitAck || !admin} aria-describedby={waitAck ? 'auto-ack-why' : undefined} onClick={next}>{t('auto.nextButton')}</Button>
          : <Button variant="primary" disabled={waitAck || !admin || !draft} aria-describedby={waitAck ? 'auto-ack-why' : undefined} busy={busy} busyLabel={t('common:busy.saving')} onClick={() => void submit()}>{first ? t('auto.turnOn') : t('common:save')}</Button>}
      </>}>
      <div className="grid gap-7 px-5 pt-4 pb-8">
        {blocked}
        {first ? (step === 1 ? checks : when) : (
          <>
            <div className="grid gap-1">
              <div className="flex items-center gap-3">
                <Switch id="auto-on" checked={enabled} disabled={!admin} onCheckedChange={setEnabled} aria-describedby="auto-on-hint" />
                <Label htmlFor="auto-on">{t('auto.on')}</Label>
              </div>
              <p id="auto-on-hint" className="text-meta text-muted">{t(enabled ? 'auto.onHint' : 'auto.offHint')}</p>
            </div>
            {checks}
            {when}
            <section className="grid justify-items-start gap-2 border-t border-rule pt-5" aria-labelledby="auto-remove-title">
              <h3 id="auto-remove-title" className="text-sm font-semibold">{t('auto.remove.heading')}</h3>
              <p className="text-meta text-muted">{t('auto.remove.hint')}</p>
              <Button variant="danger" disabled={!admin} onClick={() => setRemoving(true)}><Trash2 />{t('auto.remove.button')}</Button>
            </section>
          </>
        )}
      </div>
      <Dialog open={removing} onOpenChange={(o) => { if (!remove.isPending) setRemoving(o) }}>
        <DialogContent title={t('auto.remove.title', { value: node.value })} description={t('auto.remove.body')}>
          <DialogFooter error={remove}>
            <Button disabled={remove.isPending} onClick={() => setRemoving(false)}>{t('common:cancel')}</Button>
            <Button variant="danger" busy={remove.isPending} busyLabel={t('common:busy.removing')}
              onClick={() => remove.mutate(undefined, { onSuccess: (n) => { toast.success(t('auto.remove.toast', { value: n.value })); setRemoving(false); onClose() } })}>
              {t('auto.remove.button')}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </Drawer>
  )
}
