import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { toast } from 'sonner'
import { Notice } from '@/components/common/PageHeader'
import { SaveBar, SettingsGroup, SettingsGroups } from '@/components/common/SettingsLayout'
import { ScheduleEditor } from '@/components/schedule/ScheduleEditor'
import { useSchedule } from '@/components/schedule/api'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import { Field, Input, Label } from '@/components/ui/input'
import { Switch } from '@/components/ui/switch'
import { ApiError } from '@/lib/api'
import { useCan } from '@/lib/session'
import { AlertTriggers, sameTriggers, triggersDefaults, triggersDraft, type TriggersDraft } from './AlertTriggers'
import { useSaveRules, useSaveTriggers } from './api'
import type { ChannelsResponse, Quiet } from './types'

const errMsg = (e: unknown) => (e instanceof ApiError ? e.message : String(e))

type Settings = Pick<ChannelsResponse, 'quiet' | 'triggers' | 'vulnerability_trigger'>
const sameQuiet = (a: Quiet, b: Quiet) => a.enabled === b.enabled && a.from === b.from && a.to === b.to && a.allow_critical === b.allow_critical

/** The core/schedule owner key of the daily summary (notify ScheduleOwner): its switch and time. */
export const SUMMARY_SCHEDULE = 'notify.summary'

/** Settings › Alert channels, under the channels: what sends an alert (the triggers), quiet hours and the daily summary, as settings
 *  groups. The triggers and quiet hours are one form with one save bar, which sticks to the bottom while either changed; the daily
 *  summary's schedule saves in its own dialog. The ids are the anchors the fix links of a held alert open. */
export function AlertSettings({ quiet: quietInit, triggers, vulnerability_trigger }: Settings) {
  const { t } = useTranslation('notify')
  const isAdmin = useCan('admin')
  const saveRules = useSaveRules()
  const saveTriggers = useSaveTriggers()
  const summary = useSchedule(SUMMARY_SCHEDULE)
  const [quiet, setQuiet] = useState(quietInit)
  const base = triggersDraft(triggers, vulnerability_trigger)
  const [draft, setDraft] = useState<TriggersDraft>(base)
  const [error, setError] = useState<string | null>(null)
  const quietDirty = !sameQuiet(quiet, quietInit)
  const triggersDirty = !sameTriggers(draft, base)
  const dirty = quietDirty || triggersDirty
  const defaults = triggersDefaults(triggers, vulnerability_trigger)
  const busy = saveRules.isPending || saveTriggers.isPending
  async function submit() {
    if (!dirty) return
    setError(null)
    try {
      if (quietDirty) await saveRules.mutateAsync({ quiet })
      if (triggersDirty) await saveTriggers.mutateAsync({ triggers: draft.rows, vulnerability_trigger: { on: draft.vuln } })
      toast.success(triggersDirty ? t('triggers.saved') : t('rules.saved'))
    } catch (er) { setError(errMsg(er)) }
  }
  const discard = () => { setQuiet(quietInit); setDraft(base); setError(null) }
  const status = isAdmin ? t('alertSettings.unsaved') : t('channels.needRole')
  return (
    // No form element here: the daily summary's schedule dialog has a form of its own, and a submit inside it would reach this one through the portal.
    <section id="alert-rules" aria-labelledby="alert-rules-title" className="grid gap-3">
      <h2 id="alert-rules-title" className="text-base font-semibold">{t('alertSettings.title')}</h2>
      {error ? <Notice tone="danger" role="alert" className="mb-0" title={error} /> : null}
      <SettingsGroups label={t('alertSettings.title')}>
        {/* /settings/channels#triggers (NotSentFix of an alert its trigger held back) lands here */}
        <SettingsGroup id="triggers" title={t('triggers.title')} description={t('triggers.description')} info={t('triggers.descriptionInfo')}
          aside={<Button type="button" size="sm" variant="ghost" className="-ml-2" disabled={!isAdmin || sameTriggers(draft, defaults)} onClick={() => setDraft(defaults)}>{t('triggers.reset')}</Button>}>
          <AlertTriggers init={triggers} vuln={vulnerability_trigger} draft={draft} onChange={setDraft} />
        </SettingsGroup>
        {/* /settings/channels#quiet-hours (NotSentFix of a held incident) lands here */}
        <SettingsGroup id="quiet-hours" title={t('rules.quiet.title')} description={t('rules.quiet.description')} info={t('rules.quiet.descriptionInfo')}>
          <fieldset disabled={!isAdmin} className="grid min-w-0 gap-3 border-0 p-0">
            <div className="flex items-center gap-3"><Switch id="q-on" checked={quiet.enabled} onCheckedChange={(v) => setQuiet({ ...quiet, enabled: v })} /><Label htmlFor="q-on">{t('rules.quiet.enabled')}</Label></div>
            <div className="grid max-w-md gap-3 sm:grid-cols-2">
              <Field label={t('rules.quiet.from')} htmlFor="q-from"><Input id="q-from" type="time" value={quiet.from} onChange={(e) => setQuiet({ ...quiet, from: e.target.value })} /></Field>
              <Field label={t('rules.quiet.to')} htmlFor="q-to"><Input id="q-to" type="time" value={quiet.to} onChange={(e) => setQuiet({ ...quiet, to: e.target.value })} /></Field>
            </div>
            {quiet.enabled && quiet.from && quiet.to && quiet.from !== quiet.to ? <p className="text-meta text-muted" role="status">{quiet.from > quiet.to ? t('rules.quiet.overnight', { from: quiet.from, to: quiet.to }) : t('rules.quiet.sameDay', { from: quiet.from, to: quiet.to })}</p> : null}
            <div className="flex items-center gap-2"><Checkbox id="q-crit" checked={quiet.allow_critical} onCheckedChange={(c) => setQuiet({ ...quiet, allow_critical: c === true })} /><Label htmlFor="q-crit" className="font-normal">{t('rules.quiet.allowCritical')}</Label></div>
          </fieldset>
        </SettingsGroup>
        {/* /settings/channels#daily-summary (NotSentFix of a finding that is not exploited) lands here */}
        <SettingsGroup id="daily-summary" title={t('summary.title')} description={t('summary.description')} info={t('summary.descriptionInfo')}>
          <ScheduleEditor ownerKey={SUMMARY_SCHEDULE} name={t('summary.scheduleName')} runNow={false} />
          {/* off, the findings that send no alert go nowhere: say so where it is switched */}
          {summary.data && !summary.data.enabled ? <p role="status" className="text-meta text-warn">{t('summary.offWarn')}</p> : null}
        </SettingsGroup>
      </SettingsGroups>
      {dirty ? <SaveBar dirty status={status} actions={<>
        <Button type="button" onClick={discard}>{t('alertSettings.discard')}</Button>
        <Button type="button" variant="primary" onClick={() => void submit()} disabled={!isAdmin || !dirty} busy={busy} busyLabel={t('common:busy.saving')} title={isAdmin ? undefined : t('channels.needRole')}>{t('alertSettings.save')}</Button>
      </>} /> : null}
    </section>
  )
}
