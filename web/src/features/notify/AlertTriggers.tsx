import { useTranslation } from 'react-i18next'
import { ListRow, RowList } from '@/components/common/ListParts'
import { Label, Select } from '@/components/ui/input'
import { Switch } from '@/components/ui/switch'
import { useCan } from '@/lib/session'
import type { AlertTrigger, AlertTriggerView, RouteSeverity, VulnerabilityTriggerView } from './types'

const MINS: RouteSeverity[] = ['critical', 'high', 'medium', 'low']

/** The draft of the triggers form: each kind's switch and lowest severity, and the vulnerability trigger's switch. */
export type TriggersDraft = { rows: AlertTrigger[]; vuln: boolean }
export const triggersDraft = (init: AlertTriggerView[], vuln: VulnerabilityTriggerView): TriggersDraft => ({ rows: init.map(({ id, on, min }) => ({ id, on, min })), vuln: vuln.on })
export const triggersDefaults = (init: AlertTriggerView[], vuln: VulnerabilityTriggerView): TriggersDraft => ({ rows: init.map(({ id, default_on, default_min }) => ({ id, on: default_on, min: default_min })), vuln: vuln.default_on })
export const sameTriggers = (a: TriggersDraft, b: TriggersDraft) => a.vuln === b.vuln && a.rows.every((r, i) => r.on === b.rows[i]?.on && r.min === b.rows[i]?.min)

/** Which kinds of event send an alert, and from which severity. What is off is still recorded on Incidents and the finding: only the
 *  message is left out, so a busy network does not bury the alerts a person must act on. The vulnerability trigger is on or off only:
 *  a finding alerts only when it is exploited, and that is always Critical, so a lowest severity would change nothing. The draft is
 *  the page's (one save bar for the alert settings). */
export function AlertTriggers({ init, vuln: vulnInit, draft, onChange }: { init: AlertTriggerView[]; vuln: VulnerabilityTriggerView; draft: TriggersDraft; onChange: (d: TriggersDraft) => void }) {
  const { t } = useTranslation('notify')
  const isAdmin = useCan('admin')
  const set = (id: AlertTrigger['id'], v: Partial<AlertTrigger>) => onChange({ ...draft, rows: draft.rows.map((r) => (r.id === id ? { ...r, ...v } : r)) })
  const defaultLine = (on: boolean, min?: RouteSeverity) =>
    t('triggers.default', { rule: on ? (min ? t('triggers.onFrom', { min: t(`triggers.min.${min}`) }) : t('triggers.on')) : t('triggers.off') })
  // The title of a row is the label of its switch; its id is the row's anchor (the fix link of a held-back alert opens it).
  const title = (sw: string, label: string) => <Label id={sw} htmlFor={`${sw}-on`} className="scroll-mt-24">{label}</Label>
  const onOff = (sw: string, on: boolean, change: (v: boolean) => void) => <Switch id={`${sw}-on`} checked={on} disabled={!isAdmin} onCheckedChange={change} />
  const vulnRow = (
    <ListRow key="vulnerability" title={title('trigger-vulnerability', t('triggers.kind.vulnerability.label'))}
      meta={[t('triggers.kind.vulnerability.why'), draft.vuln !== vulnInit.default_on ? defaultLine(vulnInit.default_on) : null]}
      actions={<><span className="w-44 text-right text-meta text-muted">{t('triggers.alwaysCritical')}</span>{onOff('trigger-vulnerability', draft.vuln, (v) => onChange({ ...draft, vuln: v }))}</>} />
  )
  return (
    <RowList label={t('triggers.title')}>
      {draft.rows.flatMap((r, i) => {
        const d = init[i]
        const sw = `trigger-${r.id}`
        const row = (
          <ListRow key={r.id} title={title(sw, t(`triggers.kind.${r.id}.label`))}
            meta={[t(`triggers.kind.${r.id}.why`), d && (r.on !== d.default_on || r.min !== d.default_min) ? defaultLine(d.default_on, d.default_min) : null]}
            actions={<>
              <Label htmlFor={`${sw}-min`} className="sr-only">{t('triggers.fromFor', { what: t(`triggers.kind.${r.id}.label`) })}</Label>
              <Select id={`${sw}-min`} value={r.min} disabled={!isAdmin || !r.on} className="w-44" onChange={(e) => set(r.id, { min: e.target.value as RouteSeverity })}>
                {MINS.map((m) => <option key={m} value={m}>{t(`triggers.min.${m}`)}</option>)}
              </Select>
              {onOff(sw, r.on, (v) => set(r.id, { on: v }))}
            </>} />
        )
        return i === 0 ? [row, vulnRow] : [row] // the order of the box's list: decoy touched, then the vulnerability trigger
      })}
    </RowList>
  )
}
