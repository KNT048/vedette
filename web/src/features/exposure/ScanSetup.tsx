import { useState, type KeyboardEvent } from 'react'
import { Link } from 'react-router'
import { useTranslation } from 'react-i18next'
import type { TFunction } from 'i18next'
import { X } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import { Input, Label } from '@/components/ui/input'
import { Segmented } from '@/components/ui/segmented'
import { Switch } from '@/components/ui/switch'
import { InfoTip } from '@/components/common/InfoTip'
import { ExpandToggle } from '@/components/common/ListParts'
import { fmtDate } from '@/lib/format'
import { useCan } from '@/lib/session'
import { useChannels } from '@/features/notify/api'
import { useGreenbone } from './api'
import { MAX_SKIP_PATHS, MAX_SKIP_PORTS } from './contract'
import { ACK_GROUPS, GROUPS, RISKY_GROUPS, type Group } from './node'
import type { AutoChecks, DeepSettings, DeepSettingsBody, TargetNode } from './types'

const PATH_CHARS = /^[A-Za-z0-9._~%!&',;=:@/-]+$/
const MAX_PATH = 200
const link = 'link'

/** What one scan setup holds: the checks of the set (a person's scans, or the automatic ones) and the target's own speed, ports and
 *  paths to skip and report by email, which every scan of the target uses. */
export type SetupValue = DeepSettingsBody
type TargetPart = Pick<SetupValue, 'speed' | 'skip_ports' | 'skip_paths' | 'report_email'>

/** The settings a person's scans use now (the last saved), as the form's value. */
export const fromDeep = (s: DeepSettings): SetupValue => ({ dos: s.dos, logins: s.logins, web_active: s.web_active, data_change: s.data_change, openvas: s.openvas, speed: s.speed, skip_ports: s.skip_ports, skip_paths: s.skip_paths, report_email: s.report_email })
/** The default checks of new automatic scans: every risky group off, OpenVAS on (what scheduled scans ran before they were chosen). */
export const AUTO_DEFAULT: AutoChecks = { dos: false, logins: false, web_active: false, data_change: false, openvas: true }
/** The automatic scans' checks with the target's own speed and exclusions, as the form's value. */
export const fromAuto = (node: TargetNode): SetupValue => ({ ...fromDeep(node.deep_settings), ...(node.auto_scan.checks ?? AUTO_DEFAULT) })
export const checksOf = (v: SetupValue): AutoChecks => ({ dos: v.dos, logins: v.logins, web_active: v.web_active, data_change: v.data_change, openvas: v.openvas })
const targetPart = (v: SetupValue): TargetPart => ({ speed: v.speed, skip_ports: v.skip_ports, skip_paths: v.skip_paths, report_email: v.report_email })
const same = (a: object, b: object) => JSON.stringify(a) === JSON.stringify(b)
/** The form changed what a person's scans of the target use (checks, speed or exclusions). */
export const deepChanged = (v: SetupValue, s: DeepSettings) => !same(v, fromDeep(s))
/** The form changed the target's own speed, exclusions or report, which every scan uses. */
export const targetChanged = (v: SetupValue, s: DeepSettings) => !same(targetPart(v), targetPart(fromDeep(s)))

/**
 * The risky groups of automatic scans that need the ticked sentence: one of denial of service, password guessing or data-changing checks
 * is on, and the box holds no current confirmation, or one of them was off when it was confirmed.
 */
export function ackNeeded(v: SetupValue, node: TargetNode): boolean {
  const on = ACK_GROUPS.filter((g) => v[g])
  if (!on.length) return false
  const a = node.auto_scan
  return !a.risk_ack || on.some((g) => !a.checks?.[g])
}

/** Ports typed or pasted (separated by spaces or commas) added to the list: sorted, without repeats; the first problem is said. */
function addPorts(draft: string, have: number[], t: TFunction): { next: number[]; error: string | null } {
  const next = [...have]
  for (const tok of draft.split(/[\s,]+/).filter(Boolean)) {
    const n = /^\d{1,5}$/.test(tok) ? Number(tok) : NaN
    if (!(n >= 1 && n <= 65535)) return { next: have, error: t('setup.ports.bad', { value: tok.slice(0, 20) }) }
    if (!next.includes(n)) next.push(n)
  }
  if (next.length > MAX_SKIP_PORTS) return { next: have, error: t('setup.ports.tooMany', { max: MAX_SKIP_PORTS }) }
  return { next: next.sort((a, b) => a - b), error: null }
}

/** Paths typed or pasted (separated by spaces) added to the list, each as written; the first problem is said. */
function addPaths(draft: string, have: string[], t: TFunction): { next: string[]; error: string | null } {
  const next = [...have]
  for (const p of draft.split(/\s+/).filter(Boolean)) {
    if (!p.startsWith('/')) return { next: have, error: t('setup.paths.noSlash', { value: p.slice(0, 40) }) }
    if (p.length > MAX_PATH) return { next: have, error: t('setup.paths.tooLong', { max: MAX_PATH }) }
    if (!PATH_CHARS.test(p)) return { next: have, error: t('setup.paths.badChar', { value: p.slice(0, 40) }) }
    if (!next.includes(p)) next.push(p)
  }
  if (next.length > MAX_SKIP_PATHS) return { next: have, error: t('setup.paths.tooMany', { max: MAX_SKIP_PATHS }) }
  return { next, error: null }
}

/**
 * The state of one scan setup form: its value, the port and path typed but not added yet, their problems, and whether "Speed and
 * exclusions" is open. `commit()` adds what is still typed (Save or Start does not drop it) and gives the value to send, or null when a
 * typed port or path is refused (said under its field, with the section opened).
 */
export function useSetupForm(initial: () => SetupValue) {
  const { t } = useTranslation('exposure')
  const [value, setValue] = useState(initial)
  const [portDraft, setPortDraft] = useState('')
  const [pathDraft, setPathDraft] = useState('')
  const [errors, setErrors] = useState<{ ports: string | null; paths: string | null }>({ ports: null, paths: null })
  const [more, setMore] = useState(false)
  const set = <K extends keyof SetupValue>(k: K, v: SetupValue[K]) => setValue((f) => ({ ...f, [k]: v }))
  function commitPorts(into: SetupValue): SetupValue | null {
    if (!portDraft.trim()) return into
    const r = addPorts(portDraft, into.skip_ports, t)
    setErrors((e) => ({ ...e, ports: r.error }))
    if (r.error) return null
    setPortDraft('')
    return { ...into, skip_ports: r.next }
  }
  function commitPaths(into: SetupValue): SetupValue | null {
    if (!pathDraft.trim()) return into
    const r = addPaths(pathDraft, into.skip_paths, t)
    setErrors((e) => ({ ...e, paths: r.error }))
    if (r.error) return null
    setPathDraft('')
    return { ...into, skip_paths: r.next }
  }
  function commit(): SetupValue | null {
    const ports = commitPorts(value)
    const paths = ports && commitPaths(ports)
    if (!paths) { setMore(true); return null }
    setValue(paths)
    return paths
  }
  return { value, set, portDraft, setPortDraft, pathDraft, setPathDraft, errors, setErrors, more, setMore, commitPorts, commitPaths, commit, setValue }
}
export type SetupForm = ReturnType<typeof useSetupForm>

/** A list of values typed into one box: Enter or Add puts the draft in the list as chips, each with its own remove button. */
function ChipField({ id, label, help, info, items, draft, onDraft, onAdd, onRemove, error, placeholder, readOnly }: {
  id: string; label: string; help: string; info: string; items: string[]; draft: string; onDraft: (v: string) => void; onAdd: () => void; onRemove: (v: string) => void; error: string | null; placeholder: string; readOnly: boolean
}) {
  const { t } = useTranslation('exposure')
  const key = (e: KeyboardEvent<HTMLInputElement>) => { if (e.key === 'Enter') { e.preventDefault(); onAdd() } }
  return (
    <div className="grid gap-1.5">
      <div className="flex items-center gap-1"><Label htmlFor={id}>{label}</Label><InfoTip topic={label}>{info}</InfoTip></div>
      <p id={`${id}-help`} className="text-meta text-muted">{help}</p>
      {items.length ? (
        <ul className="flex flex-wrap gap-1.5" aria-label={label}>
          {items.map((v) => (
            <li key={v} className="inline-flex items-center gap-1 rounded-md border border-rule bg-surface py-0.5 pl-2 pr-0.5 font-mono text-meta">
              {v}
              {readOnly ? <span className="w-1.5" /> : <button type="button" className="rounded-sm p-1 text-muted hover:text-ink" aria-label={t('setup.remove', { value: v })} onClick={() => onRemove(v)}><X className="size-3.5" aria-hidden /></button>}
            </li>
          ))}
        </ul>
      ) : null}
      {readOnly ? (items.length ? null : <p className="text-meta">{t('setup.none')}</p>) : <div className="flex gap-2">
        <Input id={id} value={draft} onChange={(e) => onDraft(e.target.value)} onKeyDown={key} placeholder={placeholder} autoComplete="off" spellCheck={false}
          aria-invalid={error ? true : undefined} aria-describedby={error ? `${id}-error ${id}-help` : `${id}-help`} />
        <Button onClick={onAdd} disabled={!draft.trim()}>{t('setup.add')}</Button>
      </div>}
      {error ? <p id={`${id}-error`} role="alert" className="text-meta text-danger">{error}</p> : null}
    </div>
  )
}

/** One group of checks: its switch, its name with the detail behind ⓘ, and one line of what it does. */
function GroupSwitch({ g, id, form, why, mode, readOnly }: { g: Group; id: string; form: SetupForm; why: string | null; mode: 'manual' | 'automatic'; readOnly: boolean }) {
  const { t } = useTranslation('exposure')
  const label = t(`setup.group.${g}.label`)
  return (
    <div className="grid gap-1">
      <div className="flex items-center gap-3">
        <Switch id={`${id}-${g}`} checked={form.value[g]} disabled={readOnly || !!why} onCheckedChange={(v) => form.set(g, v)} aria-describedby={`${id}-${g}-help`} />
        <span className="flex items-center gap-1"><Label htmlFor={`${id}-${g}`}>{label}</Label><InfoTip topic={label}>{t(`setup.group.${g}.info`)}</InfoTip></span>
      </div>
      <p id={`${id}-${g}-help`} className="text-meta text-muted">{t(mode === 'automatic' && g === 'openvas' ? 'setup.group.openvas.autoHelp' : `setup.group.${g}.help`)}</p>
      {why ? <p className="text-meta text-warn">{why}</p> : null}
      {g === 'data_change' && form.value.data_change && !form.value.web_active ? <p className="text-meta text-muted">{t('setup.group.data_change.needsWeb')}</p> : null}
    </div>
  )
}

/** "Normal · 2 ports skipped · report by email": what the closed section holds, so it is seen without opening it. */
function targetSummary(t: TFunction, v: SetupValue): string {
  const parts = [t(`setup.speed.${v.speed}`)]
  if (v.skip_ports.length) parts.push(t('setup.summary.ports', { count: v.skip_ports.length }))
  if (v.skip_paths.length) parts.push(t('setup.summary.paths', { count: v.skip_paths.length }))
  if (v.report_email) parts.push(t('setup.summary.report'))
  return parts.join(' · ')
}

/**
 * The one block that says what a scan of a target runs, shared by the Scan drawer (`manual`: a person's scans, prefilled with the
 * last used) and the Automatic scans drawer (`automatic`: the risky groups in a section of their own, off by default, with the
 * sentence to tick before denial of service, password guessing or data-changing checks run while nobody watches). The target's speed,
 * ports and paths to skip and report by email sit behind one click: every scan of the target uses them. `readOnly`: anyone but an
 * administrator reads them.
 */
export function ScanSetup({ form, mode, readOnly, node, idPrefix, ack }: {
  form: SetupForm; mode: 'manual' | 'automatic'; readOnly: boolean; node: TargetNode; idPrefix: string
  /** automatic mode: whether the sentence is ticked (asked only while `ackNeeded`). */
  ack?: { ticked: boolean; onTick: (v: boolean) => void }
}) {
  const { t } = useTranslation('exposure')
  const admin = useCan('admin')
  const gb = useGreenbone()
  // the report goes to the email alert channel's recipients: it can be turned on once that channel is set up and on (admin reads it)
  const channels = useChannels({ retry: false, enabled: admin })
  const emailReady = !!channels.data?.channels.some((c) => c.type === 'email' && c.configured && c.enabled)
  const openvasOff = gb.data?.state === 'off' || gb.data?.state === 'unavailable'
  const why = (g: Group): string | null => (g === 'openvas' && openvasOff ? t('setup.openvasOff') : null)
  const v = form.value
  const id = idPrefix
  const needAck = mode === 'automatic' && ackNeeded(v, node)
  const stored = node.auto_scan.risk_ack
  const moreId = `${id}-more`
  return (
    <div className="grid min-w-0 gap-6">
      {node.deep_settings.problem ? <p role="alert" className="text-sm text-danger">{t('setup.problem', { problem: node.deep_settings.problem })}</p> : null}
      {readOnly ? <p className="text-meta text-muted">{t('common:needRole', { role: t('common:role.admin') })}</p> : null}
      <section className="grid gap-4" aria-labelledby={`${id}-checks`}>
        <div className="grid gap-0.5">
          <h3 id={`${id}-checks`} tabIndex={-1} className="text-sm font-semibold outline-none">{t('setup.checks')}</h3>
          <p className="text-meta text-muted">{t(mode === 'automatic' ? 'setup.alwaysAuto' : 'setup.keptManual')}</p>
        </div>
        {(mode === 'automatic' ? (['openvas'] as Group[]) : GROUPS).map((g) => <GroupSwitch key={g} g={g} id={id} form={form} why={why(g)} mode={mode} readOnly={readOnly} />)}
      </section>
      {mode === 'automatic' ? (
        <section className="grid gap-4 rounded-lg border border-warn/40 p-4" aria-labelledby={`${id}-risky`}>
          <div className="grid gap-0.5">
            <span className="flex items-center gap-1"><h3 id={`${id}-risky`} className="text-sm font-semibold">{t('setup.risky')}</h3><InfoTip topic={t('setup.risky')}>{t('setup.riskyInfo')}</InfoTip></span>
            <p className="text-meta text-muted">{t('setup.riskyHint')}</p>
          </div>
          {RISKY_GROUPS.map((g) => <GroupSwitch key={g} g={g} id={id} form={form} why={null} mode={mode} readOnly={readOnly} />)}
          {needAck && ack ? (
            <div className="flex items-start gap-3 border-t border-rule pt-4">
              <Checkbox id={`${id}-ack`} checked={ack.ticked} disabled={readOnly} onCheckedChange={(c) => ack.onTick(c === true)} className="mt-0.5" aria-describedby={`${id}-ack-hint`} />
              <div className="grid gap-1">
                <Label htmlFor={`${id}-ack`} className="font-normal">{node.risk_ack_notice.text}</Label>
                <p id={`${id}-ack-hint`} className="text-meta text-muted">{t('setup.ack.hint')}</p>
              </div>
            </div>
          ) : !needAck && stored && ACK_GROUPS.some((g) => v[g]) ? (
            <p className="border-t border-rule pt-3 text-meta text-muted">{t('setup.ack.confirmed', { by: stored.by, date: fmtDate(stored.at) })}</p>
          ) : null}
        </section>
      ) : null}
      <section className="grid gap-3" aria-label={t('setup.more')}>
        <div className="flex flex-wrap items-center gap-x-2">
          <ExpandToggle open={form.more} onToggle={() => form.setMore(!form.more)} controls={moreId}>{t('setup.more')}</ExpandToggle>
          {!form.more ? <span className="text-meta text-muted">{targetSummary(t, v)}</span> : null}
        </div>
        {form.more ? (
          <div id={moreId} className="grid gap-5 border-l-2 border-rule pl-4">
            <span className="flex items-center gap-1 text-meta text-muted"><span>{t('setup.moreNote')}</span><InfoTip topic={t('setup.more')}>{t('setup.moreNoteInfo')}</InfoTip></span>
            <div className="grid gap-1.5">
              <span className="text-sm font-medium">{t('setup.speed.label')}</span>
              <fieldset disabled={readOnly} className="m-0 min-w-0 border-0 p-0">
                <Segmented<DeepSettings['speed']> label={t('setup.speed.label')} value={v.speed} onChange={(s) => form.set('speed', s)}
                  options={[{ value: 'normal', label: t('setup.speed.normal') }, { value: 'gentle', label: t('setup.speed.gentle') }]} />
              </fieldset>
              <p className="text-meta text-muted">{t(`setup.speed.help.${v.speed}`)}</p>
            </div>
            <ChipField id={`${id}-ports`} label={t('setup.ports.label')} help={t('setup.ports.help', { max: MAX_SKIP_PORTS })} info={t('setup.ports.info')} placeholder={t('setup.ports.placeholder')}
              items={v.skip_ports.map(String)} draft={form.portDraft} onDraft={(d) => { form.setPortDraft(d); form.setErrors((e) => ({ ...e, ports: null })) }} error={form.errors.ports}
              onAdd={() => { const f = form.commitPorts(v); if (f) form.setValue(f) }} onRemove={(x) => form.set('skip_ports', v.skip_ports.filter((p) => String(p) !== x))} readOnly={readOnly} />
            <ChipField id={`${id}-paths`} label={t('setup.paths.label')} help={t('setup.paths.help', { max: MAX_SKIP_PATHS })} info={t('setup.paths.info')} placeholder={t('setup.paths.placeholder')}
              items={v.skip_paths} draft={form.pathDraft} onDraft={(d) => { form.setPathDraft(d); form.setErrors((e) => ({ ...e, paths: null })) }} error={form.errors.paths}
              onAdd={() => { const f = form.commitPaths(v); if (f) form.setValue(f) }} onRemove={(x) => form.set('skip_paths', v.skip_paths.filter((p) => p !== x))} readOnly={readOnly} />
            <div className="grid gap-1">
              <div className="flex items-center gap-3">
                <Switch id={`${id}-report`} checked={v.report_email} disabled={readOnly || (!emailReady && !v.report_email)} onCheckedChange={(r) => form.set('report_email', r)} aria-describedby={`${id}-report-help`} />
                <Label htmlFor={`${id}-report`}>{t('setup.report.label')}</Label>
              </div>
              <p id={`${id}-report-help`} className="text-meta text-muted">{t('setup.report.help')}</p>
              {channels.data && !emailReady ? <p className="text-meta text-warn">{t('setup.report.noEmail')} <Link to="/settings/channels" className={link}>{t('setup.report.setUp')}</Link></p> : null}
            </div>
            <p className="text-meta text-muted">{t('setup.when')}</p>
          </div>
        ) : null}
      </section>
    </div>
  )
}
