import { useEffect, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { toast } from 'sonner'
import { ArrowDown, ArrowUp, FlaskConical, Plus, Trash2 } from 'lucide-react'
import { InfoTip } from '@/components/common/InfoTip'
import { Notice } from '@/components/common/PageHeader'
import { Card } from '@/components/common/Card'
import { Chip } from '@/components/common/StatusChip'
import { Button } from '@/components/ui/button'
import { Dialog, DialogClose, DialogContent, DialogFooter } from '@/components/ui/dialog'
import { Field, Input, Select } from '@/components/ui/input'
import { Switch } from '@/components/ui/switch'
import { useModuleAvailable } from '@/lib/modules'
import { useCan } from '@/lib/session'
import { useCatalog, useSaveRule, useSimulate, useTriggers } from './api'
import { ActionDialog } from './CatalogEditor'
import { ChangeView, RiskChip } from './parts'
import { condProblem, logSignature, PARAM_CHECK, refsIn, TEXT_RE, type ParamType } from './logic'
import type { Catalog, CatalogAction, Condition, Op, Rule, RuleAction, RuleInput, Simulation, TriggerInfo } from './types'
import { errorText } from '@/lib/errorText'

const OPS: Op[] = ['eq', 'in', 'in_cidr', 'gte', 'lte', 'device_type', 'count_window', 'first_time']
const KINDS = ['firewall', 'router', 'switch', 'ap', 'nas', 'server', 'pc', 'printer', 'camera', 'nvr', 'iot', 'web', 'unknown']
export const BLANK: RuleInput = { name: '', enabled: false, live: false, trigger: 'ioc_connection', match: 'all', conditions: [], actions: [], pre_approved: false, max_per_hour: 5, schedule_min: null }
const compatible = (p: ParamType, ft: string) => ft === p || p === 'text'

/** Mirror of the server rule: pre-approved only for low-risk, reversible actions with an undo time of 24 hours or less. The server enforces it too. */
export function preApprovedReason(actions: RuleAction[], cat: CatalogAction[]): string | null {
  for (const a of actions) {
    const c = cat.find((x) => x.id === a.action_id)
    if (!c) return 'missing'
    if (c.risk !== 'low') return `risk:${c.name}`
    if (!c.reversible) return `undo:${c.name}`
    if (a.ttl_min === null || a.ttl_min > 1440) return `ttl:${c.name}`
  }
  return null
}

export function SimResult({ s }: { s: Simulation }) {
  const { t } = useTranslation('response')
  return (
    <div className="grid gap-3 rounded-md border border-dashed border-accent/50 bg-surface p-3 text-sm" role="region" aria-label={t('sim.title')}>
      <div className="flex flex-wrap items-center gap-2"><h4 className="font-semibold">{t('sim.title')}</h4><Chip tone="off">{t('sim.nothing')}</Chip><Chip tone={s.matched ? 'ok' : 'warn'}>{s.matched ? t('sim.matched') : t('sim.notMatched')}</Chip></div>
      {s.event ? <p className="text-meta"><span className="text-muted">{t('sim.event')}</span> {s.event.summary}</p> : null}
      {s.conditions.length ? <ul className="text-meta">{s.conditions.map((c) => <li key={c.text}>{c.ok ? '✓' : '✗'} {c.text}</li>)}</ul> : null}
      <ol className="grid gap-2">
        {s.steps.map((st, i) => (
          <li key={i} className="grid gap-1.5 rounded-md border border-rule bg-paper p-3">
            <p className="flex flex-wrap items-center gap-2 font-medium">{i + 1}. {st.action} <RiskChip risk={st.risk} /></p>
            {st.error ? <p role="alert" className="text-meta text-danger">{t('sim.refused')} {st.error}</p> : st.change ? <ChangeView change={st.change} /> : null}
          </li>
        ))}
      </ol>
      <ul className="ml-5 list-disc text-meta text-muted">{s.notes.map((n) => <li key={n}>{n}</li>)}</ul>
      <p className="text-meta">{t('sim.approvals', { count: s.approvals })}</p>
    </div>
  )
}

function defaultParams(c: CatalogAction, trig: TriggerInfo | undefined): Record<string, string> {
  const out: Record<string, string> = {}
  for (const p of c.params) { const f = trig?.fields.find((x) => x.type === p); out[p] = f ? `{{trigger.${f.key}}}` : '' }
  return out
}

function ActionRow({ a, i, n, cat, trig, errs, onChange, onMove, onRemove }: { a: RuleAction; i: number; n: number; cat: Catalog; trig: TriggerInfo | undefined; errs: Errs; onChange: (a: RuleAction) => void; onMove: (d: -1 | 1) => void; onRemove: () => void }) {
  const { t } = useTranslation('response')
  const c = cat.items.find((x) => x.id === a.action_id)
  const readOnly = (x: CatalogAction) => !!x.connection_id && !!cat.connections.find((k) => k.id === x.connection_id)?.read_only
  return (
    <li className="grid gap-3 rounded-md border border-rule bg-paper p-3">
      <div className="flex flex-wrap items-end gap-2">
        <Field htmlFor={`ra-${i}`} label={t('editor.actionN', { n: i + 1 })} error={errs[`ra-${i}`]} className="min-w-64 flex-1">
          <Select id={`ra-${i}`} {...inv(errs, `ra-${i}`)} value={a.action_id} onChange={(e) => { const x = cat.items.find((k) => k.id === e.target.value)!; onChange({ action_id: x.id, params: defaultParams(x, trig), ttl_min: x.reversible ? 1440 : null }) }}>
            {cat.items.map((x) => <option key={x.id} value={x.id} disabled={readOnly(x)}>{x.name}{readOnly(x) ? ` (${t('catalog.readOnly')})` : x.enabled ? '' : ` (${t('rules.disabled')})`}</option>)}
          </Select>
        </Field>
        <Button size="icon" variant="ghost" aria-label={t('editor.up')} disabled={i === 0} onClick={() => onMove(-1)}><ArrowUp className="size-4" aria-hidden /></Button>
        <Button size="icon" variant="ghost" aria-label={t('editor.down')} disabled={i === n - 1} onClick={() => onMove(1)}><ArrowDown className="size-4" aria-hidden /></Button>
        <Button size="icon" variant="ghost" aria-label={t('editor.removeAction')} disabled={n === 1} onClick={onRemove}><Trash2 className="size-4" aria-hidden /></Button>
      </div>
      {c ? (
        <>
          <p className="flex flex-wrap items-center gap-2 text-meta text-muted"><RiskChip risk={c.risk} /> {c.description}</p>
          {!c.available ? <p className="text-meta text-warn">{c.unavailable_reason}</p> : null}
          <div className="grid gap-3 sm:grid-cols-2">
            {c.params.map((p) => (
              <Field key={p} htmlFor={`rp-${i}-${p}`} label={t('editor.param', { p: t(`editor.types.${p}`) })} hint={t('editor.paramHint')} info={t('editor.paramHintInfo')} error={errs[`rp-${i}-${p}`]}>
                <div className="grid gap-1.5">
                  <Input id={`rp-${i}-${p}`} {...inv(errs, `rp-${i}-${p}`)} spellCheck={false} value={a.params[p] ?? ''} onChange={(e) => onChange({ ...a, params: { ...a.params, [p]: e.target.value } })} placeholder={`{{trigger.${trig?.fields.find((f) => compatible(p, f.type))?.key ?? 'field'}}}`} />
                  <Select aria-label={t('editor.useField', { p })} value="" onChange={(e) => e.target.value && onChange({ ...a, params: { ...a.params, [p]: `{{trigger.${e.target.value}}}` } })}>
                    <option value="">{t('editor.insertField')}</option>
                    {(trig?.fields ?? []).filter((f) => compatible(p, f.type)).map((f) => <option key={f.key} value={f.key}>{f.label} ({f.key})</option>)}
                  </Select>
                </div>
              </Field>
            ))}
            <Field htmlFor={`rt-${i}`} label={t('editor.undoAfter')} hint={c.reversible ? t('editor.undoHint') : t('editor.noUndoHint')} error={errs[`rt-${i}`]}>
              <Input id={`rt-${i}`} {...inv(errs, `rt-${i}`)} type="number" min={5} max={43200} disabled={!c.reversible} value={a.ttl_min ?? ''} placeholder={t('editor.never')} onChange={(e) => onChange({ ...a, ttl_min: e.target.value === '' ? null : Number(e.target.value) })} />
            </Field>
          </div>
          {c.verify.cli || c.verify.path ? <p className="text-caption text-muted">{t('editor.verifies')}</p> : null}
        </>
      ) : null}
    </li>
  )
}

/** Errors of the form by the id of the input they belong to: shown under that input, which is marked invalid. */
type Errs = Record<string, string>
const inv = (errs: Errs, id: string) => (errs[id] ? { 'aria-invalid': true, 'aria-describedby': `${id}-error` } : {})

export function RuleDialog({ rule, onClose }: { rule: Rule | null; onClose: () => void }) {
  const { t } = useTranslation('response')
  const admin = useCan('admin')
  const trigQ = useTriggers()
  const catQ = useCatalog()
  const save = useSaveRule()
  const sim = useSimulate()
  const [r, setR] = useState<RuleInput>(rule ? { name: rule.name, enabled: rule.enabled, live: rule.live, trigger: rule.trigger, match: rule.match, conditions: rule.conditions, actions: rule.actions, pre_approved: rule.pre_approved, max_per_hour: rule.max_per_hour, schedule_min: rule.schedule_min } : BLANK)
  const [error, setError] = useState<string | undefined>()
  const [srv, setSrv] = useState<Errs>({}) // a box refusal that names a field, until the form changes
  const [tried, setTried] = useState(false) // after the first Save or Simulate the form is checked as it changes
  const [result, setResult] = useState<Simulation | null>(null)
  const [custom, setCustom] = useState(false)
  const alertRef = useRef<HTMLDivElement>(null)
  // S-CORE-9: a trigger that needs a module this install cannot run is not offered; a rule that already uses it keeps it, marked
  const noHoneypot = useModuleAvailable('honeypot') === false
  const triggers = (trigQ.data?.items ?? []).filter((x) => !(noHoneypot && x.id === 'honeypot' && rule?.trigger !== 'honeypot')), cat = catQ.data
  const seeded = useRef(false)
  const [touched, setTouched] = useState(false)
  // A new rule starts with one sensible action: the first enabled one that can run.
  useEffect(() => {
    if (rule || seeded.current || !cat || !trigQ.data) return
    seeded.current = true
    const c = cat.items.find((x) => x.enabled && x.available) ?? cat.items[0]
    const tr = trigQ.data.items.find((x) => x.id === BLANK.trigger)
    if (c) setR((p) => ({ ...p, actions: [{ action_id: c.id, params: defaultParams(c, tr), ttl_min: c.reversible ? 1440 : null }] }))
  }, [rule, cat, trigQ.data])
  const trig = triggers.find((x) => x.id === r.trigger)
  const set = (p: Partial<RuleInput>) => { setTouched(true); setR({ ...r, ...p }); setError(undefined); setSrv({}); setResult(null) }
  if (!cat || !trigQ.data) return <Dialog open onOpenChange={(v) => { if (!v) onClose() }}><DialogContent title={t('rules.addTitle')}><p className="text-sm text-muted">{t('common:loading')}</p></DialogContent></Dialog>
  const addAction = (c: CatalogAction) => set({ actions: [...r.actions, { action_id: c.id, params: defaultParams(c, trig), ttl_min: c.reversible ? 1440 : null }] })
  const first = cat.items.find((c) => c.enabled && c.available) ?? cat.items[0]!
  const actions = r.actions.length ? r.actions : []
  const input = (): RuleInput => ({ ...r, schedule_min: r.trigger === 'schedule' ? r.schedule_min ?? 10080 : null })
  const why = r.pre_approved ? preApprovedReason(r.actions, cat.items) : null
  const eligible = preApprovedReason(r.actions, cat.items) === null && r.actions.length > 0
  const changeTrigger = (id: RuleInput['trigger']) => {
    const nt = triggers.find((x) => x.id === id)
    const keep = (a: RuleAction) => { const d = defaultParams(cat.items.find((c) => c.id === a.action_id) ?? { params: [] } as unknown as CatalogAction, nt); return { ...a, params: Object.fromEntries(Object.entries(a.params).map(([k, v]) => [k, refsIn(v).every((x) => nt?.fields.some((f) => f.key === x)) ? v : d[k] ?? ''])) } }
    set({ trigger: id, match: id === 'log_threshold' ? 'all' : r.match, conditions: [], actions: r.actions.map(keep), schedule_min: id === 'schedule' ? 10080 : null })
  }
  const cond = (i: number, p: Partial<Condition>) => set({ conditions: r.conditions.map((c, j) => (j === i ? { ...c, ...p } : c)) })
  // The checks of the box, field by field, so each error shows under its input (the box still decides).
  const problems = (): Errs => {
    const e: Errs = {}
    if (!TEXT_RE.test(r.name)) e['rule-name'] = t('editor.nameBad')
    if (r.trigger === 'schedule' && !((r.schedule_min ?? 0) >= 15 && (r.schedule_min ?? 0) <= 10080)) e['rule-sched'] = t('editor.scheduleBad')
    r.conditions.forEach((c, i) => { const why = trig ? condProblem(trig, c, KINDS) : null; if (why) e[`rc-${i}`] = why })
    r.actions.forEach((a, i) => {
      const c = cat.items.find((x) => x.id === a.action_id)
      for (const p of c?.params ?? []) { const v = (a.params[p] ?? '').trim(); if (!v) e[`rp-${i}-${p}`] = t('editor.fillIn'); else if (!refsIn(v).length && !PARAM_CHECK[p](v)) e[`rp-${i}-${p}`] = t('editor.badValue', { type: t(`editor.types.${p}`) }) }
      if (a.ttl_min !== null && !(Number.isInteger(a.ttl_min) && a.ttl_min >= 5 && a.ttl_min <= 43200)) e[`rt-${i}`] = t('editor.ttlBad')
    })
    if (!(Number.isInteger(r.max_per_hour) && r.max_per_hour >= 1 && r.max_per_hour <= 100)) e['rule-hour'] = t('editor.hourBad')
    return e
  }
  const errs: Errs = { ...(tried ? problems() : {}), ...srv }
  const focusLater = (id: string) => setTimeout(() => { const el = document.getElementById(id); el?.focus(); el?.scrollIntoView?.({ block: 'center' }) })
  /** A refusal of the box goes under the field it names, otherwise in the box above the buttons; either way it is scrolled to. */
  const refused = (er: unknown) => {
    const msg = errorText(er)
    const named = /^Action "(.+?)":/.exec(msg)?.[1]
    const idx = named ? r.actions.findIndex((a) => cat.items.find((x) => x.id === a.action_id)?.name === named) : -1
    const id = msg.startsWith('Name:') ? 'rule-name' : msg.startsWith('Maximum actions per hour') ? 'rule-hour' : msg.startsWith('Schedule:') ? 'rule-sched' : idx >= 0 ? `ra-${idx}` : null
    if (id) { setSrv({ [id]: msg }); focusLater(id) } else { setError(msg); setTimeout(() => alertRef.current?.scrollIntoView?.({ block: 'nearest' })) }
  }
  /** false (and the first wrong input focused) when the form has an error the box would refuse. */
  const checked = () => {
    setTried(true)
    const first = Object.keys(problems())[0]
    if (first) { focusLater(first); return false }
    return true
  }
  return (
    <>
      <Dialog open onOpenChange={(v) => { if (!v) onClose() }}>
        <DialogContent dirty={touched} title={rule ? t('rules.editTitle') : t('rules.addTitle')} description={t('editor.hint')} info={t('editor.hintInfo')} wide>
          <form className="grid gap-5" noValidate onSubmit={(e) => { e.preventDefault()
            if (!r.actions.length) { setError(t('editor.needAction')); return }
            if (!checked()) return
            save.mutate({ id: rule?.id, rule: input() }, { onSuccess: () => { toast.success(rule ? t('common:saved') : t('editor.savedDry')); onClose() }, onError: refused }) }}>
            <Field htmlFor="rule-name" label={t('rules.name')} error={errs['rule-name']}><Input id="rule-name" {...inv(errs, 'rule-name')} value={r.name} maxLength={80} onChange={(e) => set({ name: e.target.value })} /></Field>

            <section className="grid gap-3" aria-label={t('editor.when')}>
              <h3 className="text-sm font-semibold">{t('editor.when')}</h3>
              <Field htmlFor="rule-trigger" label={t('rules.trigger')} hint={trig?.description}>
                <Select id="rule-trigger" value={r.trigger} onChange={(e) => changeTrigger(e.target.value as RuleInput['trigger'])}>{triggers.map((x) => <option key={x.id} value={x.id}>{x.name}{noHoneypot && x.id === 'honeypot' ? ` (${t('editor.notHere')})` : ''}</option>)}</Select>
              </Field>
              {r.trigger === 'schedule' ? <Field htmlFor="rule-sched" label={t('editor.scheduleMin')} hint={t('editor.scheduleHint')} error={errs['rule-sched']}><Input id="rule-sched" {...inv(errs, 'rule-sched')} type="number" min={15} max={10080} value={r.schedule_min ?? 10080} onChange={(e) => set({ schedule_min: Number(e.target.value) })} /></Field> : null}
              <details className="text-meta"><summary className="cursor-pointer text-accent">{t('editor.fields')}</summary>
                <ul className="mt-2 grid gap-1">{trig?.fields.map((f) => <li key={f.key}><code className="rounded-sm bg-sunken px-1">{`{{trigger.${f.key}}}`}</code> {f.label}, <span className="text-muted">{t('editor.fieldType', { type: f.type, example: f.example })}</span></li>)}</ul>
              </details>
            </section>

            <section className="grid gap-3" aria-label={t('editor.if')}>
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h3 className="text-sm font-semibold">{t('editor.if')}</h3>
                <div className="flex items-center gap-2 text-sm"><label htmlFor="rule-match">{t('editor.match')}</label>
                  <Select id="rule-match" className="w-auto" disabled={r.trigger === 'log_threshold'} value={r.match} onChange={(e) => set({ match: e.target.value as 'all' | 'any' })}><option value="all">{t('editor.all')}</option><option value="any">{t('editor.any')}</option></Select></div>
              </div>
              {!r.conditions.length ? <p className="text-meta text-muted">{t('editor.noConditions')}</p> : null}
              {r.conditions.map((c, i) => (
                <div key={i} className="grid gap-2 rounded-md border border-rule p-2 sm:grid-cols-[1fr_1fr_1.4fr_auto]">
                  {c.op === 'device_type' ? <div className="self-center text-sm text-muted">{t('editor.deviceType')}</div> : (
                    <Select aria-label={t('editor.field')} value={c.field} onChange={(e) => cond(i, { field: e.target.value })}><option value="">{t('editor.pickField')}</option>{trig?.fields.map((f) => <option key={f.key} value={f.key}>{f.label}</option>)}</Select>
                  )}
                  <Select aria-label={t('editor.test')} value={c.op} onChange={(e) => { const op = e.target.value as Op; cond(i, { op, value: '', n: op === 'count_window' ? 3 : op === 'first_time' ? 24 : null, window_min: op === 'count_window' ? 10 : null, field: op === 'device_type' ? '' : c.field || (trig?.fields[0]?.key ?? '') }) }}>{OPS.map((o) => <option key={o} value={o}>{t(`editor.ops.${o}`)}</option>)}</Select>
                  {c.op === 'count_window' ? (
                    <div className="flex flex-wrap items-center gap-1.5 text-sm">{logSignature(r.trigger, c) ? <Input id={`rc-${i}`} {...inv(errs, `rc-${i}`)} aria-label={t('editor.signature')} className="w-full" value={c.value} spellCheck={false} placeholder="Failed password for <name> from <ip> port <n> ssh<n>" onChange={(e) => cond(i, { value: e.target.value })} /> : null}<Input {...(logSignature(r.trigger, c) ? {} : { id: `rc-${i}`, ...inv(errs, `rc-${i}`) })} aria-label={t('editor.atLeast')} type="number" min={1} value={c.n ?? 3} onChange={(e) => cond(i, { n: Number(e.target.value) })} /><span className="whitespace-nowrap">{t('editor.within')}</span><Input aria-label={t('editor.minutes')} type="number" min={1} value={c.window_min ?? 10} onChange={(e) => cond(i, { window_min: Number(e.target.value) })} /><span>min</span></div>
                  ) : c.op === 'first_time' ? (
                    <div className="flex items-center gap-1.5 text-sm"><span className="whitespace-nowrap">{t('editor.inLast')}</span><Input id={`rc-${i}`} {...inv(errs, `rc-${i}`)} aria-label={t('editor.hours')} type="number" min={1} value={c.n ?? 24} onChange={(e) => cond(i, { n: Number(e.target.value) })} /><span>h</span></div>
                  ) : (
                    <Input id={`rc-${i}`} {...inv(errs, `rc-${i}`)} aria-label={t('editor.value')} value={c.value} spellCheck={false} placeholder={c.op === 'device_type' ? KINDS.slice(7, 11).join(',') : c.op === 'in_cidr' ? '192.168.10.0/24' : c.op === 'in' ? 'a,b,c' : ''} onChange={(e) => cond(i, { value: e.target.value })} />
                  )}
                  <Button size="icon" variant="ghost" aria-label={t('editor.removeCondition')} onClick={() => set({ conditions: r.conditions.filter((_, j) => j !== i) })}><Trash2 className="size-4" aria-hidden /></Button>
                  {errs[`rc-${i}`] ? <p id={`rc-${i}-error`} className="text-meta text-danger [overflow-wrap:anywhere] sm:col-span-4">{errs[`rc-${i}`]}</p> : null}
                </div>
              ))}
              <div><Button size="sm" onClick={() => set({ conditions: [...r.conditions, { field: trig?.fields[0]?.key ?? '', op: 'eq', value: '', n: null, window_min: null }] })}><Plus className="size-4" aria-hidden />{t('editor.addCondition')}</Button></div>
            </section>

            <section className="grid gap-3" aria-label={t('editor.then')}>
              <h3 className="text-sm font-semibold">{t('editor.then')}</h3>
              <Notice tone="warn" role="note" className="mb-0" title={t('editor.attacker')} info={t('editor.attackerInfo')} />
              <ol className="grid gap-3">
                {actions.map((a, i) => <ActionRow key={`${a.action_id}-${i}`} a={a} i={i} n={actions.length} cat={cat} trig={trig} errs={errs}
                  onChange={(x) => set({ actions: r.actions.map((y, j) => (j === i ? x : y)) })} onMove={(d) => { const l = [...r.actions]; const [m] = l.splice(i, 1); l.splice(i + d, 0, m!); set({ actions: l }) }} onRemove={() => set({ actions: r.actions.filter((_, j) => j !== i) })} />)}
              </ol>
              <div className="flex flex-wrap gap-2">
                <Button size="sm" onClick={() => addAction(first)}><Plus className="size-4" aria-hidden />{t('editor.addAction')}</Button>
                {admin ? <Button size="sm" onClick={() => setCustom(true)}><Plus className="size-4" aria-hidden />{t('editor.newCustom')}</Button> : null}
              </div>
              <div className="flex items-center gap-1 text-meta text-muted"><p>{t('editor.approvalDefault')}</p><InfoTip topic={t('editor.then')}>{t('editor.approvalDefaultInfo')}</InfoTip></div>
            </section>

            <section className="grid gap-3" aria-label={t('editor.limits')}>
              <h3 className="text-sm font-semibold">{t('editor.limits')}</h3>
              <Field htmlFor="rule-hour" label={t('rules.perHour')} hint={t('rules.perHourHint')} error={errs['rule-hour']} className="max-w-xs"><Input id="rule-hour" {...inv(errs, 'rule-hour')} type="number" min={1} max={100} value={r.max_per_hour} onChange={(e) => set({ max_per_hour: Number(e.target.value) })} /></Field>
              <Card className="grid gap-2">
                <div className="flex items-center gap-2.5">
                  <Switch id="rule-pre" checked={r.pre_approved} disabled={!admin || (!r.pre_approved && !eligible)} onCheckedChange={(v) => set({ pre_approved: v })} />
                  <label htmlFor="rule-pre" className="grid text-sm"><span className="font-medium">{t('editor.pre')}</span><span className="text-meta text-muted">{t('editor.preHint')}</span></label>
                  <InfoTip topic={t('editor.pre')}>{t('editor.preHintInfo')}</InfoTip>
                </div>
                {!admin ? <p className="text-meta text-muted">{t('editor.preAdmin')}</p> : !eligible && !r.pre_approved ? <p className="text-meta text-muted">{t('editor.preNotEligible')}</p> : null}
                {r.pre_approved ? <Notice tone="danger" role="alert" className="mb-0" title={t('editor.preWarning')} info={t('editor.preWarningInfo')} /> : null}
                {why ? <p role="alert" className="text-meta text-danger">{t('editor.preBad')}</p> : null}
              </Card>
            </section>

            {result ? <SimResult s={result} /> : null}
            {error ? <Notice tone="danger" role="alert" ref={alertRef} className="mb-0" title={error} /> : null}
            <DialogFooter>
              <Button type="button" disabled={!r.actions.length} busy={sim.isPending} busyLabel={t('simulating')} onClick={() => { if (checked()) sim.mutate(input(), { onSuccess: setResult, onError: refused }) }}><FlaskConical className="size-4" aria-hidden />{t('editor.simulate')}</Button>
              <DialogClose asChild><Button type="button">{t('common:cancel')}</Button></DialogClose>
              <Button type="submit" variant="primary" busy={save.isPending} busyLabel={t('common:busy.saving')}>{t('common:save')}</Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>
      {custom ? <ActionDialog action={null} cat={cat} onClose={() => setCustom(false)} onSaved={(a) => addAction(a)} /> : null}
    </>
  )
}
