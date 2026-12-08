import { useState, type ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import { toast } from 'sonner'
import { Notice } from '@/components/common/PageHeader'
import { SaveBar, SettingsGroup, SettingsGroups } from '@/components/common/SettingsLayout'
import { Meter, Stat, StatGroup } from '@/components/common/Stat'
import { InfoTip } from '@/components/common/InfoTip'
import { Button } from '@/components/ui/button'
import { RadioGroup, RadioItem } from '@/components/ui/checkbox'
import { Field, Input, Label } from '@/components/ui/input'
import { Switch } from '@/components/ui/switch'
import { ApiError } from '@/lib/api'
import { fmtDate, fmtDateTime, fmtNumber } from '@/lib/format'
import { useCan } from '@/lib/session'
import { useResumeBackground, useSaveConfig } from './api'
import { budgetPct } from './Budget'
import { ActionError } from './parts'
import type { AiConfigView, AiTier } from './types'

const LIMITS = ['run_limit', 'conversation_limit', 'repeat_limit', 'hourly_limit'] as const
type LimitKey = (typeof LIMITS)[number]
const DEFAULTS: Record<LimitKey, number> = { run_limit: 2_000_000, conversation_limit: 3_000_000, repeat_limit: 5, hourly_limit: 5_000_000 }
const MAX: Record<LimitKey, number> = { run_limit: Number.MAX_SAFE_INTEGER, conversation_limit: Number.MAX_SAFE_INTEGER, repeat_limit: 1000, hourly_limit: Number.MAX_SAFE_INTEGER }
const TIERS: AiTier[] = ['min', 'med', 'max']

/** A token count as people read it: 1,234 / 97.4k / 1.8M. */
export function fmtTokens(n: number): string {
  const cut = (v: number) => (Math.round(v * 10) / 10).toLocaleString('en-US')
  if (n >= 1e6) return `${cut(n / 1e6)}M`
  if (n >= 1e4) return `${cut(n / 1e3)}k`
  return fmtNumber(n)
}

/** A number input with its unit inside, on the right ("tokens", "%"). */
export function UnitInput({ unit, className, ...props }: React.ComponentProps<typeof Input> & { unit: string }) {
  return (
    <div className="relative">
      <Input {...props} className={`pr-16 ${className ?? ''}`} />
      <span aria-hidden className="pointer-events-none absolute inset-y-0 right-3 flex items-center text-meta text-faint">{unit}</span>
    </div>
  )
}

type Draft = { tier: AiTier; limited: boolean; cap: string; on: Record<LimitKey, boolean>; val: Record<LimitKey, string> }
const draftOf = (cfg: AiConfigView): Draft => ({
  tier: cfg.tier, limited: cfg.monthly_budget != null, cap: String(cfg.monthly_budget ?? 6_000_000),
  on: Object.fromEntries(LIMITS.map((k) => [k, cfg[k] != null])) as Record<LimitKey, boolean>,
  val: Object.fromEntries(LIMITS.map((k) => [k, String(cfg[k] ?? DEFAULTS[k])])) as Record<LimitKey, string>,
})

/**
 * Settings, AI › Budgets and limits (S-AI-4): what the AI used this month and this hour, then one form: the shared monthly budget, the
 * token level and the safety limits against spending that never stops (modules/ai guards.go). The limits hold whatever the monthly
 * budget is, also unlimited: the most tokens one run or one conversation may use, how many times a day a background job may run on the
 * same input, and the tokens an hour past which background jobs pause until an administrator resumes them. One save bar for all.
 */
export function BudgetsAndLimits({ cfg }: { cfg: AiConfigView }) {
  const { t } = useTranslation('ai')
  const admin = useCan('admin')
  const save = useSaveConfig()
  const [d, setD] = useState<Draft>(() => draftOf(cfg))
  const [errs, setErrs] = useState<Partial<Record<LimitKey | 'cap', string>>>({})
  const reason = admin ? undefined : t('common:needRole', { role: t('common:role.admin') })
  const dirty = JSON.stringify(d) !== JSON.stringify(draftOf(cfg))
  const set = (p: Partial<Draft>) => setD((x) => ({ ...x, ...p }))
  const clear = (k: LimitKey | 'cap') => setErrs((x) => ({ ...x, [k]: undefined }))
  const serverCap = save.error instanceof ApiError && save.error.code === 'invalid_cap' ? save.error.message : ''
  function submit(e: React.FormEvent) {
    e.preventDefault()
    const next: typeof errs = {}
    const c = Number(d.cap)
    if (d.limited && (!Number.isSafeInteger(c) || c < 1)) next.cap = t('settings.err.cap')
    const out: Partial<Record<LimitKey, number | null>> = {}
    for (const k of LIMITS) {
      const n = Number(d.val[k])
      if (d.on[k] && (!Number.isSafeInteger(n) || n < 1 || n > MAX[k])) next[k] = t(`limits.${k}.err`)
      out[k] = d.on[k] ? n : null
    }
    setErrs(next)
    if (Object.keys(next).length) return
    save.mutate({ tier: d.tier, monthly_budget: d.limited ? c : null, redact_pii: cfg.redact_pii, ...out }, { onSuccess: () => toast.success(t('settings.saved')) })
  }
  const pct = cfg.monthly_budget == null ? 0 : budgetPct(cfg.month_used, cfg.monthly_budget)
  const capErr = errs.cap ?? (serverCap || undefined)
  const hourPct = cfg.hourly_limit ? budgetPct(cfg.last_hour_tokens, cfg.hourly_limit) : 0
  return (
    <div className="grid gap-6">
      {cfg.paused ? <PausedNotice cfg={cfg} className="mb-0" /> : null}
      <StatGroup label={t('budgets.use')}>
        <Stat label={t('budgets.month')} value={fmtTokens(cfg.month_used)} unit={cfg.monthly_budget == null ? t('budgets.unlimited') : t('budgets.of', { n: fmtTokens(cfg.monthly_budget) })} tone={pct >= 100 ? 'danger' : undefined}
          foot={cfg.monthly_budget == null ? t('budgets.unlimitedFoot') : t('budgets.renews', { pct, date: fmtDate(cfg.renews_on) })}>
          {cfg.monthly_budget != null ? <Meter value={cfg.month_used} max={cfg.monthly_budget} /> : null}
        </Stat>
        <Stat label={t('budgets.hour')} value={fmtTokens(cfg.last_hour_tokens)} unit={cfg.hourly_limit ? t('budgets.of', { n: fmtTokens(cfg.hourly_limit) }) : undefined}
          foot={cfg.hourly_limit ? t('budgets.hourFoot', { pct: hourPct }) : t('budgets.hourOff')}>
          {cfg.hourly_limit ? <Meter value={cfg.last_hour_tokens} max={cfg.hourly_limit} /> : null}
        </Stat>
        <Stat label={t('budgets.research')} value={fmtTokens(cfg.research_used_month)}
          unit={cfg.monthly_budget == null ? undefined : t('budgets.of', { n: fmtTokens(Math.floor((cfg.monthly_budget * cfg.research_share) / 100)) })}
          foot={cfg.monthly_budget == null ? t('budgets.researchNoShare') : t('budgets.researchShare', { share: cfg.research_share })}>
          {cfg.monthly_budget != null ? <Meter value={cfg.research_used_month} max={Math.max(1, Math.floor((cfg.monthly_budget * cfg.research_share) / 100))} /> : null}
        </Stat>
      </StatGroup>

      <form id="ai-limits" onSubmit={submit} noValidate aria-label={t('budgets.title')} className="grid gap-3">
        <SettingsGroups label={t('budgets.title')}>
          <SettingsGroup id="ai-budget" title={t('budgets.budgetTitle')} description={t('budgets.budgetLine')} info={t('settings.capInfo')}>
            <div className="flex items-start gap-3">
              <Switch id="ai-cap-on" checked={d.limited} onCheckedChange={(v) => { set({ limited: v }); clear('cap') }} disabled={!admin} className="mt-0.5" />
              <div className="grid gap-0.5">
                <Label htmlFor="ai-cap-on">{t('settings.capOn')}</Label>
                <p className="text-meta text-muted">{t(d.limited ? 'settings.capOnHint' : 'settings.capOffHint')}</p>
              </div>
            </div>
            {d.limited ? (
              <Field label={t('settings.cap')} htmlFor="ai-cap" hint={t('settings.capHint')} error={capErr} className="max-w-xs">
                <UnitInput unit={t('budgets.tokens')} id="ai-cap" type="number" min={1} step={1000} value={d.cap} onChange={(e) => { set({ cap: e.target.value }); clear('cap') }} disabled={!admin} />
              </Field>
            ) : null}
            {pct >= 100 ? <p role="status" className="text-meta text-danger">{t('settings.budgetStop', { date: fmtDate(cfg.renews_on) })}</p>
              : pct >= 80 ? <div role="status" className="flex items-center gap-1 text-meta text-warn"><p>{t('settings.budgetWarn')}</p><InfoTip topic={t('settings.cap')}>{t('settings.budgetWarnInfo')}</InfoTip></div> : null}
          </SettingsGroup>
          <SettingsGroup id="ai-tier" title={t('settings.tier.title')} description={t('settings.tier.intro')} info={<><p>{t('settings.tier.introInfo')}</p><p>{t('settings.tier.maxInfo')}</p></>}>
            <RadioGroup value={d.tier} onValueChange={(v) => set({ tier: v as AiTier })} aria-label={t('settings.tier.title')} disabled={!admin} className="grid gap-2">
              {TIERS.map((k) => (
                <Choice key={k} id={`ai-tier-${k}`} value={k} title={t(`settings.tier.${k}.name`)} line={t(`settings.tier.${k}.sends`)}
                  note={cfg.tier_estimates[k] ? t('settings.tier.estimate', { n: fmtTokens(cfg.tier_estimates[k]!), month: fmtTokens(cfg.tier_estimates[k]! * 30) }) : t('settings.tier.estimateMax')} />
              ))}
            </RadioGroup>
          </SettingsGroup>
          <SettingsGroup id="ai-safety" title={t('limits.title')} description={t('limits.description')} info={t('limits.info')}>
            <div className="grid gap-4">
              {LIMITS.map((k) => (
                <div key={k} className="grid gap-2 sm:grid-cols-[minmax(0,1fr)_14rem] sm:items-start sm:gap-4">
                  <div className="flex items-start gap-3">
                    <Switch id={`ai-${k}-on`} checked={d.on[k]} onCheckedChange={(v) => { set({ on: { ...d.on, [k]: v } }); clear(k) }} disabled={!admin} className="mt-0.5" />
                    <div className="grid gap-0.5">
                      <div className="flex items-center gap-1"><Label htmlFor={`ai-${k}-on`}>{t(`limits.${k}.name`)}</Label><InfoTip topic={t(`limits.${k}.name`)}>{t(`limits.${k}.info`)}</InfoTip></div>
                      <p className="text-meta text-muted">{d.on[k] ? t(`limits.${k}.hint`) : t('limits.off')}</p>
                    </div>
                  </div>
                  {d.on[k] ? (
                    <Field label={t(`limits.${k}.field`)} htmlFor={`ai-${k}`} error={errs[k]} className="[&>label]:sr-only">
                      <UnitInput unit={k === 'repeat_limit' ? t('budgets.runs') : t('budgets.tokens')} id={`ai-${k}`} type="number" min={1} step={1} value={d.val[k]} disabled={!admin}
                        onChange={(e) => { set({ val: { ...d.val, [k]: e.target.value } }); clear(k) }} />
                    </Field>
                  ) : null}
                </div>
              ))}
            </div>
          </SettingsGroup>
        </SettingsGroups>
        {save.error && !serverCap ? <ActionError error={save.error} /> : null}
        {dirty ? <SaveBar dirty status={t('budgets.unsaved')} actions={<>
          <Button type="button" onClick={() => { setD(draftOf(cfg)); setErrs({}); save.reset() }}>{t('budgets.discard')}</Button>
          <Button type="submit" variant="primary" disabled={!admin} busy={save.isPending} busyLabel={t('common:busy.saving')} title={reason}>{t('budgets.save')}</Button>
        </>} /> : null}
      </form>
    </div>
  )
}

/** One choice of a radio group as a row: its radio, its name, what it does and a quiet note (an estimate). */
export function Choice({ id, value, title, line, note }: { id: string; value: string; title: string; line: ReactNode; note?: ReactNode }) {
  return (
    <div className="flex items-start gap-3 rounded-md border border-rule bg-surface p-3 has-[[data-state=checked]]:border-accent/60 has-[[data-state=checked]]:bg-accent-soft/40">
      <RadioItem id={id} value={value} className="mt-0.5" />
      <div className="grid gap-0.5">
        <Label htmlFor={id}>{title}</Label>
        <p className="text-meta text-muted">{line}</p>
        {note ? <p className="text-meta text-faint">{note}</p> : null}
      </div>
    </div>
  )
}

/** Background jobs paused by the hourly limit: what happened, and for an administrator the button that resumes them. */
export function PausedNotice({ cfg, className = 'mb-4' }: { cfg: AiConfigView; className?: string }) {
  const { t } = useTranslation('ai')
  const admin = useCan('admin')
  const resume = useResumeBackground()
  if (!cfg.paused) return null
  const v = { at: fmtDateTime(cfg.paused.at), tokens: fmtNumber(cfg.paused.tokens), limit: fmtNumber(cfg.paused.limit) }
  return (
    <Notice tone="danger" role="alert" className={className} title={t('limits.paused.title')} info={t('limits.paused.info')}
      actions={admin ? <Button size="sm" variant="primary" busy={resume.isPending} busyLabel={t('common:busy.saving')} onClick={() => resume.mutate(undefined, { onSuccess: () => toast.success(t('limits.paused.resumed')) })}>{t('limits.paused.resume')}</Button>
        : <p className="text-meta text-muted">{t('limits.paused.askAdmin')}</p>}>
      {t('limits.paused.body', v)}
      {resume.error ? <ActionError error={resume.error} /> : null}
    </Notice>
  )
}
