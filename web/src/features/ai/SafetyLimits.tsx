import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { toast } from 'sonner'
import { Notice, Section } from '@/components/common/PageHeader'
import { InfoTip } from '@/components/common/InfoTip'
import { Button } from '@/components/ui/button'
import { Field, Input, Label } from '@/components/ui/input'
import { Switch } from '@/components/ui/switch'
import { fmtDateTime, fmtNumber } from '@/lib/format'
import { useCan } from '@/lib/session'
import { useResumeBackground, useSaveConfig } from './api'
import { ActionError } from './parts'
import type { AiConfigView } from './types'

const LIMITS = ['run_limit', 'repeat_limit', 'hourly_limit'] as const
type LimitKey = (typeof LIMITS)[number]
const DEFAULTS: Record<LimitKey, number> = { run_limit: 1_000_000, repeat_limit: 5, hourly_limit: 5_000_000 }
const MAX: Record<LimitKey, number> = { run_limit: Number.MAX_SAFE_INTEGER, repeat_limit: 1000, hourly_limit: Number.MAX_SAFE_INTEGER }

/**
 * S-AI-4: the safety limits against AI spending that never stops (modules/ai guards.go). They hold whatever the monthly budget is,
 * also unlimited: the most tokens one run may use, how many times a day a background job may run on the same input, and the tokens an
 * hour past which background jobs pause until an administrator resumes them. Each is on by default and can be set to any number, or off.
 */
export function SafetyLimits({ cfg }: { cfg: AiConfigView }) {
  const { t } = useTranslation('ai')
  const admin = useCan('admin')
  const save = useSaveConfig()
  const [on, setOn] = useState<Record<LimitKey, boolean>>({ run_limit: cfg.run_limit != null, repeat_limit: cfg.repeat_limit != null, hourly_limit: cfg.hourly_limit != null })
  const [val, setVal] = useState<Record<LimitKey, string>>({ run_limit: String(cfg.run_limit ?? DEFAULTS.run_limit), repeat_limit: String(cfg.repeat_limit ?? DEFAULTS.repeat_limit), hourly_limit: String(cfg.hourly_limit ?? DEFAULTS.hourly_limit) })
  const [errs, setErrs] = useState<Partial<Record<LimitKey, string>>>({})
  const reason = admin ? undefined : t('common:needRole', { role: t('common:role.admin') })
  function submit(e: React.FormEvent) {
    e.preventDefault()
    const next: typeof errs = {}
    const out: Partial<Record<LimitKey, number | null>> = {}
    for (const k of LIMITS) {
      const n = Number(val[k])
      if (on[k] && (!Number.isSafeInteger(n) || n < 1 || n > MAX[k])) next[k] = t(`limits.${k}.err`)
      out[k] = on[k] ? n : null
    }
    setErrs(next)
    if (Object.keys(next).length) return
    save.mutate({ tier: cfg.tier, monthly_budget: cfg.monthly_budget, redact_pii: cfg.redact_pii, ...out }, { onSuccess: () => toast.success(t('settings.saved')) })
  }
  return (
    <form id="ai-limits" onSubmit={submit} noValidate aria-label={t('limits.title')}>
      <Section title={t('limits.title')} description={t('limits.description')} info={t('limits.info')} stories={['S-AI-4']}>
        {cfg.paused ? <PausedNotice cfg={cfg} /> : null}
        <div className="grid gap-5 sm:grid-cols-3">
          {LIMITS.map((k) => (
            <div key={k} className="grid content-start gap-2">
              <div className="flex items-start gap-3">
                <Switch id={`ai-${k}-on`} checked={on[k]} onCheckedChange={(v) => { setOn((x) => ({ ...x, [k]: v })); setErrs((x) => ({ ...x, [k]: undefined })) }} disabled={!admin} className="mt-0.5" />
                <div className="flex items-center gap-1"><Label htmlFor={`ai-${k}-on`}>{t(`limits.${k}.name`)}</Label><InfoTip topic={t(`limits.${k}.name`)}>{t(`limits.${k}.info`)}</InfoTip></div>
              </div>
              {on[k] ? (
                <Field label={t(`limits.${k}.field`)} htmlFor={`ai-${k}`} hint={t(`limits.${k}.hint`)} error={errs[k]}>
                  <Input id={`ai-${k}`} type="number" min={1} step={1} value={val[k]} onChange={(e) => { setVal((x) => ({ ...x, [k]: e.target.value })); setErrs((x) => ({ ...x, [k]: undefined })) }} disabled={!admin}
                    aria-invalid={errs[k] ? true : undefined} aria-describedby={errs[k] ? `ai-${k}-error` : `ai-${k}-hint`} />
                </Field>
              ) : <p className="text-meta text-muted">{t('limits.off')}</p>}
            </div>
          ))}
        </div>
        <p className="mt-3 text-meta text-muted">{t('limits.lastHour', { n: fmtNumber(cfg.last_hour_tokens) })}</p>
        {save.error ? <div className="mt-3"><ActionError error={save.error} /></div> : null}
        <div className="mt-4"><Button type="submit" variant="primary" disabled={!admin} busy={save.isPending} busyLabel={t('common:busy.saving')} title={reason}>{t('common:save')}</Button></div>
      </Section>
    </form>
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
