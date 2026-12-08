import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { toast } from 'sonner'
import { SaveBar, SettingsGroup, SettingsGroups } from '@/components/common/SettingsLayout'
import { InfoTip } from '@/components/common/InfoTip'
import { Button } from '@/components/ui/button'
import { RadioGroup } from '@/components/ui/checkbox'
import { Field, Label } from '@/components/ui/input'
import { Switch } from '@/components/ui/switch'
import { fmtDate, fmtNumber } from '@/lib/format'
import { useCan } from '@/lib/session'
import { useRuns, useSaveConfig } from './api'
import { ActionError } from './parts'
import { Choice, UnitInput } from './SafetyLimits'
import type { AiConfigView, AiRun } from './types'

/** Tokens per researched CVE from this box's own run log: the research tokens of the last 30 days over the distinct CVEs researched. null when none. */
function measuredPerCve(runs: AiRun[] | undefined): number | null {
  const since = Date.now() - 30 * 86_400_000
  const mine = (runs ?? []).filter((r) => r.skill === 'research-cves' && r.status === 'ok' && new Date(r.ts).getTime() >= since)
  const cves = new Set(mine.map((r) => r.target).filter(Boolean))
  if (mine.length === 0 || cves.size === 0) return null
  return Math.round(mine.reduce((n, r) => n + r.tokens_in + r.tokens_out, 0) / cves.size)
}

const MODES = ['economy', 'balanced', 'thorough'] as const
type Mode = (typeof MODES)[number]
type Draft = { on: boolean; mode: Mode; oldBoxOnly: boolean; share: string; daily: string }
const draftOf = (cfg: AiConfigView): Draft => ({ on: cfg.auto_read, mode: cfg.research_mode, oldBoxOnly: cfg.research_old_box_only, share: String(cfg.research_share), daily: String(cfg.daily_reads) })

/** Settings, AI › Research: how the customer's own AI researches CVEs Vedette cannot decide, as settings groups (when it runs by
 *  itself, how thorough, how much it may spend, what is sent) with one save bar. Tokens only, never money. */
export function ResearchForm({ cfg }: { cfg: AiConfigView }) {
  const { t } = useTranslation('ai')
  const admin = useCan('admin')
  const save = useSaveConfig()
  const fromLog = measuredPerCve(useRuns().data?.items)
  const [d, setD] = useState<Draft>(() => draftOf(cfg))
  const [errs, setErrs] = useState<{ share?: string; daily?: string }>({})
  const reason = admin ? undefined : t('common:needRole', { role: t('common:role.admin') })
  const dirty = JSON.stringify(d) !== JSON.stringify(draftOf(cfg))
  const set = (p: Partial<Draft>) => setD((x) => ({ ...x, ...p }))
  // An unlimited box has no share: the automatic research is held by its daily number of calls only (modules/ai research.go)
  const unlimited = cfg.monthly_budget == null
  const allowed = unlimited ? 0 : Math.floor((cfg.monthly_budget! * cfg.research_share) / 100)
  const left = unlimited ? 1 : Math.max(0, allowed - cfg.research_used_month)
  function submit(e: React.FormEvent) {
    e.preventDefault()
    const s = Number(d.share)
    const n = Number(d.daily)
    const next: typeof errs = {}
    if (!Number.isInteger(s) || s < 1 || s > 100) next.share = t('settings.research.shareErr')
    if (!Number.isInteger(n) || n < 1 || n > 5000) next.daily = t('settings.research.err')
    setErrs(next)
    if (next.share || next.daily) return
    save.mutate({ tier: cfg.tier, monthly_budget: cfg.monthly_budget, redact_pii: cfg.redact_pii, auto_read: d.on, daily_reads: n, research_mode: d.mode, research_share: s, research_old_box_only: d.oldBoxOnly },
      { onSuccess: () => toast.success(t('settings.saved')) })
  }
  const title = t('settings.research.title')
  return (
    <form id="ai-research" onSubmit={submit} noValidate aria-label={title} className="grid gap-3">
      <SettingsGroups label={title}>
        <SettingsGroup id="ai-research-auto" title={t('settings.research.autoTitle')} description={t('settings.research.line')} info={t('settings.research.intro')}>
          <div className="flex items-start gap-3">
            <Switch id="ai-auto-read" checked={d.on} onCheckedChange={(v) => set({ on: v })} disabled={!admin} className="mt-0.5" />
            <div className="grid gap-0.5">
              <Label htmlFor="ai-auto-read">{t('settings.research.switch')}</Label>
              <p className="text-meta text-muted">{t('settings.research.switchHint')}</p>
            </div>
          </div>
          <div className="flex items-start gap-3">
            <Switch id="ai-research-old" checked={d.oldBoxOnly} onCheckedChange={(v) => set({ oldBoxOnly: v })} disabled={!admin} className="mt-0.5" />
            <div className="grid gap-0.5">
              <div className="flex items-center gap-1">
                <Label htmlFor="ai-research-old">{t('settings.research.oldBoxOnly')}</Label>
                <InfoTip topic={t('settings.research.oldBoxOnly')}>{t('settings.research.oldBoxOnlyInfo')}</InfoTip>
              </div>
              <p className="text-meta text-muted">{t('settings.research.oldBoxOnlyHint')}</p>
            </div>
          </div>
        </SettingsGroup>
        <SettingsGroup id="ai-research-mode" title={t('settings.research.mode')} description={t('settings.research.modeLine')}>
          <RadioGroup value={d.mode} onValueChange={(v) => set({ mode: v as Mode })} aria-label={t('settings.research.mode')} disabled={!admin || !d.on} className="grid gap-2">
            {MODES.map((k) => {
              const est = cfg.research_estimates[k]
              const figure = est.measured ? est.tokens : k === cfg.research_mode ? fromLog : null
              return <Choice key={k} id={`ai-research-${k}`} value={k} title={t(`settings.research.modes.${k}.name`)} line={t(`settings.research.modes.${k}.what`)}
                note={figure !== null ? t('settings.research.perCveMeasured', { tokens: fmtNumber(figure) }) : undefined} />
            })}
          </RadioGroup>
        </SettingsGroup>
        <SettingsGroup id="ai-research-spend" title={t('settings.research.spendTitle')} description={t('settings.research.spendLine')}>
          <div className="grid gap-4 sm:grid-cols-2">
            <Field label={t('settings.research.share')} htmlFor="ai-research-share" hint={t('settings.research.shareHint')} info={t('settings.research.shareInfo')} error={errs.share}>
              <UnitInput unit={t('settings.research.unitPercent')} id="ai-research-share" type="number" min={1} max={100} step={1} value={d.share} disabled={!admin || !d.on}
                onChange={(e) => { set({ share: e.target.value }); setErrs((x) => ({ ...x, share: undefined })) }} />
            </Field>
            <Field label={t('settings.research.daily')} htmlFor="ai-daily-reads" hint={t('settings.research.dailyHint')} info={t('settings.research.dailyInfo')} error={errs.daily}>
              <UnitInput unit={t('settings.research.unitCalls')} id="ai-daily-reads" type="number" min={1} max={5000} step={1} value={d.daily} disabled={!admin || !d.on}
                onChange={(e) => { set({ daily: e.target.value }); setErrs((x) => ({ ...x, daily: undefined })) }} />
            </Field>
          </div>
          <div className="grid gap-1 text-meta">
            <p className={left === 0 ? 'text-warn' : undefined}>{unlimited ? t('settings.research.shareUnlimited', { used: fmtNumber(cfg.research_used_month) }) : t('settings.research.shareUse', { used: fmtNumber(cfg.research_used_month), allowed: fmtNumber(allowed), left: fmtNumber(left) })}</p>
            {left === 0 ? <p role="status" className="text-warn">{t('settings.research.shareOver', { date: fmtDate(cfg.renews_on) })}</p> : null}
            <p className="text-muted">{t('settings.research.today', { used: fmtNumber(cfg.reads_today), daily: fmtNumber(cfg.daily_reads) })}</p>
          </div>
        </SettingsGroup>
        {/* privacy: what leaves the box for this job is said in full, not folded */}
        <SettingsGroup id="ai-research-sent" title={t('settings.research.sentTitle')} description={t('settings.research.sentLine')} info={t('settings.research.info')}>
          <p className="text-sm text-muted">{t('settings.research.sentBody')}</p>
        </SettingsGroup>
      </SettingsGroups>
      {save.error ? <ActionError error={save.error} /> : null}
      {dirty ? <SaveBar dirty status={t('budgets.unsaved')} actions={<>
        <Button type="button" onClick={() => { setD(draftOf(cfg)); setErrs({}); save.reset() }}>{t('budgets.discard')}</Button>
        <Button type="submit" variant="primary" disabled={!admin} busy={save.isPending} busyLabel={t('common:busy.saving')} title={reason}>{t('budgets.save')}</Button>
      </>} /> : null}
    </form>
  )
}
