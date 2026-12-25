import { Link } from 'react-router'
import { useTranslation } from 'react-i18next'
import { Notice } from '@/components/common/PageHeader'
import { Button } from '@/components/ui/button'
import { fmtDate, fmtNumber } from '@/lib/format'
import { useModuleEnabled } from '@/lib/modules'
import { useMe } from '@/lib/session'
import { SkipButton, useSkips } from '@/features/core/skips'
import { useAiConfig, useProfiles } from './api'
import { LogsNotice } from './LogsSettings'
import { PausedNotice } from './SafetyLimits'

/** The share of a monthly budget used, rounded down, as the box counts it (80 % warns, 100 % stops). */
export const budgetPct = (used: number, budget: number) => (budget > 0 ? Math.floor((used * 100) / budget) : 0)
const tone = (pct: number) => (pct >= 100 ? 'font-medium text-danger' : pct >= 80 ? 'font-medium text-warn' : undefined)

/** "1,234 of 6,000,000 tokens (0 %)", red at 100 %, amber from 80 % (S-AI-4); without a budget (an unlimited box, a profile with no
 *  own limit) its use only. */
export function BudgetUse({ used, budget, of = 'profile' }: { used: number; budget: number | null; of?: 'box' | 'profile' }) {
  const { t } = useTranslation('ai')
  if (budget == null) return <span>{t(of === 'box' ? 'budget.useUnlimited' : 'budget.useNoLimit', { used: fmtNumber(used) })}</span>
  const pct = budgetPct(used, budget)
  return <span className={tone(pct)}>{t('budget.use', { used: fmtNumber(used), budget: fmtNumber(budget), pct })}</span>
}

/** Where an administrator lifts a profile's own limit: its Edit dialog, opened on the limit field (Settings, AI). */
export const profileLimitLink = (id: string) => `/settings/ai?profile=${encodeURIComponent(id)}#ai-profiles`

type Line = { key: string; budget: number; title: string; body: string; info: string; stop: boolean; to: string; action: string; ask: string }

/** The budgets at 80 % or more, each with the control that lifts exactly that budget: the box's shared budget, or a profile's own limit. */
function useBudgetLines(on: boolean, only?: 'profiles'): Line[] | null {
  const { t } = useTranslation('ai')
  const cfg = useAiConfig(on)
  const profiles = useProfiles(on)
  if (!on || !cfg.data) return null
  const c = cfg.data
  const date = fmtDate(c.renews_on)
  const lines: Line[] = []
  const box = c.monthly_budget == null ? 0 : budgetPct(c.month_used, c.monthly_budget) // unlimited: nothing to warn about
  if (box >= 80 && c.monthly_budget != null && only !== 'profiles') {
    const v = { used: fmtNumber(c.month_used), budget: fmtNumber(c.monthly_budget), pct: box, date }
    lines.push({ key: 'box', budget: c.monthly_budget, stop: box >= 100, title: t(box >= 100 ? 'budget.home.boxStopTitle' : 'budget.home.boxWarnTitle', v), body: t(box >= 100 ? 'budget.home.boxStop' : 'budget.home.boxWarn', v), info: t(box >= 100 ? 'budget.home.boxStopInfo' : 'budget.home.boxWarnInfo', v), to: '/settings/ai#ai-cap', action: t('budget.home.raise'), ask: t('budget.home.askAdmin') })
  }
  for (const p of profiles.data?.items ?? []) {
    if (p.monthly_budget == null) continue // no own limit: only the box's budget applies
    const pct = budgetPct(p.used_month, p.monthly_budget)
    if (pct < 80) continue
    const v = { name: p.name, used: fmtNumber(p.used_month), budget: fmtNumber(p.monthly_budget), pct, date, box: fmtNumber(c.monthly_budget) }
    lines.push({ key: p.id, budget: p.monthly_budget, stop: pct >= 100, title: t(pct >= 100 ? 'budget.home.profileStopTitle' : 'budget.home.profileWarnTitle', v), body: t(pct >= 100 ? 'budget.home.profileStop' : 'budget.home.profileWarn', v), info: t(pct >= 100 ? 'budget.home.profileStopInfo' : 'budget.home.profileWarnInfo', v), to: profileLimitLink(p.id), action: t('budget.home.raiseProfile', v), ask: t('budget.home.askAdminProfile', v) })
  }
  return lines
}

/**
 * S-AI-4: says when a monthly AI budget is at 80 % or used up, before AI jobs stop and when they have stopped, with the renewal day.
 * Each line names its budget (the box's shared one, or a profile's own limit) and, for an administrator, links to the control that
 * lifts that budget, so raising it lets the AI run again. Home shows every line; `only="profiles"` shows the profiles' own limits only,
 * for pages that already show the box's budget (Settings, the Assistant's usage). Shown while the AI module is on. An administrator
 * can skip a line until the budget renews (its key carries the renewal day), also the "used up" one: Settings still shows the use in red.
 */
export function AiBudgetPrompt({ only, className = 'mb-6' }: { only?: 'profiles'; className?: string }) {
  const on = useModuleEnabled('ai') === true
  const all = useBudgetLines(on, only)
  const cfg = useAiConfig(on)
  const { data: me } = useMe()
  const skips = useSkips(on)
  // a budget raised and used up again is news: the key of the "used up" line names the budget
  const skipKey = (l: Line) => `ai_budget:${l.key}${l.stop ? `_used-up-${l.budget}` : ''}:${cfg.data?.renews_on}`
  const lines = all?.filter((l) => !skips.pending && !skips.has(skipKey(l)))
  // Background jobs paused by the hourly safety limit: said on Home, with the button that resumes them (Settings says it in its section)
  const paused = !only && cfg.data?.paused ? <PausedNotice cfg={cfg.data} className={lines?.length ? 'mb-2' : className} /> : null
  // the one-time notice that the AI now reads log lines, on the same pages (Settings, AI draws its own)
  const logs = !only && on ? <LogsNotice className={className} /> : null
  if (!lines || lines.length === 0) return <>{logs}{paused}</>
  const admin = me?.role === 'admin'
  return (
    <>
    {logs}
    {paused}
    <div role={lines.some((l) => l.stop) ? 'alert' : 'status'} className={`grid gap-2 ${className}`}>
      {lines.map((l) => (
        <Notice key={l.key} tone={l.stop ? 'danger' : 'warn'} className="mb-0" title={l.title} info={l.info}
          actions={admin ? <><Button asChild size="sm" variant="primary"><Link to={l.to}>{l.action}</Link></Button><SkipButton noticeKey={skipKey(l)} /></> : <p className="text-meta text-muted">{l.ask}</p>}>
          {l.body}
        </Notice>
      ))}
    </div>
    </>
  )
}
