// The AI on the logs (S-AI-1, S-AI-4): in Settings, AI the switch, where the lines go, the models that read them with their test and
// what watching costs; and the notice after an update that the AI now reads log lines.
import { Link } from 'react-router'
import { useTranslation } from 'react-i18next'
import { toast } from 'sonner'
import { Notice } from '@/components/common/PageHeader'
import { ResourceList, ResourceRow } from '@/components/common/ResourceList'
import { SettingsGroup, SettingsGroups } from '@/components/common/SettingsLayout'
import { StateDot, type StateTone } from '@/components/common/StateDot'
import { Button } from '@/components/ui/button'
import { Label } from '@/components/ui/input'
import { Switch } from '@/components/ui/switch'
import { errorText } from '@/lib/errorText'
import { useCan } from '@/lib/session'
import { useAiConfig, useAssignments, useCloseLogsNotice, useLogTests, useLogWatch, useProfiles, useSaveConfig, useTestLogModel } from './api'
import { fmtTokens } from './SafetyLimits'
import { ActionError } from './parts'
import type { AiConfigView, AiJob, AiProfile, Assignments, LogModelTest } from './types'

const JOBS = ['log-digest', 'log-investigate'] as const satisfies readonly AiJob[]
const TONE: Record<LogModelTest['state'], StateTone> = { not_run: 'off', running: 'accent', passed: 'ok', failed: 'danger', too_slow: 'danger', reads_too_little: 'danger' }
const list = new Intl.ListFormat('en', { type: 'conjunction' })
const or = new Intl.ListFormat('en', { type: 'disjunction' })

/** The profiles that read log lines: the first choice of the two jobs, and those asked only when it does not answer. */
function readers(profiles: AiProfile[], assign: Assignments) {
  const of = (slot: 'primary' | 'fallback') => [...new Set(JOBS.map((j) => assign.jobs[j]?.[slot]))].flatMap((id) => profiles.find((p) => p.id === id) ?? [])
  const primary = of('primary')
  return { primary, fallback: of('fallback').filter((p) => !primary.includes(p)) }
}

export function LogsSettings({ cfg, profiles, assign }: { cfg: AiConfigView; profiles: AiProfile[]; assign: Assignments }) {
  const { t } = useTranslation('ai')
  const admin = useCan('admin')
  const save = useSaveConfig()
  const { primary, fallback } = readers(profiles, assign)
  // the hosts of the cloud models are named once, under "Where your data goes"
  const where = (p: AiProfile) => `${p.name} (${t(p.location === 'internal' ? 'logAi.settings.inside' : 'logAi.settings.cloud')})`
  return (
    <SettingsGroups label={t('logAi.settings.title')} className="mt-8">
      <SettingsGroup id="ai-logs" title={t('logAi.settings.title')} description={t('logAi.settings.line')} info={<><p>{t('logAi.settings.info')}</p><p>{t('logAi.settings.never')}</p></>}>
        <div className="flex items-start gap-3">
          <Switch id="ai-logs-on" checked={cfg.logs_ai} disabled={!admin} title={admin ? undefined : t('common:needRole', { role: t('common:role.admin') })} pending={save.isPending} failed={save.isError} className="mt-0.5"
            saved={() => t('settings.saved')}
            onCheckedChange={(v) => save.mutate({ tier: cfg.tier, monthly_budget: cfg.monthly_budget, redact_pii: cfg.redact_pii, logs_ai: v }, { onError: (e) => toast.error(errorText(e)) })} />
          <div className="grid min-w-0 gap-0.5">
            <Label htmlFor="ai-logs-on">{t('logAi.settings.switch')}</Label>
            {!cfg.logs_ai ? <p className="text-meta text-muted">{t('logAi.settings.off')}</p>
              : primary.length ? (
                <>
                  <p className="text-meta text-muted [overflow-wrap:anywhere]">{t('logAi.settings.goTo', { models: list.format(primary.map(where)) })}{fallback.length ? ` ${t('logAi.settings.goElse', { models: list.format(fallback.map(where)) })}` : ''}</p>
                  <p className="text-meta text-muted">{t('logAi.settings.masked')}</p>
                </>
              ) : <p className="text-meta text-muted">{t(profiles.length ? 'logAi.settings.noneAssigned' : 'logAi.settings.noModel')}</p>}
          </div>
        </div>
        {cfg.logs_ai && profiles.length ? <Models primary={primary} fallback={fallback} assign={assign} /> : null}
      </SettingsGroup>
    </SettingsGroups>
  )
}

/** Each model that would read lines, what it does and how its test went; a job without one; what watching takes. */
function Models({ primary, fallback, assign }: { primary: AiProfile[]; fallback: AiProfile[]; assign: Assignments }) {
  const { t } = useTranslation('ai')
  const admin = useCan('admin')
  const tests = useLogTests()
  const run = useTestLogModel()
  const watch = useLogWatch(0, 1)
  const does = (p: AiProfile) => {
    const jobs = (slot: 'primary' | 'fallback') => list.format(JOBS.filter((j) => assign.jobs[j]?.[slot] === p.id).map((j) => t(`jobs.${j}.name`)))
    const [first, second] = [jobs('primary'), jobs('fallback')]
    return [first, second ? t('logAi.settings.fallbackOf', { jobs: second }) : ''].filter(Boolean).join(', ')
  }
  return (
    <>
      {JOBS.filter((j) => !assign.jobs[j]?.primary).map((j) => (
        <p key={j} className="text-sm">{t('logAi.settings.jobNone', { job: t(`jobs.${j}.name`) })} <Link to={`/settings/ai#ai-job-${j}`} className="link">{t('logAi.settings.choose', { job: t(`jobs.${j}.name`) })}</Link></p>
      ))}
      {primary.length ? (
        <ResourceList label={t('logAi.settings.models')}>
          {[...primary, ...fallback].map((p) => {
            const test = tests.data?.profiles[p.id]
            return (
              // the state sits beside the name: the group's column is too narrow for a column of its own
              <ResourceRow key={p.id} title={p.name} sub={`${p.model} · ${does(p)}`} badges={test ? <StateDot tone={TONE[test.state]} pulse={test.state === 'running'}>{t(`logAi.settings.test.${test.state}`)}</StateDot> : null}
                control={test && test.state !== 'running' ? (
                  <Button ai size="sm" aria-label={t('logAi.settings.testAgainOf', { name: p.name })} disabled={!admin} busy={run.isPending && run.variables === p.id} busyLabel={t('common:busy.testing')} onClick={() => run.mutate(p.id)}>{t('logAi.settings.testAgain')}</Button>
                ) : undefined}>
                {test ? <p className="text-muted [overflow-wrap:anywhere]">{test.text}</p> : null}
              </ResourceRow>
            )
          })}
        </ResourceList>
      ) : null}
      {tests.error ? <ActionError error={tests.error} /> : null}
      <ActionError error={run.error} />
      {watch.data?.looks_a_day ? <p className="text-meta text-muted">{t('logAi.settings.cost', { count: watch.data.looks_a_day, tokens: fmtTokens(watch.data.tokens_a_month) })}</p> : null}
    </>
  )
}

/** Once after an update, for an administrator of a box that already had a model: the AI now reads log lines, where they go. */
export function LogsNotice({ className = 'mb-6' }: { className?: string }) {
  const admin = useCan('admin')
  const cfg = useAiConfig(admin)
  return admin && cfg.data?.logs_ai_notice ? <NoticeText className={className} /> : null
}

function NoticeText({ className }: { className: string }) {
  const { t } = useTranslation('ai')
  const profiles = useProfiles()
  const assign = useAssignments()
  const close = useCloseLogsNotice()
  if (!profiles.data || !assign.data) return null
  const { primary, fallback } = readers(profiles.data.items, assign.data)
  const models = primary.length ? list.format(primary.map((p) => p.name)) : t('logAi.notice.yours')
  const press = (turnOff: boolean) => close.mutate(turnOff, { onError: (e) => toast.error(errorText(e)) })
  return (
    <Notice tone="accent" role="status" className={className} title={t('logAi.notice.title')}
      actions={<>
        <Button size="sm" busy={close.isPending && close.variables === true} busyLabel={t('common:busy.saving')} onClick={() => press(true)}>{t('logAi.notice.off')}</Button>
        <Button size="sm" variant="primary" busy={close.isPending && close.variables === false} busyLabel={t('common:busy.saving')} onClick={() => press(false)}>{t('logAi.notice.ok')}</Button>
      </>}>
      {fallback.length ? t('logAi.notice.bodyElse', { models, others: or.format(fallback.map((p) => p.name)) }) : t('logAi.notice.body', { models })}
    </Notice>
  )
}
