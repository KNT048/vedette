import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { toast } from 'sonner'
import { SettingsGroup, SettingsGroups, Unsaved } from '@/components/common/SettingsLayout'
import { Button } from '@/components/ui/button'
import { Field } from '@/components/ui/input'
import { useCan } from '@/lib/session'
import { useActivitySettings, useSaveActivitySettings } from '../api'
import { ActionError } from '../parts'
import { UnitInput } from '../SafetyLimits'
import RulesTab from './RulesTab'
import MemoryTab from './MemoryTab'
import SkillsTab from './SkillsTab'
import KnowledgeTab from './KnowledgeTab'
import HooksTab from './HooksTab'

/** Settings, AI › Advanced (S-AI-7, S-AI-8): how the AI is steered and checked, as settings groups: rules, memory, skills, knowledge,
 *  hooks, and how long the activity log is kept. Each list saves as it changes; the retention has its own Save. */
export default function AdvancedTab() {
  const { t } = useTranslation('ai')
  return (
    <SettingsGroups label={t('tabs.advanced')}>
      <RulesTab />
      <MemoryTab />
      <SkillsTab />
      <KnowledgeTab />
      <HooksTab />
      <RetentionGroup />
    </SettingsGroups>
  )
}

/** S-AI-8: how long the activity log is kept. Minimum 90 days; entries can never be edited or deleted from here. */
function RetentionGroup() {
  const { t } = useTranslation('ai')
  const admin = useCan('admin')
  const cur = useActivitySettings()
  const save = useSaveActivitySettings()
  const [days, setDays] = useState<string | null>(null)
  const saved = String(cur.data?.retention_days ?? 365)
  const value = days ?? saved
  const n = Number(value)
  const err = !Number.isInteger(n) || n < 90 ? t('settings.retention.err') : ''
  return (
    <SettingsGroup id="ai-retention" title={t('settings.retention.title')} description={t('settings.retention.intro')} info={t('settings.retention.introInfo')}>
      <form noValidate aria-label={t('settings.retention.title')} className="flex flex-wrap items-start gap-2"
        onSubmit={(e) => { e.preventDefault(); if (!err) save.mutate({ retention_days: n }, { onSuccess: () => { setDays(null); toast.success(t('settings.retention.saved')) } }) }}>
        <Field label={t('settings.retention.label')} htmlFor="ai-retention" hint={t('settings.retention.hint')} error={err || undefined} className="w-48">
          <UnitInput unit={t('settings.retention.unit')} id="ai-retention" type="number" min={90} max={3650} value={value} onChange={(e) => setDays(e.target.value)} disabled={!admin} />
        </Field>
        <Button type="submit" className="mt-6.5" disabled={!admin || !!err || cur.isPending || value === saved} busy={save.isPending} busyLabel={t('common:busy.saving')} title={admin ? undefined : t('common:needRole', { role: t('common:role.admin') })}>{t('common:save')}</Button>
        {cur.data && value !== saved ? <Unsaved className="mt-8">{t('core:form.unsaved')}</Unsaved> : null}
      </form>
      {save.error ? <ActionError error={save.error} /> : null}
    </SettingsGroup>
  )
}
