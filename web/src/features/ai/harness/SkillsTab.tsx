import { useTranslation } from 'react-i18next'
import { toast } from 'sonner'
import { SettingsGroup } from '@/components/common/SettingsLayout'
import { QueryState } from '@/components/common/States'
import { ListRow } from '@/components/common/ListParts'
import { useSkills, useToggleSkill } from '../harness-api'
import { List, Toggle } from './shared'
import { errorText } from '@/lib/errorText'

/** The product's skills (docs/AI_ASSISTANT.md §2): each skill does one specific job, turned on/off separately. */
export default function SkillsTab() {
  const { t } = useTranslation('ai')
  const skills = useSkills()
  const toggle = useToggleSkill()
  return (
    <SettingsGroup id="ai-skills" title={t('harness.skills.title')} description={t('harness.skills.body')} info={t('harness.skills.bodyInfo')}>
      <QueryState query={skills}>
        {({ items }) => (
          <List label={t('harness.skills.title')}>
            {items.map((s) => (
              <ListRow key={s.id} off={!s.enabled} title={s.name}
                meta={[s.what, s.jobs.length ? t('harness.skills.usedBy', { jobs: s.jobs.map((j) => t(`jobs.${j}.name`)).join(', ') }) : t('harness.skills.batch')]}
                actions={<Toggle saving={toggle} checked={s.enabled} label={t('harness.skills.enable', { name: s.name })} onChange={(enabled) => toggle.mutate({ id: s.id, enabled }, { onError: (e) => toast.error(errorText(e)) })} />} />
            ))}
          </List>
        )}
      </QueryState>
    </SettingsGroup>
  )
}
