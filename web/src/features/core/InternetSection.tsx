import { useTranslation } from 'react-i18next'
import { Notice, PageHeader } from '@/components/common/PageHeader'
import { SettingsGroup, SettingsGroups } from '@/components/common/SettingsLayout'
import { TextLink } from '@/components/common/TextLink'
import { QueryState } from '@/components/common/States'
import { fmtDateTime } from '@/lib/format'
import { InternetForm, useInternet } from './InternetForm'

const DIRECT = ['scans', 'own', 'mail', 'clock'] as const

/** Settings → Internet access (S-CORE-8): directly, or through the company's proxy; proved against every site the box needs. */
export default function InternetSection() {
  const { t } = useTranslation(['core', 'internet'])
  const q = useInternet()
  return (
    <>
      <PageHeader title={t('settings.internet')} meta={t('internet:meta')} info={t('internet:metaInfo')} stories={['S-CORE-8']} />
      <QueryState query={q}>{(d) => !d.available ? <Notice tone="off" title={t('internet:unavailable')} actions={<TextLink to="/settings/updates">{t('internet:openUpdates')}</TextLink>}>{t('internet:unavailableBody')}</Notice> : (
        <div className="grid gap-6">
          <InternetForm initial={d} />
          {d.on ? (
            <SettingsGroups>
              <SettingsGroup id="internet-direct" title={t('internet:direct.title')} description={t('internet:direct.desc')}
                aside={d.changed_at && d.changed_by ? <span className="text-muted">{t('internet:changed', { when: fmtDateTime(d.changed_at), who: d.changed_by })}</span> : undefined}>
                <ul className="grid list-disc gap-1 pl-4 text-sm">{DIRECT.map((k) => <li key={k}>{t(`internet:direct.items.${k}`)}</li>)}</ul>
              </SettingsGroup>
            </SettingsGroups>
          ) : null}
        </div>
      )}</QueryState>
    </>
  )
}
