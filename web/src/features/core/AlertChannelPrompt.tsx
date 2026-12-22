import { Link } from 'react-router'
import { useTranslation } from 'react-i18next'
import { Button } from '@/components/ui/button'
import { Notice } from '@/components/common/PageHeader'
import { useModuleEnabled } from '@/lib/modules'
import { useMe } from '@/lib/session'
import { useChannels } from '@/features/notify/api'
import { SkipButton, useSkipped } from './skips'

/**
 * S-NOT-1: the alert channel is optional in setup (its last step can be skipped), so Home tells an administrator that no alert
 * channel is set up and switched on, with a link to Settings → Alert channels, until one is or they skip it. Only administrators (they alone read and
 * change channels) and only while the Notifications module is on (switched off, nobody wants alerts).
 */
export function AlertChannelPrompt() {
  const { t } = useTranslation('core')
  const { data: me } = useMe()
  const notifyOn = useModuleEnabled('notify')
  const ask = me?.role === 'admin' && notifyOn === true
  const ch = useChannels({ retry: false, enabled: ask })
  const skip = useSkipped('alert_channel', ask)
  if (!ask || skip.pending || skip.skipped || !ch.data || ch.data.channels.some((c) => c.configured && c.enabled)) return null
  return (
    <Notice tone="warn" role="status" className="mb-6" title={t('alertChannelPrompt.title')} info={<><p>{t('alertChannelPrompt.bodyInfo')}</p><p>{t('alertChannelPrompt.noAlerts')}</p></>}
      actions={<><Button asChild size="sm" variant="primary"><Link to="/settings/channels">{t('alertChannelPrompt.go')}</Link></Button><SkipButton noticeKey="alert_channel" /></>}>
      <p>{t('alertChannelPrompt.body')}</p>
    </Notice>
  )
}
