import { useEffect, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Plus } from 'lucide-react'
import { Card } from '@/components/common/Card'
import { InfoTip } from '@/components/common/InfoTip'
import { ListRow, RowList } from '@/components/common/ListParts'
import { StateDot } from '@/components/common/StateDot'
import { Button } from '@/components/ui/button'
import { useModuleEnabled, useModules } from '@/lib/modules'
import { useFeedSources } from '@/features/feeds/api'
import { BuiltinDialog } from '@/features/feeds/FeedDialogs'
import { useProfiles } from '@/features/ai/api'
import { ProfileDialog } from '@/features/ai/AiSettings'
import { useChannels } from '@/features/notify/api'
import { useNewChannel } from '@/features/notify/NewChannel'

/**
 * The last step of first-run setup, after the box is set up and the administrator is signed in: three things most boxes want soon,
 * each optional and each with the same dialog its Settings page uses (a VulnCheck key for the exploited-CVE feed, an AI profile,
 * one alert channel). Nothing here blocks: "Skip for now" goes to Home, and every item stays in Settings, where Home reminds of the
 * channel until one is on. Only the modules chosen on the previous step are offered.
 */
export function SetupExtras({ onDone }: { onDone: () => void }) {
  const { t } = useTranslation('core')
  const modules = useModules()
  const feedsOn = useModuleEnabled('feeds')
  const aiOn = useModuleEnabled('ai')
  const notifyOn = useModuleEnabled('notify')
  const feeds = useFeedSources()
  const vulncheck = feeds.data?.items.find((f) => f.id === 'vulncheck-kev')
  const profileList = useProfiles(aiOn === true)
  const profiles = profileList.data?.items ?? []
  const channelList = useChannels({ enabled: notifyOn === true, retry: false })
  const channels = channelList.data?.channels ?? []
  const channel = useNewChannel()
  const [feedOpen, setFeedOpen] = useState(false)
  const [aiOpen, setAiOpen] = useState(false)
  const heading = useRef<HTMLHeadingElement>(null)
  useEffect(() => { heading.current?.focus() }, []) // a new step: focus its title, as the other steps do

  const keyDone = !!vulncheck?.auth.secret_last4
  const aiDone = profiles.length > 0
  const channelDone = channels.some((c) => c.configured && c.enabled)
  const added = <StateDot tone="ok">{t('setup.extras.added')}</StateDot>
  const rows = [
    // the feed list did not load: say so on the row instead of leaving the key out unseen
    feedsOn && feeds.isError ? (
      <ListRow key="vulncheck" title={t('setup.extras.vulncheck.title')} meta={[<span key="e" className="text-danger">{t('setup.extras.vulncheck.loadFailed')}</span>]} />
    ) : null,
    feedsOn && vulncheck ? (
      <ListRow key="vulncheck" title={t('setup.extras.vulncheck.title')} meta={[<>{t('setup.extras.vulncheck.sub')} <InfoTip topic={t('setup.extras.vulncheck.title')}>{t('setup.extras.vulncheck.info')}</InfoTip></>]}
        badges={keyDone ? added : null}
        actions={<Button size="sm" onClick={() => setFeedOpen(true)}>{keyDone ? t('setup.extras.change') : <><Plus aria-hidden />{t('setup.extras.vulncheck.add')}</>}</Button>} />
    ) : null,
    aiOn ? (
      <ListRow key="ai" title={t('setup.extras.ai.title')} meta={[<>{t('setup.extras.ai.sub')} <InfoTip topic={t('setup.extras.ai.title')}>{t('setup.extras.ai.info')}</InfoTip></>]}
        badges={aiDone ? added : null}
        actions={aiDone ? null : <Button size="sm" onClick={() => setAiOpen(true)}><Plus aria-hidden />{t('setup.extras.ai.add')}</Button>} />
    ) : null,
    notifyOn ? (
      <ListRow key="channel" title={t('setup.extras.channel.title')} meta={[<>{t('setup.extras.channel.sub')} <InfoTip topic={t('setup.extras.channel.title')}>{t('setup.extras.channel.info')}</InfoTip></>]}
        badges={channelDone ? added : null}
        actions={channelDone ? null : channel.button(t('setup.extras.channel.add'), 'secondary')} />
    ) : null,
  ].filter(Boolean)
  const any = keyDone || aiDone || channelDone
  // Nothing to offer (a bundle without feeds, AI and alerts, or a box without the VulnCheck source): the step has nothing to show, so
  // setup goes on to Home as if skipped. Only once every list it reads has answered.
  const settled = !!modules.data && (!feedsOn || !feeds.isPending) && (!aiOn || !profileList.isPending) && (!notifyOn || !channelList.isPending)
  const empty = settled && rows.length === 0
  useEffect(() => { if (empty) onDone() }, [empty, onDone])
  if (empty) return null

  return (
    <Card>
      <div className="flex items-center gap-1">
        <h2 id="step-title" ref={heading} tabIndex={-1} className="text-base font-semibold outline-none">{t('setup.extras.title')}</h2>
        <InfoTip topic={t('setup.extras.title')}>{t('setup.extras.descInfo')}</InfoTip>
      </div>
      <p className="mt-1 text-sm text-muted">{t('setup.extras.desc')}</p>
      {rows.length ? <div className="mt-4"><RowList label={t('setup.extras.title')} boxed>{rows}</RowList></div> : null}
      <div className="mt-6 flex justify-end">
        <Button variant={any ? 'primary' : 'secondary'} onClick={onDone}>{any ? t('setup.extras.done') : t('setup.extras.skip')}</Button>
      </div>
      {feedOpen && vulncheck ? <BuiltinDialog feed={vulncheck} onClose={() => setFeedOpen(false)} /> : null}
      {aiOpen ? <ProfileDialog profile={null} existing={profiles} onClose={() => setAiOpen(false)} /> : null}
      {channel.dialogs}
    </Card>
  )
}
