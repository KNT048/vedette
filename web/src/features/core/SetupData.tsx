import { useEffect, useRef } from 'react'
import { useTranslation } from 'react-i18next'
import { toast } from 'sonner'
import { Card } from '@/components/common/Card'
import { InfoTip } from '@/components/common/InfoTip'
import { Button } from '@/components/ui/button'
import { Switch } from '@/components/ui/switch'
import { useModuleEnabled } from '@/lib/modules'
import { useFeedSources, usePatchFeed } from '@/features/feeds/api'
import { ReadinessBody, useDataReadiness } from '@/features/feeds/DataReadiness'
import { errorText } from '@/lib/errorText'

const DROP = 'spamhaus-drop'

/**
 * The last step of first-run setup (S-FEED-1, S-FEED-4): the box is already loading its feeds (it started before the wizard); this
 * step shows how far the data findings need has got, what it waits for and the latest pulls, as Nessus shows its first plugin download
 * and Greenbone its feed sync. It never traps the administrator: its one button, right under the progress, always goes on: "Go to Vedette now" while the
 * data loads (an offline box keeps loading in the background; Home shows the same panel), "Start using Vedette" once it is ready. Spamhaus DROP's switch and terms are
 * here, since the box fetches it by default. Skipped when the feeds module is off.
 */
export function SetupData({ onDone }: { onDone: () => void }) {
  const { t } = useTranslation('feeds')
  const feedsOn = useModuleEnabled('feeds')
  const { readiness } = useDataReadiness()
  const sources = useFeedSources()
  const patch = usePatchFeed()
  const heading = useRef<HTMLHeadingElement>(null)
  useEffect(() => { heading.current?.focus() }, [])
  useEffect(() => { if (feedsOn === false) onDone() }, [feedsOn, onDone])
  if (feedsOn === false) return null
  const drop = sources.data?.items.find((f) => f.id === DROP)
  const ready = !!readiness?.ready

  return (
    <Card>
      <div className="flex items-center gap-1">
        <h2 id="step-title" ref={heading} tabIndex={-1} className="text-base font-semibold outline-none">{t('setupData.title')}</h2>
        <InfoTip topic={t('setupData.title')}>{t('setupData.descInfo')}</InfoTip>
      </div>
      <p className="mt-1 text-sm text-muted">{t('setupData.desc')}</p>
      <div className="mt-4">{readiness ? <ReadinessBody readiness={readiness} /> : <p className="text-sm text-muted" role="status">{t('row.fetching')}</p>}</div>
      {/* one way on, always available and right under the progress: the load goes on in the background (Home shows the same panel) */}
      <div className="mt-4 flex flex-wrap items-center gap-x-3 gap-y-1">
        <Button variant="primary" aria-describedby={ready ? undefined : 'setup-data-why'} onClick={onDone}>{t(ready ? 'setupData.start' : 'setupData.goNow')}</Button>
        {ready ? null : <span id="setup-data-why" className="text-meta text-muted">{t('setupData.goNowWhy')}</span>}
      </div>
      {drop ? (
        <div className="mt-4 flex items-start gap-3 rounded-md border border-rule p-3 text-sm">
          <Switch id="setup-drop" checked={drop.enabled} pending={patch.isPending} failed={patch.isError} aria-label={t(drop.enabled ? 'row.disable' : 'row.enable', { name: drop.name })}
            saved={(v) => (v ? t('row.nowOn', { name: drop.name }) : t('row.nowOff', { name: drop.name }))}
            onCheckedChange={(v) => patch.mutate({ id: DROP, enabled: v }, { onError: (e) => toast.error(errorText(e)) })} />
          <span className="grid gap-0.5">
            <label htmlFor="setup-drop" className="font-medium">{drop.name}</label>
            <span className="text-meta text-muted">{t(drop.enabled ? 'setupData.spamhausOn' : 'setupData.spamhausOff')}</span>
            <a className="w-fit text-meta link" href="https://www.spamhaus.org/drop/terms/" target="_blank" rel="noreferrer">{t('setupData.spamhausTerms')}</a>
          </span>
        </div>
      ) : sources.isError ? <p className="mt-4 text-meta text-danger">{t('setupData.loadFailed')}</p> : null}
    </Card>
  )
}
