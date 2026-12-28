import { Link } from 'react-router'
import { useTranslation } from 'react-i18next'
import { Card } from '@/components/common/Card'
import { EmptyState } from '@/components/common/States'
import { Chip } from '@/components/common/StatusChip'
import { fmtDateTime, fmtTime } from '@/lib/format'
import { useModuleEnabled } from '@/lib/modules'
import { useReadiness } from './api'
import { InternetNotice } from './InternetNotice'
import type { Readiness, ReadinessFeed } from './types'

/**
 * Whether the data findings need is on the box yet (S-FEED-1, GET /feeds/readiness), for every page that would otherwise conclude from
 * missing data: Home, Findings and the first-run "Load data" step. The box answers ready once the exploited lists, their NVD and CVE
 * records and the security data of the distributions the devices run are in, and every other vulnerability feed was tried once; it
 * stays ready after that. Nothing is shown while the feeds module is off or the answer has not come.
 */
export function useDataReadiness() {
  const feedsOn = useModuleEnabled('feeds') === true
  const q = useReadiness(feedsOn)
  return { readiness: feedsOn ? q.data : undefined, loading: feedsOn && q.isPending && !q.isError }
}

/** The data is still loading: findings shown now may change. undefined while the answer has not come or feeds is off. */
export function useStillLoading(): boolean | undefined {
  const { readiness } = useDataReadiness()
  return readiness ? !readiness.ready : undefined
}

/** The card Home and Findings show while the first load runs; nothing once it is done. */
export function DataReadinessCard({ className }: { className?: string }) {
  const { t } = useTranslation('feeds')
  const { readiness } = useDataReadiness()
  if (!readiness || readiness.ready) return null
  return (
    <Card className={className}>
      <section aria-labelledby="data-readiness-title" className="grid gap-3">
        <div className="grid gap-1">
          <h2 id="data-readiness-title" className="text-base font-semibold">{t('readiness.title')}</h2>
          <p className="text-sm text-muted">{t('readiness.intro')}</p>
        </div>
        <ReadinessBody readiness={readiness} />
        <p className="text-meta"><Link className="link" to="/settings/feeds">{t('readiness.openFeeds')}</Link></p>
      </section>
    </Card>
  )
}

/** Instead of "No open findings" while the first load runs: an empty list concludes nothing yet. */
export function NoFindingsYet() {
  const { t } = useTranslation('feeds')
  return <EmptyState art="no-findings" title={t('readiness.noFindingsYet')}>{t('readiness.noFindingsYetBody')}</EmptyState>
}

/** The line Findings shows once findings are final but the NVD catalogue of the last 12 months still loads in the background. */
export function BackgroundLoadNote() {
  const { t } = useTranslation('feeds')
  const { readiness } = useDataReadiness()
  if (!readiness?.ready || readiness.background.length === 0) return null
  const names = readiness.background.map((f) => (f.note ? `${f.name} (${f.note})` : f.name)).join('; ')
  return <p role="status" className="text-meta text-muted">{t('readiness.backgroundBanner', { names })}</p>
}

/** Progress, what the first load waits for, the background loads and the latest pulls. */
export function ReadinessBody({ readiness }: { readiness: Readiness }) {
  const { t } = useTranslation('feeds')
  const pct = readiness.total ? Math.round((readiness.settled / readiness.total) * 100) : 100
  return (
    <div className="grid gap-3">
      <InternetNotice down={readiness.internet} className="mb-0" />
      <div className="grid gap-1">
        <p className="text-sm font-medium">{t('readiness.progress', { settled: readiness.settled, total: readiness.total })}</p>
        <div role="progressbar" aria-label={t('readiness.title')} aria-valuemin={0} aria-valuemax={readiness.total} aria-valuenow={readiness.settled}
          className="h-2 w-full max-w-md overflow-hidden rounded-full bg-control">
          <div className="h-full rounded-full bg-accent transition-[width]" style={{ width: `${pct}%` }} />
        </div>
      </div>
      {/* cut off, every source waits for the same thing and every failure says it again: the notice above is the whole story */}
      {readiness.waiting.length && !readiness.internet ? <FeedList title={t('readiness.waiting')} items={readiness.waiting} /> : null}
      {readiness.background.length ? <FeedList title={t('readiness.background')} items={readiness.background} /> : null}
      {readiness.recent.length && !readiness.internet ? (
        <div className="grid gap-1">
          <h3 className="text-meta font-medium text-muted">{t('readiness.recent')}</h3>
          <ul aria-live="polite" className="grid gap-0.5 font-mono text-caption">
            {readiness.recent.map((l) => (
              <li key={`${l.at}-${l.feed}`} className={l.ok ? 'text-muted' : 'text-danger'}>
                <span title={fmtDateTime(l.at)}>{fmtTime(l.at)}</span> {l.feed}{l.ok ? '' : ` ${t('readiness.failed')}`}: {l.text}
              </li>
            ))}
          </ul>
        </div>
      ) : null}
    </div>
  )
}

/** The rows a list shows before the rest folds into "and N more": the first load can wait for twenty sources at once. */
const SHOWN = 6
const FIRST: ReadonlyArray<ReadinessFeed['state']> = ['pulling', 'retry_wait', 'error', 'paused']
const rank = (st: ReadinessFeed['state']) => { const i = FIRST.indexOf(st); return i < 0 ? FIRST.length : i }

function FeedList({ title, items }: { title: string; items: ReadinessFeed[] }) {
  const { t } = useTranslation('feeds')
  // what is pulling or failed comes first, so the rows that fold away are the ones still waiting for their turn
  const sorted = [...items].sort((a, b) => rank(a.state) - rank(b.state))
  const shown = sorted.length > SHOWN + 1 ? sorted.slice(0, SHOWN) : sorted
  return (
    <div className="grid gap-1">
      <h3 className="text-meta font-medium text-muted">{title}</h3>
      <ul className="grid gap-1.5 text-sm">
        {shown.map((f) => (
          <li key={f.id} className="grid gap-0.5">
            <span className="flex flex-wrap items-center gap-2">
              <span className="font-medium">{f.name}</span>
              <Chip tone={f.state === 'retry_wait' || f.state === 'error' ? 'danger' : f.state === 'pulling' ? 'accent' : f.state === 'paused' ? 'warn' : 'off'}>{t(`state.${f.state}`)}</Chip>
              {f.next_at && (f.state === 'retry_wait' || f.state === 'paused') ? <span className="text-caption text-muted">{fmtDateTime(f.next_at)}</span> : null}
            </span>
            {f.note ? <span className="max-w-2xl text-caption text-muted">{f.note}</span> : null}
          </li>
        ))}
        {shown.length < items.length ? <li className="text-meta text-muted">{t('readiness.more', { count: items.length - shown.length })}</li> : null}
      </ul>
    </div>
  )
}
