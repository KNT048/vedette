// Findings › Open, above the list (S-EXP-2): the exploited vulnerabilities External exposure found on the public addresses, counted
// apart from the devices' findings (they are issues of a target, not findings of a device, so they never join By fix or By device).
// One row with the count opens onto the issues, read only then; each opens on its target's page, where it is closed. In a row the
// title yields first, down to a few words: how it was found (proved, or may be a false alarm) and when it was seen stay whole.
// While External exposure is off, one quiet line says the public addresses are not checked, and nothing of the module is asked for.
import { useState } from 'react'
import { Button } from '@/components/ui/button'
import { useNavigate, useSearchParams } from 'react-router'
import { useTranslation } from 'react-i18next'
import { CveRow, FixRow, ListActions, ListSkeleton, ListTable } from '@/components/common/ListTable'
import { ErrorState } from '@/components/common/States'
import { TextLink } from '@/components/common/TextLink'
import { useCan } from '@/lib/session'
import { useExploitedIssues } from '@/features/exposure/api'
import { issueLink, useHowFound, whereOf } from '@/features/exposure/exploited'
import { useOverview } from './api'
import { when } from './sections'

const fmt = (n: number) => n.toLocaleString('en-US')
/** Rows the open band lists before "Show all". */
const FIRST = 10

export function PublicBand() {
  const { t } = useTranslation('findings')
  const pub = useOverview().data?.public
  const admin = useCan('admin')
  // Home's tile links here with ?public=open: the band opens at once
  const [params] = useSearchParams()
  const [open, setOpen] = useState(params.get('public') === 'open')
  if (pub === undefined) return null
  if (pub === null) {
    return (
      <p data-testid="public-band" className="text-meta text-muted">
        {t('public.off')}{admin ? <>{' '}<TextLink to="/settings/modules#module-exposure">{t('public.turnOn')}</TextLink></> : null}
      </p>
    )
  }
  if (!pub.exploited) return <p data-testid="public-band" className="text-meta text-muted">{t('public.none')}</p>
  const weak = pub.exploited - pub.strong
  const split = !weak ? t('public.allSure', { count: pub.exploited }) : !pub.strong ? t('public.noneSure', { count: pub.exploited })
    : t('public.split', { strong: fmt(pub.strong), weak: fmt(weak) })
  return (
    <ListTable label={t('public.title')}>
      <FixRow title={t('public.title')} note={split} status="exploited" count={pub.exploited} countWord={t('public.countWord', { count: pub.exploited })}
        open={open} onToggle={() => setOpen((o) => !o)}>
        <PublicRows />
      </FixRow>
    </ListTable>
  )
}

/** The issues, read when the band opens: one row each, the most proved and most severe first (the box's order). */
function PublicRows() {
  const { t } = useTranslation('findings')
  const navigate = useNavigate()
  const how = useHowFound()
  const q = useExploitedIssues(true)
  const [all, setAll] = useState(false)
  if (q.isPending) return <ListSkeleton rows={3} label={t('public.loading')} />
  if (q.isError) return <div className="p-4"><ErrorState error={q.error} onRetry={() => void q.refetch()} /></div>
  const { items, total } = q.data
  const shown = all ? items : items.slice(0, FIRST) // the strongest and most severe first: the rest one press away, so the list below stays in sight
  return (
    <>
      {shown.map((i) => (
        <CveRow key={i.issue_id} cve={i.cves[0]!} status="exploited" severity={i.severity} device={whereOf(i)} deviceTitle={`${whereOf(i)} (${i.target.value})`}
          note={`${how(i)} · ${t('public.seen', { when: when(i.last_seen) })}`} onOpen={() => navigate(issueLink(i))}>
          {i.cves.length > 1 ? <span title={t('public.moreCves', { count: i.cves.length - 1 })} className="shrink-0 text-caption font-semibold text-muted tabular-nums">+{fmt(i.cves.length - 1)}</span> : null}
          <span title={i.title} className="min-w-40 flex-1 truncate text-meta text-ink">{i.title}</span>
        </CveRow>
      ))}
      <ListActions>
        {shown.length < items.length ? <Button size="sm" variant="ghost" onClick={() => setAll(true)}>{t('public.showAll', { count: items.length })}</Button> : null}
        {total > shown.length && shown.length === items.length ? <span className="text-meta text-faint">{t('public.shown', { shown: fmt(items.length), total: fmt(total) })}</span> : null}
        <TextLink to="/exposure">{t('public.closeThere')}</TextLink>
      </ListActions>
    </>
  )
}
