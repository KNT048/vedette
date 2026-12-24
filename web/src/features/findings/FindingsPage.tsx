// Findings (S-MIT-1, S-TIER-1): one screen for what to fix, what needs a person's word and what was done, in three tabs.
// Open: every open finding in one list, by fix (default) or by device (the header's view switch), urgency sections, filter chips with
// their counts, a CVE row opening the finding's drawer. Needs review: the CVEs Vedette could not decide, its badge the rows it
// lists (reviewRows): the AI's "not affected" suggestions to accept or reject, the maybe-affected CVEs (waiting for data among them), and
// the public targets' exploited CVEs whose evidence does not prove the flaw. Closed: every closed finding (by whom and how), its
// resolution a filter chip, and the devices a person chose to ignore as the last chip, each with its way back (Reopen, Ask again,
// Restore). The open findings with no known exploit are the earlier "recommended updates" (`/plan` opens them here). Older links (the six tabs of before, `?cve=`, `?by=fix`) are
// rewritten to this state on load.
import { useSearchParams, Navigate } from 'react-router'
import { useTranslation } from 'react-i18next'
import { FilterChips } from '@/components/common/FilterChips'
import { PageHeader } from '@/components/common/PageHeader'
import { PageTabs } from '@/components/common/PageFrame'
import { RequireModule } from '@/components/common/States'
import { Segmented } from '@/components/ui/segmented'
import { CLOSING_RESOLUTIONS, FINDING_RESOLUTIONS, OPEN_FINDING_STATUSES, type OpenFindingStatus } from '@/lib/statusCodes'
import { useStatusLabel } from '@/components/common/status'
import { useStillLoading } from '@/features/feeds/DataReadiness'
import { useDeviceCards, useFixCards, useHandledList, useOverview, usePossibleCounts, reviewRows } from './api'
import { FindingDrawer } from './FindingDrawer'
import { HandledTab } from './HandledTab'
import { IgnoredTab } from './IgnoredTab'
import { OpenList, type Grouping, type OpenState } from './OpenList'
import { usePossibleCheckWatch } from './Possible'
import { statusesOf, severityOf } from './StatusFilter'
import { NeedsReview } from './NeedsReview'

const KEEP_OUT = ['product', 'fix', 'notrelevant', 'input.q', 'input.page', 'input.size', 'by-device.page', 'by-device.size', 'by-fix.page', 'by-fix.size']

/**
 * The query of an older link in this screen's words, or null when it already is. The six tabs of before map to three: By device and
 * By fix are Open (grouped by device or by fix), the AI suggestions and the maybe-affected CVEs are Needs review, Handled and Ignored
 * devices are Closed; the earlier To fix, All open, Accepted and Needs your input too. `?cve=X` searches the open findings for X; a status filter
 * of several statuses keeps its most urgent one (the chips choose one); `status=all` is the All chip.
 */
export function newQuery(p: URLSearchParams): URLSearchParams | null {
  const n = new URLSearchParams(p)
  let changed = false
  const put = (k: string, v: string | null) => { changed = true; if (v === null) n.delete(k); else n.set(k, v) }
  const tab = p.get('tab')
  if (p.get('by') === 'fix') { put('by', null); put('tab', 'open'); put('group', 'fix') }
  switch (tab) {
    case 'device': put('tab', 'open'); put('group', 'device'); break
    case 'fix': put('tab', 'open'); if (!p.get('device')) put('group', 'fix'); break
    case 'input': case 'possible': put('tab', 'review'); put('show', 'undecided'); break
    case 'proposals': put('tab', 'review'); put('show', 'ai'); break
    case 'handled': put('tab', 'closed'); put('show', 'handled'); break
    case 'ignored': put('tab', 'closed'); put('show', 'ignored'); break
    case 'accepted': put('tab', 'closed'); put('show', 'handled'); put('resolution', 'accepted'); break
  }
  if (p.get('cve')) { put('q', p.get('cve')!.toUpperCase()); put('cve', null); put('tab', 'open') }
  for (const k of ['by-device.q', 'by-fix.q']) {
    if (p.has(k)) { if (p.get(k) && !n.get('q')) put('q', p.get(k)); put(k, null) }
  }
  for (const k of KEEP_OUT) if (p.has(k)) put(k, null)
  // an old link's severity word the lists do not have says nothing
  if (p.has('severity') && !severityOf(p.get('severity'))) put('severity', null)
  const s = p.get('status')
  // an alert's link may name several statuses (`status=under_attack,exploited`): every one is kept, so the list shows what the mail counted
  if (s !== null && s !== 'all' && statusesOf(s).join(',') !== s) put('status', statusesOf(s).join(',') || null)
  return changed ? n : null
}

function Screen() {
  const { t } = useTranslation('findings')
  const label = useStatusLabel()
  const [params, setParams] = useSearchParams()
  const tab = params.get('tab') ?? 'open'
  const device = params.get('device') ?? ''
  const q = params.get('q') ?? ''
  // the urgency filter: the person's choice in the URL ("all" for every status), else the most urgent status with something in it; a
  // search or one device's list shows everything (the link aims at one thing)
  const counted = useOverview()
  const byStatus = counted.data?.open.by_status
  const has = (s: OpenFindingStatus) => (byStatus?.[s] ?? 0) > 0
  const severity = severityOf(params.get('severity'))
  const auto = q || device || severity || counted.isError ? 'all' : byStatus ? (OPEN_FINDING_STATUSES.find(has) ?? 'all') : undefined
  const state: OpenState = {
    group: (params.get('group') === 'device' || device ? 'device' : 'fix') as Grouping,
    status: params.get('status') ?? auto ?? '',
    q,
    device,
    severity,
  }
  const patch = (kv: Record<string, string | null>, replace = true) => setParams((prev) => {
    const p = new URLSearchParams(prev)
    for (const [k, v] of Object.entries(kv)) { if (v) p.set(k, v); else p.delete(k) }
    return p
  }, { replace, preventScrollReset: true })
  const finding = params.get('finding') ?? ''
  usePossibleCheckWatch() // a check of possible findings runs in the background: its end is said here, whatever the tab

  const overview = useOverview().data
  const stillLoading = useStillLoading() === true
  const fixes = useFixCards({}, { offset: 0, limit: 1 }).data?.total
  const possible = usePossibleCounts(undefined).data
  // the badge counts the rows the tab lists (the AI's suggestions are among the possible CVEs), and the public targets' CVEs not proved
  const needs = !possible || !overview ? undefined : reviewRows(possible) + overview.public_review
  // what was closed, and apart from it the mitigations: still affected, never counted as closed
  const handled = useHandledList({ resolution: CLOSING_RESOLUTIONS.join(',') }, { offset: 0, limit: 1 }).data?.total
  const mitigatedN = useHandledList({ resolution: 'mitigated' }, { offset: 0, limit: 1 }).data?.total
  const ignored = useDeviceCards({ ignored: true }, { offset: 0, limit: 1 }).data?.total
  const named = useDeviceCards({ device }, { offset: 0, limit: 1 }, !!device).data?.items[0]?.device.name

  const fixed = newQuery(params)
  if (fixed) return <Navigate replace to={{ search: `?${fixed}`, hash: params.get('tab') === 'input' ? '#possible' : undefined }} />

  const open = overview?.open.findings
  const devices = overview ? Object.values(overview.devices.affected).reduce((a, b) => a + b, 0) : undefined
  const summary = open === undefined ? null : open === 0 ? (stillLoading ? t('titleLoading') : t('titleNone'))
    : fixes === undefined || devices === undefined ? t('page.title', { count: open })
    : t('page.summary', { count: fixes, fixes: t('page.fixes', { count: fixes }), devices: t('byDevice.devices', { count: devices }) })

  const show = params.get('show')
  // Closed is one list: its chips are the resolutions (All first) and, last, the devices a person ignored
  const resolution = FINDING_RESOLUTIONS.find((x) => x === params.get('resolution')) ?? ''
  const closedShow = show === 'ignored' ? 'ignored' : resolution || 'all'
  return (
    <>
      <PageHeader
        title={t('common:shell.findings')}
        // its line is there from the start (two on a phone, where the sentence wraps): the list under it never moves when the counts arrive
        summary={summary === null && counted.isError ? null : <span className="block min-h-10 sm:min-h-5">{summary}</span>}
        stories={['S-MIT-1', 'S-TIER-1']}
        info={<><p>{t('page.info')}</p><p>{t('page.infoStatus')}</p></>}
        actions={tab === 'open' ? (
          <Segmented<Grouping> label={t('open.groupBy')} value={state.group} onChange={(g) => patch({ group: g === 'fix' ? null : g, device: g === 'fix' ? null : device })}
            options={[{ value: 'fix', label: t('open.byFixShort') }, { value: 'device', label: t('open.byDeviceShort') }]} />
        ) : null}
      />
      <PageTabs label={t('tabs.label')} tabs={[
        {
          id: 'open', label: t('tabs.open'),
          panel: <OpenList state={state} pending={!params.get('status') && auto === undefined} deviceName={named} activeId={finding} onOpen={(id) => patch({ finding: id })}
            set={(s) => patch({ ...(s.q !== undefined ? { q: s.q } : {}), ...(s.status !== undefined ? { status: s.status } : {}), ...(s.device !== undefined ? { device: s.device } : {}), ...(s.severity !== undefined ? { severity: s.severity } : {}) })} />,
        },
        {
          id: 'review', label: t('tabs.review'), badge: needs ? { count: needs, label: t('tabs.reviewBadge'), tone: 'off' } : undefined,
          panel: <NeedsReview show={show === 'ai' ? 'confirm' : show} onShow={(v) => patch({ show: v })} device={device} finding={finding} onOpenFinding={(id) => patch({ finding: id })} />,
        },
        {
          id: 'closed', label: t('tabs.closed'),
          panel: (
            <div className="grid gap-4">
              <FilterChips required className="mx-0 px-0" label={t('tabs.closedViews')} value={closedShow}
                onChange={(v) => patch(v === 'ignored' ? { show: 'ignored', resolution: null } : { show: null, resolution: v === 'all' ? null : v })} options={[
                  { value: 'all', label: t('handledTab.all'), count: handled },
                  ...FINDING_RESOLUTIONS.map((r) => ({ value: r, label: label(r), title: t(`common:findingStatus.meaning.${r}`), ...(r === 'mitigated' ? { count: mitigatedN } : {}) })),
                  { value: 'ignored', label: t('tabs.ignored'), count: ignored, title: t('tabs.ignoredHint') },
                ]} />
              {closedShow === 'ignored' ? <IgnoredTab /> : <HandledTab device={device} />}
            </div>
          ),
        },
      ]} />
      <FindingDrawer id={finding} onClose={() => patch({ finding: null })} />
    </>
  )
}

export default function FindingsPage() {
  return <RequireModule module="findings" page><Screen /></RequireModule>
}

/** `/plan`, the earlier Recommended updates page: the open findings with no known exploit, by device. */
export function PlanRedirect() {
  return <Navigate replace to="/findings?tab=open&group=device&status=update_recommended" />
}
