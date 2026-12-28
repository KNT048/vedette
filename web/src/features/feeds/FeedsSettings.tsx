import { useMemo, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { toast } from 'sonner'
import { RefreshCw } from 'lucide-react'
import { Collapse } from '@/components/ui/collapse'
import { PageHeader, Section } from '@/components/common/PageHeader'
import { SettingsGroups } from '@/components/common/SettingsLayout'
import { Drawer, DrawerFacts, DrawerSection } from '@/components/common/Drawer'
import { ResourceList, ResourceRow, RowMenu, type RowMenuItem } from '@/components/common/ResourceList'
import { StateDot, type StateTone } from '@/components/common/StateDot'
import { Stat, StatGroup } from '@/components/common/Stat'
import { EmptyState, QueryState } from '@/components/common/States'
import { FilterChips } from '@/components/common/FilterChips'
import { ExpandToggle, ListToolbar } from '@/components/common/ListParts'
import { InfoTip } from '@/components/common/InfoTip'
import { BusyNote } from '@/components/common/BusyNote'
import { TextAction, TextLink } from '@/components/common/TextLink'
import { Tag } from '@/components/common/Tag'
import { Button } from '@/components/ui/button'
import { Switch } from '@/components/ui/switch'
import { fmtAgo, fmtDateTime, fmtNumber } from '@/lib/format'
import { useCan } from '@/lib/session'
import { hostOf, useFeedSources, useFetchAll, useFetchFeed, usePatchFeed, useReadiness } from './api'
import { ScheduleTextOf } from '@/components/schedule/ScheduleEditor'
import { InternetNotice } from './InternetNotice'
import { BuiltinDialog, CustomDialog, DeleteDialog } from './FeedDialogs'
import { ReportWindowSection } from './ReportWindowSection'
import type { Feed } from './types'
import { errorText } from '@/lib/errorText'

/** Settings → Feeds (S-FEED-4, S-FEED-5): a summary strip (how many feeds are healthy, the last fetch), which CVEs the box reports,
 *  then the feeds in three groups: vulnerability data, reputation lists (IOC) and your own feeds. A row says the feed's state and its
 *  last fetch; its drawer holds the source, licence, schedule, next pull, last error and key. Admin edits; others read. */
export default function FeedsSettings() {
  const { t } = useTranslation('feeds')
  const sources = useFeedSources()
  return (
    <div className="grid max-w-5xl grid-cols-[minmax(0,1fr)]">
      {/* the header carries the page's Fetch all, so it is drawn with the list; while the list loads it stands alone */}
      {sources.data ? null : <PageHeader title={t('common:shell.feedsSettings')} meta={t('settings.direct')} info={t('settings.directInfo')} />}
      <QueryState query={sources}>{(d) => <Feeds items={d.items} />}</QueryState>
    </div>
  )
}

/** The tone of each state: working, broken, needs a person, in progress, or neutral (off, waiting). */
const STATE_TONE: Record<Feed['state'], StateTone> = {
  off: 'off', not_needed: 'off', queued: 'off', pulling: 'accent', paused: 'warn', waiting: 'off', retry_wait: 'danger', ok: 'ok', error: 'danger',
}
/** A feed that needs a person: its fetch failed, NVD paused it, or it waits for a key. */
const troubled = (f: Feed) => f.enabled && (f.state === 'error' || f.state === 'retry_wait' || f.state === 'paused')

/** A built-in feed that works only with the customer's own API key (VulnCheck KEV) and has none saved. */
const needsKey = (f: Feed) => f.builtin && f.id === 'vulncheck-kev' && !f.auth.secret_last4

type Show = 'all' | 'attention' | 'off'
type Group = { id: 'feeds-vuln' | 'feeds-ioc' | 'feeds-custom'; title: string; description: string; info?: string; items: Feed[] }

function Feeds({ items }: { items: Feed[] }) {
  const { t } = useTranslation(['feeds', 'internet'])
  const down = useReadiness().data?.internet ?? null
  const admin = useCan('admin')
  const patch = usePatchFeed()
  const fetchNow = useFetchFeed()
  const fetchAll = useFetchAll()
  const [open, setOpen] = useState<string | null>(null)
  const [builtin, setBuiltin] = useState<Feed | null>(null)
  const [custom, setCustom] = useState<Feed | 'new' | null>(null)
  const [del, setDel] = useState<Feed | null>(null)
  const [q, setQ] = useState('')
  const [picked, setShow] = useState<Show>('all')
  const reason = admin ? undefined : t('common:needRole', { role: t('common:role.admin') })
  const opened = items.find((f) => f.id === open) ?? null

  function runFetchAll() {
    fetchAll.mutate(undefined, {
      onSuccess: (r) => {
        const skipped = r.skipped.filter((k) => k.reason !== 'recent').map((k) => `${k.name} (${t(`fetchAll.reason.${k.reason}`)})`)
        const description = skipped.length ? t('fetchAll.skipped', { list: skipped.join(', ') }) : undefined
        if (r.requested) toast.success(t('fetchAll.done', { count: r.requested }), description ? { description } : undefined)
        else toast.info(t('fetchAll.none'), description ? { description } : undefined)
      },
      onError: (e) => toast.error(errorText(e)),
    })
  }
  function runFetch(f: Feed) {
    fetchNow.mutate(f.id, {
      onSuccess: (r) => {
        if (r.status === 'error') toast.error(`${r.name}: ${r.error ?? t('row.failed')}`)
        // a good pull confirms it, with its note (what the feed holds) under it; a feed that was not pulled now (a distribution feed no
        // device needs) or is still loading (S-FEED-4) says why instead: not a failure
        else if (r.status === 'ok' && r.last_fetch !== f.last_fetch) toast.success(t('row.fetched', { name: r.name, count: r.records ?? 0 }), r.error ? { description: r.error } : undefined)
        else if (r.status === 'ok' && !r.error) toast.success(t('row.fetched', { name: r.name, count: r.records ?? 0 }))
        else toast.info(`${r.name}: ${r.error ?? t('row.firstFetch')}`)
      },
      onError: (e) => toast.error(errorText(e)),
    })
  }
  // the server's state says a pull runs (Fetch now, Fetch all, the schedule); the mutation covers the moment before it does
  const fetching = (f: Feed) => f.state === 'pulling' || (fetchNow.isPending && fetchNow.variables === f.id)

  const on = items.filter((f) => f.enabled)
  const healthy = on.filter((f) => f.state === 'ok').length
  const attention = items.filter(troubled)
  // the states of the feeds that are on, other than healthy, in words with their counts; then the feeds turned off
  const counts = new Map<string, number>()
  for (const f of on) if (f.state !== 'ok') { const k = needsKey(f) ? 'needsKey' : f.state; counts.set(k, (counts.get(k) ?? 0) + 1) }
  const others = [...[...counts].map(([k, n]) => t('summary.state', { n, state: t(`state.${k}`).toLowerCase() })), ...(items.length > on.length ? [t('summary.offCount', { count: items.length - on.length })] : [])]
  // a filter that counts nothing is not offered (app-wide rule)
  const chips = [
    { value: 'all' as Show, label: t('list.all'), count: items.length },
    { value: 'attention' as Show, label: t('list.attention'), count: attention.length },
    { value: 'off' as Show, label: t('list.off'), count: items.length - on.length },
  ].filter((c) => c.value === 'all' || c.count > 0)
  const latest = items.reduce<string | null>((a, f) => (f.last_fetch && (!a || f.last_fetch > a) ? f.last_fetch : a), null)

  const show: Show = picked === 'attention' ? (items.some(troubled) ? 'attention' : 'all') : picked === 'off' ? (items.some((f) => !f.enabled) ? 'off' : 'all') : 'all'
  const needle = q.trim().toLowerCase()
  const shown = (f: Feed) => (!needle || `${f.name} ${hostOf(f.url)} ${f.license ?? ''}`.toLowerCase().includes(needle))
    && (show === 'all' || (show === 'attention' ? troubled(f) : !f.enabled))
  const groups: Group[] = [
    { id: 'feeds-vuln', title: t('groups.vuln.title'), description: t('groups.vuln.description'), info: t('builtin.descriptionInfo'), items: items.filter((f) => f.builtin && f.kind === 'vulnerabilities') },
    { id: 'feeds-ioc', title: t('groups.ioc.title'), description: t('groups.ioc.description'), info: t('builtin.descriptionInfo'), items: items.filter((f) => f.builtin && f.kind === 'ioc') },
    { id: 'feeds-custom', title: t('custom.title'), description: t('custom.description'), info: t('custom.descriptionInfo'), items: items.filter((f) => !f.builtin) },
  ]
  const filtering = !!needle || show !== 'all'

  const toggle = (f: Feed) => (
    // id: the place a deep link names (docs/UI.md §0), e.g. Updates to plan's /settings/feeds#feed-epss-all
    <Switch id={`feed-${f.id}`} checked={f.enabled} disabled={!admin || needsKey(f)} pending={patch.isPending && patch.variables?.id === f.id} failed={patch.isError && patch.variables?.id === f.id} title={reason ?? (needsKey(f) ? t('row.needsKey') : undefined)} aria-label={t(f.enabled ? 'row.disable' : 'row.enable', { name: f.name })}
      saved={(v) => (v ? t('row.nowOn', { name: f.name }) : t('row.nowOff', { name: f.name }))}
      onCheckedChange={(v) => patch.mutate({ id: f.id, enabled: v }, { onError: (e) => toast.error(errorText(e)) })} />
  )
  const menu = (f: Feed) => {
    const items: RowMenuItem[] = [
      { label: t('row.fetchNow'), onSelect: () => runFetch(f), disabled: !admin || !f.enabled || fetching(f), title: reason ?? (f.enabled ? undefined : t('row.turnOnFirst')) },
      f.builtin ? { label: t('row.settings'), onSelect: () => setBuiltin(f), disabled: !admin, title: reason } : { label: t('row.edit'), onSelect: () => setCustom(f), disabled: !admin, title: reason },
      ...(f.builtin ? [] : [{ label: t('common:delete'), onSelect: () => setDel(f), disabled: !admin, title: reason, danger: true }]),
    ]
    return <RowMenu label={t('row.menu', { name: f.name })} items={items} />
  }
  const row = (f: Feed) => (
    <ResourceRow key={f.id} title={f.name} openLabel={t('row.openNamed', { name: f.name })} onOpen={() => setOpen(f.id)} off={!f.enabled}
      sub={f.builtin ? (f.url !== f.default_url && !needsKey(f) ? t('row.mirror', { host: hostOf(f.url) }) : hostOf(f.url)) : `${t(`kind.${f.kind}`)} · ${hostOf(f.url)}`}
      state={<FeedState f={f} fetching={fetching(f)} row />}
      value={f.last_fetch ? <span title={fmtDateTime(f.last_fetch)}>{fmtAgo(f.last_fetch)}</span> : t('row.never')}
      control={toggle(f)} menu={menu(f)}>
      {/* docs/UI.md §0: the missing key is added right here (the same dialog as the feed's Settings) */}
      {needsKey(f) ? (admin ? <TextAction onClick={() => setBuiltin(f)}>{t('row.needsKey')}</TextAction> : <span className="text-muted">{t('row.needsKey')}</span>) : null}
      {troubled(f) && f.error && down?.feeds.includes(f.id) ? <p className="text-muted">{t('internet:notice.waits')}</p> : troubled(f) && f.error ? <p className="line-clamp-2 text-danger">{f.error}</p> : null}
      {/* A pull runs on the server until it ends (a big feed takes minutes); the row says so while it waits */}
      {fetchNow.isPending && fetchNow.variables === f.id ? <BusyNote id={`feed-wait-${f.id}`} busy>{t('row.fetchWaiting', { name: f.name })}</BusyNote> : null}
    </ResourceRow>
  )
  const addBtn = <Button variant="primary" disabled={!admin} title={reason} onClick={() => setCustom('new')}>{t('custom.add')}</Button>

  return (
    <>
      <PageHeader title={t('common:shell.feedsSettings')} meta={t('settings.direct')} info={t('settings.directInfo')} stories={['S-FEED-4', 'S-FEED-5']}
        actions={<Button disabled={!admin} title={reason ?? t('fetchAll.named')} busy={fetchAll.isPending} busyLabel={t('fetchAll.busy')} onClick={runFetchAll}><RefreshCw />{t('fetchAll.button')}</Button>} />
      <InternetNotice down={down} />
      <StatGroup label={t('summary.label')} className="mb-6">
        {/* every state of the feeds that are on, so nothing hides behind "of 35 on": 31 healthy · 3 not needed · 1 waiting */}
        <Stat label={t('summary.on')} value={healthy} unit={t('summary.healthyUnit')} foot={others.length ? others.join(' · ') : t('summary.allHealthy')} />
        <Stat label={t('summary.attention')} value={attention.length} tone={attention.length ? 'danger' : undefined}
          foot={attention.length ? <TextAction quiet onClick={() => setShow('attention')}>{t('summary.showThem')}</TextAction> : t('summary.allGood')} />
        <Stat label={t('summary.last')} value={latest ? <span title={fmtDateTime(latest)}>{fmtAgo(latest)}</span> : t('row.never')} />
      </StatGroup>
      <SettingsGroups label={t('window.title')} className="mb-8"><ReportWindowSection /></SettingsGroups>

      <ListToolbar className="mb-5" search={{ value: q, onChange: setQ, label: t('list.search'), placeholder: t('list.search') }}>
        {chips.length > 1 ? <FilterChips<Show> label={t('list.show')} value={show} onChange={setShow} options={chips} /> : null}
      </ListToolbar>

      {groups.map((g) => {
        const rows = g.items.filter(shown)
        const custom = g.id === 'feeds-custom'
        if (filtering && rows.length === 0 && !custom) return null
        return (
          <Section key={g.id} id={g.id === 'feeds-vuln' ? 'feeds-builtin' : g.id} title={<>{g.title} <span className="font-normal text-faint tabular-nums">{fmtNumber(g.items.length)}</span></>}
            description={g.description} info={g.info} stories={custom ? ['S-FEED-5'] : undefined} actions={custom && g.items.length ? addBtn : undefined}>
            {custom && g.items.some((f) => f.kind === 'vulnerabilities') ? <div className="mb-2 flex items-center gap-1 text-meta text-muted"><p>{t('custom.vulnNote')}</p><InfoTip topic={t('custom.title')}>{t('custom.vulnNoteInfo')}</InfoTip></div> : null}
            {rows.length ? <ResourceList label={g.title}>{rows.map(row)}</ResourceList>
              : custom && !filtering ? <EmptyState title={t('custom.empty')} info={t('custom.emptyBodyInfo')} action={addBtn}>{t('custom.emptyBody')}</EmptyState>
                : <p className="text-meta text-muted">{t('list.noneShown')}</p>}
          </Section>
        )
      })}
      <Hosts items={items} />

      {opened ? (
        <FeedDrawer feed={opened} fetching={fetching(opened)} onClose={() => setOpen(null)} toggle={toggle(opened)}
          onFetch={() => runFetch(opened)} onSettings={() => (opened.builtin ? setBuiltin(opened) : setCustom(opened))} onDelete={() => setDel(opened)} />
      ) : null}
      {builtin ? <BuiltinDialog key={builtin.id} feed={builtin} onClose={() => setBuiltin(null)} /> : null}
      {custom ? <CustomDialog key={typeof custom === 'string' ? 'new' : custom.id} feed={custom === 'new' ? null : custom} onClose={() => setCustom(null)} /> : null}
      {del ? <DeleteDialog feed={del} onClose={() => { if (del.id === open) setOpen(null); setDel(null) }} /> : null}
    </>
  )
}

/** The feed's state as a dot and its word; a fetch that runs now pulses. */
/** `row`: on a row a healthy feed is a green dot alone (its word for a screen reader) and a feed turned off shows nothing (its
 *  switch says it); words only for the other states. The drawer says every state in words. */
function FeedState({ f, fetching, row = false }: { f: Feed; fetching: boolean; row?: boolean }) {
  const { t } = useTranslation('feeds')
  if (fetching) return <StateDot tone="accent" pulse>{t('state.pulling')}</StateDot>
  if (needsKey(f)) return <StateDot tone="warn">{t('state.needsKey')}</StateDot>
  if (row && !f.enabled) return null
  if (row && f.state === 'ok') return <StateDot tone="ok" title={t('state.ok')}><span className="sr-only">{t('state.ok')}</span></StateDot>
  return <StateDot tone={f.enabled ? STATE_TONE[f.state] : 'off'}>{t(`state.${f.enabled ? f.state : 'off'}`)}</StateDot>
}

/** What the feed waits for and until when (Feed.state, Feed.next_at), in one line; nothing when the state says it all. */
function useStateNote() {
  const { t } = useTranslation('feeds')
  return (f: Feed): string | null => {
    const at = f.next_at ? fmtDateTime(f.next_at) : null
    switch (f.state) {
      case 'queued': return t('stateNote.queued')
      case 'pulling': return f.error ? null : t('stateNote.pulling') // the progress line (error) says more
      case 'paused': return at ? t('stateNote.paused', { time: at }) : t('stateNote.pausedNoTime')
      case 'waiting': return at ? t('stateNote.floor', { time: at }) : t('stateNote.setup')
      case 'retry_wait': return at ? t('stateNote.retry', { time: at }) : null
      case 'not_needed': return f.error ? null : t('stateNote.notNeeded')
      default: return null
    }
  }
}

/** One feed's detail: its state now, when it is fetched, where from and under which licence, its key, and the box's note or last
 *  error. The feed's switch and Fetch now are here too, and its Settings (built-in) or Edit and Delete (your own). */
function FeedDrawer({ feed: f, fetching, toggle, onClose, onFetch, onSettings, onDelete }: {
  feed: Feed; fetching: boolean; toggle: React.ReactNode; onClose: () => void; onFetch: () => void; onSettings: () => void; onDelete: () => void
}) {
  const { t } = useTranslation('feeds')
  const admin = useCan('admin')
  const note = useStateNote()(f)
  const reason = admin ? undefined : t('common:needRole', { role: t('common:role.admin') })
  const failed = f.state === 'error' || f.state === 'retry_wait'
  const key = f.builtin ? (f.id === 'vulncheck-kev' ? (f.auth.secret_last4 ? t('drawer.keySaved', { last4: f.auth.secret_last4 }) : t('drawer.keyNone')) : null)
    : f.auth.type === 'none' ? t('drawer.authNone') : `${t(`dialog.authType.${f.auth.type}`)}${f.auth.secret_last4 ? `, ${t('drawer.keySaved', { last4: f.auth.secret_last4 })}` : ''}`
  const facts = [
    { label: t('drawer.state'), value: <><FeedState f={f} fetching={fetching} />{note ? <span className="text-meta text-muted">{note}</span> : null}</> },
    { label: t('drawer.last'), value: f.last_fetch ? `${fmtDateTime(f.last_fetch)} (${fmtAgo(f.last_fetch)})` : t('row.never') },
    ...(f.enabled && f.next_at && (f.state === 'ok' || f.state === 'error') ? [{ label: t('drawer.next'), value: fmtDateTime(f.next_at) }] : []),
    { label: t('drawer.schedule'), value: <ScheduleTextOf ownerKey={`feeds.source:${f.id}`} /> },
    { label: t('drawer.records'), value: <span className="tabular-nums">{f.records === null ? '–' : fmtNumber(f.records)}</span> },
    ...(f.answered_by ? [{ label: t('drawer.answeredBy'), value: f.answered_by }] : []),
  ]
  const source = [
    { label: t('drawer.address'), value: <span className="font-mono text-meta break-all">{f.url}</span> },
    ...(f.builtin && f.default_url && f.url !== f.default_url ? [{ label: t('drawer.default'), value: <span className="font-mono text-meta break-all">{f.default_url}</span> }] : []),
    { label: t('drawer.kind'), value: f.builtin ? t(`kind.${f.kind}`) : `${t(`kind.${f.kind}`)}, ${t(`parser.formats.${f.format}`)}` },
    ...(key ? [{ label: f.builtin ? t('drawer.key') : t('drawer.auth'), value: key }] : []),
    ...(f.license ? [{ label: t('drawer.licence'), value: <span className="text-meta">{f.license}</span> }] : []),
  ]
  return (
    <Drawer open onOpenChange={(o) => { if (!o) onClose() }} title={f.name}
      meta={<><FeedState f={f} fetching={fetching} /><Tag>{f.builtin ? t('drawer.builtIn') : t('drawer.yours')}</Tag>{toggle}</>}
      footer={<>
        {!f.builtin ? <Button variant="ghost" className="mr-auto text-danger hover:text-danger" disabled={!admin} title={reason} onClick={onDelete}>{t('common:delete')}</Button> : null}
        <Button disabled={!admin} title={reason} onClick={onSettings}>{f.builtin ? t('row.settings') : t('row.edit')}</Button>
        <Button variant="primary" disabled={!admin || !f.enabled} busy={fetching} busyLabel={t('row.fetching')} title={reason ?? (f.enabled ? undefined : t('row.turnOnFirst'))} aria-label={t('row.fetchNamed', { name: f.name })} onClick={onFetch}>{t('row.fetchNow')}</Button>
      </>}>
      {failed && f.error ? (
        <DrawerSection title={t('drawer.error')}><p className="rounded-md bg-danger-soft px-3 py-2 text-sm text-danger [overflow-wrap:anywhere]">{f.error}</p></DrawerSection>
      ) : null}
      <DrawerSection title={t('drawer.status')}><DrawerFacts items={facts} /></DrawerSection>
      {!failed && f.error ? <DrawerSection title={t('drawer.note')}><p className="text-sm text-muted">{f.error}</p></DrawerSection> : null}
      <DrawerSection title={t('drawer.source')}><DrawerFacts items={source} /></DrawerSection>
      {fetching ? <div className="px-5 pb-5"><BusyNote busy>{t('row.fetchWaiting', { name: f.name })}</BusyNote></div> : null}
    </Drawer>
  )
}

/** Every address the box pulls feeds from, folded: a privacy fact one click away, not a wall of hosts on the page. */
function Hosts({ items }: { items: Feed[] }) {
  const { t } = useTranslation('feeds')
  const [open, setOpen] = useState(false)
  const rows = useMemo(() => [...items].sort((a, b) => Number(b.builtin) - Number(a.builtin)), [items])
  const hosts = new Set(items.filter((f) => f.enabled).map((f) => hostOf(f.url))).size
  return (
    <section id="feeds-hosts" className="mb-8 border-t border-rule pt-5">
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
        <ExpandToggle open={open} onToggle={() => setOpen((o) => !o)} controls="feeds-hosts-list">{t('hosts.title')}</ExpandToggle>
        <span className="text-meta text-faint">{t('hosts.count', { count: hosts })}</span>
        <InfoTip topic={t('hosts.title')}>{t('hosts.descriptionInfo')}</InfoTip>
      </div>
      <Collapse id="feeds-hosts-list" open={open} className="grid gap-2 pt-2 pl-1">
        <p className="text-meta text-muted">{t('hosts.description')}</p>
        <ul className="grid gap-1 text-sm">
          {rows.map((f) => (
            <li key={f.id} className="flex flex-wrap items-baseline gap-x-2">
              <span className="font-mono text-meta">{hostOf(f.url)}</span>
              <span className="text-meta text-muted">{f.name}{f.builtin ? '' : `, ${t('hosts.yours')}`}{f.enabled ? '' : `, ${t('hosts.off')}`}</span>
              {f.id === 'cisa-kev' && f.enabled && f.url === f.default_url ? <span className="text-meta text-muted">{t('hosts.cisaMirror')}</span> : null}
            </li>
          ))}
        </ul>
        <p className="text-meta"><TextLink to="/settings/privacy">{t('hosts.privacy')}</TextLink></p>
      </Collapse>
    </section>
  )
}
