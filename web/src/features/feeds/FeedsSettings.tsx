import { useState } from 'react'
import { Link } from 'react-router'
import { useTranslation } from 'react-i18next'
import { toast } from 'sonner'
import { PageHeader, Section } from '@/components/common/PageHeader'
import { DataTable } from '@/components/common/DataTable'
import { EmptyState, QueryState } from '@/components/common/States'
import { InfoTip } from '@/components/common/InfoTip'
import { BusyNote } from '@/components/common/BusyNote'
import { Chip } from '@/components/common/StatusChip'
import { Button } from '@/components/ui/button'
import { Switch } from '@/components/ui/switch'
import { fmtDateTime, fmtNumber, fmtRelative } from '@/lib/format'
import { useCan } from '@/lib/session'
import { hostOf, useFeedSources, useFetchAll, useFetchFeed, usePatchFeed } from './api'
import { ScheduleTextOf } from '@/components/schedule/ScheduleEditor'
import { BuiltinDialog, CustomDialog, DeleteDialog } from './FeedDialogs'
import { ReportWindowSection } from './ReportWindowSection'
import type { Feed } from './types'

/** Settings → Feeds (S-FEED-4): which CVEs the box reports, built-in feeds (switch, schedule, mirror) and your own feeds with parsing rules. Admin edits; others read. */
export default function FeedsSettings() {
  const { t } = useTranslation('feeds')
  const sources = useFeedSources()
  return (
    <div className="grid max-w-5xl gap-2">
      <PageHeader title={t('common:shell.feedsSettings')} meta={t('settings.direct')} info={t('settings.directInfo')} stories={['S-FEED-4', 'S-FEED-5']} />
      <ReportWindowSection />
      <QueryState query={sources}>{(d) => <Tables items={d.items} />}</QueryState>
    </div>
  )
}

/** The chip tone of each state: good, a problem, or neutral (waiting, off). */
const STATE_TONE: Record<Feed['state'], 'ok' | 'danger' | 'warn' | 'off' | 'accent'> = {
  off: 'off', not_needed: 'off', queued: 'off', pulling: 'accent', paused: 'warn', waiting: 'off', retry_wait: 'danger', ok: 'ok', error: 'danger',
}

/** A built-in feed that works only with the customer's own API key (VulnCheck KEV) and has none saved. */
const needsKey = (f: Feed) => f.builtin && f.id === 'vulncheck-kev' && !f.auth.secret_last4

function Hosts({ items }: { items: Feed[] }) {
  const { t } = useTranslation('feeds')
  const rows = [...items].sort((a, b) => Number(b.builtin) - Number(a.builtin))
  return (
    <Section id="feeds-hosts" title={t('hosts.title')} description={t('hosts.description')} info={t('hosts.descriptionInfo')} stories={['S-FEED-4']}>
      <ul className="grid max-w-3xl gap-1 text-sm">
        {rows.map((f) => (
          <li key={f.id} className="flex flex-wrap items-baseline gap-x-2">
            <span className="font-mono text-meta">{hostOf(f.url)}</span>
            <span className="text-meta text-muted">{f.name}{f.builtin ? '' : `, ${t('hosts.yours')}`}{f.enabled ? '' : `, ${t('hosts.off')}`}</span>
            {f.id === 'cisa-kev' && f.enabled && f.url === f.default_url ? <span className="text-meta text-muted">{t('hosts.cisaMirror')}</span> : null}
          </li>
        ))}
      </ul>
      <p className="mt-2 text-meta text-muted"><Link className="text-accent underline-offset-4 hover:underline" to="/settings/privacy">{t('hosts.privacy')}</Link></p>
    </Section>
  )
}

function Tables({ items }: { items: Feed[] }) {
  const { t } = useTranslation('feeds')
  const admin = useCan('admin')
  const patch = usePatchFeed()
  const fetchNow = useFetchFeed()
  const fetchAll = useFetchAll()
  const [builtin, setBuiltin] = useState<Feed | null>(null)
  const [custom, setCustom] = useState<Feed | 'new' | null>(null)
  const [del, setDel] = useState<Feed | null>(null)
  const reason = admin ? undefined : t('common:needRole', { role: t('common:role.admin') })
  const builtins = items.filter((f) => f.builtin)
  const customs = items.filter((f) => !f.builtin)

  function runFetchAll() {
    fetchAll.mutate(undefined, {
      onSuccess: (r) => {
        const skipped = r.skipped.filter((k) => k.reason !== 'recent').map((k) => `${k.name} (${t(`fetchAll.reason.${k.reason}`)})`)
        const description = skipped.length ? t('fetchAll.skipped', { list: skipped.join(', ') }) : undefined
        if (r.requested) toast.success(t('fetchAll.done', { count: r.requested }), description ? { description } : undefined)
        else toast.info(t('fetchAll.none'), description ? { description } : undefined)
      },
      onError: (e) => toast.error(e instanceof Error ? e.message : String(e)),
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
      onError: (e) => toast.error(e instanceof Error ? e.message : String(e)),
    })
  }
  const status = (f: Feed) => (
    <span className="grid gap-0.5">
      <span><Chip tone={STATE_TONE[f.state]}>{t(`state.${f.state}`)}</Chip></span>
      {stateNote(f) ? <span className="max-w-64 text-caption text-muted">{stateNote(f)}</span> : null}
      {f.answered_by ? <span className="text-caption text-muted">{t('row.answeredBy', { source: f.answered_by })}</span> : null}
      {f.error ? <span className="max-w-64 text-caption text-muted">{f.error}</span> : null}
      {/* docs/UI.md §0: the missing key is added right here (the same dialog as the row's Settings) */}
      {needsKey(f) ? (admin
        ? <button type="button" className="w-fit max-w-64 text-left text-caption text-accent underline-offset-4 hover:underline" onClick={() => setBuiltin(f)}>{t('row.needsKey')}</button>
        : <span className="max-w-64 text-caption text-muted">{t('row.needsKey')}</span>) : null}
    </span>
  )
  /** What the feed waits for and until when (Feed.state, Feed.next_at), in one line; nothing when the state says it all. */
  const stateNote = (f: Feed): string | null => {
    const at = f.next_at ? fmtDateTime(f.next_at) : null
    switch (f.state) {
      case 'queued': return t('stateNote.queued')
      case 'pulling': return f.error ? null : t('stateNote.pulling') // the progress line (error) says more
      case 'paused': return at ? t('stateNote.paused', { time: at }) : t('stateNote.pausedNoTime')
      case 'waiting': return at ? t('stateNote.floor', { time: at }) : t('stateNote.setup')
      case 'retry_wait': return at ? t('stateNote.retry', { time: at }) : null
      case 'not_needed': return f.error ? null : t('stateNote.notNeeded')
      case 'ok': case 'error': return at && f.enabled ? t('stateNote.next', { time: at }) : null
      default: return null
    }
  }
  const toggle = (f: Feed) => (
    // id: the place a deep link names (docs/UI.md §0), e.g. Updates to plan's /settings/feeds#feed-epss-all
    <Switch id={`feed-${f.id}`} checked={f.enabled} disabled={!admin || patch.isPending || needsKey(f)} title={reason ?? (needsKey(f) ? t('row.needsKey') : undefined)} aria-label={t(f.enabled ? 'row.disable' : 'row.enable', { name: f.name })}
      onCheckedChange={(v) => patch.mutate({ id: f.id, enabled: v }, { onSuccess: () => toast.success(v ? t('row.nowOn', { name: f.name }) : t('row.nowOff', { name: f.name })) })} />
  )
  const last = (f: Feed) => (f.last_fetch ? <span title={f.last_fetch}>{fmtRelative(f.last_fetch)}</span> : <span className="text-muted">{t('row.never')}</span>)
  // the server's state says a pull runs (this page's Fetch now, Fetch all, the schedule); the mutation covers the moment before it does
  const fetching = (f: Feed) => f.state === 'pulling' || (fetchNow.isPending && fetchNow.variables === f.id)
  const fetchBtn = (f: Feed) => (
    <Button size="sm" disabled={!admin || !f.enabled} busy={fetching(f)} busyLabel={t('row.fetching')} title={reason ?? (f.enabled ? undefined : t('row.turnOnFirst'))} aria-label={t('row.fetchNamed', { name: f.name })} aria-describedby={`feed-wait-${f.id}`} onClick={() => runFetch(f)}>
      {t('row.fetchNow')}
    </Button>
  )
  // A pull runs on the server until it ends (a big feed takes minutes); the row says so while it waits
  const fetchNote = (f: Feed) => <BusyNote id={`feed-wait-${f.id}`} className="basis-full" busy={fetching(f)}>{t('row.fetchWaiting', { name: f.name })}</BusyNote>
  type R = { row: { original: Feed } }
  const common = {
    on: { id: 'on', header: t('col.on'), enableSorting: false, accessorKey: 'enabled', cell: ({ row }: R) => toggle(row.original) },
    schedule: { id: 'schedule', header: t('col.schedule'), enableSorting: false, cell: ({ row }: R) => <ScheduleTextOf ownerKey={`feeds.source:${row.original.id}`} /> },
    last: { id: 'last', header: t('col.last'), accessorKey: 'last_fetch', cell: ({ row }: R) => last(row.original) },
    records: { id: 'records', header: t('col.records'), accessorKey: 'records', cell: ({ row }: R) => (row.original.records === null ? <span className="text-muted">-</span> : fmtNumber(row.original.records)) },
    status: { id: 'status', header: t('col.status'), accessorKey: 'status', cell: ({ row }: R) => status(row.original) },
  }
  const name = (f: Feed) => (
    <span className="grid"><span className="font-medium">{f.name}</span><span className="text-caption text-muted">{t(`kind.${f.kind}`)}{f.builtin && f.license ? `, ${f.license}` : `, ${t(`parser.formats.${f.format}`)}`}</span></span>
  )
  const mobile = (f: Feed, actions: React.ReactNode) => (
    <div className="grid gap-1.5 text-sm">
      <p className="flex flex-wrap items-center gap-3 font-medium">{f.name} {toggle(f)}</p>
      <p className="text-muted">{t(`kind.${f.kind}`)}, <ScheduleTextOf ownerKey={`feeds.source:${f.id}`} />, {f.last_fetch ? fmtRelative(f.last_fetch) : t('row.never')}, {f.records === null ? '-' : t('row.records', { count: f.records, n: fmtNumber(f.records) })}</p>
      {status(f)}
      <span className="flex flex-wrap gap-2">{actions}</span>
    </div>
  )
  const builtinActions = (f: Feed) => (
    <>
      <Button size="sm" disabled={!admin} title={reason} aria-label={t('row.settingsNamed', { name: f.name })} onClick={() => setBuiltin(f)}>{t('row.settings')}</Button>
      {fetchBtn(f)}
      {fetchNote(f)}
    </>
  )
  const customActions = (f: Feed) => (
    <>
      <Button size="sm" disabled={!admin} title={reason} aria-label={t('row.editNamed', { name: f.name })} onClick={() => setCustom(f)}>{t('row.edit')}</Button>
      {fetchBtn(f)}
      <Button size="sm" disabled={!admin} title={reason} aria-label={t('row.deleteNamed', { name: f.name })} onClick={() => setDel(f)}>{t('common:delete')}</Button>
      {fetchNote(f)}
    </>
  )
  const addBtn = <Button variant="primary" disabled={!admin} title={reason} onClick={() => setCustom('new')}>{t('custom.add')}</Button>

  return (
    <>
      <Section id="feeds-builtin" title={t('builtin.title')} description={t('builtin.description')} info={t('builtin.descriptionInfo')} stories={['S-FEED-4']}
        actions={<Button disabled={!admin} title={reason ?? t('fetchAll.named')} busy={fetchAll.isPending} busyLabel={t('fetchAll.busy')} onClick={runFetchAll}>{t('fetchAll.button')}</Button>}>
        <DataTable<Feed> urlKey="feeds-builtin" caption={t('builtin.caption')} data={builtins} mobileRow={(f) => mobile(f, builtinActions(f))}
          columns={[
            { id: 'name', header: t('col.feed'), accessorKey: 'name', cell: ({ row }: R) => name(row.original) },
            common.on, common.schedule, common.last, common.records, common.status,
            { id: 'actions', header: t('col.actions'), enableSorting: false, cell: ({ row }: R) => <span className="flex flex-wrap gap-2">{builtinActions(row.original)}</span> },
          ]} />
      </Section>
      <Section id="feeds-custom" title={t('custom.title')} description={t('custom.description')} info={t('custom.descriptionInfo')} actions={customs.length ? addBtn : undefined} stories={['S-FEED-4', 'S-FEED-5']}>
          {customs.some((f) => f.kind === 'vulnerabilities') ? <div className="mb-2 flex items-center gap-1 text-meta text-muted"><p>{t('custom.vulnNote')}</p><InfoTip topic={t('custom.title')}>{t('custom.vulnNoteInfo')}</InfoTip></div> : null}
          {/* no custom feed yet: its Add button sits in the empty state, under the list's search */}
          <DataTable<Feed> urlKey="feeds-custom" caption={t('custom.caption')} data={customs} mobileRow={(f) => mobile(f, customActions(f))}
            empty={<EmptyState title={t('custom.empty')} info={t('custom.emptyBodyInfo')} action={addBtn}>{t('custom.emptyBody')}</EmptyState>}
            columns={[
              { id: 'name', header: t('col.feed'), accessorKey: 'name', cell: ({ row }: R) => name(row.original) },
              common.on, common.schedule, common.last, common.records, common.status,
              { id: 'actions', header: t('col.actions'), enableSorting: false, cell: ({ row }: R) => <span className="flex flex-wrap gap-2">{customActions(row.original)}</span> },
            ]} />
      </Section>
      <Hosts items={items} />
      {builtin ? <BuiltinDialog key={builtin.id} feed={builtin} onClose={() => setBuiltin(null)} /> : null}
      {custom ? <CustomDialog key={typeof custom === 'string' ? 'new' : custom.id} feed={custom === 'new' ? null : custom} onClose={() => setCustom(null)} /> : null}
      {del ? <DeleteDialog feed={del} onClose={() => setDel(null)} /> : null}
    </>
  )
}
