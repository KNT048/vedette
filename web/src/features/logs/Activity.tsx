// The diary (S-LOG-1): what people and devices did, as the box read it from the lines. Ordinary rows are quiet and need nothing;
// the ones that matter carry a word, and those of an incident say so once. A row opens its details and the stored line, where a
// person can say that it was not them.
import { useEffect, useEffectEvent, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { Link, useNavigate, useSearchParams } from 'react-router'
import { useTranslation } from 'react-i18next'
import { toast } from 'sonner'
import { DataTable, type ColumnDef } from '@/components/common/DataTable'
import { useListParams } from '@/components/common/listParams'
import { ListToolbar } from '@/components/common/ListParts'
import { Drawer, DrawerFacts, DrawerSection } from '@/components/common/Drawer'
import { EmptyState, QueryState } from '@/components/common/States'
import { Fresh, keepRows } from '@/components/common/Fresh'
import { Section } from '@/components/common/PageHeader'
import { Tag } from '@/components/common/Tag'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogFooter } from '@/components/ui/dialog'
import { Select } from '@/components/ui/input'
import { Segmented } from '@/components/ui/segmented'
import { api } from '@/lib/api'
import { fmtDateTime, fmtNumber } from '@/lib/format'
import { useCan } from '@/lib/session'
import { activityUrl, useActivity, useLine, useNotUs, type ActivityQuery } from './api'
import { ACTIVITY_GROUPS } from './contract'
import { KnownDialog } from './KnownDialog'
import { OpenTime } from './LogLine'
import type { ActivityGroup, ActivityItem, ActivityResponse } from './types'

const WINDOWS = ['24h', '7d', '30d'] as const
const PAGE = 50

/** A listed destination is already known to be bad: saying it was not you changes nothing. */
const canReport = (r: ActivityItem) => !r.reported && r.type !== 'listed'

function Sentence({ r, story }: { r: ActivityItem; story: string }) {
  const { t } = useTranslation('logs')
  return (
    <div className="grid justify-items-start gap-0.5">
      <span className={r.weighty || r.reported ? 'font-medium text-ink [overflow-wrap:anywhere]' : '[overflow-wrap:anywhere]'}>{r.text}</span>
      {r.weighty || r.reported || r.count > 1 || r.device || (r.story && !story) ? (
        <span className="flex flex-wrap items-center gap-x-2 gap-y-1 text-caption text-muted">
          {r.reported ? <Tag tone="danger">{t('activity.reported')}</Tag> : r.weighty ? <Tag tone="warn">{t('activity.important')}</Tag> : null}
          {r.count > 1 ? <span className="tabular-nums">{t('activity.times', { count: r.count })}</span> : null}
          {r.device ? <Link to={`/devices/${r.device.id}`} className="link" onClick={(e) => e.stopPropagation()}>{t('activity.onDevice', { name: r.device.name })}</Link> : null}
          {r.story && !story ? <Link to={`/incidents/${r.story}`} className="link" aria-label={t('activity.partOfFor', { text: r.text })} onClick={(e) => e.stopPropagation()}>{t('activity.partOf')}</Link> : null}
        </span>
      ) : null}
    </div>
  )
}

/** After "this was not us" the box makes the incident by itself: the dialog waits for the row to name it, then opens it. */
function NotUs({ row, onClose }: { row: ActivityItem; onClose: () => void }) {
  const { t } = useTranslation('logs')
  const navigate = useNavigate()
  const report = useNotUs()
  const [since, setSince] = useState(0)
  const [late, setLate] = useState(false)
  const find: ActivityQuery = { window: '30d', source: row.source_id, q: (row.account ?? row.address ?? '').slice(0, 200), offset: 0, limit: 200 }
  const story = useQuery({
    queryKey: ['logs', 'activity', 'reported', row.id, since],
    queryFn: async () => (await api.get<ActivityResponse>(activityUrl(find))).items.find((x) => x.id === row.id)?.story ?? null,
    enabled: since > 0 && !late && !row.story,
    refetchInterval: (q) => (q.state.data ? false : 2_000),
    gcTime: 0,
  })
  const found = since > 0 ? row.story ?? story.data : null
  const show = useEffectEvent((id: string) => { toast.success(t('activity.notUs.done')); void navigate(`/incidents/${id}`) })
  useEffect(() => { if (found) show(found) }, [found])
  useEffect(() => {
    if (!since) return
    const id = setTimeout(() => setLate(true), 30_000)
    return () => clearTimeout(id)
  }, [since])
  // a row of an incident names it already; for another the box makes one in a moment
  const send = () => report.mutate(row.id, { onSuccess: () => setSince(Date.now()) })
  return (
    <Dialog open onOpenChange={(o) => { if (!o) onClose() }}>
      <DialogContent title={t('activity.notUs.title')} description={t('activity.notUs.body')}>
        <p className="text-sm font-medium [overflow-wrap:anywhere]">{row.text}</p>
        {since ? <p role="status" className="text-sm text-muted">{late ? t('activity.notUs.later') : t('activity.notUs.making')}</p>
          : <p className="text-sm text-muted">{t('activity.notUs.then')}</p>}
        <DialogFooter error={report}>
          <Button onClick={onClose}>{since ? t('common:close') : t('common:cancel')}</Button>
          {late ? <Button asChild variant="primary"><Link to="/incidents">{t('activity.notUs.open')}</Link></Button> : null}
          {since ? null : <Button variant="danger" busy={report.isPending} busyLabel={t('common:busy.saving')} onClick={send}>{t('activity.notUs.confirm')}</Button>}
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

/** One row in full: its facts and the line it was read from. */
function RowDrawer({ row, onClose, onNotUs }: { row: ActivityItem | null; onClose: () => void; onNotUs: (r: ActivityItem) => void }) {
  const { t } = useTranslation('logs')
  const operator = useCan('operator')
  const line = useLine(row?.line ?? null)
  if (!row) return null
  const when = row.count > 1 ? t('activity.row.between', { first: fmtDateTime(row.first_at), last: fmtDateTime(row.at) }) : fmtDateTime(row.at)
  const facts = [
    { label: t('activity.row.when'), value: <span className="tabular-nums">{when}</span> },
    { label: t('activity.row.source'), value: row.source_name },
    ...(row.account ? [{ label: t('activity.row.account'), value: <span className="[overflow-wrap:anywhere]">{row.account}</span> }] : []),
    ...(row.address ? [{ label: t('activity.row.address'), value: row.address }] : []),
    ...(row.device ? [{ label: t('activity.row.device'), value: <Link to={`/devices/${row.device.id}`} className="link">{row.device.name}</Link> }] : []),
    ...(row.count > 1 ? [{ label: t('activity.row.times'), value: <span className="tabular-nums">{fmtNumber(row.count)}</span> }] : []),
  ]
  const none = (words: string) => <p className="text-sm text-muted">{words}</p>
  return (
    <Drawer open onOpenChange={(o) => { if (!o) onClose() }} title={t('activity.row.title')}
      footer={canReport(row) ? <Button disabled={!operator} title={operator ? undefined : t('common:needRole', { role: t('common:role.operator') })} onClick={() => onNotUs(row)}>{t('activity.notUs.button')}</Button> : undefined}>
      <DrawerSection title={t('activity.row.facts')}>
        <p className="mb-2 text-sm font-medium [overflow-wrap:anywhere]">{row.text}</p>
        <DrawerFacts items={facts} />
      </DrawerSection>
      <DrawerSection title={t('activity.row.line')}>
        {!row.line ? none(t('activity.row.notSaved')) : (
          <QueryState query={line}>
            {(d) => d.items.length ? d.items.map((l) => (
              <pre key={l.id} tabIndex={0} data-testid="stored-line" className="whitespace-pre-wrap rounded-md border border-rule bg-sunken p-3 font-mono text-meta leading-relaxed [overflow-wrap:anywhere]">{l.line}</pre>
            )) : none(t('activity.row.gone'))}
          </QueryState>
        )}
      </DrawerSection>
    </Drawer>
  )
}

export function ActivityView({ sources }: { sources: { id: string; name: string }[] }) {
  const { t } = useTranslation('logs')
  const operator = useCan('operator')
  const [params, setParams] = useSearchParams()
  const list = useListParams('activity')
  const story = params.get('story') ?? ''
  const win = WINDOWS.find((w) => w === params.get('activity.window')) ?? '7d'
  const type = ACTIVITY_GROUPS.find((g) => g === params.get('activity.type'))
  const source = params.get('activity.source') ?? ''
  const setUrl = (k: 'window' | 'type' | 'source', v: string, dflt: string) => setParams((prev) => {
    const p = new URLSearchParams(prev)
    if (v === dflt) p.delete(`activity.${k}`); else p.set(`activity.${k}`, v)
    p.delete('activity.page')
    return p
  }, { replace: true, preventScrollReset: true })
  const size = list.size ?? PAGE
  const filtered = !story && (!!type || !!source || !!list.q)
  // the steps of an incident are all of them, whatever the filters of the diary
  const query: ActivityQuery = story ? { window: win, story, offset: list.page * size, limit: size }
    : { window: win, type, source, q: list.q, offset: list.page * size, limit: size }
  const q = useActivity(query)
  const clear = () => setParams((prev) => { const p = new URLSearchParams(prev); for (const k of ['type', 'source', 'q', 'page']) p.delete(`activity.${k}`); return p }, { replace: true, preventScrollReset: true })
  const [open, setOpen] = useState<ActivityItem | null>(null)
  const [reporting, setReporting] = useState<ActivityItem | null>(null)
  const [remembered, setRemembered] = useState(false)
  const notUs = (r: ActivityItem) => { setOpen(null); setReporting(r) }
  const need = operator ? undefined : t('common:needRole', { role: t('common:role.operator') })
  const time = (r: ActivityItem) => (
    <OpenTime time={fmtDateTime(r.at)} label={t('activity.row.open', { time: fmtDateTime(r.at), text: r.text })} onOpen={() => setOpen(r)} className="whitespace-nowrap text-meta tabular-nums text-muted" />
  )
  // In the steps of one incident each step can be disowned where it stands (a list of sign-ins the box asks about).
  const stepAction = (r: ActivityItem) => (story && canReport(r)
    ? <Button size="sm" variant="ghost" disabled={!operator} title={need} aria-label={t('activity.notUs.buttonFor', { text: r.text })} onClick={(e) => { e.stopPropagation(); setReporting(r) }}>{t('activity.notUs.button')}</Button>
    : null)
  const columns: ColumnDef<ActivityItem>[] = [
    { id: 'time', header: t('activity.col.time'), cell: ({ row }) => time(row.original) },
    { id: 'what', header: t('activity.col.what'), cell: ({ row }) => <Sentence r={row.original} story={story} /> },
    { id: 'source', header: t('activity.col.source'), cell: ({ row }) => <span className="whitespace-nowrap text-meta text-muted">{row.original.source_name}</span> },
    ...(story ? [{ id: 'actions', header: () => <span className="sr-only">{t('activity.notUs.button')}</span>, cell: ({ row }) => stepAction(row.original) } satisfies ColumnDef<ActivityItem>] : []),
  ]
  return (
    <Section id="activity" label={story ? t('activity.story.title') : t('activity.title')} description={story ? t('activity.story.title') : t('activity.description')}
      info={t('activity.info')} stories={['S-LOG-1', 'S-ALERT-3']}
      actions={story ? <>
        <Button asChild variant="primary"><Link to={`/incidents/${story}`}>{t('activity.story.open')}</Link></Button>
        <Button asChild><Link to="/logs?view=activity">{t('activity.story.all')}</Link></Button>
      </> : undefined}>
      {story ? null : (
        <ListToolbar className="mb-3" search={{ value: list.q, onChange: (v) => list.set({ q: v, page: 0 }), label: t('activity.search') }}
          actions={<>
            <Button onClick={() => setRemembered(true)}>{t('known.button')}</Button>
            <Fresh at={q.dataUpdatedAt} failed={q.isError} onRefresh={() => q.refetch()} />
          </>}>
          <Segmented label={t('activity.window')} value={win} onChange={(v) => setUrl('window', v, '7d')} options={WINDOWS.map((w) => ({ value: w, label: t(`activity.w${w}`) }))} />
          <Select className="w-full sm:w-auto" aria-label={t('activity.type')} value={type ?? ''} onChange={(e) => setUrl('type', e.target.value, '')}>
            <option value="">{t('activity.allTypes')}</option>
            {ACTIVITY_GROUPS.map((g: ActivityGroup) => <option key={g} value={g}>{t(`activity.types.${g}`)}</option>)}
          </Select>
          <Select className="w-full sm:w-auto" aria-label={t('events.source')} value={source} onChange={(e) => setUrl('source', e.target.value, '')}>
            <option value="">{t('events.allSources')}</option>
            {sources.map((s) => <option key={s.id} value={s.id}>{s.name}</option>)}
          </Select>
        </ListToolbar>
      )}
      <QueryState query={keepRows(q)}>
        {(d) => (
          <DataTable settling={q.isPlaceholderData} caption={t('activity.caption')} data={d.items} columns={columns} pageSize={PAGE} urlKey="activity" fillColumn="what"
            server={{ total: d.total, list, max: 200 }} filtered={filtered} onClearFilters={clear} onRowClick={setOpen}
            rowTone={(r) => (r.reported ? 'danger' : r.weighty ? 'warn' : undefined)}
            empty={story ? <EmptyState title={t('activity.story.empty')} />
              : <EmptyState title={t('activity.empty')} action={<Button asChild><Link to="/logs?tab=sources">{t('activity.emptySources')}</Link></Button>}>{t('activity.emptyBody')}</EmptyState>}
            mobileRow={(r) => (
              <div className="grid cursor-pointer justify-items-start gap-1" onClick={() => setOpen(r)}>
                <p className="flex flex-wrap items-baseline gap-x-2 text-caption text-muted">{time(r)}<span>{r.source_name}</span></p>
                <Sentence r={r} story={story} />
                {stepAction(r)}
              </div>
            )} />
        )}
      </QueryState>
      <RowDrawer row={open} onClose={() => setOpen(null)} onNotUs={notUs} />
      {reporting ? <NotUs key={reporting.id} row={reporting} onClose={() => setReporting(null)} /> : null}
      <KnownDialog open={remembered} onClose={() => setRemembered(false)} />
    </Section>
  )
}
