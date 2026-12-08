// One trap hit, for its drawer beside the hit list and its own page: what was touched and by whom, the session excerpt, the log
// events of the hour around it, and what to do next (Respond lives in the response module).
import type { ReactNode } from 'react'
import { Link, useSearchParams } from 'react-router'
import { useTranslation } from 'react-i18next'
import { Maximize2 } from 'lucide-react'
import { Drawer, DrawerFacts, DrawerSection } from '@/components/common/Drawer'
import { ErrorState, SkeletonRows } from '@/components/common/States'
import { CodeBlock } from '@/components/common/CodeBlock'
import { Tag } from '@/components/common/Tag'
import { Button } from '@/components/ui/button'
import { fmtDateTime, fmtTime } from '@/lib/format'
import { kindLabel } from '@/lib/deviceTypes'
import { notOffered } from '@/lib/v1'
import { NotAddedChip } from '@/features/findings/NotAdded'
import { useHit } from './api'
import { hitName } from './hitName'
import { DataTable, type ColumnDef } from '@/components/common/DataTable'
import type { Hit, HitDetail, HitEvent } from './types'

/** "Respond" opens the response module, where rules and approvals for trap hits live. Not offered for tests. */
export function RespondLink({ h }: { h: Hit }) {
  const { t } = useTranslation('honeypot')
  if (h.is_test) return null
  return <Link to="/response?tab=rules" className="link text-meta" aria-label={t('hits.respondLabel', { src: h.src_name ?? h.src_ip, time: fmtDateTime(h.ts) })}>{t('hits.respond')}</Link>
}

/** The title of a hit in one sentence: "PC-HR-01 touched the SMB trap", or the test's. */
export function useHitTitle() {
  const { t } = useTranslation('honeypot')
  return (h: Hit) => {
    const service = hitName(t, h)
    return h.is_test ? t('hit.titleTest', { service, time: fmtDateTime(h.ts) }) : t(`hit.title_${h.kind}`, { service, time: fmtDateTime(h.ts), src: h.src_name ?? h.src_ip })
  }
}

/** The facts of a hit, as label and value pairs. */
export function useHitFacts() {
  const { t } = useTranslation('honeypot')
  return (h: HitDetail): { label: string; value: ReactNode }[] => {
    const service = hitName(t, h)
    return [
      { label: t('hit.service'), value: h.port ? `${service}, ${t('hit.port', { port: h.port })}` : service },
      { label: t('hit.trap'), value: h.kind === 'service' ? `${h.trap_hostname} (${h.trap_ip})` : `${h.trap_hostname}: ${h.trap_ip}` },
      { label: t('hit.srcIp'), value: <span className="font-mono tabular-nums">{h.src_ip}</span> },
      { label: t('hit.srcDevice'), value: h.asset && h.src_name
        ? <span className="flex flex-wrap items-center gap-2"><Link className="link" to={`/devices/${h.asset.id}`}>{h.src_name}</Link><span className="text-meta text-muted">{kindLabel(h.asset.kind)}</span><NotAddedChip asset={h.asset} /></span>
        : <span className="text-muted">{h.is_test ? t('hits.deviceBox') : t('hit.noDevice')}</span> },
    ]
  }
}

/** The log events of the hour around the hit, the hit's own lines marked. */
export function HitEvents({ h }: { h: HitDetail }) {
  const { t } = useTranslation('honeypot')
  const columns: ColumnDef<HitEvent>[] = [
    { id: 'ts', header: t('hit.col.time'), accessorFn: (r) => r.ts, cell: ({ row }) => <span className="whitespace-nowrap font-mono text-caption tabular-nums text-faint">{fmtTime(row.original.ts, true)}</span> },
    { id: 'source', header: t('hit.col.source'), accessorFn: (r) => t(`eventSource.${r.source}`), cell: ({ row }) => <span className="text-meta text-muted">{t(`eventSource.${row.original.source}`)}</span> },
    { id: 'text', header: t('hit.col.text'), enableSorting: false, cell: ({ row }) => <span className="text-meta [overflow-wrap:anywhere]">{row.original.text}{row.original.mark ? <Tag tone="warn" className="ml-2">{t('hit.markTrap')}</Tag> : null}</span> },
  ]
  return <DataTable urlKey="honeypot-hit-events" caption={t('hit.eventsCaption')} data={h.events} columns={columns} pageSize={20} fillColumn="text" rowTone={(r) => (r.mark ? 'warn' : undefined)} initialSort={[{ id: 'ts', desc: false }]} />
}

/** What to do next: three steps, the source named. */
export function HitNext({ h }: { h: HitDetail }) {
  const { t } = useTranslation('honeypot')
  return (
    <ol className="grid list-decimal gap-1.5 pl-5 text-sm">
      <li>{t('hit.next1', { src: h.src_name ?? h.src_ip })}</li>
      <li>{t('hit.next2')}</li>
      <li>{t('hit.next3')}</li>
    </ol>
  )
}

/** The hit beside the list (`?hit=<id>`). */
export function HitDrawer() {
  const { t } = useTranslation('honeypot')
  const [params, setParams] = useSearchParams()
  const id = params.get('hit') ?? ''
  const q = useHit(id)
  const title = useHitTitle()
  const facts = useHitFacts()
  const respond = !notOffered('response')
  const h = q.data
  const close = () => { const p = new URLSearchParams(params); p.delete('hit'); setParams(p, { replace: true, preventScrollReset: true }) }
  const full = `/honeypot/hits/${encodeURIComponent(id)}`
  return (
    <Drawer open={!!id} onOpenChange={(o) => { if (!o) close() }} label={h ? title(h) : t('hit.drawerTitle')}
      title={h ? hitName(t, h) : t('hit.drawerTitle')}
      headerActions={id ? <Link to={full} className="grid size-8 shrink-0 place-items-center rounded-md text-faint hover:bg-sunken hover:text-ink" aria-label={t('hit.full')} title={t('hit.full')}><Maximize2 aria-hidden className="size-3.5" /></Link> : null}
      meta={h ? <>{h.kind !== 'service' ? <Tag tone={h.kind === 'scan' ? 'danger' : 'warn'}>{t(`hits.kind.${h.kind}`)}</Tag> : null}{h.is_test ? <Tag>{t('hits.test')}</Tag> : null}<span className="text-meta text-muted">{h.src_name ?? h.src_ip}</span></> : null}
      footer={id ? <>{h && respond ? <RespondLink h={h} /> : null}<Button asChild><Link to={full}>{t('hit.full')}</Link></Button></> : null}>
      {!id ? null : q.error ? <div className="p-5"><ErrorState error={q.error} onRetry={() => void q.refetch()} /></div> : !h ? <div className="p-5"><SkeletonRows rows={6} /></div> : (
        <>
          <div className="px-5 pt-4.5"><p className="text-base font-semibold text-ink [overflow-wrap:anywhere]">{title(h)}</p></div>
          <DrawerSection title={t('hit.facts')}><DrawerFacts items={facts(h)} /></DrawerSection>
          {h.is_test ? null : <DrawerSection title={t('hit.next')}><HitNext h={h} /></DrawerSection>}
          <DrawerSection title={t('hit.session')}><CodeBlock code={h.excerpt} label={t('hit.sessionLabel')} /></DrawerSection>
          <DrawerSection title={t('hit.events', { minutes: h.window_minutes })}><HitEvents h={h} /></DrawerSection>
        </>
      )}
    </Drawer>
  )
}
