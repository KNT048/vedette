import { Link, useSearchParams } from 'react-router'
import { useTranslation } from 'react-i18next'
import { Notice, PageHeader, Section } from '@/components/common/PageHeader'
import { DependencyLink } from '@/components/common/DependencyLink'
import { PageTabs } from '@/components/common/PageFrame'
import { EmptyState, QueryState, RequireModule } from '@/components/common/States'
import { Tag } from '@/components/common/Tag'
import { DataTable, type ColumnDef } from '@/components/common/DataTable'
import { useKeepListParams } from '@/components/common/listParams'
import { fmtAgo, fmtDateTime } from '@/lib/format'
import { useCan } from '@/lib/session'
import { useModules } from '@/lib/modules'
import { useHits, useOverview } from './api'
import { hitName } from './hitName'
import { HitDrawer } from './hitParts'
import TrapsTab from './TrapIps'
import TokensSection from './Tokens'
import type { Hit } from './types'

export default function HoneypotPage() {
  const { t } = useTranslation('honeypot')
  // On a container-only install the module cannot run. Checked before RequireModule, whose "turn it on" would lead to a locked switch;
  // one turned on before shows why and how to turn it off, and no control that would do nothing.
  const hp = useModules().data?.modules.find((m) => m.id === 'honeypot')
  if (hp?.available === false) return (
    <>
      <PageHeader title={t('common:shell.honeypot')} stories={['S-HP-1', 'S-CORE-9']} />
      <EmptyState title={t('notHere.title')} info={t('notHere.bodyInfo')}>
        {t('notHere.body')}
        {hp.enabled ? <DependencyLink className="mt-2" reason={t('notHere.modulesWhy')} to="/settings/modules#module-honeypot" label={t('notHere.modules')} /> : null}
      </EmptyState>
    </>
  )
  return <RequireModule module="honeypot" page><HoneypotBody /></RequireModule>
}

// Mounted only once GET /modules says the module is on (RequireModule): its reads never go to a route that is not there (404s on container-only).
// Three tabs: Traps (the Trap IPs, their services and tests; old ?tab=overview|trap-ips|services land here), Bait tokens, Hits.
function HoneypotBody() {
  const { t } = useTranslation('honeypot')
  const overview = useOverview()
  const hits = useHits()
  const keep = useKeepListParams()
  const o = overview.data
  const status = !o ? null
    : o.trap_ips.enabled === 0 ? t('title.noTraps')
    : o.problem ? t('title.failed')
    : o.trap_ips.listening === 0 && o.traps.some((x) => x.state === 'starting') ? t('title.starting')
    : o.summary.week > 0 ? t('title.week', { count: o.summary.week, when: fmtAgo(o.summary.last_hit_at), src: o.summary.last_src ?? '' })
    : t('title.quiet')
  const summary = o && o.trap_ips.total > 0 ? (
    <span className="flex flex-wrap items-center gap-x-1.5">
      <span>{t('summary.listening', { count: o.trap_ips.enabled, listening: o.trap_ips.listening })}</span>·
      {o.summary.today > 0 ? <><Link to={keep('?tab=hits')} className="link">{t('summary.today', { count: o.summary.today })}</Link>·</> : null}
      <span>{status}</span>
    </span>
  ) : status
  return (
    <>
      <PageHeader title={t('common:shell.honeypot')} stories={['S-HP-1', 'S-HP-2']} info={<><p>{t('metaInfo')}</p>{o ? <p>{t('updated', { time: fmtDateTime(o.updated_at) })}</p> : null}</>}
        summary={summary} />
      <QueryState query={overview}>
        {(data) => {
          const lan = data.lan ?? t('lanUnknown')
          return (
            <>
              {data.problem ? (
                <Notice tone="danger" role="alert" title={t('problem.title')}>{t('problem.body', { reason: data.problem.replace(/[.\s]+$/, '') })}</Notice>
              ) : null}
              <PageTabs label={t('tabs.label')} tabs={[
                { id: 'traps', label: t('tabs.traps'), panel: <div className="pt-2"><TrapsTab hits={hits.data?.items ?? []} lan={lan} lanKnown={!!data.lan} /></div>, badge: data.trap_ips.failing ? { count: data.trap_ips.failing, label: t('tabs.attention') } : undefined },
                { id: 'tokens', label: t('tabs.tokens'), panel: <div className="pt-2"><TokensSection /></div> },
                { id: 'hits', label: t('tabs.hits'), panel: (
                  <div className="pt-2">
                    <Section id="hits" label={t('hits.title')} description={t('hits.description')} info={t('hits.descriptionInfo')}>
                      <QueryState query={hits}>{(h) => <HitsTable items={h.items} anyTrapOn={data.trap_ips.enabled > 0} />}</QueryState>
                    </Section>
                  </div>
                ) },
              ]} />
            </>
          )
        }}
      </QueryState>
      <HitDrawer />
    </>
  )
}

export function HitsTable({ items, anyTrapOn = true }: { items: Hit[]; anyTrapOn?: boolean }) {
  const { t } = useTranslation('honeypot')
  const admin = useCan('admin')
  const keep = useKeepListParams()
  const [params, setParams] = useSearchParams()
  const href = (h: Hit) => { const p = new URLSearchParams(params); p.set('hit', h.id); return `?${p}` }
  const openHit = (h: Hit) => { const p = new URLSearchParams(params); p.set('hit', h.id); setParams(p, { preventScrollReset: true }) }
  const kindTag = (h: Hit) => <>{h.kind === 'scan' ? <Tag tone="danger">{t('hits.kind.scan')}</Tag> : h.kind === 'token' ? <Tag tone="warn">{t('hits.kind.token')}</Tag> : null}{h.is_test ? <Tag>{t('hits.test')}</Tag> : null}</>
  const columns: ColumnDef<Hit>[] = [
    { id: 'service', header: t('hits.col.service'), accessorFn: (r) => `${hitName(t, r)} ${r.excerpt}`, cell: ({ row: { original: h } }) => (
      <span className="flex min-w-0 items-center gap-2">
        <Link to={href(h)} preventScrollReset onClick={(e) => e.stopPropagation()} className="shrink-0 font-medium text-ink no-underline underline-offset-4 hover:underline">{hitName(t, h)}</Link>
        {h.port ? <span className="text-caption text-faint tabular-nums">{h.port}</span> : null}
        {kindTag(h)}
        <span className="min-w-0 truncate text-caption text-faint" title={h.excerpt}>{h.excerpt}</span>
      </span>
    ) },
    // Which Trap IP was hit (a scan: the ones it touched; a token: the token).
    { id: 'trap', header: t('hits.col.trapIp'), accessorFn: (r) => `${r.trap_hostname} ${r.trap_ip}`, cell: ({ row: { original: h } }) => (
      <span className="block max-w-56 truncate text-meta" title={`${h.trap_hostname} ${h.trap_ip}`}>{h.trap_hostname || h.trap_ip}{h.kind === 'service' && h.trap_hostname ? <span className="text-faint tabular-nums"> {h.trap_ip}</span> : null}</span>
    ) },
    { id: 'src', header: t('hits.col.from'), accessorFn: (r) => `${r.src_name ?? ''} ${r.src_ip}`, cell: ({ row: { original: h } }) => (
      <span className="block whitespace-nowrap text-meta">
        {h.src_asset_id && h.src_name ? <Link className="link" to={`/devices/${h.src_asset_id}`} onClick={(e) => e.stopPropagation()}>{h.src_name}</Link> : <span className="text-muted">{h.is_test ? t('hits.deviceBox') : t('hits.deviceUnknown')}</span>}
        {h.src_name !== h.src_ip ? <span className="text-faint tabular-nums"> {h.src_ip}</span> : null}
      </span>
    ) },
    { id: 'ts', header: t('hits.col.time'), accessorFn: (r) => r.ts, cell: ({ row }) => <span className="whitespace-nowrap text-meta text-muted" title={fmtDateTime(row.original.ts)}>{fmtAgo(row.original.ts)}</span> },
  ]
  // UI.md §6: no hit at all yet is "nothing yet" (the drawing, and the way to the step it waits for) under the list's search
  const empty = (
    <EmptyState art="no-alerts" title={t('hits.emptyTitle')} info={anyTrapOn ? t('hits.emptyBodyInfo') : t('hits.emptyBodyOffInfo')}
      action={<Link className="link text-sm font-medium" to={anyTrapOn ? '?tab=traps#services' : admin ? '?tab=traps#trap-ip-add' : keep('?tab=traps')}>{anyTrapOn ? t('hits.emptyActionTest') : t('hits.emptyActionAdd')}</Link>}>
      {anyTrapOn ? t('hits.emptyBody') : t('hits.emptyBodyOff')}
    </EmptyState>
  )
  return (
    <DataTable urlKey="honeypot-hits" caption={t('hits.caption')} data={items} columns={columns} empty={empty} fillColumn="service" onRowClick={openHit}
      summary={t('hits.summary', { count: items.length })}
      rowTone={(h) => (h.kind === 'scan' && !h.is_test ? 'danger' : undefined)}
      mobileRow={(h) => (
        <div className="grid gap-1" onClick={() => openHit(h)}>
          <span className="flex flex-wrap items-center gap-2"><Link to={href(h)} preventScrollReset onClick={(e) => e.stopPropagation()} className="font-medium text-ink no-underline">{hitName(t, h)}</Link>{h.port ? <span className="text-caption text-faint tabular-nums">{h.port}</span> : null}{kindTag(h)}</span>
          <p className="text-meta text-muted">{h.trap_hostname || h.trap_ip} · {h.src_name ?? (h.is_test ? t('hits.deviceBox') : t('hits.deviceUnknown'))} {h.src_ip}</p>
          <p className="text-caption text-faint">{fmtAgo(h.ts)}</p>
        </div>
      )}
      filterPlaceholder={t('hits.filter')} initialSort={[{ id: 'ts', desc: true }]} />
  )
}
