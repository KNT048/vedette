// An incident or a case beside the list (`?incident=<id>`, `?case=<key>`): Esc or the scrim closes it, the list keeps its place.
// An incident: what happened, what to do first, its timeline and what each alert channel did; footer "Open the full page" and the
// one flow (Acknowledge, Resolve, Reopen). A case: its incidents, each opening here, and Acknowledge all / Resolve all.
import { useRef, useState, type MouseEvent, type ReactNode } from 'react'
import { Link, useSearchParams } from 'react-router'
import { useTranslation } from 'react-i18next'
import { ChevronLeft, Maximize2 } from 'lucide-react'
import { Drawer, DrawerSection } from '@/components/common/Drawer'
import { ErrorState, SkeletonRows } from '@/components/common/States'
import { SeverityChip } from '@/components/common/status'
import { Button } from '@/components/ui/button'
import { fmtAgo, fmtDateTime } from '@/lib/format'
import { useCan } from '@/lib/session'
import { notOffered } from '@/lib/v1'
import { useIncident } from './api'
import { BulkDialog, HandleActions, IncidentSections, isGroup, useCaseTitle, useKindLabel, namedDevices, type Case } from './incidentParts'
import { IncidentStatusChip } from './shared'

const InDrawer = ({ title, children }: { title: string; children: ReactNode }) => <DrawerSection title={title}>{children}</DrawerSection>

const ICON = 'grid size-8 shrink-0 place-items-center rounded-md text-faint hover:bg-sunken hover:text-ink'

/** `cases`: the list's cases, so a case link finds its incidents. `setupChannel`: the page's "Set up alert channels" button. */
export function IncidentDrawer({ cases, setupChannel }: { cases: Case[]; setupChannel?: ReactNode }) {
  const { t } = useTranslation('notify')
  const [params, setParams] = useSearchParams()
  const id = params.get('incident') ?? ''
  const caseKey = params.get('case') ?? ''
  const open = !!id || !!caseKey
  // keep what was shown while the drawer slides out
  const [last, setLast] = useState({ id, caseKey })
  if (open && (id !== last.id || caseKey !== last.caseKey)) setLast({ id, caseKey })
  const shownId = open ? id : last.id
  const shownCase = cases.find((c) => c.key === (open ? caseKey : last.caseKey))
  const set = (next: { incident?: string | null; case?: string | null }) => {
    const p = new URLSearchParams(params)
    for (const [k, v] of Object.entries(next)) { if (v) p.set(k, v); else p.delete(k) }
    setParams(p, { replace: true, preventScrollReset: true })
  }
  const close = () => set({ incident: null, case: null })
  return shownId
    ? <OneIncident id={shownId} open={open} onClose={close} back={shownCase ? () => set({ incident: null }) : undefined} backLabel={shownCase ? t('drawer.backToCase') : ''} setupChannel={setupChannel} />
    : <CaseDrawer c={shownCase} open={open} onClose={close} onPick={(x) => set({ incident: x })} />
}

function OneIncident({ id, open, onClose, back, backLabel, setupChannel }: { id: string; open: boolean; onClose: () => void; back?: () => void; backLabel: string; setupChannel?: ReactNode }) {
  const { t } = useTranslation('notify')
  const q = useIncident(id)
  const kind = useKindLabel()
  const admin = useCan('admin')
  const respond = !notOffered('response')
  const a = q.data?.incident
  return (
    <Drawer open={open} onOpenChange={(o) => { if (!o) onClose() }} label={a?.title ?? t('drawer.label')}
      title={a ? kind(a) : t('drawer.label')}
      headerActions={<>
        {back ? <button type="button" className={ICON} onClick={back} aria-label={backLabel} title={backLabel}><ChevronLeft aria-hidden className="size-4" /></button> : null}
        <Link to={`/incidents/${encodeURIComponent(id)}`} className={ICON} aria-label={t('drawer.full')} title={t('drawer.full')}><Maximize2 aria-hidden className="size-3.5" /></Link>
      </>}
      meta={a ? <>
        <SeverityChip severity={a.severity} />
        <IncidentStatusChip status={a.status} />
        {namedDevices(a.devices).named.map((d) => <Link key={d.id} to={`/devices/${d.id}`} className="text-sm font-medium text-ink underline-offset-4 hover:underline">{d.name}</Link>)}
        {namedDevices(a.devices).more ? <Link to={`/incidents/${encodeURIComponent(id)}`} className="link text-sm">{t('devices.andMore', { count: namedDevices(a.devices).more })}</Link> : null}
      </> : null}
      footer={a ? <><Button asChild variant="ghost"><Link to={`/incidents/${encodeURIComponent(id)}`}>{t('drawer.full')}</Link></Button><HandleActions a={a} respond={respond} /></> : null}>
      {q.error ? <div className="p-5"><ErrorState error={q.error} onRetry={() => void q.refetch()} /></div>
        : !q.data ? <div className="p-5"><SkeletonRows rows={6} /></div>
          : (
            <>
              <div className="px-5 pt-4.5"><p className="text-base font-semibold text-ink [overflow-wrap:anywhere]">{q.data.incident.title}</p></div>
              <IncidentSections d={q.data} admin={admin} onSetupChannel={setupChannel} Part={InDrawer} />
            </>
          )}
    </Drawer>
  )
}

function CaseDrawer({ c, open, onClose, onPick }: { c: Case | undefined; open: boolean; onClose: () => void; onPick: (id: string) => void }) {
  const { t } = useTranslation('notify')
  const title = useCaseTitle()
  const kind = useKindLabel()
  const can = useCan('operator')
  const [bulk, setBulk] = useState<'acknowledged' | 'resolved' | null>(null)
  const opener = useRef<HTMLButtonElement | null>(null)
  const openIds = c ? c.items.filter((i) => i.status !== 'resolved').map((i) => i.id) : []
  const newIds = c ? c.items.filter((i) => i.status === 'new').map((i) => i.id) : []
  const ask = (s: 'acknowledged' | 'resolved') => (e: MouseEvent<HTMLButtonElement>) => { opener.current = e.currentTarget; setBulk(s) }
  const need = can ? undefined : t('common:needRole', { role: t('common:role.operator') })
  return (
    <Drawer open={open && !!c} onOpenChange={(o) => { if (!o) onClose() }} label={c ? title(c) : t('drawer.label')}
      title={c?.devices[0]?.name ?? t('drawer.label')}
      meta={c ? <><SeverityChip severity={c.severity} /><IncidentStatusChip status={c.status} /><span className="text-meta text-muted">{kind(c)}</span></> : null}
      footer={c && openIds.length ? <>
        {newIds.length ? <Button disabled={!can} title={need} onClick={ask('acknowledged')}>{t('drawer.acknowledgeAll', { count: newIds.length })}</Button> : null}
        <Button variant="primary" disabled={!can} title={need} onClick={ask('resolved')}>{t('drawer.resolveAll', { count: openIds.length })}</Button>
      </> : null}>
      {c && isGroup(c) ? (
        <>
          <div className="px-5 pt-4.5"><p className="text-base font-semibold text-ink [overflow-wrap:anywhere]">{title(c)}</p>
            <p className="mt-1 text-meta text-muted">{t('drawer.span', { first: fmtDateTime(c.first_seen), last: fmtDateTime(c.last_seen) })}</p></div>
          <DrawerSection title={t('drawer.incidents', { count: c.items.length })}>
            <ul className="-mx-2 grid">
              {c.items.map((i) => (
                <li key={i.id}>
                  <button type="button" onClick={() => onPick(i.id)} className="grid w-full gap-0.5 rounded-md px-2 py-2 text-left hover:bg-sunken">
                    <span className="text-sm font-medium text-ink [overflow-wrap:anywhere]">{i.title}</span>
                    <span className="flex flex-wrap items-center gap-x-3 gap-y-1">
                      <SeverityChip severity={i.severity} />
                      <IncidentStatusChip status={i.status} />
                      <span className="text-meta text-faint tabular-nums">{t('incidents.times', { count: i.count })}</span>
                      <span className="text-meta text-faint" title={fmtDateTime(i.last_seen)}>{fmtAgo(i.last_seen)}</span>
                    </span>
                  </button>
                </li>
              ))}
            </ul>
          </DrawerSection>
        </>
      ) : null}
      <BulkDialog ids={bulk === 'acknowledged' ? newIds : openIds} status={bulk} onOpenChange={(v) => { if (!v) setBulk(null) }} opener={opener} onDone={() => setBulk(null)} />
    </Drawer>
  )
}
