// The parts of one intrusion alert, for its drawer beside the list and its own page: what was seen, the CVEs it names with the
// attacked device's findings, and where it is handled (its incident).
import type { ReactNode } from 'react'
import { Link, useSearchParams } from 'react-router'
import { useTranslation } from 'react-i18next'
import { Maximize2 } from 'lucide-react'
import { Drawer, DrawerFacts, DrawerSection } from '@/components/common/Drawer'
import { ErrorState, SkeletonRows } from '@/components/common/States'
import { SeverityChip } from '@/components/common/status'
import { StateDot } from '@/components/common/StateDot'
import { Button } from '@/components/ui/button'
import { fmtDateTime } from '@/lib/format'
import { useAlert } from './api'
import { AlertLine, DeviceLink } from './parts'
import type { Alert } from './types'

const INCIDENT_TONE = { new: 'warn', acknowledged: 'accent', resolved: 'ok' } as const

/** The facts of an alert, as label and value pairs. */
export function alertFacts(t: ReturnType<typeof useTranslation>['t'], a: Alert): { label: string; value: ReactNode }[] {
  return [
    { label: t('alert.attacked'), value: a.dst_device ? <DeviceLink device={a.dst_device} ip={a.dst_ip} /> : <span className="text-muted">{t('alert.notInInventory', { ip: a.dst_ip })}</span> },
    { label: t('alert.source'), value: a.src_device ? <DeviceLink device={a.src_device} ip={a.src_ip} /> : <span>{t('alert.outside', { ip: a.src_ip })}</span> },
    { label: t('alert.flow'), value: <AlertLine a={a} plain /> },
    { label: t('alert.first'), value: fmtDateTime(a.first_seen) },
    { label: t('alert.rule'), value: a.sid === null ? <span className="text-muted">{t('alert.noSid')}</span> : String(a.sid) },
    { label: t('alert.category'), value: a.category || <span className="text-muted">{t('alert.noCategory')}</span> },
    { label: t('alert.priority'), value: String(a.priority) },
    { label: t('alert.seenBy'), value: t(`seenBy.${a.source}`, { defaultValue: t('seenBy.other') }) },
  ]
}

/** The CVEs the alert names, each with the attacked device's finding (and its status) or why there is none. */
export function AlertCves({ a }: { a: Alert }) {
  const { t } = useTranslation('detection')
  if (a.cves.length === 0) return <p className="text-sm text-muted">{t('alert.noCve')}</p>
  return (
    <ul className="grid divide-y divide-rule text-sm">
      {a.cves.map((cve) => {
        const fs = a.findings.filter((f) => f.cve === cve)
        return (
          <li key={cve} className="grid gap-0.5 py-2 first:pt-0 last:pb-0">
            <Link to={`/cve/${cve}`} className="w-fit font-mono text-meta font-medium text-ink no-underline underline-offset-4 hover:underline">{cve}</Link>
            <span className="text-meta text-muted">
              {fs.length
                ? fs.map((f, i) => <span key={f.id}>{i ? ', ' : ''}<Link to={`/findings/${f.id}`} className="link">{t('alert.finding', { device: f.device.name })}</Link>{`: ${t(`common:findingStatus.${f.status}`)}`}</span>)
                : a.dst_device ? t('alert.notAffected', { device: a.dst_device.name }) : t('alert.noDevice')}
            </span>
          </li>
        )
      })}
    </ul>
  )
}

/** Where the alert is handled: its incident (a status in the one incident flow) or why there is none. */
export function AlertHandling({ a }: { a: Alert }) {
  const { t } = useTranslation('detection')
  if (!a.incident) return <p className="text-sm text-muted">{t('alert.noIncident')}</p>
  return (
    <p className="flex flex-wrap items-center gap-x-3 gap-y-1 text-sm">
      <StateDot tone={INCIDENT_TONE[a.incident.status]}>{t(`incidentState.${a.incident.status}`)}</StateDot>
      <span className="text-muted">{t('alert.incidentIs')}</span>
      <Link to={`/incidents?incident=${encodeURIComponent(a.incident.id)}`} className="link">{t('alert.openIncident')}</Link>
    </p>
  )
}

/** The alert beside the list (`?alert=<id>`). */
export function AlertDrawer() {
  const { t } = useTranslation('detection')
  const [params, setParams] = useSearchParams()
  const id = params.get('alert') ?? ''
  const q = useAlert(id)
  const a = q.data
  const close = () => { const p = new URLSearchParams(params); p.delete('alert'); setParams(p, { replace: true, preventScrollReset: true }) }
  const full = `/detection/alerts/${encodeURIComponent(id)}`
  return (
    <Drawer open={!!id} onOpenChange={(o) => { if (!o) close() }} label={a?.signature ?? t('alerts.title')}
      title={t('alert.drawerTitle')}
      headerActions={id ? <Link to={full} className="grid size-8 shrink-0 place-items-center rounded-md text-faint hover:bg-sunken hover:text-ink" aria-label={t('alert.full')} title={t('alert.full')}><Maximize2 aria-hidden className="size-3.5" /></Link> : null}
      meta={a ? <><SeverityChip severity={a.severity} /><span className="text-meta text-muted tabular-nums">{t('alert.meta', { count: a.count, time: fmtDateTime(a.last_seen) })}</span></> : null}
      footer={id ? <Button asChild><Link to={full}>{t('alert.full')}</Link></Button> : null}>
      {!id ? null : q.error ? <div className="p-5"><ErrorState error={q.error} onRetry={() => void q.refetch()} /></div> : !a ? <div className="p-5"><SkeletonRows rows={6} /></div> : (
        <>
          <div className="px-5 pt-4.5"><p className="text-base font-semibold text-ink [overflow-wrap:anywhere]">{a.signature}</p></div>
          <DrawerSection title={t('alert.handling')}><AlertHandling a={a} /></DrawerSection>
          <DrawerSection title={t('alert.cves')}><AlertCves a={a} /></DrawerSection>
          <DrawerSection title={t('alert.facts')}><DrawerFacts items={alertFacts(t, a)} /></DrawerSection>
        </>
      )}
    </Drawer>
  )
}
