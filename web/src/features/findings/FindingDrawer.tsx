// The detail of one finding beside the list (Findings › Open): a CVE row opens it, Esc or the scrim closes it, the list keeps its place.
// A fixed header (the CVE, its severity and urgency, the device), then what to do first, why it matters, the evidence (and what an AI
// decided, with its "Reject"), the device and the references, in the parts the finding's page uses too. Its one primary action
// is Decide (Reopen once closed); "Open the full page" leads to everything else (how to check it yourself, firewall configuration,
// Ask AI, Have I been hit?, history).
import { useState } from 'react'
import { Link } from 'react-router'
import { useTranslation } from 'react-i18next'
import { CalendarClock, Check, Copy, ExternalLink, Maximize2 } from 'lucide-react'
import { Drawer, DrawerSection } from '@/components/common/Drawer'
import { ErrorState, SkeletonRows } from '@/components/common/States'
import { SeverityChip, StatusBadge, UrgencyMarker } from '@/components/common/status'
import { Button } from '@/components/ui/button'
import { fmtDate } from '@/lib/format'
import { OPEN_FINDING_STATUSES, type OpenFindingStatus } from '@/lib/statusCodes'
import { kindIcon } from '@/features/inventory/kinds'
import { useFinding, useView } from './api'
import { AiDecision, DecideAction } from './Decide'
import { CheckWithAiButton } from './CheckWithAi'
import { overdue } from './accept'
import { isOpen } from './basis'
import { HeldNotice } from './HeldNotice'
import { OtherHardwareNotice } from './OtherHardware'
import { FixLink, useFixTitle } from './parts'
import { DeviceFacts, EvidenceFacts, ReasonsTimeline, References, WhyFacts } from './sections'
import type { FindingDetail, View } from './types'

const isOpenStatus = (s: string): s is OpenFindingStatus => (OPEN_FINDING_STATUSES as readonly string[]).includes(s)

/** `id`: the finding shown, '' for none. The drawer keeps the last one while it slides out. */
export function FindingDrawer({ id, onClose }: { id: string; onClose: () => void }) {
  const { t } = useTranslation('findings')
  const [last, setLast] = useState(id)
  if (id && id !== last) setLast(id)
  const shown = id || last
  const view = useView(shown, !!shown)
  const v = view.data
  const name = v ? `${v.cve} ${t('drawer.on', { device: v.device.name })}` : t('drawer.label')
  return (
    <Drawer open={!!id} onOpenChange={(o) => { if (!o) onClose() }} label={name}
      title={<code className="font-mono font-medium">{v?.cve ?? '…'}</code>}
      headerActions={v ? <HeaderActions id={shown} cve={v.cve} /> : null}
      meta={v ? <Meta v={v} /> : null}
      footer={shown ? <Footer id={shown} /> : null}>
      {shown ? <Body id={shown} view={view} /> : null}
    </Drawer>
  )
}

function HeaderActions({ id, cve }: { id: string; cve: string }) {
  const { t } = useTranslation('findings')
  const [copied, setCopied] = useState(false)
  const copy = () => { void navigator.clipboard?.writeText(cve).then(() => setCopied(true), () => {}) }
  const icon = 'grid size-8 shrink-0 place-items-center rounded-md text-faint hover:bg-sunken hover:text-ink'
  return (
    <>
      <button type="button" className={icon} onClick={copy} aria-label={t('drawer.copy')} title={copied ? t('drawer.copied') : t('drawer.copy')}>
        {copied ? <Check aria-hidden className="size-3.5" /> : <Copy aria-hidden className="size-3.5" />}
      </button>
      <Link to={`/findings/${encodeURIComponent(id)}`} className={icon} aria-label={t('drawer.full')} title={t('drawer.full')}><Maximize2 aria-hidden className="size-3.5" /></Link>
    </>
  )
}

function Meta({ v }: { v: View }) {
  const I = kindIcon(v.device.kind)
  return (
    <>
      <SeverityChip severity={v.severity} />
      {isOpenStatus(v.status) ? <UrgencyMarker status={v.status} /> : <StatusBadge code={v.status} />}
      <span className="inline-flex min-w-0 items-center gap-1.5 text-sm font-medium text-ink"><I aria-hidden className="size-3.5 shrink-0 text-faint" /><span className="truncate">{v.device.name}</span></span>
    </>
  )
}

function Footer({ id }: { id: string }) {
  const { t } = useTranslation('findings')
  const f = useFinding(id).data
  return (
    <>
      {/* the device's CVEs Vedette could not decide: checked from here too, when it has some */}
      {f?.asset ? <span className="mr-auto"><CheckWithAiButton device={f.asset.id} /></span> : null}
      <Button asChild><Link to={`/findings/${encodeURIComponent(id)}`}>{t('drawer.full')}</Link></Button>
      {f ? <DecideAction f={f} /> : null}
    </>
  )
}

function Body({ id, view }: { id: string; view: ReturnType<typeof useView> }) {
  const { t } = useTranslation('findings')
  const detail = useFinding(id)
  const v = view.data
  const f = detail.data
  if (view.isError && detail.isError) return <div className="p-5"><ErrorState error={view.error} onRetry={() => { void view.refetch(); void detail.refetch() }} /></div>
  if (!v) return <div className="p-5"><SkeletonRows rows={6} /></div>
  return (
    <>
      {/* the vendor lists the CVE only on other hardware than the device's model: first, with Not relevant for this one */}
      {v.other_hardware ? <div className="px-5 pt-4.5"><OtherHardwareNotice className="mb-0" hw={v.other_hardware} cve={v.cve} findingId={v.id} device={v.device} /></div> : null}
      {v.held && !v.other_hardware ? <div className="px-5 pt-4.5"><HeldNotice className="mb-0" held={v.held} cve={v.cve} findingId={v.id} device={v.device} /></div> : null}
      <DrawerSection title={t('drawer.fixFirst')}><FixFirst v={v} f={f} /></DrawerSection>
      <DrawerSection title={t('why.title')}>
        <ReasonsTimeline urgency={v.urgency} />
        <WhyFacts view={v} detail={f} />
      </DrawerSection>
      <DrawerSection title={t('evidence.title')}>
        {detail.isPending ? <SkeletonRows rows={3} /> : <EvidenceFacts view={v} detail={f} />}
        {f ? <div className="mt-3 empty:hidden"><AiDecision f={f} view={v} /></div> : null}
      </DrawerSection>
      <DrawerSection title={t('affected.title')}><DeviceFacts device={v.device} view={v} /></DrawerSection>
      <DrawerSection title={t('refs.title')}><References cve={v.cve} view={v} detail={f} /></DrawerSection>
    </>
  )
}

/** The fix in one sentence, the CISA deadline and what CISA asks, and the vendor's page. */
export function FixFirst({ v, f }: { v: View; f: FindingDetail | undefined }) {
  const { t } = useTranslation('findings')
  const title = useFixTitle()(v.fix, v.software)
  const due = v.urgency.reasons.map((r) => r.due).find(Boolean) ?? f?.kev?.due_date ?? null
  const late = !!due && overdue(due)
  const open = f ? isOpen(f.status) : true
  return (
    <div className="grid gap-2.5">
      <p className="text-lg font-semibold text-ink [overflow-wrap:anywhere]" data-testid="fix-first">{title}</p>
      {due && open ? (
        <p className={late ? 'inline-flex items-center gap-2 text-sm text-danger' : 'inline-flex items-center gap-2 text-sm text-muted'}>
          <CalendarClock aria-hidden className="size-3.5 shrink-0" />{t(late ? 'meta.duePassed' : 'meta.due', { date: fmtDate(due) })}
        </p>
      ) : null}
      {f?.kev?.required_action ? <p className="max-w-prose text-meta text-muted">{t('todo.cisaAsks', { source: f.kev.source === 'vulncheck-kev' ? 'VulnCheck KEV' : 'CISA' })} <span lang="en">{f.kev.required_action}</span></p> : null}
      {v.fix.url ? (
        <Button asChild size="sm" className="w-fit"><a href={v.fix.url} target="_blank" rel="noopener noreferrer">{t(v.fix.kind === 'none_yet' || v.fix.kind === 'unknown' ? 'fixLine.advisory' : 'fixLine.notes')}<ExternalLink aria-hidden /></a></Button>
      ) : <span className="text-meta"><FixLink fix={v.fix} cve={v.cve} /></span>}
    </div>
  )
}
