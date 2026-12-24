// The detail of one finding beside the list (Findings › Open): a CVE row opens it, Esc or the scrim closes it, the list keeps its place.
// A fixed header (the CVE, its severity and urgency, the device), then what to do first, why it matters, the evidence (and what an AI
// decided, with its "Reject"), the device and the references, in the parts the finding's page uses too. Its one primary action
// is Decide (Reopen once closed); "Open the full page" leads to everything else (how to check it yourself, firewall configuration,
// Ask AI, Have I been hit?, history). A public target's finding (External exposure keeps it) has no full page: the drawer is all of it,
// with what the scan found and where, the way to its scan results on the target's page, and Decide or Reopen.
import { useRef, useState } from 'react'
import { Link } from 'react-router'
import { useTranslation } from 'react-i18next'
import { toast } from 'sonner'
import { CalendarClock, Check, Copy, ExternalLink, Maximize2 } from 'lucide-react'
import { Drawer, DrawerFacts, DrawerSection } from '@/components/common/Drawer'
import { ErrorState, SkeletonRows } from '@/components/common/States'
import { TextLink } from '@/components/common/TextLink'
import { HandledLine, SeverityChip, StatusBadge, UrgencyMarker } from '@/components/common/status'
import { Button } from '@/components/ui/button'
import { copyText } from '@/components/ui/input'
import { errorText } from '@/lib/errorText'
import { fmtDate } from '@/lib/format'
import { useCan } from '@/lib/session'
import { OPEN_FINDING_STATUSES, type OpenFindingStatus } from '@/lib/statusCodes'
import { useHowFound, whereOf } from '@/features/exposure/exploited'
import { isPublicFinding, useFinding, useReopen, useView } from './api'
import { AiDecision, DecideAction } from './Decide'
import { CheckWithAiButton } from './CheckWithAi'
import { overdue } from './accept'
import { isOpen } from './basis'
import { HandleDialog } from './HandleDialog'
import { HeldNotice } from './HeldNotice'
import { OtherHardwareNotice } from './OtherHardware'
import { deviceIcon, FixLink, isGone, targetPage, useFixTitle, usePublicKind } from './parts'
import { DeviceFacts, EvidenceFacts, ReasonsTimeline, References, WhyFacts } from './sections'
import type { FindingDetail, PublicFacts, View } from './types'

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
      footer={shown ? (isPublicFinding(shown) ? (v ? <PublicFooter v={v} /> : null) : <Footer id={shown} />) : null}>
      {shown ? <Body id={shown} view={view} /> : null}
    </Drawer>
  )
}

function HeaderActions({ id, cve }: { id: string; cve: string }) {
  const { t } = useTranslation('findings')
  const [copied, setCopied] = useState(false)
  const copy = () => { void copyText(cve).then((ok) => { if (ok) setCopied(true); else toast.error(t('common:form.copyFailed')) }) }
  const icon = 'grid size-8 shrink-0 place-items-center rounded-md text-faint hover:bg-sunken hover:text-ink'
  return (
    <>
      <button type="button" className={icon} onClick={copy} aria-label={t('drawer.copy')} title={copied ? t('drawer.copied') : t('drawer.copy')}>
        {copied ? <Check aria-hidden className="size-3.5" /> : <Copy aria-hidden className="size-3.5" />}
      </button>
      {/* a public target's finding has no page of its own: the drawer says all the box knows of it */}
      {isPublicFinding(id) ? null : <Link to={`/findings/${encodeURIComponent(id)}`} className={icon} aria-label={t('drawer.full')} title={t('drawer.full')}><Maximize2 aria-hidden className="size-3.5" /></Link>}
    </>
  )
}

function Meta({ v }: { v: View }) {
  const I = deviceIcon(v.device)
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
  if (view.isError && (detail.isError || isPublicFinding(id))) return <div className="p-5"><ErrorState error={view.error} onRetry={() => { void view.refetch(); void detail.refetch() }} /></div>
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
      {v.public ? <DrawerSection title={t('public.title')}><PublicFindingFacts v={v} pub={v.public} /></DrawerSection> : null}
      <DrawerSection title={t('evidence.title')}>
        {detail.isPending && detail.fetchStatus !== 'idle' ? <SkeletonRows rows={3} /> : <EvidenceFacts view={v} detail={f} />}
        {f ? <div className="mt-3 empty:hidden"><AiDecision f={f} view={v} /></div> : null}
      </DrawerSection>
      {/* a public target is named once, in its own section above */}
      {v.public ? null : <DrawerSection title={t('affected.title')}><DeviceFacts device={v.device} view={v} /></DrawerSection>}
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
        <Button asChild size="sm" className="w-fit"><a href={v.fix.url} target="_blank" rel="noopener noreferrer">{t(v.fix.kind === 'none_yet' || v.fix.kind === 'end_of_life' || v.fix.kind === 'unknown' ? 'fixLine.advisory' : 'fixLine.notes')}<ExternalLink aria-hidden /></a></Button>
      ) : <span className="text-meta"><FixLink fix={v.fix} cve={v.cve} /></span>}
    </div>
  )
}

/** What External exposure found of a public target's finding: where (the address and port the scan reached), how it knows (the version
 *  compared, a check that saw the flaw answer, an OpenVAS result), why it is not counted open when the evidence does not prove it, how it
 *  was closed (a person, or no longer found by a scan), and the way to its scan results on the target's page. */
function PublicFindingFacts({ v, pub }: { v: View; pub: PublicFacts }) {
  const { t } = useTranslation('findings')
  const how = useHowFound()
  const publicKind = usePublicKind()
  const gone = isGone(v.device, v.handled)
  return (
    <div className="grid gap-3" data-testid="public-facts">
      <DrawerFacts items={[
        { label: t('public.target'), value: <><TextLink to={targetPage(pub.target_id)} className="[overflow-wrap:anywhere]">{v.device.name}</TextLink> <span className="text-muted">· {publicKind(v.device)}</span></> },
        { label: t('public.where'), value: <code className="font-mono text-meta [overflow-wrap:anywhere]">{whereOf(pub)}</code> },
        { label: t('public.how'), value: how(pub) },
        ...(v.handled ? [{ label: t('public.closed'), value: <HandledLine handled={v.handled} gone={gone} /> }] : []),
      ]} />
      {!pub.strong ? <p className="text-meta text-muted">{t('public.notProved')}</p> : null}
      <TextLink to={`${targetPage(pub.target_id)}?tab=issues&issue=${encodeURIComponent(pub.issues[0]!)}`} className="w-fit text-meta">
        {t('public.results', { count: pub.issues.length })}
      </TextLink>
    </div>
  )
}

/** Decide (a person closes it, External exposure keeps the handling) while open; Reopen once a person closed it. A finding a later scan
 *  no longer found is not reopened here: the next scan that finds it opens it again. */
function PublicFooter({ v }: { v: View }) {
  const { t } = useTranslation('findings')
  const can = useCan('operator')
  const reopen = useReopen()
  const [open, setOpen] = useState(false)
  const opener = useRef<HTMLButtonElement>(null)
  const need = can ? undefined : t('common:needRole', { role: t('common:role.operator') })
  if (v.handled) {
    if (isGone(v.device, v.handled)) return null
    return (
      <Button variant="primary" disabled={!can} title={need} busy={reopen.isPending} busyLabel={t('status.reopening')}
        onClick={() => reopen.mutate({ id: v.id, note: '' }, { onSuccess: () => toast.success(t('status.reopened')), onError: (e) => toast.error(errorText(e)) })}>{t('status.reopen')}</Button>
    )
  }
  return (
    <>
      <Button ref={opener} variant="primary" disabled={!can} title={need} onClick={() => setOpen(true)}>{t('decide.button')}</Button>
      {open ? (
        <HandleDialog decide title={t('decide.title', { cve: v.cve })} rows={[{ id: v.id, cve: v.cve }]} device={v.device}
          onClose={() => { setOpen(false); opener.current?.focus() }} />
      ) : null}
    </>
  )
}
