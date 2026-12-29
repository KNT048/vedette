import type { ReactNode } from 'react'
import { Link, Navigate, useParams } from 'react-router'
import { useTranslation } from 'react-i18next'
import { ExternalLink } from 'lucide-react'
import { PageHeader, Section, Notice } from '@/components/common/PageHeader'
import { Breadcrumbs } from '@/components/common/Breadcrumbs'
import { Card } from '@/components/common/Card'
import { PageTabs, type PageTab } from '@/components/common/PageFrame'
import { DrawerFacts } from '@/components/common/Drawer'
import { EmptyState, Loading, QueryState, RequireModule } from '@/components/common/States'
import { SourceBadge, type SourceId } from '@/components/common/SourceBadge'
import { InfoTip } from '@/components/common/InfoTip'
import { CodeBlock } from '@/components/common/CodeBlock'
import { Slot } from '@/components/common/Slot'
import { Tag } from '@/components/common/Tag'
import { MitigationLine, ReopenedLine, SeverityChip, StatusBadge, UrgencyMarker, VerificationLine } from '@/components/common/status'
import { fmtDate, fmtDateTime, fmtPercent } from '@/lib/format'
import { useModuleEnabled } from '@/lib/modules'
import { useAtMost } from '@/lib/useAtMost'
import { cn } from '@/lib/utils'
import { OPEN_FINDING_STATUSES, type OpenFindingStatus } from '@/lib/statusCodes'
import { useCve } from '@/features/feeds/api'
import { briefSentence } from '@/features/feeds/brief'
import { AffectedAll, BriefFacts, BriefSources } from '@/features/feeds/BriefParts'
import type { CveBrief } from '@/features/feeds/types'
import { FindingStatus, legacySeverity } from './legacyStatus'
import { isPublicFinding, useFinding, useView } from './api'
import { useFindingAgentGone } from './agentNow'
import { AskMyAi } from './AskMyAi'
import { basisLabel, deviceName, hasIp, isOpen, unverified } from './basis'
import { canConfirm, canUndo, ConfirmWays } from './Confirm'
import { AiDecision, DecideAction, UndoConfirm } from './Decide'
import { useDeviceSoftware } from './rematch'
import { useWalls } from './firewall'
import { PackView } from './Recommendation'
import { FixGuide, FixLineOf } from './WhatToDo'
import { GeneralChecks } from './Hardening'
import { HeldNotice } from './HeldNotice'
import { OtherHardwareNotice } from './OtherHardware'
import { FindingUpdate } from './Updated'
import { isCommunity } from './research'
import { overdue } from './accept'
import { DeviceFacts, EvidenceFacts, HistoryList, ReasonsTimeline, References, WhyFacts } from './sections'
import type { DeviceRef, FindingDetail, Handled, PossibleCheck, View } from './types'
import { ReadByAiTag } from './parts'

/** The distribution's own security data, by the name a finding gives the device's distribution. */
const DISTRO_SOURCE: Record<string, SourceId> = {
  Ubuntu: 'ubuntu-security',
  Debian: 'debian-tracker',
  'Alpine Linux': 'alpine-secdb',
  'Red Hat Enterprise Linux': 'redhat-data',
  'Rocky Linux': 'redhat-data',
  AlmaLinux: 'redhat-data',
}

/** What decided the finding: a scan, the distribution's own security data when it compared the device's package release (Ubuntu's,
 *  Debian's tracker, Alpine's database, Red Hat's and AlmaLinux's data), else the exploited list the CVE is on, else NVD's data. */
function evidenceSource(f: FindingDetail): SourceId {
  if (f.basis === 'scan') return 'scan'
  const distro = f.fixed_in?.kind === 'distro' && f.fixed_in.distro_fixed ? DISTRO_SOURCE[f.fixed_in.distro ?? ''] : undefined
  if (distro) return distro
  return f.kev?.source === 'vulncheck-kev' ? 'vulncheck-kev' : f.kev ? 'kev' : 'catalogue'
}

/** The source of a finding a reading of the vendor's statement opened: the page it read (its host, linked), never NVD's data; a reading
 *  other Vedette boxes shared says so instead of "read by AI". */
function AiReadSource({ check, at }: { check: PossibleCheck; at?: string }) {
  const { t } = useTranslation('findings')
  const page = check.sources.find((p) => p.cited) ?? check.sources[0]
  return (
    <span className="inline-flex flex-wrap items-center gap-x-1.5 text-caption text-muted" data-testid="ai-read-source">
      <span>{t(isCommunity(check) ? (check.reading?.host ? 'evidence.communitySource' : 'evidence.communityRecord')
        : check.reading?.host ? 'evidence.aiReadSource' : 'evidence.aiReadRecord')}</span>
      {check.reading?.host && page ? (
        <a href={page.url} target="_blank" rel="noopener noreferrer" className="inline-flex items-center gap-1 text-accent underline-offset-4 [overflow-wrap:anywhere] hover:underline">
          {check.reading.host}<ExternalLink className="size-3" aria-hidden />
        </a>
      ) : null}
      {at ? <span>{fmtDateTime(at)}</span> : null}
    </span>
  )
}

function Evidence({ f, aiCheck, view }: { f: FindingDetail; aiCheck?: PossibleCheck | null; view: View | undefined }) {
  const { t } = useTranslation('findings')
  const ev = f.evidence
  return (
    <Section id="evidence" title={t('evidence.title')} description={t('evidence.description')} stories={['S-SCAN-3']}>
      <Card className="grid gap-4">
        {/* "How to confirm it" below ends with Confirm affected: the "To confirm it" fact does not say it again */}
        <EvidenceFacts view={view} detail={f} waysFollow={canConfirm(f) && !!f.asset} />
        {view?.ai_check || view?.identity || canUndo(f) ? (
          <div className="flex flex-wrap items-center gap-3">
            <AiDecision f={f} view={view} />
            <UndoConfirm f={f} />
          </div>
        ) : null}
        {canConfirm(f) && f.asset ? (
          <ConfirmWays assetId={f.asset.id} deviceStated={f.known_version?.source === 'snmp' || f.known_version?.source === 'agent'} checkable={!!f.kev?.has_template && hasIp(f.asset)} />
        ) : null}
        {ev ? (
          <details className="border-t border-rule pt-3">
            <summary className="w-fit cursor-pointer text-sm text-accent">{t('evidence.more')}</summary>
            <div className="mt-3 grid gap-3">
              <DrawerFacts items={[
                { label: t('evidence.basis'), value: t(basisLabel(f)) },
                { label: t('evidence.confidence'), value: <span className="tabular-nums">{fmtPercent(f.confidence, 0)}</span> },
                { label: t('evidence.template'), value: ev.template ?? <span className="text-muted">{f.kev?.has_template ? t('evidence.noTemplateRun') : t('evidence.noTemplate')}</span> },
                { label: t('evidence.source'), value: aiCheck?.reading ? <AiReadSource check={aiCheck} at={ev.checked_at} /> : <SourceBadge source={evidenceSource(f)} confidence={f.confidence} at={ev.checked_at} /> },
              ]} />
              {ev.request ? <CodeBlock code={ev.request} label={t('evidence.request')} /> : null}
              {ev.response ? <CodeBlock code={ev.response} label={t('evidence.response')} /> : null}
            </div>
          </details>
        ) : null}
        <div className="grid gap-2 border-t border-rule pt-3">
          <h3 className="text-sm font-semibold">{t('evidence.recheck')}</h3>
          <ol className="grid list-decimal gap-1 pl-5 text-sm">{f.recheck.steps.map((s) => <li key={s}>{s}</li>)}</ol>
          {f.recheck.code ? <CodeBlock code={f.recheck.code} label={t('evidence.recheckCode')} wrapOnPhone /> : null}
        </div>
      </Card>
    </Section>
  )
}

/**
 * S-MIT-3 without a confirmed pack: Vedette holds no signs specific to the CVE, and says so. The reports of the attacks it does hold
 * (an exploitation source's write-up, a technical description the record lists) are where such signs are published, so they are linked.
 */
function AttackReports({ f }: { f: FindingDetail }) {
  const { t } = useTranslation('findings')
  const feedsOn = useModuleEnabled('feeds') !== false
  const b = useCve(feedsOn ? f.cve : '').data
  if (!b) return null
  const urls = [...new Set([
    ...b.signals.filter((s) => s.kind === 'exploited' && s.qualifies && s.url && !/cisa\.gov|nvd\.nist\.gov/i.test(s.url)).map((s) => s.url!),
    ...b.references.filter((r) => r.group === 'technical-description' || r.group === 'mitigation').map((r) => r.url),
  ])].slice(0, 5)
  return (
    <div className="grid gap-1.5" data-testid="attack-reports">
      <p className="max-w-3xl text-sm">{t(urls.length ? 'compromise.reports' : 'compromise.noReports', { cve: f.cve })}</p>
      {urls.length ? (
        <ul className="grid gap-0.5 text-sm">
          {urls.map((u) => <li key={u}><a href={u} target="_blank" rel="noopener noreferrer" className="break-all link">{u}</a></li>)}
        </ul>
      ) : null}
    </div>
  )
}

function Compromise({ f }: { f: FindingDetail }) {
  const { t } = useTranslation('findings')
  const c = f.compromise
  return (
    <Section id="compromise" title={t('compromise.title')} description={t('compromise.description')} stories={['S-MIT-3']}>
      {c ? (
        <Card className="grid gap-4">
          <p className="max-w-3xl text-sm">{c.summary}</p>
          <ul className="grid gap-4">
            {c.indicators.map((i) => (
              <li key={i.title} className="grid gap-2">
                <p className="text-sm font-medium">{i.title}</p>
                <p className="max-w-3xl text-meta text-muted">{i.detail}</p>
                {i.commands?.map((cmd) => <CodeBlock key={cmd.label} code={cmd.code} label={cmd.label} wrapOnPhone />)}
              </li>
            ))}
          </ul>
          <div className="grid gap-1.5 border-t border-rule pt-3">
            <h3 className="text-sm font-semibold">{t('compromise.ifFound')}</h3>
            <ol className="grid list-decimal gap-1 pl-5 text-sm">{c.if_found.map((s) => <li key={s}>{s}</li>)}</ol>
          </div>
        </Card>
      ) : f.hardening?.checks ? (
        <Card className="grid gap-4"><AttackReports f={f} /><GeneralChecks finding={f} /></Card>
      ) : (
        <EmptyState title={t('compromise.none')} info={t('compromise.noneInfo')} />
      )}
    </Section>
  )
}

/** S-MIT-1: a closed finding says why it was closed (GitHub's dismissed-alert banner, Snyk's ignore reason): who or what closed it,
 *  when and the reason. Its way back, Reopen, is the page's primary action. */
function ClosedNotice({ f, handled }: { f: FindingDetail; handled: Handled | null | undefined }) {
  const { t } = useTranslation('findings')
  const system = f.resolved_by === 'system'
  const who = system ? t('closed.vedette') : f.resolved_by
  const when = f.resolved_at ? fmtDate(f.resolved_at) : ''
  const key = f.status === 'risk_accepted' ? 'risk_accepted' : system && f.status === 'not_relevant' ? 'systemNotRelevant' : f.status
  // a mitigation is not a close: the flaw is still there, and what Vedette checks on it (a scan that still reached it, the review day) is
  // said here, in warning when it needs a look
  const mitigation = f.status === 'mitigated' && handled?.resolution === 'mitigated' ? handled : null
  const look = !!mitigation && (!!mitigation.mitigation_seen || mitigation.review_due)
  return (
    <Notice tone={look ? 'warn' : f.status === 'risk_accepted' || f.status === 'mitigated' ? 'accent' : 'off'} role="status" data-testid="closed-notice"
      title={t(`closed.${key}`, { date: fmtDate(f.accepted_until), who: who ? t('closed.by', { who }) : '', when: when ? t('closed.on', { when }) : '' })}>
      {f.resolution_note ? <p className="[overflow-wrap:anywhere]">{f.resolution_note}</p> : null}
      {mitigation ? <MitigationLine handled={mitigation} className="mt-1" /> : null}
    </Notice>
  )
}

const isOpenStatus = (s: string): s is OpenFindingStatus => (OPEN_FINDING_STATUSES as readonly string[]).includes(s)

/** The page of one finding (S-MIT-1), in tabs so the first screen stays short: Summary (what to do, why it matters, whether the device
 *  is affected: a few lines each, every one linking to its full tab), Fix (the steps), Evidence (how Vedette matched it, how to check
 *  it yourself, the CVE record's details), Compromise (Have I been hit?), Ask AI, and History (what happened to the finding and who was
 *  told). Beside the tabs: the device and the references. The header holds the status, the severity and the two actions: "I updated it"
 *  (the one way to say "check again", chosen by how Vedette reads the software) and Decide (Reopen once closed). */
function Detail({ f, view: v, crumbs }: { f: FindingDetail; view: View | undefined; crumbs: { label: string; to: string }[] }) {
  const { t } = useTranslation('findings')
  const walls = useWalls(f)
  const feedsOn = useModuleEnabled('feeds') !== false
  const cve = useCve(feedsOn ? f.cve : '')
  const brief = cve.data
  const name = deviceName(f.asset, t('removedDevice'))
  // the agent's build is a detection; once no agent reports the device it is the last list one sent
  const agentHeadline = (f.status === 'suspected' || f.status === 'confirmed') && f.basis === 'version' && !!f.evidence?.agent
  const agentGone = useFindingAgentGone(f)
  const open = isOpen(f.status)
  const device: DeviceRef | null = v?.device ?? (f.asset ? { id: f.asset.id, name, ip: hasIp(f.asset) ? f.asset.ip : null, kind: f.asset.kind, added: f.asset.approved, ignored: f.asset.ignored, public: null } : null)
  const todo = f.pack ? <RequireModule module="mitigation"><PackView finding={f} fix={<FixLineOf f={f} />} /></RequireModule> : <FixGuide f={f} walls={walls} />
  const known = f.known_version?.software || v?.software?.name || v?.fix.product || null
  const tabs: PageTab[] = [
    { id: 'summary', label: t('detail.summary'), panel: <Summary f={f} view={v} brief={brief} briefing={cve.isLoading} known={known} open={open} /> },
    { id: 'fix', label: t('detail.fix'), panel: <Section id="mitigation" title={t('rec.title')} info={t('rec.descriptionInfo')} stories={['S-MIT-1']}><Card>{todo}</Card></Section> },
    { id: 'evidence', label: t('detail.evidence'), panel: (
      <div className="grid gap-8">
        <Evidence f={f} aiCheck={v?.ai_check} view={v} />
        {brief ? (
          <Section id="record" title={t('detail.record', { cve: f.cve })}>
            <Card className="grid gap-4">
              {brief.cwe[0] ? <p className="text-meta text-muted">{brief.cwe[0].name ? `${brief.cwe[0].id}: ${brief.cwe[0].name}` : brief.cwe[0].id}</p> : null}
              <AffectedAll b={brief} />
              <BriefFacts b={brief} />
              <BriefSources b={brief} />
            </Card>
          </Section>
        ) : null}
      </div>
    ) },
    { id: 'compromise', label: t('detail.compromise'), panel: <Compromise f={f} /> },
    { id: 'ai', label: t('detail.ai'), panel: <Section id="ask-ai" title={t('askAi.title')} description={t('askAi.description')} stories={['S-AI-2']}><AskMyAi f={f} /></Section> },
    { id: 'activity', label: t('detail.activity'), panel: (
      <div className="grid gap-6">
        <Card title={t('history.title')} level={2}><HistoryList f={f} /></Card>
        <Slot name="finding.panels" props={{ findingId: f.id }} />
      </div>
    ) },
  ]
  return (
    <>
      <FindingUpdate f={f}>{(update) => (
      <PageHeader
          breadcrumbs={crumbs}
          lead={
            <>
              {v ? (isOpenStatus(v.status) ? <UrgencyMarker status={v.status} /> : <StatusBadge code={v.status} until={f.accepted_until} />) : <FindingStatus f={f} />}
              <SeverityChip severity={v ? v.severity : legacySeverity(f)} detail />
              {f.kev?.ransomware ? <Tag tone="danger">{t('meta.ransomware')}</Tag> : null}
              {unverified(f) ? <span className="inline-flex items-center gap-1">{t('risk.unverifiedLine')}<InfoTip topic={t('risk.unverifiedLine')}>{t('risk.unverifiedLineInfo')}</InfoTip></span> : null}
            </>
          }
          title={<span className="[overflow-wrap:anywhere]">{t(`headline.${agentHeadline ? (agentGone ? 'agentLast' : 'agent') : f.status === 'confirmed' ? `confirmed_${f.urgency}` : f.status === 'suspected' && f.urgency === 1 ? 'suspected_1' : f.status === 'suspected' && !canConfirm(f) ? 'suspected_update' : f.status}`, { device: name, cve: f.cve, date: fmtDate(f.accepted_until) })}</span>}
          summary={v?.reopened || update.note || update.line ? (
            <div className="grid max-w-3xl gap-1">
              {v?.reopened ? <ReopenedLine reopened={v.reopened} version={v.software?.version} proOnly={v.fix.channel === 'ubuntu_pro'} /> : null}
              {update.note ? <div data-testid="update-note" className={cn('grid gap-1 text-meta', update.line && 'min-h-5')}>{update.note}</div> : update.line ? <div aria-hidden className="min-h-5" /> : null}
            </div>
          ) : null}
          stories={['S-MIT-1', 'S-MIT-3', 'S-SCAN-3', 'S-AI-2']}
          actions={<>{update.action}<DecideAction f={f} /></>}
        />
      )}</FindingUpdate>
      {open ? null : <ClosedNotice f={f} handled={v?.handled} />}
      {/* the vendor lists the CVE only on other hardware than the device's model: why it stays open, and Not relevant for this one */}
      {open && v?.other_hardware ? <OtherHardwareNotice hw={v.other_hardware} cve={f.cve} findingId={f.id} device={v.device} /> : null}
      {/* held open: no longer seen, nothing proves it gone; after an update, what the device runs now and Confirm patched */}
      {open && v?.held && !v.other_hardware ? <HeldNotice held={v.held} cve={f.cve} findingId={f.id} device={v.device} /> : null}
      <div className="grid gap-8 xl:grid-cols-[minmax(0,1fr)_320px]">
        <div className="min-w-0"><PageTabs label={t('detail.tabs')} tabs={tabs} /></div>
        <aside aria-label={t('aside.label')} className="grid content-start gap-4">
          <Card title={t('affected.title')} level={2}>
            {device ? <DeviceFacts device={device} view={v} /> : <p className="text-sm text-muted">{t('aside.noDevice')}</p>}
          </Card>
          <Card title={t('refs.title')} level={2}><References cve={f.cve} view={v} detail={f} /></Card>
        </aside>
      </div>
    </>
  )
}

/** One row of the Summary: its question on the left, a few lines on the right, and the link to the tab that holds the rest. */
function SummaryRow({ title, more, children }: { title: string; more?: { tab: string; label: string }; children: ReactNode }) {
  return (
    <section className="grid gap-2 border-t border-rule pt-4 first:border-t-0 first:pt-0 md:grid-cols-[180px_minmax(0,1fr)] md:gap-6">
      <h2 className="text-sm font-semibold text-ink">{title}</h2>
      <div className="grid min-w-0 gap-2">
        {children}
        {more ? <Link to={{ search: `?tab=${more.tab}` }} replace className="w-fit text-sm link">{more.label} →</Link> : null}
      </div>
    </section>
  )
}

/** The first tab: only what a person needs to act. What to do (the one fix line and the deadline), why it matters (the CVE in one
 *  sentence, the signals and how it is reached), whether the device is affected (how sure Vedette is and what it saw). The full steps,
 *  the evidence and the CVE record are a click away, in their tabs. */
function Summary({ f, view, brief, briefing, known, open }: { f: FindingDetail; view: View | undefined; brief: CveBrief | undefined; briefing: boolean; known: string | null; open: boolean }) {
  const { t } = useTranslation('findings')
  const { t: tf } = useTranslation('feeds')
  const due = f.kev?.due_date
  return (
    <div data-testid="finding-summary"><Card className="grid gap-4">
      {open ? (
        <SummaryRow title={t('detail.doNow')} more={{ tab: 'fix', label: t('detail.allSteps') }}>
          <FixLineOf f={f} />
          {due ? <p className="text-sm font-medium">{t(overdue(due) ? 'rec.dueDatePassed' : 'rec.dueDate', { date: fmtDate(due) })}</p> : null}
        </SummaryRow>
      ) : null}
      <SummaryRow title={t('detail.why')}>
        {brief ? <p className="max-w-[72ch] text-sm leading-relaxed" data-testid="brief-sentence">{briefSentence(tf, brief, known)}</p>
          : briefing ? <div aria-hidden className="grid h-11 max-w-[72ch] content-center gap-2.5"><span className="skeleton h-2.5 rounded-xs" /><span className="skeleton h-2.5 w-3/5 rounded-xs" /></div> : null}
        {view ? <ReasonsTimeline urgency={view.urgency} /> : null}
        <WhyFacts view={view} detail={f} epss={brief?.epss?.score} />
      </SummaryRow>
      <SummaryRow title={t('detail.affected')} more={{ tab: 'evidence', label: t('detail.howKnown') }}>
        {view ? <span className="flex flex-wrap items-center gap-2"><VerificationLine {...view.verification} />{view.verification.read_by_ai ? <ReadByAiTag /> : null}</span> : null}
        {f.evidence?.summary ? <p className="max-w-[72ch] text-sm [overflow-wrap:anywhere]">{f.evidence.summary}</p> : null}
      </SummaryRow>
    </Card></div>
  )
}

export default function FindingPage() {
  const { t } = useTranslation('findings')
  const { id = '' } = useParams()
  const q = useFinding(id)
  // Its view (the urgency, the severity, what holds it open) is read at the same time, and the page waits a moment for it: it fills
  // lines all over the page, so drawn after the finding it would move everything. A late view, or none, does not hold the page.
  const view = useView(id, !isPublicFinding(id))
  // answered once, with the view or with an error (isFetched): a later read never takes the page away
  const viewed = !useAtMost(!!q.data && !view.isFetched)
  // what the page draws next is asked for as soon as the finding names it, not after that moment
  const feedsOn = useModuleEnabled('feeds') !== false
  useCve(q.data && feedsOn ? q.data.cve : '')
  useDeviceSoftware(q.data?.asset?.id)
  // a public target's finding has no page of its own (External exposure keeps it): the Findings drawer shows all of it
  if (isPublicFinding(id)) return <Navigate replace to={`/findings?finding=${encodeURIComponent(id)}`} />
  // docs/UI.md §3: the parent above the title, also while the finding loads or is missing, so the way back is always there.
  const crumbs = [{ label: t('common:shell.findings'), to: '/findings' }]
  return (
    <RequireModule module="findings" page>
      {q.data && viewed ? null : <Breadcrumbs items={crumbs} />}
      <QueryState query={q}>{(f) => (viewed ? <Detail f={f} view={view.data} crumbs={crumbs} /> : <Loading />)}</QueryState>
    </RequireModule>
  )
}
