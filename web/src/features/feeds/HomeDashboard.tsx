import { Fragment, useEffect, useState, type ReactNode } from 'react'
import { Link, useNavigate } from 'react-router'
import { useTranslation } from 'react-i18next'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { toast } from 'sonner'
import type { z } from 'zod'
import { ArrowRight, BellRing, RefreshCw, Bot, CircleCheck, Circle, Globe, Hourglass, MessageCircleQuestion, ScanSearch, SearchCheck, ServerCog, ShieldAlert, ShieldCheck, Siren } from 'lucide-react'
import { Card } from '@/components/common/Card'
import { PageHeader, Section } from '@/components/common/PageHeader'
import { ActionItem, ActionList } from '@/components/common/ActionList'
import { DistributionBar, Legend, Meter, Stat, StatGroup, type Part } from '@/components/common/Stat'
import { FixRow, CveRow, ListActions, ListHead, ListSection, ListSkeleton, ListTable } from '@/components/common/ListTable'
import { Sparkline } from '@/components/common/Sparkline'
import { Illustration } from '@/components/common/Illustration'
import { ErrorState } from '@/components/common/States'
import { loadedPart } from '@/components/common/loadedPart'
import { DependencyLink } from '@/components/common/DependencyLink'
import { Tag } from '@/components/common/Tag'
import { TextLink } from '@/components/common/TextLink'
import { UrgencyMarker, severityRank } from '@/components/common/status'
import { Button } from '@/components/ui/button'
import { dayOf as orgDay, fmtDate, fmtDateTime, fmtDayMonth, fmtNumber } from '@/lib/format'
import { api } from '@/lib/api'
import { useModuleEnabled } from '@/lib/modules'
import { useCan, useMe } from '@/lib/session'
import { cn } from '@/lib/utils'
import { usePossibleCounts } from '@/features/findings/api'
import { CauseNote, deviceLink, ExternalTag, RansomwareTag, RestTag, useFixTitle } from '@/features/findings/parts'
import { causeRestOf, useStepWords } from '@/features/findings/rest'
import { NotAddedMark } from '@/features/findings/NotAdded'
import type { CveRow as Row, FirstItem, Overview, Reason } from '@/features/findings/types'
import { OPEN_FINDING_STATUSES, type OpenFindingStatus } from '@/lib/statusCodes'
import { useChannels } from '@/features/notify/api'
import type { RunningJob } from '@/features/scanning/contract'
import { KEY, SCANNING_KEY, affectedDevices, isFirstRun, knownDevices, useHome, useScanning } from './homeSummary'
import { useClosedThisWeek } from './homeData'
import { DataReadinessCard, useStillLoading } from './DataReadiness'
import { whenOf } from './when'
import { errorText } from '@/lib/errorText'

// The add-device dialog is inventory's; Home loads it only when the button is pressed, so the Home chunk does not carry it.
const AddDialog = loadedPart(async () => ({ default: (await import('@/features/inventory/AddDialog')).AddDialog }), null)
const AddRangeDialog = loadedPart(async () => ({ default: (await import('./AddRangeDialog')).AddRangeDialog }), null)

/** The page's one h1 starts with "Today" for a screen reader, whatever the headline says. */
function Title({ children }: { children?: ReactNode }) {
  const { t } = useTranslation('feeds')
  if (!children) return <>{t('home.titleLoading')}</>
  return <><span className="sr-only">{t('home.titleLoading')}:</span>{' '}{children}</>
}

const isHot = (s: string) => s === 'under_attack' || s === 'exploited'

/** The finding that gives a block its status, and the evidence for that status. */
function causeOf(item: FirstItem) {
  const f = item.block.findings.find((x) => x.cve === item.block.cause) ?? item.block.findings[0]!
  const layer = f.urgency.layer
  return { finding: f, reason: f.urgency.reasons.find((r) => r.layer === layer) ?? f.urgency.reasons[0] ?? null }
}

/** The worst severity of a block's CVEs (the chip shows its band and score). */
const worst = (rows: Row[]) => [...rows].sort((a, b) => severityRank(b.severity) - severityRank(a.severity))[0]?.severity ?? null

/** Why now, in a few words: who reported it and when (a date when older than two weeks, else "3 days ago"). */
function useWhy() {
  const { t } = useTranslation('feeds')
  return (status: OpenFindingStatus, r: Reason | null): string => {
    if (status === 'update_recommended' || !r) return t('home.why.none')
    const w = whenOf(r.date)
    if (status === 'under_attack') return r.detail ? t('home.why.attackFrom', { when: w.text, from: r.detail }) : t('home.why.attack', { when: w.text })
    if (status === 'critical_edge') return t('home.why.edge')
    const key = status === 'public_exploit' ? 'public' : 'exploited'
    return w.recent ? t(`home.why.${key}Recent`, { source: r.name, when: w.text }) : t(`home.why.${key}Since`, { source: r.name, when: w.text })
  }
}

/** The headline: the one fix to do first, on which device, why now, and the way to it. */
function NextAction({ item }: { item: FirstItem }) {
  const { t } = useTranslation('feeds')
  const title = useFixTitle()
  const why = useWhy()
  const { device, block } = item
  const { finding, reason } = causeOf(item)
  // what the step's release clears: its rest (rows it is not known to fix) is said on the row in Findings, not counted here
  const cleared = block.findings.filter((f) => !f.rest_fix)
  const sev = worst(cleared.length ? cleared : block.findings)
  const due = reason?.layer === 2 && reason.due ? reason.due : null
  const version = block.software?.version
  const words = useStepWords()
  // The step is first because of a CVE it does not fix (its rest): say so, and what that CVE needs, rather than imply this fixes it.
  const cause = causeRestOf(block)
  const notFixed = cause ? words.notFixed(block.fix, cause.cve, cause.fix) : ''
  return (
    <PageHeader
      lead={<>
        <UrgencyMarker status={block.status} />
        <span>{why(block.status, reason)}</span>
        {due ? <span className="text-faint">{t('home.why.due', { date: fmtDate(due) })}</span> : null}
      </>}
      title={<Title>{title(block.fix)}{' '}<Link to={deviceLink(device)} className="font-medium text-faint underline-offset-4 hover:text-muted hover:underline">{t('home.on', { device: device.name })}</Link></Title>}
      summary={<>
        {t('home.doFirst')}{' '}
        {/* "1,337 of its 1,338" when some of its CVEs are left to another fix: the After that rows and the report count all 1,338 */}
        {cleared.length > 0 ? <Link to={`/findings?tab=device&device=${encodeURIComponent(device.id)}`} className="link">{cleared.length < block.findings.length
          ? t('home.clearsOf', { cleared: cleared.length, count: block.findings.length })
          : t('home.clears', { count: cleared.length })}</Link> : null}
        {sev ? t('home.worst', { band: t(`common:severity.${sev.band}`).toLowerCase(), score: sev.score.toFixed(1) }) : '.'}
        {version && !block.line_change ? ` ${t('home.installedNow', { version })}` : ''}
        {notFixed ? ` ${notFixed}` : ''}
        {block.line_change ? ` ${words.lineChange(block.fix, version)}` : ''}
      </>}
      actions={<Button asChild variant="primary"><Link to={`/findings/${encodeURIComponent(finding.id)}`}>{t('home.openFix')}<ArrowRight aria-hidden /></Link></Button>}
    />
  )
}

/** The devices Vedette can't check yet, in the Devices list (its filter). */
const CANNOT_CHECK_LINK = `/devices?q=${encodeURIComponent('check:cannot_check')}`

/** The added devices by check state (Overview.devices.check): M counts every added, watched device but the box itself (it reads its
 *  own packages), so "N of M devices checked" is not devices.total. */
function coverageOf(o: Overview) {
  // an answer without it (a hand-made one) counts nothing rather than break Home
  const c = o.devices.check ?? { checked: 0, checking: 0, cannot_check: 0, muted: 0 }
  const total = c.checked + c.checking + c.cannot_check + c.muted
  // a device a person chose not to be asked about is not checked either: it keeps the clean claim scoped
  return { ...c, total, partial: c.checking + c.cannot_check + c.muted > 0 }
}

/** A part of the coverage line: a check state and its count. */
type CoverPart = 'checked' | 'checking' | 'cannotCheck' | 'muted'
/** The parts the Calm headline states, in Calm's own order (loading, then the CISA list's notice, then the coverage: the can't-check
 *  count, else the checking count, else the checked and the not-asked counts), so the Devices tile leaves exactly those out. */
function calmParts(o: Overview, loading: boolean | undefined, kevNotice: ReactNode): CoverPart[] {
  const cov = coverageOf(o)
  if (loading || kevNotice || !cov.partial) return []
  return cov.cannot_check ? ['cannotCheck'] : cov.checking ? ['checking'] : ['checked', 'muted']
}

/** The headline when nothing is first to fix: all clear, or why Vedette cannot say so yet. "All clear" only when every device was
 *  checked: with devices that can't be checked yet, still checking, or that a person chose not to be asked about, the clean claim
 *  names its scope. */
function Calm({ o, kevNotice }: { o: Overview; kevNotice: ReactNode }) {
  const { t } = useTranslation('feeds')
  const loading = useStillLoading()
  if (loading) return <PageHeader title={<Title>{t('readiness.noFindingsYet')}</Title>} summary={t('readiness.noFindingsYetBody')} />
  if (kevNotice) return <PageHeader title={<Title>{t('home.cannotSay')}</Title>} summary={kevNotice} />
  const cov = coverageOf(o)
  if (cov.partial) {
    return (
      <PageHeader lead={<Tag icon={ScanSearch}>{t('home.coverage.partial')}</Tag>}
        title={<Title>{o.open.findings ? t('home.coverage.nothingExploited') : t('home.coverage.noFindings')}</Title>}
        summary={cov.cannot_check ? <>{t('home.coverage.cannotCheck', { count: cov.cannot_check, formatted: fmtNumber(cov.cannot_check) })}{' '}<Link to={CANNOT_CHECK_LINK} className="link" data-testid="home-cannot-check">{t('home.coverage.show')}</Link></>
          : cov.checking ? t('home.coverage.checking', { count: cov.checking, formatted: fmtNumber(cov.checking) })
          : t('home.coverage.muted', { checked: fmtNumber(cov.checked), count: cov.muted, formatted: fmtNumber(cov.muted) })} />
    )
  }
  return (
    <PageHeader lead={<Tag tone="ok" icon={ShieldCheck}>{t('home.allClear')}</Tag>}
      title={<Title>{o.open.findings ? t('home.nothingExploited') : t('dash.emptyTitle')}</Title>}
      summary={o.open.findings ? t('home.canWait') : t('dash.emptyBody', { count: coverageOf(o).total })} />
  )
}

const LAYER_TONE: Record<OpenFindingStatus, string> = {
  under_attack: 'bg-exploited-deep', exploited: 'bg-exploited', public_exploit: 'bg-heat-3', critical_edge: 'bg-heat-4', update_recommended: 'bg-heat-5',
}
const BANDS = ['critical', 'high', 'medium', 'low', 'unscored'] as const
const BAND_TONE: Record<(typeof BANDS)[number], string> = { critical: 'bg-sev-critical', high: 'bg-sev-high', medium: 'bg-sev-medium', low: 'bg-sev-low', unscored: 'bg-sev-unscored' }

/** The open findings over the trend's days: the line, and the change since its first day ("+14 since 9 Nov"). */
function Trend({ o }: { o: Overview }) {
  const { t } = useTranslation('feeds')
  const all = o.trend.length
  // The server counts the organization's days: step calendar days back from its day of generated_at (24 h steps miss a day at a
  // daylight-saving change). Days before the box began keeping findings are not data: the trend starts on trend_start.
  const [y, m, d] = orgDay(o.generated_at).split('-').map(Number) as [number, number, number]
  const isoOf = (i: number) => new Date(Date.UTC(y, m - 1, d - (all - 1 - i))).toISOString().slice(0, 10)
  const from = Math.max(0, Math.min(all - 1, Array.from({ length: all }, (_, i) => i).find((i) => isoOf(i) >= o.trend_start) ?? all - 1))
  const trend = o.trend.slice(from)
  const first = trend[0]!, last = trend[trend.length - 1]!
  // "since 16 Dec" counts from the start of that day. When the box began keeping findings inside the 30 days, it held none when it
  // began (the day before its first holds 0), so the change is everything it found, as the report of that week says; otherwise the
  // first day's count is the base.
  const began = from > 0
  const base = began ? o.trend[from - 1]! : first
  const delta = last - base
  const days = trend.length
  const dayOf = (i: number) => (i === days - 1 ? t('dash.now') : fmtDayMonth(isoOf(from + i)))
  const since = fmtDayMonth(o.trend_start)
  if (days < 2) return <span className="max-w-40 text-right">{t('dash.trendStart', { since: fmtDate(o.trend_start) })}</span>
  return (
    <>
      <span className="w-36">
        <Sparkline values={trend} tone={last ? 'accent' : 'ok'} label={t('dash.trendLabel', { days, first, last })}
          point={(i) => t('dash.trendDay', { day: dayOf(i), count: trend[i] })} />
      </span>
      <span title={began ? t('dash.trendStart', { since: fmtDate(o.trend_start) }) : t('dash.trendWas', { first })}>{delta === 0 ? t('dash.trendSame', { since }) : t(delta > 0 ? 'dash.trendUp' : 'dash.trendDown', { count: Math.abs(delta), formatted: fmtNumber(Math.abs(delta)), since })}</span>
    </>
  )
}

/** A part of the Devices tile's unit, a quiet link to the page that lists what it counts. */
const unitLink = (to: string, text: string, n = 1) => (n > 0 ? <Link to={to} className="no-underline hover:text-muted hover:underline">{text}</Link> : text)

/** The posture in one surface: open findings (trend, urgency), their severity, the devices they are on. Each count once. */
function Posture({ o, signals, said = [] }: { o: Overview; signals: boolean; said?: CoverPart[] }) {
  const { t } = useTranslation('feeds')
  const navigate = useNavigate()
  const closed = useClosedThisWeek(signals)
  const affected = affectedDevices(o)
  const urgency: Part[] = OPEN_FINDING_STATUSES.map((s) => ({ key: s, label: t(`home.layer.${s}`), value: o.open.by_status[s], tone: LAYER_TONE[s] }))
  // Optional in the answer: absent means the box has not counted it yet, not zero.
  const s = signals ? o.open.by_severity : { critical: 0, high: 0, medium: 0, low: 0, none: 0, unscored: 0 }
  const bands: Part[] = BANDS.map((b) => ({ key: b, label: t(`home.band.${b}`), value: s ? (b === 'unscored' ? s.unscored + s.none : s[b]) : 0, tone: BAND_TONE[b] }))
  return (
    <StatGroup label={t('dash.label')} className="mb-8 md:grid-cols-[1.7fr_1fr_1fr]">
      <Stat label={t('home.stat.open')} value={fmtNumber(o.open.findings)} trend={<Trend o={o} />}
        foot={closed.data ? <Link to="/findings?tab=handled" className="font-medium text-ok no-underline hover:underline">{t('home.closed', { count: closed.data, formatted: fmtNumber(closed.data) })}</Link> : null}>
        {o.open.findings ? (
          <>
            <DistributionBar label={t('home.byUrgency')} parts={urgency} />
            <Legend parts={urgency.filter((p) => p.value > 0)} hot={isHot} onPick={(k) => navigate(`/findings?tab=device&status=${k}`)} />
          </>
        ) : null}
      </Stat>
      <Stat label={t('home.stat.severity')}>
        {signals && !s ? <p className="text-meta text-faint">{t('home.stat.notYet')}</p> : (
          <>
            <DistributionBar label={t('home.bySeverity')} parts={bands} />
            <Legend grid parts={bands} onPick={(k) => navigate(`/findings?tab=open&status=all&severity=${k}`)} />
          </>
        )}
      </Stat>
      <Stat label={t('home.stat.devices')} value={fmtNumber(affected)}
        unit={<>
          {unitLink('/devices', t('home.stat.ofDevices', { count: o.devices.total, formatted: fmtNumber(o.devices.total) }), o.devices.total)}
          {o.devices.affected_not_added ? <> {unitLink('/devices?tab=review', t('home.stat.notAdded', { formatted: fmtNumber(o.devices.affected_not_added) }))}</> : null}
          {o.devices.affected_public ? <> {unitLink('/exposure', t('home.stat.public', { count: o.devices.affected_public, formatted: fmtNumber(o.devices.affected_public) }))}</> : null}
        </>}
        foot={o.fixes || coverageOf(o).total ? <Coverage o={o} said={said} fixes={o.fixes ? t('home.stat.fixes', { count: o.fixes.total, formatted: fmtNumber(o.fixes.total), exploited: fmtNumber(o.fixes.exploited) }) : null} /> : null}>
        <Meter value={affected} max={o.devices.total} />
      </Stat>
    </StatGroup>
  )
}

/** The Devices tile's foot: what the fixes clear, and where the added devices' checks stand, one part per state that has devices
 *  ("8 checked · 20 can't check yet"), the can't-check part a link to them (Tenable's "assets with no scan result", Defender's "Not
 *  onboarded"). No "of M": the tile's "of 29 devices" counts the Vedette box too (it reads its own software and has no check state),
 *  so a second total would disagree with it; the hover says why the box is not in these parts. */
/** `said`: the parts the headline already states (calmParts): left out here, so each count is said once on the page. */
function Coverage({ o, fixes, said }: { o: Overview; fixes: string | null; said: CoverPart[] }) {
  const { t } = useTranslation('feeds')
  const cov = coverageOf(o)
  const part = (key: CoverPart, n: number) => t(`home.coverage.part.${key}`, { count: n, formatted: fmtNumber(n) })
  const free = (key: CoverPart) => !said.includes(key)
  const parts: ReactNode[] = [
    free('checked') ? part('checked', cov.checked) : null, // "0 checked" too: it says nothing was
    cov.checking && free('checking') ? part('checking', cov.checking) : null,
    cov.cannot_check && free('cannotCheck') ? <Link key="cannot" to={CANNOT_CHECK_LINK} className="link" data-testid="home-cannot-check-line">{part('cannotCheck', cov.cannot_check)}</Link> : null,
    cov.muted && free('muted') ? part('muted', cov.muted) : null,
  ].filter((p) => p !== null)
  const line = !cov.total || !parts.length ? null : (
    <span className="font-medium text-muted" title={t('home.coverage.lineTitle')} data-testid="home-coverage">
      {parts.map((p, i) => <Fragment key={i}>{i ? ' · ' : ''}{p}</Fragment>)}
    </span>
  )
  if (!fixes && !line) return null
  return <>{fixes}{fixes && line ? <br /> : null}{line}</>
}

/** One fix after the first: its row, and inside it the CVEs, each opening its finding. */
function NextFix({ item, open, onToggle }: { item: FirstItem; open: boolean; onToggle: () => void }) {
  const { t } = useTranslation('feeds')
  const title = useFixTitle()
  const navigate = useNavigate()
  const { device, block } = item
  const version = block.software?.version
  const words = useStepWords()
  // the step is first for a CVE it is not known to fix: the row says which and what it needs, its notes say it as the headline does
  const cause = causeRestOf(block)
  const notes = [cause ? words.notFixed(block.fix, cause.cve, cause.fix) : '', block.line_change ? words.lineChange(block.fix, version) : '',
    words.line(block.fix, block.rest)].filter(Boolean).join(' ')
  const installed = version ? t('home.installed', { version }) : null
  const note = (f: Row) => {
    const r = f.urgency.reasons.find((x) => x.layer === f.urgency.layer)
    return r ? `${r.name}, ${whenOf(r.date).text}` : undefined
  }
  return (
    <FixRow title={title(block.fix)} tag={device.public ? <ExternalTag /> : undefined} note={cause ? <>{installed ? `${installed} · ` : null}<CauseNote step={block.fix} cve={cause.cve} fix={cause.fix} /></> : installed ?? undefined} status={block.status} severity={worst(block.findings)}
      devices={[device.name]} deviceMark={<NotAddedMark devices={[device]} />} count={block.findings.length} open={open} onToggle={onToggle}>
      {block.findings.map((f) => (
        <CveRow key={f.id} cve={f.cve} note={note(f)} status={f.status as OpenFindingStatus} severity={f.severity} onOpen={() => navigate(`/findings/${encodeURIComponent(f.id)}`)}>
          {f.ransomware ? <RansomwareTag /> : null}
          {f.rest_fix ? <RestTag step={block.fix} fix={f.rest_fix} /> : null}
        </CveRow>
      ))}
      <ListActions>
        {notes ? <span className="[overflow-wrap:anywhere]">{notes}</span> : null}
        <TextLink to={`/findings?tab=device&device=${encodeURIComponent(device.id)}`}>{t('home.inFindings', { device: device.name })}</TextLink>
        <TextLink to={deviceLink(device)}>{t(device.public ? 'home.openTarget' : 'home.openDevice')}</TextLink>
      </ListActions>
    </FixRow>
  )
}

/** "After that": the fixes after the headline's (the public targets' among them, in the box's order), in the shared list rows under
 *  their urgency sections. */
function AfterThat({ o }: { o: Overview }) {
  const rest = o.first.slice(1)
  const { t } = useTranslation('feeds')
  const [open, setOpen] = useState<Set<string>>(new Set())
  const toggle = (k: string) => setOpen((s) => { const n = new Set(s); if (n.has(k)) n.delete(k); else n.add(k); return n })
  return (
    <Section id="after-that" title={t('home.after.title')} description={t('home.after.line')} info={t('dash.fixFirstInfo')}
      actions={<TextLink to="/findings?tab=device&status=all">{t('dash.allFindings', { count: o.open.findings, formatted: fmtNumber(o.open.findings) })}</TextLink>}>
      {rest.length ? (
        <ListTable label={t('home.after.list')}>
          <ListHead first={t('home.after.fix')} />
          {rest.map((f, i) => {
            const k = `${f.device.id}/${f.block.fix.key}`
            return (
              // no element around them: the rows are siblings, so each draws the hairline over itself (FixRow)
              <Fragment key={k}>
                {i === 0 || rest[i - 1]!.block.status !== f.block.status ? <ListSection status={f.block.status} /> : null}
                <NextFix item={f} open={open.has(k)} onToggle={() => toggle(k)} />
              </Fragment>
            )
          })}
        </ListTable>
      ) : <p className="text-sm text-muted">{t('home.after.none')}</p>}
    </Section>
  )
}

/** What waits for a person: incidents, alerts that did not go out, questions, what only a person settles, AI answers to accept, devices to add, held findings. */
function Waiting({ o }: { o: Overview }) {
  const { t } = useTranslation('feeds')
  const admin = useCan('admin') // the history of sent messages is on an admin's page
  // the Needs review tab's own groups: what only a person settles, and the AI's answers
  const groups = usePossibleCounts(undefined).data?.groups
  const held = o.held.reduce((n, h) => n + h.count, 0)
  const items: ReactNode[] = []
  if (o.incidents?.open) {
    items.push(<ActionItem key="inc" icon={Siren} count={o.incidents.open} tone={o.incidents.urgent ? 'danger' : undefined} to="/incidents?tab=open&kind=every"
      note={o.incidents.urgent ? t('dash.urgent', { count: o.incidents.urgent, formatted: fmtNumber(o.incidents.urgent) }) : undefined}
      noteTo={o.incidents.urgent ? '/incidents?tab=open&severity=urgent&kind=every' : undefined}>{t('dash.incidents', { count: o.incidents.open })}</ActionItem>)
  }
  if (o.alerts?.failed) {
    items.push(<ActionItem key="alerts" icon={BellRing} count={o.alerts.failed} tone="warn" to={admin ? '/settings/channels/history' : undefined}
      note={<span className="font-normal text-faint">{t('home.wait.alertsSent', { count: o.alerts.sent, formatted: fmtNumber(o.alerts.sent), days: o.alerts.days })}</span>}>{t('home.wait.alertsFailed', { count: o.alerts.failed })}</ActionItem>)
  }
  // what those devices wait for (a version, a product, a finding to confirm): not the same count as the devices Vedette can't check
  if (o.input) items.push(<ActionItem key="input" icon={MessageCircleQuestion} count={o.input} to="/findings?tab=possible" note={<span className="font-normal text-faint">{t('home.wait.inputNote')}</span>}>{t('home.wait.input', { count: o.input })}</ActionItem>)
  // the public targets' exploited CVEs a scan found without proving them: in Needs review, counted apart from the open findings
  if (o.public_review) items.push(<ActionItem key="public" icon={Globe} count={o.public_review} to="/findings?tab=review">{t('home.wait.publicReview', { count: o.public_review })}</ActionItem>)
  if (groups?.you) items.push(<ActionItem key="you" icon={SearchCheck} count={groups.you} to="/findings?tab=review&show=you">{t('home.wait.you', { count: groups.you })}</ActionItem>)
  if (groups?.confirm) items.push(<ActionItem key="review" icon={Bot} count={groups.confirm} to="/findings?tab=review&show=confirm">{t('home.wait.review', { count: groups.confirm })}</ActionItem>)
  if (o.devices.not_added) items.push(<ActionItem key="added" icon={ServerCog} count={o.devices.not_added} to="/devices?tab=review">{t('home.wait.notAdded', { count: o.devices.not_added })}</ActionItem>)
  // a mitigation a scan still reached, or whose review date came: still affected, a person decides (never counted as closed)
  const mit = o.mitigations
  if (mit?.check) {
    items.push(<ActionItem key="mitigations" testId="home-mitigations" icon={ShieldAlert} count={mit.check} tone="warn" to="/findings?tab=closed&resolution=mitigated"
      title={[t('home.wait.mitigationsWhy'), ...(mit.not_seen ? [t('home.wait.mitigationsNotSeen', { count: mit.not_seen })] : []),
        ...(mit.review_due ? [t('home.wait.mitigationsDue', { count: mit.review_due })] : [])].join('\n')}>{t('home.wait.mitigations', { count: mit.check })}</ActionItem>)
  }
  if (held) {
    items.push(<ActionItem key="held" testId="home-held" icon={Hourglass} count={held} to="/findings?tab=device&status=all"
      title={[t('home.wait.heldWhy'), ...o.held.map((h) => t('dash.heldCause', { formatted: fmtNumber(h.count), why: t(`common:held.cause.${h.cause}`) }))].join('\n')}>{t('home.wait.held', { count: held })}</ActionItem>)
  }
  return (
    <Section id="waiting" title={t('home.wait.title')} info={t('home.wait.info')}>
      {items.length ? <ActionList label={t('home.wait.title')}>{items}</ActionList>
        : <p className="flex items-center gap-2 text-sm text-muted"><CircleCheck aria-hidden className="size-4 text-ok" />{t('home.wait.none')}</p>}
    </Section>
  )
}

/** The evidence behind the exploited findings: the newest signal (unless it is the headline's) and the sources, with how many each names. */
function Signals({ o, lead: head }: { o: Overview; lead: FirstItem }) {
  const { t } = useTranslation('feeds')
  const ex = o.exploited
  if (!ex || !ex.by_source.length) return null
  const newest = ex.newest
  const lead = causeOf(head).finding.id
  return (
    <Section id="signals" title={t('home.sig.title')} info={t('home.sig.info')}>
      <div className="flex flex-wrap items-center gap-x-6 gap-y-2.5 text-meta">
        <span className="flex flex-wrap items-center gap-1.5">
          <span className="mr-1 text-faint">{t('home.sig.from')}</span>
          {ex.by_source.map(({ name: n, findings: c }) => (
            <Tag key={n} title={t('home.sig.count', { count: c, source: n })}>{n}<b className="font-semibold tabular-nums text-ink">{fmtNumber(c)}</b></Tag>
          ))}
        </span>
        {newest && newest.finding_id !== lead ? (
          <span className="flex min-w-0 flex-wrap items-baseline gap-x-1.5">
            <span className="text-faint">{t('home.sig.newest')}</span>
            <Link to={`/findings/${encodeURIComponent(newest.finding_id)}`} className="link font-mono">{newest.cve}</Link>
            <span className="text-muted">{t('home.on', { device: newest.device.name })}, {newest.source}, {whenOf(newest.date).text}</span>
          </span>
        ) : null}
      </div>
    </Section>
  )
}

// The first-run card, per user in this browser (a convenience, docs/UI.md §2): "seen" once it was shown with a step to do, so the
// "You're set up" state appears only to someone who went through it; "hidden" after Hide. Storage errors: shown, never remembered.
const SETUP_KEY = (user: string) => `vedette.home.setup.${user}`
function readSetup(user: string): string | null {
  try { return localStorage.getItem(SETUP_KEY(user)) } catch { return null }
}
function writeSetup(user: string, v: 'seen' | 'hidden') {
  try { localStorage.setItem(SETUP_KEY(user), v) } catch { /* the card comes back next visit */ }
}

type Step = { id: string; done: boolean; title: string; line: string; note?: string; action?: ReactNode }

/** The first-run steps: what Home needs before it can say anything (devices), then what makes the alert arrive. */
function useSteps(s: Overview, onAdd: () => void, onRange: () => void): Step[] | null {
  const { t } = useTranslation('feeds')
  const qc = useQueryClient()
  const { data: me } = useMe()
  const op = useCan('operator')
  const admin = me?.role === 'admin'
  const notifyOn = useModuleEnabled('notify') === true
  // The read the alert prompt makes (same key): Home hides that prompt while this card shows its steps. Two-step sign-in is asked
  // in the top bar on every page (TwoStepAsk), so it is not a step here.
  const channels = useChannels({ retry: false, enabled: admin && notifyOn })
  // The scope and the discovery engine (#850), for an admin: once a range is set the step says when it is scanned and offers
  // "Scan the LAN now" in place, so setting a range in the afternoon does not leave Home looking unchanged until the night window.
  const found = knownDevices(s) > 1 // found counts the devices waiting in To review too: the step is finding them
  const scanning = useScanning(admin && !found)
  const scan = useMutation({
    mutationFn: () => api.post<z.infer<typeof RunningJob>>('/scanning/engines/nmap-discovery/run', {}),
    onSuccess: () => { toast.success(t('start.devices.scanStarted')); void qc.invalidateQueries({ queryKey: SCANNING_KEY }) },
    onError: (e) => toast.error(errorText(e)),
  })
  if (!me) return null
  const needRole = op ? undefined : t('common:needRole', { role: t('common:role.operator') })
  const sc = admin && !found ? scanning.data : undefined
  const ranges = (sc?.safety.scope.lan_ranges ?? []).join(', ')
  const discovery = sc?.engines.find((e) => e.id === 'nmap-discovery')
  const sweeping = !!sc?.running.some((r) => r.engine === 'nmap-discovery')
  const add = (primary: boolean) => <Button size="sm" variant={primary ? 'primary' : 'secondary'} disabled={!op} title={needRole} onClick={onAdd}>{t('start.devices.add')}</Button>
  let line = found ? t('start.devices.done', { count: knownDevices(s) }) : t('start.devices.line')
  let action: ReactNode = <>{admin ? <Button size="sm" variant="primary" onClick={onRange}>{t('start.devices.range')}</Button> : null}{add(!admin)}</>
  if (ranges && discovery) {
    const more = <><Button size="sm" variant="secondary" onClick={onRange}>{t('start.devices.addRange')}</Button>{add(false)}</>
    if (sweeping) {
      line = t('start.devices.sweeping', { ranges })
      action = more
    } else if (!discovery.enabled) {
      line = t('start.devices.discoveryOff', { ranges })
      action = <><DependencyLink reason={t('start.devices.scopeWhere')} to="/scans?tab=engines#engine-nmap-discovery" label={t('start.devices.turnOn')} />{more}</>
    } else if (discovery.state === 'needs_setup') {
      line = [t('start.devices.rangeSetNoNext', { ranges }), discovery.reason].filter(Boolean).join(' ')
      action = <><DependencyLink reason={t('start.devices.scopeWhere')} to="/scans?tab=policy#scope-confirm" label={t('start.devices.confirm')} />{more}</>
    } else {
      line = discovery.next_run_at ? t('start.devices.rangeSet', { ranges, when: fmtDateTime(discovery.next_run_at) }) : t('start.devices.rangeSetNoNext', { ranges })
      action = <><Button size="sm" variant="primary" busy={scan.isPending} busyLabel={t('common:busy.starting')} onClick={() => scan.mutate()}>{t('start.devices.scanNow')}</Button>{more}</>
    }
  }
  const steps: Step[] = [{
    id: 'devices', done: found, title: t('start.devices.title'), line, action,
    // A viewer's only action is disabled: the reason is said in the step, not only in a tooltip touch and keyboard cannot reach.
    note: needRole,
  }]
  if (admin && notifyOn && channels.data) {
    const on = channels.data.channels.some((c) => c.configured && c.enabled)
    steps.push({ id: 'alerts', done: on, title: t('start.alerts.title'), line: on ? t('start.alerts.done') : t('start.alerts.line'),
      // Deep link until notify's channel dialog can open here (docs/UI.md §0.2).
      action: <DependencyLink reason={t('start.alerts.where')} to="/settings/channels#channels" label={t('start.alerts.go')} /> })
  }
  return steps
}

/** The first-run path (docs/UI.md §0): each step done in place (add a device) or linked to the exact page and field; done steps say so. */
function GetStarted({ s, steps, onHide }: { s: Overview; steps: Step[]; onHide?: () => void }) {
  const { t } = useTranslation('feeds')
  const done = steps.every((x) => x.done)
  const todo = steps.filter((x) => !x.done).length
  return (
    <Card id="get-started" className="mb-8" title={done ? t('start.doneTitle') : t('start.title')} info={t('start.info')}
      actions={onHide ? <Button size="sm" variant="ghost" onClick={onHide}>{t('start.hide')}</Button> : undefined}>
      <div className="grid gap-6 md:grid-cols-[auto_minmax(0,1fr)] md:items-start">
        <Illustration name={done ? 'setup-done' : 'welcome'} className="justify-self-center" />
        <div className="grid gap-3">
          <p className="text-meta text-muted">{done ? t('start.doneLine', { count: s.devices.total }) : t('start.line', { count: todo })}</p>
          <ol className="grid overflow-hidden rounded-lg border border-rule [&>li+li]:border-t [&>li+li]:border-rule">
            {steps.map((x) => (
              <li key={x.id} className="grid grid-cols-[auto_minmax(0,1fr)] gap-x-3 gap-y-2 px-4 py-3 sm:grid-cols-[auto_minmax(0,1fr)_auto] sm:items-center">
                {x.done ? <CircleCheck aria-hidden className="mt-0.5 size-5 text-ok sm:mt-0" /> : <Circle aria-hidden className="mt-0.5 size-5 text-control sm:mt-0" />}
                <div className="grid gap-0.5">
                  <p className={cn('text-sm font-medium', x.done && 'text-muted')}>
                    {x.title}<span className="sr-only">{x.done ? ` (${t('start.doneWord')})` : ` (${t('start.todoWord')})`}</span>
                  </p>
                  <p className="text-meta text-muted">{x.line}</p>
                  {!x.done && x.note ? <p className="text-meta text-muted">{x.note}</p> : null}
                </div>
                {!x.done && x.action ? <div className="col-start-2 flex flex-wrap gap-2 sm:col-start-3">{x.action}</div> : null}
              </li>
            ))}
          </ol>
        </div>
      </div>
    </Card>
  )
}

/** The Get started card, or null: on first run always, without Hide (on a box with no device the card is Home's only way forward,
 *  docs/UI.md §0); afterwards, for the person who saw it with a step to do, until Hide (once all is done it says "You're set up").
 *  The alert notice shows only when the card does not: the card has that step. */
function useOnboarding(s: Overview, firstRun: boolean): ReactNode {
  const { data: me } = useMe()
  const qc = useQueryClient()
  const [adding, setAdding] = useState<'device' | 'range' | null>(null)
  const [hidden, setHidden] = useState(false)
  const steps = useSteps(s, () => setAdding('device'), () => setAdding('range'))
  const stored = me ? readSetup(me.id) : null
  const show = !!me && !!steps && (firstRun || (!hidden && stored === 'seen'))
  const todo = !!steps && steps.some((x) => !x.done)
  useEffect(() => { if (me && show && todo && stored === null) writeSetup(me.id, 'seen') }, [me, show, todo, stored])
  if (!show || !me || !steps) return null
  const hide = () => { writeSetup(me.id, 'hidden'); setHidden(true) }
  return (
    <>
      <GetStarted s={s} steps={steps} onHide={firstRun ? undefined : hide} />
      {adding ? (
        // A device added here changes the counts: ask the overview again.
        adding === 'device'
          ? <AddDialog open onOpenChange={(o) => { if (!o) { setAdding(null); void qc.invalidateQueries({ queryKey: KEY }) } }} />
          : <AddRangeDialog open onOpenChange={(o) => { if (!o) setAdding(null) }} />
      ) : null}
    </>
  )
}

/** Home's shape while the overview is on its way: the headline, the posture (its three parts stacked on a phone) and the list, in skeletons. */
function HomeSkeleton() {
  const { t } = useTranslation('feeds')
  return (
    <div role="status" aria-busy="true" className="late" aria-label={t('dash.loading')}>
      <div className="mb-6 grid gap-2.5">
        <span className="skeleton h-5 w-36 rounded-full" />
        <span className="skeleton h-7 w-full max-w-120 rounded-sm" />
        <span className="skeleton h-3.5 w-full max-w-90 rounded-sm" />
      </div>
      <div className="mb-8 grid h-120 grid-cols-1 md:h-52 overflow-hidden rounded-lg border border-rule bg-surface md:grid-cols-[1.7fr_1fr_1fr]">
        {[0, 1, 2].map((i) => <div key={i} className="grid content-start gap-3 border-rule px-5 py-4.5 md:[&+&]:border-l"><span className="skeleton h-3 w-24 rounded-sm" /><span className="skeleton h-7 w-16 rounded-sm" /><span className="skeleton h-2 w-full rounded-full" /></div>)}
      </div>
      <div className="mb-8 overflow-hidden rounded-lg border border-rule bg-surface"><ListSkeleton rows={4} /></div>
    </div>
  )
}

/**
 * Home (S-UI-1): the next action as the headline, the posture in one surface, then the fixes after it and what waits for you, all from
 * the findings overview. `notices` (the AI budget) and `prompts` sit under the headline. Without the findings module only those; skeletons while the module list or the read is on its way (never
 * a 0 that is really "unknown"). `prompts` (the alert channel notice) mount once the card's place is known, so a notice
 * never shows, goes and comes back. `kevNotice`: why Vedette cannot say "nothing exploited" (the CISA list off, never loaded or never
 * fetched); null when it can.
 */
export function HomeDashboard({ kevNotice, prompts, notices }: { kevNotice: ReactNode; prompts: ReactNode; notices: ReactNode }) {
  const { t } = useTranslation('feeds')
  const on = useModuleEnabled('findings')
  const q = useHome(on === true)
  if (on === false) return <><PageHeader title={<Title />} />{notices}{prompts}</>
  if (on === undefined || q.isPending) return <><h1 className="sr-only">{t('home.titleLoading')}</h1><HomeSkeleton /></>
  if (q.isError) return <><PageHeader title={<Title />} />{notices}{prompts}<div className="mb-8"><ErrorState error={q.error} onRetry={() => void q.refetch()} /></div></>
  return <Dashboard s={q.data} kevNotice={kevNotice} notices={notices} prompts={prompts} />
}

function Dashboard({ s, kevNotice, notices, prompts }: { s: Overview; kevNotice: ReactNode; notices: ReactNode; prompts: ReactNode }) {
  const { t } = useTranslation('feeds')
  const firstRun = isFirstRun(s)
  const card = useOnboarding(s, firstRun)
  const loading = useStillLoading()
  if (firstRun) {
    return (
      <>
        <PageHeader title={<Title>{t('home.welcome')}</Title>} summary={t('home.welcomeLine')} />
        {notices}{card ? null : prompts}
        <DataReadinessCard className="mb-6" />
        {card}
      </>
    )
  }
  const lead = s.first[0]
  // the counts the Calm headline already states: the Devices tile leaves those parts out (each fact once per page)
  const said = lead ? [] : calmParts(s, loading, kevNotice)
  return (
    <>
      {lead ? <NextAction item={lead} /> : <Calm o={s} kevNotice={kevNotice} />}
      {notices}{card ? null : prompts}
      {/* the box answered with its kept counts while it counts newer ones (after a restart, a change of the findings) */}
      <DataReadinessCard className="mb-6" />
      {card}
      {/* the box answered with its kept counts while it counts newer ones (after a restart, a change of the findings): a quiet
          status over the panel it is about, its time on hover and for a screen reader */}
      {s.stale ? (
        <p role="status" className="-mt-2 mb-1.5 flex justify-end">
          <span title={t('dash.staleCounts', { time: fmtDateTime(s.generated_at) })} className="inline-flex items-center gap-1.5 text-caption text-faint">
            <RefreshCw aria-hidden className="size-3 animate-spin" /><span aria-hidden>{t('dash.updating')}</span>
            <span className="sr-only">{t('dash.staleCounts', { time: fmtDateTime(s.generated_at) })}</span>
          </span>
        </p>
      ) : null}
      <Posture o={s} signals={s.open.findings > 0} said={said} />
      {lead ? (
        <div className="grid gap-x-8 lg:grid-cols-[minmax(0,1fr)_minmax(280px,340px)]">
          <div className="min-w-0">
            <AfterThat o={s} />
            {s.open.by_status.exploited + s.open.by_status.under_attack > 0 ? <Signals o={s} lead={lead} /> : null}
          </div>
          <aside aria-label={t('home.aside')} className="min-w-0"><Waiting o={s} /></aside>
        </div>
      ) : <div className="max-w-2xl"><Waiting o={s} /></div>}
    </>
  )
}
