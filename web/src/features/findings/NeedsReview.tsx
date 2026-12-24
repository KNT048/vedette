// Findings › Needs review (S-MIT-1, S-AI-6): every CVE Vedette could not decide, in the group the server gives it (PossibleRow.group):
//   you        Needs you: a version, system or package release to give, a program out of support, an exploited CVE no source decides,
//              or an AI answer a person rejected;
//   confirm    AI answers: the AI says affected or not affected and waits for a person's OK (GET /findings/review);
//   checking   AI is reading: the AI reads the vendor's page by itself;
//   waiting    Waiting: the distribution or NVD has not finished with it;
//   undecided  No answer yet: nothing Vedette reads says whether the version is affected (someone may have published it elsewhere).
// One status line for the AI's work, the groups as filter chips (an empty one is hidden), then one summary row per device (the By device
// row) with a bar of its groups, "Check with AI" and its AI answers; a device opens onto its software lines, a line onto its CVE rows,
// each with its short reason and its one action. A CVE row opens its detail in a drawer: why it is here, what the AI read, every answer.
// Under the list, folded, the CVEs checked again after updates already due (group update), then the public targets' exploited CVEs whose
// evidence does not prove the flaw (PublicReview.tsx), whatever the group shown.
import { Fragment, useEffect, useMemo, useRef, useState, type ReactNode } from 'react'
import { Link, useLocation } from 'react-router'
import { useTranslation } from 'react-i18next'
import { toast } from 'sonner'
import { useOutcomeWords } from '@/components/common/ActionResult'
import { Inbox, Search } from 'lucide-react'
import { CveRow, DeviceRow, FixRow, ListActions, ListHead, ListSkeleton, ListTable, ShowMore } from '@/components/common/ListTable'
import { ExpandToggle, ListToolbar } from '@/components/common/ListParts'
import { FilterChips } from '@/components/common/FilterChips'
import { Drawer, DrawerSection } from '@/components/common/Drawer'
import { CveList } from '@/components/common/status'
import { EmptyState, QueryState } from '@/components/common/States'
import { Collapse } from '@/components/ui/collapse'
import { TextLink } from '@/components/common/TextLink'
import { Button } from '@/components/ui/button'
import { fmtDate, fmtDateTime } from '@/lib/format'
import { cn } from '@/lib/utils'
import { kindLabel } from '@/lib/deviceTypes'
import { kindIcon } from '@/features/inventory/kinds'
import { VersionDialog } from '@/features/inventory/VersionDialog'
import { useAiConfig } from '@/features/ai/api'
import { useAllPossible, usePossibleCheck, usePublicReview, useRejectProposal, useReview, useSkipVersion } from './api'
import { CheckWithAiButton } from './CheckWithAi'
import { asAsset, endedName, shortLine } from './parts'
import { NotAdded, NotAddedChip } from './NotAdded'
import { MitigateDialog } from './Mitigate'
import { AnswerMenu, BulkMenu, CheckChip, CheckDetails, CheckPossible, CheckProgressNow, CheckRunLine, CoveredLines, heldLine, useScrollHere, inReview, inputOf, LineInputDialog, linesOf, nameOf, rowKey, Settled, useCause, useReason, useRoles, type LineInput, type PossibleLine } from './Possible'
import { ConfirmDialog, HowItDecided, ReviewFacts } from './ReviewTab'
import { PlatformAskHost, platformChoices, PlatformSummary, usePlatformAsk } from './PlatformQuestion'
import { PublicReview } from './PublicReview'
import { confidenceOf, evidenceUrl, researchOf } from './research'
import type { DeviceRef, PossibleCounts, PossibleRow } from './types'
import { errorText } from '@/lib/errorText'

export type ReviewState = Exclude<NonNullable<PossibleRow['group']>, 'update'>
export const REVIEW_STATES: ReviewState[] = ['you', 'confirm', 'checking', 'waiting', 'undecided']

type DistroGroup = PossibleCounts['distro_waiting'][number]
/** A CVE the distribution is still triaging: the count line of its group stands for it, unless it is exploited (that one keeps its row). */
const onCountLine = (r: PossibleRow, groups: DistroGroup[]) => r.distro_pending && r.undecided?.reason === 'distro_triage' && !r.exploited && !!r.distro
  && groups.some((g) => g.distribution === r.distro!.distribution && g.release === r.distro!.release)
type WaitingLine = PossibleCounts['version_waiting'][number]
type Ended = PossibleCounts['support_ended'][number]
const EMPTY_WAITING: WaitingLine[] = []
const EMPTY_ENDED: Ended[] = []
/** The lines with no version a search matches: by device, software or an every-version CVE. */
const waitingMatches = (lines: WaitingLine[], needle: string) => (needle ? lines.filter((w) => [w.device.name, w.device.ip ?? '', w.software?.name ?? '', ...w.every_version].join(' ').toLowerCase().includes(needle)) : lines)
/** The programs out of support a search matches: by program, line, device, the CVE whose record says so or an undecided CVE. */
const endedMatches = (ended: Ended[], needle: string) => (needle ? ended.filter((e) => [e.software, e.line, e.cve ?? '', ...e.cves, ...e.devices.flatMap((d) => [d.device.name, d.device.ip ?? ''])].join(' ').toLowerCase().includes(needle)) : ended)

/** The rows the tab lists by group: those of the possible list, and the AI's answers from the review list. */
const itemsOf = (rows: PossibleRow[], answers: PossibleRow[], groups: DistroGroup[]): Item[] => [
  ...answers.map((r) => ({ r, state: 'confirm' as const })),
  ...rows.filter((r) => r.group && r.group !== 'update' && !inReview(r) && !onCountLine(r, groups)).map((r) => ({ r, state: r.group as ReviewState })),
]
/** The answers of one verdict: a bulk acceptance never mixes "affected" (records findings) with "not affected". */
const verdictRows = (items: Item[], verdict: 'affected' | 'not_affected') => items.filter((i) => i.state === 'confirm' && i.r.check?.verdict === verdict).map((i) => i.r)
/** The questions of the rows a person sees: what a bulk answer names. */
const questionsOf = (rows: PossibleRow[]) => [...new Set(rows.map((r) => r.id))]
/** The group shown: the person's choice, else Needs you, else the first group with something in it. */
const pickedOf = (show: string | null, counts: PossibleCounts | undefined): ReviewState =>
  REVIEW_STATES.includes(show as ReviewState) ? show as ReviewState : REVIEW_STATES.find((s) => counts?.groups[s]) ?? 'you'
const hasSkipped = (counts: PossibleCounts) => counts.version_waiting.some((w) => w.skipped) || counts.support_ended.some((e) => e.devices.some((d) => d.skipped))

/** A CVE with its state: one row of the tab. */
type Item = { r: PossibleRow; state: ReviewState }
type Line = { key: string; line: PossibleLine; items: Item[] }
type Device = { device: DeviceRef; items: Item[]; all: Item[]; lines: Line[] }

const EMPTY_GROUPS: DistroGroup[] = []
const BANDS = ['critical', 'high', 'medium', 'low', 'none'] as const
const worstOf = (rows: PossibleRow[]) => BANDS.find((b) => rows.some((r) => r.severity?.band === b)) ?? null
/** A row nobody has to act on: it waits, or no source says anything. */
const quiet = (i: Item) => i.state === 'waiting' || i.state === 'undecided'
/** The worst severity of a group of items: of the rows that are not quiet when it has any, else of the quiet rows (which have scores too). */
export const severityOf = (items: Item[]) => worstOf((items.some((i) => !quiet(i)) ? items.filter((i) => !quiet(i)) : items).map((i) => i.r))
const fmt = (n: number) => n.toLocaleString('en-US')
/** CVE rows a line shows before "Show all". */
const FIRST = 8
const textOf = (r: PossibleRow, t: (k: string) => string) =>
  [r.cve, r.device.name, r.device.ip ?? '', r.software?.name ?? '', r.software?.version ?? '', confidenceOf(r.check) ? t(`review.confidence_${confidenceOf(r.check)!}`) : ''].join(' ').toLowerCase()

/** The row's reason in a few words; the full sentence is in its drawer. */
function useShortReason() {
  const { t } = useTranslation('findings')
  const aiReady = useAiConfig().data?.jobs_ready['research-cves'] !== false
  return (r: PossibleRow, state: ReviewState): string => {
    const host = r.check?.reading?.host ?? r.check?.sources.find((s) => s.cited)?.url.replace(/^https?:\/\/([^/]+).*$/, '$1') ?? t('possible.chip.theRecord')
    if (state === 'confirm') return t(r.check?.verdict === 'affected' ? 'nr.why.confirm_affected' : 'nr.why.confirm', { host })
    if (r.check?.rejected) return t('nr.why.rejected')
    const distro = r.distro?.distribution ?? t('nr.why.yourDistro')
    if (r.distro_pending && r.exploited && r.undecided?.reason === 'distro_triage') {
      return r.distro ? t('nr.distro.exploited', { distro: r.distro.distribution, release: r.distro.release }) : t('nr.distro.exploitedAny')
    }
    // the party that is waited for, or that says nothing, is named
    const reason = r.undecided?.reason
    if (reason === 'distro_triage') return t('nr.why.distroTriage', { distro })
    if (reason === 'distro_not_listed') return t('nr.why.distroNotListed', { distro })
    if (reason === 'distro_no_data') return t('nr.why.distroNoData')
    if (r.distro_pending) return t('nr.why.distroSilent', { distro })
    if (r.older_build) return t('nr.why.olderBuild', { builds: r.older_build.tested.join(', ') })
    if (r.held) return r.held.until ? t('nr.why.held', { when: fmtDateTime(r.held.until) }) : t('nr.why.heldPerson')
    if (r.cause === 'needs_reading') return t(aiReady ? 'nr.why.needs_reading' : 'nr.why.needs_readingNoAi')
    if (r.cause === 'version_needed') {
      const need = inputOf({ key: '', device: r.device, software: r.software, rows: [r] })
      return t(`nr.why.need_${need ?? 'version'}`)
    }
    if (r.cause === 'ai_unsure') return t('nr.why.ai_unsure', { host })
    return r.cause ? t(`nr.why.${r.cause}`) : t('nr.why.other')
  }
}

/** The CVE's one action, by its state: Confirm and Reject for an AI answer, the AI proposal's own, Check now while the AI has yet
 *  to read it, the answers otherwise (Affected, Not affected, Accept the risk). A CVE whose line's version decides it has none: the
 *  line asks for the version. */
function RowAction({ it, onConfirm }: { it: Item; onConfirm: (r: PossibleRow) => void }) {
  const { t } = useTranslation('findings')
  const roles = useRoles()
  const reject = useRejectProposal()
  const say = useOutcomeWords()
  const { r, state } = it
  if (state === 'confirm' && r.check) {
    const affected = r.check.verdict === 'affected'
    return (
      <>
        <Button size="sm" disabled={affected ? !roles.admin : !roles.operator} title={affected ? roles.needAdmin : roles.needOperator} aria-label={t(affected ? 'review.confirmAffectedOf' : 'review.confirmOf', { cve: r.cve, device: r.device.name })} onClick={() => onConfirm(r)}>{t('nr.confirm')}</Button>
        <Button size="sm" variant="ghost" disabled={!roles.operator} title={roles.needOperator} busy={reject.isPending} busyLabel={t('common:busy.saving')} aria-label={t('review.notRightOf', { cve: r.cve, device: r.device.name })}
          onClick={() => reject.mutate({ key: r.check!.key }, { onSuccess: (res) => say.toast(res.outcome, { said: t('review.rejected', { cve: r.cve }), device: { id: r.device.id, name: r.device.name } }), onError: (e) => toast.error(errorText(e)) })}>{t('nr.reject')}</Button>
      </>
    )
  }
  if (state === 'checking') return null
  if (r.kind === 'version_needed') return null
  return <AnswerMenu r={r} />
}

/** The device's groups as a slim bar, the counts in words for a screen reader and on hover. */
function StateBar({ items }: { items: Item[] }) {
  const { t } = useTranslation('findings')
  const n = (s: ReviewState) => items.filter((i) => i.state === s).length
  const words = REVIEW_STATES.filter((s) => n(s)).map((s) => `${t(`nr.state.${s}`)} ${fmt(n(s))}`).join(' · ')
  const tone: Record<ReviewState, string> = { you: 'bg-warn', confirm: 'bg-accent', checking: 'bg-accent/40', waiting: 'bg-rule-strong', undecided: 'bg-faint' }
  return (
    <span className="flex min-w-0 items-center gap-2" title={words}>
      <span aria-hidden className="flex h-1.5 w-20 shrink-0 gap-px overflow-hidden rounded-full bg-sunken">
        {REVIEW_STATES.map((s) => (n(s) ? <span key={s} className={tone[s]} style={{ flexGrow: n(s) }} /> : null))}
      </span>
      <span className="sr-only">{words}</span>
    </span>
  )
}

/** The AI's work in one line: what it is checking now (or why it cannot), and how much of this month's budget is left; on the right,
 *  the check of every device. */
function AiStatus({ counts }: { counts: PossibleCounts }) {
  const { t } = useTranslation('findings')
  const s = usePossibleCheck().data
  const config = useAiConfig().data
  const left = config?.monthly_budget ? Math.max(0, Math.round(100 - (config.month_used / config.monthly_budget) * 100)) : null
  const run = s?.run
  const parts: ReactNode[] = []
  if (s && !s.ready) parts.push(<Fragment key="no">{s.reason ?? t('possible.check.notReady')} <Link to="/settings/ai" className="link">{t('possible.check.setUp')}</Link></Fragment>)
  // a person's check runs while the automatic research rests: a running check is said first
  else if (run?.running) parts.push(<span key="run" role="status">{t(run.failed ? 'nr.ai.runningFailed' : 'nr.ai.running', { done: fmt(run.done), total: fmt(run.total), failed: fmt(run.failed) })}</span>)
  else if (s?.paused_until) parts.push(<span key="paused" role="status" className="text-warn">{t(run?.stopped ? 'nr.ai.paused' : 'nr.ai.pausedNoWhy', { when: fmtDateTime(s.paused_until), why: run?.stopped ?? '' })}</span>)
  else if (run?.finished_at) parts.push(<span key="last">{t(run.stopped ? 'nr.ai.stopped' : 'nr.ai.last', { date: fmtDate(run.finished_at), why: run.stopped })}</span>)
  else parts.push(<span key="idle">{t('nr.ai.idle')}</span>)
  // the AI's calls fail: say the last failure and where to fix it, instead of letting "checking" stand for work that is not getting done
  if (s?.ready && s.last_failure && (s.paused_until || (run?.failed ?? 0) > 0)) parts.push(
    <span key="fail" data-testid="ai-last-failure" title={s.last_failure.reason}>{t('nr.ai.lastFailure', { when: fmtDateTime(s.last_failure.at) })} <Link to="/settings/ai" className="link">{t('nr.ai.fix')}</Link></span>)
  if (left !== null) parts.push(<span key="budget" className={cn(left <= 20 && 'text-warn')}>{t('nr.ai.budget', { pct: left })}</span>)
  return (
    <div className="flex flex-wrap items-center justify-between gap-x-4 gap-y-2" data-testid="ai-status">
      <p className="flex flex-wrap items-center gap-x-1.5 text-meta text-muted">
        {parts.map((p, i) => <Fragment key={i}>{i ? <span aria-hidden className="text-faint">·</span> : null}{p}</Fragment>)}
      </p>
      {s?.ready ? <CheckPossible counts={counts} /> : null}
    </div>
  )
}

/** One CVE's detail (the drawer): why it is here in full, what the AI read and how, the pages; its answers in the footer. */
function RowDrawer({ it, onClose, onConfirm }: { it: Item | null; onClose: () => void; onConfirm: (r: PossibleRow) => void }) {
  const { t } = useTranslation('findings')
  const roles = useRoles()
  const cause = useCause()
  const reason = useReason()
  const r = it?.r
  const research = r ? researchOf(r.check) : null
  const url = r?.check ? evidenceUrl(r.check) : null
  return (
    <Drawer open={!!it} onOpenChange={(o) => { if (!o) onClose() }} title={r?.cve ?? ''} label={t('nr.drawer.label')}
      meta={r ? <span className="text-meta text-muted">{[r.device.name, r.software ? nameOf(r.software, '') : ''].filter(Boolean).join(' · ')}</span> : null}
      footer={it ? <><TextLink to={`/cve/${encodeURIComponent(it.r.cve)}`} className="mr-auto text-sm">{t('nr.drawer.cve')}</TextLink><RowAction it={it} onConfirm={onConfirm} />{it.state === 'checking' ? <>{it.r.checkable ? <CheckWithAiButton device={it.r.device.id} count={1} label={t('nr.check.now')} /> : null}{it.r.kind !== 'version_needed' ? <AnswerMenu r={it.r} /> : null}</> : null}</> : null}>
      {r && it ? (
        <>
          <DrawerSection title={t(`nr.state.${it.state}`)}>
            <div className="grid gap-1.5 text-sm">
              <p>{r.kind === 'version_needed' ? t('possible.cause.version_needed') : reason(r)}</p>
              {r.older_build ? <p data-testid="possible-older-build">{t(r.software?.version ? 'possible.olderBuild.tested' : 'possible.olderBuild.testedNoVersion', { builds: r.older_build.tested.join(', '), year: r.older_build.year, version: r.software?.version ?? '' })}</p> : null}
              {r.held ? <p data-testid="possible-held" data-reason={r.held.reason}>{heldLine(t, r.held)}</p>
                : cause(r) && it.state !== 'confirm' ? <p className="text-meta text-muted" data-testid="possible-cause" data-cause={r.cause}>{cause(r)}</p> : null}
            </div>
          </DrawerSection>
          {it.state === 'you' && platformChoices(r).length ? (
            <DrawerSection title={t('platform.drawerTitle')}>
              <PlatformSummary r={r} can={roles.operator} needRole={roles.needOperator} />
            </DrawerSection>
          ) : null}
          {r.check ? (
            <DrawerSection title={t('nr.drawer.read')}>
              <div className="grid gap-2 text-sm">
                <span className="w-fit"><CheckChip check={r.check} /></span>
                {r.check.quote ? <blockquote className="border-l-2 border-accent/40 pl-3 italic [overflow-wrap:anywhere]">“{r.check.quote}”</blockquote> : null}
                {url ? <TextLink href={url} className="w-fit text-meta">{t('review.source')}</TextLink> : null}
                {it.state === 'confirm' ? <ReviewFacts r={r} /> : null}
                {research ? <HowItDecided row={r} /> : <CheckDetails check={r.check} />}
              </div>
            </DrawerSection>
          ) : null}
        </>
      ) : null}
    </Drawer>
  )
}

/** The items under Needs you that are not CVE rows, the skipped ones shown on request. First the programs out of support, one item per
 *  program and release line over every device. Then one item per software line with no version: what to add, how many CVEs Vedette
 *  cannot check without it and the exploited ones that affect every version, never its CVEs one by one. Its one action sets the version
 *  (the device's own firmware: on the device's page). `devices`: name the devices (across devices), else the items speak of this one.
 *  `needle`: the search, in lower case. */
function Prompts({ ended, lines, devices, needle }: { ended: Ended[]; lines: WaitingLine[]; devices: boolean; needle: string }) {
  const { t } = useTranslation('findings')
  const roles = useRoles()
  const [editing, setEditing] = useState<WaitingLine | null>(null)
  const [showSkipped, setShowSkipped] = useState(false)
  const skipped = lines.filter((w) => w.skipped).length + ended.filter((e) => e.skipped).length
  const programs = ended.filter((e) => showSkipped || !e.skipped)
  return (
    <div className="grid gap-1" data-testid="version-waiting">
      {programs.length ? <EndedPrograms ended={programs} devices={devices} needle={needle} /> : null}
      {lines.filter((w) => showSkipped || !w.skipped).map((w) => {
        const sw = w.software?.name ?? t('nr.version.firmware')
        if (w.reason === 'windows_revision') return <WindowsRevisionLine key={`${w.device.id}|${w.software?.id ?? ''}`} w={w} devices={devices} onType={() => setEditing(w)} />
        return (
          <div key={`${w.device.id}|${w.software?.id ?? ''}`} className="flex flex-wrap items-start justify-between gap-x-4 gap-y-1 rounded-md border border-rule px-3 py-2 text-sm" data-testid="version-waiting-line">
            <span className="min-w-0 py-1">
              <span className="font-medium">{devices ? t('nr.version.lineOn', { software: sw, device: w.device.name }) : t('nr.version.line', { software: sw })}</span>{' '}
              {w.every_version.length ? <>{t('nr.version.cvesEvery', { count: w.count, n: fmt(w.count) })}{' '}
                {w.every_version.map((c, i) => <Fragment key={c}>{i ? ', ' : ''}<Link to={`/cve/${encodeURIComponent(c)}`} className="link">{c}</Link></Fragment>)}.</>
                : t('nr.version.cves', { count: w.count, n: fmt(w.count) })}
            </span>
            <span className="flex flex-wrap items-center gap-3">
              {w.software ? <Button size="sm" variant="primary" disabled={!roles.operator} title={roles.needOperator} aria-label={t('nr.version.addOf', { software: sw, device: w.device.name })} onClick={() => setEditing(w)}>{t('nr.version.add')}</Button>
                : <TextLink to={`/devices/${encodeURIComponent(w.device.id)}`} className="text-sm">{t('nr.version.openDevice')}</TextLink>}
              <SkipButton w={w} />
            </span>
          </div>
        )
      })}
      {skipped ? <button type="button" className="justify-self-start text-meta link" aria-expanded={showSkipped} onClick={() => setShowSkipped((v) => !v)}>
        {t(showSkipped ? 'nr.version.hideSkipped' : 'nr.version.showSkipped', { count: skipped })}</button> : null}
      {editing?.software ? <VersionDialog sw={{ id: editing.software.id, display: editing.software.name, version: null }} assetId={editing.device.id} deviceName={editing.device.name} onClose={() => setEditing(null)} /> : null}
    </div>
  )
}

/** The programs on a release line out of support: what that means said once, then a row each: the day it ended, the CVEs nothing
 *  decides behind their number (those a search names without a click), its device (several behind a toggle) and one Skip for all. */
function EndedPrograms({ ended, devices, needle }: { ended: Ended[]; devices: boolean; needle: string }) {
  const { t } = useTranslation('findings')
  return (
    <div className="rounded-md border border-rule text-sm" data-testid="support-ended">
      <p className="px-3 py-2"><span className="font-medium">{t('nr.ended.title')}</span> <span className="text-muted">{t('nr.ended.body')}</span></p>
      <ul>{ended.map((e) => <EndedRow key={`${e.software}|${e.line}|${e.cve ?? ''}`} e={e} devices={devices} needle={needle} />)}</ul>
    </div>
  )
}

function EndedRow({ e, devices, needle }: { e: Ended; devices: boolean; needle: string }) {
  const { t } = useTranslation('findings')
  const roles = useRoles()
  const skip = useSkipVersion()
  const [open, setOpen] = useState(false)
  const [listed, setListed] = useState(false)
  const software = endedName(e)
  const found = needle ? e.cves.filter((c) => c.toLowerCase().includes(needle)) : [] // the CVEs a search names, shown without a click
  const cves = found.length ? found : listed ? e.cves : []
  const send = (rows: Ended['devices'], on: boolean) => skip.mutate({ lines: rows.map((d) => ({ device: d.device.id, software: d.software.id })), skip: on },
    { onError: (err) => toast.error(errorText(err)) })
  // what the one button does: skip every installation not skipped yet, or bring them all back
  const rows = e.skipped ? e.devices : e.devices.filter((d) => !d.skipped)
  const device = (d: Ended['devices'][number]) => <Link to={`/devices/${encodeURIComponent(d.device.id)}?tab=possible`} className="link">{d.device.name}</Link>
  return (
    <li className="border-t border-rule px-3 py-1">
      <div className="flex items-center justify-between gap-x-4">
        <span className="flex min-w-0 flex-wrap items-center gap-x-3 py-1">
          <span className="font-medium">{software}</span>
          <span className="text-muted">{e.ended ? t('nr.ended.on', { day: fmtDate(e.ended) }) : t('nr.ended.record', { cve: e.cve })}</span>
          {found.length ? <span className="text-muted">{t('nr.ended.undecided', { count: e.cves.length, n: fmt(e.cves.length) })}</span>
            : <ExpandToggle open={listed} onToggle={() => setListed((o) => !o)} label={t('nr.ended.cvesOf', { count: e.cves.length, n: fmt(e.cves.length), software })}>{t('nr.ended.undecided', { count: e.cves.length, n: fmt(e.cves.length) })}</ExpandToggle>}
          {!devices ? null : e.devices.length === 1 ? device(e.devices[0]!)
            : <ExpandToggle open={open} onToggle={() => setOpen((o) => !o)} label={t('nr.ended.devicesOf', { count: e.devices.length, software })}>{t('nr.distro.devices', { count: e.devices.length })}</ExpandToggle>}
        </span>
        <Button size="sm" variant="ghost" className="shrink-0" disabled={!roles.operator} busy={skip.isPending} busyLabel={t('common:busy.saving')}
          title={roles.needOperator ?? (e.skipped ? undefined : t('nr.version.skipHint'))}
          aria-label={t(e.skipped ? 'nr.ended.unskipOf' : 'nr.ended.skipOf', { software })} onClick={() => send(rows, !e.skipped)}>
          {t(e.skipped ? 'nr.version.unskip' : 'nr.version.skip')}
        </Button>
      </div>
      <CveList all items={cves.map((cve) => ({ cve }))} label={t('nr.ended.undecidedOf', { software })} className="pb-1 pl-4" />
      {devices && open ? (
        <ul className="grid gap-1 pb-1 pl-4 text-meta text-muted">
          {e.devices.map((d) => (
            <li key={`${d.device.id}|${d.software.id}`} className="flex flex-wrap items-center gap-x-2">
              {device(d)}
              <span>{shortLine(d.software.name, d.software.version)}</span>
              <span>{t('nr.ended.undecided', { count: d.count, n: fmt(d.count) })}</span>
              {d.skipped && !e.skipped ? (
                <Button size="sm" variant="ghost" disabled={!roles.operator} title={roles.needOperator} busy={skip.isPending} busyLabel={t('common:busy.saving')} aria-label={t('nr.ended.unskipOn', { software, device: d.device.name })}
                  onClick={() => send([d], false)}>{t('nr.version.unskip')}</Button>
              ) : null}
            </li>
          ))}
        </ul>
      ) : null}
    </li>
  )
}

/** The CVEs checked again after updates that are already due, behind one toggle, whatever group is shown: per device and program,
 *  with the update they wait for. Opened by the link in By fix (#covered). */
function CheckedAgain({ rows, devices, byFix }: { rows: PossibleRow[]; devices: boolean; byFix: string }) {
  const { t } = useTranslation('findings')
  const { hash } = useLocation()
  const here = hash === '#covered' && rows.length > 0
  const [open, setOpen] = useState(false)
  const ref = useRef<HTMLDivElement>(null)
  useEffect(() => {
    if (!here) return
    setOpen(true)
    ref.current?.scrollIntoView?.({ block: 'start' })
  }, [here])
  if (!rows.length) return null
  return (
    <div ref={ref} id="covered" className="scroll-mt-4" data-testid="checked-again">
      <ExpandToggle open={open} onToggle={() => setOpen((o) => !o)} controls="possible-covered-list">{t('nr.update.toggle', { count: rows.length, n: fmt(rows.length) })}</ExpandToggle>
      <Collapse id="possible-covered-list" open={open} className="grid gap-2 pt-2 sm:pl-6">
        <CoveredLines rows={rows} withDevice={devices} />
        <TextLink to={byFix} className="w-fit text-sm">{t('nr.update.byFix')}</TextLink>
      </Collapse>
    </div>
  )
}

/** Skip a version prompt the person does not care about (it counts nowhere until a new exploited CVE reaches the line), or bring a
 *  skipped one back. */
function SkipButton({ w }: { w: WaitingLine }) {
  const { t } = useTranslation('findings')
  const roles = useRoles()
  const skip = useSkipVersion()
  const sw = w.software?.name ?? t('nr.version.firmware')
  return (
    <Button size="sm" variant="ghost" disabled={!roles.operator} busy={skip.isPending} busyLabel={t('common:busy.saving')}
      title={roles.needOperator ?? (w.skipped ? undefined : t('nr.version.skipHint'))}
      aria-label={t(w.skipped ? 'nr.version.unskipOf' : 'nr.version.skipOf', { software: sw, device: w.device.name })}
      onClick={() => skip.mutate({ lines: [{ device: w.device.id, software: w.software?.id ?? '' }], skip: !w.skipped }, { onError: (err) => toast.error(errorText(err)) })}>
      {t(w.skipped ? 'nr.version.unskip' : 'nr.version.skip')}
    </Button>
  )
}

/** A Windows line whose build a network read gave without its monthly update revision: which build, the releases it may be when the
 *  read cannot tell client from server, how many CVEs wait for the revision and the exploited ones by name. Two ways out: the agent
 *  (it reads the full build) or the full build a person types (winver shows it). */
function WindowsRevisionLine({ w, devices, onType }: { w: WaitingLine; devices: boolean; onType: () => void }) {
  const { t } = useTranslation('findings')
  const roles = useRoles()
  const sw = w.software?.name ?? 'Windows'
  return (
    <div className="flex flex-wrap items-start justify-between gap-x-4 gap-y-1 rounded-md border border-rule px-3 py-2 text-sm" data-testid="version-waiting-line">
      <span className="min-w-0 py-1">
        <span className="font-medium">{devices ? t('nr.windows.lineOn', { software: sw, device: w.device.name, build: w.build }) : t('nr.windows.line', { software: sw, build: w.build })}</span>{' '}
        {w.releases.length > 1 ? <>{t('nr.windows.either', { client: w.releases[0], server: w.releases[1] })}{' '}</> : null}
        {w.every_version.length ? <>{t('nr.windows.cvesExploited', { count: w.count, n: fmt(w.count) })}{' '}
          {w.every_version.map((c, i) => <Fragment key={c}>{i ? ', ' : ''}<Link to={`/cve/${encodeURIComponent(c)}`} className="link">{c}</Link></Fragment>)}.</>
          : t('nr.windows.cves', { count: w.count, n: fmt(w.count) })}
      </span>
      <span className="flex flex-wrap items-center gap-3">
        <TextLink to="/devices/setup?tab=agents" className="text-sm">{t('nr.windows.agent')}</TextLink>
        {w.software ? <Button size="sm" variant="primary" disabled={!roles.operator} title={roles.needOperator ?? t('nr.windows.typeHint')} aria-label={t('nr.windows.typeOf', { device: w.device.name })} onClick={onType}>{t('nr.windows.type')}</Button> : null}
        <SkipButton w={w} />
      </span>
    </div>
  )
}

/** One count line per (distribution, release): the CVEs the distribution has not assessed yet, no severity, no answers. One click
 *  opens the packages they are in, by count. `devices`: say on how many devices (across devices), else the line speaks of this device. */
function DistroCountLines({ groups, devices }: { groups: DistroGroup[]; devices: boolean }) {
  const { t } = useTranslation('findings')
  const [open, setOpen] = useState<Set<string>>(new Set())
  const toggle = (k: string) => setOpen((s) => { const n = new Set(s); if (n.has(k)) n.delete(k); else n.add(k); return n })
  return (
    <div className="grid gap-1" data-testid="distro-waiting">
      {groups.filter((g) => g.rows > 0).map((g) => {
        const key = `${g.distribution} ${g.release}`
        const isOpen = open.has(key)
        // the exploited ones are rows of their own: each CVE is counted once
        const left = g.count - g.exploited
        // each package's exploited CVEs are rows of their own too: a package with none left is not named
        const packages = g.packages.map((p) => ({ name: p.name, left: p.count - p.exploited })).filter((p) => p.left > 0).sort((x, y) => y.left - x.left)
        const cves = t('nr.distro.cves', { count: left, n: fmt(left) })
        return (
          <div key={key} className="rounded-md border border-rule px-3 py-2 text-sm" data-testid="distro-waiting-line">
            <div className="flex items-start gap-1">
              <ExpandToggle open={isOpen} onToggle={() => toggle(key)} label={t('nr.distro.toggle', { distro: g.distribution, release: g.release })} />
              <span className="min-w-0 py-1">{devices ? t('nr.distro.across', { distro: g.distribution, release: g.release, cves, devices: t('nr.distro.devices', { count: g.device_count }) })
                : t('nr.distro.line', { distro: g.distribution, release: g.release, cves })}</span>
            </div>
            {isOpen ? (
              <div className="mt-1 grid gap-1 pl-9 text-meta text-muted">
                {devices && g.devices.length ? (
                  <p>{g.devices.map((d, i) => <Fragment key={d.id}>{i ? ' · ' : ''}<Link to={`/devices/${encodeURIComponent(d.id)}?tab=possible`} className="link">{d.name}</Link></Fragment>)}
                    {g.devices_more ? ` · ${t('nr.distro.more', { n: fmt(g.devices_more) })}` : ''}</p>
                ) : null}
                {devices ? <p>{t('nr.distro.daily', { distro: g.distribution })}</p> : null}
                <p>{packages.map((p) => `${p.name} ${fmt(p.left)}`).join(' · ')}{g.packages_total > g.packages.length ? ` · ${t('nr.distro.more', { n: fmt(g.packages_total - g.packages.length) })}` : ''}</p>
              </div>
            ) : null}
          </div>
        )
      })}
    </div>
  )
}

/** One software line of a device: its name and short version, its CVEs in the state shown; under them, the input that decides them
 *  (the version, the system, the package release) and the answers for all of them. */
function LineGroup({ l, open, onToggle, openId, onOpen, onConfirm }: { l: Line; open: boolean; onToggle: () => void; openId: string; onOpen: (it: Item) => void; onConfirm: (rows: PossibleRow[]) => void }) {
  const { t } = useTranslation('findings')
  const roles = useRoles()
  const short = useShortReason()
  const [input, setInput] = useState<Exclude<LineInput, null> | null>(null)
  const [mitigating, setMitigating] = useState(false)
  const [shown, setShown] = useState(FIRST)
  // what the person sees here is what a bulk answer names; an AI answer is accepted or rejected, never answered over
  const seen = l.items.filter((i) => i.state !== 'confirm').map((i) => i.r)
  const questions = questionsOf(seen)
  const affected = verdictRows(l.items, 'affected')
  const notAffected = verdictRows(l.items, 'not_affected')
  const sw = l.line.software
  const title = sw ? shortLine(sw.name, sw.version) : t('possible.theSoftware')
  const full = nameOf(sw, t('possible.theSoftware'))
  const asks = l.items.filter((i) => i.state === 'you').map((i) => i.r)
  const need = asks.length ? inputOf({ ...l.line, rows: asks }) : null
  // the severity comes from the rows that are not waiting; an exploited row marks its line wherever it waits
  const exploited = l.items.filter((i) => i.r.exploited).length
  // a platform question opens in the list's host: the line leaves the list once it is answered, the dialog stays on the result
  const ask = usePlatformAsk()
  const askFor = (n: Exclude<LineInput, null>) => (n === 'platform' && ask ? ask.ask(l.line.rows) : setInput(n))
  return (
    <FixRow title={title} note={<span title={full}>{[full !== title ? full : '', exploited ? t('possible.line.exploited', { count: exploited }) : ''].filter(Boolean).join(' · ')}</span>}
      status={exploited ? 'exploited' : 'update_recommended'} severity={severityOf(l.items)} count={l.items.length} open={open} onToggle={onToggle}>
      {l.items.slice(0, shown).map((it) => (
        <CveRow key={rowKey(it.r)} cve={it.r.cve} label={t('nr.openOf', { cve: it.r.cve })} status={it.r.exploited ? 'exploited' : 'update_recommended'} severity={it.r.severity}
          note={it.r.distro_pending && it.r.exploited ? <span className="whitespace-normal">{short(it.r, it.state)}</span> : short(it.r, it.state)} active={openId === rowKey(it.r)} onOpen={() => onOpen(it)} action={<RowAction it={it} onConfirm={(r) => onConfirm([r])} />} />
      ))}
      {l.items.length > FIRST ? <ShowMore shown={Math.min(shown, l.items.length)} total={l.items.length} expanded={shown > FIRST} onAll={() => setShown(l.items.length)} onMore={() => setShown(l.items.length)} onFewer={() => setShown(FIRST)} /> : null}
      {need || (sw && seen.length) || affected.length || notAffected.length ? (
        <ListActions>
          {affected.length ? <Button size="sm" variant="primary" disabled={!roles.admin} title={roles.needAdmin} aria-label={t('nr.acceptAffectedOf', { count: affected.length, software: full, device: l.line.device.name })} onClick={() => onConfirm(affected)}>{t('nr.acceptAffected', { count: affected.length })}</Button> : null}
          {notAffected.length ? <Button size="sm" variant="primary" disabled={!roles.operator} title={roles.needOperator} aria-label={t('nr.acceptNotOf', { count: notAffected.length, software: full, device: l.line.device.name })} onClick={() => onConfirm(notAffected)}>{t('nr.acceptNot', { count: notAffected.length })}</Button> : null}
          {need ? <Button size="sm" variant="primary" disabled={!roles.operator} title={roles.needOperator} aria-label={t(`possible.line.${need}Of`, { software: full, device: l.line.device.name })} onClick={() => askFor(need)}>{t(`possible.line.${need}`)}</Button> : null}
          {/* the input may be one the person cannot give (an old device whose version nobody can read): the attack path blocked is
              an answer of its own, recorded as affected and checked, never a "not affected" */}
          {need && sw ? <Button size="sm" disabled={!roles.admin} title={roles.needAdmin} aria-label={t('mitigate.lineOf', { software: full, device: l.line.device.name })} onClick={() => setMitigating(true)}>{t('mitigate.menu')}</Button> : null}
          {sw && seen.length ? <BulkMenu device={l.line.device} line={{ id: sw.id, name: full }} questions={questions} count={seen.length} text={t('nr.answerAll', { count: seen.length })} /> : null}
        </ListActions>
      ) : null}
      {input ? <LineInputDialog l={l.line} input={input} onClose={() => setInput(null)} /> : null}
      {mitigating && sw ? <MitigateDialog device={l.line.device} line={{ id: sw.id }} questions={questions} what={full} count={seen.length} onClose={() => setMitigating(false)} /> : null}
    </FixRow>
  )
}

/** One device: its summary row (name, kind, address, the bar of its states, Check with AI, Confirm N answers) opening onto its lines. */
function DeviceGroup({ d, picked, isOpen, toggle, openId, onOpen, onConfirm, onSeeAnswers }: { d: Device; picked: ReviewState; isOpen: (k: string) => boolean; toggle: (k: string) => void; openId: string; onOpen: (it: Item) => void; onConfirm: (rows: PossibleRow[]) => void
  /** Shows the device's AI answers: the filter on them, the device open. */
  onSeeAnswers: () => void }) {
  const { t } = useTranslation('findings')
  const roles = useRoles()
  const answers = d.all.filter((i) => i.state === 'confirm').map((i) => i.r)
  const notAffected = verdictRows(d.all, 'not_affected')
  const seen = d.items.filter((i) => i.state !== 'confirm').map((i) => i.r)
  const checkable = d.all.filter((i) => i.state !== 'confirm' && i.r.checkable).length
  const key = `device:${d.device.id}`
  const exploited = d.items.filter((i) => i.r.exploited).length
  return (
    <DeviceRow icon={kindIcon(d.device.kind)} name={d.device.name} to={`/devices/${encodeURIComponent(d.device.id)}?tab=possible`} kind={kindLabel(d.device.kind)} address={d.device.ip}
      status={exploited ? 'exploited' : undefined} severity={severityOf(d.items)} count={d.items.length}
      tags={<NotAddedChip asset={{ approved: d.device.added, ignored: d.device.ignored }} />}
      aside={<StateBar items={d.all} />}
      actions={<>
        {/* a device nobody added yet: its Add device and Ignore, as By device and By fix offer them */}
        {!d.device.added && !d.device.ignored && !d.device.public ? <NotAdded asset={asAsset(d.device)} findings={d.items.length} /> : null}
        <CheckWithAiButton device={d.device.id} count={checkable} />
        {/* an action applies to the rows it sits over: the answers are accepted where they are shown; under another state the button
            only leads to them, so nothing is accepted unseen */}
        {picked === 'confirm' ? notAffected.length ? <Button size="sm" variant="primary" disabled={!roles.operator} title={roles.needOperator} aria-label={t('nr.acceptNotOn', { count: notAffected.length, device: d.device.name })} onClick={() => onConfirm(notAffected)}>{t('nr.acceptNot', { count: notAffected.length })}</Button> : null
          : answers.length ? <Button size="sm" onClick={onSeeAnswers}>{t('nr.seeAnswers', { count: answers.length })}</Button> : null}
      </>}
      open={isOpen(key)} onToggle={() => toggle(key)} toggleLabel={t('possible.toggleDevice', { device: d.device.name })}>
      {d.lines.map((l) => <LineGroup key={l.key} l={l} open={isOpen(l.key)} onToggle={() => toggle(l.key)} openId={openId} onOpen={onOpen} onConfirm={onConfirm} />)}
      {d.lines.length > 1 && seen.length ? <ListActions><BulkMenu device={d.device} line={null} questions={questionsOf(seen)} count={seen.length} text={t('nr.answerAllOn', { count: seen.length, device: d.device.name })} /></ListActions> : null}
    </DeviceRow>
  )
}

/** The group chips: an empty one is hidden, the picked one stays; Needs you stays reachable while something in it is skipped. The
 *  counts are the server's (the CVEs checked again after an update are in none). */
const chipsOf = (counts: PossibleCounts, picked: ReviewState, t: (k: string) => string) =>
  REVIEW_STATES.filter((s) => counts.groups[s] || s === picked || (s === 'you' && hasSkipped(counts)))
    .map((s) => ({ value: s, label: t(`nr.state.${s}`), count: counts.groups[s], title: t(`nr.stateHint.${s}`) }))

/** The tab. `show`: the state in the URL (the person's choice), else Needs you or the first state with something in it. `finding`
 *  and `onOpenFinding`: the finding drawer of the page, where a public target's CVE opens. */
export function NeedsReview({ show, onShow, device = '', finding = '', onOpenFinding }: { show: string | null; onShow: (s: ReviewState) => void; device?: string; finding?: string; onOpenFinding: (id: string) => void }) {
  const roles = useRoles() // confirming needs Operator (POST /findings/review/confirm)
  const { t } = useTranslation('findings')
  const q = useAllPossible({ device: device || undefined })
  const review = useReview()
  const publicRows = usePublicReview().data?.items.filter((r) => !device || r.device.id === device).length ?? 0
  const [search, setSearch] = useState('')
  const [open, setOpen] = useState<Set<string>>(new Set())
  const [detail, setDetail] = useState<Item | null>(null)
  const [confirming, setConfirming] = useState<PossibleRow[] | null>(null)
  const toggle = (k: string) => setOpen((s) => { const n = new Set(s); if (n.has(k)) n.delete(k); else n.add(k); return n })
  const groups = q.data?.counts.distro_waiting ?? EMPTY_GROUPS
  const lines = q.data?.counts.version_waiting ?? EMPTY_WAITING
  const ended = q.data?.counts.support_ended ?? EMPTY_ENDED
  const all = useMemo(() => itemsOf(q.data?.items ?? [], (review.data?.items ?? []).filter((r) => r.check && (!device || r.device.id === device)), groups), [q.data, review.data, device, groups])
  const picked = pickedOf(show, q.data?.counts)
  const needle = search.trim().toLowerCase()
  const shownLines = picked === 'you' ? waitingMatches(lines, needle) : EMPTY_WAITING
  const shownEnded = picked === 'you' ? endedMatches(ended, needle) : EMPTY_ENDED
  const prompts = shownLines.some((w) => !w.skipped) || shownEnded.some((e) => !e.skipped)
  const later = (q.data?.items ?? []).filter((r) => r.group === 'update' && (!needle || textOf(r, t).includes(needle)))
  const notAffected = verdictRows(all, 'not_affected')
  const devices = useMemo<Device[]>(() => {
    const byDevice = new Map<string, Device>()
    for (const it of all) {
      let d = byDevice.get(it.r.device.id)
      if (!d) { d = { device: it.r.device, items: [], all: [], lines: [] }; byDevice.set(it.r.device.id, d) }
      d.all.push(it)
      if (it.state === picked && (!needle || textOf(it.r, t).includes(needle))) d.items.push(it)
    }
    const out = [...byDevice.values()].filter((d) => d.items.length)
    for (const d of out) {
      const state = new Map(d.items.map((i) => [rowKey(i.r), i]))
      d.lines = linesOf(d.items.map((i) => i.r)).map((line) => ({ key: `line:${line.key}`, line, items: line.rows.map((r) => state.get(rowKey(r))!) }))
    }
    const exploited = (d: Device) => d.items.filter((i) => i.r.exploited).length
    return out.sort((a, b) => exploited(b) - exploited(a) || b.items.length - a.items.length || a.device.name.localeCompare(b.device.name))
  }, [all, picked, needle, t])
  return (
    <PlatformAskHost rows={q.data?.items ?? []}>
    <section id="possible" aria-label={t('tabs.review')} className="grid scroll-mt-4 gap-3">
      <QueryState query={q}>
        {(data) => (
          <>
            <AiStatus counts={data.counts} />
            <ListToolbar label={t('nr.filters')} searchEnd search={{ value: search, onChange: setSearch, label: t('nr.search'), placeholder: t('nr.search') }}
              actions={picked === 'confirm' && notAffected.length > 1 ? <Button size="sm" variant="primary" disabled={!roles.operator} title={roles.needOperator} onClick={() => setConfirming(notAffected)}>{t('nr.confirmAll', { count: notAffected.length })}</Button> : undefined}>
              <FilterChips required label={t('nr.states')} value={picked} onChange={(v) => onShow(v as ReviewState)} options={chipsOf(data.counts, picked, t)} />
            </ListToolbar>
            {shownLines.length || shownEnded.length ? <Prompts ended={shownEnded} lines={shownLines} devices={!device} needle={needle} /> : null}
            {picked === 'confirm' && review.isPending ? <ListSkeleton /> : devices.length ? (
              <ListTable label={t(`nr.state.${picked}`)} devices={false}>
                <ListHead first={t('open.colDevice')} devices="" count={t('open.colCount')} />
                {devices.map((d) => <DeviceGroup key={d.device.id} d={d} picked={picked} isOpen={(k) => open.has(k)} toggle={toggle} openId={detail ? rowKey(detail.r) : ''} onOpen={setDetail} onConfirm={setConfirming}
                  onSeeAnswers={() => {
                    // the device and its lines open on the suggestions, so they are in view at once
                    const rows = d.all.filter((i) => i.state === 'confirm').map((i) => i.r)
                    setSearch('')
                    setOpen((o) => new Set([...o, `device:${d.device.id}`, ...linesOf(rows).map((l) => `line:${l.key}`)]))
                    onShow('confirm')
                  }} />)}
              </ListTable>
            ) : prompts ? null
              : needle ? <EmptyState icon={Search} title={t('open.noMatch')} action={<Button size="sm" onClick={() => setSearch('')}>{t('open.clear')}</Button>} />
              : picked === 'waiting' && groups.length ? null
              // nothing of the box's own to review, but public CVEs below: "nothing to review" would say otherwise; the waiting groups and
              // the lines with no version are the box's own
              : all.length || groups.length || lines.length || ended.length || !publicRows
                ? <EmptyState icon={Inbox} title={t(all.length || groups.length || lines.some((w) => !w.skipped) || ended.some((e) => !e.skipped) ? `nr.empty.${picked}` : 'nr.empty.all')} /> : null}
            {/* under the exploited rows of the group; with nothing else to review, under "Nothing needs you" */}
            {!needle && groups.length && (picked === 'waiting' || !all.length) ? <DistroCountLines groups={groups} devices={!device} /> : null}
            <CheckedAgain rows={later} devices={!device} byFix="/findings?tab=open" />
          </>
        )}
      </QueryState>
      <PublicReview search={search} device={device} activeId={finding} onOpen={onOpenFinding} />
      {device ? <Settled device={device} /> : null}
      <RowDrawer it={detail} onClose={() => setDetail(null)} onConfirm={(r) => setConfirming([r])} />
      {confirming ? <ConfirmDialog rows={confirming} acknowledged={false} onClose={() => setConfirming(null)} onDone={() => { setConfirming(null); setDetail(null) }} /> : null}
    </section>
    </PlatformAskHost>
  )
}

/**
 * A device's CVEs Vedette could not decide, on the device's page: the same four states and rows as Needs review, one device, so its
 * software lines come first (each opening onto its CVE rows, one line each) and every explanation is in the CVE's drawer. The page's
 * header starts the check ("Check with AI"); here only a running check's progress, and the last check's outcome when it decided
 * something. Then what Vedette settled not affected from the vendor's advisory.
 */
export function DeviceNeedsReview({ assetId }: { assetId: string }) {
  const roles = useRoles() // confirming needs Operator (POST /findings/review/confirm)
  const { t } = useTranslation('findings')
  const q = useAllPossible({ device: assetId })
  const review = useReview()
  const [show, setShow] = useState<ReviewState | null>(null)
  const [search, setSearch] = useState('')
  const [open, setOpen] = useState<Set<string>>(new Set())
  const [detail, setDetail] = useState<Item | null>(null)
  const [confirming, setConfirming] = useState<PossibleRow[] | null>(null)
  useScrollHere(!!q.data)
  const toggle = (k: string) => setOpen((s) => { const n = new Set(s); if (n.has(k)) n.delete(k); else n.add(k); return n })
  const groups = q.data?.counts.distro_waiting ?? EMPTY_GROUPS
  const waiting = q.data?.counts.version_waiting ?? EMPTY_WAITING
  const ended = q.data?.counts.support_ended ?? EMPTY_ENDED
  const all = useMemo(() => itemsOf(q.data?.items ?? [], (review.data?.items ?? []).filter((r) => r.check && r.device.id === assetId), groups), [q.data, review.data, assetId, groups])
  const picked = pickedOf(show, q.data?.counts)
  const needle = search.trim().toLowerCase()
  const shownLines = picked === 'you' ? waitingMatches(waiting, needle) : EMPTY_WAITING
  const shownEnded = picked === 'you' ? endedMatches(ended, needle) : EMPTY_ENDED
  const later = (q.data?.items ?? []).filter((r) => r.group === 'update' && (!needle || textOf(r, t).includes(needle)))
  const notAffected = verdictRows(all, 'not_affected')
  const prompts = waiting.length > 0 || ended.length > 0
  const lines = useMemo<Line[]>(() => {
    const items = all.filter((i) => i.state === picked && (!needle || textOf(i.r, t).includes(needle)))
    const state = new Map(items.map((i) => [rowKey(i.r), i]))
    const exploited = (l: Line) => l.items.filter((i) => i.r.exploited).length
    return linesOf(items.map((i) => i.r)).map((line) => ({ key: `line:${line.key}`, line, items: line.rows.map((r) => state.get(rowKey(r))!) }))
      .sort((a, b) => exploited(b) - exploited(a) || b.items.length - a.items.length)
  }, [all, picked, needle, t])
  if (!q.data) return null
  return (
    <PlatformAskHost rows={q.data?.items ?? []}>
    <section id="possible" aria-label={t('possible.title')} className="grid gap-3">
      {all.length || groups.length || prompts || later.length ? (
        <>
          {/* the page's tab names the list (as Findings' Needs review tab does): no heading of its own */}
          <div className="flex flex-wrap items-center justify-end gap-x-4 gap-y-1">
            <CheckProgressNow />
          </div>
          <CheckRunLine />
          {all.length || prompts ? <>
          <ListToolbar label={t('nr.filters')} searchEnd search={{ value: search, onChange: setSearch, label: t('nr.search'), placeholder: t('nr.search') }}
            actions={picked === 'confirm' && notAffected.length > 1 ? <Button size="sm" variant="primary" disabled={!roles.operator} title={roles.needOperator} onClick={() => setConfirming(notAffected)}>{t('nr.confirmAll', { count: notAffected.length })}</Button> : undefined}>
            <FilterChips required label={t('nr.states')} value={picked} onChange={(v) => setShow(v as ReviewState)} options={chipsOf(q.data.counts, picked, t)} />
          </ListToolbar>
          {shownLines.length || shownEnded.length ? <Prompts ended={shownEnded} lines={shownLines} devices={false} needle={needle} /> : null}
          {lines.length ? (
            <ListTable label={t(`nr.state.${picked}`)} devices={false}>
              <ListHead first={t('possible.colProduct')} devices="" count={t('open.colCount')} />
              {lines.map((l) => <LineGroup key={l.key} l={l} open={open.has(l.key)} onToggle={() => toggle(l.key)} openId={detail ? rowKey(detail.r) : ''} onOpen={setDetail} onConfirm={setConfirming} />)}
            </ListTable>
          ) : shownLines.length || shownEnded.length || picked === 'waiting' && groups.length && !needle ? null
            : <EmptyState icon={Search} title={t('open.noMatch')} action={<Button size="sm" onClick={() => setSearch('')}>{t('open.clear')}</Button>} />}
          </> : <p className="text-sm text-muted">{t('nr.empty.you')}</p>}
          {!needle && groups.length && (picked === 'waiting' || !all.length) ? <DistroCountLines groups={groups} devices={false} /> : null}
          <CheckedAgain rows={later} devices={false} byFix="?tab=findings" />
        </>
      ) : null}
      <Settled device={assetId} />
      <RowDrawer it={detail} onClose={() => setDetail(null)} onConfirm={(r) => setConfirming([r])} />
      {confirming ? <ConfirmDialog rows={confirming} acknowledged={false} onClose={() => setConfirming(null)} onDone={() => { setConfirming(null); setDetail(null) }} /> : null}
    </section>
    </PlatformAskHost>
  )
}
