// Possible findings (S-MIT-1): the CVEs of software a device runs that Vedette cannot decide (GET /findings/possible). They are
// counted apart from the open findings ("158 open findings · 16 possible") and shown after them: in By device one row per device,
// in By fix one row per product and version, on the device page the device's software lines. Each software line says the one input
// that would decide its CVEs (the version, the system, the package release) and each CVE says in plain words why it is undecided,
// with one answer menu (Affected, Not affected, Mitigated, Accept the risk), and one sentence names its cause (what would decide it). "Check N
// possible" reads the CVEs' vendor advisories on the box first and asks the AI only about the rest; with an AI provider set up, the box
// also does this by itself after each match pass. The AI reads the vendor's statement for the release line: affected (its quote found
// in the page) opens a finding labelled "Read by AI from <host>" that a person rejects in one click; not affected from the vendor's own
// page settles the CVE, except an exploited one, which a person confirms. What is settled is listed under "Checked, not affected", and a
// person can still say it is affected.
import { Fragment, useEffect, useMemo, useRef, useState, type ReactNode } from 'react'
import { Link, useLocation, useNavigate } from 'react-router'
import { useTranslation } from 'react-i18next'
import type { TFunction } from 'i18next'
import { toast } from 'sonner'
import { Bot, ChevronDown, ExternalLink, MoreHorizontal, ShieldCheck, Users, type LucideIcon } from 'lucide-react'
import { Collapse } from '@/components/ui/collapse'
import { ExpandToggle, ListRow, RowList } from '@/components/common/ListParts'
import { InfoTip } from '@/components/common/InfoTip'
import { TextLink } from '@/components/common/TextLink'
import { Notice } from '@/components/common/PageHeader'
import { SeverityBadge, StatusBadge } from '@/components/common/status'
import { Button } from '@/components/ui/button'
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuTrigger } from '@/components/ui/dropdown-menu'
import { fmtDate, fmtDateTime } from '@/lib/format'
import { useCan } from '@/lib/session'
import { Tag } from '@/components/common/Tag'
import { useQueryClient } from '@tanstack/react-query'
import { useDevice } from '@/features/inventory/api'
import { VersionDialog } from '@/features/inventory/VersionDialog'
import { useAiConfig } from '@/features/ai/api'
import { useAllPossible, useAnswer, useAnswered, useConfirmIdentity, useConfirmProposal, useIgnoreQuestions, usePossibleCheck, useRejectIdentity, useRejectProposal, useStartPossibleCheck, useUnanswer, useUnconfirmIdentity } from './api'
import { AcceptRiskDialog } from './AcceptRiskDialog'
import { MitigateDialog } from './Mitigate'
import { AskDialog, type AskDone } from './AskDialog'
import { combineOutcomes, outcomeDone, useOutcomeWords, type OutcomeDevice } from '@/components/common/ActionResult'
import type { Outcome } from '@/lib/outcome'
import type { WithOutcome } from '@/lib/outcomeFollow'
import { PAGE_MAX } from './contract'
import { linkLabels } from './links'
import { DeviceLine, useDeviceRow } from './parts'
import { communityOf, isCommunity, pagesRead, researchOf } from './research'
import type { AiIdentity, AnsweredQuestion, DeviceRef, PossibleCheck, PossibleCheckRun, PossibleCounts, PossibleRow, SoftwareRef } from './types'
import { errorText, UserError } from '@/lib/errorText'
import { platformChoices, platformGroup, PlatformDialog } from './PlatformQuestion'

/** At most this many evidence identities are checked per click (the server's limit). */
export const CHECK_MAX = 40
/** A software line shows this many CVEs before "Show all". */
const FIRST = 8

// ---- grouping

/** A row's key: a version_needed question carries several CVEs under one id. */
export const rowKey = (r: PossibleRow) => `${r.id}|${r.cve}`
/** One software line of one device and its possible CVEs, in the server's order (exploited first). */
export type PossibleLine = { key: string; device: DeviceRef; software: SoftwareRef | null; rows: PossibleRow[] }
/** The possible CVEs of one device, by software line. */
export type PossibleDevice = { device: DeviceRef; lines: PossibleLine[]; rows: PossibleRow[] }
export function linesOf(rows: PossibleRow[]): PossibleLine[] {
  const m = new Map<string, PossibleLine>()
  for (const r of rows) {
    const key = `${r.device.id}|${r.software?.id ?? r.id}`
    let l = m.get(key)
    if (!l) { l = { key, device: r.device, software: r.software, rows: [] }; m.set(key, l) }
    l.rows.push(r)
  }
  return [...m.values()]
}
export function devicesOf(rows: PossibleRow[]): PossibleDevice[] {
  const m = new Map<string, PossibleDevice>()
  for (const l of linesOf(rows)) {
    let d = m.get(l.device.id)
    if (!d) { d = { device: l.device, lines: [], rows: [] }; m.set(l.device.id, d) }
    d.lines.push(l)
    d.rows.push(...l.rows)
  }
  // the device with the most exploited possible CVEs first, then the most CVEs, then the name
  return [...m.values()].sort((a, b) => exploitedOf(b.rows) - exploitedOf(a.rows) || b.rows.length - a.rows.length || a.device.name.localeCompare(b.device.name))
}
/** The device page's possible findings: where a device named in a possible list leads. */
const possibleOf = (device: string) => `/devices/${encodeURIComponent(device)}?tab=possible`
const exploitedOf = (rows: PossibleRow[]) => rows.filter((r) => r.exploited).length
const proposalsOf = (rows: PossibleRow[]) => rows.filter((r) => r.state === 'proposal').length
export const nameOf = (sw: SoftwareRef | null, fallback: string) => (sw ? (sw.version ? `${sw.name} ${sw.version}` : sw.name) : fallback)

// heldLine says when the automatic reading reads a held CVE again, or that it waits for a person (its tries are used up); a request
// the provider refused is tried again after the next update.
export function heldLine(t: TFunction, held: { until: string | null; reason: string }): string {
  if (!held.until && held.reason === 'request_refused') return t('possible.held.lineRefused')
  const reason = t(`possible.held.reason.${held.reason}`)
  return held.until ? t('possible.held.line', { when: fmtDateTime(held.until), reason }) : t('possible.held.linePerson', { reason })
}

export function useRoles() {
  const { t } = useTranslation('findings')
  const operator = useCan('operator')
  const admin = useCan('admin')
  return {
    operator, admin,
    needOperator: operator ? undefined : t('common:needRole', { role: t('common:role.operator') }),
    needAdmin: admin ? undefined : t('common:needRole', { role: t('common:role.admin') }),
  }
}

// ---- small parts

/** A small label next to a CVE: what a check of its advisories says (AI checked, a proposal's verdict and class). */
export function Chip({ tone, icon, children, title }: { tone: 'accent' | 'off' | 'ok'; icon?: LucideIcon; children: string; title?: string }) {
  return <Tag tone={tone === 'off' ? 'neutral' : tone} icon={icon} title={title}>{children}</Tag>
}

/** The CVE is on an exploited list: the same badge as an exploited finding's. */
export function ExploitedChip() {
  return <StatusBadge code="exploited" />
}

/** What a check of the row's advisories says, as one short chip ("Not affected", "AI: affected", "Unsure"), with where it comes from
 *  as a meta line beside it ("Vendor advisory", "AI read fortinet.com"). The model is in the check's details, never on the row.
 *  Nothing when the row has no check. */
export function CheckChip({ check }: { check: PossibleCheck | null }) {
  const { t } = useTranslation('findings')
  if (!check) return null
  const rd = check.reading
  const withMeta = (chip: ReactNode, meta: string) => (
    <span className="inline-flex flex-wrap items-center gap-x-1.5">{chip}<span className="text-meta text-muted">{meta}</span></span>
  )
  if (rd) {
    const host = rd.host ?? t('possible.chip.theRecord')
    const read = t('possible.chip.aiReadMeta', { host })
    if (check.rejected) return withMeta(<Chip tone="off" icon={Bot}>{t('possible.chip.readRejected')}</Chip>, read)
    if (check.verdict === 'not_affected') return withMeta(<Chip tone={check.confidence ? 'ok' : 'off'} icon={Bot}>{t('possible.chip.readNotAffected')}</Chip>, read)
    if (check.verdict === 'affected') return withMeta(<Chip tone="accent" icon={Bot}>{t('possible.chip.readAffected')}</Chip>, read)
    if (rd.status === 'not_affected' && !rd.vendor_page && rd.quote_found) return withMeta(<Chip tone="off" icon={Bot}>{t('possible.chip.readThirdParty')}</Chip>, t('possible.chip.thirdPartyMeta', { host }))
    return rd.quote_found ? withMeta(<Chip tone="off" icon={Bot}>{t('possible.chip.readUndecided')}</Chip>, read)
      : withMeta(<Tag tone="warn" icon={Bot}>{t('possible.chip.readUnverified')}</Tag>, read)
  }
  if (check.decided_by !== 'ai') return withMeta(<Chip tone={check.verdict === 'not_affected' ? 'ok' : 'off'} icon={ShieldCheck}>{t(`possible.chip.advisory_${check.verdict}`)}</Chip>, t('possible.chip.vendorAdvisory'))
  if (check.rejected) return <Chip tone="off" icon={Bot}>{t('possible.chip.rejected')}</Chip>
  if (check.verdict === 'unsure') return <Chip tone="off" icon={Bot}>{t('possible.chip.unsure')}</Chip>
  return <Chip tone="accent" icon={Bot}>{t(`possible.chip.proposal_${check.verdict}_${check.confidence ?? 'likely'}`)}</Chip>
}

/** "AI checked" on a finding or an answer a person confirmed from an AI proposal; the check (its reason, quote, pages and model) is
 *  behind the info icon. A finding the AI's reading opened says "Read by AI from <host>" and has its one-click Reject. */
export function AiCheckedBadge({ check }: { check: PossibleCheck }) {
  const { t } = useTranslation('findings')
  if (check.reading) return <AiReadBadge check={check} />
  return (
    <span className="inline-flex items-center gap-1" data-testid="ai-checked">
      <Chip tone="accent" icon={Bot}>{t('possible.aiChecked')}</Chip>
      <InfoTip topic={t('possible.aiCheckedTopic')}><CheckDetails check={check} /></InfoTip>
    </span>
  )
}

/** "From the community": the one chip of a finding or an answer that rests on research other Vedette boxes shared. */
export function CommunityChip() {
  const { t } = useTranslation('findings')
  return <Chip tone="accent" icon={Users} title={t('foundByAi.communityChipTitle')}>{t('review.community')}</Chip>
}

/** Under a community chip: how many boxes shared the research and whether its quote is on the vendor's own site (said only for a quote on
 *  a page; one from the CVE record says neither). Nothing for any other reading. */
export function CommunityMeta({ check }: { check: PossibleCheck }) {
  const { t } = useTranslation('findings')
  const c = communityOf(check)
  if (!c) return null
  const parts = [t('review.communityBy', { count: c.contributors })]
  if (check.reading?.host) parts.push(t(c.vendor_domain ? 'review.communityVendor' : 'review.communityOther'))
  return <span className="text-meta text-muted" data-testid="community-meta">{parts.join(' · ')}</span>
}

/** "Read by AI from <host>" on a finding the AI's reading of the vendor's statement opened: the reading behind the info icon. A reading
 *  other Vedette boxes shared says "From the community" instead, with who shared it and where its quote is. Its Reject is AiReadReject,
 *  among the page's actions. */
function AiReadBadge({ check }: { check: PossibleCheck }) {
  const { t } = useTranslation('findings')
  const host = check.reading?.host ?? t('possible.chip.theRecord')
  const community = isCommunity(check)
  return (
    <span className="inline-flex flex-wrap items-center gap-1" data-testid="ai-read">
      {community ? <CommunityChip />
        : <Chip tone="accent" icon={Bot}>{t('possible.aiRead', { host })}</Chip>}
      <InfoTip topic={t(community ? 'possible.communityTopic' : 'possible.aiReadTopic')}><CheckDetails check={check} /></InfoTip>
      {community ? <CommunityMeta check={check} /> : null}
      {check.rejected ? <span className="text-meta text-muted">{t('possible.chip.readRejected')}</span> : null}
    </span>
  )
}

/** Reject of the AI's reading a finding rests on, in one click: the finding closes on every device of the line and the CVE is possible
 *  again. Nothing once the reading is rejected. */
export function AiReadReject({ check }: { check: PossibleCheck }) {
  const { t } = useTranslation('findings')
  const roles = useRoles()
  const reject = useRejectProposal()
  const say = useOutcomeWords()
  if (!check.reading || check.rejected) return null
  const host = check.reading.host ?? t('possible.chip.theRecord')
  const community = isCommunity(check)
  return (
    <Button disabled={!roles.operator} title={roles.needOperator ?? (community ? t('foundByAi.communityNotRightHow') : undefined)} busy={reject.isPending} busyLabel={t('common:busy.saving')}
      aria-label={t(community ? 'possible.communityReject' : 'possible.aiReadReject', { host })}
      onClick={() => reject.mutate({ key: check.key }, {
        onSuccess: (r) => say.toast(r.outcome, { said: t('possible.aiReadRejected') }),
        onError: (e) => toast.error(errorText(e)),
      })}>{t(community ? 'possible.communityRejectShort' : 'possible.aiReadRejectShort')}</Button>
  )
}

/** "Identified by AI as <title>" on a finding opened through the AI's identification of its software (no standard data names it): the
 *  AI's reason and model behind the info icon; "Identified by AI on another Vedette box as <title>" when the signed community feed gave
 *  the product because this box's AI has not answered for the name; "Identified from package metadata as <title>" when the package's own metadata chose it,
 *  with the fields that pointed at the vendor, and "Identified as <title> by <person>" once a person confirmed that product for the
 *  line. Its "Not this product" is AiIdentityReject and its "Confirm product" or Undo AiIdentityConfirm, among the page's actions. */
export function AiIdentityBadge({ identity }: { identity: AiIdentity }) {
  const { t } = useTranslation('findings')
  if (identity.method === 'metadata' && identity.confirmed) {
    const c = identity.confirmed
    return (
      <span className="inline-flex items-center gap-1" data-testid="confirmed-identity">
        {/* the Chip's look, but its words wrap: a long address must not widen the header on a phone */}
        <span className="inline-flex min-h-6 items-center gap-1 rounded-sm border border-ok/40 bg-ok-soft px-2 py-1 text-caption font-medium leading-tight text-ok [overflow-wrap:anywhere]">
          <ShieldCheck aria-hidden className="size-3.5 shrink-0" />{t('identity.byConfirmed', { title: identity.title, by: c.by })}
        </span>
        <InfoTip topic={t('identity.topicMetadata')}>
          <p>{t('identity.infoConfirmed', { title: identity.title, product: `${identity.vendor}:${identity.product}`, reason: identity.reason, by: c.by, date: fmtDate(c.at) })}</p>
        </InfoTip>
      </span>
    )
  }
  if (identity.method === 'metadata') {
    return (
      <span className="inline-flex items-center gap-1" data-testid="metadata-identity">
        <Chip tone="accent">{t('identity.byMetadata', { title: identity.title })}</Chip>
        <InfoTip topic={t('identity.topicMetadata')}>
          <p>{t('identity.infoMetadata', { title: identity.title, product: `${identity.vendor}:${identity.product}`, reason: identity.reason })}</p>
        </InfoTip>
      </span>
    )
  }
  if (identity.method === 'ai_shared') {
    return (
      <span className="inline-flex items-center gap-1" data-testid="shared-identity">
        <Chip tone="accent" icon={Users}>{t('identity.byShared', { title: identity.title })}</Chip>
        <InfoTip topic={t('identity.topicShared')}>
          <p>{t('identity.infoShared', { title: identity.title, product: `${identity.vendor}:${identity.product}` })}</p>
        </InfoTip>
      </span>
    )
  }
  if (identity.method === 'ai_listed') {
    return (
      <span className="inline-flex items-center gap-1" data-testid="listed-identity">
        <Chip tone="accent" icon={Bot}>{t('identity.byListed', { title: identity.title })}</Chip>
        <InfoTip topic={t('identity.topicListed')}>
          <p>{t('identity.infoListed', { title: identity.title, product: `${identity.vendor}:${identity.product}` })}</p>
        </InfoTip>
      </span>
    )
  }
  return (
    <span className="inline-flex items-center gap-1" data-testid="ai-identity">
      <Chip tone="accent" icon={Bot}>{t('identity.by', { title: identity.title })}</Chip>
      <InfoTip topic={t('identity.topic')}>
        <div className="grid gap-2">
          <p>{t('identity.info', { title: identity.title, product: `${identity.vendor}:${identity.product}` })}</p>
          {identity.reason ? <p className="text-meta text-muted">{t('identity.reason', { reason: identity.reason })}</p> : null}
          {identity.model ? <p className="text-meta text-muted">{t('possible.chip.model', { model: identity.model })}</p> : null}
        </div>
      </InfoTip>
    </span>
  )
}

/** "Not this product" in one click: the AI's identification is wrong for this software on every device; the findings resting on it
 *  close at once and that product is never offered for this software again. */
export function AiIdentityReject({ findingId, identity, device }: { findingId: string; identity: AiIdentity; device?: OutcomeDevice }) {
  const { t } = useTranslation('findings')
  const roles = useRoles()
  const reject = useRejectIdentity()
  const say = useOutcomeWords()
  return (
    <Button disabled={!roles.operator} title={roles.needOperator} busy={reject.isPending} busyLabel={t('common:busy.saving')}
      aria-label={t('identity.rejectOf', { title: identity.title })}
      onClick={() => reject.mutate({ id: findingId }, {
        onSuccess: (r) => say.toast(r.outcome, { said: t('identity.rejected', { title: identity.title }), device }),
        onError: (e) => toast.error(errorText(e)),
      })}>{t('identity.reject')}</Button>
  )
}

/** "Confirm product" on a finding its package metadata identified: a person who knows the device says this software line is that
 *  product, so the vendor's data can decide its CVEs both ways (this line only, while its package metadata stays the same). Once
 *  confirmed the same place offers Undo. Nothing for an identification by AI: the AI's choice is never confirmed this way. */
export function AiIdentityConfirm({ findingId, identity, device }: { findingId: string; identity: AiIdentity; device?: OutcomeDevice }) {
  const { t } = useTranslation('findings')
  const roles = useRoles()
  const confirm = useConfirmIdentity()
  const undo = useUnconfirmIdentity()
  const say = useOutcomeWords()
  if (identity.method !== 'metadata') return null
  if (identity.confirmed) {
    return (
      <Button disabled={!roles.operator} title={roles.needOperator} busy={undo.isPending} busyLabel={t('common:busy.saving')}
        aria-label={t('identity.unconfirmOf', { title: identity.title })}
        onClick={() => undo.mutate({ id: findingId }, {
          onSuccess: (r) => say.toast(r.outcome, { said: t('identity.unconfirmed', { title: identity.title }), device }),
          onError: (e) => toast.error(errorText(e)),
        })}>{t('identity.unconfirm')}</Button>
    )
  }
  return (
    <Button disabled={!roles.operator} title={roles.needOperator} busy={confirm.isPending} busyLabel={t('common:busy.saving')}
      aria-label={t('identity.confirmOf', { title: identity.title })}
      onClick={() => confirm.mutate({ id: findingId }, {
        onSuccess: (r) => say.toast(r.outcome, { said: t('identity.confirmed', { title: identity.title }), device }),
        onError: (e) => toast.error(errorText(e)),
      })}>{t('identity.confirm')}</Button>
  )
}

/** What holds the CVE, and what would decide it, in one sentence. */
export function useCause() {
  const { t } = useTranslation('findings')
  return (r: PossibleRow) => (r.cause ? t(`possible.cause.${r.cause}`) : null)
}

/** Why the CVE is undecided, in plain words. */
export function useReason() {
  const { t } = useTranslation('findings')
  return (r: PossibleRow) => {
    const words = { software: r.software?.name ?? t('possible.theSoftware'), version: r.software?.version ?? '', line: r.line ?? r.software?.version ?? '', fixes: r.fixes.join(', '), device: r.device.name }
    if (r.undecided.reason === 'eol_line_unlisted' && r.kind === 'older_line') return t(r.fixes.length ? 'possible.reason.older_line' : 'possible.reason.older_line_none', words)
    return t(`possible.reason.${r.undecided.reason}`, words)
  }
}

/** The pages a check read: a link per page that was read (the cited one first), with why the others were not. */
function Sources({ check }: { check: PossibleCheck }) {
  const { t } = useTranslation('findings')
  const pages = [...check.sources].sort((a, b) => Number(!!b.cited) - Number(!!a.cited))
  if (!pages.length) return <p className="text-meta text-muted">{t('possible.detail.noSources')}</p>
  const labels = linkLabels(t, pages.map((p) => p.url))
  return (
    <ul aria-label={t('possible.detail.sources')} className="grid gap-1">
      {pages.map((p, i) => (
        <li key={p.url} className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-meta">
          <a href={p.url} target="_blank" rel="noopener noreferrer" className="inline-flex items-center gap-1 text-accent underline-offset-4 [overflow-wrap:anywhere] hover:underline">
            {p.title || labels[i]}<ExternalLink aria-hidden className="size-3 shrink-0" />
          </a>
          {p.cited ? <span className="text-muted">{t('possible.detail.cited')}</span> : null}
          {p.status !== 'ok' ? <span className="text-muted">{t(`possible.detail.page_${p.status}`)}{p.note ? `: ${p.note}` : ''}</span> : null}
        </li>
      ))}
    </ul>
  )
}

/** The check behind one click: who checked and how, the reason, the sentence it rests on, the pages it read and the model. */
export function CheckDetails({ check }: { check: PossibleCheck }) {
  const { t } = useTranslation('findings')
  return (
    <div className="grid gap-2 border-l border-rule pl-3">
      <p className="text-meta text-muted">
        {t(`possible.detail.by_${check.decided_by}`, { date: fmtDate(check.checked_at), by: check.checked_by })}
        {check.model ? ` · ${t('possible.chip.model', { model: check.model })}` : ''}
      </p>
      {check.reason ? <p className="text-sm">{check.reason}</p> : null}
      {check.quote ? <blockquote className="border-l-2 border-accent/40 pl-3 text-sm italic [overflow-wrap:anywhere]">“{check.quote}”</blockquote> : null}
      <Sources check={check} />
    </div>
  )
}

/** What the person answers against: a stored check whose verdict is not the answer. The answer is kept; the person reads the
 *  evidence once before sending it. */
function Conflict({ check, answer }: { check: PossibleCheck | null; answer: 'affected' | 'not_affected' }) {
  const { t } = useTranslation('findings')
  if (!check || check.rejected || check.verdict === 'unsure' || check.verdict === answer) return null
  const cited = check.sources.find((s) => s.cited) ?? check.sources.find((s) => s.status === 'ok')
  return (
    <Notice tone="warn" role="note" className="mb-0" title={t(`possible.conflict.${check.decided_by === 'ai' ? 'ai' : 'advisory'}_${check.verdict}`)}>
      <span className="grid gap-1">
        {check.quote ? <span className="italic [overflow-wrap:anywhere]">“{check.quote}”</span> : check.reason ? <span>{check.reason}</span> : null}
        {cited ? <a href={cited.url} target="_blank" rel="noopener noreferrer" className="w-fit text-accent underline-offset-4 [overflow-wrap:anywhere] hover:underline">{cited.title || cited.url}</a> : null}
        <span>{t('possible.conflict.kept')}</span>
      </span>
    </Notice>
  )
}

// ---- answers

type Answering = { kind: 'affected' | 'not_affected' | 'mitigate' | 'accept' }

/** The answer dialogs of one CVE. Affected needs a note saying what makes the person sure; Not affected says why; both show the
 *  evidence a check found when the answer contradicts it. */
function AnswerDialogs({ r, answering, onClose }: { r: PossibleRow; answering: Answering; onClose: () => void }) {
  const { t } = useTranslation('findings')
  const answer = useAnswer()
  const unanswer = useUnanswer()
  const say = useOutcomeWords()
  const words = { cve: r.cve, device: r.device.name }
  const device = { id: r.device.id, name: r.device.name }
  if (answering.kind === 'accept') {
    return <AcceptRiskDialog device={r.device} line={r.software} questions={[r.id]} what={r.cve} count={1} onClose={onClose} />
  }
  if (answering.kind === 'mitigate') {
    return <MitigateDialog device={r.device} line={r.software} questions={[r.id]} what={r.cve} count={1} onClose={onClose} />
  }
  const a = answering.kind
  // "not affected" leaves the list and no finding records it: the toast can take it back (it is also listed under Answered)
  const undo = a === 'not_affected' ? {
    label: t('possible.undo'), run: () => unanswer.mutateAsync({ id: r.id }),
    done: (res: WithOutcome) => outcomeDone(say, res.outcome, { said: t('possible.askedAgain', words), device, own: { askedAgain: 1 } }),
  } : undefined
  return (
    <AskDialog title={t(`possible.answer.${a}Title`, words)} description={t(`possible.answer.${a}Body`, words)} submit={t(`possible.answer.${a}`)}
      notice={<Conflict check={r.check} answer={a} />}
      done={(res: WithOutcome) => outcomeDone(say, res.outcome, { said: t(`possible.answer.${a}Done`, words), device, own: { answered: 1 } })} undo={undo} onClose={onClose}
      fields={[{ name: 'note', label: t(`possible.answer.${a}Note`), min: 3, max: 500, long: true }]}
      onSend={(v) => answer.mutateAsync({ id: r.id, answer: a, note: v.note ?? '' })} />
  )
}

/** One CVE's answers in one menu: Affected (an admin, as Confirm affected), Not affected, Mitigated (affected, the attack blocked by a
 *  measure: an admin), Accept the risk. */
export function AnswerMenu({ r, only }: { r: PossibleRow; only?: 'affected' }) {
  const { t } = useTranslation('findings')
  const roles = useRoles()
  const [answering, setAnswering] = useState<Answering | null>(null)
  const label = t('possible.answer.menuOf', { cve: r.cve, device: r.device.name })
  return (
    <>
      {only ? (
        <Button size="sm" disabled={!roles.admin} title={roles.needAdmin} aria-label={t('possible.answer.affectedOf', { cve: r.cve, device: r.device.name })}
          onClick={() => setAnswering({ kind: 'affected' })}>{t('possible.answer.affectedMenu')}</Button>
      ) : (
        <DropdownMenu>
          <DropdownMenuTrigger asChild>
            <Button size="sm" variant="ghost" aria-label={label} title={label}>{t('possible.answer.menu')}<MoreHorizontal /></Button>
          </DropdownMenuTrigger>
          <DropdownMenuContent align="end">
            <DropdownMenuItem disabled={!roles.admin} title={roles.needAdmin} onSelect={() => setAnswering({ kind: 'affected' })}>{t('possible.answer.affectedMenu')}</DropdownMenuItem>
            <DropdownMenuItem disabled={!roles.operator} title={roles.needOperator} onSelect={() => setAnswering({ kind: 'not_affected' })}>{t('possible.answer.not_affectedMenu')}</DropdownMenuItem>
            <DropdownMenuItem disabled={!roles.admin} title={roles.needAdmin} onSelect={() => setAnswering({ kind: 'mitigate' })}>{t('mitigate.menu')}</DropdownMenuItem>
            <DropdownMenuItem disabled={!roles.admin} title={roles.needAdmin} onSelect={() => setAnswering({ kind: 'accept' })}>{t('possible.answer.acceptMenu')}</DropdownMenuItem>
          </DropdownMenuContent>
        </DropdownMenu>
      )}
      {answering ? <AnswerDialogs r={r} answering={answering} onClose={() => setAnswering(null)} /> : null}
    </>
  )
}

/** Confirm or reject an AI proposal. Confirming "affected" records the finding (an admin, as answering affected); its confirmation
 *  level comes from who stated the version, never from the AI. Rejecting makes the CVE possible again. */
export function ProposalActions({ r, quiet = false }: { r: PossibleRow; quiet?: boolean }) {
  const { t } = useTranslation('findings')
  const roles = useRoles()
  const confirm = useConfirmProposal()
  const reject = useRejectProposal()
  const say = useOutcomeWords()
  const device = { id: r.device.id, name: r.device.name }
  const check = r.check!
  const words = { cve: r.cve, device: r.device.name }
  const affected = check.verdict === 'affected'
  const may = affected ? roles.admin : roles.operator
  return (
    <>
      <Button size="sm" variant={quiet ? 'secondary' : 'primary'} disabled={!may || reject.isPending} title={affected ? roles.needAdmin : roles.needOperator} busy={confirm.isPending} busyLabel={t('common:busy.saving')}
        aria-label={t(`possible.proposal.confirm_${check.verdict}Of`, words)}
        onClick={() => confirm.mutate({ id: r.id }, {
          onSuccess: (res) => say.toast(res.outcome, { said: t(`possible.proposal.confirmed_${check.verdict}`, words), device, own: { answered: 1 } }),
          onError: (e) => toast.error(errorText(e)),
        })}>{t(`possible.proposal.confirm_${check.verdict}`)}</Button>
      <Button size="sm" variant={quiet ? 'ghost' : 'secondary'} disabled={!roles.operator || confirm.isPending} title={roles.needOperator} busy={reject.isPending} busyLabel={t('common:busy.saving')}
        aria-label={t('possible.proposal.rejectOf', words)}
        onClick={() => reject.mutate({ key: check.key }, {
          onSuccess: (res) => say.toast(res.outcome, { said: t('possible.proposal.rejected', words), device }),
          onError: (e) => toast.error(errorText(e)),
        })}>{t('possible.proposal.reject')}</Button>
    </>
  )
}

// ---- rows

/** What the customer's AI already tried for this CVE, in one short line ("Your AI read 3 pages and couldn't tell"); tokens are in
 *  the usage screens, not on a row. */
function Tried({ r }: { r: PossibleRow }) {
  const { t } = useTranslation('findings')
  const research = researchOf(r.check)
  if (!research) return null
  return <span data-testid="possible-tried">{t('possible.research.tried', { count: pagesRead(research), verdict: t(`possible.research.verdict_${research.detail.verdict === 'affected' || research.detail.verdict === 'not_affected' ? research.detail.verdict : 'unsure'}`) })}</span>
}

/** One line, shown while no AI model is set up for researching: the way to add one. Nothing else on the screen changes. */
export function NoAiLine() {
  const { t } = useTranslation('findings')
  const config = useAiConfig()
  if (!config.data || config.data.jobs_ready['research-cves']) return null
  return (
    <p className="text-sm text-muted" data-testid="no-ai-line">
      {t('possible.research.noAi')} <Link to="/settings/ai" className="text-accent underline underline-offset-4">{t('possible.research.noAiLink')}</Link>
    </p>
  )
}

/** One possible CVE: its link, severity, exploited, what a check says; why it is undecided; its answers (or the proposal's Confirm
 *  and Reject); the check's evidence behind one click. `device`: name the device (a product's rows across devices). */
export function PossibleCveRow({ r, settled = false }: { r: PossibleRow; settled?: boolean }) {
  const { t } = useTranslation('findings')
  const reason = useReason()
  const cause = useCause()
  const [open, setOpen] = useState(false)
  const panel = `possible-${rowKey(r).replace(/[^\w-]/g, '_')}`
  // a version_needed CVE is decided by the line's version, not one by one
  const perCve = r.kind !== 'version_needed'
  const older = r.older_build
  return (
    <ListRow testId="possible-row" title={r.cve} to={`/cve/${encodeURIComponent(r.cve)}`}
      toggle={r.check ? { open, onToggle: () => setOpen((o) => !o), controls: panel, label: t('possible.detail.toggleOf', { cve: r.cve }) } : null}
      badges={<><SeverityBadge severity={r.severity} compact />{r.exploited ? <ExploitedChip /> : null}<CheckChip check={r.check} /></>}
      meta={older ? [
        // reported only for an older build: what was tested and when, what the device runs, and that the vendor gave nothing
        <span key="older" data-testid="possible-older-build">
          {t(r.software?.version ? 'possible.olderBuild.tested' : 'possible.olderBuild.testedNoVersion',
            { builds: older.tested.join(', '), year: older.year, version: r.software?.version ?? '' })}
        </span>,
        r.held ? <span key="cause" data-testid="possible-held" data-reason={r.held.reason}>
          {heldLine(t, r.held)}</span>
          : t('possible.olderBuild.vendor'),
      ] : [
        // a version_needed CVE: the line already says the version decides it
        (settled && r.check) || !perCve ? null : reason(r),
        // the second line: the quote of what settled it, or what holds the CVE (its cause)
        settled ? (r.check?.quote ? <span key="quote" className="[overflow-wrap:anywhere]">“{r.check.quote}”</span> : null)
          // held: the AI already tried, so until when and why it reads it again replaces the cause's default sentence
          : r.cause ? <Fragment key="cause"><span data-testid="possible-cause" data-cause={r.cause}>
            {r.held ? <span data-testid="possible-held" data-reason={r.held.reason}>
              {heldLine(t, r.held)}</span> : cause(r)}
          </span><Tried r={r} /></Fragment> : null,
      ]}
      actions={r.state === 'proposal' && r.check ? <ProposalActions r={r} /> : settled ? <AnswerMenu r={r} only="affected" /> : perCve ? <AnswerMenu r={r} /> : null}
      panel={r.check ? <CheckDetails check={r.check} /> : null} />
  )
}

/** The CVEs of a line: the first few, the rest behind "Show all". */
function Rows({ rows, label, settled = false }: { rows: PossibleRow[]; label: string; settled?: boolean }) {
  const { t } = useTranslation('findings')
  const [all, setAll] = useState(false)
  const shown = all ? rows : rows.slice(0, FIRST)
  return (
    <div className="grid gap-1">
      <RowList label={label}>
        {shown.map((r) => <PossibleCveRow key={rowKey(r)} r={r} settled={settled} />)}
      </RowList>
      {rows.length > FIRST ? (
        <Button size="sm" variant="ghost" className="-ml-2 w-fit" onClick={() => setAll((a) => !a)}>
          {all ? t('possible.showFewer') : t('possible.showAll', { count: rows.length })}
        </Button>
      ) : null}
    </div>
  )
}

// ---- a software line

export type LineInput = 'version' | 'change_version' | 'platform' | 'system' | 'package' | null
/** The one input that decides a line's CVEs, by why its first CVE is undecided; null when only a per-CVE answer does. */
export function inputOf(l: PossibleLine): LineInput {
  // the first CVE a person still answers: an AI proposal waits for Accept or Reject, not for this input
  const r = l.rows.find((x) => x.state === 'possible')
  if (!l.software || !r) return null
  if (r.kind === 'version_needed' || r.undecided.reason === 'no_version' || r.undecided.reason === 'version_from_network') return 'version'
  // every version listed: the person confirms it runs here (Mark as affected) or types the version, which decides it
  if (r.undecided.reason === 'every_version') return r.software?.version ? 'change_version' : 'version'
  if (r.undecided.reason === 'version_scheme_mismatch') return 'change_version'
  // a platform question the box worked the answers out for asks which system; one stored before that offers "Another system"
  if (isSystemRow(r)) return !systemRowsOf(l).length ? null : platformGroup(systemRowsOf(l)) ? 'platform' : 'system'
  if (r.kind === 'package_release' || r.undecided.reason === 'package_unknown') return 'package'
  return null
}

/** The line's input in a dialog: the version (one value; the package release only on a distribution package), or, for CVEs that
 *  affect only some systems, which system the line runs on (the box's answers with what each decides), or, for a question stored
 *  before its answers were worked out, the answer that the device runs another one. */
export function LineInputDialog({ l, input, onClose }: { l: PossibleLine; input: Exclude<LineInput, null>; onClose: () => void }) {
  const sw = l.software!
  if (input === 'platform') return <PlatformDialog rows={l.rows} onClose={onClose} />
  if (input === 'system') return <AnotherSystemDialog l={l} onClose={onClose} />
  return <VersionDialog sw={{ id: sw.id, display: sw.name, version: sw.version, package_line: input === 'package' }} assetId={l.device.id} deviceName={l.device.name} onClose={onClose} />
}

/** A CVE that waits on the system the software runs on: a platform question, or one whose answers say the system (a build attribute
 *  NVD pins to a system). */
const isSystemRow = (r: PossibleRow) => r.kind === 'platform' || r.undecided.reason === 'platform_unknown' || platformChoices(r).length > 0
/** The CVEs of a line that wait on the system the device runs, and a person may answer. */
export const systemRowsOf = (l: PossibleLine) => l.rows.filter((r) => r.state === 'possible' && isSystemRow(r))

/** What answering "another system" did: the CVEs recorded not affected, and the first that was not with the box's reason. */
export type AnotherSystemResult = { done: PossibleRow[]; failed: { r: PossibleRow; error: unknown }[]; outcomes: (Outcome | undefined)[] }

/** "CVE-1, CVE-2 and 3 more": the CVEs a sentence names, at most three. */
function cveList(t: TFunction, rows: PossibleRow[]) {
  const names = rows.slice(0, 3).map((r) => r.cve).join(', ')
  return rows.length > 3 ? t('possible.other.more', { list: names, count: rows.length - 3 }) : names
}

/** "Another system": the device runs none of the systems these CVEs affect. Each CVE of the line that waits on the system is answered
 *  not affected (POST /findings/questions/{id}/answer). The web does not know which systems a CVE affects (its page says), so the
 *  dialog claims nothing for the person: the note starts with what the device reports of its system and where that comes from, and
 *  the reason is the person's to write (for an exploited CVE, more than the device's own words). The device's own system is never
 *  changed here: the link leads to the device, where it says what it runs and from which source. */
function AnotherSystemDialog({ l, onClose }: { l: PossibleLine; onClose: () => void }) {
  const { t } = useTranslation('findings')
  const device = useDevice(l.device.id)
  if (device.isPending) return null // a moment: the note starts with what the device reports
  const os = device.data?.asset.os ?? null
  const fact = os ? t('possible.other.reports', { os: os.value, source: t(`common:source.${os.source}`) }) : ''
  return <AnotherSystemForm l={l} fact={fact} onClose={onClose} />
}

function AnotherSystemForm({ l, fact, onClose }: { l: PossibleLine; fact: string; onClose: () => void }) {
  const { t } = useTranslation('findings')
  const answer = useAnswer()
  const unanswer = useUnanswer()
  const reason = useReason()
  const say = useOutcomeWords()
  const device = { id: l.device.id, name: l.device.name }
  // the rows as the dialog opened: the list is read again after each answer, and the dialog speaks of what was asked
  const [rows] = useState(() => systemRowsOf(l))
  const software = nameOf(l.software, t('possible.theSoftware'))
  const words = { device: l.device.name, software, count: rows.length, cve: rows[0]?.cve ?? '' }
  const quoted = rows.find((r) => r.undecided.text)?.undecided
  const exploited = rows.some((r) => r.exploited)
  const send = async (v: Record<string, string>): Promise<AnotherSystemResult> => {
    if (!rows.length) throw new UserError(t('possible.other.none', words))
    const out: AnotherSystemResult = { done: [], failed: [], outcomes: [] }
    for (const r of rows) {
      try {
        const res = await answer.mutateAsync({ id: r.id, answer: 'not_affected', note: v.note ?? '' })
        out.done.push(r)
        out.outcomes.push(res.outcome)
      } catch (error) { out.failed.push({ r, error }) }
    }
    // nothing was recorded: the field says why, the dialog stays as it was
    if (!out.done.length && out.failed[0]) throw out.failed[0].error
    return out
  }
  const done = (res: AnotherSystemResult): AskDone => {
    const list = cveList(t, res.done)
    const o = combineOutcomes(res.outcomes)
    if (!res.failed.length) return outcomeDone(say, o, { said: t('possible.other.done', { ...words, count: res.done.length, list }), device, own: { answered: res.done.length } })
    const first = res.failed[0]!
    const part = say.result(o, { said: t('possible.other.partial', { done: res.done.length, total: rows.length, list, failed: first.r.cve, error: errorText(first.error) }), device, own: { answered: res.done.length } })
    return { ...part, tone: 'warn' }
  }
  // Undo takes back each answer on its own: the toast says how many came back and why any did not
  const undoAll = () => Promise.allSettled(rows.map((r) => unanswer.mutateAsync({ id: r.id })))
  const undone = (res: PromiseSettledResult<WithOutcome>[]): AskDone => {
    const refused = res.filter((x): x is PromiseRejectedResult => x.status === 'rejected')
    const o = combineOutcomes(res.map((x) => (x.status === 'fulfilled' ? x.value.outcome : undefined)))
    if (!refused.length) return outcomeDone(say, o, { said: t('possible.other.askedAgain', { ...words, count: res.length }), device, own: { askedAgain: res.length } })
    return { tone: refused.length === res.length ? 'danger' : 'warn', text: t('possible.other.undoPartial', { asked: res.length - refused.length, failed: refused.length, error: errorText(refused[0]!.reason) }) }
  }
  // what the person must add before sending: the device's own words are a fact, not a reason (for an exploited CVE, theirs is required)
  const check = (v: string) => (exploited && v.replace(fact, '').trim().length < 3 ? t('possible.other.needReason') : undefined)
  const evidence = (
    <div className="grid gap-1.5 text-meta" data-testid="another-system-evidence">
      <p className="font-medium">{t('possible.other.asks')}</p>
      {rows[0] ? <p className="text-muted">{reason(rows[0])}</p> : null}
      {quoted?.text ? <blockquote className="border-l-2 border-rule pl-3 italic [overflow-wrap:anywhere]">“{quoted.text}”</blockquote> : null}
      <p className="text-muted">
        {t('possible.other.cves', { count: rows.length })}{' '}
        {rows.slice(0, 8).map((r, i) => <Fragment key={r.id}>{i ? ', ' : ''}<TextLink to={`/cve/${encodeURIComponent(r.cve)}`}>{r.cve}</TextLink></Fragment>)}
        {rows.length > 8 ? ` ${t('possible.other.andMore', { count: rows.length - 8 })}` : ''}
      </p>
      <p className="text-muted">{t('possible.other.checkCve', { count: rows.length })}</p>
      <TextLink to={`/devices/${encodeURIComponent(l.device.id)}#overview`} className="w-fit">{t('possible.other.device', words)}</TextLink>
    </div>
  )
  return (
    <AskDialog<AnotherSystemResult, PromiseSettledResult<WithOutcome>[]> title={t('possible.other.title', words)} description={t('possible.other.body', words)} info={t('possible.other.bodyInfo', words)}
      notice={evidence} submit={t('possible.other.submit')} onClose={onClose} done={done}
      undo={{ label: t('possible.undo'), done: undone, run: undoAll }}
      fields={[{ name: 'note', label: t('possible.answer.not_affectedNote'), placeholder: t('possible.other.notePlaceholder'), min: 3, max: 500, long: true, value: fact, check }]}
      onSend={send} />
  )
}

/** Not affected for all (one step): the questions the person sees, of a software line or of the whole device. */
function IgnoreDialog({ device, line, questions, count, onClose }: { device: DeviceRef; line: { id: string; name: string } | null; questions: string[]; count: number; onClose: () => void }) {
  const { t } = useTranslation('findings')
  const ignore = useIgnoreQuestions()
  const say = useOutcomeWords()
  const words = { device: device.name, software: line?.name ?? '', count }
  return (
    <AskDialog title={line ? t('possible.bulk.lineTitle', words) : t('possible.bulk.deviceTitle', words)} description={t('possible.bulk.body', words)} info={t('possible.bulk.bodyInfo', words)} submit={t('possible.bulk.submit')}
      done={(res: WithOutcome<{ answered: number }>) => outcomeDone(say, res.outcome, { said: line ? t('possible.bulk.lineDone', words) : t('possible.bulk.deviceDone', words), device: { id: device.id, name: device.name }, own: { answered: res.answered } })} onClose={onClose}
      fields={[{ name: 'note', label: t('possible.answer.not_affectedNote'), min: 3, max: 500, long: true }]}
      onSend={(v) => ignore.mutateAsync({ device: device.id, software: line?.id, questions, note: v.note! })} />
  )
}

/** Not affected for all and Accept the risk of all, for a line or a device, in one menu (what most people never need). */
export function BulkMenu({ device, line, questions, count, text }: { device: DeviceRef; line: { id: string; name: string } | null; questions: string[]; count: number; text?: string }) {
  const { t } = useTranslation('findings')
  const roles = useRoles()
  const [doing, setDoing] = useState<'ignore' | 'mitigate' | 'accept' | null>(null)
  const label = line ? t('possible.bulk.menuLineOf', { software: line.name, device: device.name }) : t('possible.bulk.menuDeviceOf', { device: device.name })
  return (
    <>
      <DropdownMenu>
        <DropdownMenuTrigger asChild>
          {text ? <Button size="sm" variant="ghost" className="-ml-2" aria-label={label}>{text}<ChevronDown aria-hidden /></Button>
            : <Button size="icon" variant="ghost" aria-label={label} title={label}><MoreHorizontal /></Button>}
        </DropdownMenuTrigger>
        <DropdownMenuContent align="end">
          <DropdownMenuItem disabled={!roles.operator} title={roles.needOperator} onSelect={() => setDoing('ignore')}>{t('possible.bulk.ignore', { count })}</DropdownMenuItem>
          {line ? <DropdownMenuItem disabled={!roles.admin} title={roles.needAdmin} onSelect={() => setDoing('mitigate')}>{t('mitigate.bulk', { count })}</DropdownMenuItem> : null}
          <DropdownMenuItem disabled={!roles.admin} title={roles.needAdmin} onSelect={() => setDoing('accept')}>{t('possible.bulk.accept', { count })}</DropdownMenuItem>
        </DropdownMenuContent>
      </DropdownMenu>
      {doing === 'ignore' ? <IgnoreDialog device={device} line={line} questions={questions} count={count} onClose={() => setDoing(null)} /> : null}
      {doing === 'mitigate' && line ? <MitigateDialog device={device} line={line} questions={questions} what={line.name} count={count} onClose={() => setDoing(null)} /> : null}
      {doing === 'accept' ? <AcceptRiskDialog device={device} line={line} questions={questions} what={line?.name ?? t('possible.bulk.everything')} count={count} onClose={() => setDoing(null)} /> : null}
    </>
  )
}

/** One software line: "Junos OS 15.1R7.9 · 12 possible CVEs · 2 exploited", the one input that decides them, then its CVEs.
 *  `withDevice`: name the device (By fix lists one product on several devices); `bulk` false: the device row's own menu already
 *  answers for its only line. */
export function LineBlock({ l, withDevice = false, bulk = true }: { l: PossibleLine; withDevice?: boolean; bulk?: boolean }) {
  const { t } = useTranslation('findings')
  const roles = useRoles()
  const [input, setInput] = useState<Exclude<LineInput, null> | null>(null)
  const [mitigating, setMitigating] = useState(false)
  const name = nameOf(l.software, t('possible.theSoftware'))
  const need = inputOf(l)
  const questions = [...new Set(l.rows.map((r) => r.id))]
  const exploited = exploitedOf(l.rows)
  const proposals = proposalsOf(l.rows)
  const deviceRow = useDeviceRow()
  return (
    <ListRow testId="possible-line" label={withDevice ? `${l.device.name}: ${name}` : name}
      {...(withDevice ? deviceRow(l.device, { badge: false, to: possibleOf(l.device.id) }) : { title: name })}
      meta={[
        <Fragment key="counts">
          <span>{t('possible.line.count', { count: l.rows.length })}</span>
          {exploited ? <span className="text-danger">{t('possible.line.exploited', { count: exploited })}</span> : null}
          {proposals ? <span className="text-accent">{t('possible.line.proposals', { count: proposals })}</span> : null}
        </Fragment>,
        need ? t(`possible.line.${need}Why`, { software: name, count: need === 'platform' ? platformGroup(systemRowsOf(l))!.rows.length : need === 'system' ? systemRowsOf(l).length : l.rows.length }) : null,
      ]}
      actions={<>
        {need ? (
          <Button size="sm" variant="primary" disabled={!roles.operator} title={roles.needOperator} aria-label={t(`possible.line.${need}Of`, { software: name, device: l.device.name })}
            onClick={() => setInput(need)}>{t(`possible.line.${need}`)}</Button>
        ) : null}
        {/* the input that decides the line may be one the person cannot give (an old device, no way to read its version): the attack
            path blocked instead is an answer of its own, never a "not affected" */}
        {need && l.software ? (
          <Button size="sm" disabled={!roles.admin} title={roles.needAdmin} aria-label={t('mitigate.lineOf', { software: name, device: l.device.name })}
            onClick={() => setMitigating(true)}>{t('mitigate.menu')}</Button>
        ) : null}
        {l.software && bulk ? <BulkMenu device={l.device} line={{ id: l.software.id, name }} questions={questions} count={l.rows.length} /> : null}
      </>}>
      <Rows rows={l.rows} label={t('possible.line.cvesOf', { software: name, device: l.device.name })} />
      {input ? <LineInputDialog l={l} input={input} onClose={() => setInput(null)} /> : null}
      {mitigating && l.software ? <MitigateDialog device={l.device} line={{ id: l.software.id }} questions={questions} what={name} count={l.rows.length} onClose={() => setMitigating(false)} /> : null}
    </ListRow>
  )
}

// ---- the lists

/** Where the CVEs checked again after an update are listed, opened. */
export const NOT_DECIDED = '/findings?tab=review#covered'

/** Scrolls the section into view when the page was opened at #possible (a device badge, Home), once its rows are there. */
export function useScrollHere(ready: boolean) {
  const { hash } = useLocation()
  const done = useRef(false)
  useEffect(() => {
    if (!ready || done.current || hash !== '#possible') return
    done.current = true
    document.getElementById('possible')?.scrollIntoView?.({ block: 'start' })
  }, [ready, hash])
}

/** The device page's Maybe affected section: Needs review's design for one device (NeedsReview.tsx). */
export { DeviceNeedsReview as DevicePossible } from './NeedsReview'

// ---- checking

/** "Check 16 possible": the CVEs a check can still look at (vendor advisories first, the AI only for the rest), at most 40 per
 *  click; while it runs, how far it is. Without an AI model the reason and the way to set one up. */
export function CheckPossible({ counts, device }: { counts: PossibleCounts; device?: string }) {
  const { t } = useTranslation('findings')
  const roles = useRoles()
  const state = usePossibleCheck()
  const start = useStartPossibleCheck()
  const s = state.data
  if (!s) return null
  if (s.run?.running) return <CheckProgress run={s.run} />
  if (!s.ready) {
    return (
      <span className="flex flex-wrap items-center gap-x-2 text-meta text-muted">
        {s.reason ?? t('possible.check.notReady')}
        <Link to="/settings/ai" className="link">{t('possible.check.setUp')}</Link>
      </span>
    )
  }
  const n = counts.unchecked
  // nothing left to check: no button for nothing (the status line says when the last check ran), as on each device's row
  if (!n) return null
  const label = n > CHECK_MAX ? t('possible.check.someOf', { count: CHECK_MAX, total: n }) : t('possible.check.button', { count: n })
  return (
    <Button ai size="sm" variant="primary" disabled={!roles.operator} title={roles.needOperator ?? t('possible.check.how')}
      busy={start.isPending} busyLabel={t('common:busy.starting')}
      onClick={() => start.mutate({ device }, { onSuccess: () => toast.info(t('possible.check.started')), onError: (e) => toast.error(errorText(e)) })}>
      {label}
    </Button>
  )
}

/** The device page starts a check from its header ("Check with AI"), so its section only shows a running check's progress. */
export function CheckProgressNow() {
  const run = usePossibleCheck().data?.run
  return run?.running ? <CheckProgress run={run} /> : null
}

function CheckProgress({ run }: { run: PossibleCheckRun }) {
  const { t } = useTranslation('findings')
  const pct = run.total ? Math.round((run.done / run.total) * 100) : 0
  return (
    <span className="flex items-center gap-2 text-meta text-muted" role="status" aria-live="polite">
      {t('possible.check.running', { done: run.done, total: run.total })}
      {run.lines_total && run.lines_done <= run.lines_total ? <span>({t('possible.check.lines', { done: run.lines_done, total: run.lines_total })})</span> : null}
      <span aria-hidden className="h-1.5 w-24 overflow-hidden rounded-full bg-rule">
        <span className="block h-full bg-accent" style={{ width: `${pct}%` }} />
      </span>
    </span>
  )
}

/** The last check's outcome, once it ended: how many the vendor advisories decided, how many AI proposals wait, and why it stopped. */
export function CheckRunLine() {
  const { t } = useTranslation('findings')
  const run = usePossibleCheck().data?.run
  if (!run || run.running || !run.finished_at) return null
  // what it decided, zero parts left out; nothing decided, nothing failed and nothing stopped it: no line
  const parts = [
    run.advisory ? t('possible.check.lastAdvisory', { count: run.advisory }) : '',
    run.proposals ? t('possible.check.lastProposals', { count: run.proposals }) : '',
    run.undecided ? t('possible.check.lastUndecided', { count: run.undecided }) : '',
    run.failed ? t('possible.check.lastFailed', { count: run.failed }) : '',
  ].filter(Boolean)
  if (!parts.length && !run.stopped) return null
  return (
    <p className="text-meta text-muted" data-testid="check-run-line">
      {t('possible.check.lastOn', { date: fmtDate(run.finished_at), by: run.by })} {parts.join(' · ')}
      {run.stopped ? `${parts.length ? ' · ' : ''}${t('possible.check.stopped', { why: run.stopped })}` : ''}
    </p>
  )
}

/** Says once, in a toast, that a check that ran in the background ended, and leads to its proposals; every list is read again. */
export function usePossibleCheckWatch() {
  const { t } = useTranslation('findings')
  const qc = useQueryClient()
  const navigate = useNavigate()
  const run = usePossibleCheck().data?.run
  const was = useRef<boolean | undefined>(undefined)
  useEffect(() => {
    const running = !!run?.running
    if (was.current === true && !running && run) {
      void qc.invalidateQueries({ queryKey: ['findings', 'model'] })
      void qc.invalidateQueries({ queryKey: ['inventory'] })
      const words = { advisory: run.advisory, proposals: run.proposals, undecided: run.undecided }
      if (run.proposals > 0) toast.success(t('possible.check.doneProposals', words), { action: { label: t('possible.check.review'), onClick: () => { void navigate('/findings?tab=review&show=ai') } } })
      else toast.success(t('possible.check.done', words))
    }
    was.current = running
  }, [run, qc, t, navigate])
}

// ---- settled and answered

/** The rows of a possible list, those reported only for an older build and those waiting for the distribution, each listed apart. */
/** An AI answer a person accepts or rejects waits in Needs review's AI answers (read from the review list): one status, one place. */
export const inReview = (r: PossibleRow) => r.group === 'confirm'

/** The words of a covered line: what its update is (or that there is none on its release line), and that Vedette looks again after it.
 *  Never says the update fixes these CVEs: they are not checked, so undecided. */
export function useCoveredText() {
  const { t } = useTranslation('findings')
  const why = useCoveredWhy()
  return (l: PossibleLine) => t('possible.covered.line', { count: l.rows.length, why: why(l.rows[0]!) })
}

/** What a covered CVE's update is, in one sentence ("WordPress website already needs an update to 7.1.5; Vedette checks again after it."). */
export function useCoveredWhy() {
  const { t } = useTranslation('findings')
  return (r: PossibleRow) => {
    const d = r.deferred!
    const name = r.software?.name ?? t('possible.theSoftware')
    return d.kind === 'feature_update' ? t('possible.covered.unsupported', { software: name })
      : d.version ? t(d.raised ? 'possible.covered.toRaised' : 'possible.covered.to', { software: name, version: d.version })
      : d.kind === 'none_yet' || d.kind === 'end_of_life' || d.kind === 'unknown' ? t('possible.covered.noFix', { software: name })
      : t('possible.covered.update', { software: name })
  }
}

/** The CVEs an update their line already needs covers: one closed row per device and software line, saying that they were not
 *  checked one by one and what the update is; open, each CVE with its answers. Never an alert or a count of
 *  Needs your input. */
export function CoveredLines({ rows, withDevice = false, caption }: { rows: PossibleRow[]; withDevice?: boolean; caption?: string }) {
  const { t } = useTranslation('findings')
  const lines = useMemo(() => linesOf(rows), [rows])
  const text = useCoveredText()
  if (!rows.length) return null
  return (
    <RowList label={caption ?? t('possible.covered.caption')}>
      {lines.map((l) => <CoveredLine key={l.key} l={l} text={text(l)} withDevice={withDevice} />)}
    </RowList>
  )
}

function CoveredLine({ l, text, withDevice }: { l: PossibleLine; text: string; withDevice: boolean }) {
  const { t } = useTranslation('findings')
  const [open, setOpen] = useState(false)
  const name = nameOf(l.software, t('possible.theSoftware'))
  const panel = `covered-${l.key.replace(/[^\w-]/g, '_')}`
  return (
    <ListRow testId="covered-line" label={withDevice ? `${l.device.name}: ${name}` : name} title={name} sub={withDevice ? l.device.name : undefined}
      toggle={{ open, onToggle: () => setOpen((o) => !o), controls: panel, label: t('possible.covered.toggleOf', { software: name, device: l.device.name }) }}
      meta={[text]}
      panel={<Rows rows={l.rows} label={t('possible.line.cvesOf', { software: name, device: l.device.name })} />} />
  )
}

/** "Checked, not affected": what the box settled from a vendor's advisory on this device, exploited CVEs first. Visible behind one
 *  click and reversible: a person can still say a CVE affects the device (the evidence is shown in the dialog). */
export function Settled({ device }: { device: string }) {
  const { t } = useTranslation('findings')
  const q = useAllPossible({ device, state: 'settled' })
  const [open, setOpen] = useState(false)
  const rows = useMemo(() => [...(q.data?.items ?? [])].sort((a, b) => Number(b.exploited) - Number(a.exploited)), [q.data])
  if (!rows.length) return null
  const exploited = exploitedOf(rows)
  return (
    <div data-testid="settled">
      <ExpandToggle open={open} onToggle={() => setOpen((o) => !o)} controls="possible-settled">
        {exploited ? t('possible.settled.toggleExploited', { count: rows.length, exploited }) : t('possible.settled.toggle', { count: rows.length })}
      </ExpandToggle>
      <Collapse id="possible-settled" open={open} className="grid gap-1 pt-2 sm:pl-6">
        <p className="text-meta text-muted">{t('possible.settled.body')}</p>
        <Rows rows={rows} settled label={t('possible.settled.caption')} />
      </Collapse>
    </div>
  )
}

/** One question answered "not affected": what it was, who answered, and Ask again. */
function AnsweredRow({ x }: { x: AnsweredQuestion }) {
  const { t } = useTranslation('findings')
  const roles = useRoles()
  const unanswer = useUnanswer()
  const say = useOutcomeWords()
  const what = x.cve ?? nameOf(x.software, t('possible.theSoftware'))
  const words = { cve: what, device: x.device.name }
  return (
    <ListRow title={what} to={x.cve ? `/cve/${encodeURIComponent(x.cve)}` : undefined}
      // a confirmed AI proposal says so, with its check
      badges={x.check?.decided_by === 'ai' && !x.check.rejected && x.check.verdict === 'not_affected' ? <AiCheckedBadge check={x.check} /> : null}
      meta={[
        <Fragment key="device"><DeviceLine device={x.device} badge={false} />{x.cve && x.software ? <span>{nameOf(x.software, '')}</span> : null}</Fragment>,
        t('possible.answered.by', { by: x.by, date: fmtDate(x.at) }),
      ]}
      actions={<Button size="sm" disabled={!roles.operator} title={roles.needOperator} busy={unanswer.isPending && unanswer.variables?.id === x.id} busyLabel={t('common:busy.saving')}
        aria-label={t('possible.answered.askAgainOf', words)}
        onClick={() => unanswer.mutate({ id: x.id }, {
          onSuccess: (res) => say.toast(res.outcome, { said: t('possible.askedAgain', words), device: { id: x.device.id, name: x.device.name }, own: { askedAgain: 1 } }),
          onError: (e) => toast.error(errorText(e)),
        })}>
        {t('possible.answered.askAgain')}
      </Button>} />
  )
}

/** The questions answered "not affected" (by a person, or a confirmed AI proposal), behind one click: a wrong answer is never final. */
export function Answered({ device }: { device: string }) {
  const { t } = useTranslation('findings')
  const q = useAnswered({ device }, { offset: 0, limit: PAGE_MAX })
  const [open, setOpen] = useState(false)
  const total = q.data?.total ?? 0
  if (!total) return null
  return (
    <div data-testid="answered">
      <ExpandToggle open={open} onToggle={() => setOpen((o) => !o)} controls="possible-answered">{t('possible.answered.toggle', { count: total })}</ExpandToggle>
      <Collapse id="possible-answered" open={open} className="grid gap-1 pt-2 sm:pl-6">
        <RowList label={t('possible.answered.caption')}>
          {q.data!.items.map((x) => <AnsweredRow key={x.id} x={x} />)}
        </RowList>
        {total > q.data!.items.length ? <p className="text-meta text-muted">{t('possible.answered.more', { count: total - q.data!.items.length })}</p> : null}
      </Collapse>
    </div>
  )
}
