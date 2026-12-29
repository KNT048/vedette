// Small pieces the Findings screen's lists share: the fix in words, the severity count line, a device's name line and the link of
// a device's badge, and what a public target of External exposure is where a device would be.
import { useState } from 'react'
import { Link } from 'react-router'
import { useTranslation } from 'react-i18next'
import { Globe, type LucideIcon, Bot } from 'lucide-react'
import { RowTitle } from '@/components/common/ListParts'
import { Tag } from '@/components/common/Tag'
import { StatusBadge } from '@/components/common/status'
import { kindIcon } from '@/features/inventory/kinds'
import type { DeviceRef, DeviceStatus, Fix, Handled, SeverityCounts, SoftwareRef } from './types'
import { useStepWords, type FixWords } from './rest'
import { NotAddedChip } from './NotAdded'
import { deviceFindingsLink } from '@/features/inventory/RiskMarker'
import { fmtDate } from '@/lib/format'

/** A public target's page on External exposure: where its scan results are, and where it is scanned. */
export const targetPage = (targetId: string) => `/exposure/${encodeURIComponent(targetId)}`
/** Where a device's name leads: its page, or the target's page for a public target of External exposure (it is no device of the
 *  inventory). */
export const deviceLink = (d: Pick<DeviceRef, 'id' | 'public'>) => (d.public ? targetPage(d.public.target_id) : `/devices/${encodeURIComponent(d.id)}`)
/** The icon of a device's kind; a globe for a public target. */
/** The tag of a public target's row (a fix, a device, a Home fix): the finding is on one of the customer's public addresses, found by
 *  External exposure, not on a device of the network. */
export function ExternalTag() {
  const { t } = useTranslation()
  return <Tag icon={Globe} title={t('publicIssue.externalHint')}>{t('publicIssue.external')}</Tag>
}

/** The tag of a CVE row the exploited list says ransomware campaigns use (CveRow.ransomware), on a device or a public target alike. */
/** The tag on a CVE row its step's release is not known to fix: what it needs instead. */
export function RestTag({ step, fix }: { step: FixWords; fix: FixWords }) {
  const words = useStepWords()
  return <Tag tone="warn">{words.tag(step, fix)}</Tag>
}

/** The short note of a fix row whose step comes first for a CVE it is not known to fix: the CVE and what it needs ("CVE-2023-36845 ·
 *  No fixed release named"), on Home's After that rows and the report's Do these first rows alike; the sentence is in the row's notes. */
export function CauseNote({ step, cve, fix }: { step: FixWords; cve: string; fix: FixWords | null }) {
  const words = useStepWords()
  return <><code className="font-mono">{cve}</code>{fix ? <> · {words.tag(step, fix)}</> : null}</>
}

/** The tag of a CVE row whose CVE is an older CVE with no evidence of exploitation (CveRow.older): published more than 12 months ago,
 *  ranked by its evidence first, then its age. It says nothing about how the finding was found. */
export function OlderTag() {
  const { t } = useTranslation('findings')
  return <Tag title={t('meta.olderHint')}>{t('meta.olderTag')}</Tag>
}

/** The chip of a finding whose affected versions were read by AI (CveRow.verification.read_by_ai), the sentence on hover; on a
 *  block or card of fixes, with how many of its findings (nothing when none). */
export function ReadByAiTag({ count }: { count?: number }) {
  const { t } = useTranslation('findings')
  if (count === 0) return null
  return <Tag tone="accent" icon={Bot} title={t('readByAi.hint')}>{count ? t('readByAi.count', { count }) : t('readByAi.tag')}</Tag>
}

/** How many of a fix's findings are older CVEs (FixBlock.older, FixCard.older): "2 of these are older CVEs, published before 18 Dec
 *  2025" (the reporting window's 12 months); nothing when none. */
export function OlderCount({ count }: { count: number }) {
  const { t } = useTranslation('findings')
  const [before] = useState(() => fmtDate(new Date(Date.now() - OLDER_AFTER_MS).toISOString())) // the day, once per mount
  if (count <= 0) return null
  return <span data-testid="older-count">{t('byFix.older', { count, date: before })}</span>
}
/** The reporting window: a CVE published longer ago is an older CVE (the backend's OlderAfter). */
const OLDER_AFTER_MS = 365 * 24 * 3600 * 1000

export function RansomwareTag() {
  const { t } = useTranslation()
  return <Tag tone="danger" title={t('publicIssue.ransomwareHint')}>{t('findings:meta.ransomware')}</Tag>
}

export const deviceIcon = (d: Pick<DeviceRef, 'kind' | 'public'>): LucideIcon => (d.public ? Globe : kindIcon(d.kind))
/** A finding closed because a later scan of its public target no longer found it (External exposure's "gone"): no person closed it,
 *  and it cannot be reopened from here (the next scan that finds it opens it again). */
export const isGone = (d: Pick<DeviceRef, 'public'>, h: Pick<Handled, 'via'> | null | undefined) => !!d.public && h?.via === 'scan_clear'

/** What a public target is, in place of a device's kind: "Public IP", "Public domain", "Public domain under example.com" for a name
 *  found under a domain. Null for a device of the inventory. */
export function usePublicKind() {
  const { t } = useTranslation('findings')
  return (d: Pick<DeviceRef, 'public'>): string | null => {
    const p = d.public
    if (!p) return null
    const kind = t(`public.kind.${p.kind}`)
    return p.parent ? t('public.under', { kind, parent: p.parent }) : kind
  }
}

/** Where a device's badge leads: the device's Findings tab filtered to that status, or its questions (one rule, inventory's). */
export const deviceStatusLink = (device: string, status: NonNullable<DeviceStatus>['code']): string => deviceFindingsLink(device, status)

/** The fix as a sentence. On a device (`software` given) the update names the installed version: "Update OpenSSH 10.2p1 → 10.6";
 *  across devices: "Update OpenSSH to 10.6". */
export function useFixTitle() {
  const { t } = useTranslation('findings')
  return (fix: Omit<Fix, 'channel'> & { channel?: Fix['channel'] }, software?: SoftwareRef | null) => {
    const from = software?.version ?? null
    const to = fix.version
    // a fix that names no release says what to do without an empty slot ("Install the Linux kernel package  or later")
    switch (fix.kind) {
      case 'update': return !to ? t('fixLine.updateAny', { product: fix.product }) : from ? t('fixLine.updateFrom', { product: fix.product, from, to }) : t('fixLine.update', { product: fix.product, to })
      // a fix only Ubuntu Pro (ESM) or Windows ESU carries says so, as a short marker after the line ("… · Needs Ubuntu Pro")
      case 'distro_update': return !to ? t('fixLine.distroAny', { product: fix.product }) : fix.channel === 'ubuntu_pro' ? `${t('fixLine.distroPro', { product: fix.product, to })} · ${t('fixLine.needsPro')}` : t('fixLine.distro', { product: fix.product, to })
      case 'os_update': {
        const line = fix.ref ? t('fixLine.osRef', { product: fix.product, ref: fix.ref }) : to ? t('fixLine.osBuild', { product: fix.product, to }) : t('fixLine.osAny', { product: fix.product })
        return fix.channel === 'esu' ? `${line} · ${t('fixLine.needsEsu')}` : line
      }
      case 'feature_update': return to ? t('fixLine.feature', { product: fix.product, to }) : t('fixLine.featureAny', { product: fix.product })
      case 'restart': return to ? t('fixLine.restart', { product: fix.product, to }) : t('fixLine.restartAny', { product: fix.product })
      case 'end_of_life': return t('fixLine.endOfLife', { product: fix.product })
      case 'none_yet': return fix.channel === 'ubuntu_pro' ? `${t('fixLine.noneYetPro', { product: fix.product })} · ${t('fixLine.needsPro')}` : t('fixLine.noneYet', { product: fix.product })
      default: return t('fixLine.unknown', { product: fix.product })
    }
  }
}

/** The advisory of a fix, when it has one. A fix with no release to install and no advisory link (the vendor advisory to see) links its cause's
 *  CVE page instead, where the CVE record's references are: the person always has somewhere to read what the vendor says. */
export function FixLink({ fix, cve }: { fix: Fix; cve?: string }) {
  const { t } = useTranslation('findings')
  if (!fix.url && cve && (fix.kind === 'none_yet' || fix.kind === 'end_of_life' || fix.kind === 'unknown')) {
    return (
      <Link to={`/cve/${encodeURIComponent(cve)}`} onClick={(e) => e.stopPropagation()} className="text-meta link">
        {t('fixLine.advisories', { cve })}
      </Link>
    )
  }
  if (!fix.url) return null
  return (
    <a href={fix.url} target="_blank" rel="noopener noreferrer" onClick={(e) => e.stopPropagation()} className="text-meta link">
      {fix.kind === 'none_yet' || fix.kind === 'end_of_life' || fix.kind === 'unknown' ? t('fixLine.advisory') : t('fixLine.notes')}
    </a>
  )
}

const BANDS = ['critical', 'high', 'medium', 'low', 'none'] as const
/** "2 Critical · 18 High · 5 Medium · 1 with no score". */
export function SeverityLine({ counts, className }: { counts: SeverityCounts; className?: string }) {
  const { t } = useTranslation()
  const parts = BANDS.filter((b) => counts[b] > 0).map((b) => `${counts[b]} ${t(`severity.${b}`)}`)
  if (counts.unscored > 0) parts.push(t('cveList.unscored', { count: counts.unscored }))
  return parts.length ? <span className={className ?? 'text-meta text-muted'}>{parts.join(' · ')}</span> : null
}

/** A device as the lists name it: its page, its address, "Not added", and its badge (a link to its findings with that status).
 * link false names the device without a link, where another row of the same list already links to its page; `to` links another
 * part of its page (its possible findings). In a line of text (a row's meta line, a table cell). */
export function DeviceLine({ device, status, badge = true, link = true, to }: { device: DeviceRef; status?: DeviceStatus; badge?: boolean; link?: boolean; to?: string }) {
  const row = useDeviceRow()(device, { status, badge, link, to })
  return (
    <span className="flex flex-wrap items-center gap-x-2 gap-y-1">
      <RowTitle to={row.to}>{row.title}</RowTitle>
      <span className="text-meta text-muted">{row.sub}</span>
      {row.badges}
    </span>
  )
}

/** A device as the title of a ListRow (spread into it): its name, a link to its page (or `to`), its address as the note, then
 *  "Not added yet" and its badge. */
export function useDeviceRow() {
  const { t } = useTranslation('findings')
  const publicKind = usePublicKind()
  return (device: DeviceRef, { status, badge = true, link = true, to }: { status?: DeviceStatus; badge?: boolean; link?: boolean; to?: string } = {}) => ({
    title: device.name,
    to: link ? (to ?? deviceLink(device)) : undefined,
    // a public target is named by its address: what it is says more than the address again
    sub: publicKind(device) ?? device.ip ?? t('noIp'),
    badges: <>
      <NotAddedChip asset={{ approved: device.added, ignored: device.ignored }} />
      {badge && status ? <StatusBadge code={status.code} count={status.count} older={status.older_build} to={deviceStatusLink(device.id, status.code)} /> : null}
    </>,
  })
}

/** The inventory's view of a device for its Add device and Ignore actions. */
export const asAsset = (d: DeviceRef) => ({ id: d.id, name: d.name, hostname: null, ip: d.ip ?? '—', kind: d.kind, display: d.name, approved: d.added, ignored: d.ignored })

/** Words of a software name that name its maker, not the product ("Eclipse Temurin JDK" is Temurin). */
const MAKERS = new Set(['eclipse', 'microsoft', 'oracle', 'apache', 'mozilla', 'google', 'adobe', 'the', 'ibm', 'amazon', 'azul', 'red', 'hat'])

/** A software line in a few characters that tell it from its neighbours: the product's first word and its version ("Java 8.0.4910",
 *  "Temurin 21.0.7"). The full name is for the hover text. */
export function shortLine(name: string, version: string | null | undefined): string {
  const words = name.split(/\s+/).filter(Boolean)
  const word = words.find((w) => !MAKERS.has(w.toLowerCase()) && !/\d/.test(w)) ?? words[0] ?? ''
  return [word, version].filter(Boolean).join(' ')
}

/** A program out of support with its release line: ".NET Runtime 6"; a name that holds the line already stays as it is
 *  ("Microsoft.NETCore.App 6.0.25 (x64)" of line 6). */
export function endedName({ software, line }: { software: string; line: string }): string {
  return !line || ` ${software} `.replace(/[^\w.]+/g, ' ').includes(` ${line}`) ? software : `${software} ${line}`
}
