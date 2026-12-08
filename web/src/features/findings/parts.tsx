// Small pieces the Findings screen's lists share: the fix in words, the severity count line, a device's name line and the link of
// a device's badge.
import { Link } from 'react-router'
import { useTranslation } from 'react-i18next'
import { RowTitle } from '@/components/common/ListParts'
import { StatusBadge } from '@/components/common/status'
import type { DeviceRef, DeviceStatus, Fix, SeverityCounts, SoftwareRef } from './types'
import { NotAddedChip } from './NotAdded'
import { deviceFindingsLink } from '@/features/inventory/RiskMarker'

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
      case 'none_yet': return fix.channel === 'ubuntu_pro' ? `${t('fixLine.noneYetPro', { product: fix.product })} · ${t('fixLine.needsPro')}` : t('fixLine.noneYet', { product: fix.product })
      default: return t('fixLine.unknown', { product: fix.product })
    }
  }
}

/** The advisory of a fix, when it has one. A fix with no release to install and no advisory link (the vendor advisory to see) links its cause's
 *  CVE page instead, where the CVE record's references are: the person always has somewhere to read what the vendor says. */
export function FixLink({ fix, cve }: { fix: Fix; cve?: string }) {
  const { t } = useTranslation('findings')
  if (!fix.url && cve && (fix.kind === 'none_yet' || fix.kind === 'unknown')) {
    return (
      <Link to={`/cve/${encodeURIComponent(cve)}`} onClick={(e) => e.stopPropagation()} className="text-meta link">
        {t('fixLine.advisories', { cve })}
      </Link>
    )
  }
  if (!fix.url) return null
  return (
    <a href={fix.url} target="_blank" rel="noopener noreferrer" onClick={(e) => e.stopPropagation()} className="text-meta link">
      {fix.kind === 'none_yet' || fix.kind === 'unknown' ? t('fixLine.advisory') : t('fixLine.notes')}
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
  return (device: DeviceRef, { status, badge = true, link = true, to }: { status?: DeviceStatus; badge?: boolean; link?: boolean; to?: string } = {}) => ({
    title: device.name,
    to: link ? (to ?? `/devices/${encodeURIComponent(device.id)}`) : undefined,
    sub: device.ip ?? t('noIp'),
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
