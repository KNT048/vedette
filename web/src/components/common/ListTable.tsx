// The hairline list: one header row, urgency sections, fix rows that open onto their CVE rows, device headers, and the "Show N
// more / Show all" line, on one grid (index.css .lt-*) so every column lines up across Findings by fix, by device and Home.
// Urgency is not a column: rows sit under a section that says it in words once, and each row carries its glyph.
import { useId, type KeyboardEvent, type ReactNode } from 'react'
import { Link } from 'react-router'
import { useTranslation } from 'react-i18next'
import { ChevronRight, type LucideIcon } from 'lucide-react'
import type { OpenFindingStatus } from '@/lib/statusCodes'
import { cn } from '@/lib/utils'
import { Collapse } from '@/components/ui/collapse'
import { SeverityChip, UrgencyGlyph, UrgencyMarker, type Band, type SeverityValue } from './status'
import { hasSelection } from './DataTable'
import { SkeletonRows } from './States'
import { TextAction } from './TextLink'

const fmt = (n: number) => n.toLocaleString('en-US')

/** The frame of a list: hairline border, 10 px radius. `devices={false}` folds the devices column (a list inside one device). */
export function ListTable({ label, devices = true, flat = false, className, children }: { label: string; devices?: boolean; className?: string; children: ReactNode
  /** CVE rows at the top level (search results), not under a fix: no tree line. */
  flat?: boolean }) {
  return (
    <section aria-label={label} data-devices={devices ? undefined : 'off'} data-flat={flat ? '' : undefined} className={cn('lt overflow-hidden rounded-lg border border-rule bg-surface text-sm', className)}>
      {children}
    </section>
  )
}

/** The column names, once at the top (a phone has none: each row says its own). */
export function ListHead({ first, severity, devices, count }: { first: string; severity?: string; devices?: string; count?: string }) {
  const { t } = useTranslation()
  return (
    <div aria-hidden className="lt-row lt-head h-8.5 border-b border-rule bg-subtle text-caption font-medium text-faint">
      <span className="lt-lead" />
      <span className="lt-main">{first}</span>
      <span className="lt-sev">{severity ?? t('list.severity')}</span>
      <span className="lt-dev text-faint">{devices ?? t('list.devices')}</span>
      <span className="lt-num text-faint">{count ?? t('list.cves')}</span>
    </div>
  )
}

/** An urgency section: the words for the glyphs below it, said once, with the meaning beside them. Exploited sections read crimson. */
export function ListSection({ status, aside }: { status: OpenFindingStatus; aside?: ReactNode }) {
  const { t } = useTranslation()
  const hot = status === 'under_attack' || status === 'exploited'
  return (
    <div data-layer={status} className="lt-band flex h-8 items-center gap-2.5 overflow-hidden whitespace-nowrap border-b border-rule bg-subtle pr-4 pl-12 text-caption [&:not(:first-child)]:border-t">
      <UrgencyGlyph status={status} />
      <span className={cn('font-semibold', hot ? 'text-danger' : 'text-ink')}>{t(`findingStatus.${status}`)}</span>
      <span className="lt-band-hint min-w-0 truncate text-faint">{t(`findingStatus.meaning.${status}`)}</span>
      {aside ? <span className="ml-auto text-faint">{aside}</span> : null}
    </div>
  )
}

/** The devices of a row: the first name, cut if it must be, and a count that never is. The full list is the hover text. `mark`: a
 *  short label after them that is never cut either (a fix's "Not added" when a device of it is not added yet). */
export function DeviceNames({ names, mark }: { names: string[]; mark?: ReactNode }) {
  if (!names.length) return null
  return (
    <span className="flex min-w-0 max-w-full items-baseline gap-1.5" title={names.join(', ')}>
      <span className="min-w-0 truncate">{names[0]}</span>
      {names.length > 1 ? <span className="shrink-0 rounded-xs bg-sunken px-1.5 text-caption font-semibold leading-4.5 text-muted tabular-nums">+{fmt(names.length - 1)}</span> : null}
      {mark ? <span className="shrink-0">{mark}</span> : null}
    </span>
  )
}

/**
 * A fix: one row that opens onto its CVE rows (`children`, drawn when `open`). The glyph says its urgency, `title` the fix in words
 * ("Update OpenSSH to 10.6"), `note` the installed version (it yields first when the row is narrow), then the worst severity, the
 * devices and how many CVEs it clears. A row that leads to a page instead (`onOpen`, no `children`) has no chevron: its `rank` (the
 * order to act in) stands in the lead. `countWord` names what the count counts on a phone (default "CVEs"). `tag`: a short label
 * before the title (Home's "Public" on an issue of a public address); it keeps its words and the title yields instead. `deviceMark`: a
 * short label after the devices (DeviceNames `mark`).
 */
export function FixRow({ title, note, tag, status, severity, devices = [], deviceMark, count, open = false, onToggle, onOpen, rank, countWord, children }: {
  title: string; note?: ReactNode; tag?: ReactNode; status: OpenFindingStatus; severity?: SeverityValue | Band | null; devices?: string[]; deviceMark?: ReactNode; count: number
  open?: boolean; onToggle?: () => void; onOpen?: () => void; rank?: number; countWord?: string; children?: ReactNode
}) {
  const { t } = useTranslation()
  const body = useId()
  const leads = !!onOpen && !children
  return (
    <div className="border-rule [&+&]:border-t">
      <button type="button" aria-expanded={leads ? undefined : open} aria-controls={leads ? undefined : body} onClick={leads ? () => { if (!hasSelection()) onOpen() } : onToggle}
        className={cn('lt-row lt-fix group h-10.5 cursor-pointer transition-colors duration-75 hover:bg-sunken focus-visible:-outline-offset-2', !leads && 'select-none')}>
        <span className="lt-lead">{leads
          ? (rank !== undefined ? <span aria-hidden className="text-caption font-semibold text-faint tabular-nums">{rank}</span> : null)
          : <ChevronRight aria-hidden strokeWidth={2.2} className={cn('size-3.5 text-faint transition-transform duration-(--motion-base) ease-out', open && 'rotate-90 text-ink')} />}</span>
        <span className="lt-main">
          <UrgencyGlyph status={status} />
          {tag ? <span className="lt-tag">{tag}</span> : null}
          <strong title={title} className="lt-title font-medium text-ink">{title}</strong>
          {note ? <span className="lt-note text-caption text-faint">{note}</span> : null}
        </span>
        <span className="lt-sev">{severity !== undefined ? <SeverityChip severity={severity} /> : null}</span>
        <span className="lt-dev"><DeviceNames names={devices} mark={deviceMark} /></span>
        <span className="lt-num">{fmt(count)}<span className="lt-only-narrow"> {countWord ?? t('list.cve', { count })}</span></span>
      </button>
      {leads ? null : <Collapse open={open} id={body} role="group" aria-label={title} className="border-t border-rule bg-subtle">{children}</Collapse>}
    </div>
  )
}

/**
 * One CVE on a device: the id in mono, why it matters in a short note, its severity and (in a fix shared by devices) the device.
 * The row opens its detail on a click or Enter; a drag that selects text in it is a selection, not a click. `active`: its detail
 * is open (the drawer).
 */
export function CveRow({ cve, note, status, severity, device, deviceTitle, active, onOpen, action, label, children }: {
  cve: string; note?: ReactNode; status: OpenFindingStatus; severity?: SeverityValue | Band | null; device?: string; deviceTitle?: string; active?: boolean; onOpen: () => void
  /** Beside the id, before the note: a short label. */
  children?: ReactNode
  /** The row's one action (Confirm, Decide), at the end of its main column: the row is then no button itself, its id is (`label` names it). */
  action?: ReactNode; label?: string
}) {
  const key = (e: KeyboardEvent) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); onOpen() } }
  if (action) {
    return (
      <div aria-current={active || undefined} onClick={() => { if (!hasSelection()) onOpen() }}
        className={cn('lt-row lt-cve relative min-h-9 cursor-pointer transition-colors duration-75 hover:bg-sunken [&+&]:border-t [&+&]:border-rule/60',
          active && 'bg-accent-soft before:absolute before:inset-y-0 before:left-0 before:w-0.5 before:bg-accent-vivid hover:bg-accent-soft')}>
        <span className="lt-lead" aria-hidden />
        <span className="lt-main">
          <UrgencyGlyph status={status} />
          <button type="button" aria-label={label} onClick={(e) => { e.stopPropagation(); onOpen() }} className="rounded-xs font-mono text-meta text-ink underline-offset-4 hover:underline focus-visible:outline-2 focus-visible:outline-accent">{cve}</button>
          {children}
          {note ? <span className="lt-note text-caption text-faint">{note}</span> : null}
          <span className="lt-actions ml-auto flex flex-none items-center gap-1.5 py-1" onClick={(e) => e.stopPropagation()}>{action}</span>
        </span>
        <span className="lt-sev">{severity !== undefined ? <SeverityChip severity={severity} /> : null}</span>
        <span className="lt-dev" />
        <span className="lt-num" />
      </div>
    )
  }
  return (
    <div role="button" tabIndex={0} aria-current={active || undefined} onClick={() => { if (!hasSelection()) onOpen() }} onKeyDown={key}
      className={cn('lt-row lt-cve relative h-9 cursor-pointer transition-colors duration-75 hover:bg-sunken focus-visible:-outline-offset-2 [&+&]:border-t [&+&]:border-rule/60',
        active && 'bg-accent-soft before:absolute before:inset-y-0 before:left-0 before:w-0.5 before:bg-accent-vivid hover:bg-accent-soft')}>
      <span className="lt-lead" aria-hidden />
      <span className="lt-main">
        <UrgencyGlyph status={status} />
        <code className="font-mono text-meta text-ink">{cve}</code>
        {children}
        {note ? <span className="lt-note text-caption text-faint">{note}</span> : null}
      </span>
      <span className="lt-sev">{severity !== undefined ? <SeverityChip severity={severity} /> : null}</span>
      <span className="lt-dev text-meta text-faint">{device ? <span className="block truncate" title={deviceTitle ?? device}>{device}</span> : null}</span>
      <span className="lt-num" />
    </div>
  )
}

/**
 * A device as one summary row that opens onto its rows (Findings by device): the chevron, its kind's icon, its name (a link to its
 * page), kind and address, its worst urgency, `tags` (Not added yet), `note` (its fix count and first fix, muted, cut first), its worst
 * severity and how many CVEs. The opened rows (`children`, fix rows) sit one step in. A click anywhere on the row opens it, except
 * on the name and while text is selected; the chevron is the keyboard's toggle.
 */
export function DeviceRow({ icon: I, name, to, kind, address, status, severity, tags, note, aside, actions, count, open, onToggle, toggleLabel, children }: {
  icon: LucideIcon; name: string; to?: string; kind?: string; address?: string | null; status?: OpenFindingStatus; severity?: SeverityValue | Band | null
  tags?: ReactNode; note?: ReactNode; count: number; open: boolean; onToggle: () => void; toggleLabel: string; children?: ReactNode
  /** `aside`: a small figure after the note (a bar of the device's states); `actions` sit at the end of the row's main column. */
  aside?: ReactNode; actions?: ReactNode
}) {
  const { t } = useTranslation()
  const body = useId()
  return (
    <div className="border-rule [&+&]:border-t" data-testid="device-row">
      <div onClick={() => { if (!hasSelection()) onToggle() }}
        className="lt-row lt-fix lt-devrow group min-h-11 cursor-pointer transition-colors duration-75 hover:bg-sunken">
        <span className="lt-lead">
          <button type="button" aria-expanded={open} aria-controls={body} aria-label={toggleLabel} onClick={(e) => { e.stopPropagation(); onToggle() }}
            className="grid size-6 place-items-center rounded-sm focus-visible:outline-2 focus-visible:outline-accent">
            <ChevronRight aria-hidden strokeWidth={2.2} className={cn('size-3.5 text-faint transition-transform duration-(--motion-base) ease-out', open && 'rotate-90 text-ink')} />
          </button>
        </span>
        <span className="lt-main">
          <I aria-hidden className="size-4 shrink-0 text-faint" strokeWidth={1.9} />
          {to ? <Link to={to} title={name} onClick={(e) => e.stopPropagation()} className="lt-title font-semibold text-ink underline-offset-4 hover:underline">{name}</Link>
            : <strong title={name} className="lt-title font-semibold text-ink">{name}</strong>}
          {kind ? <span className="shrink-0 text-meta text-muted">{kind}</span> : null}
          {address ? <code className="shrink-0 font-mono text-caption text-faint">{address}</code> : null}
          {status ? <UrgencyMarker status={status} className="shrink-0" /> : null}
          {tags}
          {note ? <span className="lt-note text-caption text-faint">{note}</span> : null}
          {aside ? <span className="lt-aside flex-none">{aside}</span> : null}
          {actions ? <span className="lt-actions ml-auto flex flex-none items-center gap-2" onClick={(e) => e.stopPropagation()}>{actions}</span> : null}
        </span>
        <span className="lt-sev">{severity !== undefined ? <SeverityChip severity={severity} /> : null}</span>
        <span className="lt-dev" />
        <span className="lt-num font-medium text-ink">{fmt(count)}<span className="lt-only-narrow"> {t('list.cve', { count })}</span></span>
      </div>
      <Collapse open={open} id={body} role="group" aria-label={name} className="lt-nest border-t border-rule bg-subtle">{children}</Collapse>
    </div>
  )
}

/** A device once, then its fixes in the same rows (Findings by device): its kind's icon, name, kind, address, urgency and count.
 *  `to` makes the name a link to the device's page; `actions` sit at the end of the line (Add device, Ignore). */
export function DeviceHeader({ icon: I, name, kind, address, status, tags, count, to, actions }: {
  icon: LucideIcon; name: string; kind?: string; address?: string | null; status?: OpenFindingStatus; tags?: ReactNode; count: number; to?: string; actions?: ReactNode
}) {
  const { t } = useTranslation()
  return (
    <div className="lt-row lt-device min-h-11.5 border-b border-rule bg-subtle py-2 [&:not(:first-child)]:border-t">
      <span className="lt-device-main flex min-w-0 flex-wrap items-center gap-x-2.5 gap-y-1.5 pl-1">
        <I aria-hidden className="size-4 shrink-0 text-faint" strokeWidth={1.9} />
        {to ? <Link to={to} title={name} className="min-w-0 truncate text-base font-semibold text-ink underline-offset-4 hover:underline">{name}</Link>
          : <strong className="truncate text-base font-semibold text-ink">{name}</strong>}
        {kind ? <span className="text-muted">{kind}</span> : null}
        {address ? <code className="font-mono text-caption text-faint">{address}</code> : null}
        {status ? <UrgencyMarker status={status} className="ml-1" /> : null}
        {tags}
        {actions ? <span className="flex flex-wrap items-center gap-2 sm:ml-auto">{actions}</span> : null}
      </span>
      <span className="lt-num font-semibold text-ink">{fmt(count)}<span className="lt-only-narrow"> {t('list.cve', { count })}</span></span>
    </div>
  )
}

/** The line under a long group: how many show, "Show all N", then "Show 50 more" and "Show fewer". */
export function ShowMore({ shown, total, expanded, onAll, onMore, onFewer, step = 50, children }: {
  shown: number; total: number; expanded: boolean; onAll: () => void; onMore: () => void; onFewer: () => void; step?: number; children?: ReactNode
}) {
  const { t } = useTranslation()
  const rest = total - shown
  return (
    <div className="lt-more flex min-h-9.5 flex-wrap items-center gap-x-4 gap-y-1 border-t border-rule py-2 pr-4 pl-18 text-meta text-faint">
      <span className="tabular-nums">{t('list.showing', { shown: fmt(Math.min(shown, total)), total: fmt(total) })}</span>
      {rest > 0 && !expanded ? <TextAction onClick={onAll}>{t('list.showAll', { total: fmt(total) })}</TextAction> : null}
      {rest > 0 && expanded ? <TextAction onClick={onMore}>{t('list.showMore', { count: Math.min(step, rest) })}</TextAction> : null}
      {expanded ? <TextAction quiet onClick={onFewer}>{t('list.showFewer')}</TextAction> : null}
      {children}
    </div>
  )
}

/** The line under a group's rows that holds what acts on the whole group: its advisory link, its marks and its actions
 *  ("Close these"). Indented like the rows it follows. */
export function ListActions({ children, className }: { children: ReactNode; className?: string }) {
  return <div className={cn('lt-more flex min-h-10 flex-wrap items-center gap-x-4 gap-y-2 border-t border-rule py-2 pr-4 pl-18 text-meta text-faint', className)}>{children}</div>
}

/** The foot of a long list: its own "Show more" button and how many the view holds. */
export function ListFoot({ children }: { children: ReactNode }) {
  return <div className="flex flex-wrap items-center gap-x-3.5 gap-y-2 border-t border-rule px-4 py-3 text-meta text-faint">{children}</div>
}

/** Rows that wait for their data, in the list's own shape. */
export function ListSkeleton({ rows = 6, label }: { rows?: number; label?: string }) {
  const { t } = useTranslation()
  return <div role="status" aria-busy="true" className="late" aria-label={label ?? t('loading')}><SkeletonRows rows={rows} columns={2} /></div>
}
