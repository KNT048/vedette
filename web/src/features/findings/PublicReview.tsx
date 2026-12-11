// Findings › Needs review, the public group (S-EXP-2): the exploited CVEs External exposure found on the public targets whose evidence
// does not prove the flaw (a version that does not compare, a fix the distribution may have backported, a library's version, an OpenVAS
// result it is not sure of). Never counted open, like the maybe-affected CVEs; nothing for the AI or a person to answer here either: a
// scan that proves it, or the person who looks at the target, settles it. One row per target (its name leads to its target page),
// opening onto its CVEs; a CVE opens its finding's drawer, which says why it is here and closes it like any public finding.
import { useMemo, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { CveRow, DeviceRow, ListHead, ListTable } from '@/components/common/ListTable'
import { Section } from '@/components/common/PageHeader'
import { OPEN_FINDING_STATUSES, type OpenFindingStatus } from '@/lib/statusCodes'
import { useHowFound, whereOf } from '@/features/exposure/exploited'
import { usePublicReview } from './api'
import { deviceIcon, deviceLink, usePublicKind } from './parts'
import type { DeviceRef, PublicReviewRow } from './types'

const BANDS = ['critical', 'high', 'medium', 'low', 'none'] as const
const worstOf = (rows: PublicReviewRow[]) => BANDS.find((b) => rows.some((r) => r.severity?.band === b)) ?? null
const isOpenStatus = (s: string): s is OpenFindingStatus => (OPEN_FINDING_STATUSES as readonly string[]).includes(s)
const textOf = (r: PublicReviewRow) => [r.cve, r.device.name, r.software?.name ?? '', r.software?.version ?? '', whereOf(r.public)].join(' ').toLowerCase()

/** The group, under the tab's own list: `search` the tab's search box, `device` one device's list (only a public target's own rows
 *  then), `activeId` the finding the drawer shows, `onOpen` opens one. Nothing while there are none. */
export function PublicReview({ search, device, activeId, onOpen }: { search: string; device: string; activeId: string; onOpen: (id: string) => void }) {
  const { t } = useTranslation('findings')
  const q = usePublicReview()
  const needle = search.trim().toLowerCase()
  const [open, setOpen] = useState<Set<string>>(new Set())
  const toggle = (k: string) => setOpen((s) => { const n = new Set(s); if (n.has(k)) n.delete(k); else n.add(k); return n })
  const targets = useMemo(() => {
    const by = new Map<string, { device: DeviceRef; rows: PublicReviewRow[] }>()
    for (const r of q.data?.items ?? []) {
      if ((device && r.device.id !== device) || (needle && !textOf(r).includes(needle))) continue
      const g = by.get(r.device.id) ?? { device: r.device, rows: [] }
      g.rows.push(r)
      by.set(r.device.id, g)
    }
    return [...by.values()] // in the box's order: the most urgent first
  }, [q.data, device, needle])
  if (!targets.length) return null
  return (
    // the list is the region, named by the same title: the section around it has no name of its own (no second region of that name)
    <Section title={t('publicReview.title')} description={t('publicReview.line')} info={t('publicReview.info')}>
      <ListTable label={t('publicReview.title')} devices={false}>
        <ListHead first={t('open.colDevice')} devices="" count={t('open.colCount')} />
        {targets.map((g) => <TargetRow key={g.device.id} device={g.device} rows={g.rows} open={open.has(g.device.id)} onToggle={() => toggle(g.device.id)} activeId={activeId} onOpen={onOpen} />)}
      </ListTable>
    </Section>
  )
}

/** One public target: what it is, its worst severity and its CVEs; opened, one row per CVE with where and how it was found. */
function TargetRow({ device, rows, open, onToggle, activeId, onOpen }: { device: DeviceRef; rows: PublicReviewRow[]; open: boolean; onToggle: () => void; activeId: string; onOpen: (id: string) => void }) {
  const { t } = useTranslation('findings')
  const how = useHowFound()
  const publicKind = usePublicKind()
  return (
    <DeviceRow icon={deviceIcon(device)} name={device.name} to={deviceLink(device)} kind={publicKind(device) ?? undefined} severity={worstOf(rows)} count={rows.length}
      open={open} onToggle={onToggle} toggleLabel={t('publicReview.toggle', { target: device.name })}>
      {rows.map((r) => (
        <CveRow key={r.id} cve={r.cve} status={isOpenStatus(r.status) ? r.status : 'exploited'} severity={r.severity} active={r.id === activeId} onOpen={() => onOpen(r.id)}
          note={[r.software ? [r.software.name, r.software.version].filter(Boolean).join(' ') : '', whereOf(r.public), how(r.public)].filter(Boolean).join(' · ')} />
      ))}
    </DeviceRow>
  )
}
