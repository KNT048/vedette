// The device's Software tab says, on each software row, what it needs: its open findings (count, most urgent status, the fix that
// closes them), its possible CVEs (the ones Vedette cannot decide, those checked again after an update apart) and whether its release
// line is out of support, from the same answers as the device's Findings tab (GET /findings/devices?device=<id>, GET
// /findings/possible?device=<id>), and how many CVEs name its program without a version Vedette can compare (GET
// /findings/devices/<id>/not-compared, the list one click away); nothing on a clean row.
import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { CveList, StatusBadge } from '@/components/common/status'
import { Dialog, DialogContent } from '@/components/ui/dialog'
import { fmtDate } from '@/lib/format'
import { useModuleEnabled } from '@/lib/modules'
import { OPEN_FINDING_STATUSES } from '@/lib/statusCodes'
import { useAllPossible, useDeviceCards, useNotCompared } from './api'
import { useFixTitle } from './parts'
import type { FixBlock, OpenStatus } from './types'

const ONE = { offset: 0, limit: 1 }

/** What one software line needs: its fix blocks (open findings), its possible CVEs and, out of support, the day that ended (null:
 *  only the CVE record says it). */
type Needs = { blocks: FixBlock[]; check: number; ended?: { day: string | null }; unread: Unread }
/** The CVEs that could not be compared with the line: how many, and their ids (the newest ones only past what the API lists). */
type Unread = { count: number; cves: string[] }
const NONE: Unread = { count: 0, cves: [] }
/** The rows of one software name the same CVEs or others: the union of the ids, and no fewer than either row counts. */
const bothUnread = (a: Unread, b: Unread): Unread => {
  const cves = [...new Set([...a.cves, ...b.cves])]
  return { count: Math.max(cves.length, a.count, b.count), cves }
}

const layer = (s: OpenStatus) => OPEN_FINDING_STATUSES.indexOf(s)
const worstOf = (blocks: FixBlock[]) => blocks.reduce<OpenStatus | null>((w, b) => (w === null || layer(b.status) < layer(w) ? b.status : w), null)
const findingsOf = (blocks: FixBlock[]) => blocks.reduce((s, b) => s + b.findings.length, 0)

/** The device's needs by software line id, or the state while there is none. */
export function useSoftwareNeeds(assetId: string): Map<string, Needs> | 'off' | 'pending' | 'error' {
  const on = useModuleEnabled('findings')
  const cards = useDeviceCards({ device: assetId }, ONE, on === true)
  const possible = useAllPossible({ device: assetId }, on === true) // every page: a device can have more rows than one page holds
  const unread = useNotCompared(assetId, on === true) // an extra line: the other needs show without it
  if (on === false) return 'off'
  if (cards.isError || possible.isError) return 'error'
  if (on === undefined || cards.isPending || possible.isPending) return 'pending'
  const m = new Map<string, Needs>()
  const entry = (id: string) => {
    const e = m.get(id) ?? { blocks: [], check: 0, unread: NONE }
    m.set(id, e)
    return e
  }
  for (const card of cards.data.items) {
    if (card.device.id !== assetId) continue
    for (const b of card.blocks) if (b.software) entry(b.software.id).blocks.push(b)
  }
  for (const r of possible.data.items) if (r.software && r.group && r.group !== 'update') entry(r.software.id).check += 1
  for (const e of possible.data.counts.support_ended) for (const d of e.devices) if (d.device.id === assetId) entry(d.software.id).ended = { day: e.ended }
  for (const u of unread.data?.items ?? []) entry(u.software).unread = { count: u.count, cves: u.cves }
  return m
}

/** The needs keyed by the row each software is shown as. A finding names the software line it is on, and that can be any row of
 *  the software: the device page shows one line per software (inventory's effective row) and lists the other rows under it
 *  (also_seen). `lineOf` maps every row id to the id of its line; the needs of all the rows of a line are merged. */
export function needsByLine(needs: ReturnType<typeof useSoftwareNeeds>, lineOf: ReadonlyMap<string, string>): ReturnType<typeof useSoftwareNeeds> {
  if (!(needs instanceof Map)) return needs
  const m = new Map<string, Needs>()
  for (const [id, n] of needs) {
    const line = lineOf.get(id) ?? id
    const e = m.get(line)
    m.set(line, e ? { blocks: [...e.blocks, ...n.blocks], check: e.check + n.check, ended: e.ended ?? n.ended, unread: bothUnread(e.unread, n.unread) } : n)
  }
  return m
}

/** The order of a row by what it needs, for sorting the Software tab (higher first): the most urgent status of its open findings,
 *  then their number; a row with only possible CVEs after every row with findings; 0 for a clean row and while the answer is not
 *  there. */
export function needsRank(needs: ReturnType<typeof useSoftwareNeeds>, softwareId: string): number {
  const n = needs instanceof Map ? needs.get(softwareId) : undefined
  if (!n) return 0
  const worst = worstOf(n.blocks)
  if (worst !== null) return (OPEN_FINDING_STATUSES.length - layer(worst)) * 1_000_000 + Math.min(findingsOf(n.blocks), 999_999)
  return Math.min(Math.max(n.check, n.ended ? 1 : 0), 999_999)
}

/** One software row's needs. */
export function SoftwareNeeds({ softwareId, needs }: { assetId: string; softwareId: string; needs: ReturnType<typeof useSoftwareNeeds> }) {
  const { t } = useTranslation('findings')
  const title = useFixTitle()
  if (needs === 'off') return <span className="text-meta text-muted">{t('needs.off')}</span>
  if (needs === 'pending') return <span className="text-meta text-muted">{t('needs.pending')}</span>
  if (needs === 'error') return <span className="text-meta text-muted">{t('needs.error')}</span>
  const n = needs.get(softwareId)
  if (!n) return null
  const worst = worstOf(n.blocks)
  const count = findingsOf(n.blocks)
  const fixes = [...new Set(n.blocks.filter((b) => b.fix.kind !== 'none_yet' && b.fix.kind !== 'unknown').map((b) => title(b.fix, b.software)))]
  // plain text: the device's Findings tab and its possible findings are one click away on this page, so the rows repeat no link
  return (
    <div className="grid gap-1 text-meta">
      {worst !== null ? (
        <span className="flex flex-wrap items-center gap-x-2 gap-y-1">
          <span className="font-medium">{t('needs.findings', { count })}</span>
          <StatusBadge code={worst} />
          {fixes.map((f) => <span key={f}>{f}</span>)}
        </span>
      ) : null}
      {n.check > 0 ? <span className="text-muted">{t('needs.toCheck', { count: n.check })}</span> : null}
      {n.ended ? <span>{n.ended.day ? t('needs.supportEnded', { day: fmtDate(n.ended.day) }) : t('needs.unsupported')}</span> : null}
      {n.unread.count > 0 ? <NotComparedLine {...n.unread} /> : null}
    </div>
  )
}

/** The CVEs that name the program without a version to compare: one line, their ids behind it. Nothing to do about them, so no
 *  badge and no place in any count. */
function NotComparedLine({ count, cves }: Unread) {
  const { t } = useTranslation('findings')
  const [open, setOpen] = useState(false)
  return (
    <>
      <button type="button" className="justify-self-start text-left text-muted underline decoration-dotted underline-offset-2" onClick={(e) => { e.stopPropagation(); setOpen(true) }}>
        {t('needs.notCompared', { count })}
      </button>
      <Dialog open={open} onOpenChange={setOpen}>
        <DialogContent title={t('needs.notComparedTitle')}
          description={count > cves.length ? `${t('needs.notComparedNote')} ${t('needs.notComparedNewest', { shown: cves.length, count })}` : t('needs.notComparedNote')}>
          {/* presses stay in the dialog: the row behind it opens nothing */}
          <div className="max-h-[50vh] overflow-auto" onClick={(e) => e.stopPropagation()}>
            <CveList items={cves.map((cve) => ({ cve }))} label={t('needs.notComparedTitle')} />
          </div>
        </DialogContent>
      </Dialog>
    </>
  )
}

/** The device's operating system has no row of its own on the Software tab when the OS comes from SNMP or what the device states
 *  (its findings are on "os:<device>"): one line above the table says what it needs; nothing when clean. */
export function OsNeeds({ assetId, needs }: { assetId: string; needs: ReturnType<typeof useSoftwareNeeds> }) {
  const { t } = useTranslation('findings')
  const id = `os:${assetId}`
  if (!(needs instanceof Map) || !needs.has(id)) return null
  return (
    <div className="mb-3 grid gap-1 rounded-md border border-rule bg-surface px-4 py-3 text-sm">
      <span className="font-medium">{t('needs.os')}</span>
      <SoftwareNeeds assetId={assetId} softwareId={id} needs={needs} />
    </div>
  )
}
