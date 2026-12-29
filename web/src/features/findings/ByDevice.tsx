// A device's open findings as a card (the device page's Findings tab): one block per fix ("Update OpenSSH 10.2p1 → 10.6: fixes 3
// CVEs") with its CVEs in the server's order (urgency, EPSS, the newer CVE, then severity), each one click from its finding; the lines no release fixes yet wait in a group of
// their own. The Findings screen draws the same data in its own rows (OpenList.tsx).
import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { ListRow, ListSummary, RowList } from '@/components/common/ListParts'
import { CveList, StatusBadge } from '@/components/common/status'
import { Button } from '@/components/ui/button'
import { useCan } from '@/lib/session'
import type { HandleRow } from './HandleDialog'
import { NotAdded } from './NotAdded'
import { asAsset, FixLink, OlderCount, OlderTag, RestTag, useDeviceRow, useFixTitle, ReadByAiTag } from './parts'
import { useStepWords } from './rest'
import { AiFoundCount, AiFoundMark } from './FoundByAi'
import type { DeviceCard, DeviceRef, FixBlock } from './types'

/** A fix block the vendor has no fix for yet ("No fix known yet") at the least urgent status (update_recommended): nothing in it is
 *  more urgent than the least urgent update, so it waits in a group of its own after the software to update. Any other no-fix block
 *  (exploited, under attack, a public exploit, critical on an edge device) keeps its place by urgency; one with no fix data ("See the
 *  vendor advisory") stays in the ranked list too, since the advisory may name a fix. */
const waits = (b: FixBlock) => b.fix.kind === 'none_yet' && b.status === 'update_recommended'

export type Handling = { device: DeviceRef; rows: HandleRow[]; fix?: string; software?: string | null; complete?: boolean }

/** One fix of a device, ranked in the order to do them: "1  Update OpenSSH 10.2p1 → 10.6  fixes 3 CVEs  [Exploited]"; its CVEs open on
 *  click, so a device reads as the software to update, not as hundreds of CVE rows. */
function Block({ device, block, rank, narrowed, onHandle }: { device: DeviceRef; block: FixBlock; rank?: number; narrowed: boolean; onHandle: (h: Handling) => void }) {
  const { t } = useTranslation('findings')
  const [open, setOpen] = useState(false)
  const can = useCan('operator')
  const title = useFixTitle()
  const need = can ? undefined : t('common:needRole', { role: t('common:role.operator') })
  const words = useStepWords()
  const all: HandleRow[] = block.findings.map((f) => ({ id: f.id, cve: f.cve, severity: f.severity, status: f.status }))
  // closing the block closes what its release fixes; its rest (rows it is not known to fix) closes from each row, and becomes the line's next step
  const restIds = new Set(block.findings.filter((f) => f.rest_fix).map((f) => f.id))
  const rows = all.filter((r) => !restIds.has(r.id))
  const restOf = new Map(block.findings.flatMap((f) => (f.rest_fix ? [[f.id, f.rest_fix] as const] : [])))
  const aiIds = new Set(block.findings.filter((f) => f.ai).map((f) => f.id)) // only these read their view for the reading
  const communityIds = new Set(block.findings.filter((f) => f.ai && f.community).map((f) => f.id)) // research other boxes shared
  const olderIds = new Set(block.findings.filter((f) => f.older).map((f) => f.id)) // older CVEs with no evidence of exploitation
  const what = title(block.fix, block.software)
  const panel = `block-${`${device.id}-${block.fix.key}`.replace(/[^\w-]/g, '_')}`
  return (
    <ListRow label={what} rank={rank} title={what}
      toggle={{ open, onToggle: () => setOpen((o) => !o), controls: panel, label: t('byDevice.toggleFix', { fix: what }) }}
      sub={block.fix.kind === 'none_yet' || block.fix.kind === 'end_of_life' || block.fix.kind === 'unknown' ? t('byDevice.affects', { count: block.findings.length }) : t('byDevice.fixes', { count: rows.length })}
      badges={<><StatusBadge code={block.status} /><FixLink fix={block.fix} cve={block.cause} /><AiFoundCount count={block.ai_found} community={block.community_found} /><ReadByAiTag count={block.read_by_ai ?? 0} /><OlderCount count={block.older} /></>}
      meta={[block.findings.length > 1 || block.cause_rest ? t(block.cause_rest ? 'byFix.becauseRest' : 'byDevice.cause', { cve: block.cause }) : null,
        [block.line_change ? words.lineChange(block.fix, block.software?.version) : '', words.line(block.fix, block.rest, block.findings.length)].filter(Boolean).join(' ') || null]}
      actions={rows.length ? <Button size="sm" disabled={!can} title={need} aria-label={t('byDevice.handleBlockOf', { fix: what, device: device.name })}
        onClick={() => onHandle({ device, rows, fix: block.fix.key, software: block.software?.id ?? null, complete: !narrowed })}>{t('byDevice.handleBlock')}</Button> : undefined}
      panel={<CveList rows showStatus ordered label={t('byDevice.cvesOf', { fix: what })}
        items={block.findings.map((f) => ({ cve: f.cve, id: f.id, severity: f.severity, status: f.status, urgency: f.urgency, verification: f.verification, held: f.held, to: `/findings/${encodeURIComponent(f.id)}` }))}
        action={(i) => (
          <>
            {i.id && restOf.has(i.id) ? <RestTag step={block.fix} fix={restOf.get(i.id)!} /> : null}
            {i.id && aiIds.has(i.id) ? <AiFoundMark id={i.id} cve={i.cve} community={communityIds.has(i.id)} /> : null}
            {i.verification?.read_by_ai ? <ReadByAiTag /> : null}
            {i.id && olderIds.has(i.id) ? <OlderTag /> : null}
            <Button size="sm" variant="ghost" className="h-7" disabled={!can} title={need} aria-label={t('byDevice.handleOneOf', { cve: i.cve, device: device.name })}
              onClick={() => onHandle({ device, rows: all.filter((r) => r.id === i.id) })}>{t('byDevice.handleOne')}</Button>
          </>
        )} />} />
  )
}

/** One device, ranked by how urgent its findings are: its name line and badge, Add device and Ignore while nobody added it, then
 *  its fix blocks. On the device's own page (`own`) the page already names the device and offers those actions: the card is its
 *  counts and its fix blocks, a list of its own. */
export function DeviceCardView({ card, rank, narrowed, onHandle, own = false }: { card: DeviceCard; rank?: number; narrowed: boolean; onHandle: (h: Handling) => void; own?: boolean }) {
  const { t } = useTranslation('findings')
  const title = useFixTitle()
  const deviceRow = useDeviceRow()
  const [open, setOpen] = useState(false) // By device: a device opens on click, like a fix in By fix
  const counts = t('byDevice.counts', { count: card.findings, cves: card.cves })
  const urgency = (['under_attack', 'exploited', 'public_exploit', 'critical_edge', 'update_recommended'] as const).filter((k) => card.counts[k] > 0).map((k) => t(`common:deviceStatus.${k}`, { count: card.counts[k] })).join(' · ')
  const top = card.blocks[0]
  const panel = `device-${card.device.id.replace(/[^\w-]/g, '_')}`
  // the server's order, the most urgent first; the lines nobody exploits and no release fixes yet wait after them, in a group of
  // their own with no rank (nothing to install there)
  const ranked = card.blocks.filter((b) => !waits(b))
  const waiting = card.blocks.filter(waits)
  const toRow = (b: FixBlock, rank?: number) => <Block key={b.fix.key} device={card.device} block={b} rank={rank} narrowed={narrowed} onHandle={onHandle} />
  const groups = (boxed: boolean) => (
    <>
      {ranked.length ? <RowList boxed={boxed} label={t('byDevice.blocksOf', { device: card.device.name })}>{ranked.map((b, i) => toRow(b, i + 1))}</RowList> : null}
      {waiting.length ? (
        <div className="grid gap-2">
          <h2 className="text-meta font-medium text-muted">{t('byDevice.noFix', { count: waiting.length })}</h2>
          <RowList boxed={boxed} label={t('byDevice.noFixOf', { device: card.device.name })}>{waiting.map((b) => toRow(b))}</RowList>
        </div>
      ) : null}
    </>
  )
  if (own) {
    return (
      <div className="grid gap-3">
        <ListSummary>{counts}</ListSummary>
        {groups(true)}
      </div>
    )
  }
  return (
    <ListRow label={card.device.name} rank={rank} {...deviceRow(card.device, { status: card.status })}
      toggle={{ open, onToggle: () => setOpen((o) => !o), controls: panel, label: t('byDevice.toggle', { device: card.device.name }) }}
      meta={[<>{counts}{urgency ? <span>{urgency}</span> : null}</>, top ? t('byDevice.worst', { fix: title(top.fix, top.software), cve: top.cause }) : null]}
      actions={!card.device.added && !card.device.ignored ? <NotAdded asset={asAsset(card.device)} findings={card.findings} /> : null}
      panel={<div className="grid gap-3">{groups(false)}</div>} />
  )
}
