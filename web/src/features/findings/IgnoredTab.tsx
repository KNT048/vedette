// Ignored devices: the open findings left out of every other list and count because a person ignored their device, one card per
// device with Restore (stop ignoring: the device goes back to To review and its findings to the lists).
import { useMemo } from 'react'
import { useTranslation } from 'react-i18next'
import { toast } from 'sonner'
import { useOutcomeWords } from '@/components/common/ActionResult'
import { DataTable, type ColumnDef } from '@/components/common/DataTable'
import { InfoTip } from '@/components/common/InfoTip'
import { ListRow, ListToolbar } from '@/components/common/ListParts'
import { useListParams } from '@/components/common/listParams'
import { EmptyState, QueryState } from '@/components/common/States'
import { CveList } from '@/components/common/status'
import { Button } from '@/components/ui/button'
import { useCan } from '@/lib/session'
import { useDeviceAction } from '@/features/inventory/api'
import { useDeviceCards } from './api'
import { PAGE_DEFAULT, PAGE_MAX } from './contract'
import { useDeviceRow } from './parts'
import type { DeviceCard } from './types'
import { errorText } from '@/lib/errorText'

function IgnoredDevice({ card }: { card: DeviceCard }) {
  const { t } = useTranslation('findings')
  const can = useCan('operator')
  const act = useDeviceAction(card.device.id)
  const say = useOutcomeWords()
  const name = card.device.name
  const findings = card.blocks.flatMap((b) => b.findings)
  const deviceRow = useDeviceRow()
  return (
    <ListRow label={name} {...deviceRow(card.device, { badge: false })} meta={[t('byDevice.counts', { count: card.findings, cves: card.cves })]}
      actions={<Button size="sm" disabled={!can} title={can ? undefined : t('common:needRole', { role: t('common:role.operator') })} busy={act.ignore.isPending} busyLabel={t('common:busy.saving')}
          aria-label={t('ignoredTab.restoreOf', { name })}
          onClick={() => act.ignore.mutate(false, { onSuccess: (r) => say.toast(r.outcome, { said: t('ignoredTab.restored', { name }), device: { id: card.device.id, name } }), onError: (e) => toast.error(errorText(e)) })}>{t('ignoredTab.restore')}</Button>}>
      <CveList label={t('ignoredTab.cvesOf', { name })} items={findings.map((f) => ({ cve: f.cve, id: f.id, severity: f.severity, status: f.status, to: `/findings/${encodeURIComponent(f.id)}` }))} />
    </ListRow>
  )
}

export function IgnoredTab() {
  const { t } = useTranslation('findings')
  const raw = useListParams('ignored')
  const list = useMemo(() => ({ ...raw, size: raw.size === undefined ? undefined : Math.min(raw.size, PAGE_MAX) }), [raw])
  const size = list.size ?? PAGE_DEFAULT
  const q = useDeviceCards({ q: raw.q, ignored: true }, { offset: list.page * size, limit: size })
  // a list of cards: the column only names it (the server searches it)
  const columns: ColumnDef<DeviceCard>[] = [{ id: 'device', header: t('byDevice.col') }]
  return (
    <div className="grid gap-3">
      <ListToolbar search={{ value: raw.q, onChange: (v) => raw.set({ q: v, page: 0 }), label: t('ignoredTab.search') }}>
        <InfoTip topic={t('ignoredTab.about')}><p>{t('ignoredTab.intro')}</p></InfoTip>
      </ListToolbar>
      <QueryState query={q}>
        {(d) => d.total === 0 && !raw.q ? <EmptyState title={t('ignoredTab.none')} /> : (
          <DataTable urlKey="ignored" caption={t('ignoredTab.caption')} data={d.items} columns={columns} pageSize={PAGE_DEFAULT}
            summary={t('byDevice.summary', { count: d.findings, devices: t('byDevice.devices', { count: d.total }) })}
            server={{ total: d.total, list, max: PAGE_MAX }} filtered={!!raw.q} onClearFilters={() => raw.set({ q: '', page: 0 })}
            list={(c) => <IgnoredDevice card={c} />} />
        )}
      </QueryState>
    </div>
  )
}
