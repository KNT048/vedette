import { useMemo, useState, type ReactNode } from 'react'
import { Link } from 'react-router'
import { useTranslation } from 'react-i18next'
import { useOpenFindingsByAsset } from '@/features/findings/notRelevant'
import { toast } from 'sonner'
import { Pencil, Plus, Trash2 } from 'lucide-react'
import { PageHeader } from '@/components/common/PageHeader'
import { DataTable, type ColumnDef } from '@/components/common/DataTable'
import { EmptyState, ModuleOff, QueryState, RequireModule } from '@/components/common/States'
import { Button } from '@/components/ui/button'
import { Tooltip } from '@/components/ui/tooltip'
import { fmtDateTime, fmtRelative, rawProductLine } from '@/lib/format'
import { useModuleEnabled } from '@/lib/modules'
import { useCan } from '@/lib/session'
import { RowTitle } from '@/components/common/ListParts'
import { AddDeviceDialog } from './AddDeviceDialog'
import { useDeviceAction, useDevices } from './api'
import { DeleteDialog } from './DeleteDialog'
import { declaredSoftwareOnly, nameOf } from './nameOf'
import type { DeviceRow, ListSoftware } from './types'
import { VersionDialog } from './VersionDialog'

// Settings › Declared software (#849): products someone said they run with no device and no address (the weekly "I have this", a CSV
// row with only a product, Add with no IP). They are not devices, so they left the Devices list, but they still feed Findings: each one
// is matched against exploited vulnerabilities by its product. Same API as Devices: GET /inventory/devices, rows where
// declaredSoftwareOnly holds; add = POST /inventory/devices with only a product; remove = DELETE the row; version = PATCH its software.

/** An icon-only action: its name in a Tooltip (UI.md §8); without the role it is disabled and the tooltip says why. */
function IconButton({ label, needRole, onClick, children }: { label: string; needRole: string | undefined; onClick: () => void; children: ReactNode }) {
  return (
    <Tooltip content={needRole ?? label} side="top">
      <span className="inline-flex"><Button size="icon" variant="ghost" aria-label={label} disabled={!!needRole} onClick={onClick}>{children}</Button></span>
    </Tooltip>
  )
}

type Row = { d: DeviceRow; sw: ListSoftware | undefined }

function Remove({ r, onDone }: { r: Row; onDone: () => void }) {
  const { t } = useTranslation('inventory')
  const act = useDeviceAction(r.d.id)
  const name = r.sw?.display ?? r.d.id
  return (
    <DeleteDialog open onOpenChange={(o) => { if (!o) onDone() }} name={name} findings={r.d.findings_count} pending={act.remove.isPending} keepsOut={false} error={act.remove}
      onConfirm={() => act.remove.mutate(undefined, { onSuccess: () => { toast.success(t('declaredPage.removed', { name })); onDone() } })} />
  )
}

function Body() {
  const { t } = useTranslation('inventory')
  const q = useDevices()
  const can = useCan('operator')
  const findingsOn = useModuleEnabled('findings')
  const [adding, setAdding] = useState(false)
  const [editing, setEditing] = useState<Row | null>(null)
  const [removing, setRemoving] = useState<Row | null>(null)
  const rows = useMemo<Row[]>(() => (q.data?.items ?? []).filter(declaredSoftwareOnly).map((d) => ({ d, sw: d.product ?? undefined })), [q.data])
  // The link opens the device's open findings, so it counts those (findings_count counts every status)
  const ids = useMemo(() => rows.map((r) => r.d.id), [rows])
  const openBy = useOpenFindingsByAsset(ids, findingsOn === true)
  const openOf = (r: Row) => openBy?.get(r.d.id) ?? 0
  const needRole = can ? undefined : t('common:needRole', { role: t('common:role.operator') })
  const columns: ColumnDef<Row>[] = [
    { id: 'name', header: t('declaredPage.col.product'), accessorFn: (r) => r.sw?.display ?? '', cell: ({ row }) => {
      const { d, sw } = row.original
      const raw = sw ? rawProductLine(sw.display, sw.vendor, sw.product) : null
      return (
        <div className="grid">
          <RowTitle to={`/devices/${d.id}`}>{sw?.display ?? t('declaredPage.noProduct')}</RowTitle>
          {raw ? <span className="text-caption text-muted">{raw}</span> : null}
        </div>
      )
    } },
    { id: 'version', header: t('software.version'), accessorFn: (r) => r.sw?.version ?? '', cell: ({ row }) => row.original.sw?.version || <span className="text-muted">{t('software.noVersion')}</span> },
    ...(findingsOn ? [{ id: 'findings', header: t('declaredPage.col.findings'), accessorFn: (r: Row) => openOf(r), cell: ({ row }: { row: { original: Row } }) => (openOf(row.original) > 0
      ? <Link to={`/findings?tab=open&device=${encodeURIComponent(row.original.d.id)}`} className="tabular-nums link">{t('declaredPage.findings', { count: openOf(row.original) })}</Link>
      : <span className="text-muted">{t('declaredPage.noFindings')}</span>) } satisfies ColumnDef<Row>] : []),
    { id: 'added', header: t('declaredPage.col.added'), accessorFn: (r) => new Date(r.d.first_seen).getTime(), cell: ({ row }) => <time className="whitespace-nowrap text-meta text-muted" dateTime={row.original.d.first_seen} title={fmtDateTime(row.original.d.first_seen)}>{fmtRelative(row.original.d.first_seen)}</time> },
    { id: 'actions', header: () => <span className="sr-only">{t('declaredPage.col.actions')}</span>, enableSorting: false, cell: ({ row }) => {
      const r = row.original
      const name = r.sw?.display ?? ''
      return (
        <span className="flex justify-end gap-1">
          {r.sw ? <IconButton label={t('declaredPage.editVersion', { name })} needRole={needRole} onClick={() => setEditing(r)}><Pencil /></IconButton> : null}
          <IconButton label={t('declaredPage.remove', { name })} needRole={needRole} onClick={() => setRemoving(r)}><Trash2 /></IconButton>
        </span>
      )
    } },
  ]
  return (
    // A settings page like Users: the page header holds the title (the settings menu word), its one line, the ⓘ and Add
    <div id="declared-software">
      <PageHeader title={t('common:shell.declared')} meta={t('declaredPage.description')} info={<><p>{t('declaredPage.info')}</p><p>{t('declaredPage.info2')}</p></>} stories={['S-INV-2']}
        actions={<Button variant="primary" disabled={!can} title={needRole} onClick={() => setAdding(true)}><Plus />{t('declaredPage.add')}</Button>} />
      <QueryState query={q}>
        {() => (
          // none yet: the empty state under the list's search; Add stays in the section's header
          <DataTable urlKey="declared-software" caption={t('declaredPage.caption')} data={rows} columns={columns} initialSort={[{ id: 'name', desc: false }]}
            empty={<EmptyState title={t('declaredPage.empty')} info={t('declaredPage.emptyInfo')}>{t('declaredPage.emptyBody')}</EmptyState>}
            filterPlaceholder={rows.length > 10 ? t('declaredPage.search') : undefined}
            mobileRow={(r) => (
              <div className="grid gap-1">
                <div className="flex items-start justify-between gap-2">
                  <RowTitle to={`/devices/${r.d.id}`} className="min-w-0">{r.sw?.display ?? t('declaredPage.noProduct')}</RowTitle>
                  <span className="flex shrink-0 gap-1">
                    {r.sw ? <IconButton label={t('declaredPage.editVersion', { name: r.sw.display })} needRole={needRole} onClick={() => setEditing(r)}><Pencil /></IconButton> : null}
                    <IconButton label={t('declaredPage.remove', { name: r.sw?.display ?? '' })} needRole={needRole} onClick={() => setRemoving(r)}><Trash2 /></IconButton>
                  </span>
                </div>
                <span className="flex flex-wrap gap-x-3 text-meta text-muted">
                  <span>{r.sw?.version || t('software.noVersion')}</span>
                  {findingsOn ? <span>{openOf(r) > 0 ? t('declaredPage.findings', { count: openOf(r) }) : t('declaredPage.noFindingsLong')}</span> : null}
                </span>
              </div>
            )} />
        )}
      </QueryState>
      <AddDeviceDialog open={adding} onOpenChange={setAdding} declared />
      {editing?.sw ? <VersionDialog key={editing.d.id} sw={editing.sw} assetId={editing.d.id} deviceName={nameOf(editing.d, editing.sw.display)} onClose={() => setEditing(null)} /> : null}
      {removing ? <Remove key={removing.d.id} r={removing} onDone={() => setRemoving(null)} /> : null}
    </div>
  )
}

export default function DeclaredSoftwareSection() {
  const { t } = useTranslation('inventory')
  return (
    <RequireModule module="inventory" fallback={<ModuleOff module="inventory">{t('off.body')}</ModuleOff>}>
      <Body />
    </RequireModule>
  )
}
