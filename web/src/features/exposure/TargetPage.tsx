import { useEffect, useRef, useState } from 'react'
import { Link, useNavigate, useParams, useSearchParams } from 'react-router'
import { useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { CirclePause, CirclePlay, MoreHorizontal, Pencil, SlidersHorizontal, Trash2 } from 'lucide-react'
import { toast } from 'sonner'
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuSeparator, DropdownMenuTrigger } from '@/components/ui/dropdown-menu'
import { Tag } from '@/components/common/Tag'
import { fmtDate } from '@/lib/format'
import { Breadcrumbs } from '@/components/common/Breadcrumbs'
import { PageHeader, Section } from '@/components/common/PageHeader'
import { Card } from '@/components/common/Card'
import { PageTabs } from '@/components/common/PageFrame'
import { QueryState, RequireModule } from '@/components/common/States'
import { Chip } from '@/components/common/StatusChip'
import { ScheduleEditor } from '@/components/schedule/ScheduleEditor'
import { Button } from '@/components/ui/button'
import { useCan } from '@/lib/session'
import { isLive, useEditNode, useNode, useTree } from './api'
import { AnchorRedirect, ScrollToHash } from './anchors'
import { CommitmentPanel } from './CommitmentPanel'
import { InfoLine } from '@/components/common/InfoLine'
import { IssuesPanel } from './IssuesPanel'
import { NamesPanel } from './NamesPanel'
import { boxIp, needsProof } from './node'
import { ProofPanel } from './ProofPanel'
import { ScanBar, ScanButton, useScanFlow } from './ScanBar'
import { ScansPanel } from './ScansPanel'
import { ServicesPanel } from './ServicesPanel'
import { DeepSettingsDialog } from './DeepSettingsDialog'
import { DeleteTargetDialog, EditTargetDialog } from './TargetDialogs'
import { TermsPanel } from './TermsPanel'
import type { TargetNode } from './types'
import { errorText } from '@/lib/errorText'

// Old #anchor → tab (before the tabs these were stacked blocks of one page).
const ANCHOR_TAB: Record<string, string> = { 'step-verify': 'ownership', 'step-commit': 'ownership', 'step-terms': 'ownership' }

// modules.md: the module's API is read only while the module is on.
export default function TargetPage() {
  return <RequireModule module="exposure" page><TargetLoader /></RequireModule>
}

function TargetLoader() {
  const { t } = useTranslation('exposure')
  const { id = '' } = useParams()
  const q = useNode(id)
  return (
    <>
      {/* the way back while the target loads or fails; once it shows, its header carries the same breadcrumbs (docs/UI.md §3) */}
      {q.data ? null : <div className="mb-3"><Breadcrumbs items={[{ label: t('common:shell.exposure'), to: '/exposure' }]} /></div>}
      <QueryState query={q}>{(n) => <TargetView node={n} />}</QueryState>
    </>
  )
}

/** When a scan of the node ends, its rows are read again: the services, names and issues it left. */
function useRowsAfterScan(node: TargetNode) {
  const qc = useQueryClient()
  const live = isLive(node.last_scan)
  const was = useRef(live)
  useEffect(() => {
    if (was.current && !live) void qc.invalidateQueries({ queryKey: ['exposure', 'rows', node.id] })
    was.current = live
  }, [live, node.id, qc])
}

/** A target that needs ownership proof opens on its Ownership tab: proving it is the one thing to do there. */
function useOwnershipFirst(node: TargetNode) {
  const [params, setParams] = useSearchParams()
  const first = useRef(true)
  useEffect(() => {
    if (!first.current) return
    first.current = false
    if (!params.get('tab') && needsProof(node)) { const p = new URLSearchParams(params); p.set('tab', 'ownership'); setParams(p, { replace: true }) }
  }, [node, params, setParams])
}

function TargetView({ node }: { node: TargetNode }) {
  const { t } = useTranslation('exposure')
  const admin = useCan('admin')
  const operator = useCan('operator')
  const nav = useNavigate()
  const tree = useTree()
  const items = tree.data?.items ?? []
  const parent = items.find((n) => n.id === node.parent_id)
  const [editing, setEditing] = useState(false)
  const [deleting, setDeleting] = useState(false)
  useRowsAfterScan(node)
  useOwnershipFirst(node)
  const flow = useScanFlow(node)
  const needAdmin = admin ? undefined : t('common:needRole', { role: t('common:role.admin') })
  const c = node.counts
  const domain = node.kind === 'domain'
  const live = isLive(node.last_scan)
  const edit = useEditNode(node.id)
  const p = node.proof
  const proven = p.state === 'proven' || p.state === 'covered'
  // One status in the header: off, or whether ownership is proven (the gate of every scan); its detail is the first part of the line under it
  const status = !node.enabled ? <Tag>{t('tree.off')}</Tag> : <Chip tone={proven ? 'ok' : 'warn'}>{t(proven ? 'proof.state.proven' : 'proof.state.notProven')}</Chip>
  const proofLine = p.state === 'covered' && p.covered_by
    ? <span>{t('proof.coveredByLong')} <Link className="link" to={`/exposure/${encodeURIComponent(p.covered_by.id)}`}>{p.covered_by.value}</Link></span>
    : p.expires_at ? <span>{t(proven ? 'proof.until' : 'proof.expiredOn', { date: fmtDate(p.expires_at) })}</span> : null
  const parts = [
    proofLine,
    proven && p.last_check && !p.last_check.ok ? <span className="text-warn">{t('proof.checkFailed')}</span> : null,
    parent && p.state !== 'covered' ? <span>{t('target.under')} <Link className="link" to={`/exposure/${encodeURIComponent(parent.id)}`}>{parent.value}</Link></span> : null,
    node.scope_mode ? <span>{t(`scope.short.${node.scope_mode}`)}</span> : null,
  ].filter(Boolean)
  const toggle = (enabled: boolean) => edit.mutate({ enabled }, { onSuccess: () => toast.success(t('edit.toast', { value: node.value })), onError: (er) => toast.error(errorText(er)) })
  return (
    <>
      <PageHeader breadcrumbs={[{ label: t('common:shell.exposure'), to: '/exposure' }]} title={<span className="[overflow-wrap:anywhere]">{node.value}</span>} stories={['S-EXP-1']}
        titleAction={<span className="ml-2 inline-flex">{status}</span>}
        summary={parts.length ? <span className="flex flex-wrap items-center gap-x-2 gap-y-1">{parts.map((x, i) => <span key={i} className="inline-flex items-center gap-2">{i ? <span aria-hidden className="text-faint">·</span> : null}{x}</span>)}</span> : undefined}
        actions={<>
          <ScanButton node={node} flow={flow} />
          <DropdownMenu>
            <DropdownMenuTrigger asChild><Button size="icon" aria-label={t('target.more')} title={t('target.more')} busy={edit.isPending} busyLabel={t('common:busy.saving')}><MoreHorizontal /></Button></DropdownMenuTrigger>
            <DropdownMenuContent align="end">
              <DropdownMenuItem onSelect={() => flow.setSettingsOpen(true)}><SlidersHorizontal />{t('deepSettings.button')}</DropdownMenuItem>
              {domain ? <DropdownMenuItem disabled={!admin} title={needAdmin} onSelect={() => setEditing(true)}><Pencil />{t('edit.button')}</DropdownMenuItem> // busy-guard: the More button above shows the wait while the target turns on or off
                : <DropdownMenuItem disabled={!admin || edit.isPending} title={needAdmin ?? (node.enabled ? t('edit.enabledOn') : t('edit.enabledOff'))} onSelect={() => toggle(!node.enabled)}>
                  {node.enabled ? <CirclePause /> : <CirclePlay />}{node.enabled ? t('edit.turnOff') : t('edit.turnOn')}
                </DropdownMenuItem>}
              <DropdownMenuSeparator />
              <DropdownMenuItem danger disabled={!admin} title={needAdmin} onSelect={() => setDeleting(true)}><Trash2 />{t('delete.button')}</DropdownMenuItem>
            </DropdownMenuContent>
          </DropdownMenu>
        </>} />
      <ScanBar node={node} flow={flow} />
      <AnchorRedirect map={ANCHOR_TAB} />
      <ScrollToHash />
      <PageTabs label={t('tabs.label')} tabs={[
        { id: 'issues', label: t('tabs.issues'), badge: c.issues > 0 ? { count: c.issues, label: t('tabs.issuesCount'), tone: 'off' as const } : undefined, panel: <IssuesPanel node={node} /> },
        { id: 'services', label: t('tabs.services'), badge: c.services > 0 ? { count: c.services, label: t('tabs.servicesCount'), tone: 'off' as const } : undefined, panel: <ServicesPanel node={node} gateway={boxIp(node) ? tree.data?.gateway ?? null : null} /> },
        ...(domain ? [{ id: 'names', label: t('tabs.names'), panel: <NamesPanel node={node} onEdit={() => setEditing(true)} /> }] : []),
        { id: 'scans', label: live ? t('tabs.scanning') : t('tabs.scans'), highlight: live, panel: <div className="grid gap-2"><ScanSchedule node={node} /><Section id="history" title={t('schedule.history')}><ScansPanel node={node} /></Section></div> },
        { id: 'ownership', label: t('tabs.ownership'), badge: needsProof(node) ? { count: 1, label: t('tabs.needsYou') } : undefined, panel: <>
          <Section id="step-verify" label={t('proof.title')} description={t(`proof.description.${domain ? 'domain' : boxIp(node) ? 'boxIp' : 'ip'}`)} info={t(`proof.descriptionInfo.${domain ? 'domain' : boxIp(node) ? 'boxIp' : 'ip'}`)}>
            <ProofPanel node={node} />
          </Section>
          {node.commitment ? (
            <Section id="step-commit" title={t('step.commit')} description={t('step.commitHint')} info={t('step.commitHintInfo')}>
              <CommitmentPanel consent={node.commitment} />
            </Section>
          ) : null}
          <Section id="step-terms" title={t('terms.title')} description={t('terms.description')}
            info={<><p>{t('terms.descriptionInfo')}</p><p>{t('terms.who')}</p><p>{t('terms.stops')}</p></>}>
            <TermsPanel node={node} onWithdraw={() => setDeleting(true)} />
          </Section>
        </> },
      ]} />
      {!operator ? <InfoLine className="mt-4 max-w-3xl text-meta text-muted" topic={t('target.accessTopic')} info={t('target.viewOnlyInfo')}>{t('target.viewOnly')}</InfoLine> : null}
      {flow.settingsOpen ? <DeepSettingsDialog node={node} open onOpenChange={flow.setSettingsOpen} /> : null}
      <EditTargetDialog node={node} open={editing} onOpenChange={setEditing} />
      <DeleteTargetDialog node={node} items={items} open={deleting} onOpenChange={setDeleting} onDone={() => void nav('/exposure')} />
    </>
  )
}

/**
 * How often the box scans the target by itself: the shared schedule editor on the target's schedule (exposure.target:<id>), with the
 * preview of the next starts, the pause and the window. Scan now is the page's own button, so the editor has no Run now of its own.
 */
function ScanSchedule({ node }: { node: TargetNode }) {
  const { t } = useTranslation('exposure')
  return (
    <Section id="schedule" title={t('schedule.title')} description={t('schedule.neverDisruptive')}>
      <Card><ScheduleEditor ownerKey={node.schedule_key} name={t('schedule.name', { value: node.value })} runNow={false} /></Card>
    </Section>
  )
}
