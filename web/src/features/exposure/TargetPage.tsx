import { useCallback, useEffect, useRef, useState } from 'react'
import { Link, useNavigate, useParams, useSearchParams } from 'react-router'
import { useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { CirclePause, CirclePlay, Trash2 } from 'lucide-react'
import { toast } from 'sonner'
import { Tag } from '@/components/common/Tag'
import { fmtDate } from '@/lib/format'
import { Breadcrumbs } from '@/components/common/Breadcrumbs'
import { PageHeader, Section } from '@/components/common/PageHeader'
import { Card } from '@/components/common/Card'
import { PageTabs } from '@/components/common/PageFrame'
import { QueryState, RequireModule } from '@/components/common/States'
import { Chip } from '@/components/common/StatusChip'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogFooter } from '@/components/ui/dialog'
import { useCan } from '@/lib/session'
import { isLive, useEditNode, useNode, useTree } from './api'
import { AnchorRedirect, ScrollToHash } from './anchors'
import { AutoScanCard } from './AutoScanCard'
import { AutoScanDrawer } from './AutoScanDrawer'
import { CommitmentPanel } from './CommitmentPanel'
import { InfoLine } from '@/components/common/InfoLine'
import { InfoTip } from '@/components/common/InfoTip'
import { IssuesPanel } from './IssuesPanel'
import { NamesPanel } from './NamesPanel'
import { boxIp, needsProof } from './node'
import { ProofPanel } from './ProofPanel'
import { ScanBar, ScanButton, useScanFlow, type Flow } from './ScanBar'
import { ScanDrawer } from './ScanDrawer'
import { ScansPanel } from './ScansPanel'
import { ServicesPanel } from './ServicesPanel'
import { DeleteTargetDialog, EditTargetDialog } from './TargetDialogs'
import { TermsPanel } from './TermsPanel'
import { errorText } from '@/lib/errorText'
import type { TargetNode } from './types'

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

/** `?next=1` (a target just added with its ownership already proven) opens the Next step dialog once; the link drops it. */
function useNextStepLink(open: () => void) {
  const [params, setParams] = useSearchParams()
  const want = params.get('next') === '1'
  useEffect(() => {
    if (!want) return
    open()
    const p = new URLSearchParams(params); p.delete('next'); setParams(p, { replace: true })
  }, [want, open, params, setParams])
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
  const [autoOpen, setAutoOpen] = useState(false)
  const [nextStep, setNextStep] = useState(false)
  const [, setParams] = useSearchParams()
  useRowsAfterScan(node)
  useOwnershipFirst(node)
  useNextStepLink(useCallback(() => setNextStep(true), []))
  const flow = useScanFlow(node)
  const c = node.counts
  const domain = node.kind === 'domain'
  const live = isLive(node.last_scan)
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
  // Set up automatic scans from elsewhere on the page (the Next step dialog, the proof's next steps): the drawer over the Scans tab,
  // whose card shows the result
  const openAuto = () => { setParams((q) => { const n = new URLSearchParams(q); n.set('tab', 'scans'); return n }, { replace: true }); setAutoOpen(true) }
  return (
    <>
      <PageHeader breadcrumbs={[{ label: t('common:shell.exposure'), to: '/exposure' }]} title={<span className="[overflow-wrap:anywhere]">{node.value}</span>} stories={['S-EXP-1']}
        titleAction={<span className="ml-2 inline-flex">{status}</span>}
        summary={parts.length ? <span className="flex flex-wrap items-center gap-x-2 gap-y-1">{parts.map((x, i) => <span key={i} className="inline-flex items-center gap-2">{i ? <span aria-hidden className="text-faint">·</span> : null}{x}</span>)}</span> : undefined}
        actions={<ScanButton node={node} flow={flow} />} />
      <ScanBar node={node} flow={flow} />
      <AnchorRedirect map={ANCHOR_TAB} />
      <ScrollToHash />
      <PageTabs label={t('tabs.label')} tabs={[
        { id: 'issues', label: t('tabs.issues'), badge: c.issues > 0 ? { count: c.issues, label: t('tabs.issuesCount'), tone: 'off' as const } : undefined, panel: <IssuesPanel node={node} /> },
        { id: 'services', label: t('tabs.services'), badge: c.services > 0 ? { count: c.services, label: t('tabs.servicesCount'), tone: 'off' as const } : undefined, panel: <ServicesPanel node={node} gateway={boxIp(node) ? tree.data?.gateway ?? null : null} /> },
        ...(domain ? [{ id: 'names', label: t('tabs.names'), panel: <NamesPanel node={node} onEdit={() => setEditing(true)} /> }] : []),
        { id: 'scans', label: live ? t('tabs.scanning') : t('tabs.scans'), highlight: live, panel: <div className="grid gap-8"><AutoScanCard node={node} onEdit={() => setAutoOpen(true)} onScan={flow.start} /><Section id="history" title={t('scans.history')}><ScansPanel node={node} /></Section></div> },
        { id: 'ownership', label: t('tabs.ownership'), badge: needsProof(node) ? { count: 1, label: t('tabs.needsYou') } : undefined, panel: <>
          <Section id="step-verify" label={t('proof.title')} description={t(`proof.description.${domain ? 'domain' : boxIp(node) ? 'boxIp' : 'ip'}`)} info={t(`proof.descriptionInfo.${domain ? 'domain' : boxIp(node) ? 'boxIp' : 'ip'}`)}>
            <ProofPanel node={node} onScan={flow.start} onAuto={openAuto} />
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
          {admin ? <DangerZone node={node} onDelete={() => setDeleting(true)} /> : null}
        </> },
      ]} />
      {!operator ? <InfoLine className="mt-4 max-w-3xl text-meta text-muted" topic={t('target.accessTopic')} info={t('target.viewOnlyInfo')}>{t('target.viewOnly')}</InfoLine> : null}
      <ScanDrawer node={node} flow={flow} />
      <AutoScanDrawer node={node} open={autoOpen} onClose={() => setAutoOpen(false)} />
      <NextStepDialog node={node} flow={flow} open={nextStep} onOpenChange={setNextStep} onAuto={openAuto} />
      {domain ? <EditTargetDialog node={node} open={editing} onOpenChange={setEditing} /> : null}
      <DeleteTargetDialog node={node} items={items} open={deleting} onOpenChange={setDeleting} onDone={() => void nav('/exposure')} />
    </>
  )
}

/**
 * The end of the Ownership tab (administrators): the two changes that stop scanning. Turning all scanning off keeps the target, its
 * results, proof and confirmation (a person's scans and its automatic scans are refused until it is on again; a domain above it then
 * scans its name); removing it deletes them.
 */
function DangerZone({ node, onDelete }: { node: TargetNode; onDelete: () => void }) {
  const { t } = useTranslation('exposure')
  const edit = useEditNode(node.id)
  const on = node.enabled
  const toggle = () => edit.mutate({ enabled: !on }, {
    onSuccess: (n) => toast.success(t(n.enabled ? 'danger.onToast' : 'danger.offToast', { value: n.value })),
    onError: (e) => toast.error(errorText(e)),
  })
  const row = 'flex flex-wrap items-center justify-between gap-x-6 gap-y-3 px-4 py-4 sm:px-5 [&+&]:border-t [&+&]:border-rule'
  return (
    <Section id="danger-zone" title={t('danger.title')}>
      <Card flush>
        <div className={row}>
          <div className="grid max-w-2xl gap-0.5">
            <h3 className="flex items-center gap-1 text-sm font-medium">{t(on ? 'danger.offTitle' : 'danger.onTitle')}<InfoTip topic={t(on ? 'danger.offTitle' : 'danger.onTitle')}>{t('danger.offInfo')}</InfoTip></h3>
            <p className="text-meta text-muted">{t(on ? 'danger.offLine' : 'danger.onLine', { value: node.value })}</p>
          </div>
          <Button variant={on ? 'secondary' : 'primary'} busy={edit.isPending} busyLabel={t(on ? 'common:busy.turningOff' : 'common:busy.turningOn')} onClick={toggle}>
            {on ? <CirclePause /> : <CirclePlay />}{t(on ? 'danger.offButton' : 'danger.onButton')}
          </Button>
        </div>
        <div className={row}>
          <div className="grid max-w-2xl gap-0.5">
            <h3 className="text-sm font-medium">{t('danger.removeTitle')}</h3>
            <p className="text-meta text-muted">{t('danger.removeLine')}</p>
          </div>
          <Button variant="danger" onClick={onDelete}><Trash2 />{t('danger.removeButton')}</Button>
        </div>
      </Card>
    </Section>
  )
}

/**
 * After adding a target whose ownership is already proven (a name under a proven domain): what to do next, once. Deep scan now opens
 * the Scan drawer, Set up automatic scans the Automatic scans drawer; Later closes. Nothing is scheduled by itself.
 */
function NextStepDialog({ node, flow, open, onOpenChange, onAuto }: { node: TargetNode; flow: Flow; open: boolean; onOpenChange: (o: boolean) => void; onAuto: () => void }) {
  const { t } = useTranslation('exposure')
  const admin = useCan('admin')
  const scanLocked = flow.blocked ?? flow.refused ?? flow.roleReason
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent title={t('nextStep.title', { value: node.value })} description={t('nextStep.body')} info={t('nextStep.info')}>
        <DialogFooter>
          {scanLocked ? <p className="basis-full text-meta text-muted">{scanLocked}</p> : null}
          <Button onClick={() => onOpenChange(false)}>{t('nextStep.later')}</Button>
          <Button disabled={!admin} onClick={() => { onOpenChange(false); onAuto() }}>{t('auto.setUp')}</Button>
          <Button variant="primary" disabled={!!scanLocked} title={scanLocked ?? undefined} onClick={() => { onOpenChange(false); flow.start() }}>{t('scan.deepButton')}</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
