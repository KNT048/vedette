import { useState } from 'react'
import { Link, useNavigate } from 'react-router'
import { useTranslation } from 'react-i18next'
import { toast } from 'sonner'
import { Play } from 'lucide-react'
import { Drawer } from '@/components/common/Drawer'
import { InfoTip } from '@/components/common/InfoTip'
import { Button } from '@/components/ui/button'
import { ApiError } from '@/lib/api'
import { useCan } from '@/lib/session'
import { useSaveDeepSettings } from './api'
import { RISKY_GROUPS, runHref } from './node'
import { scopeText, type Flow } from './ScanBar'
import { deepChanged, fromDeep, ScanSetup, useSetupForm } from './ScanSetup'
import type { TargetNode } from './types'

/** A failure said above the drawer's buttons: the server's own words, or the plain sentence for a network or program error. */
export type Failure = { message: string; code?: string }
export function useFailureOf() {
  const { t } = useTranslation()
  return (e: unknown): Failure => (e instanceof ApiError && e.message ? { message: e.message, code: e.code } : { message: t('error.unknown') })
}

/** The failure line of a drawer, above its buttons; a refusal for want of two-step sign-in carries the way there. */
export function FailureLine({ failure }: { failure: Failure | null }) {
  const { t } = useTranslation('exposure')
  if (!failure) return null
  return (
    <p role="alert" className="basis-full text-meta text-danger">
      {failure.message}{failure.code === 'twofa_required' ? <> <Link to="/settings/account?tab=sign-in#two-step" className="link">{t('scan.needTwoStepLink')}</Link></> : null}
    </p>
  )
}

/**
 * "Scan {value}": what Deep scan now will do, before it starts. The scope in one line, the warning about the load in front of the
 * target, the confirmation sentence when this press records it, and the checks, prefilled with the ones the last scan used. Start
 * scan saves changed settings first (an administrator's; anyone else reads them), then asks for the scan; when the save went through
 * and the scan was refused, the drawer stays open and says both. The toast follows the box's answer: queued or started, with its run.
 */
export function ScanDrawer({ node, flow }: { node: TargetNode; flow: Flow }) {
  return flow.open ? <ScanDrawerBody node={node} flow={flow} /> : null
}

function ScanDrawerBody({ node, flow }: { node: TargetNode; flow: Flow }) {
  const { t } = useTranslation('exposure')
  const admin = useCan('admin')
  const navigate = useNavigate()
  const save = useSaveDeepSettings(node.id)
  const form = useSetupForm(() => fromDeep(node.deep_settings))
  const failureOf = useFailureOf()
  const [failure, setFailure] = useState<Failure | null>(null)
  const busy = save.isPending || flow.scan.isPending
  const close = () => { if (!busy) flow.setOpen(false) }
  const title = t('scan.drawerTitle', { value: node.value })
  const risky = node.deep && RISKY_GROUPS.some((g) => form.value[g])

  async function start() {
    setFailure(null)
    const v = form.commit()
    if (!v) return // a typed port or path is refused under its field
    let saved = false
    // saved first when changed, or when the stored ones cannot be read (the box refuses every scan of the target until they are saved)
    if (admin && node.deep && (deepChanged(v, node.deep_settings) || node.deep_settings.problem)) {
      try { await save.mutateAsync(v); saved = true } catch (e) { setFailure(failureOf(e)); return }
    }
    flow.scan.mutate({ id: node.id, noticeVersion: flow.notice?.version }, {
      onSuccess: (s) => {
        flow.setOpen(false)
        toast.success(t(s.status === 'queued' ? 'run.queuedToast' : 'run.startedToast', { value: node.value }), { action: { label: t('run.open'), onClick: () => void navigate(runHref(s.run_id)) } })
      },
      onError: (e) => {
        const f = failureOf(e)
        setFailure(saved ? { ...f, message: t('scan.savedNotStarted', { reason: f.message }) } : f)
      },
    })
  }

  return (
    <Drawer open onOpenChange={(o) => { if (!o) close() }} title={title} label={title}
      meta={node.deep ? <span className="text-meta text-muted" data-testid="scan-scope">{scopeText(t, node, risky)}</span> : null}
      footer={<>
        <FailureLine failure={failure} />
        <Button disabled={busy} onClick={close}>{t('common:cancel')}</Button>
        <Button variant="primary" busy={busy} busyLabel={t(save.isPending ? 'common:busy.saving' : 'common:busy.starting')} onClick={() => void start()}>
          <Play />{flow.notice ? t('scan.confirmButton') : t('scan.start')}
        </Button>
      </>}>
      <div className="grid gap-5 px-5 pt-4 pb-8">
        {flow.notice ? (
          <div className="grid gap-2">
            <span className="flex items-center gap-1 text-sm font-medium">{t('scan.noticeTitle')}<InfoTip topic={t('scan.noticeTitle')}>{t('scan.noticeWho')}{node.commitment ? ` ${t('scan.noticeChangedInfo')}` : ''}</InfoTip></span>
            {node.commitment ? <p className="text-meta text-muted">{t('scan.noticeChanged')}</p> : null}
            <p className="rounded-md border border-rule p-3 text-sm" data-testid="scan-notice">{flow.notice.text}</p>
          </div>
        ) : null}
        {node.deep ? (
          <span className="flex items-start gap-1 text-sm text-warn">
            <span>{t('scan.deepLoad')}</span>
            <InfoTip topic={t('scan.deepButton')}>{t(`scan.deep${node.kind === 'domain' ? 'Domain' : 'Ip'}Info`)} {t('scan.deepDisruptiveInfo')}</InfoTip>
          </span>
        ) : null}
        {node.deep ? <ScanSetup form={form} mode="manual" readOnly={!admin} node={node} idPrefix="scan-setup" /> : null}
      </div>
    </Drawer>
  )
}
