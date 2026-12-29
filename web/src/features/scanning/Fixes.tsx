import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useQueryClient } from '@tanstack/react-query'
import { toast } from 'sonner'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogFooter } from '@/components/ui/dialog'
import { useToggleModule } from '@/features/core/api'
import { ApiError } from '@/lib/api'
import type { ModuleId } from '@/lib/modules'
import { useCan } from '@/lib/session'
import { errorText } from '@/lib/errorText'

/** Turn a module on from where it is missing (admin), asking first when others must come with it (modules.md: never silently). */
export function TurnOnModule({ module, name }: { module: ModuleId; name: string }) {
  const { t } = useTranslation('scanning')
  const admin = useCan('admin')
  const toggle = useToggleModule()
  const qc = useQueryClient()
  const [missing, setMissing] = useState<ModuleId[] | null>(null)
  if (!admin) return null
  // The button turns it on (a refusal toasts); the dialog that asks about the modules that come with it shows a refusal and stays open.
  const go = (withDependencies: boolean, onError?: (e: Error) => void) => toggle.mutate({ id: module, enabled: true, withDependencies }, {
    onError,
    onSuccess: (r) => { if (r.kind === 'missing') setMissing(r.missing); else {
      setMissing(null); toast.success(t('module.on', { name }))
      // the engine cards read GET /scanning (and exposure's own pages): their state and switch move now, not at the next poll (#877 r1 L10)
      for (const k of ['scanning', 'exposure']) void qc.invalidateQueries({ queryKey: [k] })
    } },
  })
  return (
    <>
      <Button size="sm" disabled={toggle.isPending} busy={toggle.isPending && !toggle.variables?.withDependencies} busyLabel={t('common:busy.turningOn')} onClick={() => go(false, (e) => toast.error(e instanceof ApiError ? e.message : errorText(e)))}>{t('module.turnOn', { name })}</Button>
      <Dialog open={!!missing} onOpenChange={(v) => { if (!v) setMissing(null) }}>
        <DialogContent title={t('module.depsTitle', { name })} description={t('module.depsBody', { list: (missing ?? []).map((m) => t(`common:modules.${m}.name`)).join(', ') })}>
          <DialogFooter error={toggle}>
            <Button onClick={() => setMissing(null)}>{t('common:cancel')}</Button>
            <Button variant="primary" busy={toggle.isPending} busyLabel={t('common:busy.turningOn')} onClick={() => go(true)}>{t('module.depsConfirm')}</Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </>
  )
}
