import { useTranslation } from 'react-i18next'
import { Button } from '@/components/ui/button'
import { Dialog, DialogClose, DialogContent, DialogFooter } from '@/components/ui/dialog'
import { keptText, useNotInstalled } from '@/features/findings/notInstalled'
import { useDialogResult, useOutcomeWords } from '@/components/common/ActionResult'
import type { SoftwareLine } from './types'

/** INV-41 (6): the person says a row a scan, SNMP or an agent reported is not installed on the device (one confirmation). It is
 *  kept as an inventory correction while the source reads that row: the row stops matching and its findings close (findings INV-6c);
 *  Clear on the row undoes it, and a read at another version is a new install that Vedette checks. */
export function NotInstalledDialog({ sw, assetId, device, onClose }: { sw: Pick<SoftwareLine, 'id' | 'display' | 'version' | 'kev_cves'> | null; assetId: string; device: string; onClose: () => void }) {
  const { t } = useTranslation(['inventory', 'findings'])
  const mark = useNotInstalled(assetId)
  const say = useOutcomeWords()
  // what came of it, said here with Done
  const { result, show, clear } = useDialogResult()
  if (!sw) return null
  const name = [sw.display, sw.version].filter(Boolean).join(' ')
  const close = () => { clear(); onClose() }
  // a refusal shows in the dialog (DialogFooter error), which stays open
  const save = () => mark.mark(sw).then((o) => {
    show(say.result(o.outcome, { said: t('findings:notInstalled.done', { software: name, device }), after: keptText(t, o) || undefined, device: { id: assetId, name: device }, here: true }))
  }, () => {})
  return (
    <Dialog open onOpenChange={(o) => { if (!o) close() }}>
      <DialogContent title={t('software.notInstalledTitle', { name, device })} description={t('software.notInstalledBody')} info={t('software.notInstalledBodyInfo')}>
        <DialogFooter error={mark.request} result={result}>
          {result ? <Button variant="primary" autoFocus onClick={close}>{t('common:done')}</Button> : (
            <>
              <DialogClose asChild><Button>{t('common:cancel')}</Button></DialogClose>
              <Button variant="primary" busy={mark.isPending} busyLabel={t('common:busy.saving')} onClick={save}>{t('software.notInstalledConfirm')}</Button>
            </>
          )}
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
