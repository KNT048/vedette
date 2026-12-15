import { useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { toast } from 'sonner'
import { Dialog, DialogContent, DialogFooter, DialogClose } from '@/components/ui/dialog'
import { Notice } from '@/components/common/PageHeader'
import { BusyNote } from '@/components/common/BusyNote'
import { DownloadButton } from '@/components/common/DownloadButton'
import { Button } from '@/components/ui/button'
import { Label } from '@/components/ui/input'
import { useImportDevices } from './api'
import { readText, sha256Hex } from './kinds'
import type { DevicesResponse, ImportResult } from './types'
import { errorText } from '@/lib/errorText'
import { api } from '@/lib/api'
import { FIRST_CHECKS, ScanOnAddField, useScanOnAdd } from '@/features/scanning/ScanOnAdd'

type T = (k: string, o?: Record<string, unknown>) => string
/** "64 queued now, 12 in the next scan window · 76 included, 3 outside your networks": what the import did to the automatic scans. */
export function importScanLine(t: T, r: ImportResult, checking: number, box: string | null): string {
  const later = r.included - checking
  const first = box ? t(`scanning:addScan.later.${box}`)
    : [checking ? t('scanning:addScan.queued', { count: checking }) : '', later > 0 ? t('scanning:addScan.inWindow', { count: later }) : ''].filter(Boolean).join(', ')
  const kept = r.included_outside ? t('scanning:addScan.includedOutside', { count: r.included, outside: r.included_outside }) : t('scanning:addScan.included', { count: r.included })
  return `${first} · ${kept}`
}

const MAX_BYTES = 200_000

export function ImportForm({ onClose }: { onClose: () => void }) {
  const { t } = useTranslation(['inventory', 'scanning'])
  const input = useRef<HTMLInputElement>(null)
  const [error, setError] = useState<string | null>(null)
  const [result, setResult] = useState<ImportResult | null>(null)
  const [checking, setChecking] = useState(0)
  const imp = useImportDevices()
  const scan = useScanOnAdd()
  /** The first checks of the devices the import included, in file order: the first 64 now (one check takes 64), the rest in the
   *  next scan window. A device the import did not include (no address, not local) is never sent: the run takes all or none. */
  const firstChecks = async (r: ImportResult) => {
    if (!scan.on || !r.included) return 0
    const kept = new Set((await api.get<DevicesResponse>('/inventory/devices?scan=included').catch(() => null))?.items.map((d) => d.id) ?? [])
    return scan.firstChecks(r.ids.filter((id) => kept.has(id)))
  }

  async function onFile(file: File | undefined) {
    setError(null); setResult(null)
    if (!file) return
    if (file.size > MAX_BYTES) { setError(t('import.tooLarge', { kb: MAX_BYTES / 1000 })); return }
    try {
      const text = await readText(file)
      const sha256 = await sha256Hex(text)
      imp.mutate({ filename: file.name, size: file.size, sha256, text, ...(scan.admin ? { scan: scan.on } : {}) }, {
        onSuccess: async (r) => {
          setChecking(await firstChecks(r))
          setResult(r)
          if (r.created > 0) toast.success(t('import.done', { count: r.created }))
        },
        onError: (e) => setError(errorText(e)),
      })
    } catch (e) { setError(errorText(e)) }
    if (input.current) input.current.value = ''
  }

  return (
    <div className="grid gap-4">
      <div className="flex flex-wrap gap-2">
        <DownloadButton path="/inventory/import-template.csv" filename="vedette-devices-template.csv" onError={(e) => setError(errorText(e))}>{t('import.template')}</DownloadButton>
      </div>
      <ScanOnAddField s={scan} label={t('scanning:addScan.importLabel')} hint={t('scanning:addScan.importHint', { count: FIRST_CHECKS })} />
      <div className="grid gap-1.5">
        <Label htmlFor="import-file">{t('import.file')}</Label>
        <input id="import-file" ref={input} type="file" accept=".csv,text/csv" className="text-sm file:mr-3 file:h-9 file:cursor-pointer file:rounded-md file:border file:border-rule file:bg-surface file:px-3 file:text-sm" onChange={(e) => void onFile(e.target.files?.[0])} />
        <p className="text-meta text-muted">{t('import.fileHint', { kb: MAX_BYTES / 1000 })}</p>
      </div>
      <BusyNote busy={imp.isPending || scan.run.isPending}>{t('import.working')}</BusyNote>
      {error ? <Notice tone="danger" role="alert" className="mb-0" title={error} /> : null}
      {result ? (
        <div role="status" className="grid gap-2 rounded-md border border-rule bg-sunken p-3 text-sm">
          <p className="font-medium">{t('import.summary', { added: t('import.added', { count: result.created }), skipped: t('import.skipped', { count: result.skipped }) })}</p>
          {result.included > 0 ? <p data-testid="import-scan">{importScanLine(t, result, checking, scan.box)}</p> : null}
          {result.errors.length ? (
            <>
              <p className="text-meta text-muted">{t('import.errorsHint')}</p>
              <ul className="grid max-h-48 gap-1 overflow-y-auto">
                {result.errors.map((e) => <li key={e.line}><span className="font-medium">{t('import.line', { line: e.line })}</span> {e.message}</li>)}
              </ul>
            </>
          ) : null}
          {result.notes.length ? (
            <>
              <p className="text-meta text-muted">{t('import.notesHint')}</p>
              <ul className="grid max-h-48 gap-1 overflow-y-auto">
                {result.notes.map((e) => <li key={e.line}><span className="font-medium">{t('import.line', { line: e.line })}</span> {e.message}</li>)}
              </ul>
            </>
          ) : null}
        </div>
      ) : null}
      <DialogFooter><DialogClose asChild><Button variant={result ? 'primary' : 'secondary'} onClick={onClose}>{t('import.close')}</Button></DialogClose></DialogFooter>
    </div>
  )
}

export function ImportDialog({ open, onOpenChange }: { open: boolean; onOpenChange: (o: boolean) => void }) {
  const { t } = useTranslation('inventory')
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent title={t('import.title')} description={t('import.body')} info={t('import.bodyInfo')}><ImportForm onClose={() => onOpenChange(false)} /></DialogContent>
    </Dialog>
  )
}
