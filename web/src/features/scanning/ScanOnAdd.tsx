// "Scan this device automatically" where a person adds devices (Add a device by address and by SNMP, CSV import): ticked by default
// for an administrator, who alone may change it (AddDeviceInput.scan, ImportInput.scan); a device an operator adds is scanned
// automatically too (the server's default), and they read that. After the
// save the page itself asks for the first check (POST /scanning/engines/nmap-discovery/run: a device stored on is in the scope, no
// consent needed), so a new device is identified at once; when the page closes first, the next scan window checks it.
import { useId, useState } from 'react'
import { Link } from 'react-router'
import { useTranslation } from 'react-i18next'
import { toast } from 'sonner'
import { Checkbox } from '@/components/ui/checkbox'
import { Label } from '@/components/ui/input'
import { errorText } from '@/lib/errorText'
import { useCan } from '@/lib/session'
import { useRunDiscovery, useScanning } from './api'
import { boxLevel } from './canScan'
import { isPrivateCidr } from '@/features/inventory/validate'

/** The most devices one check takes (DiscoveryRunInput.targets max): an import checks the first ones now, the rest in the window. */
export const FIRST_CHECKS = 64

/** A local IPv4 address (10/8, 172.16/12, 192.168/16, 100.64/10), as the box's localnet: only such a device can be included. */
export const isLocalIp = (ip: string) => /^\d{1,3}(\.\d{1,3}){3}$/.test(ip.trim()) && isPrivateCidr(`${ip.trim()}/32`)

/** The state of the box and the person's tick, and the first checks after the save. */
export function useScanOnAdd() {
  const { t } = useTranslation('scanning')
  const admin = useCan('admin')
  const scanning = useScanning(admin)
  const run = useRunDiscovery()
  const [on, setOn] = useState(true)
  const box = admin ? boxLevel(scanning.data) : null
  return {
    admin, on: admin && on, setOn, box, run,
    /** What the add sends: the administrator's tick; an operator sends nothing, which is the default (scanned automatically). */
    choice: admin ? { scan: on } : {},
    /** Asks for the first checks of the devices just added (the first 64): resolves to how many are checking now, 0 when the box
     *  cannot scan or the ask failed (said in a toast; the next window checks them then). */
    async firstChecks(ids: string[]): Promise<number> {
      const now = ids.slice(0, FIRST_CHECKS)
      if (!admin || !on || box || !now.length) return 0
      try { await run.mutateAsync({ targets: now }); return now.length } catch (e) {
        toast.error(t('addScan.checkFailed', { reason: errorText(e) }))
        return 0
      }
    },
  }
}
export type ScanOnAdd = ReturnType<typeof useScanOnAdd>

/** The checkbox with its line: an operator reads that the device is scanned automatically and who can change it; an address that is not local unticks it
 *  with why; a box that cannot scan says why with the fix. `label` names it ("Scan this device automatically", or the import's). */
export function ScanOnAddField({ s, label, ip, hint }: { s: ScanOnAdd; label: string; /** The address typed (Add by address, SNMP). */ ip?: string; hint?: string }) {
  const { t } = useTranslation('scanning')
  const id = useId()
  if (!s.admin) return <p className="text-meta text-muted" data-testid="scan-on-add">{t('addScan.adminOnly')}</p>
  const typed = ip?.trim() ?? ''
  const notLocal = /^\d{1,3}(\.\d{1,3}){3}$/.test(typed) && !isLocalIp(typed)
  return (
    <div className="grid gap-1" data-testid="scan-on-add">
      <div className="flex items-start gap-3">
        <Checkbox id={id} className="mt-0.5" checked={s.on && !notLocal} disabled={notLocal} onCheckedChange={(v) => s.setOn(v === true)} aria-describedby={`${id}-line`} />
        <Label htmlFor={id} className="font-normal">{label}</Label>
      </div>
      <p id={`${id}-line`} className={`pl-7 text-meta ${notLocal || (s.on && s.box) ? 'text-warn' : 'text-muted'}`}>
        {notLocal ? t('addScan.notLocal')
          : !s.on ? t('addScan.off')
          : s.box === 'discovery_off' ? <>{t('addScan.discoveryOff')} <Link to="/scans?tab=engines#engine-nmap-discovery-switch" className="link">{t('scanNow.turnOnDiscovery')}</Link></>
          : hint ?? t('addScan.onHint')}
      </p>
    </div>
  )
}

/** What the outcome says of the first check: checking now, or when it comes and why not now. */
export function firstCheckWords(t: (k: string, o?: Record<string, unknown>) => string, s: ScanOnAdd, checking: number): string {
  if (!s.on) return ''
  if (checking > 0) return t('scanning:addScan.checking')
  return s.box ? t(`scanning:addScan.later.${s.box}`) : t('scanning:addScan.window')
}
