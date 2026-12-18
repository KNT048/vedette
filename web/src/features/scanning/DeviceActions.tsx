import { useId } from 'react'
import { useTranslation } from 'react-i18next'
import { InfoTip } from '@/components/common/InfoTip'
import type { DeviceRow } from '@/features/inventory/types'
import { factsOf, useDeviceButtons, type ScanFacts, type VulnButton } from './canScan'
import { VulnChecksButton } from '@/features/scan/VulnChecksButton'
import { useVulnCheckable, vulnLabel, vulnWords } from '@/features/scan/vulnCount'
import { ScanNowButton } from './ScanNow'
import { useModuleEnabled } from '@/lib/modules'

/** #850 H3, slot `devices.actions` of the Devices list's toolbar, beside its search: "Scan selected (N)" and, while the vulnerability checks
 *  are on, "Run safe checks (N)" (#877). Both stay there whatever is ticked, at one width each, so the toolbar never moves as the
 *  selection changes: with nothing ticked they are inactive and say why from the button. Each counts every ticked device: a device that
 *  needs the person's consent, or that will not be scanned, is named in the consent dialog the press opens (ScanPickDialog), never
 *  dropped in silence. Scanning the whole network acts on the page, not on the selection: it is in the page header (DevicesHeaderActions). */
export function DevicesActions({ selectedIds, selected, clearSelection }: { selectedIds: string[]; selected: DeviceRow[]; clearSelection: () => void }) {
  const { t } = useTranslation('scanning')
  const active = useModuleEnabled('sensor-active') === true
  void clearSelection // the selection stays: the person sees what was sent while it runs
  const facts = selected.map(factsOf)
  return (
    <>
      {active ? <ScanNowButton targets={selectedIds} devices={facts} size="sm" variant="secondary" label={t('scanNow.selected', { count: selectedIds.length })} /> : null}
      <VulnChecksButton targets={selectedIds} devices={facts} selection compact />
    </>
  )
}

/** Slot `devices.header` of the Devices page header: "Scan network now", beside Export CSV, Sensor and agents and Add a device, while
 *  active scanning (sensor-active) is on. A sweep that runs or waits shows in the button and its progress opens from it; with no network
 *  to scan (or no scope commitment, or discovery off) the button says why and where to fix it, instead of a press that fails. */
export function DevicesHeaderActions() {
  const active = useModuleEnabled('sensor-active') === true
  return active ? <ScanNowButton targets="lan" variant="ghost" iconOnPhone forecast /> : null
}

/** Slot `device.checkNow` of the device page's check card (a device Vedette cannot check yet, S-INV-1): "Check this device now", the
 *  identification that may read the versions it runs, as Last checks offers it. Nothing while active scanning is off or when the device
 *  can never be picked (Last checks says why there). */
export function DeviceCheckNow({ assetId, asset }: { assetId: string; asset?: Parameters<typeof factsOf>[0] }) {
  const active = useModuleEnabled('sensor-active') === true
  const d = asset ? factsOf(asset) : undefined
  const { identify } = useDeviceButtons(assetId, d)
  if (!active || identify) return null
  return <ScanNowButton targets={[assetId]} devices={d ? [d] : undefined} size="sm" variant="secondary" forecast />
}

/** #850 H3, slot `device.actions` of the device page: "Check this device now" (nmap identification), and "Run vulnerability
 *  checks now" while the vulnerability checks (Preview) are on. A device a pick can never reach (the box, no IP, ignored, not local,
 *  excluded, never scan) gets the reason instead of a button that can only fail (#877); a device outside the automatic scans keeps
 *  its buttons, and the press asks for the person's consent first. What each button does sits behind its info icon; a run shows in its
 *  button and its progress opens from it, so the two buttons never move (compact). They stay two buttons: the vulnerability check sends exploit checks to the device and is a person's own pick, the device
 *  check only identifies it; one merged button would hide that difference. */
export function DeviceActions({ assetId, asset }: { assetId: string; /** The device page's own read (no second read of it here). */ asset?: Parameters<typeof factsOf>[0] }) {
  const { t } = useTranslation('scanning')
  const hint = useId()
  const d = asset ? factsOf(asset) : undefined
  const { identify: r, vuln } = useDeviceButtons(assetId, d)
  // one cause is said once: a device that can be neither identified nor checked for the same reason (no address) gets one note
  if (r === 'no_ip' && vuln === 'no_ip') return <p className="text-meta text-muted">{t('selection.device.both.no_ip')}</p>
  return (
    <div className="flex flex-wrap items-start gap-3">
      {r ? <p className="text-meta text-muted">{t(`selection.device.${r}`)}</p> : (
        // what the button does sits behind its info icon (and is the button's description for screen readers)
        <span className="inline-flex items-start gap-1">
          <ScanNowButton targets={[assetId]} devices={d ? [d] : undefined} size="sm" describedBy={hint} forecast />
          <InfoTip topic={t('scanNow.device')} className="sm:mt-1">{t('hint.identify')}</InfoTip>
          <span id={hint} hidden>{t('hint.identify')}</span>
        </span>
      )}
      <DeviceVulnChecks assetId={assetId} vuln={vuln} device={d} />
    </div>
  )
}

/** The vulnerability check of one device ("Check 2 suspected findings"): a person's own pick (the box too); a device the scan refuses
 *  (never scan, no IP, outside the scope) gets the reason instead (#877). */
function DeviceVulnChecks({ assetId, vuln, device }: { assetId: string; vuln: VulnButton; device?: ScanFacts }) {
  const { t } = useTranslation(['scanning', 'scan'])
  const { t: ts } = useTranslation('scan')
  const hint = useId()
  const c = useVulnCheckable(assetId)
  if (vuln === 'off') return null
  if (vuln) return <p className="text-meta text-muted">{t(`scan:reason.${vuln}`)}</p>
  if (c.pending) return null // the count decides whether a run is offered: wait for it
  // nothing a run could confirm or rule out: no button that runs for nothing; why is behind the info icon of its Last checks row
  if (c.none) return null
  const what = vulnWords(t, c)
  return (
    <span className="inline-flex items-start gap-1">
      <VulnChecksButton targets={[assetId]} devices={device ? [device] : undefined} here describedBy={hint} compact />
      <InfoTip topic={vulnLabel(ts, c, true)} className="sm:mt-1">{what}</InfoTip>
      <span id={hint} hidden>{what}</span>
    </span>
  )
}
