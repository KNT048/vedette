import { lazy, Suspense, type ComponentType } from 'react'
import { Navigate, useLocation } from 'react-router'
import { ScanSearch } from 'lucide-react'
import type { Feature } from '@/app/feature'
import { Loading } from '@/components/common/States'
import { ScansRunningIndicator } from './ScanNow'
import { DeviceCheckNow, DevicesActions, DevicesHeaderActions } from './DeviceActions'
import { LastChecks } from './LastChecks'
import { runsHref, SCANS } from './places'

const ScanningPage = lazy(() => import('./ScanningPage'))

/** Scans was Scans: an old link (with its ?tab= and #part) opens the same place on Scans, which maps old tab names. */
function ScanningMoved() {
  const { search, hash } = useLocation()
  return <Navigate to={{ pathname: SCANS, search, hash }} replace />
}

// Scans: every engine, the scan policy and the runs, in the main menu (Assets). A core page (GET /scanning is core's), so it never
// disappears with an engine's module. contract.ts and the first mocks came with the backend (#857).
export const feature: Feature = {
  id: 'scanning',
  routes: [
    // `/scans` also takes the links of the old Vulnerability scans page (`?run=`, `?target=`, its tab names): ScanningPage forwards them.
    { path: 'scans', element: <Suspense fallback={<Loading />}><ScanningPage /></Suspense> },
    { path: 'settings/scanning', Component: ScanningMoved },
    // One run of any engine; every "Open the run" comes here. /runs alone is the list, on the Runs tab of Scans.
    { path: 'runs/:id', lazy: () => import('./RunPage').then((m) => ({ Component: m.default })) },
    { path: 'runs', element: <Navigate to={runsHref()} replace /> },
  ],
  nav: [{ to: SCANS, label: 'common:shell.scans', icon: ScanSearch, module: 'core', group: 'assets', order: 30 }],
  // "1 scan running" in the shell (phone top bar, sidebar foot): every engine's runs, the public scans included
  slots: {
    'shell.status': ScansRunningIndicator as ComponentType<Record<string, unknown>>,
    // the scan buttons of the Devices list (#850 H3; slots of features/inventory, #849): the selection's in its toolbar, "Scan network
    // now" in its page header; the device page's buttons are in Last checks
    'devices.actions': DevicesActions as unknown as ComponentType<Record<string, unknown>>,
    'devices.header': DevicesHeaderActions as ComponentType<Record<string, unknown>>,
    // The last device check, vulnerability check and SNMP read of the device, on its Overview tab
    'device.panels': LastChecks as ComponentType<Record<string, unknown>>,
    // "Check this device now" on the device page's card of a device Vedette cannot check yet (features/inventory CheckCard)
    'device.checkNow': DeviceCheckNow as ComponentType<Record<string, unknown>>,
  },
  // Not a settings page any more: the settings search still finds "Scans" (and its words) and opens it in the main menu.
  settings: [{ id: 'scanning', label: 'common:shell.scans', group: 'detection', module: 'core', minRole: 'viewer', order: 10, element: null, to: SCANS }],
}
