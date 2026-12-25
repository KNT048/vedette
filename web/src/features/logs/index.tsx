import { ScrollText } from 'lucide-react'
import type { Feature } from '@/app/feature'
import SiemSettings from './SiemSettings'

// The logs module (S-LOG-1..4). Plugs into the slot `logs.panels` in LogsPage (the ai module puts its watch over the logs there).
export const feature: Feature = {
  id: 'logs',
  routes: [{ path: 'logs', lazy: () => import('./LogsPage').then((m) => ({ Component: m.default })) }],
  nav: [{ to: '/logs', label: 'common:shell.logs', icon: ScrollText, module: 'logs', group: 'detect', order: 20 }],
  settings: [{ id: 'siem', label: 'common:shell.siem', group: 'alerts', module: 'logs', minRole: 'admin', order: 30, element: <SiemSettings /> }],
}
