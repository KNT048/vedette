import type { ComponentType } from 'react'
import { Bot } from 'lucide-react'
import type { Feature } from '@/app/feature'
import { loadedPart } from '@/components/common/loadedPart'

// The ai module (S-AI-1, S-AI-3..6). Settings, the CVE panel and the log panel are files of their own, so AI code is not pulled into the home page.
const CvePanels = loadedPart(() => import('./CvePanels'))
const LogsPanel = loadedPart(() => import('./LogsPanel'))

export const feature: Feature = {
  id: 'ai',
  routes: [
    { path: 'assistant', lazy: () => import('./AssistantPage').then((m) => ({ Component: m.default })) },
    { path: 'assistant/usage', lazy: () => import('./UsagePage').then((m) => ({ Component: m.default })) },
  ],
  nav: [{ to: '/assistant', label: 'common:shell.assistant', icon: Bot, module: 'ai', group: 'assist', order: 10 }],
  settings: [{ id: 'ai', label: 'common:shell.aiSettings', group: 'integrations', module: 'ai', minRole: 'admin', order: 10, load: () => import('./AiSettings') }],
  slots: { 'cve.panels': CvePanels as ComponentType<Record<string, unknown>>, 'logs.panels': LogsPanel as ComponentType<Record<string, unknown>> },
}
