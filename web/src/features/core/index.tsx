import { lazy, Suspense, type ComponentType } from 'react'
import type { Feature } from '@/app/feature'
import { Loading } from '@/components/common/States'
import { AccountMoved, SettingsIndex, SettingsLayout, SettingsRoute } from './SettingsLayout'

// The core module: the Settings frame, initial setup, the account page (S-CORE-1..4, S-MCP-1). Settings sections load lazily so the main bundle does not grow.
const section = (load: () => Promise<{ default: ComponentType }>) => {
  const C = lazy(load)
  return <Suspense fallback={<Loading />}><C /></Suspense>
}
const page = (load: () => Promise<{ default: ComponentType }>) => () => load().then((m) => ({ Component: m.default }))

export const feature: Feature = {
  id: 'core',
  publicRoutes: [{ path: 'setup', lazy: page(() => import('./SetupPage')) }, { path: 'change-password', lazy: page(() => import('./ChangePasswordPage')) }, { path: 'sso/callback', lazy: page(() => import('./SsoCallbackPage')) }],
  routes: [
    // The frame is in the main bundle (it is small): the settings nav is drawn at once, and only the section's own content waits
    // for its chunk, inside the frame (each `element` below has its Suspense).
    {
      path: 'settings',
      Component: SettingsLayout,
      children: [
        { index: true, Component: SettingsIndex },
        // My account left Settings for the user menu: old links (two-step prompts, chat link page, SSO `next`) land on /account.
        { path: 'account', Component: AccountMoved },
        { path: ':section', Component: SettingsRoute },
      ],
    },
    { path: 'account', lazy: page(() => import('./AccountPage')) },
  ],
  settings: [
    { id: 'general', label: 'core:settings.general', group: 'organization', module: 'core', minRole: 'viewer', order: 10, element: section(() => import('./GeneralSection')) },
    { id: 'users', label: 'core:settings.users', group: 'organization', module: 'core', minRole: 'admin', order: 20, element: section(() => import('./UsersSection')) },
    { id: 'audit', label: 'core:settings.audit', group: 'organization', module: 'core', minRole: 'admin', order: 30, element: section(() => import('./AuditSection')) },
    { id: 'connections', label: 'core:settings.connections', group: 'integrations', module: 'core', minRole: 'admin', order: 20, element: section(() => import('./ConnectionsSection')) },
    { id: 'mcp', label: 'core:settings.mcp', group: 'integrations', module: 'core', switchOf: 'mcp-server', minRole: 'admin', order: 30, element: section(() => import('./McpSection')) },
    { id: 'system', label: 'core:settings.system', group: 'system', module: 'core', minRole: 'viewer', order: 10, element: section(() => import('./SystemSection')) },
    { id: 'network', label: 'core:settings.network', group: 'system', module: 'core', minRole: 'viewer', order: 20, element: section(() => import('./NetworkSection')) },
    { id: 'updates', label: 'core:settings.updates', group: 'system', module: 'core', minRole: 'viewer', order: 30, element: section(() => import('./UpdatesSection')) },
    { id: 'data', label: 'core:settings.data', group: 'system', module: 'core', minRole: 'admin', order: 40, element: section(() => import('./DataSection')) },
    { id: 'privacy', label: 'core:settings.privacy', group: 'system', module: 'core', minRole: 'viewer', order: 50, element: section(() => import('./PrivacySection')) },
    { id: 'modules', label: 'core:settings.modules', group: 'system', module: 'core', minRole: 'viewer', order: 60, element: section(() => import('./ModulesSection')) },
  ],
}
