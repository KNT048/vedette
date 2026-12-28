import type { ComponentType } from 'react'
import type { Feature } from '@/app/feature'
import { Loading } from '@/components/common/States'
import { AccountMoved, AuditMoved, SettingsIndex, SettingsLayout, SettingsRoute, loadSection, sameSection } from './SettingsLayout'

// The core module: the Settings frame, initial setup, the account page (S-CORE-1..4, S-MCP-1). Each Settings section is a file of its own (`load`), so the main bundle does not grow.
const page = (load: () => Promise<{ default: ComponentType }>) => () => load().then((m) => ({ Component: m.default }))

export const feature: Feature = {
  id: 'core',
  publicRoutes: [{ path: 'setup', lazy: page(() => import('./SetupPage')) }, { path: 'change-password', lazy: page(() => import('./ChangePasswordPage')) }, { path: 'sso/callback', lazy: page(() => import('./SsoCallbackPage')) }],
  routes: [
    // The frame is in the main bundle (it is small): the settings nav is drawn at once. A section's own file is read by the route's
    // loader before the section opens, whichever feature declares it; opened straight from its URL, only its place in the frame waits.
    {
      path: 'settings',
      Component: SettingsLayout,
      children: [
        { index: true, Component: SettingsIndex },
        // My account left Settings for the user menu: old links (two-step prompts, chat link page, SSO `next`) land on /account.
        { path: 'account', Component: AccountMoved },
        // The audit log is a tab of the System log: old links keep working, with their filters.
        { path: 'audit', Component: AuditMoved },
        { path: ':section', Component: SettingsRoute, loader: loadSection, shouldRevalidate: sameSection, hydrateFallbackElement: <Loading /> },
      ],
    },
    { path: 'account', lazy: page(() => import('./AccountPage')) },
  ],
  settings: [
    { id: 'general', label: 'core:settings.general', group: 'organization', module: 'core', minRole: 'viewer', order: 10, load: () => import('./GeneralSection') },
    { id: 'users', label: 'core:settings.users', group: 'organization', module: 'core', minRole: 'admin', order: 20, load: () => import('./UsersSection') },
    { id: 'connections', label: 'core:settings.connections', group: 'integrations', module: 'core', minRole: 'admin', order: 20, load: () => import('./ConnectionsSection') },
    { id: 'mcp', label: 'core:settings.mcp', group: 'integrations', module: 'core', switchOf: 'mcp-server', minRole: 'admin', order: 30, load: () => import('./McpSection') },
    { id: 'system', label: 'core:settings.system', group: 'system', module: 'core', minRole: 'viewer', order: 10, load: () => import('./SystemSection') },
    { id: 'log', label: 'core:settings.log', group: 'system', module: 'core', minRole: 'viewer', order: 15, load: () => import('./SystemLogSection') },
    { id: 'network', label: 'core:settings.network', group: 'system', module: 'core', minRole: 'viewer', order: 20, load: () => import('./NetworkSection') },
    { id: 'internet', label: 'core:settings.internet', group: 'system', module: 'core', minRole: 'admin', order: 25, load: () => import('./InternetSection') },
    { id: 'updates', label: 'core:settings.updates', group: 'system', module: 'core', minRole: 'viewer', order: 30, load: () => import('./UpdatesSection') },
    { id: 'data', label: 'core:settings.data', group: 'system', module: 'core', minRole: 'admin', order: 40, load: () => import('./DataSection') },
    { id: 'privacy', label: 'core:settings.privacy', group: 'system', module: 'core', minRole: 'viewer', order: 50, load: () => import('./PrivacySection') },
    { id: 'modules', label: 'core:settings.modules', group: 'system', module: 'core', minRole: 'viewer', order: 60, load: () => import('./ModulesSection') },
  ],
}
