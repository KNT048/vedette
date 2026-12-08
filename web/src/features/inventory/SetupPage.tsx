import { Breadcrumbs } from '@/components/common/Breadcrumbs'
import { useTranslation } from 'react-i18next'
import { PageHeader } from '@/components/common/PageHeader'
import { OldHashToTab } from '@/components/common/PageFrame'
import { CardTabs } from '@/components/common/CardTabs'
import { Tag } from '@/components/common/Tag'
import { useModuleEnabled } from '@/lib/modules'
import { useAgents, useSensors } from './api'
import { EmptyState, Loading, ModuleOff, RequireModule } from '@/components/common/States'
import { useMe } from '@/lib/session'
import { AgentsSection, WazuhSection } from './AgentsSection'
import { SensorsSection } from './SensorsSection'
import { Link, Navigate, useLocation } from 'react-router'
import { Network, Radio, ServerCog, SlidersHorizontal } from 'lucide-react'
import { buttonVariants } from '@/components/ui/button'

// "Add devices" links to #agents and SNMP to #snmp; those and the other section ids open their tab.
const OLD_HASH: Record<string, string> = { sensors: 'sensor', agents: 'agents', wazuh: 'wazuh' }

/** The scan scope has one editor, Scans › Scan policy: an old link to the Scope tab here (?tab=scope, #ranges, #active,
 *  #fragile, #scope) lands on the same field there. */
const SCOPE_FIELD: Record<string, string> = {
  'range-input': '/scans?tab=policy#range-input', ranges: '/scans?tab=policy#scope', scope: '/scans?tab=policy#scope',
  'scope-confirm': '/scans?tab=policy#scope-confirm', 'active-from': '/scans?tab=policy#win-from', active: '/scans?tab=policy#window',
  'active-enabled': '/scans?tab=engines#engine-nmap-discovery', fragile: '/scans?tab=policy#fragile', 'excl-input': '/scans?tab=policy#excl',
}
function scopeMoved(search: string, hash: string): string | null {
  const field = hash.slice(1)
  if (new URLSearchParams(search).get('tab') !== 'scope' && !['ranges', 'active', 'fragile', 'scope'].includes(field)) return null
  return SCOPE_FIELD[field] ?? '/scans?tab=policy#scope'
}

/** #850: old SNMP links (?tab=snmp, #snmp) land on the SNMP card of Scans (SNMP itself is set up per device). */
function snmpMoved(search: string, hash: string): string | null {
  const p = new URLSearchParams(search)
  if (p.get('tab') !== 'snmp' && hash !== '#snmp') return null
  return '/scans?tab=engines#snmp'
}

/** The three sources this page sets up, each a card with its state: the box's own sensor, agents on servers, a Wazuh server. */
function SourceTabs() {
  const { t } = useTranslation('inventory')
  const passive = useModuleEnabled('sensor-passive') === true
  const intake = useModuleEnabled('agent-intake') === true
  const sensors = useSensors().data?.sensors
  const agents = useAgents(intake).data
  const off = <Tag>{t('setup.card.off')}</Tag>
  const sensor = sensors?.[0]
  const reporting = agents?.nodes.filter((n) => n.state === 'reporting').length ?? 0
  const quiet = agents ? agents.nodes.length - reporting : 0
  const w = agents?.wazuh
  return (
    <CardTabs label={t('setup.tabs.label')} tabs={[
      { id: 'sensor', label: t('setup.tabs.sensor'), icon: Radio,
        status: !passive ? off : sensor ? <Tag tone={sensor.status === 'online' && !sensor.capture_error ? 'ok' : sensor.status === 'offline' || sensor.capture_error ? 'warn' : 'neutral'}>{sensor.capture_error ? t('sensors.capture.notCapturing') : t(`sensors.status.${sensor.status}`)}</Tag> : null,
        detail: sensor && passive ? t('setup.card.sensor', { iface: sensor.interface ?? t('setup.card.noInterface'), count: sensor.devices_seen }) : t('setup.card.sensorHint'),
        panel: <SensorsSection /> },
      { id: 'agents', label: t('setup.tabs.agents'), icon: ServerCog,
        status: !intake ? off : !agents ? null : agents.nodes.length ? <Tag tone={quiet ? 'warn' : 'ok'}>{quiet ? t('setup.card.quiet', { count: quiet }) : t('setup.card.reporting')}</Tag> : <Tag>{t('setup.card.notSetUp')}</Tag>,
        detail: intake && agents?.nodes.length ? t('setup.card.agents', { count: agents.nodes.length, tokens: agents.tokens.length }) : t('setup.card.agentsHint'),
        panel: <AgentsSection /> },
      { id: 'wazuh', label: t('setup.tabs.wazuh'), icon: Network,
        status: !intake ? off : !agents ? null : w ? <Tag tone={w.status === 'connected' ? 'ok' : w.status === 'error' ? 'danger' : 'neutral'}>{t(`setup.card.wazuh.${w.status}`)}</Tag> : <Tag>{t('setup.card.notConnected')}</Tag>,
        detail: intake && w ? t('agents.wazuh.summary', { agents: w.agents, packages: w.packages }) : t('setup.card.wazuhHint'),
        panel: <WazuhSection /> },
    ]} />
  )
}

function Body() {
  const { t } = useTranslation('inventory')
  const me = useMe()
  const { search, hash } = useLocation()
  const admin = me.data?.role === 'admin'
  const moved = snmpMoved(search, hash) ?? scopeMoved(search, hash)
  // UI.md §3: breadcrumbs (parents only) above the title.
  const crumbs = [{ label: t('common:shell.devices'), to: '/devices' }]
  const back = <Breadcrumbs items={crumbs} />
  if (moved) return <Navigate to={moved} replace />
  if (me.isPending) return <>{back}<Loading /></>
  if (!admin) {
    return <>{back}<PageHeader title={t('setup.forbiddenTitle')} /><EmptyState title={t('setup.forbidden')}>{t('setup.forbiddenBody', { role: t('common:role.admin') })}</EmptyState></>
  }
  return (
    <>
      {back}
      <PageHeader title={t('setup.title')} stories={['S-INV-1', 'S-INV-4']}
        actions={<Link to="/scans?tab=policy#scope" className={buttonVariants({ variant: 'secondary' })}><SlidersHorizontal />{t('setup.scopeLink')}</Link>} meta={t('setup.meta')} info={t('setup.metaInfo')} />
      <OldHashToTab map={OLD_HASH} />
      {/* Areas that each save on their own (the box's sensor, agents, Wazuh), as cards that say whether each is set up and open its
          panel. The scan scope is edited in one place only, Scans › Scan policy, with the other scanning settings it depends on. */}
      <SourceTabs />
    </>
  )
}

export default function SetupPage() {
  const { t } = useTranslation('inventory')
  return (
    <RequireModule module="inventory" fallback={<><PageHeader title={t('off.title')} /><ModuleOff module="inventory">{t('off.body')}</ModuleOff></>}>
      <Body />
    </RequireModule>
  )
}
