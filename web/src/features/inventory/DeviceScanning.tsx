// The device page's one "Scanning" block: whether the box scans the device by itself (the switch "Scan automatically", its effective
// value and why, from scan_scope, decided on the server by the function every automatic scan reads), when its first check comes, and
// the fragile mark with its regular scans. A person's pick ("Check this device now") is not bound by the switch: it asks first.
import { Link } from 'react-router'
import { useTranslation } from 'react-i18next'
import { toast } from 'sonner'
import { useOutcomeWords } from '@/components/common/ActionResult'
import { Card } from '@/components/common/Card'
import { InfoTip } from '@/components/common/InfoTip'
import { Section } from '@/components/common/PageHeader'
import { Label, Select } from '@/components/ui/input'
import { Switch } from '@/components/ui/switch'
import { kindLabel } from '@/lib/deviceTypes'
import { fmtDateTime } from '@/lib/format'
import { useCan } from '@/lib/session'
import { errorText } from '@/lib/errorText'
import { useScanning, useScanningHistory } from '@/features/scanning/api'
import { boxLevel, type ScopeReason } from '@/features/scanning/canScan'
import { ScopeButton } from '@/features/scanning/Fixes'
import { useDeviceAction, useDeviceSources } from './api'
import { firstCheck } from './firstCheck'
import { nameOf } from './nameOf'
import type { DeviceDetail, RegularScan } from './types'

type A = DeviceDetail['asset']

/** The reasons the switch shows on: in the scope, or included and only paused. */
const ON: ScopeReason[] = ['inside_network', 'included', 'included_inside', 'address_doubt', 'agent_address']
/** The reasons the switch cannot change: the server refuses it (ignored) or it would change nothing (not local). */
const LOCKED: ScopeReason[] = ['ignored', 'not_local']

/** The switch's line: the effective value and why, one sentence per scan_scope reason. Namespace scanning. */
export function scopeLine(t: (k: string, o?: Record<string, unknown>) => string, a: Pick<A, 'scan_scope' | 'scan_source'>): string {
  const s = a.scan_scope
  if (!s) return ''
  if (s.reason === 'no_ip' && a.scan_source === 'on') return t('deviceScan.waitsForIp')
  return t(`deviceScan.reason.${s.reason}`, { cidr: s.inside_cidr ?? '' })
}

/** S-INV-1, S-SCAN-4: the Scanning block of the device page. */
export function DeviceScanning({ d }: { d: DeviceDetail }) {
  const { t } = useTranslation(['scanning', 'inventory'])
  const can = useCan('operator')
  const act = useDeviceAction(d.asset.id)
  const needRole = can ? undefined : t('common:needRole', { role: t('common:role.operator') })
  const a = d.asset
  const fail = (e: unknown) => toast.error(errorText(e))
  return (
    <Section id="scan-settings" title={t('deviceScan.title')} info={t('deviceScan.info')} stories={['S-INV-1', 'S-SCAN-4']}>
      <Card>
        <dl className="grid grid-cols-1 items-center gap-x-6 gap-y-3 sm:grid-cols-[minmax(160px,max-content)_1fr]">
          {a.is_box ? null : <AutoScan d={d} />}
          <dt className="flex items-center gap-1 text-meta text-muted"><Label htmlFor="device-fragile" className="text-meta font-normal text-muted">{t('inventory:detail.fragile')}</Label><InfoTip topic={t('inventory:detail.fragile')}>{t('inventory:detail.fragileInfo')}</InfoTip></dt>
          <dd className="flex flex-wrap items-center gap-3">
            <Switch id="device-fragile" checked={a.fragile} disabled={!can} pending={act.patch.isPending} failed={act.patch.isError} title={needRole}
              saved={(v) => (v ? t('inventory:detail.fragileOn') : t('inventory:detail.fragileOff'))}
              onCheckedChange={(v) => act.patch.mutate({ fragile: v }, { onError: fail })} />
            {/* off is the normal case: the label says what on means, so off needs no line */}
            {a.fragile ? <span className="max-w-xl text-meta text-muted">{t('inventory:detail.fragileOnHint')}</span> : null}
          </dd>
          {a.fragile ? (
            <>
              <dt className="flex items-center gap-1 text-meta text-muted"><Label htmlFor="device-regular" className="text-meta font-normal text-muted">{t('inventory:detail.regularScan')}</Label><InfoTip topic={t('inventory:detail.regularScan')}>{t('inventory:detail.regularScanHint')}</InfoTip></dt>
              <dd className="flex flex-wrap items-center gap-3">
                <Select id="device-regular" className="max-w-xs" value={a.regular_scan} disabled={!can || act.patch.isPending} title={needRole}
                  onChange={(e) => act.patch.mutate({ regular_scan: e.target.value as RegularScan }, { onSuccess: () => toast.success(t('inventory:detail.regularScanSaved')), onError: fail })}>
                  {(['follow', 'allow', 'never'] as const).map((o) => <option key={o} value={o}>{t(`inventory:detail.regularScanOpt.${o}`)}</option>)}
                </Select>
              </dd>
              <dt className="text-meta text-muted">{t('inventory:detail.firstScan')}</dt>
              <dd className="text-sm">{a.first_scan_at ? fmtDateTime(a.first_scan_at) : <span className="text-muted">{t('inventory:detail.firstScanNone')}</span>}</dd>
            </>
          ) : null}
        </dl>
      </Card>
    </Section>
  )
}

/** "Scan automatically": the device's network scan, on = included in the automatic scope (inside or outside the networks), off = the
 *  box does not scan it by itself, even inside a network. Administrators only (PUT /inventory/devices/{id}/sources). The line under it
 *  says the effective value and why, what the box itself lacks when that blocks it, and while it is on and no check reached it yet,
 *  when its first check comes. */
function AutoScan({ d }: { d: DeviceDetail }) {
  const { t } = useTranslation(['scanning', 'inventory'])
  const admin = useCan('admin')
  const set = useDeviceSources(d.asset.id)
  const say = useOutcomeWords()
  const scanning = useScanning().data
  const a = d.asset
  const s = a.scan_scope
  const name = nameOf(a, kindLabel(a.kind))
  const checked = s ? ON.includes(s.reason) || ((s.reason === 'excluded' || s.reason === 'no_ip') && a.scan_source === 'on') : a.scan_source === 'on'
  const locked = !!s && LOCKED.includes(s.reason)
  const box = s?.on ? boxLevel(scanning) : null
  const saved = (v: boolean) => say.text(set.data?.outcome, { said: t(v ? 'deviceScan.savedOn' : 'deviceScan.savedOff', { name }), device: { id: a.id, name }, here: true, quiet: true }).text
  const tone = s?.reason === 'address_doubt' || s?.reason === 'agent_address' ? 'text-warn' : 'text-muted'
  return (
    <>
      <dt className="flex items-center gap-1 text-meta text-muted"><Label htmlFor="device-auto-scan" className="text-meta font-normal text-muted">{t('deviceScan.switch')}</Label><InfoTip topic={t('deviceScan.switch')}>{t('deviceScan.switchInfo')}</InfoTip></dt>
      <dd className="grid gap-1">
        <span className="flex flex-wrap items-center gap-3">
          <Switch id="device-auto-scan" checked={checked} disabled={!admin || locked} pending={set.isPending} failed={set.isError} saved={saved}
            title={admin ? undefined : t('common:needRole', { role: t('common:role.admin') })}
            onCheckedChange={(v) => set.mutate({ scan: v ? 'on' : 'off' }, { onError: (e) => toast.error(errorText(e)) })} />
          <span className={`max-w-xl text-meta ${tone}`} data-testid="scope-line">{scopeLine(t, a)}</span>
        </span>
        {box ? (
          <span className="flex flex-wrap items-center gap-2 text-meta text-warn" data-testid="scope-box">
            {t(`deviceScan.box.${box}`)}
            {admin && box === 'scope' ? <ScopeButton /> : null}
            {admin && box === 'discovery_off' ? <Link to="/scans?tab=engines#engine-nmap-discovery-switch" className="link">{t('scanNow.turnOnDiscovery')}</Link> : null}
          </span>
        ) : s?.on && !box ? <FirstCheckLine d={d} /> : null}
      </dd>
    </>
  )
}

/** While the device is in the scope and no check reached it yet: when its first check comes (the next scan window's, or now). */
function FirstCheckLine({ d }: { d: DeviceDetail }) {
  const { t } = useTranslation('scanning')
  const q = useScanning()
  const history = useScanningHistory(d.asset.id)
  if (!q.data || !history.data) return null
  const check = history.data.items.find((r) => r.kind === 'device' && r.outcome !== 'stopped') ?? null
  if (check) return null // Last checks says when and what it found
  // the checks of new devices run when the scan window opens (the version scans' next run), not when the sweep's schedule comes due
  const sweep = q.data.engines.find((e) => e.id === 'nmap-discovery')
  const disc = sweep ? { enabled: sweep.enabled, next_run_at: q.data.engines.find((e) => e.id === 'nmap-versions')?.next_run_at ?? null } : null
  const f = firstCheck({ inScope: !!d.asset.scan_scope?.on, window: q.data.safety.window, scope: q.data.safety.scope, discovery: disc, now: new Date() })
  if (f.when === 'waiting') return null // the line above says why
  const text = f.when === 'now' ? t('deviceScan.first.now')
    : f.when === 'next' ? t('deviceScan.first.next')
    : f.when === 'day' ? t('deviceScan.first.day', { day: f.day, time: f.time })
    : t(`deviceScan.first.${f.when}`, { time: f.time })
  return <span className="text-meta text-muted" data-testid="first-check">{text}</span>
}
