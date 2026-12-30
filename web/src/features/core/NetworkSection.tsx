import { useEffect, useRef, useState } from 'react'
import { Unsaved } from '@/components/common/SettingsLayout'
import { Link } from 'react-router'
import { useTranslation } from 'react-i18next'
import { toast } from 'sonner'
import { Notice, PageHeader, Section } from '@/components/common/PageHeader'
import { DataTable, type ColumnDef } from '@/components/common/DataTable'
import { OldHashToTab, PageTabs } from '@/components/common/PageFrame'
import { Card } from '@/components/common/Card'
import { QueryState } from '@/components/common/States'
import { Tag } from '@/components/common/Tag'
import { StateDot } from '@/components/common/StateDot'
import { BusyNote } from '@/components/common/BusyNote'
import { Button } from '@/components/ui/button'
import { InfoTip } from '@/components/common/InfoTip'
import { Dialog, DialogClose, DialogContent, DialogFooter } from '@/components/ui/dialog'
import { Field, Input, Select } from '@/components/ui/input'
import { ApiError } from '@/lib/api'
import { useNetwork, useNetworkActions } from './api'
import { ContainerNetwork, InstallPending } from './ContainerOnly'
import { useInstallKind } from '@/lib/modules'
import { SPAN_IN_UI } from '@/lib/span'
import { boxAddressProblem, normaliseBoxAddress } from './networkRules'
import { ReadOnlyNote, useGate } from './parts'
import { SpanCard } from './SpanCard'
import { SpanGuides } from './SpanGuides'
import type { IfaceRole, Management, ManagedChangedFile, NetInterface, NetworkState, NtpConfig } from './types'
import { fmtTime } from '@/lib/format'
import { errorText } from '@/lib/errorText'

function useSecondsLeft(iso: string | null, windowS: number) {
  const [now, setNow] = useState(() => Date.now())
  useEffect(() => {
    if (!iso) return
    const id = setInterval(() => setNow(Date.now()), 500)
    return () => clearInterval(id)
  }, [iso])
  return iso ? Math.min(windowS, Math.max(0, Math.ceil((new Date(iso).getTime() - now) / 1000))) : 0
}
const mmss = (s: number) => `${Math.floor(s / 60)}:${String(s % 60).padStart(2, '0')}`
const list = (v: string) => v.split(/[\s,]+/).map((x) => x.trim()).filter(Boolean)

function Interfaces({ d }: { d: NetworkState }) {
  const { t } = useTranslation('core')
  const gate = useGate('admin')
  const { roles } = useNetworkActions()
  const [error, setError] = useState<string | null>(null)
  function setRole(name: string, role: IfaceRole) {
    setError(null)
    roles.mutate(Object.fromEntries(d.interfaces.map((i) => [i.name, i.name === name ? role : i.role])), { onError: (e) => setError(errorText(e)), onSuccess: () => toast.success(t('network.interfaces.saved')) })
  }
  // One role per row: the management port is fixed here (409 management_fixed / management_count), so another
  // card is never offered Management; with SPAN switched off in the GUI a card that is not the SPAN port has one possible role, shown as text.
  const roleControl = (row: { original: NetInterface }) => {
    const r = row.original.role
    // #824: the why is behind ⓘ (reachable by keyboard and touch), not a hover-only title.
    if (r === 'management') return <span className="flex items-center gap-1"><Tag>{t('network.role.management')}</Tag><InfoTip topic={t('network.role.management')}>{t(d.unmanaged ? (toolReason(d.managed?.reason) ? 'network.managed.mgmtTipTool' : 'network.managed.mgmtTip') : 'network.interfaces.mgmtLocked')}</InfoTip></span>
    if (!SPAN_IN_UI && r !== 'span') return <Tag>{t('network.role.unused')}</Tag>
    // A card that cannot be the SPAN port (a default route goes through it, it has an address, the box's own settings give it one…)
    // keeps its role but cannot be switched to SPAN: the reason is its title. The SPAN card itself can always be set back to unused.
    const blocked = row.original.span_block && r !== 'span' ? row.original.span_block : null
    return (
      <Select aria-label={t('network.interfaces.roleOf', { name: row.original.name })} value={r} disabled={gate.disabled || roles.isPending || !!blocked} title={blocked ?? gate.title} className="w-44" onChange={(e) => setRole(row.original.name, e.target.value as IfaceRole)}>
        {/* With SPAN switched off in the GUI it is offered only as the role a card already has, so it can be set back to Unused. */}
        {(['span', 'unused'] as const).map((o) => <option key={o} value={o}>{t(`network.role.${o}`)}</option>)}
      </Select>
    )
  }
  const columns: ColumnDef<NetInterface>[] = [
    { id: 'name', header: t('network.interfaces.col.name'), accessorFn: (i) => i.name, cell: ({ row }) => <span className="font-medium">{row.original.name}</span> },
    { id: 'role', header: t('network.interfaces.col.role'), accessorFn: (i) => i.role, cell: ({ row }) => roleControl(row) },
    { id: 'link', header: t('network.interfaces.col.link'), accessorFn: (i) => i.link, cell: ({ row }) => row.original.link ? <StateDot tone="ok">{t('network.interfaces.up')}</StateDot> : <StateDot tone="off">{t('network.interfaces.down')}</StateDot> },
    { id: 'speed', header: t('network.interfaces.col.speed'), accessorFn: (i) => i.speed ?? '', cell: ({ row }) => row.original.speed ?? <span className="text-muted">–</span> },
    { id: 'mac', header: t('network.interfaces.col.mac'), accessorFn: (i) => i.mac, cell: ({ row }) => <span className="font-mono text-meta">{row.original.mac}</span> },
    { id: 'address', header: t('network.interfaces.col.address'), accessorFn: (i) => i.address ?? '', cell: ({ row }) => row.original.address ?? <span className="text-muted">{row.original.role === 'span' ? t('network.interfaces.noIp') : '–'}</span> },
  ]
  return (
    <Section id="interfaces" label={t('network.interfaces.title')} description={t('network.interfaces.desc')} stories={['S-CORE-8']}>
      <DataTable urlKey="network-interfaces" caption={t('network.interfaces.caption')} data={d.interfaces} search={d.interfaces.length > 12} columns={columns} listBelow={48}
        mobileRow={(i) => (
          <div className="grid gap-2">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="font-medium">{i.name}</span>
              {i.link ? <StateDot tone="ok">{t('network.interfaces.up')}</StateDot> : <StateDot tone="off">{t('network.interfaces.down')}</StateDot>}
            </div>
            <div>{roleControl({ original: i })}</div>
            <dl className="grid grid-cols-[auto_minmax(0,1fr)] gap-x-3 gap-y-1 text-meta">
              <dt className="text-muted">{t('network.interfaces.col.address')}</dt><dd className="break-all">{i.address ?? (i.role === 'span' ? t('network.interfaces.noIp') : '–')}</dd>
              <dt className="text-muted">{t('network.interfaces.col.mac')}</dt><dd className="break-all font-mono text-meta">{i.mac}</dd>
              <dt className="text-muted">{t('network.interfaces.col.speed')}</dt><dd>{i.speed ?? '–'}</dd>
            </dl>
          </div>
        )} />
      {error ? <Notice tone="danger" role="alert" className="mb-0 mt-3" title={error} /> : null}
    </Section>
  )
}

function Pending({ d }: { d: NetworkState }) {
  const { t } = useTranslation('core')
  const { confirm, revert } = useNetworkActions()
  const left = useSecondsLeft(d.pending?.expires_at ?? null, d.pending?.window_s ?? 300)
  const [error, setError] = useState<string | null>(null)
  const settled = useRef(false)
  // A pending change that disappears without us confirming or cancelling it timed out: the box went back.
  const had = useRef(false)
  useEffect(() => {
    if (d.pending) { had.current = true; settled.current = false; return }
    if (had.current && !settled.current) toast.warning(t('network.management.reverted'))
    had.current = false
  }, [d.pending, t])
  if (!d.pending) return null
  const ip = d.management.address ?? '?'
  // The box could not go back by itself: it restarts, and the old settings on disk bring it back. Nothing to confirm or cancel any more.
  if (d.pending.reboot_at) {
    return (
      <Notice tone="danger" role="alert" className="mb-4" title={t('network.pending.stuckTitle')}>
        {t('network.pending.stuckBody', { time: fmtTime(d.pending.reboot_at), old: d.pending.previous_address ?? t('network.pending.previousSettings') })}
      </Notice>
    )
  }
  return (
    <Notice tone="warn" role="status" className="mb-4" title={t('network.pending.title', { ip })}
      actions={<>
        <Button variant="primary" disabled={revert.isPending} busy={confirm.isPending} busyLabel={t('common:busy.confirming')} onClick={() => { settled.current = true; setError(null); confirm.mutate(undefined, { onSuccess: () => toast.success(t('network.pending.confirmed')), onError: (e) => setError(errorText(e)) }) }}>{t('network.pending.confirm')}</Button>
        <Button disabled={confirm.isPending} busy={revert.isPending} busyLabel={t('network.pending.reverting')} onClick={() => { settled.current = true; setError(null); revert.mutate(undefined, { onSuccess: () => toast.success(t('network.management.revertedNow')), onError: (e) => setError(errorText(e)) }) }}>{t('network.pending.revert')}</Button>
      </>}>
      <p className="text-ink">{t('network.pending.body', { ip, old: d.pending.previous_address ?? t('network.pending.previousSettings') })}</p>
      <p className="mt-1 text-ink" aria-live="off">{t('network.pending.left')}: <strong className="tabular-nums">{mmss(left)}</strong></p>
      <BusyNote busy={confirm.isPending || revert.isPending} className="mt-1">{t('network.pending.waiting')}</BusyNote>
      {error ? <p role="alert" className="mt-1 text-danger">{error}</p> : null}
    </Notice>
  )
}

function ManagementForm({ d }: { d: NetworkState }) {
  const { t } = useTranslation('core')
  const gate = useGate('admin')
  const { management } = useNetworkActions()
  const m = d.management
  const [mode, setMode] = useState<Management['mode']>(m.mode)
  const [address, setAddress] = useState(m.mode === 'static' ? (m.address ?? '') : '')
  const [prefix, setPrefix] = useState(m.mode === 'static' ? String(m.prefix ?? 24) : '24')
  const [gateway, setGateway] = useState(m.mode === 'static' ? (m.gateway ?? '') : '')
  const [dns, setDns] = useState(m.mode === 'static' ? m.dns.join(', ') : '')
  // The box's /etc/resolv.conf sets its DNS servers and a change keeps them: the field shows them and the form sends none.
  const dnsFixed = !!d.managed?.dns_fixed
  const [error, setError] = useState<string | null>(null)
  // The address the box will have; null with DHCP (it is not known until the server answers). `ask` is set while the confirm dialog is open.
  const [ask, setAsk] = useState<{ ip: string | null } | null>(null)
  const locked = gate.disabled || !!d.pending || !!d.unmanaged || !!d.management_drift?.restorable
  const pick = (v: Management['mode']) => {
    setMode(v); setError(null)
    // Fields of the other option do not carry over.
    if (v === 'dhcp') { setAddress(''); setPrefix('24'); setGateway(''); setDns('') }
  }
  const unsaved = !locked && (mode !== m.mode || (mode === 'static' && (address.trim() !== (m.address ?? '') || Number(prefix) !== (m.prefix ?? 24)
    || gateway.trim() !== (m.gateway ?? '') || (!dnsFixed && list(dns).join() !== m.dns.join()))))
  const send = (confirm: boolean) => {
    setError(null)
    const body = mode === 'dhcp' ? { mode, confirm } : { mode, address: address.trim(), prefix: Number(prefix), gateway: gateway.trim(), dns: dnsFixed ? [] : list(dns), confirm }
    management.mutate(body, {
      onSuccess: (n) => { setAsk(null); toast.success(t(n.pending ? 'network.management.pendingSaved' : 'network.management.saved')) },
      onError: (e) => {
        if (e instanceof ApiError && e.code === 'confirm_required') { setAsk({ ip: typeof e.details.new_ip === 'string' && e.details.new_ip ? e.details.new_ip : null }); return }
        setAsk(null); setError(errorText(e))
      },
    })
  }
  // the form shows the box's own settings, read only, when Vedette does not set this card: the tab says why, not only the banner above
  const state = d.managed?.state ?? (d.unmanaged?.reason === 'left' ? 'left' : d.unmanaged ? 'recorded' : 'changeable')
  const why = !d.unmanaged ? null : state === 'left' ? t('network.management.lockedLeft') : state === 'none' ? t('network.management.lockedNone')
    : `${t(toolReason(d.managed?.reason) ? 'network.managed.shortTool' : 'network.managed.short')}.`
  return (
    <>
      <Card className="max-w-xl">
      <form className="grid gap-4" noValidate onSubmit={(e) => { e.preventDefault(); send(false) }}>
        {why ? <p className="text-sm text-muted" data-testid="mgmt-locked">{why}</p> : null}
        <Field label={t('network.management.mode')} htmlFor="mgmt-mode">
          <Select id="mgmt-mode" value={mode} disabled={locked} onChange={(e) => pick(e.target.value as Management['mode'])}>
            <option value="static">{t('network.management.static')}</option>
            <option value="dhcp">{t('network.management.dhcp')}</option>
          </Select>
        </Field>
        {mode === 'dhcp' ? (
          <Notice tone="off" role="note" className="mb-0" title={t('network.management.dhcpNote')} info={t('network.management.dhcpNoteInfo')}>
            {m.mode === 'dhcp' && m.address ? t('network.management.dhcpNow', { ip: `${m.address}/${m.prefix ?? '?'}`, gateway: m.gateway ?? '–', dns: m.dns.join(', ') || '–' }) : null}
          </Notice>
        ) : (
          <>
            <div className="grid grid-cols-[minmax(0,1fr)_96px] gap-3">
              <Field label={t('network.management.address')} htmlFor="mgmt-address"><Input id="mgmt-address" inputMode="decimal" autoComplete="off" value={address} disabled={locked} placeholder="192.168.10.250" onChange={(e) => setAddress(e.target.value)} /></Field>
              <Field label={t('network.management.prefix')} htmlFor="mgmt-prefix"><Input id="mgmt-prefix" type="number" min={8} max={30} value={prefix} disabled={locked} onChange={(e) => setPrefix(e.target.value)} /></Field>
            </div>
            <Field label={t('network.management.gateway')} htmlFor="mgmt-gateway"><Input id="mgmt-gateway" inputMode="decimal" autoComplete="off" value={gateway} disabled={locked} placeholder="192.168.10.1" onChange={(e) => setGateway(e.target.value)} /></Field>
            <Field label={t('network.management.dns')} htmlFor="mgmt-dns" hint={t(dnsFixed ? 'network.management.dnsFixedHint' : 'network.management.dnsHint')}><Input id="mgmt-dns" autoComplete="off" value={dnsFixed ? m.dns.join(', ') : dns} disabled={locked || dnsFixed} placeholder={dnsFixed ? '' : '192.168.10.1'} onChange={(e) => setDns(e.target.value)} /></Field>
          </>
        )}
        {error ? <Notice tone="danger" role="alert" className="mb-0" title={error} /> : null}
        <div className="flex flex-wrap items-center gap-3">
          <Button type="submit" variant="primary" disabled={locked || management.isPending} busy={management.isPending && !ask} busyLabel={t('common:busy.applying')} title={d.unmanaged ? t(toolReason(d.managed?.reason) ? 'network.managed.shortTool' : 'network.managed.short') : gate.title}>{t('network.management.save')}</Button>
          {unsaved ? <Unsaved>{t('form.unsaved')}</Unsaved> : null}
        </div>
        <BusyNote busy={management.isPending && !ask}>{t('network.applyWaiting')}</BusyNote>
        {d.unmanaged ? null : <p className="max-w-lg text-meta text-muted">{t('network.management.restartNote')}</p>}
      </form>
      </Card>
      {ask ? (
        <Dialog open onOpenChange={(o) => { if (!o) setAsk(null) }}>
          <DialogContent title={t('network.confirm.title')} description={ask.ip ? t('network.confirm.body', { ip: ask.ip }) : t('network.confirm.bodyDhcp')}
            info={<>{ask.ip ? null : <p>{t('network.confirm.bodyDhcpInfo')}</p>}<p>{t(ask.ip ? 'network.confirm.lose' : 'network.confirm.loseDhcp')}</p></>}>
            <p className="text-sm">{t('network.confirm.signIn')}</p>
            <DialogFooter>
              <DialogClose asChild><Button>{t('common:cancel')}</Button></DialogClose>
              <Button variant="primary" busy={management.isPending} busyLabel={t('common:busy.applying')} onClick={() => send(true)}>{t('network.confirm.go')}</Button>
            </DialogFooter>
            <BusyNote busy={management.isPending}>{t('network.applyWaiting')}</BusyNote>
          </DialogContent>
        </Dialog>
      ) : null}
    </>
  )
}

function NtpForm({ d }: { d: NetworkState }) {
  const { t } = useTranslation('core')
  const gate = useGate('admin')
  const { ntp } = useNetworkActions()
  const [mode, setMode] = useState<NtpConfig['mode']>(d.ntp.mode)
  const [servers, setServers] = useState(d.ntp.servers.join(', '))
  const [error, setError] = useState<string | null>(null)
  const unsaved = mode !== d.ntp.mode || (mode === 'custom' && list(servers).join() !== d.ntp.servers.join())
  return (
    <Card className="max-w-xl">
    <form className="grid gap-4" noValidate onSubmit={(e) => {
      e.preventDefault(); setError(null)
      ntp.mutate(mode === 'default' ? { mode, servers: [] } : { mode, servers: list(servers) }, { onSuccess: () => toast.success(t('network.ntp.saved')), onError: (er) => setError(errorText(er)) })
    }}>
      <Field label={t('network.ntp.mode')} htmlFor="ntp-mode">
        <Select id="ntp-mode" value={mode} disabled={gate.disabled} onChange={(e) => { setMode(e.target.value as NtpConfig['mode']); setError(null); if (e.target.value === 'default') setServers('') }}>
          <option value="default">{t('network.ntp.default')}</option>
          <option value="custom">{t('network.ntp.custom')}</option>
        </Select>
      </Field>
      {mode === 'custom'
        ? <Field label={t('network.ntp.servers')} htmlFor="ntp-servers" hint={t('network.ntp.serversHint')} info={t('network.ntp.serversInfo')}><Input id="ntp-servers" autoComplete="off" value={servers} disabled={gate.disabled} placeholder="ntp.company.lan" onChange={(e) => setServers(e.target.value)} /></Field>
        : <div className="flex items-center gap-1"><p className="text-meta text-muted">{t('network.ntp.defaultNote')}</p><InfoTip topic={t('network.ntp.default')}>{t('network.ntp.defaultInfo', { pool: d.default_ntp })}</InfoTip></div>}
      {error ? <Notice tone="danger" role="alert" className="mb-0" title={error} /> : null}
      <div className="flex flex-wrap items-center gap-3">
        <Button type="submit" variant="primary" disabled={gate.disabled} busy={ntp.isPending} busyLabel={t('common:busy.applying')} title={gate.title}>{t('common:save')}</Button>
        {unsaved ? <Unsaved>{t('form.unsaved')}</Unsaved> : null}
      </div>
      <BusyNote busy={ntp.isPending}>{t('network.applyWaiting')}</BusyNote>
    </form>
    </Card>
  )
}

/** The address every link of the box carries. Empty = the management address; checked here with the box's own rule before saving. */
function BoxAddressForm({ d }: { d: NetworkState }) {
  const { t } = useTranslation('core')
  const gate = useGate('admin')
  const { boxAddress, forgetBoxAddress } = useNetworkActions()
  const b = d.box_address
  const [value, setValue] = useState(b.address ?? '')
  const [error, setError] = useState<string | null>(null)
  const [ask, setAsk] = useState<string | null>(null) // the new address waiting for its confirmation
  const save = (v: string) => boxAddress.mutate(v, {
    onSuccess: (n) => { setAsk(null); toast.success(t(v ? (n.box_address.self_signed ? 'network.boxAddress.saved' : 'network.boxAddress.savedOwnCert') : 'network.boxAddress.reset')) },
    onError: (er) => { setAsk(null); setError(errorText(er)) },
  })
  return (
    <Card className="max-w-xl">
    <form className="grid gap-4" noValidate onSubmit={(e) => {
      e.preventDefault()
      const v = normaliseBoxAddress(value)
      const problem = boxAddressProblem(v)
      setError(problem)
      if (problem) return
      // the address in use now keeps answering after the change; say so before anything is saved.
      if (b.address && v !== b.address) setAsk(v)
      else save(v)
    }}>
      <Field label={t('network.boxAddress.label')} htmlFor="box-address-input" error={error ?? undefined} hint={t('network.boxAddress.hint')} info={t('network.boxAddress.hintInfo')}>
        <Input id="box-address-input" autoComplete="off" spellCheck={false} value={value} disabled={gate.disabled} aria-invalid={error ? true : undefined} aria-describedby={error ? 'box-address-input-error' : 'box-address-input-hint'}
          onChange={(e) => { setValue(e.target.value); setError(null) }} />
      </Field>
      <p className="text-meta text-muted">{b.default ? t('network.boxAddress.default', { address: b.default }) : t('network.boxAddress.noDefault')}</p>
      {b.link_base ? <p className="text-meta">{t('network.boxAddress.links', { url: b.link_base })}</p> : <p className="text-meta">{t('network.boxAddress.noLinks')}</p>}
      {b.previous.length ? (
        <ul aria-label={t('network.boxAddress.previousLabel')} className="grid gap-2">
          {b.previous.map((p) => (
            <li key={p} className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-rule bg-sunken px-3 py-2 text-meta">
              <span>{t('network.boxAddress.previous', { address: p })}</span>
              <Button type="button" size="sm" disabled={gate.disabled || forgetBoxAddress.isPending} busy={forgetBoxAddress.isPending && forgetBoxAddress.variables === p} busyLabel={t('network.boxAddress.forgetting')} title={gate.title}
                onClick={() => forgetBoxAddress.mutate(p, { onSuccess: () => toast.success(t('network.boxAddress.forgotten', { address: p })), onError: (er) => toast.error(errorText(er)) })}>
                {t('network.boxAddress.forget', { address: p })}
              </Button>
            </li>
          ))}
        </ul>
      ) : null}
      <div className="flex flex-wrap items-center gap-3">
        <Button type="submit" variant="primary" disabled={gate.disabled} busy={boxAddress.isPending} busyLabel={t('common:busy.saving')} title={gate.title}>{t('common:save')}</Button>
        {normaliseBoxAddress(value) !== (b.address ?? '') ? <Unsaved>{t('form.unsaved')}</Unsaved> : null}
      </div>
      {ask !== null && b.address ? (
        <Dialog open onOpenChange={(o) => { if (!o) setAsk(null) }}>
          <DialogContent title={t('network.boxAddress.confirm.title')} description={t(ask ? 'network.boxAddress.confirm.body' : 'network.boxAddress.confirm.bodyDefault', { from: b.address, to: ask, def: b.default ?? '' })} info={t('network.boxAddress.confirm.keeps', { from: b.address })}>
            <DialogFooter>
              <DialogClose asChild><Button>{t('common:cancel')}</Button></DialogClose>
              <Button variant="primary" busy={boxAddress.isPending} busyLabel={t('common:busy.saving')} onClick={() => save(ask)}>{t('network.boxAddress.confirm.go')}</Button>
            </DialogFooter>
          </DialogContent>
        </Dialog>
      ) : null}
    </form>
    </Card>
  )
}

/** The reasons of a box whose card ifupdown or NetworkManager holds in a shape Vedette does not carry: no later version is promised. */
const toolReason = (r: string | null | undefined) => r === 'ifupdown' || r === 'networkmanager' || r === 'ifupdown_option' || r === 'nm_profile'

/** What Vedette does with the box's own connection, said once above the tabs. Every box installed with install.sh is managed by
 *  Vedette; where its own file sets the card the form below changes it, elsewhere Vedette keeps a record of the files and says when an
 *  address change comes for that setup. A test machine (the leave marker) and a box that never agreed say so instead. */
function ManagedNote({ d }: { d: NetworkState }) {
  const { t } = useTranslation('core')
  const m = d.managed
  const state = m?.state ?? (d.unmanaged ? (d.unmanaged.reason === 'left' ? 'left' : 'recorded') : 'changeable')
  if (state === 'changeable') {
    const tool = m?.reason === 'ifupdown' || m?.reason === 'networkmanager' ? m.reason : null
    const text = tool ? t(`network.managed.changeableTool.${tool}`, { detail: m?.detail ?? '', files: (m?.files ?? []).join(', ') || '/etc/network/interfaces' }) : t('network.managed.changeable')
    return <p className="mb-4 flex items-center gap-2 text-meta text-muted" data-testid="network-managed"><Tag tone="ok">{t('network.managed.chip')}</Tag>{text}</p>
  }
  const reason = m?.reason ?? 'other'
  const why = t(`network.managed.why.${reason}`, { defaultValue: t('network.managed.why.other'), detail: m?.detail ?? '', files: (m?.files ?? []).join(', ') })
  const [title, text] = state === 'left' ? ['network.managed.leftTitle', t('network.managed.left')]
    : state === 'none' ? ['network.managed.noneTitle', t('network.managed.none')]
      : ['network.managed.chip', t(toolReason(reason) ? 'network.managed.recordedTool' : 'network.managed.recorded', { why })]
  return (
    <Notice tone="off" role="note" className="mb-4" title={t(title)} info={state === 'recorded' ? t('network.managed.recordedInfo') : state === 'left' ? t('network.managed.leftInfo') : undefined} data-testid="network-managed">
      <p className="text-ink">{text}</p>
    </Notice>
  )
}

/** The box's network files differ from what Vedette recorded. On a box Vedette leaves as it is that is the person's own change, so
 *  "Keep these settings" comes first; Restore writes the recorded files back, keeping a copy of the current ones, when that is safe now.
 *  Nothing is applied or restarted either way. */
function ChangedNotice({ d }: { d: NetworkState }) {
  const { t } = useTranslation('core')
  const gate = useGate('admin')
  const { recordedRestore, recordedKeep } = useNetworkActions()
  const [ask, setAsk] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const c = d.managed?.changed
  if (!c || d.managed?.state === 'changeable' || d.managed?.state === 'none') return null
  const left = d.managed?.state === 'left'
  const files = c.files.map((f) => f.path).join(', ')
  const busy = recordedRestore.isPending || recordedKeep.isPending
  const fail = (er: unknown) => { setAsk(false); setError(errorText(er)) }
  const keep = () => { setError(null); recordedKeep.mutate({ found: c.found }, { onSuccess: () => toast.success(t('network.changed.kept')), onError: fail }) }
  const restore = () => recordedRestore.mutate({ expected: c.expected, found: c.found }, { onSuccess: () => { setAsk(false); toast.success(t('network.changed.restored')) }, onError: fail })
  const actions = left ? undefined : (
    <div className="flex flex-wrap gap-2">
      <Button variant="primary" disabled={gate.disabled || busy} busy={recordedKeep.isPending} busyLabel={t('common:busy.saving')} title={gate.title ?? t('network.changed.keepHint')} onClick={keep}>{t('network.changed.keep')}</Button>
      {c.restorable ? <Button disabled={gate.disabled || busy} busy={recordedRestore.isPending} busyLabel={t('common:busy.applying')} title={gate.title ?? t('network.changed.restoreHint')} onClick={() => { setError(null); setAsk(true) }}>{t('network.changed.restore')}</Button> : null}
    </div>
  )
  return (
    <>
      <Notice tone="warn" role="status" className="mb-4" title={t('network.changed.title')} data-testid="network-changed" actions={actions}>
        <p className="text-ink">{t('network.changed.text', { files })}</p>
        {!c.restorable && c.why && c.why !== 'state' ? <p className="mt-1 text-ink">{t(`network.changed.why.${c.why}`)}</p> : null}
        {error ? <p role="alert" className="mt-1 text-danger">{error}</p> : null}
      </Notice>
      {ask ? (
        <Dialog open onOpenChange={(o) => { if (!o) setAsk(false) }}>
          <DialogContent title={t('network.changed.dialog.title')} description={t('network.changed.dialog.when')}>
            <p className="text-sm">{t('network.changed.dialog.body')}</p>
            <ul className="grid gap-1 text-sm" aria-label={t('network.changed.dialog.files')}>
              {c.files.map((f: ManagedChangedFile) => <li key={f.path}><code className="font-mono text-meta">{f.path}</code>: {t(`network.changed.action.${f.restore}`)}</li>)}
            </ul>
            <DialogFooter>
              <DialogClose asChild><Button>{t('common:cancel')}</Button></DialogClose>
              <Button variant="primary" busy={recordedRestore.isPending} busyLabel={t('network.drift.restoring')} onClick={restore}>{t('network.changed.restore')}</Button>
            </DialogFooter>
          </DialogContent>
        </Dialog>
      ) : null}
    </>
  )
}

/** The network file Vedette keeps for this box is gone or was edited: the box still runs its settings, but a restart would bring it up
 *  without them. One notice on every tab says what a restart would do and offers Restore, which writes the recorded file back (nothing is
 *  applied or restarted, so there is no confirmation window). The management form is locked while Restore can be done. */
function DriftNotice({ d }: { d: NetworkState }) {
  const { t } = useTranslation('core')
  const gate = useGate('admin')
  const { restore } = useNetworkActions()
  const [ask, setAsk] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const x = d.management_drift
  if (!x) return null
  const e = x.expected
  const iface = e?.iface ?? ''
  const what = e ? (e.mode === 'dhcp' ? t('network.drift.whatDhcp') : t('network.drift.whatStatic', { address: e.address ?? '' })) : ''
  const gateway = e?.gateway ? t('network.drift.gatewayPart', { gateway: e.gateway }) : ''
  const settings = { what, iface, path: x.edited_copy ?? '' }
  const body = t(`network.drift.${x.state}${e ? '' : 'Bare'}`, settings)
  const why = x.reason && x.reason !== 'not_plain' ? t(`network.drift.reason.${x.reason}`, { iface, files: x.foreign.join(', ') }) : null
  const go = () => restore.mutate({ expected_sha: x.expected_sha, found_sha: x.found_sha }, {
    onSuccess: () => { setAsk(false); toast.success(t('network.drift.restored')) },
    onError: (er) => { setAsk(false); setError(errorText(er)) },
  })
  return (
    <>
      <Notice tone="warn" role="alert" className="mb-4" title={t('network.drift.title')} data-testid="network-drift"
        actions={x.restorable ? <Button variant="primary" disabled={gate.disabled} busy={restore.isPending} busyLabel={t('common:busy.applying')} title={gate.title} onClick={() => { setError(null); setAsk(true) }}>{t('network.drift.restore')}</Button> : undefined}>
        <p className="text-ink">{body}</p>
        {why ? <p className="mt-1 text-ink">{why}</p> : null}
        {error ? <p role="alert" className="mt-1 text-danger">{error}</p> : null}
        <p className="mt-1 text-ink">{t('network.drift.restartWarning')}</p>
      </Notice>
      {ask ? (
        <Dialog open onOpenChange={(o) => { if (!o) setAsk(false) }}>
          <DialogContent title={t('network.drift.dialog.title')} description={t('network.drift.dialog.body', { iface, what, gateway })}>
            {x.state === 'edited' ? <p className="text-sm">{t('network.drift.dialog.kept', { path: x.edited_copy ?? '' })}</p> : null}
            <DialogFooter>
              <DialogClose asChild><Button>{t('common:cancel')}</Button></DialogClose>
              <Button variant="primary" busy={restore.isPending} busyLabel={t('network.drift.restoring')} onClick={go}>{t('network.drift.restore')}</Button>
            </DialogFooter>
          </DialogContent>
        </Dialog>
      ) : null}
    </>
  )
}

/** A box with SPAN on keeps seeing it (read-only, with Turn off) while the GUI does not offer it. A card left in the SPAN role
 *  with SPAN off keeps "SPAN capture" among its role options, which is its way out. */
const spanSetUp = (d: NetworkState) => d.span.enabled

// A tab per independent area (each saves on its own), like pfSense/OPNsense keep interfaces, addresses and time apart.
// Section ids from before the tabs (`/settings/network#box-address` from Agents, bookmarks) open their tab.
const OLD_HASH: Record<string, string> = { interfaces: 'interfaces', decoys: 'interfaces', span: 'interfaces', guides: 'interfaces', management: 'management', 'box-address': 'box-address', ntp: 'time' }

function Body({ d }: { d: NetworkState }) {
  const { t } = useTranslation('core')
  return (
    <>
      <OldHashToTab map={OLD_HASH} />
      <ReadOnlyNote role="admin" />
      <ManagedNote d={d} />
      <ChangedNotice d={d} />
      <DriftNotice d={d} />
      {/* A pending address change counts down on every tab: it must be confirmed from the new address or the box goes back. */}
      <Pending d={d} />
      <PageTabs label={t('network.tabs.label')} tabs={[
        { id: 'interfaces', label: t('network.tabs.interfaces'), panel: (
          <>
            <Interfaces d={d} />
            {SPAN_IN_UI || spanSetUp(d) ? <SpanCard key={JSON.stringify(d.span)} d={d} readOnly={!SPAN_IN_UI} /> : null}
            {SPAN_IN_UI ? <SpanGuides spanPort={d.span.interface ?? d.interfaces.find((i) => i.role === 'span')?.name ?? 'eth1'} /> : null}
            <Section id="decoys" title={t('network.decoys.title')} description={t('network.decoys.desc')} info={t('network.decoys.info')} stories={['S-CORE-8']}>
              {d.decoy_ips.length
                ? <ul aria-label={t('network.decoys.title')} className="flex flex-wrap gap-2">{d.decoy_ips.map((ip) => <li key={ip} className="rounded-md border border-rule bg-surface px-2.5 py-1 font-mono text-meta">{ip}</li>)}</ul>
                : <p className="text-sm text-muted">{t('network.decoys.none')}</p>}
              <p className="mt-3 text-sm"><Link to="/honeypot" className="link">{t('network.decoys.link')}</Link></p>
            </Section>
          </>
        ) },
        { id: 'management', label: t('network.tabs.management'), panel: (
          <Section id="management" title={t('network.management.title')} description={t('network.management.desc')} info={t('network.management.info')} stories={['S-CORE-8']}>
            <ManagementForm key={JSON.stringify(d.management) + String(!!d.pending)} d={d} />
          </Section>
        ) },
        { id: 'box-address', label: t('network.tabs.boxAddress'), panel: (
          <Section id="box-address" label={t('network.boxAddress.title')} description={t('network.boxAddress.desc')} info={t('network.boxAddress.info')} stories={['S-CORE-8', 'S-NOT-1', 'S-RESP-3']}>
            <BoxAddressForm key={d.box_address.address ?? ''} d={d} />
          </Section>
        ) },
        { id: 'time', label: t('network.tabs.time'), panel: (
          <Section id="ntp" label={t('network.ntp.title')} description={t('network.ntp.desc')} stories={['S-CORE-8']}>
            <NtpForm key={JSON.stringify(d.ntp)} d={d} />
            <div className="mt-3 flex items-center gap-1"><p className="text-meta text-muted">{t('network.ntp.privacyShort')} <Link to="/settings/privacy#flow-10" className="link">{t('network.ntp.privacyLink')}</Link></p><InfoTip topic={t('network.ntp.title')}>{t('network.ntp.privacy')}</InfoTip></div>
          </Section>
        ) },
      ]} />
    </>
  )
}

export default function NetworkSection() {
  const { t } = useTranslation('core')
  const install = useInstallKind()
  const q = useNetwork(install === 'appliance') // Never asked on a container-only install, where it can only answer 409
  return (
    <>
      <PageHeader title={t('settings.network')} meta={install === 'container' ? t('container.network.meta') : t(SPAN_IN_UI ? 'network.meta' : 'network.metaNoSpan')}
        info={install === 'appliance' ? <>{SPAN_IN_UI ? null : <p>{t('network.metaNoSpanInfo')}</p>}<p>{t('network.helper')}</p></> : undefined} stories={['S-CORE-8', 'S-INV-1', 'S-LOG-4']} />
      {install === 'container' ? <ContainerNetwork /> : install ? <QueryState query={q}>{(d) => <Body d={d} />}</QueryState> : <InstallPending />}
    </>
  )
}
