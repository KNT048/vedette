// "I updated <software>" (S-MIT-1, item 14): tell Vedette the new version once; the re-match closes what it fixes.
import { useEffect, useState, type ReactNode } from 'react'
import { ChevronDown } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { Link } from 'react-router'
import { Notice } from '@/components/common/PageHeader'
import { Button } from '@/components/ui/button'
import { ScanNowButton } from '@/features/scanning/ScanNow'
import { factsOf, scanRefusal } from '@/features/scanning/canScan'
import { useAgentReport, useAskReport, useDevices } from '@/features/inventory/api'
import { fmtDateTime, fmtTime } from '@/lib/format'
import { useModuleEnabled } from '@/lib/modules'
import { Dialog, DialogContent, DialogFooter } from '@/components/ui/dialog'
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuLabel, DropdownMenuTrigger } from '@/components/ui/dropdown-menu'
import { Field, Input } from '@/components/ui/input'
import { ApiError } from '@/lib/api'
import { useCan } from '@/lib/session'
import type { SoftwareLine } from '@/features/inventory/types'
import { deviceName, hasIp, isOpen } from './basis'
import type { FindingAsset, FindingDetail } from './types'
import { softwareFor, useDeviceSoftware, useSetVersion } from './rematch'
import { useDialogResult, useOutcomeWords } from '@/components/common/ActionResult'
import { agentNow } from './agentNow'
import { errorText } from '@/lib/errorText'
import { askErrorText, outdatedText } from '@/features/inventory/agentProgram'

const ERRORS = ['bad_version', 'duplicate_software', 'not_manual']

/** What "I updated it" needs of a software row: the finding page passes the row. */
export type UpdatedSoftware = Pick<SoftwareLine, 'id' | 'display' | 'version' | 'source' | 'kev_cves'>

/** A software row that is the operating system itself, by its inventory vendor and product (agent-intake mapper.go): Windows' own row
 *  ("Windows Server 2025", "Windows 11 23H2", "Windows (build 28000)") or the Linux kernel. Its update shows only after a restart. */
export function isOsSoftware(vendor: string, product: string): boolean {
  const v = vendor.toLowerCase(), p = product.toLowerCase()
  return (v === 'linux' && p === 'kernel') || (v === 'microsoft' && /^windows( server\b| \d|\s*\(build)/.test(p))
}

/** Pull intervals of the Wazuh connection (agent-intake INV-6) in words. */
const WAZUH_EVERY = new Set([5, 15, 60, 360, 1440])

/** Agent-read software (agent-intake INV-23): ask the device's osquery agent now, or say how the new version arrives. Asking is per
 *  device, so a device with several agent-read lines of the CVE (Java 8 and Java 21) gets one ask. `action`: the button (operator),
 *  with its busy state; `note`: what the person needs to know about it, the open ask in words, or how the version arrives where
 *  nothing can be asked. `os`: one of the lines is the operating system, whose new build shows only after a restart. */
function useAgentAsk(asset: FindingAsset | null, enabled: boolean, os: boolean, box: boolean): { action: ReactNode; note: ReactNode } {
  const { t } = useTranslation('findings')
  const on = useModuleEnabled('agent-intake')
  const q = useAgentReport(asset?.id ?? '', enabled && on === true)
  const ask = useAskReport(asset?.id ?? '')
  const can = useCan('operator')
  const device = deviceName(asset, t('removedDevice'))
  // #953: read the state again when a new ask becomes possible, so the button comes back by itself
  const againAt = q.data?.ask_again_at ? Date.parse(q.data.ask_again_at) : NaN
  const { refetch } = q
  useEffect(() => {
    if (!enabled || !Number.isFinite(againAt)) return undefined
    const id = setTimeout(() => { void refetch() }, Math.max(0, againAt - Date.now()) + 1000)
    return () => clearTimeout(id)
  }, [enabled, againAt, refetch])
  // the one check of every "the agent reports" sentence (agentNow): the finding's title and steps
  const now = agentNow(on, q, box)
  if (!enabled || !asset || now === undefined) return { action: null, note: null }
  const r = q.data
  const line = (key: string, opts: Record<string, string> = {}) => <p key={key}>{t(key, { device, ...opts })}</p>
  // #953: nothing reads the device now (module off, node revoked or pruned, Wazuh disconnected): no promise
  // the box reads its own packages, whether agent-intake is on or not
  if (now === 'box') return { action: null, note: line(os ? 'updated.boxLineOs' : 'updated.boxLine') }
  if (now === 'none' || !r) return { action: null, note: line('updated.noAgentLine') }
  if (r.agent === 'wazuh') {
    const m = r.wazuh_interval_minutes ?? 0
    return { action: null, note: line(os ? 'updated.wazuhLineOs' : 'updated.wazuhLine', { every: WAZUH_EVERY.has(m) ? t(`updated.every.${m}`) : t('updated.every.other') }) }
  }
  const seen = fmtDateTime(r.last_seen)
  const again = r.ask_again_at && Date.parse(r.ask_again_at) > Date.now() ? fmtTime(r.ask_again_at) : ''
  // an outdated Vedette reporter cannot be asked (409 reporter_outdated): the button stays, disabled, and the note says why and what to do
  if (r.outdated && !r.asked_at) {
    return {
      action: <Button variant="secondary" disabled title={outdatedText()}>{t('updated.ask')}</Button>,
      note: <p data-testid="agent-outdated">{outdatedText()}{' '}<Link to={`/devices/${encodeURIComponent(asset.id)}?tab=checks#device-agent`} className="link">{t('common:agentProgram.openAgent')}</Link></p>,
    }
  }
  if (r.asked_at) {
    // #953: an agent that has not called for a while gets the ask only when it is back
    const key = r.stale ? 'updated.askedStale' : os ? 'updated.askedOs' : 'updated.asked'
    return { action: null, note: <p role="status" className="text-ink">{t(key, { device, time: fmtTime(r.asked_at), seen, again: again || fmtTime(r.ask_again_at) })}</p> }
  }
  return {
    action: (
      <Button variant="secondary" busy={ask.isPending} busyLabel={t('updated.asking')} disabled={!can || !!again}
        title={!can ? t('common:needRole', { role: t('common:role.operator') }) : again ? t('updated.againAt', { time: again }) : undefined} onClick={() => ask.mutate()}>
        {t('updated.ask')}
      </Button>
    ),
    note: (
      <>
        {r.stale ? line('updated.staleLine', { seen }) : null}
        {os ? line('updated.restartFirst') : null}
        {again ? line('updated.againAt', { time: again }) : null}
        {ask.error ? <p role="alert" className="text-danger">{askErrorText(ask.error)}</p> : null}
      </>
    ),
  }
}

/** The sources a network check re-reads (#944: anything else is not scan-read). */
const SCAN_READ = new Set<string>(['nmap', 'scan', 'snmp', 'passive'])

/** Scan-read software: "Check this device now" itself, wherever a person's pick can reach the device (scanning/canScan.ts, the rule
 *  of the device page; a device outside the automatic scans keeps it, and the press asks for consent); otherwise the reason, never a
 *  button that can only be refused. `part`: the button alone (a header's actions) or the reason alone (the header's note). */
function CheckNow({ asset, part }: { asset: FindingAsset; part: 'action' | 'note' }) {
  const { t } = useTranslation('scanning')
  const row = useDevices().data?.items.find((x) => x.id === asset.id)
  const facts = row ? factsOf(row) : undefined
  const why = !hasIp(asset) ? 'no_ip' : facts ? scanRefusal(facts) : null
  const reason = why ? t(`selection.device.${why}`) : null
  if (part === 'note') return reason ? <p>{reason}</p> : null
  return reason ? null : <ScanNowButton targets={[asset.id]} devices={facts ? [facts] : undefined} variant="secondary" />
}

/** Typed (manual) software: "I updated <software>" and its dialog: the new version, then what the re-match closed. Several typed
 *  lines of the CVE on the device are one "I updated it" with the line to choose inside, never one button per line. The button stays
 *  while its dialog is open, so the dialog can say what the re-match closed. */
function TypedUpdate({ asset, lines, fixed, active }: { asset: FindingAsset; lines: UpdatedSoftware[]; fixed?: string; active: boolean }) {
  const { t } = useTranslation('findings')
  const can = useCan('operator')
  const [chosen, setChosen] = useState<UpdatedSoftware | null>(null)
  const [open, setOpen] = useState(false)
  const pick = (s: UpdatedSoftware) => { setChosen(s); setOpen(true) }
  const need = can ? undefined : t('common:needRole', { role: t('common:role.operator') })
  if (!lines.length) return null
  return (
    <>
      {!(active || open) ? null : lines.length === 1 ? <TypedButton software={lines[0]!} onClick={() => pick(lines[0]!)} /> : (
        <DropdownMenu>
          <DropdownMenuTrigger asChild>
            <Button disabled={!can} title={need}>{t('updated.menu')}<ChevronDown aria-hidden /></Button>
          </DropdownMenuTrigger>
          <DropdownMenuContent align="end">
            <DropdownMenuLabel>{t('updated.which')}</DropdownMenuLabel>
            {lines.map((s) => (
              <DropdownMenuItem key={s.id} onSelect={() => pick(s)}>
                <span className="min-w-0 flex-1 truncate">{s.display}</span>
                {s.version ? <span className="text-caption text-faint tabular-nums">{s.version}</span> : null}
              </DropdownMenuItem>
            ))}
          </DropdownMenuContent>
        </DropdownMenu>
      )}
      {chosen ? <TypedVersionDialog asset={asset} software={chosen} fixed={fixed} open={open} onOpenChange={setOpen} /> : null}
    </>
  )
}

/** The "I updated <software>" button of typed software (operator). */
function TypedButton({ software, onClick }: { software: UpdatedSoftware; onClick: () => void }) {
  const { t } = useTranslation('findings')
  const can = useCan('operator')
  return (
    <Button disabled={!can} title={can ? undefined : t('common:needRole', { role: t('common:role.operator') })} onClick={onClick}>
      {t('updated.button', { software: software.display })}
    </Button>
  )
}

/** The typed version's dialog: the new version, then what came of it, from the box's answer (it matches the device in the request:
 *  closed, opened, still matching and where the result shows). Each opening starts empty (`fixed` prefills it). */
export function TypedVersionDialog({ asset, software, fixed, open, onOpenChange }: { asset: FindingAsset; software: UpdatedSoftware; fixed?: string; open: boolean; onOpenChange: (open: boolean) => void }) {
  const { t } = useTranslation('findings')
  const set = useSetVersion(asset.id)
  const prefill = () => (fixed && fixed !== software.version ? fixed : '')
  const [version, setVersion] = useState(() => (open ? prefill() : ''))
  const [error, setError] = useState<string | undefined>()
  // the device itself states another release (409 contradicts_device): said once with that evidence, kept with "Save anyway"
  const [conflict, setConflict] = useState<string | undefined>()
  const words = useOutcomeWords()
  const { result: done, show, clear } = useDialogResult()
  const [wasOpen, setWasOpen] = useState(open)
  if (open !== wasOpen) { // a new opening starts from the prefill, with no error and no earlier result
    setWasOpen(open)
    if (open) { setVersion(prefill()); setError(undefined); setConflict(undefined); clear() }
  }
  const device = deviceName(asset, t('removedDevice'))
  const sw = software.display
  const id = `upd-${software.id}`
  // closing reads the result: it is not said again as a toast
  const shut = (o: boolean) => { if (!o) clear(); onOpenChange(o) }

  function submit(confirm = false) {
    const v = version.trim()
    if (!v) { setError(t('updated.required')); return }
    if (v === (software.version ?? '')) { setError(t('updated.same', { version: v })); return }
    setError(undefined)
    setConflict(undefined)
    set.mutate({ sid: software.id, version: v, ...(confirm ? { confirm: true } : {}) }, {
      onSuccess: (res) => show(res.changed === false ? { text: t('updated.same', { version: v }), tone: 'warn' }
        : words.result(res.outcome, { said: t('updated.saved', { version: v }), device: { id: asset.id, name: device } })),
      onError: (e) => {
        if (e instanceof ApiError && e.code === 'contradicts_device') setConflict(e.message)
        else setError(e instanceof ApiError && ERRORS.includes(e.code) ? t(`updated.${e.code}`, { software: sw, version: v, device }) : errorText(e))
      },
    })
  }

  return (
    <Dialog open={open} onOpenChange={shut}>
      <DialogContent title={t('updated.title', { software: sw })} description={t('updated.description', { device })} info={t('updated.descriptionInfo', { software: sw })}>
        {done ? null : (
          <Field htmlFor={id} label={t('updated.version')} error={error}
            hint={software.version ? t('updated.current', { version: software.version }) : t('updated.noCurrent')}>
            <Input id={id} value={version} maxLength={40} className="w-48" onChange={(e) => { setVersion(e.target.value); setError(undefined); setConflict(undefined) }}
              onKeyDown={(e) => { if (e.key === 'Enter') submit() }} aria-invalid={!!error} aria-describedby={error ? `${id}-error` : `${id}-hint`} />
          </Field>
        )}
        {!done && conflict ? (
          <Notice tone="warn" role="alert" className="mb-0" title={conflict}
            actions={<Button size="sm" busy={set.isPending} busyLabel={t('updated.checking')} onClick={() => submit(true)}>{t('updated.saveAnyway')}</Button>} />
        ) : null}
        <DialogFooter result={done}>
          {!done ? (
            <>
              <Button onClick={() => shut(false)}>{t('common:cancel')}</Button>
              <Button variant="primary" busy={set.isPending} busyLabel={t('updated.checking')} onClick={() => submit()}>{t('updated.submit')}</Button>
            </>
          ) : <Button variant="primary" autoFocus onClick={() => shut(false)}>{t('common:done')}</Button>}
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

/**
 * "I updated it" on the finding page (S-MIT-1, item 14): what the update needs, by how Vedette reads the software the CVE was matched
 * to, once per device, never one control per software line:
 * - agent-read (agent-intake INV-23): "I updated it: ask the agent now" (POST /inventory/agents/devices/{id}/report, operator) on a
 *   device an osquery agent of this box reports; a device only Wazuh reads, or none, gets a line on how the new version arrives;
 * - scan-read (nmap, scan, SNMP, passive): "Check this device now" (POST /scanning/engines/nmap-discovery/run, admin) where Vedette
 *   may scan the device now, else the reason;
 * - typed (manual): the version dialog, one line or a menu of the lines.
 * Nothing when Vedette cannot tell which software, and no control with nothing behind it (#944: an unknown source gets none). The
 * page draws it through `children`: `action` goes into the header's actions, `note` under its title. Most are known
 * only once the device's software is read; `line` says at once that an agent read it, so the page keeps the note's line from the start.
 */
export function FindingUpdate({ f, children }: { f: FindingDetail; children: (u: { action: ReactNode; note: ReactNode; line: boolean }) => ReactNode }) {
  const q = useDeviceSoftware(f.asset?.id)
  const lines = f.asset ? softwareFor(q.data?.asset.software, f.cve) : []
  const active = isOpen(f.status)
  const agent = lines.filter((s) => s.source === 'agent')
  // until the software is read, the finding's own version says whether a scan gave it: the button is there from the start, not added later
  const scanned = active && (q.isPending ? SCAN_READ.has(f.known_version?.source ?? '') : lines.some((s) => SCAN_READ.has(s.source)))
  const typed = lines.filter((s) => s.source === 'manual')
  const ask = useAgentAsk(f.asset, active && agent.length > 0, agent.some((s) => isOsSoftware(s.vendor, s.product)), !!q.data?.asset.is_box)
  const fixed = f.fixed_in?.kind === 'fixed' ? f.fixed_in.fixed : undefined
  const asset = f.asset
  const action = asset ? <>{ask.action}{scanned ? <CheckNow asset={asset} part="action" /> : null}<TypedUpdate asset={asset} lines={typed} fixed={fixed} active={active} /></> : null
  const note = asset && (ask.note || scanned) ? <>{ask.note}{scanned ? <CheckNow asset={asset} part="note" /> : null}</> : null
  return children({ action, note, line: active && !!asset && (f.known_version?.source === 'agent' || !!f.evidence?.agent) })
}
