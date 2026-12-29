// Where a device's check stands on its page (findings DeviceCheck: checking, checked, can't check, waiting for data). A device never
// checked, or that cannot be checked, must never read like a clean one: the badge says it, the Findings tab's empty state says why, and
// a device Vedette cannot check gets one card with the next step that fits it (as Qualys and Defender pair each "not assessed" status
// with what to do: a version, SNMP, the agent, a scan now), and a light "Don't ask" that hides the marker and keeps matching.
import { useEffect, useRef, useState } from 'react'
import { Link } from 'react-router'
import { useTranslation } from 'react-i18next'
import type { TFunction } from 'i18next'
import { useQueryClient } from '@tanstack/react-query'
import { toast } from 'sonner'
import { BellOff, Clock, Hourglass, LoaderCircle, Pencil, Plus, Sparkles, SquareTerminal } from 'lucide-react'
import { Notice } from '@/components/common/PageHeader'
import { EmptyState } from '@/components/common/States'
import { Slot } from '@/components/common/Slot'
import { Button } from '@/components/ui/button'
import { categoryOf } from '@/lib/deviceTypes'
import { errorText } from '@/lib/errorText'
import { fmtDateTime, fmtRelative } from '@/lib/format'
import { useCan } from '@/lib/session'
import { useCheckMute, useFirstMatch } from '@/features/findings/api'
import type { FirstMatchCheck } from '@/features/findings/types'
import { OPEN_FINDING_STATUSES } from '@/lib/statusCodes'
import { appliedSourceWords } from './AppliedLine'
import { OsDialog } from './IdentityEdit'
import { useIdentityOutcome } from './identityOutcome'
import { AgentSetupDialog, InstallOnDeviceDialog } from './InstallAgent'
import { shownKind } from './kinds'
import { declaredSoftwareOnly, hasSourcesCard } from './nameOf'
import { namesComputerOs, windowsProductName } from './osChoices'
import { badgeOfRisk, type DeviceBadgeValue, type DeviceCheckValue } from './RiskMarker'
import { VersionDialog } from './VersionDialog'
import { windowsBuildOnly } from './validate'
import { useDeviceSnmp, useSourceRows } from './api'
import type { AppliedValue, DeviceDetail, DeviceRisk, DeviceSourceRow, SoftwareLine } from './types'

type Check = NonNullable<DeviceCheckValue>

/**
 * The device page's badge, in the one order of the box (DeviceStatusOf): its findings (never hidden), else checking, else possible,
 * else can't check (unless a person hid it), else none. `summary` is the findings summary the page reads live (findings or possible);
 * until it is in, the badge the device read carried (`risk`) stands.
 */
export function pageBadge(summary: DeviceBadgeValue | undefined, risk: DeviceRisk | null, check: DeviceCheckValue): DeviceBadgeValue {
  if (summary === undefined) return badgeOfRisk(risk)
  if (summary && (OPEN_FINDING_STATUSES as readonly string[]).includes(summary.code)) return summary
  if (check?.state === 'checking' || check?.state === 'waiting_data') return { code: 'checking', count: 0 }
  if (summary) return summary
  return check?.state === 'cannot_check' && !check.muted ? { code: 'cannot_check', count: 0 } : null
}

/** The ways a device gets checked, by what it is (the type the page shows: the kind, else what a source applied or the rules guess)
 *  and only the ones that can work for it (Qualys and Defender offer the step that fits the device, never a dead end):
 *  - its version typed: every device but a phone Vedette knows nothing of (a phone has none, only "Don't ask");
 *  - SNMP: network gear, printers, cameras, storage, phones on desks, building systems and server management cards, with an address;
 *  - a scan now: any device with an address.
 *  The agent is not one of these: the card offers it apart, for a computer, only while its Sources row says none reports. */
export type Way = 'version' | 'snmp' | 'scan'
const GEAR = ['network', 'security', 'wireless', 'printer', 'video', 'storage', 'telephony', 'ot']
/** Server types that answer SNMP: an iLO or iDRAC card, an ESXi host. */
const APPLIANCE_SERVERS = ['bmc', 'hypervisor']
const hasIp = (a: { ip?: string | null }) => !!a.ip && a.ip !== '—'
/** The type the page shows for the device (its kind, else what a source applied or the rules guess). */
const kindOf = (a: DeviceDetail['asset'], applied?: DeviceDetail['applied']) => shownKind({ kind: a.kind, guess: a.guess, applied }).kind
export function waysOf(a: DeviceDetail['asset'], reason: Check['reason'], applied?: DeviceDetail['applied']): Way[] {
  const kind = kindOf(a, applied)
  const cat = categoryOf(kind)
  if (cat === 'mobile') return reason === 'nothing_known' ? [] : ['version']
  const ways: Way[] = ['version']
  const gear = GEAR.includes(cat) || APPLIANCE_SERVERS.includes(kind)
  if (gear && hasIp(a) && hasSourcesCard(a)) ways.push('snmp')
  if (hasIp(a) && !declaredSoftwareOnly(a)) ways.push('scan')
  return ways
}

/** What "Type the version" opens: the line that has no version (its version dialog; of the lines that have none, one the box says waits
 *  for its version first, `waiting`: the lines of the device's possible counts that wait, the most exploited first, so the card never
 *  names a line no CVE needs while another blocks the check), the OS a source read with a version (the OS
 *  dialog, filled in with that reading: a person still confirms it, so a guess never becomes a person's fact by one click), the OS without a version,
 *  a computer's OS when none is known (`empty`: a Mac's model is no firmware to add), else the software form (searched for the maker and
 *  model, then the maker alone when nothing has that name; filled in with the version Vedette read of a line it cannot match). */
export type VersionTarget = { kind: 'line'; sw: SoftwareLine } | { kind: 'os'; reading?: AppliedValue; empty?: boolean } | { kind: 'add'; seed: string; maker?: string; version?: string }
const hasVersion = (s: string) => /\d/.test(s)
/** A computer (or a server that is not an appliance), or a device of no such type whose system is a computer's: an agent reads what
 *  runs there, and its system's name alone ("Windows 11", "Ubuntu 24.04") names nothing to compare. */
export function isComputer(a: DeviceDetail['asset'], applied?: DeviceDetail['applied']): boolean {
  const kind = kindOf(a, applied)
  const cat = categoryOf(kind)
  if (cat === 'computer') return true
  if (cat === 'server') return !APPLIANCE_SERVERS.includes(kind)
  // a bare "Linux" is as often a camera or a television: a device of no known type needs a system that says more
  const system = systemOf(a, applied).trim()
  return cat !== 'mobile' && !GEAR.includes(cat) && namesComputerOs(system) && !/^linux\b/i.test(system)
}
/** The system the page shows for the device. */
const systemOf = (a: DeviceDetail['asset'], applied?: DeviceDetail['applied']) => a.os?.value ?? applied?.os?.value ?? ''

export function versionTarget(d: DeviceDetail, waiting: readonly string[] = []): VersionTarget {
  const a = d.asset
  const open = (s: SoftwareLine) => !s.not_installed && !hasVersion(s.version ?? '') && s.can_correct !== false
  const waits = waiting.map((id) => a.software.find((s) => s.id === id && open(s))).find((s) => !!s)
  const line = waits ?? a.software.find(open)
  if (line) return { kind: 'line', sw: line }
  const reading = d.applied?.os
  // a reading the same as the OS the device already shows adds nothing a person could confirm
  const same = (x: string, y: string | undefined) => !!y && x.trim().toLowerCase() === y.trim().toLowerCase()
  if (reading && hasVersion(reading.value) && !same(reading.value, a.os?.value)) return { kind: 'os', reading }
  if (a.os && a.os.basis !== 'guess' && !hasVersion(a.os.value)) return { kind: 'os' }
  const vendor = d.applied?.vendor?.value ?? a.vendor?.value ?? ''
  const model = d.applied?.model?.value ?? a.model?.value ?? ''
  const computer = isComputer(a, d.applied)
  if (!a.os && computer) return { kind: 'os', empty: true }
  // a computer's maker is often its network card's ("Intel Corporate"), never the maker of the software to pick: nothing is searched
  const read = unmatchedLine(d)
  const seed = computer ? read?.display ?? '' : [vendor, model].filter(Boolean).join(' ')
  return { kind: 'add', seed, maker: !computer && vendor && vendor !== seed ? vendor : undefined, version: read?.version }
}

/** What the page shows of a version that no entry of the data names, for a device the box says is not_matched (findings
 *  checkReading: every line has a version, an iLO's firmware 2.77 that no exploited CVE names, a "Ubiquiti firmware" line under a name
 *  the data does not use; or, with no line, a stated OS with its version): that line, else the OS or firmware the page shows with a
 *  version (not a fingerprint's guess), "Ubiquiti UniFi AP firmware 6.7.57.15670" read as that product, version 6.7.57.15670. The
 *  words and the version the add form is filled in with; undefined while a line lacks its version or nothing shown has one. */
export function unmatchedLine(d: DeviceDetail): { display: string; version: string } | undefined {
  const lines = d.asset.software.filter((s) => !s.not_installed)
  if (lines.some((s) => !hasVersion(s.version ?? ''))) return undefined
  const line = lines.find((s) => hasVersion(s.version ?? ''))
  if (line) return { display: line.display, version: line.version ?? '' }
  const os = d.asset.os
  if (lines.length || !os || os.basis === 'guess' || os.source === 'nmap') return undefined
  // the version is the last word with a digit; the words before it name the product
  const words = os.value.trim().split(/\s+/)
  const at = words.findLastIndex((w) => hasVersion(w))
  return at > 0 ? { display: words.slice(0, at).join(' '), version: words[at]! } : undefined
}

/** What is known of the device, from the same values its page shows (the About rail's model, the Software tab's line, the OS): never a
 *  claim of what it is. `unconfirmed`: the value is one a source applied (INV-67), said so beside it. */
const knownAs = (d: DeviceDetail): { what: string; unconfirmed: boolean } => {
  const a = d.asset
  // the page shows an applied value in place of the field (About: "· from its …, not confirmed"): so does this line
  const model = d.applied?.model?.value ?? a.model?.value
  const vendor = d.applied?.vendor?.value ?? a.vendor?.value
  const withVendor = !!vendor && !!model && !model.toLowerCase().startsWith(vendor.toLowerCase())
  if (model) return { what: withVendor ? `${vendor} ${model}` : model, unconfirmed: !!d.applied?.model || (withVendor && !!d.applied?.vendor) }
  const line = a.software.find((s) => !s.not_installed)?.display
  if (line) return { what: line, unconfirmed: false }
  return { what: a.os?.value ?? d.applied?.os?.value ?? '', unconfirmed: !a.os && !!d.applied?.os }
}

/** When a check ends (checking → anything else) the device's findings and Home are read again: what the match found shows at once. */
export function useCheckEnded(check: DeviceCheckValue) {
  const qc = useQueryClient()
  const was = useRef(check?.state)
  useEffect(() => {
    // the end of a check, or of the wait for the first data load: what the match found shows at once
    if ((was.current === 'checking' || was.current === 'waiting_data') && check && check.state !== was.current) void qc.invalidateQueries({ queryKey: ['findings'] })
    was.current = check?.state
  }, [check, qc])
}

/** The vulnerability sources a state names (DeviceCheck.missing_data), in words: "the CISA exploited list, NVD records". */
export function dataSources(t: (k: string, o?: Record<string, unknown>) => string, ids: readonly string[]): string {
  // two files of one distribution have one name, said once
  return [...new Set(ids.map((id) => t(`check.dataSource.${id}`, { defaultValue: t('check.dataSource.other') })))].join(', ')
}

/** "checked 3 minutes ago" for the page's summary line, the exact time on hover; nothing until the device was checked clean or with findings. */
export function CheckedWhen({ check }: { check: DeviceCheckValue }) {
  const { t } = useTranslation('inventory')
  if (check?.state !== 'checked' || !check.checked_at) return null
  const missing = check.missing_data?.length ? ' · ' + t('check.missingBody', { sources: dataSources(t, check.missing_data ?? []) }) : ''
  return <span title={fmtDateTime(check.checked_at)} data-testid="checked-when">{t('check.checkedAgo', { when: fmtRelative(check.checked_at) }) + missing}</span>
}

/** The Findings tab when the device has no open finding, by its check state: only a checked device says "No open findings". */
export function NoFindings({ check, fallback }: { check: DeviceCheckValue; fallback: React.ReactNode }) {
  const { t } = useTranslation('inventory')
  // a late check: the card above says it; here only that there is no result yet
  if (check?.state === 'checking' && check.late) return <EmptyState icon={Clock} title={t('check.lateTitle')} />
  if (check?.state === 'checking') {
    return (
      <div data-testid="check-progress">
        <EmptyState icon={LoaderCircle} title={t('check.runningTitle')}>
          {t('check.runningBody')}
          {/* progress without a promise of time (the match queue can be busy): a bar that moves while the check runs */}
          <span aria-hidden className="skeleton mx-auto mt-3 block h-1 w-40 rounded-full" />
        </EmptyState>
      </div>
    )
  }
  if (check?.state === 'waiting_data') return <EmptyState icon={Hourglass} title={t('check.waitingTitle')}>{t('check.waitingBody', { sources: dataSources(t, check.missing_data ?? []) })}</EmptyState>
  if (check?.state === 'cannot_check') return null // its card, first on the tab, says it and what to do
  return <>{fallback}</>
}

/** The sentence of one first-match check: its outcome, or while it has none, why (a failed call: what went wrong, never "the AI's
 *  answer" when the provider refused the request) and when Vedette asks again (the ledger's time, today's reads, the provider's hold,
 *  this month's budget, the next update). The state is the question's about the product, shared by every device with the line, so the
 *  words speak of the product and never claim a call made for this device. */
export function firstMatchSentence(t: TFunction, c: FirstMatchCheck): string {
  const base = { line: c.line, version: c.version, name: c.name ?? '', said: c.said ?? '' }
  const when = c.next_at ? fmtDateTime(c.next_at) : ''
  if (c.state === 'waiting') {
    if (c.wait === 'budget_paused') return t('check.firstMatch.waitingBudget', base)
    if (c.wait && when) return t(c.wait === 'provider_held' ? 'check.firstMatch.waitingHeld' : c.wait === 'share_used' ? 'check.firstMatch.waitingShare' : 'check.firstMatch.waitingReads', { ...base, when })
    return t('check.firstMatch.waiting', base)
  }
  if (c.state !== 'failed') return t(`check.firstMatch.${c.state}`, base)
  const why = c.why ?? 'ai_failed'
  const retry = c.final ? t(why === 'request_refused' ? 'check.firstMatch.retry.update' : why === 'bad_format' ? 'check.firstMatch.retry.updateModel' : 'check.firstMatch.retry.model')
    : c.wait === 'budget_paused' ? t('check.firstMatch.retry.budget')
    : !when ? t('check.firstMatch.retry.next')
    : t(c.wait === 'provider_held' ? 'check.firstMatch.retry.held' : c.wait === 'reads_used' ? 'check.firstMatch.retry.reads' : c.wait === 'share_used' ? 'check.firstMatch.retry.share' : 'check.firstMatch.retry.at', { when })
  return t('check.firstMatch.failed', { ...base, why: t(`check.firstMatch.why.${why}`), retry })
}

/** Under the Findings tab's empty state: the one AI check of each line the device states whose first match found no CVE (findings
 *  P-9f). One line each, in plain words: waiting for the AI, what it linked, or that it knew nothing, and what became of the CVEs it
 *  named. Nothing while the device has no such line or no AI profile can run the check. */
export function FirstMatchNote({ device }: { device: string }) {
  const { t } = useTranslation('inventory')
  const checks = useFirstMatch(device).data?.checks ?? []
  if (!checks.length) return null
  return (
    <div className="grid gap-1.5 text-sm text-muted" data-testid="first-match">
      {checks.map((c) => (
        <p key={`${c.line}|${c.version}`} className="flex gap-2">
          <Sparkles aria-hidden className="mt-0.5 size-4 shrink-0 text-faint" />
          <span>
            {firstMatchSentence(t, c)}
            {c.cves.length ? <> {t('check.firstMatch.cves')} {c.cves.map((x) => `${x.cve} (${t(`check.firstMatch.cve.${x.state}`)})`).join(', ')}.</> : null}
            {c.state === 'linked' || c.cves.length ? <> {t('check.firstMatch.note')}</> : null}
          </span>
        </p>
      ))}
    </div>
  )
}

/**
 * The card under the page header for a device Vedette cannot check yet (amber: its version is unknown; grey: nothing says what runs
 * there), a hidden one (one quiet line, Show again), and a check that is late. One card, short words, the actions that fit the device;
 * nothing for a device that is checking (its badge and the Findings tab say it), checked, the box, a device not added, findings off.
 */
/** What the check card's add action opens the software form with: the search typed in, the maker searched when nothing has that
 *  name, the version filled in (one Vedette read and could not match: a person still checks it and presses Add), and the words. */
export type AddWith = { seed?: string; maker?: string; version?: string; purpose: 'firmware' | 'software' | 'match' | 'build' }

export function CheckCard({ d, name, waiting, onAdd }: { d: DeviceDetail; name: string; waiting?: readonly string[]; onAdd: (w: AddWith) => void }) {
  const { t } = useTranslation('inventory')
  const a = d.asset
  const c = d.check
  const can = useCan('operator')
  const out = useIdentityOutcome({ id: a.id, name })
  const [editing, setEditing] = useState<VersionTarget | null>(null)
  const [agent, setAgent] = useState<AgentStep | null>(null)
  return (
    <>
      <CardBody d={d} waiting={waiting} onAdd={onAdd} onEdit={setEditing} onAgent={setAgent} />
      {/* always there, so a screen reader hears where the check stands when it changes (the card and the progress come and go) */}
      <p role="status" className="sr-only" data-testid="check-status">
        {!c ? '' : c.state === 'checking' ? t(c.late ? 'check.lateMark' : 'check.runningTitle') : c.state === 'waiting_data' ? t('check.waitingTitle')
          : c.state === 'checked' ? (c.checked_at ? t('check.checkedAgo', { when: fmtRelative(c.checked_at) }) : t('check.checked'))
          : t(c.muted ? 'check.mutedNotice' : c.reason === 'nothing_known' ? 'check.nothingTitle' : 'check.versionTitle')}
      </p>
      {/* outside the card: a saved version makes the device checking, the card goes, and the dialog stays to say what came of it */}
      {editing?.kind === 'line' ? <VersionDialog sw={editing.sw} assetId={a.id} deviceName={name} onClose={() => setEditing(null)} /> : null}
      {can ? <OsDialog d={d} out={out} suggested={editing?.kind === 'os' ? editing.reading?.value : undefined} open={editing?.kind === 'os'} onOpenChange={(v) => { if (!v) setEditing(null) }} /> : null}
      {/* kept here so a token shown once stays on screen while the card under it changes */}
      {agent?.action === 'create_token' ? <InstallOnDeviceDialog d={d} onClose={() => setAgent(null)} /> : null}
      {agent?.action === 'show_setup' ? <AgentSetupDialog d={d} token={agent.token} onClose={() => setAgent(null)} /> : null}
    </>
  )
}

/** What the card's agent button opens: the Sources row's own action for the device's agent. */
type AgentStep = { action: 'create_token' } | { action: 'show_setup'; token: NonNullable<DeviceSourceRow['token']> | null }

function CardBody({ d, waiting: waitingLines, onAdd, onEdit, onAgent }: { d: DeviceDetail; waiting?: readonly string[]; onAdd: (w: AddWith) => void; onEdit: (v: VersionTarget) => void; onAgent: (s: AgentStep) => void }) {
  const { t } = useTranslation('inventory')
  const check = d.check
  const a = d.asset
  const can = useCan('operator')
  const needRole = can ? undefined : t('common:needRole', { role: t('common:role.operator') })
  const mute = useCheckMute(a.id)
  // the SNMP line reads what the Sources card shows (one reading): its SNMP row, and for an administrator the reason the box will not
  // read the device (the Sources card's blocked line); asked only where the card can offer SNMP
  const rowsAsk = check?.state === 'cannot_check' && !check.muted && hasSourcesCard(a)
  const snmpAsk = rowsAsk && hasIp(a)
  const sources = useSourceRows(a.id, rowsAsk)
  const snmpRow = sources.q.data?.rows.find((r) => r.source === 'snmp')
  // a printer: the box may ask it for its firmware version (its Sources card's ask row, one reading)
  const askRow = sources.q.data?.rows.find((r) => r.source === 'ask')
  const admin = useCan('admin')
  const snmpBlocked = useDeviceSnmp(a.id, snmpAsk && admin && sources.snmpOn && snmpRow?.state === 'waiting').data?.blocked
  if (!check) return null
  if (check.state === 'checking' && check.late) {
    return (
      <Notice tone="warn" role="note" data-testid="check-card" title={t('check.lateNotice')}>
        {check.checked_at ? t('check.lateLast', { when: fmtRelative(check.checked_at) }) : t('check.lateNever')}
      </Notice>
    )
  }
  if (check.state !== 'cannot_check') return null
  const setMuted = (muted: boolean) => mute.mutate(muted, {
    onSuccess: () => {
      if (muted) toast.success(t('check.mutedDone'), { description: t('check.mutedDoneBody'), action: { label: t('applied.undo'), onClick: () => void mute.mutateAsync(false).catch((e) => toast.error(errorText(e))) } })
      else toast.success(t('check.unmutedDone'))
    },
    onError: (e) => toast.error(errorText(e)),
  })
  // hidden by a person: one quiet line, so the tab never reads like a clean device's
  if (check.muted) {
    return (
      <p className="flex flex-wrap items-center gap-x-2 gap-y-1 text-sm text-muted" data-testid="check-card" title={t('check.mutedNoticeBody')}>
        <BellOff aria-hidden className="size-4 shrink-0 text-faint" />
        <span>{t('check.mutedNotice')}</span>
        <Button size="sm" variant="ghost" disabled={!can} title={needRole} busy={mute.isPending} busyLabel={t('common:busy.saving')} onClick={() => setMuted(false)}>{t('check.unmute')}</Button>
      </p>
    )
  }
  // amber: something is known (a model, a product, or a version Vedette cannot match yet); grey: nothing says what runs there
  const versionKnown = check.reason !== 'nothing_known'
  // the box read a version that no entry of its data names: what is missing is the product (the words name what the page shows of it)
  const notMatched = check.reason === 'not_matched'
  const unmatched = notMatched ? unmatchedLine(d) : undefined
  const ways = waysOf(a, notMatched ? 'version_unknown' : check.reason, d.applied)
  const snmp = ways.includes('snmp') ? snmpWay(snmpRow, !!snmpBlocked && snmpBlocked.reason !== 'snmp_off') : null
  // the box already read the device's firmware from its own answer: SNMP only adds detail
  const askSaid = askRow?.state === 'working' && !!askRow.said
  const target = versionTarget(d, waitingLines)
  // a computer with no software read yet: its system's name alone checks nothing, so what it needs is said, never a product to pick
  const computer = isComputer(a, d.applied)
  const system = systemOf(a, d.applied)
  const lines = a.software.filter((s) => !s.not_installed)
  const unread = computer && !lines.length
  // a network read of Windows gives its build without the monthly revision, which decides no CVE: the full build is still to type
  const buildOnly = computer ? lines.find((s) => windowsBuildOnly(s.display, s.version ?? '')) : undefined
  const windows = !!buildOnly || (unread && !!windowsProductName(system))
  // the agent, offered only while the Sources card's row says no agent reports here (never on a machine that runs one; no macOS agent)
  const agentRow = sources.q.data?.rows.find((r) => r.source === 'agent')
  // no macOS agent: a Mac by its system's name, or, with no system read, by its maker or model
  const mac = /\bmac ?os\b|\bos x\b/i.test(system) || (!system && (/^apple\b/i.test(d.applied?.vendor?.value ?? a.vendor?.value ?? '') || /^i?mac/i.test(d.applied?.model?.value ?? a.model?.value ?? '')))
  const agent = computer && !mac && (agentRow?.action === 'create_token' || agentRow?.action === 'show_setup') ? agentRow.action : null
  // a person already picked a product (a line they entered, with its version) and still nothing names it: picking again cannot help
  const picked = notMatched ? a.software.find((s) => !s.not_installed && s.source === 'manual' && hasVersion(s.version ?? '')) : undefined
  const reading = !unread && target.kind === 'os' ? target.reading : undefined
  const ports = a.services.length
  const open = () => {
    if (target.kind === 'add') onAdd({ seed: target.seed || undefined, maker: target.maker, version: unmatched ? target.version : undefined, purpose: notMatched ? 'match' : versionKnown ? 'firmware' : 'software' })
    else onEdit(target)
  }
  // one line waits for its version while the page shows another version (a line's, or the OS's): the card names that line, never the
  // device, whose version the page does show ("Known: FortiGate 60F. Missing: which version it runs" next to FortiOS 7.2)
  const waiting = target.kind === 'line' && (a.software.some((s) => s.id !== target.sw.id && !s.not_installed && hasVersion(s.version ?? '')) || hasVersion(a.os?.value ?? ''))
  const known = waiting ? { what: target.sw.display, unconfirmed: false } : knownAs(d)
  const what = known.unconfirmed ? t('check.unconfirmed', { what: known.what }) : known.what
  // a version Vedette read and cannot match: what is missing is the product, never "which version it runs"
  // a reading of the version is shown under it (to confirm): the version is then not what is missing
  const body = picked ? t('check.pickedBody', { what: [picked.display, picked.version].filter(Boolean).join(' ') })
    : windows ? t('check.windowsBody', { what: buildOnly?.display ?? system })
    : unread && system ? t(agent ? 'check.systemBody' : 'check.systemBodyNoAgent', { what: system })
    : notMatched ? t('check.matchBody', { what: unmatched ? [unmatched.display, unmatched.version].filter(Boolean).join(' ') : what })
    : reading ? (known.what ? t('check.knownBody', { what }) : '')
    : versionKnown ? (known.what ? t('check.versionBody', { what }) : t('check.versionBodyBare'))
    : t(`check.nothingBody.${agent ? 'agent' : bodyKey(kindOf(a, d.applied), hasIp(a))}`)
  const tried = ports && !notMatched && !reading && !windows ? t('check.tried', { count: ports }) : ''
  // what the version button does: for Windows with nothing read, the build typed (winver); else as the target says
  const addNew = (windows && !buildOnly) || (!picked && !buildOnly && ((unread && !!system) || target.kind === 'add' || (target.kind === 'os' && !!target.empty)))
  const label = picked ? t('check.editPick') : windows ? t('check.typeBuild') : unread && system ? t('check.addSoftware') : reading ? t('check.confirmVersion') : notMatched ? t('check.pickProduct') : target.kind === 'os' && target.empty ? t('check.addOs')
    : target.kind === 'add' && !versionKnown ? t('check.addSoftware') : target.kind === 'add' ? t('check.addFirmware') : t('check.typeVersion')
  const act = () => {
    if (picked) onEdit({ kind: 'line', sw: picked })
    else if (buildOnly && buildOnly.can_correct !== false) onEdit({ kind: 'line', sw: buildOnly })
    else if (windows) onAdd({ seed: windowsProductName(buildOnly?.display ?? system), purpose: 'build' })
    else if (unread && system) onAdd({ purpose: 'software' })
    else open()
  }
  return (
    <Notice tone={versionKnown ? 'warn' : 'off'} role="note" data-testid="check-card"
      title={versionKnown ? t('check.versionTitle') : t('check.nothingTitle')} info={t('check.info')}
      actions={<>
        {agent ? (
          <Button size="sm" variant="primary" disabled={!admin} title={admin ? undefined : t('common:needRole', { role: t('common:role.admin') })}
            onClick={() => onAgent(agent === 'create_token' ? { action: agent } : { action: agent, token: agentRow?.token ?? null })}>
            <SquareTerminal />{t(agent === 'create_token' ? 'check.installAgent' : 'check.agentSetup')}
          </Button>
        ) : null}
        {ways.includes('version') ? (
          <Button size="sm" variant={versionKnown && !agent && !picked ? 'primary' : 'secondary'} disabled={!can} title={needRole} onClick={act}>
            {addNew ? <Plus /> : <Pencil />}
            {label}
          </Button>
        ) : null}
        {ways.includes('scan') && !windows ? <Slot name="device.checkNow" props={{ assetId: a.id, asset: a }} /> : null}
        <Button size="sm" variant="ghost" disabled={!can} title={needRole ?? t('check.muteTitle')} busy={mute.isPending} busyLabel={t('common:busy.saving')} onClick={() => setMuted(true)}><BellOff />{t('check.mute')}</Button>
      </>}>
      {body || tried ? <p>{body}{tried ? ` ${tried}` : ''}</p> : null}
      {reading ? (
        <p className="mt-1" data-testid="check-reading">
          {t(reading.source === 'ai' ? 'check.readingAi' : 'check.reading', { value: reading.value, source: appliedSourceWords(t, reading) })}
        </p>
      ) : null}
      {askRow ? <AskLine row={askRow} /> : null}
      {snmp ? (
        <p className="mt-1">
          <span data-testid="check-snmp">{t(`check.snmp.${snmp === 'turnOn' && askSaid ? 'turnOnMore' : snmp}`)} <Link to="?tab=checks#sources" className="link">{t(`check.snmp.${snmp}Link`)}</Link></span>
        </p>
      ) : null}
    </Notice>
  )
}

/** The card's line about reading a device's firmware, from its Sources card's ask row. The box reads it by default, once a day (a
 *  printer over IPP, any device's UPnP description); the line says where a printer's read stands (not read yet, the version it stated
 *  and when, answered without a version, not answering, not on the box's network) and, for any device, why the rules do not let it read (network discovery off with
 *  a link to its switch), the network listener off with a link to its switch, or that an admin turned it off. A device that is not a
 *  printer has no line while its UPnP description is read. */
export function AskLine({ row }: { row: DeviceSourceRow }) {
  const { t } = useTranslation('inventory')
  const line = (text: string) => <p className="mt-1" data-testid="check-ask">{text}</p>
  switch (row.state) {
    case 'listener_off':
      return <p className="mt-1" data-testid="check-ask">{t('check.ask.listenerOff')} <Link to="/settings/modules#module-sensor-passive" className="link">{t('check.ask.listenerOffLink')}</Link></p>
    case 'off': return <p className="mt-1" data-testid="check-ask">{t('check.ask.off')} <Link to="?tab=checks#sources" className="link">{t('check.ask.offLink')}</Link></p>
    case 'waiting': return line(t('check.ask.waiting'))
    // it answered with a version: say what and from where, so SNMP reads as more detail, not as the only way to learn it
    case 'working': return row.said ? line(row.last_at ? t('check.ask.said', { version: row.said, when: fmtRelative(row.last_at) }) : t('check.ask.saidNoTime', { version: row.said })) : null
    case 'not_answering': return line(t('check.ask.notAnswering'))
    case 'no_version': return line(t('check.ask.noVersion'))
    // the rules will not let the box read it: say why
    case 'not_asked':
      if (row.why === 'scanning_off') return <p className="mt-1" data-testid="check-ask">{t('check.ask.notAsked', { why: t('sources.askWhy.scanning_off') })} <Link to="/scans?tab=engines#engine-nmap-discovery-switch" className="link">{t('check.ask.scanningOffLink')}</Link></p>
      return row.why ? line(t('check.ask.notAsked', { why: t(`sources.askWhy.${row.why}`) })) : null
    case 'not_on_link': return line(t('check.ask.notOnLink'))
    default: return null
  }
}

/** What the card says of SNMP, from the device's SNMP row (the Sources card's): offer to turn it on only when the row says it is not
 *  set up or off; once it is set up, where it stands (no read yet, the box will not read it now (`blocked`: the reason Sources shows an
 *  administrator), not answering, or answering without a version), never "turn on SNMP" again; nothing while the row is not known
 *  (loading, or its read failed) or says SNMP cannot work (module off, no address, the device not added). */
export type SnmpWay = 'turnOn' | 'waiting' | 'blocked' | 'notAnswering' | 'answers'
export function snmpWay(row: Pick<DeviceSourceRow, 'state'> | undefined, blocked = false): SnmpWay | null {
  switch (row?.state) {
    case 'not_set_up': case 'off': return 'turnOn'
    case 'waiting': return blocked ? 'blocked' : 'waiting'
    case 'waiting': return 'waiting'
    case 'not_answering': return 'notAnswering'
    case 'working': return 'answers'
    default: return null
  }
}

/** The grey card's one line, by what the device is: what would tell Vedette what runs there (a scan only with an address). */
function bodyKey(kind: string, ip: boolean): 'mobile' | 'computer' | 'gear' | 'gearNoIp' | 'other' | 'otherNoIp' {
  const cat = categoryOf(kind)
  if (cat === 'mobile') return 'mobile'
  if (GEAR.includes(cat) || APPLIANCE_SERVERS.includes(kind)) return ip ? 'gear' : 'gearNoIp'
  if (cat === 'computer' || cat === 'server') return 'computer'
  return ip ? 'other' : 'otherNoIp'
}
