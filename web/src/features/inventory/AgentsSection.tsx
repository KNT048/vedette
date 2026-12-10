import { useState, type FormEvent, type ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import { Link } from 'react-router'
import { toast } from 'sonner'
import { Download, Plus } from 'lucide-react'
import { Notice, Section } from '@/components/common/PageHeader'
import { InfoTip } from '@/components/common/InfoTip'
import { DataTable, type ColumnDef } from '@/components/common/DataTable'
import { CodeBlock, type CodeMark } from '@/components/common/CodeBlock'
import { EmptyState, ModuleOff, QueryState, RequireModule } from '@/components/common/States'
import { Chip } from '@/components/common/StatusChip'
import { BusyNote } from '@/components/common/BusyNote'
import { Button } from '@/components/ui/button'
import { Dialog, DialogClose, DialogContent, DialogFooter } from '@/components/ui/dialog'
import { Field, Input, Select } from '@/components/ui/input'
import { Segmented } from '@/components/ui/segmented'
import { dayOf, fmtDate, fmtDateTime, fmtRelative } from '@/lib/format'
import { useInstallKind, useModuleEnabled } from '@/lib/modules'
import { useNow } from '@/lib/useNow'
import { linuxOneLiner, OSQUERY_SCHEDULE, osquerySteps, windowsOneLiner, wazuhReaderSteps, type Platform } from './agentConfig'
import { NO_BOX_ADDRESS, TOKEN_PLACEHOLDER } from './installScripts'
import { ApiError } from '@/lib/api'
import { useAgentActions, useAgents, useWazuhActions } from './api'
import { boxHostPort, commandsFor } from './AgentQuiet'
import { programLabel } from './agentProgram'
import { InfoLine } from '@/components/common/InfoLine'
import { ListRow } from '@/components/common/ListParts'
import type { AgentNode, AgentToken, AgentsResponse, CreateTokenResult, OsqueryPackage, WazuhConnection } from './types'
import { errorText } from '@/lib/errorText'

/** Only the preview build with the mock API: the "Send sample data" button simulates one agent report (the real build does not have it). */
const MOCK_BUILD = import.meta.env.DEV || import.meta.env.VITE_API_MOCK !== 'off'

/** Numbered commands; `within` numbers them as the sub-steps of that step (1a, 1b …) when they sit under a numbered step. */
function Steps({ items, ns, within, mark }: { items: { key: string; file: string; code: string }[]; ns: string; within?: number; mark?: CodeMark }) {
  const { t } = useTranslation('inventory')
  return (
    <ol className="grid min-w-0 gap-4 [&>*]:min-w-0">
      {items.map((s, i) => (
        <li key={s.key} className="grid gap-1.5">
          <p className="text-sm font-medium">{within ? `${within}${String.fromCharCode(97 + i)}` : i + 1}. {t(`${ns}.${s.key}`)}</p>
          <CodeBlock label={s.file} code={s.code} mark={mark} />
        </li>
      ))}
    </ol>
  )
}

/** The box knows no address other machines can reach (opened as localhost, no other name configured). A command pinned to
 *  <VEDETTE_BOX_IP> passes its hash check and then fails on every server, so none is shown: say how to give the box an address. */
function NoBoxAddress() {
  const { t } = useTranslation('inventory')
  const install = useInstallKind()
  return (
    <Notice tone="warn" role="status" className="mb-0" title={t('agents.noAddress.title')}
      actions={install === 'container' ? undefined : <Link to="/settings/network?tab=box-address" className="text-sm link">{t('agents.boxAddress.change')}</Link>}
      info={<><p>{t(install === 'container' ? 'agents.noAddress.container' : 'agents.noAddress.appliance')}</p><p>{t('agents.noAddress.token')}</p></>}>
      <p className="text-ink">{t('agents.noAddress.body')}</p>
    </Notice>
  )
}

/** Say which address the commands carry and where it is changed; when the page was opened at another host, say that
 *  agents will not use that one. No lookup of the name is made. */
function BoxAddressNote({ box }: { box: string }) {
  const { t } = useTranslation('inventory')
  const install = useInstallKind()
  let host = box
  try { host = new URL(box).hostname } catch { /* shown as given */ }
  const here = window.location.hostname
  return (
    <div className="grid gap-1 text-meta">
      <p>
        {t('agents.boxAddress.uses', { url: box })}{' '}
        {install === 'container'
          ? t('agents.boxAddress.container')
          : <Link to="/settings/network?tab=box-address" className="link">{t('agents.boxAddress.change')}</Link>}
      </p>
      {here && host.toLowerCase() !== here.toLowerCase() ? <p className="text-muted">{t('agents.boxAddress.otherHost', { here, box: host })}</p> : null}
    </div>
  )
}

/** The command that installs a package already on the server, run in the folder that holds it (osquery install docs: dpkg -i, rpm -Uvh, msiexec). */
const INSTALL_HINT: Record<OsqueryPackage['format'], (file: string) => string> = {
  deb: (f) => `sudo dpkg -i ${f}`,
  rpm: (f) => `sudo rpm -Uvh ${f}`,
  msi: (f) => `msiexec /i ${f} /qn`,
}

/** The packages the box serves, each a direct download from this origin (the public mirror route: the browser saves it
 *  under its own name), with what it is for, its size, the SHA-256 of the box's SHA256SUMS and the one line that installs it. */
function PackageTable({ packages }: { packages: OsqueryPackage[] }) {
  const { t } = useTranslation('inventory')
  return (
    // On a phone the table keeps its width and scrolls inside this box (the links in it are focusable), instead of breaking file names per letter.
    <div className="overflow-x-auto">
      <table className="w-full min-w-[46rem] text-left text-meta">
        <caption className="sr-only">{t('agents.download.caption')}</caption>
        <thead className="text-muted"><tr>
          <th scope="col" className="py-1 pr-3 font-medium">{t('agents.download.col.file')}</th>
          <th scope="col" className="py-1 pr-3 font-medium">{t('agents.download.col.for')}</th>
          <th scope="col" className="py-1 pr-3 font-medium">{t('agents.download.col.size')}</th>
          <th scope="col" className="py-1 pr-3 font-medium">{t('agents.download.col.sha')}</th>
          <th scope="col" className="py-1 font-medium">{t('agents.download.col.install')}</th>
        </tr></thead>
        <tbody>
          {packages.map((p) => (
            <tr key={p.file} className="border-t border-rule align-top">
              <td className="py-1.5 pr-3">
                <a href={`/api/v1/install/osquery/${encodeURIComponent(p.file)}`} download={p.file} aria-label={t('agents.download.link', { file: p.file })}
                  className="inline-flex items-center gap-1 whitespace-nowrap link">
                  <Download className="size-3.5 shrink-0" aria-hidden />{p.file}
                </a>
              </td>
              <td className="py-1.5 pr-3">{t(`agents.download.format.${p.format}`)} · {p.format === 'msi' ? 'x64' : p.arch}</td>
              <td className="whitespace-nowrap py-1.5 pr-3">{t('agents.download.size', { mb: (p.size / 1e6).toFixed(1) })}</td>
              <td className="py-1.5 pr-3"><code className="break-all font-mono text-caption">{p.sha256}</code></td>
              <td className="py-1.5"><code className="break-all font-mono text-caption">{INSTALL_HINT[p.format](p.file)}</code></td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}

/** The token dialog's copy of the table, for the OS chosen there. */
function Downloads({ packages }: { packages: OsqueryPackage[] }) {
  const { t } = useTranslation('inventory')
  return (
    <div className="grid gap-1.5">
      <div className="flex items-center gap-1"><p className="text-sm font-medium">{t('agents.download.title')}</p><InfoTip topic={t('agents.download.title')}>{t('agents.download.bodyInfo')}</InfoTip></div>
      <p className="text-meta text-muted">{t('agents.download.body')}</p>
      <PackageTable packages={packages} />
    </div>
  )
}

/** A one-line install and uninstall command for Linux or Windows Server, a readable script, a direct package download, and a manual
 *  install under "Advanced". `initial` picks the system first shown (a machine's own, from its row) while the picker stays; `onPick`
 *  hears a change of it. `token` is the secret, or TOKEN_PLACEHOLDER when it cannot be shown: its place is then marked in every command. */
export function InstallPanel({ data, token, platform: fixed, initial = 'linux', onPick }: { data: AgentsResponse; token: string; platform?: Platform; initial?: Platform; onPick?: (p: Platform) => void }) {
  const { t } = useTranslation('inventory')
  const [picked, setPicked] = useState<Platform>(initial)
  const setPlatform = (p: Platform) => { setPicked(p); onPick?.(p) }
  const platform = fixed ?? picked
  const mark: CodeMark | undefined = token === TOKEN_PLACEHOLDER ? { text: TOKEN_PLACEHOLDER, label: t('agents.again.mark'), copied: t('agents.again.copied') } : undefined
  const box = data.server_url
  if (box.includes(NO_BOX_ADDRESS)) return <NoBoxAddress />
  const inst = data.install[platform]
  const packages = data.install.packages.filter((p) => p.platform === platform)
  const one = platform === 'linux' ? linuxOneLiner : windowsOneLiner
  return (
    <div className="grid min-w-0 gap-4 [&>*]:min-w-0">
      <BoxAddressNote box={box} />
      {fixed ? null : (
        <div className="grid gap-1.5">
          <span className="text-sm font-medium">{t('agents.platform.label')}</span>
          <Segmented<Platform> label={t('agents.platform.label')} value={platform} onChange={setPlatform}
            options={[{ value: 'linux', label: t('agents.platform.linux') }, { value: 'windows', label: t('agents.platform.windows') }]} />
          <p className="text-meta text-muted">{t('agents.serverOnly')}</p>
        </div>
      )}
      <div className="grid gap-1.5">
        <div className="flex items-center gap-1">
          <p className="text-sm font-medium">{t('agents.install.title')}</p>
          <InfoTip topic={t('agents.install.title')}>
            <p>{t(`agents.install.${platform}HowInfo`)}</p>
            <p>{t('agents.install.shaHint')}</p>
            {platform === 'windows' ? <p>{t('agents.install.windowsWhy')}</p> : null}
          </InfoTip>
        </div>
        <p className="text-meta text-muted">{t(`agents.install.${platform}How`)}</p>
        {packages.length ? null : <Notice tone="warn" role="status" className="mb-0" title={t('agents.download.none')} info={t('agents.download.noneInfo')} />}
        <CodeBlock label={t(`agents.install.${platform}Label`)} code={one(box, inst.sha256, token)} mark={mark} />
        {platform === 'linux' ? <p className="text-meta text-muted">{t('agents.install.worksOn')}</p> : null}
        <p className="text-meta"><span className="font-medium">{t('agents.install.sha')}:</span> <code className="break-all font-mono text-meta">{inst.sha256}</code></p>
      </div>
      <details className="rounded-md border border-rule p-3">
        <summary className="cursor-pointer text-sm font-medium">{t('agents.install.readFirst')}</summary>
        <p className="my-2 text-meta text-muted">{t('agents.install.readFirstBody')}</p>
        <CodeBlock label={inst.url} code={inst.script} />
      </details>
      {/* Removing the agent is a later job: folded, so the uninstall command is never copied for the install one */}
      <details className="rounded-md border border-rule p-3">
        <summary className="cursor-pointer text-sm font-medium">{t('agents.install.uninstall')}</summary>
        <div className="mt-2"><CodeBlock label={t(`agents.install.${platform}UninstallLabel`)} code={one(box, inst.sha256, token, 'uninstall')} /></div>
      </details>
      <div className="flex items-center gap-1"><p className="text-meta text-muted">{t('agents.install.security')}</p><InfoTip>{t('agents.install.securityInfo')}</InfoTip></div>
      {/* The manual way (package download, then the enrollment steps) stays folded until the person opens it. */}
      <details className="rounded-md border border-rule p-3">
        <summary className="cursor-pointer text-sm font-medium">{t('agents.install.advanced')}</summary>
        <div className="mt-3 grid min-w-0 gap-4 [&>*]:min-w-0">
          {packages.length ? <Downloads packages={packages} /> : null}
          {platform === 'linux' ? <p className="text-meta text-muted">{t('agents.install.otherDistros')}</p> : null}
          <div className="flex items-center gap-1">
            <p className="text-meta text-muted">{t('agents.install.advancedBody')}</p>
            <InfoTip topic={t('agents.install.advanced')}><p>{t('agents.install.advancedBodyInfo')}</p><p>{t('agents.fingerprint')}</p><p>{t('agents.ownPaths')}</p></InfoTip>
          </div>
          <Steps items={osquerySteps(platform, box, token, packages)} ns={`agents.steps.${platform}`} mark={mark} />
          <div className="grid gap-1.5">
            <div className="flex items-center gap-1">
              <p className="text-sm font-medium">{t('agents.install.queries')}</p>
              <InfoTip topic={t('agents.install.queries')}><p>{t('agents.install.queriesBodyInfo')}</p><p>{t('agents.install.queriesBodyInfo2')}</p></InfoTip>
            </div>
            <p className="text-meta text-muted">{t('agents.install.queriesBody')}</p>
            <CodeBlock label="schedule" code={OSQUERY_SCHEDULE} />
          </div>
        </div>
      </details>
    </div>
  )
}

/** The error of making a token. At the token limit it says so and offers, right there, to remove the tokens nobody used. */
export function TokenError({ error, onRemoved }: { error: unknown; onRemoved: () => void }) {
  const { t } = useTranslation('inventory')
  const { removeUnused } = useAgentActions()
  const full = error instanceof ApiError && error.code === 'too_many_tokens'
  return (
    <Notice tone="danger" role="alert" className="mb-0" title={errorText(error)}
      actions={full ? (
        /* empty-guard: a toast after the action, not a link or button that leads anywhere */
        <Button size="sm" busy={removeUnused.isPending} busyLabel={t('common:busy.removing')}
          onClick={() => removeUnused.mutate(undefined, { onSuccess: (r) => { toast.success(t('agents.removeUnused.done', { count: r.removed })); onRemoved() }, onError: (e) => toast.error(errorText(e)) })}>{t('agents.removeUnused.button')}</Button>
      ) : undefined} />
  )
}

/** The osquery install dialog's content: one button, "Create install command", makes ONE token (named after the device, or "osquery
 *  install <date>") and shows the command with the token; opening the dialog makes nothing, and the same command stays until it is
 *  closed. Inside CreateDialog, Settings > Engines and the Add a device dialog's osquery method; `onCreated` lets the dialog widen and
 *  retitle itself once the token exists. */
export function OsqueryEnrol({ data, tokenName, onCreated }: { data: AgentsResponse; tokenName?: string; onCreated?: (r: CreateTokenResult) => void }) {
  const { t } = useTranslation('inventory')
  const { create } = useAgentActions()
  const [error, setError] = useState<unknown>(null)
  const [result, setResult] = useState<CreateTokenResult | null>(null)
  function make() {
    setError(null)
    const name = (tokenName ?? t('agents.defaultTokenName', { day: dayOf(new Date().toISOString()) })).slice(0, 64)
    create.mutate({ name, kind: 'osquery', expires_in_days: 7 }, { onSuccess: (r) => { setResult(r); onCreated?.(r) }, onError: setError })
  }
  if (result) {
    return (
      <div className="grid min-w-0 gap-4 [&>*]:min-w-0">
        <CodeBlock label={t('agents.tokenLabel')} code={result.secret} />
        <div className="flex items-center gap-1"><p className="text-meta text-warn">{t('agents.tokenOnce')}</p><InfoTip>{t('agents.tokenOnceInfo')}</InfoTip></div>
        <InstallPanel data={data} token={result.secret} />
        <DialogFooter><DialogClose asChild><Button variant="primary">{t('agents.done')}</Button></DialogClose></DialogFooter>
      </div>
    )
  }
  return (
    <div className="grid gap-4">
      <p className="text-meta text-muted">{t('agents.serverOnly')}</p>
      <InfoLine className="text-meta text-muted" topic={t('agents.createNote')} info={t('agents.createNoteInfo')}>{t('agents.createNote')}</InfoLine>
      {error ? <TokenError error={error} onRemoved={() => setError(null)} /> : null}
      <DialogFooter>
        <DialogClose asChild><Button>{t('common:cancel')}</Button></DialogClose>
        <Button variant="primary" busy={create.isPending} busyLabel={t('common:busy.creating')} onClick={make}>{t('agents.createCommand')}</Button>
      </DialogFooter>
    </div>
  )
}

function CreateDialog({ open, onOpenChange, data }: { open: boolean; onOpenChange: (o: boolean) => void; data: AgentsResponse }) {
  const { t } = useTranslation('inventory')
  const [result, setResult] = useState<CreateTokenResult | null>(null)
  function close(o: boolean) { onOpenChange(o); if (!o) setResult(null) }
  return (
    <Dialog open={open} onOpenChange={close}>
      <DialogContent wide={!!result} title={result ? t('agents.createdTitle', { name: result.token.name }) : t('agents.createTitle')} description={result ? t('agents.createdBody') : t('agents.recommendation')}>
        <OsqueryEnrol data={data} onCreated={setResult} />
      </DialogContent>
    </Dialog>
  )
}

const INTERVALS = [5, 15, 60, 360, 1440]
/** The words for an interval: a preset's, or the minutes themselves when the schedule editor saved another one. */
const everyWords = (t: (k: string, o?: Record<string, unknown>) => string, m: number) => (INTERVALS.includes(m) ? t(`agents.wazuh.intervalOption.${m}`) : t('agents.wazuh.intervalOption.other', { count: m }))

function WazuhDialog({ open, onOpenChange, current }: { open: boolean; onOpenChange: (o: boolean) => void; current: WazuhConnection | null }) {
  const { t } = useTranslation('inventory')
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent wide title={t('agents.wazuh.formTitle')} description={t('agents.wazuh.formBody')} info={t('agents.wazuh.formBodyInfo')}>
        <WazuhForm current={current} onSaved={() => onOpenChange(false)} />
      </DialogContent>
    </Dialog>
  )
}

/** The Wazuh connection form (read-only API user, Test, Save), in WazuhDialog and in the Add a device dialog's Wazuh method (#849). */
export function WazuhForm({ current, onSaved }: { current: WazuhConnection | null; onSaved: () => void }) {
  const { t } = useTranslation('inventory')
  const { test, save } = useWazuhActions()
  const [url, setUrl] = useState(current?.url ?? '')
  const [username, setUsername] = useState(current?.username ?? 'vedette')
  const [password, setPassword] = useState('')
  const [interval, setInterval] = useState(current?.interval_minutes ?? 60)
  const [error, setError] = useState<string | null>(null)
  const [ok, setOk] = useState<string | null>(null)
  const input = { url, username, password: password || undefined, interval_minutes: interval }
  function doTest() {
    setError(null); setOk(null)
    test.mutate(input, { onSuccess: (r) => setOk(t('agents.wazuh.testOk', { version: r.version, count: r.agents })), onError: (e) => setError(errorText(e)) })
  }
  function submit(e: FormEvent) {
    e.preventDefault(); setError(null); setOk(null)
    save.mutate(input, { onSuccess: () => { toast.success(t('agents.wazuh.saved')); onSaved() }, onError: (er) => setError(errorText(er)) })
  }
  return (
        <div className="grid min-w-0 gap-4 [&>*]:min-w-0">
          <details className="rounded-md border border-rule p-3" open={!current}>
            <summary className="cursor-pointer text-sm font-medium">{t('agents.wazuh.stepsTitle')}</summary>
            <div className="my-2 flex items-center gap-1"><p className="text-meta text-muted">{t('agents.wazuh.stepsBody')}</p><InfoTip topic={t('agents.wazuh.stepsTitle')}>{t('agents.wazuh.stepsBodyInfo')}</InfoTip></div>
            <Steps items={wazuhReaderSteps()} ns="agents.wazuh.steps" within={1} />
          </details>
          <form onSubmit={submit} className="grid gap-4" noValidate>
            <p className="text-sm font-medium">{t('agents.wazuh.connectTitle')}</p>
            <Field label={t('agents.wazuh.url')} htmlFor="wazuh-url" hint={t('agents.wazuh.urlHint')}><Input id="wazuh-url" value={url} placeholder="https://wazuh-manager:55000" autoComplete="off" onChange={(e) => setUrl(e.target.value)} aria-describedby="wazuh-url-hint" /></Field>
            <Field label={t('agents.wazuh.username')} htmlFor="wazuh-user"><Input id="wazuh-user" value={username} maxLength={64} autoComplete="off" onChange={(e) => setUsername(e.target.value)} /></Field>
            <Field label={t('agents.wazuh.password')} htmlFor="wazuh-pass" hint={current ? t('agents.wazuh.passwordKeep') : t('agents.wazuh.passwordHint')}>
              <Input id="wazuh-pass" type="password" value={password} autoComplete="new-password" onChange={(e) => setPassword(e.target.value)} aria-describedby="wazuh-pass-hint" />
            </Field>
            <Field label={t('agents.wazuh.interval')} htmlFor="wazuh-interval" className="max-w-xs">
              <Select id="wazuh-interval" value={interval} onChange={(e) => setInterval(Number(e.target.value))}>{(INTERVALS.includes(interval) ? INTERVALS : [...INTERVALS, interval].sort((a, b) => a - b)).map((m) => <option key={m} value={m}>{everyWords(t, m)}</option>)}</Select>
              <p className="text-meta text-muted">{t('agents.wazuh.limit')}</p>
            </Field>
            {ok ? <p role="status" className="rounded-md border border-ok/40 bg-ok-soft px-3 py-2 text-sm">{ok}</p> : null}
            {error ? <Notice tone="danger" role="alert" className="mb-0" title={error} /> : null}
            <DialogFooter>
              <DialogClose asChild><Button>{t('common:cancel')}</Button></DialogClose>
              <Button disabled={save.isPending} busy={test.isPending} busyLabel={t('common:busy.testing')} aria-describedby="wazuh-wait" onClick={doTest}>{t('agents.wazuh.test')}</Button>
              <Button type="submit" variant="primary" disabled={test.isPending} busy={save.isPending} busyLabel={t('common:busy.saving')} aria-describedby="wazuh-wait">{t('agents.wazuh.save')}</Button>
            </DialogFooter>
            {/* Test and Save both reach the Wazuh manager, up to 30 s (wazuhTestBudget) */}
            <BusyNote id="wazuh-wait" busy={test.isPending || save.isPending}>{t('agents.wazuh.waiting')}</BusyNote>
          </form>
        </div>
  )
}

function WazuhCard({ w }: { w: WazuhConnection | null }) {
  const { t } = useTranslation('inventory')
  const act = useWazuhActions()
  const [editing, setEditing] = useState(false)
  const [leaving, setLeaving] = useState(false)
  return (
    <div className="grid gap-3 rounded-md border border-rule bg-surface p-4">
      {w ? (
        <>
          <dl className="grid gap-x-6 gap-y-1 text-sm sm:grid-cols-[max-content_1fr]">
            <dt className="text-meta text-muted">{t('agents.wazuh.url')}</dt><dd className="[overflow-wrap:anywhere]">{w.url}</dd>
            <dt className="text-meta text-muted">{t('agents.wazuh.username')}</dt><dd>{w.username}, {t('agents.tokenMask', { last4: w.password_last4 })}</dd>
            <dt className="text-meta text-muted">{t('agents.wazuh.interval')}</dt><dd>{everyWords(t, w.interval_minutes)}<span className="block text-meta text-muted">{t('agents.wazuh.limit')}</span></dd>
            <dt className="text-meta text-muted">{t('agents.wazuh.statusLabel')}</dt>
            <dd className="flex flex-wrap items-center gap-2"><Chip tone={w.status === 'connected' ? 'ok' : w.status === 'error' ? 'danger' : 'off'}>{t(`agents.wazuh.status.${w.status}`)}</Chip>
              <span className="text-meta text-muted">{w.last_sync ? `${t('agents.wazuh.lastSync', { when: fmtRelative(w.last_sync) })}. ${t('agents.wazuh.summary', { agents: w.agents, packages: w.packages })}` : t('agents.wazuh.noSync')}</span></dd>
          </dl>
          {w.status === 'error' && w.error ? <p role="status" className="max-w-3xl text-sm text-danger">{w.error}</p> : null}
          <div className="flex flex-wrap gap-2">
            <Button size="sm" onClick={() => setEditing(true)}>{t('agents.wazuh.edit')}</Button>
            {MOCK_BUILD ? <Button size="sm" busy={act.sample.isPending} busyLabel={t('common:busy.sending')} title={t('agents.sampleHint')}
              onClick={() => act.sample.mutate(undefined, { onSuccess: (r) => toast.success(t('agents.sampled', { devices: r.devices, software: r.software })), onError: (e) => toast.error(errorText(e)) })}>{t('agents.sample')}</Button> : null}
            <Button size="sm" onClick={() => setLeaving(true)}>{t('agents.wazuh.disconnect')}</Button>
          </div>
          {editing ? <WazuhDialog key="edit" open onOpenChange={(o) => { if (!o) setEditing(false) }} current={w} /> : null}
          <Dialog open={leaving} onOpenChange={setLeaving}>
            <DialogContent title={t('agents.wazuh.disconnectTitle')} description={t('agents.wazuh.disconnectBody')}>
              <DialogFooter error={act.disconnect}>
                <DialogClose asChild><Button>{t('common:cancel')}</Button></DialogClose>
                <Button variant="danger" busy={act.disconnect.isPending} busyLabel={t('agents.wazuh.disconnecting')} onClick={() => act.disconnect.mutate(undefined, { onSuccess: () => { toast.success(t('agents.wazuh.disconnected')); setLeaving(false) } })}>{t('agents.wazuh.disconnect')}</Button>
              </DialogFooter>
            </DialogContent>
          </Dialog>
        </>
      ) : (
        <div><Button onClick={() => setEditing(true)}><Plus />{t('agents.wazuh.connect')}</Button>
          {editing ? <WazuhDialog key="new" open onOpenChange={(o) => { if (!o) setEditing(false) }} current={null} /> : null}</div>
      )}
    </div>
  )
}

/** The Wazuh tab: Vedette reads agents and packages from the Wazuh server API. Needs module agent-intake. */
export function WazuhSection() {
  const { t } = useTranslation('inventory')
  const on = useModuleEnabled('agent-intake') === true
  const q = useAgents(on)
  return (
    <Section id="wazuh" label={t('agents.wazuh.title')} description={t('agents.wazuh.intro')} info={t('agents.wazuh.introInfo')} stories={['S-INV-4']}>
      <RequireModule module="agent-intake" fallback={<ModuleOff module="agent-intake">{t('agents.off')}</ModuleOff>}>
        <QueryState query={q}>{(d) => <WazuhCard w={d.wazuh} />}</QueryState>
      </RequireModule>
    </Section>
  )
}

const isExpired = (k: AgentToken) => k.expires_at !== null && Date.parse(k.expires_at) < Date.now()

/** When a token stops enrolling machines: a date, "Expired" (a chip: words, not colour alone) or "Never". */
function Expiry({ token: k }: { token: AgentToken }) {
  const { t } = useTranslation('inventory')
  if (isExpired(k)) return <Chip tone="danger">{t('agents.expired')}</Chip>
  return k.expires_at ? <time dateTime={k.expires_at} title={fmtDateTime(k.expires_at)} className="whitespace-nowrap">{fmtRelative(k.expires_at)}</time> : <span className="text-muted">{t('agents.noExpiry')}</span>
}

const Made = ({ at }: { at: string }) => <time dateTime={at} title={fmtDateTime(at)} className="whitespace-nowrap">{fmtRelative(at)}</time>

/** Show setup again, after the token's one showing (the box keeps only its last 4 characters). The way that runs comes first: "New
 *  token for this machine" makes one in one click (for the same device when the token was made for one) and shows the full command
 *  with it, once, as any new token. Below, the command for the token the person saved, with TOKEN_PLACEHOLDER in its place: marked
 *  in every block, and copying one says what to replace. `platform` fixes the system (null: none picked yet, so no command; `picker`
 *  is the caller's own choice of it); otherwise the panel's picker starts on `initial`. */
export function SetupAgain({ data, token: k, tokenName, platform, initial, picker }: { data: AgentsResponse; token: AgentToken; tokenName: string; platform?: Platform | null; initial?: Platform; picker?: ReactNode }) {
  const { t } = useTranslation('inventory')
  const { create } = useAgentActions()
  const [made, setMade] = useState<CreateTokenResult | null>(null)
  const [error, setError] = useState<unknown>(null)
  // the system last picked in the panel, so the command of the new token opens on it
  const [last, setLast] = useState<Platform | undefined>(initial)
  const make = () => {
    setError(null)
    create.mutate({ name: tokenName.slice(0, 64), kind: 'osquery', expires_in_days: 7, device_id: k.device_id ?? undefined }, { onSuccess: setMade, onError: setError })
  }
  const panel = (secret: string) => (platform === null ? null
    : <InstallPanel data={data} token={secret} platform={platform} initial={last} onPick={setLast} />)
  if (made) {
    return (
      <div className="grid min-w-0 gap-4 [&>*]:min-w-0">
        <CodeBlock label={t('agents.tokenLabel')} code={made.secret} />
        <div className="flex items-center gap-1"><p className="text-meta text-warn">{t('agents.tokenOnce')}</p><InfoTip>{t('agents.tokenOnceInfo')}</InfoTip></div>
        {picker}
        {panel(made.secret)}
        <DialogFooter><DialogClose asChild><Button variant="primary">{t('agents.done')}</Button></DialogClose></DialogFooter>
      </div>
    )
  }
  return (
    <div className="grid min-w-0 gap-4 [&>*]:min-w-0">
      <p className="text-sm" data-testid="agent-setup-token">
        <span className="font-medium">{k.name}</span>{' '}
        <span className="whitespace-nowrap font-mono text-meta">{t('agents.tokenMask', { last4: k.last4 })}</span>{' '}
        {isExpired(k) ? null : <span className="text-meta text-muted">{k.expires_at ? t('agents.setup.expires', { when: fmtRelative(k.expires_at) }) : t('agents.noExpiry')}</span>}
      </p>
      {isExpired(k) ? <Notice tone="warn" role="status" className="mb-0" title={t('agents.setupExpired')} info={t('agents.setupExpiredInfo')} /> : null}
      <div className="grid justify-items-start gap-2 rounded-md border border-rule bg-surface p-3" data-testid="setup-new-token">
        <p className="text-sm">{t('agents.again.why')}</p>
        <Button variant="primary" busy={create.isPending} busyLabel={t('common:busy.creating')} onClick={make}>{t('agents.again.newToken')}</Button>
        {error ? <div className="w-full"><TokenError error={error} onRemoved={() => setError(null)} /></div> : null}
      </div>
      <h3 className="text-sm font-semibold">{t('agents.again.saved')}</h3>
      {picker}
      {panel(TOKEN_PLACEHOLDER)}
      <DialogFooter><DialogClose asChild><Button>{t('common:close')}</Button></DialogClose></DialogFooter>
    </div>
  )
}

/** "Show setup" in the Agents tab: SetupAgain for the token, on the machine's own system when it is opened from a machine's row; a new
 *  token made there is named after that machine. An expired token's command no longer enrols a machine: said first. */
function TokenSetupDialog({ data, token: k, os, host, onClose }: { data: AgentsResponse; token: AgentToken; os?: Platform; host?: string; onClose: () => void }) {
  const { t } = useTranslation('inventory')
  return (
    <Dialog open onOpenChange={(o) => { if (!o) onClose() }}>
      <DialogContent wide title={t('agents.configTitle', { name: k.name })} description={t('agents.configBody')} info={t('agents.configBodyInfo')}>
        <SetupAgain data={data} token={k} tokenName={host || k.name} initial={os} />
      </DialogContent>
    </Dialog>
  )
}

/** At most this many machine names in the remove confirm; the rest are counted. */
const NAMES_SHOWN = 5

/** Remove (revoke) a token, after saying what happens to the machines enrolled with it (agent-intake POST-3: the box deletes the token
 *  and, through its foreign key, every machine record of it, so each agent is refused from its next call; data already received stays).
 *  A replaced record is no machine of the token any more: a token with only those says no machine uses it. */
function RemoveTokenDialog({ token: k, machines, onClose }: { token: AgentToken; machines: AgentNode[]; onClose: () => void }) {
  const { t } = useTranslation('inventory')
  const { revoke } = useAgentActions()
  const live = machines.filter((n) => n.state !== 'replaced')
  const hostsOf = (l: AgentNode[]) => [...new Set(l.map((n) => n.host))]
  const namesOf = (h: string[]) => (h.length > NAMES_SHOWN ? t('agents.remove.namesMore', { names: h.slice(0, NAMES_SHOWN).join(', '), count: h.length - NAMES_SHOWN }) : h.join(', '))
  const hosts = hostsOf(live)
  const old = hostsOf(machines.filter((n) => n.state === 'replaced'))
  const description = hosts.length ? t('agents.remove.used', { count: hosts.length, names: namesOf(hosts) })
    : old.length ? t('agents.remove.oldOnly', { count: old.length, names: namesOf(old) }) : t('agents.remove.unused')
  const remove = () => revoke.mutate(k.id, {
    onSuccess: () => {
      toast.success(machines.length ? t('agents.remove.doneWithMachines', { name: k.name, count: machines.length }) : t('agents.remove.done', { name: k.name }))
      onClose()
    },
  })
  return (
    <Dialog open onOpenChange={(o) => { if (!o) onClose() }}>
      <DialogContent title={t('agents.remove.title', { name: k.name })} description={description}>
        {hosts.length ? (
          <ul className="grid list-disc gap-1 pl-5 text-sm" data-testid="remove-token-effects">
            <li>{t('agents.remove.refused', { count: hosts.length })}</li>
            <li>{t('agents.remove.kept')}</li>
            <li>{t('agents.remove.rows', { count: hosts.length })}</li>
            <li>{t('agents.remove.stillInstalled', { count: hosts.length })}</li>
          </ul>
        ) : null}
        <DialogFooter error={revoke}>
          <DialogClose asChild><Button>{t('common:cancel')}</Button></DialogClose>
          <Button variant="danger" busy={revoke.isPending} busyLabel={t('common:busy.removing')} onClick={remove}>{t('agents.remove.confirm')}</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

/** Under this width of its own (rem) a list draws its rows as the phone does: the columns would squeeze names and buttons. */
const LIST_BELOW = 60

type Open = { setup: (k: AgentToken, os?: Platform, host?: string) => void; remove: (k: AgentToken) => void }

/** The tokens no machine has enrolled with yet: what is still to be run somewhere. A token moves to the machines list below once a
 *  machine enrols with it. */
function WaitingTokens({ tokens, all, open, onCreate }: { tokens: AgentToken[]; all: number; open: Open; onCreate: () => void }) {
  const { t } = useTranslation('inventory')
  const { sampleToken, removeUnused } = useAgentActions()
  const sample = (k: AgentToken) => sampleToken.mutate(k.id, { onSuccess: (r) => toast.success(t('agents.sampled', { devices: r.devices, software: r.software })), onError: (e) => toast.error(errorText(e)) })
  const actions = (k: AgentToken) => (
    <div className="flex justify-end gap-2 whitespace-nowrap">
      {/* an expired token enrols nothing: no command to show */}
      {isExpired(k) ? null : <Button size="sm" onClick={() => open.setup(k)} aria-label={t('agents.showConfig', { name: k.name })}>{t('agents.config')}</Button>}
      {MOCK_BUILD && !isExpired(k) ? <Button size="sm" disabled={sampleToken.isPending} busy={sampleToken.isPending && sampleToken.variables === k.id} busyLabel={t('common:busy.sending')} title={t('agents.sampleHint')} aria-label={t('agents.sampleFor', { name: k.name })}
        onClick={() => sample(k)}>{t('agents.sample')}</Button> : null}
      <Button size="sm" onClick={() => open.remove(k)} aria-label={t('agents.remove.label', { name: k.name })}>{t('agents.remove.button')}</Button>
    </div>
  )
  const columns: ColumnDef<AgentToken>[] = [
    { id: 'name', header: t('agents.col.name'), accessorFn: (k) => k.name, cell: ({ row }) => <span className="font-medium">{row.original.name}</span> },
    { id: 'token', header: t('agents.col.token'), enableSorting: false, accessorFn: (k) => k.last4, cell: ({ row }) => <span className="whitespace-nowrap font-mono">{t('agents.tokenMask', { last4: row.original.last4 })}</span> },
    { id: 'madeBy', header: t('agents.col.madeBy'), accessorFn: (k) => k.created_by ?? '', cell: ({ row }) => row.original.created_by ?? <span className="text-muted">{t('agents.unknownMaker')}</span> },
    { id: 'madeAt', header: t('agents.col.madeAt'), accessorFn: (k) => Date.parse(k.created_at), cell: ({ row }) => <Made at={row.original.created_at} /> },
    { id: 'expires', header: t('agents.col.expires'), accessorFn: (k) => k.expires_at ?? '9999', cell: ({ row }) => <Expiry token={row.original} /> },
    { id: 'actions', header: () => <span className="sr-only">{t('agents.col.actions')}</span>, enableSorting: false, cell: ({ row }) => actions(row.original) },
  ]
  // Remove unused tokens takes the ones made over an hour ago (the box keeps the newer ones: their command may still be on screen)
  const now = useNow(60_000)
  const stale = tokens.some((k) => now - Date.parse(k.created_at) > 3_600_000)
  return (
    <div className="grid gap-2">
      <div className="flex items-center gap-1">
        <h2 className="text-sm font-semibold">{t('agents.waiting.title')}</h2>
        <InfoTip topic={t('agents.waiting.title')}><p>{t('agents.waiting.info')}</p><p>{t('agents.page.tokenBody')}</p></InfoTip>
      </div>
      <DataTable urlKey="agent-tokens" caption={t('agents.waiting.caption')} data={tokens} columns={columns} listBelow={LIST_BELOW}
        actions={<>
          {/* empty-guard: a toast after the action, not a link or button that leads anywhere */}
          {stale ? <Button busy={removeUnused.isPending} busyLabel={t('common:busy.removing')} title={t('agents.removeUnused.hint')}
            onClick={() => removeUnused.mutate(undefined, { onSuccess: (r) => toast.success(t('agents.removeUnused.done', { count: r.removed })), onError: (e) => toast.error(errorText(e)) })}>{t('agents.removeUnused.button')}</Button> : null}
          <Button variant="primary" onClick={onCreate}><Plus />{t('agents.create')}</Button>
        </>}
        empty={all ? t('agents.waiting.none') : <EmptyState title={t('agents.empty')}>{t('agents.emptyBody')}</EmptyState>}
        mobileRow={(k) => (
          <ListRow title={k.name} sub={t('agents.tokenMask', { last4: k.last4 })} badges={isExpired(k) ? <Chip tone="danger">{t('agents.expired')}</Chip> : null}
            meta={[<span key="m">{t('agents.waiting.made', { by: k.created_by ?? t('agents.unknownMaker'), when: fmtRelative(k.created_at) })}</span>,
              isExpired(k) ? null : <span key="e">{k.expires_at ? t('agents.setup.expires', { when: fmtRelative(k.expires_at) }) : t('agents.noExpiry')}</span>]}
            actions={actions(k)} />
        )} />
    </div>
  )
}

/** The record a replaced one gave way to: the newest record of the same machine name (any case) that is not replaced itself and
 *  enrolled after it. The box decides "replaced" by what it saw of the two (one source address) but does not name the newer record in
 *  the list, so the name it enrolled under, the same on a reinstall, links them here; undefined when none matches (then the old record
 *  stays in the list, as before). */
function replacerOf(old: AgentNode, nodes: AgentNode[]): AgentNode | undefined {
  const host = old.host.toLowerCase()
  const after = Date.parse(old.enrolled_at)
  return nodes.filter((n) => n.id !== old.id && n.state !== 'replaced' && n.host.toLowerCase() === host && Date.parse(n.enrolled_at) > after)
    .reduce<AgentNode | undefined>((a, n) => (!a || Date.parse(n.enrolled_at) > Date.parse(a.enrolled_at) ? n : a), undefined)
}

/** Every enrolled agent with its state from its own check-ins, and the token it enrolled with: Show setup gives that token's install
 *  command again, Remove removes the token (every machine of it stops). A quiet or never-reporting one says what to run on the machine;
 *  a record left behind (replaced, or a silent machine of a token others still use) is removed alone. One row per machine: a reinstall's
 *  old record leaves the list once the new install has reported, for a muted line under "Show replaced (n)"; until then both rows show
 *  and the old one says it is being replaced. */
function MachinesTable({ nodes: all, tokens, box, open }: { nodes: AgentNode[]; tokens: Map<string, AgentToken>; box: string; open: Open }) {
  const { t } = useTranslation('inventory')
  const { removeNode } = useAgentActions()
  const [showOld, setShowOld] = useState(false)
  const newer = new Map(all.filter((n) => n.state === 'replaced').map((n) => [n.id, replacerOf(n, all)]))
  const settled = (n: AgentNode) => !!newer.get(n.id)?.last_result_at
  const nodes = all.filter((n) => !settled(n))
  const old = all.filter(settled)
  const hp = boxHostPort(box)
  // another machine (not an old, replaced record) uses the token: removing the token would stop it too
  const shared = (n: AgentNode) => all.some((o) => o.id !== n.id && o.token_id === n.token_id && o.state !== 'replaced')
  // The box enrols no machine with an expired token, a known one included (agent-intake Enroll): a removed record does not come back
  const lapsed = (n: AgentNode) => { const k = tokens.get(n.token_id); return !k || isExpired(k) }
  const removeRecord = (n: AgentNode) => (
    <Button size="sm" aria-label={t('agents.machines.removeLabel', { host: n.host })} busy={removeNode.isPending && removeNode.variables === n.id} busyLabel={t('common:busy.removing')}
      onClick={() => removeNode.mutate(n.id, { onSuccess: () => toast.success(t(lapsed(n) ? 'agents.machines.removedExpired' : 'agents.machines.removed', { host: n.host })), onError: (e) => toast.error(errorText(e)) })}>{t('agents.machines.removeRecord')}</Button>
  )
  // an outdated reporter reports on its hourly run and cannot be asked: the install command, run on the machine again, updates it
  const stale = (n: AgentNode) => n.outdated && n.state !== 'replaced'
  const update = (n: AgentNode) => (stale(n) ? <span className="text-caption text-warn">{t('agents.machines.outdatedNote')}</span> : null)
  /** What the state asks of the person: the steps for a quiet agent, a short note otherwise; "Remove record" where the record alone should
   *  go; an outdated reporter's update first. */
  const todo = (n: AgentNode) => {
    if (n.state === 'reporting') return update(n)
    if (n.state === 'replaced') {
      const by = newer.get(n.id)
      return <span className="grid justify-items-start gap-1"><span className="text-caption text-muted">{by ? t('agents.machines.replacingNote', { when: fmtRelative(by.enrolled_at) }) : t('agents.machines.replacedNote')}</span>{removeRecord(n)}</span>
    }
    if (n.state === 'never_reported') return <span className="grid justify-items-start gap-1">{update(n)}<span className="text-caption text-muted">{t('agents.machines.neverNote')}</span></span>
    const cmd = commandsFor(n.os, n.program)
    return (
      <span className="grid justify-items-start gap-0.5 text-caption">
        {update(n)}
        <span className="text-muted">{t(n.program === 'reporter' ? 'agents.quiet.reporter.stopped' : 'agents.quiet.stopped')}</span>
        <code className="break-all font-mono">{cmd.check}</code><code className="break-all font-mono">{cmd.restart}</code>
        {hp ? <><span className="text-muted">{t('agents.quiet.running')}</span><code className="break-all font-mono">{cmd.reach(hp.host, hp.port)}</code></> : null}
        {/* a silent machine of a token other machines still use: its record goes alone (Remove would stop them all) */}
        {shared(n) ? <span className="mt-1 grid justify-items-start gap-1"><span className="text-muted">{t(lapsed(n) ? 'agents.machines.goneNoteExpired' : 'agents.machines.goneNote')}</span>{removeRecord(n)}</span> : null}
      </span>
    )
  }
  /** The token's actions; none on a replaced record (a newer enrolment of the machine took over). */
  const actions = (n: AgentNode) => {
    const k = tokens.get(n.token_id)
    if (!k || n.state === 'replaced') return null
    return (
      <div className="flex justify-end gap-2 whitespace-nowrap">
        <Button size="sm" onClick={() => open.setup(k, n.os, n.host)} aria-label={t('agents.machines.showSetup', { host: n.host })}>{t('agents.config')}</Button>
        <Button size="sm" onClick={() => open.remove(k)} aria-label={t('agents.machines.removeToken', { host: n.host })}>{t('agents.remove.button')}</Button>
      </div>
    )
  }
  const tokenOf = (n: AgentNode) => {
    const k = tokens.get(n.token_id)
    return k ? <span className="grid"><span>{k.name}</span><span className="whitespace-nowrap font-mono text-caption text-muted">{t('agents.tokenMask', { last4: k.last4 })}</span></span> : null
  }
  const state = (n: AgentNode) => <Chip tone={n.state === 'reporting' ? 'ok' : n.state === 'replaced' ? 'off' : 'warn'}>{t(`agents.state.${n.state}`)}</Chip>
  const badges = (n: AgentNode) => <span className="flex flex-wrap gap-1">{state(n)}{stale(n) ? <Chip tone="warn">{t('common:agentProgram.updateNeeded')}</Chip> : null}</span>
  const columns: ColumnDef<AgentNode>[] = [
    { id: 'host', header: t('agents.machines.col.host'), accessorFn: (n) => n.host, cell: ({ row }) => <span className="font-medium">{row.original.host}</span> },
    // the system, and what reports on it: osquery, or the Vedette reporter where osquery does not run
    { id: 'system', header: t('agents.machines.col.system'), accessorFn: (n) => `${n.os} ${n.program}`, cell: ({ row }) => (
      <span className="grid"><span>{t(`agents.machines.system.${row.original.os}`)}</span><span className="text-caption text-muted">{programLabel(row.original.program)}</span></span>
    ) },
    { id: 'state', header: t('agents.machines.col.state'), accessorFn: (n) => n.state, cell: ({ row }) => (
      <span className="grid gap-0.5">
        {badges(row.original)}
        {row.original.state === 'quiet' && row.original.quiet_since ? <span className="text-caption text-muted">{t('agents.machines.quietSince', { when: fmtDateTime(row.original.quiet_since) })}</span> : null}
      </span>
    ) },
    { id: 'heard', header: t('agents.machines.col.heard'), accessorFn: (n) => Date.parse(n.last_seen), cell: ({ row }) => <Made at={row.original.last_seen} /> },
    { id: 'token', header: t('agents.machines.col.token'), accessorFn: (n) => tokens.get(n.token_id)?.name ?? '', cell: ({ row }) => tokenOf(row.original) },
    // what the state asks (notes, steps) over the token's buttons, all at the column's end under its heading
    { id: 'todo', header: () => <span className="block text-right">{t('agents.machines.col.todo')}</span>, enableSorting: false, cell: ({ row }) => (
      <div className="grid justify-items-end gap-1.5">
        {todo(row.original) ? <div className="max-w-80">{todo(row.original)}</div> : null}
        {actions(row.original)}
      </div>
    ) },
  ]
  return (
    <div className="grid gap-1.5">
      <h2 className="text-sm font-semibold">{t('agents.machines.title')}</h2>
      <p className="max-w-3xl text-meta text-muted">{t('agents.machines.body')}</p>
      <DataTable urlKey="agents-machines" caption={t('agents.machines.caption')} data={nodes} columns={columns} empty={t('agents.machines.none')} listBelow={LIST_BELOW}
        mobileRow={(n) => {
          const k = tokens.get(n.token_id)
          return (
            <ListRow title={n.host} sub={`${t(`agents.machines.system.${n.os}`)} · ${programLabel(n.program)}`} badges={badges(n)}
              meta={[<span key="h">{n.state === 'quiet' && n.quiet_since ? t('agents.machines.quietSince', { when: fmtDateTime(n.quiet_since) }) : t('agents.machines.heard', { when: fmtRelative(n.last_seen) })}</span>,
                k ? <span key="k">{t('agents.machines.tokenLine', { name: k.name, last4: k.last4 })}</span> : null]}
              actions={actions(n)}>{todo(n)}</ListRow>
          )
        }} />
      {old.length ? (
        <div className="grid justify-items-start gap-1.5">
          <Button size="sm" variant="ghost" aria-expanded={showOld} aria-controls="agents-replaced" onClick={() => setShowOld((v) => !v)}>
            {t(showOld ? 'agents.machines.hideReplaced' : 'agents.machines.showReplaced', { count: old.length })}
          </Button>
          {showOld ? (
            <ul id="agents-replaced" aria-label={t('agents.machines.replacedCaption')} className="grid w-full gap-3 sm:gap-1.5">
              {old.map((n) => {
                const k = tokens.get(n.token_id)
                return (
                  <li key={n.id} className="flex flex-wrap items-center gap-x-3 gap-y-1 text-meta text-muted">
                    <span className="min-w-0 [overflow-wrap:anywhere]">
                      <span className="font-medium">{n.host}</span> · {t(`agents.machines.system.${n.os}`)} · {t('agents.machines.replacedOn', { date: fmtDate(newer.get(n.id)!.enrolled_at) })}
                      {k ? <> · {t('agents.machines.tokenLine', { name: k.name, last4: k.last4 })}</> : null}
                    </span>
                    {removeRecord(n)}
                  </li>
                )
              })}
            </ul>
          ) : null}
        </div>
      ) : null}
    </div>
  )
}

/** S-INV-4: osquery (a token + a one-line install command for Linux and Windows Server) and Wazuh (Vedette pulls over the API). Needs the
 *  agent-intake module. On top, the tokens no machine has used yet; below, the machines, each with the token it enrolled with. */
export function AgentsSection() {
  const { t } = useTranslation('inventory')
  const on = useModuleEnabled('agent-intake') === true
  const q = useAgents(on)
  return (
    <Section id="agents" label={t('agents.title')} description={t('agents.description')} info={<><p>{t('agents.descriptionInfo')}</p><p>{t('agents.osquery.introInfo')}</p></>} stories={['S-INV-4']}>
      <RequireModule module="agent-intake" fallback={<ModuleOff module="agent-intake">{t('agents.off')}</ModuleOff>}>
        <QueryState query={q}>{(d) => <AgentsBody d={d} />}</QueryState>
      </RequireModule>
    </Section>
  )
}

function AgentsBody({ d }: { d: AgentsResponse }) {
  const { t } = useTranslation('inventory')
  const [creating, setCreating] = useState(false)
  const [showing, setShowing] = useState<{ id: string; os?: Platform; host?: string } | null>(null)
  const [removing, setRemoving] = useState<string | null>(null)
  const tokens = new Map(d.tokens.map((k) => [k.id, k]))
  // a token is in use when a machine is enrolled with it now (the box's own link, node → token): an old record a newer enrolment
  // replaced is no machine of it, so a token with only those waits on top, where it can be seen and removed
  const used = new Set(d.nodes.filter((n) => n.state !== 'replaced').map((n) => n.token_id))
  const waiting = d.tokens.filter((k) => !used.has(k.id))
  const open: Open = { setup: (k, os, host) => setShowing({ id: k.id, os, host }), remove: (k) => setRemoving(k.id) }
  const shown = showing ? tokens.get(showing.id) : undefined
  const gone = removing ? tokens.get(removing) : undefined
  return (
    <div className="grid min-w-0 gap-6 [&>*]:min-w-0">
      <WaitingTokens tokens={waiting} all={d.tokens.length} open={open} onCreate={() => setCreating(true)} />
      {d.nodes.length ? <MachinesTable nodes={d.nodes} tokens={tokens} box={d.server_url} open={open} /> : null}
      {/* The packages are one folded line at the bottom: the install command downloads the right one by itself. */}
      {d.install.packages.length ? (
        <details className="rounded-md border border-rule p-3">
          <summary className="cursor-pointer text-sm font-medium">{t('agents.page.downloadTitle', { version: d.install.osquery_version })}</summary>
          <div className="mt-2 grid gap-2">
            <div className="flex items-center gap-1"><p className="max-w-3xl text-meta text-muted">{t('agents.page.downloadBody', { version: d.install.osquery_version })}</p><InfoTip topic={t('agents.page.downloadTitle', { version: d.install.osquery_version })}><p>{t('agents.page.downloadBodyInfo')}</p><p>{t('agents.page.checkHint')}</p></InfoTip></div>
            <PackageTable packages={d.install.packages} />
          </div>
        </details>
      ) : <Notice tone="warn" role="status" className="mb-0 max-w-3xl" title={t('agents.page.none')} info={t('agents.page.noneInfo')} />}
      <CreateDialog open={creating} onOpenChange={setCreating} data={d} />
      {shown ? <TokenSetupDialog key={shown.id} data={d} token={shown} os={showing?.os} host={showing?.host} onClose={() => setShowing(null)} /> : null}
      {gone ? <RemoveTokenDialog key={gone.id} token={gone} machines={d.nodes.filter((n) => n.token_id === gone.id)} onClose={() => setRemoving(null)} /> : null}
    </div>
  )
}
