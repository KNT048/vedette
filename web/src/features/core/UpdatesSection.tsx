import { memo, useEffect, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { toast } from 'sonner'
import { Download, RefreshCw, Upload } from 'lucide-react'
import { Link } from 'react-router'
import { useKeepListParams } from '@/components/common/listParams'
import { PageTabs } from '@/components/common/PageFrame'
import { Notice, PageHeader, Section } from '@/components/common/PageHeader'
import { DataTable, type ColumnDef } from '@/components/common/DataTable'
import { StateDot } from '@/components/common/StateDot'
import { InfoTip } from '@/components/common/InfoTip'
import { Card } from '@/components/common/Card'
import { QueryState } from '@/components/common/States'
import { BusyNote } from '@/components/common/BusyNote'
import { DownloadButton } from '@/components/common/DownloadButton'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import { Dialog, DialogContent, DialogFooter } from '@/components/ui/dialog'
import { Segmented } from '@/components/ui/segmented'
import { ApiError } from '@/lib/api'
import { fmtDate, fmtDateTime, fmtRelative, isNever } from '@/lib/format'
import { useOsState, useUpdateMutations, useUpdates } from './api'
import { OsBlock } from './OsUpdates'
import { ContainerUpdates, InstallPending } from './ContainerOnly'
import { UpdateNotices } from './UpdateSignals'
import { useInstallKind } from '@/lib/modules'
import { BUNDLE_IN_UI } from '@/lib/bundle'
import { Band, ReadOnlyNote, useGate } from './parts'
import { RestartSlow } from './RestartSlow'
import { useRestartWait } from './useRestartWait'
import { MAX_UPLOAD, compareVersion, releaseUrl, sha256Hex, toBase64 } from './util'
import { cn } from '@/lib/utils'
import type { ManagedPackage, UpdateAvailable, UpdateComponent, UpdateHistory, UpdateRun, UpdatesState } from './types'
import { errorText } from '@/lib/errorText'

/**
 * The software install or rollback: its steps while it runs, its end in words, and one toast (with Reload: the page now runs the old code) when a run this page saw running ends.
 * `after`: the run on screen when this page last pressed Apply on the software; a different run is one Apply started, announced even when it ended at once (host_too_old).
 */
function RunPanel({ run, name, reconnecting, after }: { run: UpdateRun; name: string; reconnecting: boolean; after?: string | null }) {
  const { t } = useTranslation('core')
  const seen = useRef<string | null>(null)
  // The run this page watched while it ran: only its end is announced and offers Reload (an old end is not news).
  const [watched, setWatched] = useState<string | null>(null)
  const started = after !== undefined && run.id !== after
  if ((run.status === 'running' || started) && watched !== run.id) setWatched(run.id)
  const sawEnd = watched === run.id && run.status !== 'running'
  useEffect(() => {
    if (run.status === 'running') { seen.current = `${run.id}:running`; return }
    if (seen.current === `${run.id}:end`) return
    if (seen.current === `${run.id}:running` || started) {
      const reload = { action: { label: t('updates.run.reload'), onClick: () => window.location.reload() } }
      if (run.status === 'done') toast.success(t(run.action === 'update' ? 'updates.appliedSoftware' : 'updates.rolledBack', { name }), reload)
      else if (run.status === 'reverted') toast.error(run.error ?? t(`updates.run.revertedToast.${run.action}`, { from: run.from ?? '' }))
      else toast.error(run.error ?? t(`updates.run.failedToast.${run.action}`))
    }
    seen.current = `${run.id}:end`
  }, [run.id, run.status, run.action, run.error, run.from, name, t, started])
  const at = run.step ? run.steps.indexOf(run.step) : -1
  const tone = run.status === 'running' ? 'accent' : run.status === 'done' ? 'ok' : 'danger'
  const why = run.status === 'failed' || run.status === 'reverted' ? (run.error ?? t(`updates.run.${run.status}Toast.${run.action}`, { from: run.from ?? '' })) : null
  return (
    <Card className="mb-6 grid gap-3">
      <div className="flex flex-wrap items-center gap-2">
        <h3 className="text-sm font-semibold">{t(`updates.run.title.${run.action}.${run.status}`, { name, version: run.to, from: run.from ?? '' })}</h3>
        <StateDot tone={tone}>{t(`updates.run.status.${run.status}`)}</StateDot>
        <span className="text-meta text-muted">{run.status !== 'running' && run.finished_at ? t('updates.run.finishedAt', { time: fmtDateTime(run.finished_at) }) : t('updates.run.startedAt', { time: fmtDateTime(run.started_at) })}, {run.user === 'system' ? t('updates.hist.system') : run.user}</span>
      </div>
      {run.status === 'running' ? (
        <div className="grid gap-3" aria-live="polite">
          <ol className="grid gap-1 text-sm">
            {run.steps.map((st, i) => (
              <li key={st} className={i === at ? 'font-medium' : 'text-muted'} aria-current={i === at ? 'step' : undefined}>
                {t('updates.run.stepOf', { n: i + 1, total: run.steps.length })} {t(`updates.run.step.${run.action}.${st}`)}{i < at ? ` ${t('updates.run.stepDone')}` : ''}
              </li>
            ))}
          </ol>
          {run.step === 'restart' ? <p className="text-meta text-muted">{t('updates.run.restartNote')}</p> : null}
          {run.step === 'host' ? <p className="text-meta text-muted">{t('updates.run.hostNote')}</p> : null}
        </div>
      ) : null}
      {reconnecting ? <p role="status" className="text-meta text-muted">{t('updates.run.reconnecting')}</p> : null}
      {run.status === 'done' && sawEnd ? <div><Button size="sm" onClick={() => window.location.reload()}>{t('updates.run.reload')}</Button> <span className="text-meta text-muted">{t('updates.run.reloadWhy')}</span></div> : null}
      {why ? <p role={sawEnd ? 'alert' : undefined} className="text-sm text-danger">{why}</p> : null}
    </Card>
  )
}

const norm = (x: string) => x.replace(/\s+/g, ' ').trim().replace(/[.\s]+$/, '').toLowerCase()
/** "120 MB", "1.4 GB" (decimal, as every size on the screens). */
const fmtSize = (kb: number) => (kb * 1024 >= 1e9 ? `${((kb * 1024) / 1e9).toFixed(1)} GB` : `${Math.max(1, Math.round((kb * 1024) / 1e6))} MB`)
/** A release's notes, the whole signed line (at most 2048 bytes): two lines, then "Show all" opens the rest. `open`: shown whole
 *  from the start, with a link to the release page and its longer text (the update dialog). */
function ReleaseNote({ a, className, open = false }: { a: UpdateAvailable; className?: string; open?: boolean }) {
  const { t } = useTranslation('core')
  const [whole, setWhole] = useState(open)
  const text = a.note
  const long = text.length > 140
  if (!text) return null
  return (
    <span className={cn('grid justify-items-start gap-0.5', className)}>
      <span className={cn('[overflow-wrap:anywhere]', whole || !long ? 'whitespace-pre-line' : 'line-clamp-2')}>{text}</span>
      <span className="flex flex-wrap gap-x-3">
        {open ? <a className="link" href={releaseUrl(a.version)} target="_blank" rel="noreferrer">{t('updates.notes.page', { version: a.version })}</a> : null}
        {long && !open ? <button type="button" className="link" aria-expanded={whole} onClick={() => setWhole((v) => !v)}>{t(whole ? 'updates.notes.less' : 'updates.notes.all')}</button> : null}
      </span>
    </span>
  )
}

/** memo: the page title also reads the OS query; without it every OS refresh re-renders this body and the table cells remount under the user's click. */
/** The release information names a package in lower case; the table shows the name people know. */
const PKG_LABELS: Record<string, string> = { openvas: 'OpenVAS (Greenbone Community Edition)', zap: 'ZAP', opencanary: 'OpenCanary', 'nuclei-templates-pack': 'nuclei templates' }
const pkgLabel = (name: string) => PKG_LABELS[name] ?? name

type Part = 'vedette' | 'managed' | 'settings'
const Body = memo(function Body({ s, part, setAfter }: { s: UpdatesState; part: Part; setAfter: (id: string | null | undefined) => void }) {
  const { t } = useTranslation('core')
  const admin = useGate('admin')
  const operator = useGate('operator')
  const keep = useKeepListParams() // the Updates and History lists keep their pages when the link changes tab
  const m = useUpdateMutations()
  const [rollback, setRollback] = useState<UpdateComponent | null>(null)
  const [dataLossOk, setDataLossOk] = useState(false)
  // The software update restarts every part of Vedette: it asks first, with the version, what restarts and about how long
  const [asking, setAsking] = useState<UpdateAvailable | null>(null)
  const askApply = (a: UpdateAvailable) => (a.component === 'software' ? setAsking(a) : void apply(a.component))
  const running = s.run?.status === 'running' // only the software waits for its run; data and packs still update
  const askRollback = (c: UpdateComponent) => { setDataLossOk(false); setRollback(c) }
  const file = useRef<HTMLInputElement>(null)
  const comp = (id: string) => t(`updates.comp.${id}`, { defaultValue: id })
  const availableOf = (id: string): UpdateAvailable | undefined => s.available.find((a) => a.component === id)
  // The system helper has no Apply of its own: the software release brings it, and the software run updates it first.
  const hostNext = availableOf('software')?.host_version
  const includesHost = (a: UpdateAvailable) => (a.host_version ? <span className="max-w-xs text-caption text-muted">{t('updates.host.includes', { version: a.host_version })}</span> : null)

  async function check() {
    const before = s.run?.id ?? null
    try {
      const r = await m.check.mutateAsync()
      // On an automatic box the check itself starts the install of what it found (inside the maintenance window): its run is
      // followed like one Update started, and the toast says it is installing, not "press Update".
      const started = r.run?.status === 'running' && r.run.id !== before ? r.run : null
      if (started) setAfter(before)
      const found = r.available.find((a) => a.component === 'software')?.version
      toast.success(started ? t('updates.checkedInstalling', { version: started.to })
        : r.applied ? t('updates.checkedApplied', { count: r.applied })
        : found && r.mode === 'auto' && r.auto_wait ? t('updates.checkedWaitsRestart', { version: r.auto_wait.version, time: fmtDateTime(r.auto_wait.reboot_at) })
        : found && r.mode === 'auto' ? t('updates.checkedNewAuto', { version: found })
        : r.available.length ? t('updates.checkedNew', { count: r.available.length })
        : t('updates.checkedNone', { version: r.components.find((c) => c.id === 'software')?.version ?? '' }))
    } catch (e) { toast.error(errorText(e)) }
  }
  // A data or pack update runs from its row: a refusal toasts. The software update is confirmed in a dialog, which shows a refusal
  // and stays open; it closes once the run has started (the run then reports on the page, RunPanel).
  async function apply(id: string) {
    try {
      await m.apply.mutateAsync(id)
      toast.success(t('updates.applied', { name: comp(id) }))
    } catch (e) { toast.error(errorText(e)) }
  }
  function applySoftware(a: UpdateAvailable) {
    setAfter(s.run?.id ?? null)
    m.apply.mutate(a.component, { onSuccess: () => setAsking(null) })
    // not reset: the new run reaches the page after this returns (react-query notifies later); a refused Apply leaves the same run on screen
  }
  async function doRollback(c: UpdateComponent) {
    try {
      await m.rollback.mutateAsync(c.rollback_restores_data ? { component: c.id, confirm_data_loss: true } : { component: c.id })
      if (c.id !== 'software') toast.success(t('updates.rolledBack', { name: comp(c.id) }))
      setRollback(null)
    } catch (e) { // the dialog shows the refusal and stays open
      if (e instanceof ApiError && e.code === 'confirm_required') { // the release changed since the dialog opened: ask again with the warning
        const fresh = (await m.refresh()).components.find((x) => x.id === c.id)
        if (fresh) askRollback(fresh)
      }
    }
  }
  async function importBundle(f: File | undefined) {
    if (!f) return
    if (f.size > MAX_UPLOAD) { toast.error(t('updates.bundle.tooLarge')); return }
    try {
      const buf = await f.arrayBuffer()
      const r = await m.importBundle.mutateAsync({ name: f.name, size: f.size, sha256: await sha256Hex(buf), content: toBase64(new TextDecoder().decode(buf)) })
      toast.success(t('updates.bundle.done', { count: r.applied }))
    } catch (e) { toast.error(errorText(e)) }
    if (file.current) file.current.value = ''
  }

  // A build made from source (0.0.0-dev, no release signature) is not a failure: neutral label, not the red "Unsigned".
  const sigChip = (c: UpdateComponent) => (c.signature === 'valid' ? <StateDot tone="ok">{t('updates.sig.valid')}</StateDot>
    : c.signature === 'unsigned' && c.version.endsWith('-dev') ? <StateDot tone="off">{t('updates.sig.dev')}</StateDot>
    : <StateDot tone="danger">{t(`updates.sig.${c.signature}`)}</StateDot>)

  // The notes of the release in use, on its release page (a build made from source has none).
  const notesLink = (c: UpdateComponent) => (c.id === 'software' && !c.version.endsWith('-dev')
    ? <a className="text-caption link" href={releaseUrl(c.version)} target="_blank" rel="noreferrer">{t('updates.notes.running', { version: c.version })}</a> : null)

  // The helper row: one short line, the rollback detail behind ⓘ (#824).
  const hostHow = <div className="flex items-center gap-1"><span className="text-caption text-muted">{t('updates.host.how')}</span><InfoTip topic={comp('host')}>{t('updates.host.howInfo')}</InfoTip></div>

  const columns: ColumnDef<UpdateComponent>[] = [
    { id: 'name', header: t('updates.col.component'), accessorFn: (c) => comp(c.id), cell: ({ row }) => <div className="grid"><span className="font-medium">{comp(row.original.id)}</span>{row.original.id === 'host' ? hostHow : <span className="text-caption text-muted">{t(`updates.kind.${row.original.kind}`)}</span>}</div> },
    { id: 'version', header: t('updates.col.version'), accessorFn: (c) => c.version, cell: ({ row }) => <div className="grid"><span className="font-mono text-meta">{row.original.version}</span><span className="text-caption text-muted">{fmtDateTime(row.original.installed_at)}</span>{notesLink(row.original)}</div> },
    { id: 'sig', header: t('updates.col.signature'), accessorFn: (c) => c.signature, cell: ({ row }) => sigChip(row.original) },
    { id: 'available', header: t('updates.col.available'), enableSorting: false, accessorFn: (c) => availableOf(c.id)?.version ?? '', cell: ({ row }) => {
      if (row.original.id === 'host') return hostNext ? <span className="font-mono text-meta">{hostNext}</span> : <span className="text-muted">{t('updates.latest')}</span>
      const a = availableOf(row.original.id)
      if (!a) return <span className="text-muted">{t('updates.latest')}</span>
      return (
        <div className="flex flex-wrap items-center gap-2">
          <div className="grid"><span className="font-mono text-meta">{a.version}</span><ReleaseNote a={a} className="max-w-xs text-caption text-muted" />{includesHost(a)}</div>
          <Button size="sm" variant="primary" disabled={admin.disabled || m.apply.isPending || (running && a.component === 'software')} busy={m.apply.isPending && m.apply.variables === a.component} busyLabel={t('common:busy.updating')} title={admin.title} onClick={() => askApply(a)}>{t('updates.apply')} <span className="sr-only">{comp(a.component)}</span></Button>
        </div>
      )
    } },
    { id: 'rollback', header: t('updates.col.rollback'), enableSorting: false, accessorFn: () => '', cell: ({ row }) => (row.original.id === 'host' ? <span className="text-muted">–</span> : row.original.previous
      ? <Button size="sm" disabled={admin.disabled || (running && row.original.id === 'software')} title={admin.title} onClick={() => askRollback(row.original)}>{t('updates.rollbackTo', { version: row.original.previous })} <span className="sr-only">{comp(row.original.id)}</span></Button>
      : <span className="text-muted">{t('updates.noPrevious')}</span>) },
  ]
  const hist: ColumnDef<UpdateHistory>[] = [
    { id: 'ts', header: t('updates.hist.time'), accessorFn: (h) => h.ts, cell: ({ row }) => <span className="whitespace-nowrap">{fmtDateTime(row.original.ts)}</span> },
    { id: 'c', header: t('updates.col.component'), accessorFn: (h) => comp(h.component) },
    { id: 'act', header: t('updates.hist.action'), accessorFn: (h) => h.action, cell: ({ row }) => t(`updates.act.${row.original.action}`) },
    { id: 'ver', header: t('updates.hist.change'), accessorFn: (h) => h.to, cell: ({ row }) => <span className="font-mono text-meta">{row.original.from ?? '–'} {'>'} {row.original.to}</span> },
    { id: 'u', header: t('updates.hist.by'), accessorFn: (h) => h.user, cell: ({ row }) => (row.original.user === 'system' ? t('updates.hist.system') : row.original.user) },
  ]
  const managedCols: ColumnDef<ManagedPackage>[] = [
    { id: 'name', header: t('updates.managed.col.package'), accessorFn: (p) => p.name, cell: ({ row }) => <span className="font-medium">{pkgLabel(row.original.name)}</span> },
    { id: 'version', header: t('updates.managed.col.version'), accessorFn: (p) => p.version, cell: ({ row }) => <span className="font-mono text-meta">{row.original.version}</span> },
    { id: 'status', header: t('updates.managed.col.status'), accessorFn: (p) => p.status, cell: ({ row }) => (row.original.status === 'ok' ? <StateDot tone="ok">{t('updates.managed.pinned')}</StateDot> : <StateDot tone="warn">{t('updates.managed.pending')}</StateDot>) },
    { id: 'how', header: t('updates.managed.col.how'), enableSorting: false, accessorFn: () => '', cell: ({ row }) => <span className="text-meta text-muted">{t(row.original.id === 'openvas' ? 'updates.managed.howOpenvas' : 'updates.managed.how')}</span> },
  ]
  // Why the list is empty: say it, so "None listed." does not read as "Vedette manages nothing".
  const swVersion = s.components.find((c) => c.id === 'software')?.version ?? ''
  const emptyKey = s.last_check_error ? 'updates.managed.noneError' : swVersion.includes('-') ? 'updates.managed.noneBuild' : 'updates.managed.none'
  const affected = s.advisories.filter((a) => a.status === 'affected')
  // "Update the software" only when the box offers a software update that reaches the fixed release; otherwise the advisory below says how.
  const softwareNext = availableOf('software')?.version
  const updateFixes = !!softwareNext && !!affected[0]?.fixed_in && compareVersion(softwareNext, affected[0].fixed_in) >= 0

  const vedette = (
 <section id="vedette" aria-labelledby="vedette-band">
        {/* The tab already says "Vedette" and the table's row names the software: the part opens with its one line, no heading. */}
        <div className="mb-4 flex items-center gap-1 text-meta text-muted"><p id="vedette-band">{t('updates.vedette.desc')}</p><InfoTip topic={t('updates.vedette.title')}>{t('updates.vedette.info')}</InfoTip></div>
      <UpdateNotices s={s} />
      {affected.length ? (
        <Notice tone="danger" role="alert" className="mb-6" title={t('updates.advisoryBanner', { count: affected.length })}>{t(updateFixes ? 'updates.advisoryFix' : 'updates.advisoryFixManual', { id: affected[0]?.id, version: affected[0]?.fixed_in })}</Notice>
      ) : null}
      <Section title={t('updates.checkTitle')} actions={<Button onClick={() => void check()} disabled={operator.disabled} busy={m.check.isPending} busyLabel={t('common:busy.checking')} title={operator.title}><RefreshCw />{t(s.mode === 'auto' ? 'updates.checkAuto' : 'updates.check')}</Button>}>
        <BusyNote busy={m.check.isPending} className="mb-3">{t('updates.checkWaiting')}</BusyNote>
        {/* One status line: a failed check says why, then the last good one if any; never "Never checked." above a failure. */}
        <p className={`mt-3 text-meta ${s.last_check_error && s.last_check_error.code !== 'update_not_published' ? 'text-warn' : 'text-muted'}`}>
          {s.last_check_error ? t('updates.checkFailed', { time: fmtRelative(s.last_check_error.at), reason: s.last_check_error.message }) : isNever(s.last_check) ? t('updates.neverChecked') : t('updates.lastCheck', { time: fmtRelative(s.last_check) })}
          {s.last_check_error && !isNever(s.last_check) ? ` ${t('updates.lastGood', { time: fmtRelative(s.last_check) })}` : ''}
          {/* the version and whether it is the newest are the table's row below; this line says only when the box last looked */}
          {s.check_enabled ? '' : ` ${t('updates.checkOff')}`}
        </p>
      </Section>

      <Section title={t('updates.components')} description={t('updates.componentsDesc')} info={t('updates.componentsInfo')}>
        <DataTable urlKey="updates-components" data={s.components} search={s.components.length > 12} columns={columns} caption={t('updates.components')} pageSize={20} listBelow={44}
          mobileRow={(c) => {
            const a = availableOf(c.id)
            return (
              <div className="grid gap-1.5">
                <div className="flex flex-wrap items-center justify-between gap-2"><span className="font-medium">{comp(c.id)}</span>{sigChip(c)}</div>
                {c.id === 'host' ? hostHow : null}
                <span className="font-mono text-meta">{c.version} <span className="font-sans text-caption text-muted">{fmtDateTime(c.installed_at)}</span></span>
                {notesLink(c)}
                {c.id === 'host' ? (hostNext ? <span className="text-meta">{t('updates.col.available')}: <span className="font-mono">{hostNext}</span></span> : <span className="text-meta text-muted">{t('updates.latest')}</span>)
                : a ? <div className="flex flex-wrap items-center gap-2"><span className="text-meta">{t('updates.col.available')}: <span className="font-mono">{a.version}</span></span><Button size="sm" variant="primary" disabled={admin.disabled || m.apply.isPending || (running && a.component === 'software')} busy={m.apply.isPending && m.apply.variables === a.component} busyLabel={t('common:busy.updating')} title={admin.title} onClick={() => askApply(a)}>{t('updates.apply')} <span className="sr-only">{comp(a.component)}</span></Button></div> : <span className="text-meta text-muted">{t('updates.latest')}</span>}
                {a ? includesHost(a) : null}
                {c.previous ? <div><Button size="sm" disabled={admin.disabled || (running && c.id === 'software')} title={admin.title} onClick={() => askRollback(c)}>{t('updates.rollbackTo', { version: c.previous })} <span className="sr-only">{comp(c.id)}</span></Button></div> : null}
              </div>
            )
          }} />
      </Section>

      <Section title={t('updates.advisories')} description={t('updates.advisoriesDesc')} info={t('updates.advisoriesInfo')}>
        {s.advisories.length ? (
        <ul className="grid gap-2">
          {s.advisories.map((a) => (
            <li key={a.id}><Card className="text-sm">
              {/* an advisory this build already fixes is history: its id, a short title and "Fixed in your build", never its heading,
                  which tells a box it affects what to install; the full heading and what to do are for a box it affects */}
              <div className="flex flex-wrap items-center gap-2">
                <span className="font-medium">{a.status === 'affected' ? a.title : t('updates.advisoryFixedTitle', { id: a.id, severity: t(`updates.advisorySeverity.${a.severity}`) })}</span>
                {a.status === 'affected' ? <StateDot tone="danger">{t('updates.advisoryAffected')}</StateDot> : <StateDot tone="ok">{t('updates.advisoryFixed')}</StateDot>}
              </div>
              <p className="mt-1 text-meta text-muted">{a.status === 'affected' ? `${a.id}, ` : ''}{fmtDate(a.published)}. {t('updates.fixedIn', { version: a.fixed_in })}</p>
              {/* a summary that only repeats the title is not said twice */}
              {a.status === 'affected' && norm(a.summary) !== norm(a.title) ? <p className="mt-1">{a.summary}</p> : null}
            </Card></li>
          ))}
        </ul>
        ) : <p className="max-w-3xl text-sm text-muted">{t(isNever(s.last_check) ? 'updates.advisoriesNotYet' : s.stale_since ? 'updates.advisoriesStale' : 'updates.advisoriesNone')}</p>}
      </Section>

      {BUNDLE_IN_UI ? (
      <Section title={t('updates.bundle.title')} description={t('updates.bundle.desc')} info={t('updates.bundle.info')}>
        <div className="flex flex-wrap items-center gap-2">
          <DownloadButton disabled={operator.disabled} title={operator.title} path="/core/updates/bundle" filename="vedette-bundle.json" onError={(e) => toast.error(errorText(e))}><Download />{t('updates.bundle.export')}</DownloadButton>
          <input ref={file} type="file" hidden tabIndex={-1} aria-label={t('updates.bundle.file')} accept=".json,application/json" onChange={(e) => void importBundle(e.target.files?.[0])} />
          <Button disabled={admin.disabled || running} busy={m.importBundle.isPending} busyLabel={t('common:busy.importing')} title={admin.title} onClick={() => file.current?.click()}><Upload />{t('updates.bundle.import')}</Button>
        </div>
      </Section>
      ) : null}
 </section>
)

  const managedPart = (
      <section id="managed" aria-labelledby="managed-band">
        <Band id="managed-band" title={t('updates.managed.title')} desc={t('updates.managed.desc')} info={t('updates.managed.info')} />
        {/* No empty table: the list comes from the running release's signed manifest, which a build without a release never gets. */}
        {s.managed.length ? (
          <DataTable urlKey="updates-managed" data={s.managed} search={s.managed.length > 12} columns={managedCols} caption={t('updates.managed.title')} pageSize={20} listBelow={44}
            mobileRow={(p) => <div className="flex flex-wrap items-center justify-between gap-2"><div className="grid"><span className="font-medium">{pkgLabel(p.name)}</span><span className="font-mono text-caption text-muted">{p.version}</span></div>{p.status === 'ok' ? <StateDot tone="ok">{t('updates.managed.pinned')}</StateDot> : <StateDot tone="warn">{t('updates.managed.pending')}</StateDot>}</div>} />
        ) : (
          <div className="flex flex-wrap items-center gap-x-1">
            <p className="text-sm text-muted">{t(emptyKey)}</p>
            {emptyKey === 'updates.managed.noneError' ? <Link className="text-sm link" to={keep('?tab=vedette')}>{t('updates.managed.noneErrorLink')}</Link> : null}
            {emptyKey === 'updates.managed.none' ? <InfoTip topic={t('updates.managed.none')}>{t('updates.managed.noneInfo')}</InfoTip> : null}
          </div>
        )}
      </section>
)

  const settingsPart = (
  <>
      <Section title={t('updates.sources.title')} info={t('updates.sources.info')}>
        <p className="max-w-3xl text-sm">{t('updates.sources.body')} <Link className="link" to="/settings/feeds">{t('updates.sources.link')}</Link></p>
      </Section>

      <Section title={t('updates.settings')}>
        <fieldset disabled={!admin.ok} title={admin.title} className="m-0 grid min-w-0 gap-4 border-0 p-0 sm:grid-cols-2">
          <div className="grid gap-1.5">
            <span className="text-sm font-medium">{t('updates.channel')}</span>
            <Segmented label={t('updates.channel')} value={s.channel} onChange={(v) => admin.ok && void m.settings.mutateAsync({ channel: v }).catch((e) => toast.error(errorText(e)))} options={[{ value: 'stable', label: t('updates.stable') }, { value: 'beta', label: t('updates.beta') }]} />
            <p className="text-meta text-muted">{t(`updates.channelHint.${s.channel}`)}</p>
          </div>
          <div className="grid gap-1.5">
            <div className="flex items-center gap-1"><span className="text-sm font-medium">{t('updates.mode')}</span><InfoTip topic={t('updates.mode')}>{t('updates.modeInfo')}</InfoTip></div>
            <Segmented label={t('updates.mode')} value={s.mode} onChange={(v) => admin.ok && void m.settings.mutateAsync({ mode: v }).catch((e) => toast.error(errorText(e)))} options={[{ value: 'manual', label: t('updates.manual') }, { value: 'auto', label: t('updates.auto') }]} />
            <p className="text-meta text-muted">{t(`updates.modeHint.${s.mode}`)}</p>
          </div>
        </fieldset>
      </Section>

      <Section title={t('updates.history')} description={t('updates.historyDesc')}>
        <DataTable urlKey="updates-history" data={s.history} search={s.history.length > 12} columns={hist} caption={t('updates.history')} pageSize={20} empty={t('updates.historyEmpty')} listBelow={44}
          mobileRow={(h) => <div className="grid gap-0.5"><span className="font-medium">{comp(h.component)}, {t(`updates.act.${h.action}`)}</span><span className="font-mono text-caption [overflow-wrap:anywhere]">{h.from ?? '–'} {'>'} {h.to}</span><span className="text-caption text-muted">{fmtDateTime(h.ts)}, {h.user === 'system' ? t('updates.hist.system') : h.user}</span></div>} />
      </Section>
  </>
)

  return (
 <>
    {part === 'vedette' ? vedette : part === 'managed' ? managedPart : settingsPart}
      <Dialog open={!!asking} onOpenChange={(o) => !o && setAsking(null)}>
        {asking ? (
          <DialogContent title={t('updates.applyAsk.title', { version: asking.version })} description={t('updates.applyAsk.restart')}>
            <ul className="grid list-disc gap-1 pl-5 text-sm">
              <li>{t('updates.applyAsk.time')}</li>
              {asking.host_version ? <li>{t('updates.applyAsk.host', { version: asking.host_version })}</li> : null}
              <li>{t('updates.applyAsk.backup', { from: s.components.find((c) => c.id === 'software')?.version ?? '' })}</li>
              {asking.size_kb > 0 ? <li>{t('updates.applyAsk.size', { size: fmtSize(asking.size_kb) })}</li> : null}
            </ul>
            {asking.note ? <ReleaseNote a={asking} className="text-meta text-muted" open /> : null}
            <DialogFooter error={m.apply}>
              <Button onClick={() => setAsking(null)}>{t('common:cancel')}</Button>
              <Button variant="primary" disabled={running} busy={m.apply.isPending} busyLabel={t('common:busy.updating')}
                onClick={() => applySoftware(asking)}>{t('updates.applyAsk.confirm', { version: asking.version })}</Button>
            </DialogFooter>
          </DialogContent>
        ) : null}
      </Dialog>

      <Dialog open={!!rollback} onOpenChange={(o) => !o && setRollback(null)}>
        <DialogContent title={t('updates.rollbackAsk.title', { name: rollback ? comp(rollback.id) : '' })} description={rollback ? t('updates.rollbackAsk.body', { from: rollback.version, to: rollback.previous ?? '' }) : undefined} info={t('updates.rollbackAsk.manualInfo')}>
          {rollback?.rollback_restores_data ? (
            <Notice tone="danger" className="mb-0" title={t('updates.rollbackAsk.dataLoss')} info={t('updates.rollbackAsk.dataLossInfo')}>
              <p>{t('updates.rollbackAsk.dataLossWhy')}</p>
              <label className="mt-2 flex items-start gap-2 text-ink"><Checkbox checked={dataLossOk} onCheckedChange={(v) => setDataLossOk(v === true)} className="mt-0.5" />{t('updates.rollbackAsk.dataLossOk')}</label>
            </Notice>
          ) : rollback?.id === 'software' ? <p className="text-sm">{t('updates.rollbackAsk.dataKept', { to: rollback.previous ?? '' })}</p> : null}
          {rollback?.id === 'software' ? <p className="text-sm">{t('updates.rollbackAsk.restart')}</p> : null}
          <p className="text-sm text-muted">{t('updates.rollbackAsk.manual')}</p>
          <DialogFooter error={m.rollback}><Button onClick={() => setRollback(null)}>{t('common:cancel')}</Button><Button variant="danger" disabled={(running && rollback?.id === 'software') || (!!rollback?.rollback_restores_data && !dataLossOk)} busy={m.rollback.isPending} busyLabel={t('updates.rollbackAsk.rollingBack')} onClick={() => rollback && void doRollback(rollback)}>{t('updates.rollbackAsk.confirm')}</Button></DialogFooter>
        </DialogContent>
      </Dialog>
  </>
  )
})

export default function UpdatesSection() {
  const { t } = useTranslation('core')
  const install = useInstallKind()
  // A container-only install has no second copy to switch to, rollback, channels or packages: the customer pulls the new images (S-CORE-9).
  if (install === 'container') return (
    <>
      <PageHeader title={t('settings.updates')} meta={t('container.updates.meta')} info={t('container.updates.metaInfo')} stories={['S-CORE-2', 'S-CORE-9']} />
      <ContainerNotices />
      <ContainerUpdates />
    </>
  )
  return install ? <ApplianceUpdates /> : <><PageHeader title={t('settings.updates')} stories={['S-CORE-2', 'S-CORE-9']} /><InstallPending /></>
}

/** The withdrawal and stale-information notices on a container-only install: the same notices, from the same read; nothing while it fails. */
function ContainerNotices() {
  const { data } = useUpdates()
  return data ? <UpdateNotices s={data} bundle={false} /> : null
}

function ApplianceUpdates() {
  const { t } = useTranslation('core')
  const q = useUpdates()
  // Vedette restarts during an update or its rollback: the shared waiting rule (reconnecting, a reload after a few minutes, sign
  // in when the session did not survive the restart).
  const wait = useRestartWait(q.data?.run?.status === 'running', q.error, 'update')
  const os = useOsState()
  // see RunPanel: the run on screen when Apply was last pressed on the software; kept here so it survives a change of tab
  const [after, setAfter] = useState<string | null | undefined>(undefined)
  const sec = os.data?.pending.filter((p) => p.security).length ?? 0
  const name = os.data?.os?.name // null before the box first looked for updates
  // The headline is what the operating system still needs: security updates waiting, else a reboot to load what is installed.
  const status = !name ? null : sec ? t('updates.titleOs', { name, count: sec }) : os.data?.reboot_required ? t('updates.titleOsReboot', { name }) : t('updates.titleOsClean', { name })
  const affected = q.data?.advisories.filter((a) => a.status === 'affected').length ?? 0
  const available = q.data?.available.length ?? 0
  // The software part has its own query: when it fails or is not built yet (501), the operating system tab still shows (issue #230).
  // One branch for every answer with data, so the tab does not remount (and lose its dialogs) when a read fails during a restart.
  const soft = (part: Part) => (q.data && (!q.error || q.data.run?.status === 'running') ? <Body s={q.data} part={part} setAfter={setAfter} /> : <QueryState query={q}>{(s) => <Body s={s} part={part} setAfter={setAfter} />}</QueryState>)
  return (
    <>
      <PageHeader title={t('settings.updates')} meta={status} info={<><p>{t('updates.meta')}</p><p>{t('updates.metaInfo')}</p></>} stories={['S-CORE-2', 'S-CORE-7']} />
      <ReadOnlyNote role="admin" />
      {/* While the software updates, Vedette restarts and a read fails for a moment: keep the page and say it reconnects.
          The run is shown above the tabs, so it stays on screen (and its end is still announced) whichever tab is open. */}
      {q.data?.run ? <RunPanel run={q.data.run} name={t(`updates.comp.${q.data.run.component}`, { defaultValue: q.data.run.component })} reconnecting={wait.reconnecting} after={after} /> : null}
      <PageTabs label={t('updates.tabs.label')} tabs={[
        { id: 'vedette', label: t('updates.tabs.vedette'), panel: soft('vedette'),
          badge: affected ? { count: affected, label: t('updates.tabs.vedetteBadgeAdvisory', { count: affected }) } : available ? { count: available, label: t('updates.tabs.vedetteBadgeAvailable', { count: available }), tone: 'off' } : undefined },
        { id: 'os', label: t('updates.tabs.os'), panel: <OsBlock />, badge: sec ? { count: sec, label: t('updates.tabs.osBadge', { count: sec }) } : undefined },
        { id: 'managed', label: t('updates.tabs.managed'), panel: soft('managed') },
        { id: 'settings', label: t('updates.tabs.settings'), panel: soft('settings') },
      ]} />
      <RestartSlow wait={wait} />
    </>
  )
}
