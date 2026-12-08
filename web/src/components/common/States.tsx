import type { ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import { Link } from 'react-router'
import { CircleAlert, Inbox, RotateCw, type LucideIcon } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { cn } from '@/lib/utils'
import { useModuleEnabled, useModules, type ModuleId } from '@/lib/modules'
import { notOffered } from '@/lib/v1'
import { ApiError, isPreparing } from '@/lib/api'
import { InfoTip } from './InfoTip'
import { PageHeader } from './PageHeader'
import { Illustration, type IllustrationName } from './Illustration'

/** An empty screen is guidance for an action (FRONTEND §3): an icon in a soft accent tile, a title, one short line and the action,
 *  centred in a hairline frame. `children` is one short line; a long explanation goes into `info` (ⓘ next to the heading, #824).
 *  `art` (docs/UI.md §6): only when nothing exists yet (first run, no devices…): the #827 drawing takes the icon's place. A filter
 *  that matches nothing stays text only (DataTable `emptyFiltered`). `icon` names what is missing (default: an empty tray). */
export function EmptyState({ title, children, info, action, art, icon: I = Inbox }: { title: string; children?: ReactNode; info?: ReactNode; action?: ReactNode; art?: IllustrationName; icon?: LucideIcon }) {
  return (
    <div className="grid justify-items-center gap-1.5 rounded-lg border border-rule bg-surface px-6 py-12 text-center">
      {art ? <Illustration name={art} className="mb-3" />
        : <span aria-hidden className="mb-1.5 grid size-9 place-items-center rounded-lg bg-accent-soft text-accent"><I className="size-4.5" strokeWidth={1.9} /></span>}
      <div className="flex items-center gap-1">
        <p className="text-base font-semibold text-ink">{title}</p>
        {info ? <InfoTip topic={title}>{info}</InfoTip> : null}
      </div>
      {children ? <div className="max-w-md text-sm text-muted">{children}</div> : null}
      {action ? <div className="mt-3">{action}</div> : null}
    </div>
  )
}

/** An error says what is wrong and how to fix it; it does not apologise. A slim frame: the icon, the kind of error, the server's
 *  words and a retry when one can help. */
export function ErrorState({ error, onRetry }: { error: unknown; onRetry?: () => void }) {
  const { t } = useTranslation()
  const msg = error instanceof ApiError ? error.message : error instanceof Error ? error.message : String(error)
  const status = error instanceof ApiError ? error.status : 0
  // 4xx and 501: retrying does not help: say the kind of error, no retry button. Other 5xx/network loss: allow a retry.
  const kind = error instanceof ApiError && status === 409 ? (error.code === 'not_appliance' ? 'notOnInstall' : 'unavailable') : status === 404 ? 'notFound' : status === 403 ? 'forbidden' : status === 401 ? 'unauthenticated' : status >= 400 && status < 500 ? 'invalid' : 'loadFailed'
  const retry = kind === 'loadFailed' && status !== 501 && onRetry
  const failed = kind === 'loadFailed'
  return (
    <div role="alert" className={cn('grid grid-cols-[auto_minmax(0,1fr)] gap-x-2.5 rounded-lg px-4 py-3 text-sm ring-1 ring-inset', failed ? 'bg-danger-soft ring-exploited-line' : 'bg-surface ring-rule')}>
      <CircleAlert aria-hidden className={cn('mt-0.5 size-4', failed ? 'text-danger' : 'text-faint')} />
      <div className="grid min-w-0 gap-1">
        <p className={failed ? 'font-medium text-danger' : 'font-medium text-ink'}>{t(`error.${kind}`)}</p>
        <p className="text-muted [overflow-wrap:anywhere]">{msg}</p>
        {retry ? <Button className="mt-2 w-fit" size="sm" onClick={onRetry}><RotateCw />{t('retry')}</Button> : null}
        {/* 501: the backend does not have this part yet; old sample data is irrelevant, so do not offer to restore it. */}
        {status === 501 ? <p className="mt-2 text-meta text-faint">{t('error.notImplemented')}</p> : null}
        {/* Preview build: another 5xx is usually sample data saved by an older version of the UI */}
        {status >= 500 && status !== 501 && import.meta.env.VITE_API_MOCK !== 'off' ? <p className="mt-2 text-meta text-faint">{t('error.previewStale')} <Link to="/settings/data" className="link">{t('error.previewStaleLink')}</Link></p> : null}
      </div>
    </div>
  )
}

/** Skeleton rows in the shape of the list rows they stand in for: a lead mark, a title and its note, and the right-hand columns. */
export function SkeletonRows({ rows = 5, columns = 2 }: { rows?: number; columns?: number }) {
  const widths = ['42%', '30%', '52%', '24%', '38%', '46%']
  return (
    <div aria-hidden className="divide-y divide-rule">
      {Array.from({ length: rows }, (_, i) => (
        <div key={i} className="flex h-10.5 items-center gap-4 px-4">
          <span className="skeleton size-3.5 shrink-0 rounded-xs" />
          <span className="skeleton h-2.5 rounded-xs" style={{ width: widths[i % widths.length] }} />
          <span className="skeleton hidden h-2 w-14 rounded-xs sm:block" />
          <span className="flex-1" />
          {Array.from({ length: columns }, (_, c) => <span key={c} className={cn('skeleton hidden h-2.5 rounded-xs sm:block', c === 0 ? 'w-16' : 'w-20')} />)}
          <span className="skeleton h-2.5 w-4 rounded-xs" />
        </div>
      ))}
    </div>
  )
}

/** Loading: skeleton rows in a list frame, so the page keeps its shape while it waits. */
export function Loading({ label, rows = 5 }: { label?: string; rows?: number }) {
  const { t } = useTranslation()
  return (
    <div role="status" aria-live="polite" className="overflow-hidden rounded-lg border border-rule bg-surface">
      <span className="sr-only">{label ?? t('loading')}</span>
      <div aria-hidden className="h-8.5 border-b border-rule bg-subtle" />
      <SkeletonRows rows={rows} />
    </div>
  )
}

/** The findings are being prepared: the content area says so with how many lists are ready (its query asks again by itself, the
 *  findings hooks' keptPoll). Only this area waits; the rest of the app works meanwhile. */
export function PreparingState({ error }: { error: ApiError }) {
  const { t } = useTranslation()
  const done = Number(error.details.done ?? 0)
  const total = Math.max(Number(error.details.total ?? 0), done)
  return (
    <div role="status" aria-live="polite" className="grid gap-2 rounded-lg border border-rule bg-surface px-4 py-4 text-sm">
      <p className="font-medium">{t('preparing.title')}</p>
      <p className="text-muted">{t('preparing.body')}</p>
      {total > 0 ? (
        <div className="grid gap-1.5">
          <div role="progressbar" aria-label={t('preparing.title')} aria-valuemin={0} aria-valuemax={total} aria-valuenow={done} className="h-1.5 overflow-hidden rounded-full bg-sunken">
            <div className="h-full rounded-full bg-accent-vivid transition-[width]" style={{ width: `${Math.round((done / total) * 100)}%` }} />
          </div>
          <p className="text-meta text-faint tabular-nums">{t('preparing.progress', { done, total })}</p>
        </div>
      ) : null}
    </div>
  )
}

/** Bundles the 3 states of a query: loading / error / has data. */
export function QueryState<T>({ query, children }: { query: { data: T | undefined; error: unknown; isPending: boolean; refetch: () => unknown }; children: (data: T) => ReactNode }) {
  // Read all three properties now: TanStack Query only re-renders for the properties that were read (tracked props).
  const { data, error, isPending } = query
  if (isPreparing(error)) return <PreparingState error={error} />
  if (error) return <ErrorState error={error} onRetry={() => void query.refetch()} />
  if (isPending || data === undefined) return <Loading />
  return <>{children(data)}</>
}

/** S-CORE-1: when a module is off, say why data is missing and where to turn it on. `page`: it stands in for a whole page, so it carries the page's
 *  h1 (the module's name), as every page has one (docs/UI.md §3; /settings/mcp and the module-off pages had none). */
export function ModuleOff({ module, children, page }: { module: ModuleId; children?: ReactNode; page?: boolean }) {
  const { t } = useTranslation()
  const box = <ModuleOffBox module={module}>{children}</ModuleOffBox>
  return page ? <><PageHeader title={t(`modules.${module}.name`)} />{box}</> : box
}

function ModuleOffBox({ module, children }: { module: ModuleId; children?: ReactNode }) {
  const { t } = useTranslation()
  // A module this install cannot run (available false: needs vedette-host on a container-only install) cannot be
  // turned on, so the box says so instead of inviting the user to switch it on (S-CORE-9).
  const notHere = useModules().data?.modules.find((m) => m.id === module)?.available === false
  if (notHere) {
    return (
      <div className="rounded-lg bg-surface px-4 py-3 text-sm ring-1 ring-inset ring-rule">
        <div className="flex items-center gap-1">
          <p className="font-medium">{t('moduleOff.notHereTitle', { name: t(`modules.${module}.name`) })}</p>
          <InfoTip topic={t(`modules.${module}.name`)}>{t('moduleOff.notHereInfo')}</InfoTip>
        </div>
        <p className="mt-1 text-muted">{t('moduleOff.notHereBody')}</p>
      </div>
    )
  }
  // A module this build does not offer cannot be turned on from Settings → Modules, so no link there.
  if (notOffered(module)) {
    return (
      <div className="rounded-lg bg-surface px-4 py-3 text-sm ring-1 ring-inset ring-rule">
        <p className="font-medium">{t('moduleOff.notOfferedTitle', { name: t(`modules.${module}.name`) })}</p>
        <p className="mt-1 text-muted">{t('moduleOff.notOfferedBody')}</p>
      </div>
    )
  }
  return (
    <div className="rounded-lg bg-surface px-4 py-3 text-sm ring-1 ring-inset ring-rule">
      <p className="font-medium">{t('moduleOff.title', { name: t(`modules.${module}.name`) })}</p>
      <p className="mt-1 text-muted">{children ?? t('moduleOff.body')}</p>
      <Link to={`/settings/modules#module-${module}`} className="link mt-2 inline-block">{t('moduleOff.enable')}</Link>
    </div>
  )
}

/** Wraps content that depends on a module: off → ModuleOff; loading → shows nothing. */
export function RequireModule({ module, children, fallback, page }: { module: ModuleId; children: ReactNode; fallback?: ReactNode; page?: boolean }) {
  const on = useModuleEnabled(module)
  if (on === undefined) return null
  if (!on) return <>{fallback ?? <ModuleOff module={module} page={page} />}</>
  return <>{children}</>
}

