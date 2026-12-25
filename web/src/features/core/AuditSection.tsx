import { useDeferredValue, useEffect, useRef, useState } from 'react'
import { useSearchParams } from 'react-router'
import { useTranslation } from 'react-i18next'
import type { TFunction } from 'i18next'
import { toast } from 'sonner'
import { Download } from 'lucide-react'
import { PageHeader } from '@/components/common/PageHeader'
import { DataTable, type ColumnDef } from '@/components/common/DataTable'
import { useListParams } from '@/components/common/listParams'
import { QueryState } from '@/components/common/States'
import { DownloadButton } from '@/components/common/DownloadButton'
import { Button } from '@/components/ui/button'
import { Select } from '@/components/ui/input'
import { Checkbox } from '@/components/ui/checkbox'
import { Chip } from '@/components/common/StatusChip'
import { DateField } from '@/components/ui/date-field'
import { fmtNumber, fmtDateTime } from '@/lib/format'
import { cn } from '@/lib/utils'
import { auditExportPath, useAudit } from './api'
import type { AuditQuery, AuditRow } from './types'
import { ListSummary, ListToolbar } from '@/components/common/ListParts'
import { errorText } from '@/lib/errorText'

/** Rows of a page of the audit log by default. */
const AUDIT_PAGE = 50

/** An action in words: its label, else (an action written before its label existed) its kind's name and what was done, in words —
 *  never the stored code, which stays in the CSV export and in the cell's tooltip. */
export function actionLabel(t: TFunction<'core'>, action: string): string {
  const dot = action.indexOf('.')
  const group = dot > 0 ? action.slice(0, dot) : action
  const what = (dot > 0 ? action.slice(dot + 1) : '').replace(/[._-]+/g, ' ').trim()
  const fallback = t('audit.actionFallback', { group: t(`audit.group.${group}`, { defaultValue: group }), what })
  return t(`audit.action.${action}`, { defaultValue: fallback })
}

/** An action code as the box stores it (core.general, findings.question_answered). */
const ACTION_CODE = /^[a-z][a-z0-9_-]*(\.[a-z0-9_-]+)+$/
/** The box searches the stored codes; the screen shows labels. The codes whose label holds the search text go with it, so a search
 *  for "synced" finds the lines shown as "Software list synced". At most 400 (the box's limit; there are about 330 labels). */
export function actionsLabelled(labels: unknown, q: string): string {
  const needle = q.trim().toLowerCase()
  if (needle.length < 2 || !labels || typeof labels !== 'object') return ''
  const out: string[] = []
  const walk = (o: Record<string, unknown>, path: string) => {
    for (const [k, v] of Object.entries(o)) {
      const code = path ? `${path}.${k}` : k
      if (v && typeof v === 'object') walk(v as Record<string, unknown>, code)
      else if (typeof v === 'string' && v.toLowerCase().includes(needle) && ACTION_CODE.test(code)) out.push(code)
    }
  }
  walk(labels as Record<string, unknown>, '')
  return out.slice(0, 400).join(',')
}

/** A detail that is one stored code ("not_relevant", "false_positive") reads as words ("Not relevant"); the code stays on hover.
 *  Any other detail (a sentence, "was email code", a version) is shown as stored. */
const CODE = /^[a-z][a-z0-9]*(_[a-z0-9]+)+$/
const detailText = (s: string) => (CODE.test(s) ? s.charAt(0).toUpperCase() + s.slice(1).replace(/_/g, ' ') : s)

/** Device (a-…) and finding (f-…) ids in a target or detail. */
const ID_RE = /\b[af]-[a-z0-9]{1,64}\b/g // the same as auditIDRE in modules/core/handlers_audit.go

/** A stored text this short (one id) stands under the name shown for it; a longer one is under the whole text, once that is opened. */
const BRIEF = 40

/** A target or a detail in two lines at most, with the ids the box could name replaced by their names; `code`: a detail that may be one
 *  stored code (CODE). "Show all" opens the rest: what the two lines cut (read from the element, so it never opens nothing), and the text
 *  as the box stored it. Give it the row's id as key: the table reuses a row's place for the next page's row. */
function Said({ text, names, code = false, className }: { text: string; names: Record<string, string>; code?: boolean; className?: string }) {
  const { t } = useTranslation('core')
  const el = useRef<HTMLSpanElement>(null)
  const [whole, setWhole] = useState(false)
  const [cut, setCut] = useState(false)
  useEffect(() => {
    const e = el.current
    if (whole || !e) return // opened: what it cuts when closed stays known, so its button stays in place
    const ro = new ResizeObserver(() => setCut(e.scrollHeight > e.clientHeight + 1))
    ro.observe(e)
    return () => ro.disconnect()
  }, [whole])
  const words = code && CODE.test(text)
  const shown = words ? detailText(text) : text.replace(ID_RE, (id) => names[id] ?? id)
  const named = !words && shown !== text
  const brief = named && text.length <= BRIEF
  return (
    <span className={cn('grid justify-items-start gap-0.5', className)}>
      <span ref={el} title={words ? text : undefined} className={cn('[overflow-wrap:anywhere]', !whole && 'line-clamp-2')}>{shown}</span>
      {brief || (named && whole) ? <span className="font-mono text-caption text-muted [overflow-wrap:anywhere]">{text}</span> : null}
      {whole || cut || (named && !brief) ? <button type="button" className="link text-meta" aria-expanded={whole} onClick={() => setWhole((v) => !v)}>{t(whole ? 'audit.less' : 'audit.all')}</button> : null}
    </span>
  )
}

/** Who acted, and under the name where from and how: the address, with what the box knows about it (a person's first time from it, or a
 *  container gateway), and the way in. A line written before the box recorded them has the name alone. */
function Who({ row, via }: { row: AuditRow; via: string }) {
  const { t } = useTranslation('core')
  return (
    <div className="grid w-max max-w-44 gap-0.5 2xl:max-w-64">
      <span className="[overflow-wrap:anywhere]">{row.user}</span>
      {row.ip || via ? (
        <span className="flex flex-wrap gap-x-2 text-caption text-muted">
          {row.ip ? <span className="font-mono [overflow-wrap:anywhere]">{row.ip}</span> : null}
          {via ? <span>{via}</span> : null}
          {row.via_gateway ? <span title={t('audit.gatewayInfo')}>{t('audit.gateway')}</span> : null}
        </span>
      ) : null}
      {row.new_address ? <Chip tone="warn" className="justify-self-start">{t('audit.newAddress')}</Chip> : null}
    </div>
  )
}

const NO_FILTERS = { user: '', action: '', group: '', from: '', to: '' }

export default function AuditSection() {
  const { t, i18n } = useTranslation('core')
  // The box pages the log (offset, limit) and searches it (q): the text and the page are in the URL (audit.q, audit.page, audit.size)
  const list = useListParams('audit')
  const [params, setParams] = useSearchParams()
  const ip = params.get('audit.ip') ?? '' // in the URL: an alert about an address opens its lines
  const setIp = (v: string) => setParams((prev) => { const p = new URLSearchParams(prev); if (v) p.set('audit.ip', v); else p.delete('audit.ip'); p.delete('audit.page'); return p }, { replace: true })
  const [other, setOther] = useState(NO_FILTERS)
  // People's actions by default; the box's own lines come with the switch (or by picking "system" as the user)
  const [system, setSystem] = useState(false)
  const actor = system || other.user ? '' : 'people'
  const actions = actionsLabelled((i18n.getResourceBundle(i18n.resolvedLanguage ?? 'en', 'core') as { audit?: { action?: unknown } } | undefined)?.audit?.action, list.q)
  const f: AuditQuery = { ...other, ip, actor, q: list.q, actions }
  const deferred = useDeferredValue(other)
  const size = list.size ?? AUDIT_PAGE
  const q = useAudit({ ...deferred, ip, actor, q: list.q, actions }, { offset: list.page * size, limit: size })
  const firstPage = () => { if (list.page) list.set({ page: 0 }) }
  const set = (patch: Partial<typeof NO_FILTERS>) => { setOther({ ...other, ...patch }); firstPage() }
  const filtered = !!(list.q || ip || Object.values(other).some(Boolean))
  const clear = () => { setOther(NO_FILTERS); setIp(''); list.set({ q: '', page: 0 }) }

  const names = q.data?.names ?? {}
  const named = (s: string) => s.replace(ID_RE, (id) => names[id] ?? id)
  const via = (v: string | undefined) => (v ? t(`audit.via.${v}`, { defaultValue: v }) : '')
  const columns: ColumnDef<AuditRow>[] = [
    { id: 'ts', header: t('audit.col.time'), accessorFn: (r) => r.ts, cell: ({ row }) => <span className="whitespace-nowrap">{fmtDateTime(row.original.ts)}</span> },
    { id: 'user', header: t('audit.col.user'), accessorFn: (r) => r.user, cell: ({ row }) => <Who row={row.original} via={via(row.original.via)} /> },
    // what was done and to what in one cell of a fixed width; the detail takes the width left
    { id: 'action', header: t('audit.col.action'), accessorFn: (r) => actionLabel(t, r.action), cell: ({ row }) => (
      <div className="grid w-52 gap-0.5 2xl:w-64">
        <span title={row.original.action}>{actionLabel(t, row.original.action)}</span>
        {row.original.target ? <Said key={row.original.id} text={row.original.target} names={names} className="text-meta text-muted" /> : null}
      </div>
    ) },
    { id: 'detail', header: t('audit.col.detail'), accessorFn: (r) => named(r.detail ?? ''), cell: ({ row }) => (row.original.detail ? <Said key={row.original.id} code text={row.original.detail} names={names} /> : <span className="text-muted">–</span>) },
  ]

  return (
    <>
      <PageHeader title={t('settings.audit')} meta={t('audit.meta')} info={t('audit.metaInfo')} stories={['S-CORE-3']} />
      <ListToolbar className="mb-3" label={t('audit.filter.label')} search={{ value: list.q, onChange: (v) => list.set({ q: v, page: 0 }), label: t('audit.filter.text') }}>
        <Select className="w-full sm:w-auto" aria-label={t('audit.filter.user')} value={other.user} onChange={(e) => set({ user: e.target.value })}>
          <option value="">{t('audit.filter.anyUser')}</option>
          {q.data?.users.map((u) => <option key={u} value={u}>{u}</option>)}
        </Select>
        <Select className="w-full sm:w-auto" aria-label={t('audit.filter.ip')} value={ip} onChange={(e) => setIp(e.target.value)}>
          <option value="">{t('audit.filter.anyIp')}</option>
          {ip && !q.data?.ips.includes(ip) ? <option value={ip}>{ip}</option> : null}
          {q.data?.ips.map((a) => <option key={a} value={a}>{a}</option>)}
        </Select>
        <Select className="w-full sm:w-auto" aria-label={t('audit.filter.group')} value={other.group} onChange={(e) => set({ group: e.target.value, action: '' })}><option value="">{t('audit.filter.anyGroup')}</option>{q.data?.groups.map((g) => <option key={g} value={g}>{t(`audit.group.${g}`, { defaultValue: g })}</option>)}</Select>
        {/* one action, once its kind is picked: two long lists side by side only repeat each other */}
        {other.group || other.action ? <Select className="w-full sm:w-auto sm:max-w-64" aria-label={t('audit.filter.action')} value={other.action} onChange={(e) => set({ action: e.target.value })}>
          <option value="">{t('audit.filter.anyAction')}</option>
          {q.data?.actions.filter((a) => !other.group || a.startsWith(`${other.group}.`)).map((a) => <option key={a} value={a}>{actionLabel(t, a)}</option>)}
        </Select> : null}
        <label className="flex items-center gap-1.5 text-meta text-muted">{t('audit.filter.from')}<DateField className="w-40" placeholder={t('audit.filter.anyDay')} value={other.from} max={other.to || undefined} onChange={(v) => set({ from: v })} /></label>
        <label className="flex items-center gap-1.5 text-meta text-muted">{t('audit.filter.to')}<DateField className="w-40" placeholder={t('audit.filter.anyDay')} value={other.to} min={other.from || undefined} onChange={(v) => set({ to: v })} /></label>
        <label htmlFor="audit-system" className="flex items-center gap-2 text-meta"><Checkbox id="audit-system" checked={system} onCheckedChange={(v) => { setSystem(v === true); firstPage() }} />{t('audit.filter.system')}</label>
      </ListToolbar>
      {/* the count of the lines that match (the cut-off said in it) and Export CSV of them */}
      <ListSummary id="audit" className="mb-2"
        actions={<DownloadButton variant="ghost" path={auditExportPath(f)} filename="vedette-audit.csv" onError={(e) => toast.error(errorText(e))}><Download />{t('audit.export')}</DownloadButton>}>
        {q.data ? t('audit.count', { count: q.data.total, n: fmtNumber(q.data.total) }) : ''}
      </ListSummary>
      <QueryState query={q}>
        {(d) => (
          <>
            <DataTable urlKey="audit" settling={q.isPlaceholderData} data={d.items} columns={columns} caption={t('audit.caption')} pageSize={AUDIT_PAGE} server={{ total: d.total, list }}
              fillColumn="detail" listBelow={48}
              mobileRow={(r) => (
                <div key={r.id} className="grid gap-0.5 text-meta">
                  <span className="font-medium">{actionLabel(t, r.action)}</span>
                  {r.target ? <Said text={r.target} names={names} className="text-muted" /> : null}
                  {r.detail ? <Said code text={r.detail} names={names} /> : null}
                  <span className="text-caption text-muted">
                    {[fmtDateTime(r.ts), r.user, r.ip, via(r.via), r.new_address ? t('audit.newAddress') : ''].filter(Boolean).join(', ')}
                    {r.via_gateway ? <>, <span title={t('audit.gatewayInfo')}>{t('audit.gateway')}</span></> : null}
                  </span>
                </div>
              )}
              empty={t('audit.empty')} filtered={filtered} onClearFilters={clear}
              emptyFiltered={<span className="inline-flex flex-wrap items-center justify-center gap-x-2 gap-y-1">{t('audit.emptyFiltered')}<Button size="sm" variant="link" onClick={clear}>{t('common:table.clearFilters')}</Button></span>} />
          </>
        )}
      </QueryState>
    </>
  )
}
