// The stored lines behind a statement (a step, a point of the AI), by their references (GET /logs/lines). Lines were written by
// strangers: plain text. Mounted only while shown, so nothing is read before a person asks for it.
import { useQuery } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { Button } from '@/components/ui/button'
import { api } from '@/lib/api'
import { errorText } from '@/lib/errorText'
import { fmtDate, fmtTime } from '@/lib/format'
import type { LinesResponse } from './types'

/** `heads`: each line says its time and source, for lines of more than one moment. */
export function StoredLines({ refs, heads = false }: { refs: string[]; heads?: boolean }) {
  const { t } = useTranslation(['logs', 'common'])
  const list = refs.join(',')
  const q = useQuery({ queryKey: ['logs', 'lines', list], queryFn: () => api.get<LinesResponse>(`/logs/lines?refs=${encodeURIComponent(list)}`), retry: false })
  if (q.isError) {
    return (
      <div role="alert" className="flex flex-wrap items-center gap-2 text-meta text-danger">
        <span>{errorText(q.error)}</span>
        <Button size="sm" variant="link" onClick={() => void q.refetch()}>{t('common:retry')}</Button>
      </div>
    )
  }
  if (!q.data) return <p role="status" className="text-meta text-faint">{t('lines.loading')}</p>
  const gone = refs.length - q.data.items.length
  if (!q.data.items.length) return <p role="status" className="text-meta text-muted">{t('lines.gone')}</p>
  return (
    <div className="grid w-full gap-1.5">
      {q.data.items.map((x) => (
        <div key={`${x.id}.${x.source_id}.${x.ts}`} className="grid gap-0.5">
          {heads ? <p className="text-caption text-faint tabular-nums">{`${fmtDate(x.ts)}, ${fmtTime(x.ts, true)}, ${x.source_name}`}</p> : null}
          <pre aria-label={t('lines.label')} tabIndex={0} className="w-full whitespace-pre-wrap rounded-md border border-rule bg-sunken p-2 font-mono text-meta [overflow-wrap:anywhere]">{x.line}</pre>
        </div>
      ))}
      {gone > 0 ? <p className="text-meta text-muted">{t('lines.some', { count: gone })}</p> : null}
    </div>
  )
}
