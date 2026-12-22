import { useTranslation } from 'react-i18next'
import { useProgress } from './api'
import type { AskProgress } from './types'

/** The steps of a running question in plain words, each with the box's line on how it went. Nothing until the box says one. */
export function AskSteps({ id }: { id: string }) {
  const { t } = useTranslation('ai')
  const progress = useProgress(id)
  const steps = progress.data?.steps ?? []
  // a tool of a connection has no words of its own: the generic ones
  const words = (s: AskProgress['steps'][number]) => (s.tool === 'read_box'
    ? t([`progress.area.${s.area}`, 'progress.read_box'])
    : t([`progress.tool.${s.tool}`, 'progress.other']))
  return (
    <div aria-live="polite" aria-relevant="additions">
      {steps.length ? (
        <ol aria-label={t('progress.label')} className="grid gap-1 text-meta text-muted">
          {steps.map((s, i) => <li key={i} className="flex flex-wrap gap-x-2 [overflow-wrap:anywhere]"><span>{words(s)}</span>{s.result ? <span className="text-faint">{s.result}</span> : null}</li>)}
          {progress.data?.writing ? <li>{t('progress.writing')}</li> : null}
        </ol>
      ) : null}
    </div>
  )
}
