import { useTranslation } from 'react-i18next'
import { cn } from '@/lib/utils'
import type { RunForecast } from './types'

/** The forecast is worth a line only when the press would not start at once: queued behind a run (or waiting for the window), or refused. */
export const isRefused = (f?: RunForecast | null) => f?.starts === 'refused'

/** The box's refusal as one sentence: its words, and when the press is taken again. */
export function useRefusalText() {
  const { t } = useTranslation('scanning')
  return (f: RunForecast) => {
    const s = f.retry_after_s
    const again = s ? (s < 90 ? t('forecast.retrySeconds', { count: s }) : t('forecast.retryMinutes', { count: Math.ceil(s / 60) })) : null
    return again ? `${f.message} ${again}` : f.message
  }
}

/**
 * What the box says would happen if the "… now" button next to it were pressed (GET /runs/forecast), as it words it and never as the page
 * would: nothing when the run would start at once, one muted sentence when it queues, one warn sentence when it would refuse (the
 * button is disabled with it). Shown under the page's main button only.
 */
export function ForecastLine({ forecast, id, className }: { forecast?: RunForecast | null; id?: string; className?: string }) {
  const text = useRefusalText()
  if (!forecast || forecast.starts === 'now' || !forecast.message) return null
  const refused = forecast.starts === 'refused'
  return <p id={id} role="status" data-testid="forecast-line" data-starts={forecast.starts} className={cn('text-meta', refused ? 'text-warn' : 'text-muted', className)}>{refused ? text(forecast) : forecast.message}</p>
}
