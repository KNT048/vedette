import { useTranslation } from 'react-i18next'
import { cn } from '@/lib/utils'
import type { RunForecast } from './types'

/** The forecast is worth a line only when the press would not start at once: queued behind a run (or waiting for the window), or refused.
 *  needs_consent is no refusal: the press asks for the consent (the consent dialog), so the button stays on. */
export const isRefused = (f?: RunForecast | null) => f?.starts === 'refused' && f.reason !== 'needs_consent'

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
  const { t } = useTranslation('scanning')
  const text = useRefusalText()
  // the device is outside the automatic scans: the press asks first, so the line says so instead of a refusal
  if (forecast?.starts === 'refused' && forecast.reason === 'needs_consent') return <p id={id} role="status" data-testid="forecast-line" data-starts="ask" className={cn('text-meta text-muted', className)}>{t('forecast.askConsent')}</p>
  if (!forecast || forecast.starts === 'now' || !forecast.message) return null
  const refused = forecast.starts === 'refused'
  return <p id={id} role="status" data-testid="forecast-line" data-starts={forecast.starts} className={cn('text-meta', refused ? 'text-warn' : 'text-muted', className)}>{refused ? text(forecast) : forecast.message}</p>
}
