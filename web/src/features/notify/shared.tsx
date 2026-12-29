import { Link } from 'react-router'
import { useTranslation } from 'react-i18next'
import { StateDot } from '@/components/common/StateDot'
import { knownKind, type Incident, type IncidentStatus, type NotSent, type NotSentReason, type Preview } from './types'

const TONE = { new: 'warn', acknowledged: 'accent', resolved: 'ok' } as const

/** An incident's place in its one flow (New → Acknowledged → Resolved): a dot and the word, never a filled box. */
export function IncidentStatusChip({ status, title }: { status: IncidentStatus; title?: string }) {
  const { t } = useTranslation('notify')
  return <StateDot tone={TONE[status]} title={title}>{t(`incidents.status.${status}`)}</StateDot>
}

/** The locale key of an incident's kind: a blocked connection to a known-bad address is an attempt, a name only asked for a lookup. */
export const kindKey = (i: Pick<Incident, 'kind' | 'attempt' | 'looked_up'>) => `incidents.kind.${i.attempt ? 'bad_address_attempt' : i.looked_up ? 'bad_address_lookup' : knownKind(i.kind)}` as const


/** The reason there is somewhere to edit: a link to Settings, Alert channels; only an admin can open that page. */
const FIXABLE: NotSentReason[] = ['no_channel', 'channels_off', 'channel_off', 'channel_removed', 'below_min_severity', 'quiet_hours', 'failed', 'trigger_off', 'not_exploited']

/** A reason that still goes out by itself: queued, held for quiet hours. */
export const waitingReason = (n: NotSent | null) => !!n && (n.reason === 'queued' || n.reason === 'quiet_hours')

/** Open incidents no channel has and that will not go out by themselves (queued / quiet hours do): the KPI "not sent" and `?sent=no`. */
export const needsFix = (n: NotSent | null) => !!n && ['no_channel', 'channels_off', 'channel_off', 'channel_removed', 'below_min_severity', 'failed'].includes(n.reason)

/** Need → place (docs/UI.md §0): the exact spot of Settings › Alert channels that fixes a reason: the channel named (its Set up or
 *  Edit button), the quiet hours, alert triggers or daily summary (on its Settings tab), else the list of channels. The ids are in ChannelsSettings. */
export function fixAt(n: NotSent): string {
  if (n.reason === 'quiet_hours') return '/settings/channels?tab=settings#quiet-hours'
  if (n.reason === 'trigger_off') return '/settings/channels?tab=settings#triggers'
  if (n.reason === 'not_exploited') return '/settings/channels?tab=settings#daily-summary'
  if (n.channel && ['channel_off', 'channel_removed', 'below_min_severity', 'failed'].includes(n.reason)) return `/settings/channels#channel-${n.channel}`
  return '/settings/channels#channels'
}

/** The fix link of a not-sent reason, for an admin; nothing for the others or a reason with nothing to fix. */
export function NotSentFix({ notSent, admin }: { notSent: NotSent | null; admin: boolean }) {
  const { t } = useTranslation('notify')
  if (!admin || !notSent || !FIXABLE.includes(notSent.reason)) return null
  return <Link to={fixAt(notSent)} onClick={(e) => e.stopPropagation()} className="link text-meta">{t(`incidents.fix.${notSent.reason}`)}</Link>
}

/** A preview of exactly the content sent: plain text in a frame, it does not imitate another vendor's UI (legal rule). */
export function MessagePreview({ preview, label }: { preview: Pick<Preview, 'text' | 'subject'>; label: string }) {
  const { t } = useTranslation('notify')
  return (
    <figure className="max-w-xl rounded-md border border-rule bg-sunken p-4" aria-label={label}>
      {preview.subject ? <p className="mb-2 text-sm font-medium">{t('detail.subject', { subject: preview.subject })}</p> : null}
      <pre className="whitespace-pre-wrap break-words font-sans text-sm leading-relaxed">{preview.text}</pre>
    </figure>
  )
}
