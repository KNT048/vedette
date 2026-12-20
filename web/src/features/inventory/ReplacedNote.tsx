// A value a person entered that a newer reading replaced (inventory INV-73): said once, on the software row or at the device's OS, for
// 30 days after the lapse. "Your version 7.2.5 (set 2 Dec) was replaced on 18 Dec: the agent reports 7.2.7." The person can set a
// value again (the row's version dialog, or the OS dialog, whose contradicts_device check still applies) or hide the note for good.
import { useTranslation } from 'react-i18next'
import { toast } from 'sonner'
import { X } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Tooltip } from '@/components/ui/tooltip'
import { errorText } from '@/lib/errorText'
import { fmtDate } from '@/lib/format'
import { useCan, useMe } from '@/lib/session'
import { useDismissReplaced } from './api'
import type { Replaced } from './types'

/** The note under the value it is about (render it only when there is one). `field` says which words it uses; `onSet` opens the
 *  editor of that value. */
export function ReplacedNote({ assetId, note, field, onSet }: { assetId: string; note: Replaced; field: 'version' | 'os'; onSet: () => void }) {
  const { t } = useTranslation('inventory')
  const can = useCan('operator')
  const me = useMe().data
  const dismiss = useDismissReplaced(assetId)
  // "Your version" to the person who set it; anyone else reads who did ("" when not known: said without a name)
  const who = !note.entered_by ? 'Unknown' : me?.email && me.email.toLowerCase() === note.entered_by.toLowerCase() ? 'Mine' : 'By'
  const text = t(`replaced.${field}${who}`, {
    entered: note.entered, user: note.entered_by, date: fmtDate(note.entered_at), when: fmtDate(note.at), reads: note.reads,
    source: t(`replaced.source.${note.source}`, { defaultValue: t('replaced.source.other') }),
  })
  const needRole = can ? undefined : t('common:needRole', { role: t('common:role.operator') })
  const hide = t('replaced.hide')
  const busy = dismiss.isPending && dismiss.variables === note.id
  return (
    <span className="flex items-start gap-1 text-caption" data-testid={`replaced-${field}`}>
      <span className="grid min-w-0 flex-1 gap-1">
        <span className="[overflow-wrap:anywhere]">{text}</span>
        <span>
          <Button size="sm" variant="secondary" disabled={!can} title={needRole} onClick={onSet}>{t(field === 'os' ? 'replaced.setOs' : 'replaced.setVersion')}</Button>
        </span>
      </span>
      <Tooltip content={needRole ?? hide} side="top">
        <span className="inline-flex">
          <Button size="icon" variant="ghost" aria-label={hide} disabled={!can} busy={busy}
            onClick={() => dismiss.mutate(note.id, { onError: (e) => toast.error(errorText(e)) })}><X /></Button>
        </span>
      </Tooltip>
    </span>
  )
}
