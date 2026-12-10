// A finding a reading opened (the vendor's statement for the release line, its quote in the page): in every list of findings it says so
// with one chip, a link to the page it rests on and "Reject", which rejects the reading in one click (the finding closes on every
// device of the line and the CVE is possible again). The chip says who read it: "Found by your AI" (plus "inferred" when the answer comes
// from a product that shares code) for this box's own research, "From the community" for research other Vedette boxes shared, never
// both. A finding no reading opened shows nothing.
import { useTranslation } from 'react-i18next'
import { toast } from 'sonner'
import { useOutcomeWords } from '@/components/common/ActionResult'
import { Bot, ExternalLink, Users } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { useCan } from '@/lib/session'
import { useRejectProposal, useView } from './api'
import { Chip, CommunityChip } from './Possible'
import { evidenceUrl, isCommunity, isInferred } from './research'
import type { PossibleCheck } from './types'
import { errorText } from '@/lib/errorText'

/** The chip, the evidence link and "Reject" of one reading. */
export function FoundByAi({ check, cve }: { check: PossibleCheck; cve: string }) {
  const { t } = useTranslation('findings')
  const operator = useCan('operator')
  const reject = useRejectProposal()
  const say = useOutcomeWords()
  const url = evidenceUrl(check)
  const community = isCommunity(check)
  return (
    <span className="inline-flex flex-wrap items-center gap-x-2 gap-y-1" data-testid="found-by-ai">
      {community ? <CommunityChip />
        : <Chip tone="accent" icon={Bot} title={t('foundByAi.chipTitle')}>{t('foundByAi.chip')}</Chip>}
      {!community && isInferred(check) ? <Chip tone="off" title={t('review.inferredTitle')}>{t('review.inferred')}</Chip> : null}
      {url ? (
        <a href={url} target="_blank" rel="noopener noreferrer" onClick={(e) => e.stopPropagation()}
          className="inline-flex items-center gap-1 text-meta link">{t('review.source')}<ExternalLink aria-hidden className="size-3" /></a>
      ) : null}
      <Button size="sm" variant="ghost" className="h-7" disabled={!operator} busy={reject.isPending} busyLabel={t('common:busy.saving')}
        title={operator ? t(community ? 'foundByAi.communityNotRightHow' : 'foundByAi.notRightHow') : t('common:needRole', { role: t('common:role.operator') })}
        aria-label={t(community ? 'foundByAi.communityNotRightOf' : 'foundByAi.notRightOf', { cve })}
        onClick={(e) => { e.stopPropagation(); reject.mutate({ key: check.key }, { onSuccess: (r) => say.toast(r.outcome, { said: t('possible.aiReadRejected') }), onError: (er) => toast.error(errorText(er)) }) }}>
        {t('foundByAi.notRight')}
      </Button>
    </span>
  )
}

/** The mark of one finding of a list a reading opened (CveRow.ai): reads the finding's view for the reading, its source and "Reject".
 *  While the view loads, or when the reading behind it is no longer stored, the row still shows its chip, the community's when the row
 *  says so (CveRow.community), so the block's counts and its marks agree. Once a person said "Reject" the finding is closing: no
 *  mark, until the list drops it. */
export function AiFoundMark({ id, cve, community = false }: { id: string; cve: string; community?: boolean }) {
  const { t } = useTranslation('findings')
  const view = useView(id)
  const check = view.data?.ai_check
  if (check?.rejected) return null
  if (!check?.reading) {
    return <span data-testid="found-by-ai">{community ? <CommunityChip /> : <Chip tone="accent" icon={Bot} title={t('foundByAi.chipTitle')}>{t('foundByAi.chip')}</Chip>}</span>
  }
  return <FoundByAi check={check} cve={cve} />
}

/** The chips of a fix that lists findings a reading opened: "3 found by your AI" for this box's own research and "2 from the community"
 *  for research other boxes shared (community, a part of count), so the block or card says so before it is opened. */
export function AiFoundCount({ count, community = 0 }: { count: number; community?: number }) {
  const { t } = useTranslation('findings')
  const own = Math.max(0, count - community)
  return (
    <>
      {own > 0 ? <Chip tone="accent" icon={Bot} title={t('foundByAi.countTitle', { count: own })}>{t('foundByAi.count', { count: own })}</Chip> : null}
      {community > 0 ? <Chip tone="accent" icon={Users} title={t('foundByAi.communityCountTitle', { count: community })}>{t('foundByAi.communityCount', { count: community })}</Chip> : null}
    </>
  )
}
