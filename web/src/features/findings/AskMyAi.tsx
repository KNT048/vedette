// "Ask AI" (S-AI-2): the finding's one AI entry point. It explains this finding in plain words, inside the "AI-generated" block,
// with the person's own key. POST /findings/{id}/ai with the explain skill.
import { useTranslation } from 'react-i18next'
import { AskAi } from './Recommendation'
import type { FindingDetail } from './types'

export function AskMyAi({ f }: { f: FindingDetail }) {
  const { t } = useTranslation('findings')
  return <AskAi finding={f} skill="explain" result={f.ai.explain} label={t('askAi.button')} />
}
