import { Link } from 'react-router'
import { useTranslation } from 'react-i18next'
import { Sparkles } from 'lucide-react'
import { buttonVariants } from '@/components/ui/button'
import { useAiGate } from './parts'

/** "Ask AI" on the page of a device or an incident: opens Ask AI with that thing as what the question is about (S-AI-5). Nothing is asked yet, so it
 *  costs no tokens. Shown only to a person who can ask now: the setup of the AI has its own places. */
export function AskAboutLink({ kind, id }: { kind: 'device' | 'incident'; id: string }) {
  const { t } = useTranslation(['ai', 'common'])
  const gate = useAiGate('operator', 'ask-my-data')
  if (!gate.canRun) return null
  return <Link to={`/assistant?about=${kind}:${encodeURIComponent(id)}`} className={buttonVariants({ variant: 'ghost' })}><Sparkles aria-hidden />{t('common:shell.assistant')}</Link>
}
