import { useEffect, useState } from 'react'
import { Link, Navigate, useLocation, useSearchParams } from 'react-router'
import { useTranslation } from 'react-i18next'
import { Gauge } from 'lucide-react'
import { PageHeader } from '@/components/common/PageHeader'
import { buttonVariants } from '@/components/ui/button'
import { useUsage } from './api'
import { AskChat } from './AskChat'
import { useAiGate } from './parts'
import { AiBudgetPrompt } from './Budget'

const DRAFT = 'vedette.ask.draft'

/**
 * Ask AI (S-AI-5): a chat over the person's own data, nothing else on the page. What the AI used (tokens, the run log, the activity
 * log) is one click away on its own page, AI usage (/assistant/usage); a budget that needs a person (80 % or more, used up, paused) says
 * so here, as on Home. The old `?tab=usage` address opens that page.
 */
export default function AssistantPage() {
  const { t } = useTranslation('ai')
  const [params] = useSearchParams()
  const { search } = useLocation()
  const gate = useAiGate('operator', 'ask-my-data')
  const on = gate.state !== 'off' && gate.state !== 'loading' // the module off: its routes are 404, nothing below is asked
  const usage = useUsage(on)
  // held here and in the tab's session storage: the thread remounts when a conversation opens, and a half-typed question survives a
  // look at the usage page or another page
  const [q, setQ] = useState(() => { try { return sessionStorage.getItem(DRAFT) ?? '' } catch { return '' } })
  useEffect(() => { try { if (q) sessionStorage.setItem(DRAFT, q); else sessionStorage.removeItem(DRAFT) } catch { /* storage blocked: kept while the page is open */ } }, [q])
  if (params.get('tab') === 'usage') {
    const rest = new URLSearchParams(search)
    rest.delete('tab')
    return <Navigate replace to={`/assistant/usage${rest.size ? `?${rest}` : ''}`} />
  }
  // AI not connected and never run: there is no usage to look at; the chat's empty screen says what to do.
  const hasUsage = gate.state !== 'off' && !(gate.state === 'unconfigured' && usage.data && usage.data.month.total === 0)
  return (
    <>
      <PageHeader title={t('common:shell.assistant')} summary={gate.state === 'off' ? t('page.titleOff') : t('page.summary')} info={t('page.info')} stories={['S-AI-4', 'S-AI-5', 'S-AI-6', 'S-AI-8']}
        actions={hasUsage ? <Link to="/assistant/usage" className={buttonVariants({ variant: 'ghost' })}><Gauge aria-hidden />{t('page.usage')}</Link> : null} />
      <AiBudgetPrompt className="mb-5" />
      <AskChat q={q} setQ={setQ} />
    </>
  )
}
