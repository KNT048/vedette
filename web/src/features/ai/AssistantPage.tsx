import { useEffect, useState } from 'react'
import { Link, Navigate, useLocation, useSearchParams } from 'react-router'
import { useTranslation } from 'react-i18next'
import { History, Plus } from 'lucide-react'
import { PageHeader } from '@/components/common/PageHeader'
import { Button, buttonVariants } from '@/components/ui/button'
import { useUsage } from './api'
import { AskChat, type About } from './AskChat'
import { AskHistory } from './AskHistory'
import { useAiGate } from './parts'
import { AiBudgetPrompt } from './Budget'

const DRAFT = 'vedette.ask.draft'

/** `?about=device:<id>` (or finding, incident): what the person was looking at when they chose to ask. */
function parseAbout(v: string | null): About | null {
  const m = /^(device|finding|incident):(.{1,96})$/.exec(v ?? '')
  return m ? { kind: m[1] as About['kind'], id: m[2]! } : null
}

/**
 * Ask AI (S-AI-5): one column with a chat over the person's own data. Earlier conversations are behind History; what the AI used
 * (tokens, the run log, the activity log) is on its own page, AI usage (/assistant/usage); a budget that needs a person (80 % or more,
 * used up, paused) says so here, as on Home. The old `?tab=usage` address opens that page. `?c=` is the open conversation, `?q=`
 * fills the question box and `?about=` goes with the first question.
 */
export default function AssistantPage() {
  const { t } = useTranslation('ai')
  const [params, setParams] = useSearchParams()
  const { search } = useLocation()
  const gate = useAiGate('operator', 'ask-my-data')
  const on = gate.state !== 'off' && gate.state !== 'loading' // the module off: its routes are 404, nothing below is asked
  const usage = useUsage(on)
  const [history, setHistory] = useState(false)
  // held here and in the tab's session storage: a half-typed question survives a look at the usage page or another page
  const [q, setQ] = useState(() => { try { return sessionStorage.getItem(DRAFT) ?? '' } catch { return '' } })
  useEffect(() => { try { if (q) sessionStorage.setItem(DRAFT, q); else sessionStorage.removeItem(DRAFT) } catch { /* storage blocked: kept while the page is open */ } }, [q])
  // a question in the address fills the box once, then leaves the address, so a reload keeps what the person typed over it
  const linked = params.get('q')
  useEffect(() => {
    if (linked === null) return
    setQ(linked)
    setParams((p) => { p.delete('q'); return p }, { replace: true })
  }, [linked, setParams])
  if (params.get('tab') === 'usage') {
    const rest = new URLSearchParams(search)
    rest.delete('tab')
    return <Navigate replace to={`/assistant/usage${rest.size ? `?${rest}` : ''}`} />
  }
  const open = params.get('c')
  const select = (id: string | null) => setParams((p) => { if (id) p.set('c', id); else p.delete('c'); p.delete('about'); return p })
  const chat = gate.state === 'ready'
  // AI not connected and never run: there is no usage to look at; the chat's empty screen says what to do.
  const hasUsage = gate.state !== 'off' && !(gate.state === 'unconfigured' && usage.data && usage.data.month.total === 0)
  return (
    <div className="mx-auto grid w-full max-w-176 grid-cols-[minmax(0,1fr)] content-start">
      <PageHeader title={t('common:shell.assistant')} summary={gate.state === 'off' ? t('page.titleOff') : undefined} stories={['S-AI-4', 'S-AI-5', 'S-AI-6', 'S-AI-8']}
        actions={chat || hasUsage ? (
          <>
            {hasUsage ? <Link to="/assistant/usage" className={buttonVariants({ variant: 'ghost' })}>{t('page.usage')}</Link> : null}
            {chat ? <Button onClick={() => setHistory(true)}><History aria-hidden />{t('chat.history')}</Button> : null}
            {chat ? <Button onClick={() => select(null)} aria-label={t('chat.new')}><Plus aria-hidden />{t('chat.newShort')}</Button> : null}
          </>
        ) : null} />
      <AiBudgetPrompt className="mb-5" />
      <AskChat id={open} select={select} q={q} setQ={setQ} about={parseAbout(params.get('about'))}
        dropAbout={() => setParams((p) => { p.delete('about'); return p }, { replace: true })} />
      {chat ? <AskHistory open={history} onOpenChange={setHistory} current={open} select={select} /> : null}
    </div>
  )
}
