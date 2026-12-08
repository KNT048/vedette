import { useState } from 'react'
import { Link, useLocation } from 'react-router'
import { useTranslation } from 'react-i18next'
import { Popover } from 'radix-ui'
import { ShieldAlert } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { useMe } from '@/lib/session'
import { useAccount } from './api'

/** How long "Remind me later" hides the ask in this browser (Google asks again, it does not stop asking). */
export const TWO_STEP_SNOOZE_DAYS = 30
const key = (id: string) => `vedette-two-step-later:${id}`
/** Where two-step sign-in is turned on: the password it asks for first, on My account. */
export const TWO_STEP_HREF = '/account#twofa-start-pw'

function snoozed(id: string): boolean {
  try {
    const until = Number(localStorage.getItem(key(id)))
    return Number.isFinite(until) && until > Date.now()
  } catch { return false }
}

/**
 * S-CORE-3: the top bar asks an administrator whose password account has no two-step sign-in to turn it on, on every page, until it
 * is on (as GitHub asks in its header). One quiet chip; it opens why, the way to My account and "Remind me later", which hides it in
 * this browser for TWO_STEP_SNOOZE_DAYS. Not shown to other roles, to SSO accounts (their identity provider does it), while the
 * account loads, or on My account itself (the page holds the switch).
 */
export function TwoStepAsk() {
  const { t } = useTranslation('core')
  const { data: me } = useMe()
  const { pathname } = useLocation()
  const ask = !!me && me.role === 'admin' && !me.twofa
  const account = useAccount(ask)
  const [open, setOpen] = useState(false)
  const [laterFor, setLaterFor] = useState<string | null>(null) // the user who pressed Remind in this tab
  if (!ask || laterFor === me.id || snoozed(me.id) || !account.data || account.data.user.sso || pathname === '/account') return null
  const remind = () => {
    try { localStorage.setItem(key(me.id), String(Date.now() + TWO_STEP_SNOOZE_DAYS * 86_400_000)) } catch { /* the ask comes back next visit */ }
    setOpen(false)
    setLaterFor(me.id)
  }
  return (
    <Popover.Root open={open} onOpenChange={setOpen}>
      <Popover.Trigger title={t('twoStepPrompt.go')}
        className="inline-flex h-7 items-center gap-1.5 rounded-md px-2 text-meta font-medium whitespace-nowrap text-warn ring-1 ring-transparent ring-inset transition-colors hover:bg-warn-soft data-[state=open]:bg-warn-soft data-[state=open]:ring-rule-strong">
        <ShieldAlert aria-hidden className="size-3.5 shrink-0" />
        {/* the words on a phone too, for a screen reader: the icon alone says nothing */}
        <span className="sr-only lg:not-sr-only">{t('twoStepPrompt.go')}</span>
      </Popover.Trigger>
      <Popover.Portal>
        <Popover.Content aria-label={t('twoStepPrompt.title')} align="end" sideOffset={8} collisionPadding={12}
          className="z-[60] grid w-[min(22rem,calc(100vw-24px))] gap-3 rounded-lg bg-surface p-4 shadow-md animate-pop data-[state=closed]:animate-pop-out">
          <div className="grid gap-1">
            <p className="text-sm font-semibold text-ink">{t('twoStepPrompt.title')}</p>
            <p className="text-meta text-muted">{t('twoStepPrompt.body')} {t('twoStepPrompt.bodyInfo')}</p>
          </div>
          <div className="flex flex-wrap gap-2">
            <Button asChild size="sm" variant="primary"><Link to={TWO_STEP_HREF} onClick={() => setOpen(false)}>{t('twoStepPrompt.go')}</Link></Button>
            <Button size="sm" variant="ghost" onClick={remind}>{t('twoStepPrompt.later', { count: TWO_STEP_SNOOZE_DAYS })}</Button>
          </div>
        </Popover.Content>
      </Popover.Portal>
    </Popover.Root>
  )
}
