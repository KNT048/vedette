import type { ReactNode } from 'react'
import type { LucideIcon } from 'lucide-react'
import { cn } from '@/lib/utils'

/** The tag's tones. `neutral` is the default: a hairline outline and muted words, for facts that are not alarms (a channel, a kind,
 *  "Not added yet"). The coloured tones keep their fixed meaning (danger: broken or urgent, warn: needs a person, ok: done or good,
 *  accent: product information) and always carry words. */
export type TagTone = 'neutral' | 'danger' | 'warn' | 'ok' | 'accent'

export const TAG_BASE = 'inline-flex h-5.5 w-fit shrink-0 items-center gap-1.5 whitespace-nowrap rounded-sm px-2 text-caption font-medium leading-none [&_svg]:size-3 [&_svg]:shrink-0'

export const TAG_TONE: Record<TagTone, string> = {
  neutral: 'text-muted ring-1 ring-inset ring-rule-strong [&_svg]:text-faint',
  danger: 'bg-danger-soft text-danger ring-1 ring-inset ring-exploited-line',
  warn: 'bg-warn-soft text-warn ring-1 ring-inset ring-warn/30',
  ok: 'bg-ok-soft text-ok ring-1 ring-inset ring-ok/25',
  accent: 'bg-accent-soft text-accent ring-1 ring-inset ring-accent/25',
}

/** The one neutral tag (and its toned forms): a short label beside a name. */
export function Tag({ icon: I, tone = 'neutral', title, className, children }: { icon?: LucideIcon; tone?: TagTone; title?: string; className?: string; children: ReactNode }) {
  return (
    <span title={title} className={cn(TAG_BASE, TAG_TONE[tone], className)}>
      {I ? <I aria-hidden strokeWidth={2.2} /> : null}
      {children}
    </span>
  )
}
