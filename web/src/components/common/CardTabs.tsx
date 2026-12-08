import type { ReactNode } from 'react'
import { useSearchParams } from 'react-router'
import { Tabs as TabsPrimitive } from 'radix-ui'
import type { LucideIcon } from 'lucide-react'
import { cn } from '@/lib/utils'

/** One part of a setup page: its name, its state in a few words (a Tag: set up, connected, off), one line of what it does or holds, and
 *  the panel it opens. */
export type CardTab = { id: string; label: string; icon: LucideIcon; status: ReactNode; detail?: ReactNode; panel: ReactNode }

/**
 * Tabs drawn as cards, for a page whose parts are things to set up (the sources of the device list): each card says whether its part is
 * set up and opens its panel below, so the state of every part shows at once and the page has one control per part. Same URL key as
 * PageTabs (`?tab=`), same keyboard (arrow keys move between cards).
 */
export function CardTabs({ tabs, label }: { tabs: CardTab[]; label: string }) {
  const [params, setParams] = useSearchParams()
  const open = tabs.find((x) => x.id === params.get('tab')) ?? tabs[0]
  if (!open) return null
  return (
    <TabsPrimitive.Root value={open.id} onValueChange={(v) => { const p = new URLSearchParams(params); p.set('tab', v); setParams(p, { replace: true }) }}>
      <TabsPrimitive.List aria-label={label} className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
        {tabs.map((x) => {
          const I = x.icon
          return (
            <TabsPrimitive.Trigger key={x.id} value={x.id}
              className={cn('group grid min-w-0 cursor-pointer content-start gap-2 rounded-lg border border-rule bg-surface p-4 text-left transition-colors duration-(--motion-fast) ease-out',
                'hover:border-rule-strong focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-focus',
                'data-[state=active]:border-accent data-[state=active]:bg-accent-soft data-[state=active]:ring-1 data-[state=active]:ring-inset data-[state=active]:ring-accent')}>
              <span className="flex min-w-0 items-center gap-2.5">
                <I aria-hidden className="size-4 shrink-0 text-faint group-data-[state=active]:text-accent" strokeWidth={1.9} />
                <span className="min-w-0 flex-1 truncate text-base font-semibold text-ink">{x.label}</span>
                {x.status}
              </span>
              {x.detail ? <span className="text-meta text-muted">{x.detail}</span> : null}
            </TabsPrimitive.Trigger>
          )
        })}
      </TabsPrimitive.List>
      {tabs.map((x) => <TabsPrimitive.Content key={x.id} value={x.id} className="pt-6 focus-visible:outline-none">{x.panel}</TabsPrimitive.Content>)}
    </TabsPrimitive.Root>
  )
}
