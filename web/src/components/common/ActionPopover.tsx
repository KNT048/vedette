import { useId, type ReactNode } from 'react'
import { Popover } from 'radix-ui'
import { LoaderCircle } from 'lucide-react'
import { Button, type ButtonProps } from '@/components/ui/button'
import { cn } from '@/lib/utils'

type Look = Pick<ButtonProps, 'variant' | 'size' | 'className'> & {
  /** The button's name when its text is hidden on a phone (an icon-only header button). */
  'aria-label'?: string
}

/** The panel both buttons open: the same surface, edge and motion as InfoTip, under the button, never wider than the screen. */
const PANEL = 'z-[60] grid w-max max-w-[min(22rem,calc(100vw-32px))] gap-2 rounded-lg bg-surface px-3.5 py-3 text-meta text-muted shadow-md animate-pop data-[state=closed]:animate-pop-out [overflow-wrap:anywhere] [&_a]:text-accent [&_a]:underline'

/**
 * A toolbar or header action that cannot run now: it looks off, but stays focusable and pressable, and a press opens why and, when
 * there is one, the fix (as Primer's inactive button). A disabled button cannot be hovered or focused, so the reason in its title
 * would never be read; and the reason under the button would move the toolbar each time it changes. A screen reader hears the reason
 * as the button's description without opening it.
 */
export function InactiveButton({ name, reason, fix, children, className, ...look }: Look & {
  /** The popover's name (Radix gives it role="dialog"): the button's own words. */
  name: string
  reason: ReactNode
  fix?: ReactNode
  children: ReactNode
}) {
  const id = useId()
  return (
    <Popover.Root>
      <Popover.Trigger asChild>
        <Button {...look} aria-disabled="true" aria-describedby={id} data-inactive=""
          className={cn('opacity-50 hover:bg-transparent aria-expanded:opacity-100', className)}>
          {children}
        </Button>
      </Popover.Trigger>
      <span id={id} hidden>{reason}</span>
      <Popover.Portal>
        <Popover.Content aria-label={name} side="bottom" align="start" sideOffset={6} collisionPadding={16} className={PANEL}>
          <p className="text-ink">{reason}</p>
          {fix ? <div className="flex flex-wrap items-center gap-2">{fix}</div> : null}
        </Popover.Content>
      </Popover.Portal>
    </Popover.Root>
  )
}

/**
 * The button of a long run while it runs or waits (a scan, safe checks): a spinner and "Scanning…" in place of its label, at the
 * width of its label so the toolbar never moves, and a press opens the run's progress (JobProgress, the queue line, Open the run).
 * The progress stays where the run was started (docs/UI.md §10) without growing the toolbar or the header around it.
 */
export function RunningButton({ name, busyLabel, idle, children, className, ...look }: Look & {
  /** The popover's name: the run's title. */
  name: string
  /** "Scanning…", "Queued", "Checking…". */
  busyLabel: string
  /** The button's idle content (icon and label): kept invisible so the running button keeps its width. */
  idle: ReactNode
  /** What the popover shows: the run's progress and its link. */
  children: ReactNode
}) {
  return (
    <Popover.Root>
      <Popover.Trigger asChild>
        {/* busy-guard: a long run's button stays pressable to open the run's progress, so it draws the spinner while enabled */}
        <Button {...look} aria-label={look['aria-label'] ? `${busyLabel} ${look['aria-label']}` : undefined} data-running="" className={className}>
          <span className="grid items-center justify-items-center">
            <span aria-hidden className="invisible col-start-1 row-start-1 inline-flex items-center justify-center gap-2">{idle}</span>
            <span className="col-start-1 row-start-1 inline-flex items-center justify-center gap-2">
              <LoaderCircle aria-hidden className="animate-spin" /><span className={look['aria-label'] ? 'max-sm:sr-only' : undefined}>{busyLabel}</span>
            </span>
          </span>
        </Button>
      </Popover.Trigger>
      <Popover.Portal>
        <Popover.Content aria-label={name} side="bottom" align="end" sideOffset={6} collisionPadding={16} className={cn(PANEL, 'w-[min(22rem,calc(100vw-32px))]')}>
          {children}
        </Popover.Content>
      </Popover.Portal>
    </Popover.Root>
  )
}
