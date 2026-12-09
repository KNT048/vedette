import { useId, type ComponentProps } from 'react'
import { Slot } from 'radix-ui'
import { cva, type VariantProps } from 'class-variance-authority'
import { LoaderCircle } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { cn } from '@/lib/utils'
import { AiCost } from '@/components/common/AiCost'

const buttonVariants = cva(
  // A busy button keeps its full colour (it is working, not unavailable): only a disabled one that is not busy fades
  'inline-flex items-center justify-center gap-1.5 whitespace-nowrap max-sm:max-w-full max-sm:whitespace-normal max-sm:text-center rounded-md font-medium no-underline transition-[background-color,box-shadow,color] duration-100 disabled:pointer-events-none [&:disabled:not([aria-busy=true])]:opacity-50 [&_svg]:size-4 [&_svg]:shrink-0',
  {
    variants: {
      variant: {
        primary: 'bg-accent font-semibold text-accent-ink hover:bg-accent-hover',
        secondary: 'bg-surface text-ink ring-1 ring-inset ring-rule-strong hover:bg-sunken',
        ghost: 'text-muted hover:bg-sunken hover:text-ink aria-expanded:bg-sunken aria-expanded:text-ink',
        danger: 'bg-exploited-deep font-semibold text-on-exploited hover:bg-exploited',
        link: 'h-auto px-0 text-accent underline-offset-3 hover:underline',
      },
      // 36 px on a phone (a finger), 32 px from sm; sm is 32/28, icon is square
      size: { sm: 'h-8 max-sm:h-auto max-sm:min-h-8 max-sm:py-1 px-2.5 text-meta sm:h-7 [&_svg]:size-3.5', md: 'h-9 max-sm:h-auto max-sm:min-h-9 max-sm:py-1.5 px-3.5 text-sm sm:h-8', lg: 'h-10 max-sm:h-auto max-sm:min-h-10 max-sm:py-2 px-4 text-sm', icon: 'size-9 sm:size-8' },
    },
    defaultVariants: { variant: 'secondary', size: 'md' },
  },
)

export type ButtonProps = ComponentProps<'button'> & VariantProps<typeof buttonVariants> & {
  asChild?: boolean
  /**
   * The action this button started is waiting on the server (a mutation's `isPending`). The button is disabled, says
   * `aria-busy="true"`, and shows a spinner with `busyLabel` ("Saving…") in place of its icon and label; without `busyLabel`
   * (icon-only buttons) the spinner alone takes the icon's place. The width never changes: the button always reserves room for
   * both its label and the busy label. docs/UI.md §8; the busy guard (src/test/busyGuard.test.ts) keeps every button on it.
   */
  busy?: boolean
  /** What the button is doing while busy, a verb in -ing with an ellipsis: "Saving…", "Asking…" (common:busy.* or the feature's). */
  busyLabel?: string
  /**
   * The action spends the customer's AI tokens: the shared AI mark (a sparkle, "Uses AI tokens") goes before its label, and the same
   * words join its title (its description). With an aria-describedby of its own the button also renders hidden elements beside it,
   * so it is never the only child of an `asChild` parent.
   */
  ai?: boolean
}

export function Button({ ai, 'aria-describedby': describedBy, title, children, ...props }: ButtonProps) {
  const { t } = useTranslation()
  const ids = useId()
  if (!ai) return <ButtonBase aria-describedby={describedBy} title={title} {...props}>{children}</ButtonBase>
  // The mark's words join the button's title (after its own: why it is locked, how a figure is measured): hover shows it, and a screen
  // reader reads it as the description, so the button's name and text stay its label and no text is added to the page. A button
  // that already has a description (aria-describedby) would lose the title's, so there the same words come from hidden elements
  // beside the button (never inside it) appended to that description.
  const cost = t('ai.cost')
  const words = title ? `${title}\n${cost}` : cost
  if (!describedBy) return <ButtonBase title={words} {...props}><AiCost />{children}</ButtonBase>
  return (
    <>
      <ButtonBase aria-describedby={[describedBy, title ? `${ids}t` : null, `${ids}c`].filter(Boolean).join(' ')} title={words} {...props}><AiCost />{children}</ButtonBase>
      {title ? <span id={`${ids}t`} hidden>{title}</span> : null}
      <span id={`${ids}c`} hidden>{cost}</span>
    </>
  )
}

function ButtonBase({ className, variant, size, asChild = false, type, busy, busyLabel, disabled, children, ...props }: Omit<ButtonProps, 'ai'>) {
  // a link or a child element styled as a button: it does not wait, but it keeps `disabled` (#930 review r1 L1)
  if (asChild) return <Slot.Root className={cn(buttonVariants({ variant, size }), className)} {...{ ...props, disabled }}>{children}</Slot.Root>
  // A button that never waits on the server renders its children as they are
  if (busy === undefined) return <button className={cn(buttonVariants({ variant, size }), className)} type={type ?? 'button'} disabled={disabled} {...props}>{children}</button>
  return (
    // busy-guard: the Button itself: its native button is the one that draws the busy state
    <button className={cn(buttonVariants({ variant, size }), className)} type={type ?? 'button'} disabled={disabled || busy}
      aria-busy={busy || undefined} {...props}
      // WCAG 2.5.3 (#930 review r1 L2): while busy, a name given by aria-label starts with the visible busy label
      aria-label={busy && busyLabel && props['aria-label'] ? `${busyLabel} ${props['aria-label']}` : props['aria-label']}>
      {/* One grid cell holds the label, the busy content and (as ::after) the busy label's width, so the button never jumps */}
      <span data-busy-label={busyLabel}
        className={cn('grid items-center justify-items-center', busyLabel && 'after:invisible after:col-start-1 after:row-start-1 after:pl-6 after:content-[attr(data-busy-label)]')}>
        <span className={cn('col-start-1 row-start-1 inline-flex items-center justify-center gap-2', busy && 'invisible')} aria-hidden={busy || undefined}>{children}</span>
        {busy ? (
          <span className="col-start-1 row-start-1 inline-flex items-center justify-center gap-2">
            <LoaderCircle aria-hidden className="animate-spin" />{busyLabel}
          </span>
        ) : null}
      </span>
    </button>
  )
}

export { buttonVariants }
