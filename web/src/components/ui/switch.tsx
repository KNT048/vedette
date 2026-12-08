import { useEffect, useState, type ComponentProps } from 'react'
import { Switch as SwitchPrimitive } from 'radix-ui'
import { LoaderCircle } from 'lucide-react'
import { cn } from '@/lib/utils'

/** How long a saved switch waits for the new state to come back from the server (a refetch after the save) before it shows the
 *  state it is given again. */
const SETTLE_MS = 4000

export type SwitchProps = ComponentProps<typeof SwitchPrimitive.Root> & {
  /**
   * A save is running (the mutation's `isPending`; in a list of switches that share one mutation, the shared one). A switch that saves at once on a click passes it in
   * place of `disabled`: the switch that was clicked moves its thumb to the asked position at once with a spinner in it, holds there
   * until `checked` arrives with that value, and goes back if the save fails (`failed`) or the value does not come within a few
   * seconds; the others take no click meanwhile, without fading. The caller shows the error (a toast).
   */
  pending?: boolean
  /** The save failed (the mutation's `isError`): the thumb goes back to `checked` at once. */
  failed?: boolean
  /** The server reports the change is still under way (an engine whose container is starting): the spinner shows at `checked`,
   *  and the switch takes no click, until the state the server reports moves on. */
  working?: boolean
  /** Words beside the switch while it spins ("Turning on…", "Starting…"), read out as they appear. */
  pendingLabel?: string
}

export function Switch({ className, checked, onCheckedChange, onClick, pending = false, failed = false, working = false, pendingLabel, disabled, ...props }: SwitchProps) {
  // `asked`: the position this switch was moved to and is saving; `settling`: the save ended and `checked` has not caught up yet
  const [asked, setAsked] = useState<boolean | null>(null)
  const [settling, setSettling] = useState(false)
  const [wasPending, setWasPending] = useState(pending)
  if (pending !== wasPending) {
    setWasPending(pending)
    if (!pending && asked !== null) {
      if (failed || checked === asked) setAsked(null)
      else setSettling(true)
    }
  }
  if (asked !== null && !pending && ((settling && checked === asked) || failed)) { setAsked(null); setSettling(false) }
  useEffect(() => {
    if (!settling) return
    const t = window.setTimeout(() => { setSettling(false); setAsked(null) }, SETTLE_MS)
    return () => window.clearTimeout(t)
  }, [settling])
  const waiting = asked !== null && (pending || settling)
  // `blocked`: no click while a save runs (in a list, any row's: they share the mutation); `spin`: this switch's own save, or the
  // longer change the server reports
  const spin = waiting || working
  const blocked = pending || spin
  const shown = waiting ? asked : checked
  const root = (
    <SwitchPrimitive.Root
      checked={shown}
      onCheckedChange={(v) => { setAsked(v); setSettling(false); onCheckedChange?.(v) }}
      // Busy, it takes no click but keeps focus (a disabled button would drop it): the click is cancelled before Radix toggles
      onClick={(e) => { onClick?.(e); if (blocked) e.preventDefault() }}
      disabled={disabled}
      aria-disabled={blocked || undefined}
      aria-busy={spin || undefined}
      // A busy switch keeps its colour (it is working, not unavailable); only a disabled one fades
      className={cn('relative inline-flex h-5 w-9 after:absolute after:-inset-x-1 after:-inset-y-2.5 after:content-[""] shrink-0 items-center rounded-full border border-transparent bg-control transition-colors duration-(--motion-base) hover:bg-faint data-[state=checked]:bg-accent data-[state=checked]:hover:bg-accent-hover disabled:opacity-50 aria-busy:cursor-progress', className)}
      {...props}
    >
      {/* docs/UI.md §1: the thumb is `surface` (white on light, dark on dark), 3:1 on both tracks.
          ui-guard: translate-x-[18px] puts the thumb at the end of the 36 px track. */}
      <SwitchPrimitive.Thumb className="grid size-4 translate-x-0.5 place-items-center rounded-full bg-surface shadow-sm transition-transform duration-(--motion-base) ease-out data-[state=checked]:translate-x-[18px]">
        {spin ? <LoaderCircle aria-hidden strokeWidth={3} className={cn('size-3 animate-spin', shown ? 'text-accent' : 'text-muted')} /> : null}
      </SwitchPrimitive.Thumb>
    </SwitchPrimitive.Root>
  )
  if (pendingLabel === undefined) return root
  return (
    <span className="inline-flex items-center gap-2">
      {root}
      <span aria-live="polite" className="text-meta whitespace-nowrap text-muted">{spin ? pendingLabel : null}</span>
    </span>
  )
}
