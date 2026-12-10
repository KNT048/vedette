import { useEffect, useState, type ComponentProps } from 'react'
import { Switch as SwitchPrimitive } from 'radix-ui'
import { LoaderCircle } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { toast } from 'sonner'
import { cn } from '@/lib/utils'

/** How long a saved switch waits for the new state to come back from the server (a refetch after the save) before it shows the
 *  state it is given again and says the change was not kept. */
const SETTLE_MS = 4000

export type SwitchProps = ComponentProps<typeof SwitchPrimitive.Root> & {
  /**
   * A save is running (the mutation's `isPending`; in a list of switches that share one mutation, the shared one). A switch that saves at once on a click passes it in
   * place of `disabled`: the switch that was clicked moves its thumb to the asked position at once with a spinner in it, holds there
   * until `checked` arrives with that value, and goes back if the save fails (`failed`) or the value does not come within a few
   * seconds; the others take no click meanwhile, without fading. The caller shows the error of a failed save (a toast); a save the
   * server answered without the state then changing is said by the switch itself ("Not saved: …"), never a silent flip back.
   */
  pending?: boolean
  /** The sentence for a change the server confirmed (the new state came back), by the state it moved to: said then, not when the
   *  request returned, so a change the box did not keep is never announced as done. */
  saved?: (on: boolean) => string
  /** The save failed (the mutation's `isError`): the thumb goes back to `checked` at once. */
  failed?: boolean
  /** The server reports the change is still under way (an engine whose container is starting): the spinner shows at `checked`,
   *  and the switch takes no click, until the state the server reports moves on. */
  working?: boolean
  /** Words beside the switch while it spins ("Turning on…", "Starting…"), read out as they appear. */
  pendingLabel?: string
}

export function Switch({ className, checked, onCheckedChange, onClick, pending = false, failed = false, working = false, pendingLabel, saved, disabled, ...props }: SwitchProps) {
  const { t } = useTranslation()
  // `asked`: the position this switch was moved to, until the state the server reports reaches it (or the wait ends); `sawPending`:
  // its request was seen running (a quick answer can come before any render shows it), so a failure seen later is this save's;
  // `said`: what came of the save, told once (a toast) after this render
  const [asked, setAsked] = useState<boolean | null>(null)
  const [sawPending, setSawPending] = useState(false)
  const [said, setSaid] = useState<{ kept: boolean; on: boolean } | null>(null)
  if (asked !== null && pending && !sawPending) setSawPending(true)
  if (asked !== null && !pending) {
    if (failed && sawPending) { setAsked(null); setSawPending(false) } // the caller says why
    else if (checked === asked) { setAsked(null); setSawPending(false); setSaid({ kept: true, on: asked }) }
  }
  useEffect(() => {
    if (asked === null || pending) return
    // the request is over, yet the state the server reports has not moved: the change was not kept, and the switch says so as it
    // goes back, never silently. No request seen (a confirmation the caller asked first and the person cancelled): it lets go quietly.
    const timer = window.setTimeout(() => { setAsked(null); setSawPending(false); if (sawPending) setSaid({ kept: false, on: checked ?? false }) }, SETTLE_MS)
    return () => window.clearTimeout(timer)
  }, [asked, pending, checked, sawPending])
  useEffect(() => {
    if (!said) return
    if (!said.kept) toast.error(t('switch.notSaved', { state: t(said.on ? 'switch.on' : 'switch.off') }))
    else if (saved) toast.success(saved(said.on))
    setSaid(null)
  }, [said]) // eslint-disable-line react-hooks/exhaustive-deps -- told once per save, with the words of that moment
  const waiting = asked !== null && (pending || sawPending)
  // `blocked`: no click while a save runs (in a list, any row's: they share the mutation); `spin`: this switch's own save, or the
  // longer change the server reports
  const spin = waiting || working
  const blocked = pending || spin
  const shown = waiting ? asked : checked
  const root = (
    <SwitchPrimitive.Root
      checked={shown}
      onCheckedChange={(v) => { setAsked(v); setSawPending(false); onCheckedChange?.(v) }}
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
