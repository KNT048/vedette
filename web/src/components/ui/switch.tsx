import { useCallback, useContext, useEffect, useState, useSyncExternalStore, type ComponentProps } from 'react'
import { notifyManager, QueryClientContext } from '@tanstack/react-query'
import { Switch as SwitchPrimitive } from 'radix-ui'
import { LoaderCircle } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { toast } from 'sonner'
import { cn } from '@/lib/utils'

/** How long a switch whose save ended waits for a read that shows the new state before it lets go and says it cannot tell yet. */
const SETTLE_MS = 8000

/** How many reads of the box are running: a save's caller reads the state again (invalidation) right as the save ends, so the
 *  switch judges what the box kept only once those reads are over. 0 outside a query client (a component test). */
function useReading(): number {
  const client = useContext(QueryClientContext)
  // batched, as useIsFetching does: a query made while another part renders must not update this one in the middle of it
  const subscribe = useCallback((cb: () => void) => (client ? client.getQueryCache().subscribe(notifyManager.batchCalls(cb)) : () => {}), [client])
  return useSyncExternalStore(subscribe, () => (client ? client.isFetching() : 0))
}

export type SwitchProps = ComponentProps<typeof SwitchPrimitive.Root> & {
  /**
   * A save is running (the mutation's `isPending`; in a list of switches that share one mutation, the shared one). A switch that saves at once on a click passes it in
   * place of `disabled`: the switch that was clicked moves its thumb to the asked position at once with a spinner in it, holds there
   * until `checked` arrives with that value, and goes back if the save fails (`failed`) or the value does not come; the others take
   * no click meanwhile, without fading. The caller shows the error of a failed save (a toast). What the box kept is judged once the
   * reads that follow the save are over: the new state came back (`saved` is said), the reads ended without it ("Not saved: …"),
   * or no read showed it within a few seconds ("Saved; the box has not shown it yet."). Never a silent flip back.
   */
  pending?: boolean
  /** The sentence for a change the server confirmed (the new state came back), by the state it moved to: said then, not when the
   *  request returned, so a change the box did not keep is never announced as done. null: a confirmation dialog that ended the
   *  action already said it. */
  saved?: (on: boolean) => string | null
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
  // `sawRead`: a read of the box ran since the request started; `said`: what came of the save, told once (a toast) after this render
  const reading = useReading()
  const [asked, setAsked] = useState<boolean | null>(null)
  const [sawPending, setSawPending] = useState(false)
  const [sawRead, setSawRead] = useState(false)
  const [said, setSaid] = useState<{ kept: 'yes' | 'no' | 'unknown'; on: boolean } | null>(null)
  const settle = (kept: 'yes' | 'no' | 'unknown', on: boolean) => { setAsked(null); setSawPending(false); setSawRead(false); setSaid({ kept, on }) }
  if (asked !== null && pending && !sawPending) setSawPending(true)
  // a read during the save counts too: a caller that awaits its re-read keeps the request pending until the read is over
  if (asked !== null && (pending || sawPending) && reading > 0 && !sawRead) setSawRead(true)
  if (asked !== null && !pending) {
    if (failed && sawPending) { setAsked(null); setSawPending(false); setSawRead(false) } // the caller says why
    else if (checked === asked) settle('yes', asked)
  }
  const readOver = asked !== null && !pending && sawPending && sawRead && reading === 0 && checked !== asked
  useEffect(() => {
    if (!readOver) return
    // the reads after the save are over and the state did not move: the box did not keep it (judged a moment later, so the new
    // state the same reads bring reaches this switch through its caller first)
    const timer = window.setTimeout(() => settle('no', checked ?? false), 300)
    return () => window.clearTimeout(timer)
  }, [readOver]) // eslint-disable-line react-hooks/exhaustive-deps -- judged once the reads are over
  useEffect(() => {
    if (asked === null || pending) return
    // No read showed the new state in time: the box answered the save, so it is not a failure, but the switch cannot say it took
    // effect. No request seen at all (a confirmation the caller asked first and the person cancelled): it lets go quietly.
    const timer = window.setTimeout(() => {
      if (sawPending) settle('unknown', asked)
      else { setAsked(null); setSawRead(false) }
    }, SETTLE_MS)
    return () => window.clearTimeout(timer)
  }, [asked, pending, sawPending]) // eslint-disable-line react-hooks/exhaustive-deps -- one wait per save
  useEffect(() => {
    if (!said) return
    if (said.kept === 'no') toast.error(t('switch.notSaved', { state: t(said.on ? 'switch.on' : 'switch.off') }))
    else if (said.kept === 'unknown') toast.info(t('switch.notShown'))
    else { const text = saved?.(said.on); if (text) toast.success(text) }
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
      onCheckedChange={(v) => { setAsked(v); setSawPending(false); setSawRead(false); onCheckedChange?.(v) }}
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
