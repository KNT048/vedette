import { useRef, useState, type ComponentProps, type ReactNode } from 'react'
import { Dialog as DialogPrimitive } from 'radix-ui'
import { X } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { cn } from '@/lib/utils'
import { InfoTip } from '@/components/common/InfoTip'
import { errorText } from '@/lib/errorText'

export const Dialog = DialogPrimitive.Root
export const DialogTrigger = DialogPrimitive.Trigger
export const DialogClose = DialogPrimitive.Close

/** `description`: one short line (about 12 words); a long explanation goes into `info` (ⓘ next to the heading, #824). */
export function DialogContent({ className, children, title, description, info, wide, onOpenAutoFocus, onCloseAutoFocus, ...props }: ComponentProps<typeof DialogPrimitive.Content> & { title: string; description?: ReactNode; info?: ReactNode; wide?: boolean }) {
  const { t } = useTranslation()
  // A dialog opened by state (no DialogTrigger): Radix does not know where to return focus when it closes.
  // Remember the element that had focus when it opened and return focus to it (WCAG 2.4.3). It is read when the content opens, not
  // when this component first renders: `<Dialog open={x}><DialogContent>` renders it long before the dialog is opened.
  // A field with autoFocus inside it has taken focus by then, and Radix then sends no open event at all: the element that had focus
  // at first render is the opener in that case.
  const [first] = useState(() => (typeof document !== 'undefined' ? (document.activeElement as HTMLElement | null) : null))
  const opener = useRef<HTMLElement | null>(null)
  return (
    <DialogPrimitive.Portal>
      <DialogPrimitive.Overlay className="fixed inset-0 z-40 bg-scrim animate-fade data-[state=closed]:animate-fade-out" />
      <DialogPrimitive.Content
        onOpenAutoFocus={(e) => {
          const now = document.activeElement as HTMLElement | null
          opener.current = now && e.currentTarget instanceof Node && e.currentTarget.contains(now) ? first : now
          onOpenAutoFocus?.(e)
        }}
        onCloseAutoFocus={(e) => {
          onCloseAutoFocus?.(e)
          const back = opener.current ?? first
          opener.current = null // the next opening reads it again
          if (!e.defaultPrevented && back && back !== document.body && document.contains(back)) { e.preventDefault(); back.focus() }
        }}
        className={cn('fixed left-1/2 top-1/2 z-50 grid max-h-[90vh] w-[calc(100vw-32px)] -translate-x-1/2 -translate-y-1/2 gap-4 overflow-y-auto rounded-xl bg-surface p-5 shadow-lg animate-dialog-in data-[state=closed]:animate-dialog-out sm:p-6', wide ? 'max-w-3xl' : 'max-w-lg', className)}
        // No description: say so to Radix instead of repeating the title as hidden text, which a screen reader then reads
        // twice and which copies into the page text twice.
        {...(description ? {} : { 'aria-describedby': undefined })}
        {...props}
      >
        <div className="grid gap-1 pr-10">
          <div className="flex items-center gap-1">
            <DialogPrimitive.Title className="text-lg font-semibold">{title}</DialogPrimitive.Title>
            {info ? <InfoTip topic={title}>{info}</InfoTip> : null}
          </div>
          {description ? <DialogPrimitive.Description className="text-sm text-muted">{description}</DialogPrimitive.Description> : null}
        </div>
        {children}
        <DialogPrimitive.Close className="absolute right-2 top-2 grid size-10 place-items-center rounded-md text-faint hover:bg-sunken hover:text-ink sm:right-3 sm:top-3 sm:size-8" aria-label={t('close')}>
          <X className="size-4" />
        </DialogPrimitive.Close>
      </DialogPrimitive.Content>
    </DialogPrimitive.Portal>
  )
}

/** What `DialogFooter` reads of a mutation (a `useMutation` result fits as it is). `error` may also be a sentence the dialog wrote. */
export type DialogFailure = { error: unknown; submittedAt: number }

/** What came of the dialog's action, said where the person chose it: `ok` it did what was asked, `warn` part of it or nothing
 *  changed (and why), `danger` it did not happen. */
export type DialogResult = { text: ReactNode; tone: 'ok' | 'warn' | 'danger' }

/**
 * The dialog's buttons, right-aligned, primary last. `error`: the mutation(s) the dialog's action runs. When one fails, its message
 * shows in the dialog above the buttons (role="alert"), and the dialog stays open, so the person sees what went wrong beside what they
 * chose and can try again or cancel (docs/UI.md §8). Only a failure submitted while this dialog was open shows: an error left on a
 * shared mutation from an earlier opening does not come back. Guard: src/test/dialogErrorGuard.test.ts.
 * `result`: what the action did, when the dialog stays open to say it (a part done, nothing changed and why); it shows in the same
 * place, read out as it appears, and gives way to a newer failure.
 */
export function DialogFooter({ className, error, result, children, ...props }: ComponentProps<'div'> & { error?: DialogFailure | readonly DialogFailure[]; result?: DialogResult | null }) {
  const [openedAt] = useState(() => Date.now()) // the content mounts on each opening
  const failed = ([] as DialogFailure[]).concat(error ?? []).filter((m) => m.error && m.submittedAt >= openedAt)
    .sort((a, b) => b.submittedAt - a.submittedAt)[0]
  // The server's own words (an ApiError), a sentence the dialog wrote itself (a string), or the plain sentence errorText gives a
  // network loss (the box restarting) or a program error, never a browser's or a program's words.
  const message = !failed ? null : typeof failed.error === 'string' ? failed.error : errorText(failed.error)
  const shown = message ? null : result
  return (
    <div className={cn('flex flex-wrap justify-end gap-2 pt-1', className)} {...props}>
      {message ? <p role="alert" className="basis-full text-meta text-danger">{message}</p> : null}
      {shown ? (
        <p role={shown.tone === 'danger' ? 'alert' : 'status'} data-testid="dialog-result" data-tone={shown.tone}
          className={cn('basis-full text-sm', shown.tone === 'ok' ? 'text-ok' : shown.tone === 'warn' ? 'text-warn' : 'text-danger')}>{shown.text}</p>
      ) : null}
      {children}
    </div>
  )
}

/** The phone menu (docs/UI.md §2): a left drawer, 288 px (max 85 vw), full height, focus trapped. A link inside closes it through
 *  `onOpenChange`; `returnFocus=false` then keeps focus on #main (the page change moves it there), Esc returns it to the opener. */
export function DrawerContent({ className, children, title, returnFocus, ...props }: ComponentProps<typeof DialogPrimitive.Content> & { title: string; returnFocus: () => boolean }) {
  const { t } = useTranslation()
  return (
    <DialogPrimitive.Portal>
      <DialogPrimitive.Overlay className="fixed inset-0 z-40 bg-scrim animate-fade data-[state=closed]:animate-fade-out" />
      <DialogPrimitive.Content
        onCloseAutoFocus={(e) => { if (!returnFocus()) e.preventDefault() }}
        aria-describedby={undefined}
        className={cn('fixed inset-y-0 left-0 z-50 flex w-72 max-w-[85vw] flex-col gap-4 overflow-y-auto border-r border-rule bg-surface px-3 py-4 shadow-lg animate-sheet-left-in data-[state=closed]:animate-sheet-left-out', className)}
        {...props}
      >
        <DialogPrimitive.Title className="sr-only">{title}</DialogPrimitive.Title>
        {children}
        <DialogPrimitive.Close className="absolute right-2 top-2.5 grid size-9 place-items-center rounded-md text-faint hover:bg-sunken hover:text-ink" aria-label={t('close')}>
          <X className="size-4" />
        </DialogPrimitive.Close>
      </DialogPrimitive.Content>
    </DialogPrimitive.Portal>
  )
}
