import { createContext, useCallback, useContext, useEffect, useId, useRef, useState, type ComponentProps, type ReactNode } from 'react'
import { AlertDialog, Dialog as DialogPrimitive } from 'radix-ui'
import { UNSAFE_DataRouterContext as DataRouterContext, useBlocker, useHref, useLocation, useNavigate, type BlockerFunction } from 'react-router'
import { X } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { cn } from '@/lib/utils'
import { Button } from './button'
import { cancelProps } from './input'
import { InfoTip } from '@/components/common/InfoTip'
import { errorText } from '@/lib/errorText'
import { useDialogGuardUp } from '@/lib/unsaved'

/** Asks before typed input is thrown away. Keep editing has the focus: Enter or Esc never loses anything. */
export function DiscardConfirm({ onKeep, onDiscard }: { onKeep: () => void; onDiscard: () => void }) {
  const { t } = useTranslation()
  const [from] = useState(() => document.activeElement as HTMLElement | null)
  const discarded = useRef(false)
  return (
    <AlertDialog.Root open onOpenChange={(o) => { if (!o && !discarded.current) onKeep() }}>
      <AlertDialog.Portal>
        <AlertDialog.Overlay className="fixed inset-0 z-[70] bg-scrim animate-fade" />
        <AlertDialog.Content
          // Keep editing returns to the field the person was in; after Discard the closing form returns focus to its own opener
          onCloseAutoFocus={(e) => { e.preventDefault(); if (!discarded.current && from && document.contains(from)) from.focus() }}
          className="fixed left-1/2 top-1/2 z-[70] grid w-[calc(100vw-32px)] max-w-sm -translate-x-1/2 -translate-y-1/2 gap-4 rounded-xl bg-surface p-5 shadow-lg animate-dialog-in">
          <div className="grid gap-1">
            <AlertDialog.Title className="text-lg font-semibold">{t('form.discardTitle')}</AlertDialog.Title>
            <AlertDialog.Description className="text-sm text-muted">{t('form.discardBody')}</AlertDialog.Description>
          </div>
          <div className="flex flex-wrap justify-end gap-2">
            <Button variant="danger" onClick={() => { discarded.current = true; onDiscard() }}>{t('form.discard')}</Button>
            <AlertDialog.Cancel asChild><Button variant="primary">{t('form.keepEditing')}</Button></AlertDialog.Cancel>
          </div>
        </AlertDialog.Content>
      </AlertDialog.Portal>
    </AlertDialog.Root>
  )
}

/** While a form holds typing: the browser's Back and Forward, and a link inside the dialog, ask first. Code that navigates after a
 *  successful save is not a person leaving and is never stopped. Mounted only while dirty (a router takes one blocker at a time). */
function LeaveGuard({ close }: { close: () => void }) {
  useDialogGuardUp()
  const back = useBlocker(useCallback<BlockerFunction>(({ historyAction }) => historyAction === 'POP', []))
  const location = useLocation()
  const navigate = useNavigate()
  const base = useHref('/').replace(/\/$/, '')
  const [link, setLink] = useState<string | null>(null)
  const leftFrom = useRef<string | null>(null)
  useEffect(() => {
    const onClick = (e: MouseEvent) => {
      if (e.defaultPrevented) return // a form under this one asks already
      if (e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return // a new tab leaves the form as it is
      const a = e.target instanceof Element ? e.target.closest('a[href]') : null
      if (!(a instanceof HTMLAnchorElement) || !a.closest('[role="dialog"]') || a.target === '_blank' || a.hasAttribute('download') || a.origin !== window.location.origin) return
      if (a.getAttribute('href')!.startsWith('#')) return
      e.preventDefault()
      e.stopPropagation()
      const path = base && a.pathname.startsWith(`${base}/`) ? a.pathname.slice(base.length) : a.pathname
      setLink(path + a.search + a.hash)
    }
    document.addEventListener('click', onClick, true)
    return () => document.removeEventListener('click', onClick, true)
  }, [base])
  // Back was let through: the form closes once the page has moved, if it is still there
  useEffect(() => {
    if (leftFrom.current !== null && leftFrom.current !== location.key) { leftFrom.current = null; close() }
  }, [location.key, close])
  if (back.state === 'blocked') return <DiscardConfirm onKeep={() => back.reset()} onDiscard={() => { leftFrom.current = location.key; back.proceed() }} />
  if (link !== null) return <DiscardConfirm onKeep={() => setLink(null)} onDiscard={() => { setLink(null); close(); void navigate(link) }} />
  return null
}

/** The guard of a form that holds unsaved typing. `requestClose` is what every way of closing calls (Esc, a press outside, X,
 *  Cancel): it closes at once when `dirty` is false, and asks first when it is true. Draw `confirm` beside the form. `Dialog` uses
 *  it by itself (see `dirty` on DialogContent); a `Drawer` calls it. */
export function useDiscardGuard(dirty: boolean, close: () => void, /** Asked at the moment of closing, when `dirty` may be behind. */ still?: () => boolean): { requestClose: () => void; confirm: ReactNode } {
  const router = useContext(DataRouterContext)
  const [asking, setAsking] = useState(false)
  if (asking && !dirty) setAsking(false) // saved meanwhile: nothing left to ask about
  useEffect(() => {
    if (!dirty) return
    const warn = (e: BeforeUnloadEvent) => e.preventDefault() // reload and closing the tab: the browser asks in its own words
    window.addEventListener('beforeunload', warn)
    return () => window.removeEventListener('beforeunload', warn)
  }, [dirty])
  const latest = useRef(close)
  useEffect(() => { latest.current = close })
  const stable = useCallback(() => latest.current(), [])
  return {
    requestClose: () => { if (still ? still() : dirty) setAsking(true); else close() },
    confirm: (
      <>
        {dirty && router ? <LeaveGuard close={stable} /> : null}
        {asking ? <DiscardConfirm onKeep={() => setAsking(false)} onDiscard={() => { setAsking(false); close() }} /> : null}
      </>
    ),
  }
}

/** Whether a form's values differ from the ones it opened with: what `dirty` takes. Typing a value back to what it was is no change. */
export function useChanged(...values: unknown[]): boolean {
  const now = JSON.stringify(values)
  const [first] = useState(now)
  return now !== first
}

type TypedField = HTMLInputElement | HTMLTextAreaElement | HTMLSelectElement
const typedField = (t: EventTarget | null): TypedField | null =>
  (t instanceof HTMLTextAreaElement || t instanceof HTMLSelectElement || (t instanceof HTMLInputElement && !['search', 'checkbox', 'radio'].includes(t.type) && t.getAttribute('role') !== 'searchbox') ? t : null)

type Watched = { target: EventTarget; currentTarget: Element }
/** The field typed in, when it is of this dialog: React also sends it the events of a dialog opened from it, which has its own guard. */
const ownField = (e: Watched) => (e.currentTarget.contains(e.target as Node) ? typedField(e.target) : null)

type Dirty = { /** A form says itself whether it is dirty (null: it is gone). */ report: (id: string, dirty: boolean | null) => void
  /** The dialog's action was done: what is typed is sent. */ done: () => void
  /** On the dialog's content: they see typing in a form that says nothing itself. */ watch: { onFocusCapture: (e: Watched) => void; onInputCapture: (e: Watched) => void } }
const DirtyCtx = createContext<Dirty | null>(null)

/** A form inside a dialog or drawer says whether it holds unsaved typing. A form that says nothing is watched: a field typed in and not
 *  put back counts. Say it when that is not right: ticks and pickers count too, or what is typed is kept (`false`). */
export function useDialogDirty(dirty: boolean | undefined) {
  const report = useContext(DirtyCtx)?.report
  const id = useId()
  useEffect(() => {
    if (!report || dirty === undefined) return
    report(id, dirty)
    return () => report(id, null)
  }, [report, id, dirty])
}

/** What `Dialog` and `Drawer` share: every way of closing them asks first over unsaved typing. */
export function useCloseGuard(open: boolean, close: () => void) {
  const [said, setSaid] = useState<Readonly<Record<string, boolean>>>({})
  const [typed, setTyped] = useState(false)
  const [first] = useState(() => new Map<TypedField, string>()) // each field's value when the person came to it
  const stillTyped = useCallback(() => [...first].some(([el, v]) => el.isConnected && el.value !== v), [first])
  const [ctx] = useState<Dirty>(() => ({
    report: (id, dirty) => setSaid((m) => { const n = { ...m }; if (dirty === null) delete n[id]; else n[id] = dirty; return n }),
    done: () => { first.clear(); setTyped(false) },
    watch: {
      onFocusCapture: (e) => { const el = ownField(e); if (el && !first.has(el)) first.set(el, el.value) },
      onInputCapture: (e) => { if (ownField(e)) setTyped([...first].some(([el, v]) => el.isConnected && el.value !== v)) },
    },
  }))
  useEffect(() => { if (!open) ctx.done() }, [open, ctx])
  const own = Object.values(said)
  const byForm = own.length > 0
  const guard = useDiscardGuard(open && (byForm ? own.some(Boolean) : typed), close, () => (byForm ? own.some(Boolean) : stillTyped()))
  return { ...guard, ctx }
}
export const CloseGuardProvider = DirtyCtx.Provider
export const useTypingWatch = () => useContext(DirtyCtx)?.watch

/** Radix's dialog root, which asks before it closes over unsaved typing. A close the code does itself (after a save) never asks:
 *  only what goes through `onOpenChange` does, so a Cancel button is a `DialogClose`. */
export function Dialog({ open: openProp, defaultOpen = false, onOpenChange, ...props }: ComponentProps<typeof DialogPrimitive.Root>) {
  const [inner, setInner] = useState(defaultOpen)
  const open = openProp ?? inner
  const set = (o: boolean) => { setInner(o); onOpenChange?.(o) }
  const guard = useCloseGuard(open, () => set(false))
  return (
    <DirtyCtx.Provider value={guard.ctx}>
      <DialogPrimitive.Root {...props} open={open} onOpenChange={(o) => { if (o) set(true); else guard.requestClose() }} />
      {guard.confirm}
    </DirtyCtx.Provider>
  )
}
export const DialogTrigger = DialogPrimitive.Trigger
/** Cancel and Close: pressing it does not move focus off the field, so the press never shows a field's format error on the way out. */
export function DialogClose(props: ComponentProps<typeof DialogPrimitive.Close>) {
  return <DialogPrimitive.Close {...cancelProps} {...props} />
}

/** A press on a message (a toast) over an open dialog is not a press outside it: the dialog stays. */
export const keepUnderMessage = (e: { target: EventTarget | null; detail?: { originalEvent?: Event }; preventDefault: () => void }) => {
  const at = e.detail?.originalEvent?.target ?? e.target
  if (at instanceof Element && at.closest('[data-sonner-toaster]')) e.preventDefault()
}

/** `description`: one short line (about 12 words); a long explanation goes into `info` (ⓘ next to the heading, #824). */
export function DialogContent({ className, children, title, description, info, wide, onOpenAutoFocus, onCloseAutoFocus, dirty, ...props }: ComponentProps<typeof DialogPrimitive.Content> & { title: string; description?: ReactNode; info?: ReactNode; wide?: boolean
  /** The form holds unsaved typing: Esc, a press outside, X and Cancel ask before closing. Left out: typing in its fields is seen by
   *  itself (see useDialogDirty); `false`: it never asks. */
  dirty?: boolean }) {
  const { t } = useTranslation()
  useDialogDirty(dirty)
  const watch = useTypingWatch()
  // A dialog opened by state (no DialogTrigger): Radix does not know where to return focus when it closes.
  // Remember the element that had focus when it opened and return focus to it (WCAG 2.4.3). It is read when the content opens, not
  // when this component first renders: `<Dialog open={x}><DialogContent>` renders it long before the dialog is opened.
  // A field with autoFocus inside it has taken focus by then, and Radix then sends no open event at all: the element that had focus
  // at first render is the opener in that case.
  const [first] = useState(() => (typeof document !== 'undefined' ? (document.activeElement as HTMLElement | null) : null))
  const opener = useRef<HTMLElement | null>(null)
  return (
    <DialogPrimitive.Portal>
      {/* a press outside keeps the focus in the field, as Cancel does */}
      <DialogPrimitive.Overlay onMouseDown={(e) => e.preventDefault()} className="fixed inset-0 z-40 bg-scrim animate-fade data-[state=closed]:animate-fade-out" />
      <DialogPrimitive.Content
        onInteractOutside={keepUnderMessage}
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
        {...watch}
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
        <DialogClose className="absolute right-2 top-2 grid size-10 place-items-center rounded-md text-faint hover:bg-sunken hover:text-ink sm:right-3 sm:top-3 sm:size-8" aria-label={t('close')}>
          <X className="size-4" />
        </DialogClose>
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
  const done = useContext(DirtyCtx)?.done
  const sent = !!shown && shown.tone !== 'danger'
  useEffect(() => { if (sent) done?.() }, [sent, done])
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
        onInteractOutside={keepUnderMessage}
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
