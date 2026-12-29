import { useState, type ReactNode } from 'react'
import { Dialog as DialogPrimitive } from 'radix-ui'
import { X } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { cn } from '@/lib/utils'
import { CloseGuardProvider, keepUnderMessage, useCloseGuard, useDialogDirty } from '@/components/ui/dialog'

/**
 * The one detail sheet: it slides in from the right over a scrim, 560 px wide, and fills the screen on a phone. Its header stays put
 * while the body scrolls: the title (a CVE id, a device), `headerActions` beside the close button (copy, open the full page), and
 * `meta`, the facts the row already showed (severity, urgency, device). Focus is trapped inside, Esc and the scrim close it, and
 * focus goes back to the row that opened it. Each fact appears once: the header holds what identifies the item, the sections add.
 */
export function Drawer({ open, onOpenChange, title, label, meta, headerActions, footer, children, className, wide = false, initialFocus, dirty }: {
  open: boolean; onOpenChange: (open: boolean) => void; title: ReactNode; label?: string; meta?: ReactNode; headerActions?: ReactNode
  footer?: ReactNode; children: ReactNode; className?: string
  /** 880 px instead of 560: for a catalogue or a form of several sections browsed beside the page. */
  wide?: boolean
  /** The id of the field that takes focus when the drawer opens (the field that needs the reader), instead of the first one. */
  initialFocus?: string
  /** As `dirty` of DialogContent: whether the form holds unsaved typing; left out, typing in its fields is seen by itself. */
  dirty?: boolean
}) {
  const { t } = useTranslation()
  // A drawer opened by state (no trigger): remember the element that had focus when it opened and return focus to it (WCAG 2.4.3),
  // as DialogContent does, so a "+ New …" option or a row's button gets focus back.
  const active = () => (typeof document !== 'undefined' ? (document.activeElement as HTMLElement | null) : null)
  const [opener, setOpener] = useState(() => (open ? active() : null))
  const [wasOpen, setWasOpen] = useState(open)
  if (open !== wasOpen) { setWasOpen(open); if (open) setOpener(active()) } // adjust state to a new prop during render
  const guard = useCloseGuard(open, () => onOpenChange(false))
  return (
    <CloseGuardProvider value={guard.ctx}>
    <Says dirty={dirty} />
    <DialogPrimitive.Root open={open} onOpenChange={(o) => { if (o) onOpenChange(true); else guard.requestClose() }}>
      <DialogPrimitive.Portal>
        <DialogPrimitive.Overlay className="fixed inset-0 z-40 bg-scrim animate-fade data-[state=closed]:animate-fade-out" />
        <DialogPrimitive.Content data-drawer="" {...guard.ctx.watch} onInteractOutside={keepUnderMessage} aria-describedby={undefined} aria-label={label}
          onCloseAutoFocus={(e) => { if (opener && opener !== document.body && document.contains(opener)) { e.preventDefault(); opener.focus() } }}
          onOpenAutoFocus={(e) => { const el = initialFocus ? document.getElementById(initialFocus) : null; if (el) { e.preventDefault(); el.focus() } }}
          className={cn('fixed inset-0 z-50 flex flex-col bg-surface shadow-lg outline-none animate-sheet-in data-[state=closed]:animate-sheet-out sm:inset-y-2 sm:right-2 sm:left-auto sm:w-[min(560px,calc(100vw-16px))] sm:rounded-xl', wide && 'sm:w-[min(880px,calc(100vw-16px))]', className)}>
          <header className="flex-none border-b border-rule px-5 pt-4 pb-3.5">
            <div className="flex items-center gap-1.5">
              <DialogPrimitive.Title className="min-w-0 truncate text-lg font-semibold text-ink">{title}</DialogPrimitive.Title>
              {headerActions}
              <DialogPrimitive.Close className="ml-auto grid size-8 shrink-0 place-items-center rounded-md text-faint hover:bg-sunken hover:text-ink" aria-label={t('close')}>
                <X aria-hidden className="size-4" />
              </DialogPrimitive.Close>
            </div>
            {meta ? <div className="mt-2.5 flex flex-wrap items-center gap-3">{meta}</div> : null}
          </header>
          <div className="min-h-0 flex-1 overflow-y-auto overscroll-contain">{children}</div>
          {footer ? <footer className="flex flex-none flex-wrap items-center justify-end gap-2 border-t border-rule px-5 py-3">{footer}</footer> : null}
        </DialogPrimitive.Content>
      </DialogPrimitive.Portal>
    </DialogPrimitive.Root>
    {guard.confirm}
    </CloseGuardProvider>
  )
}

function Says({ dirty }: { dirty?: boolean }) {
  useDialogDirty(dirty)
  return null
}

/** One part of a drawer's body, under a quiet heading; parts are divided by hairlines. */
export function DrawerSection({ title, children, className }: { title: string; children: ReactNode; className?: string }) {
  return (
    <section className={cn('px-5 pt-4.5 pb-5 [&+&]:border-t [&+&]:border-rule last:pb-8', className)}>
      <h3 className="mb-2.5 text-meta font-medium text-faint">{title}</h3>
      {children}
    </section>
  )
}

/** Label and value pairs inside a drawer, on hairlines. */
export function DrawerFacts({ items }: { items: { label: string; value: ReactNode }[] }) {
  return (
    <dl className="grid">
      {items.map((it) => (
        <div key={it.label} className="grid grid-cols-[112px_minmax(0,1fr)] gap-3 py-1.75 sm:grid-cols-[136px_minmax(0,1fr)] [&+&]:border-t [&+&]:border-rule">
          <dt className="text-faint">{it.label}</dt>
          <dd className="flex min-w-0 flex-wrap items-center gap-2 text-ink">{it.value}</dd>
        </div>
      ))}
    </dl>
  )
}
