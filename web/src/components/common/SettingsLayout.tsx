import type { ReactNode } from 'react'
import { cn } from '@/lib/utils'
import { useUnsaved } from '@/lib/unsaved'
import { useDialogDirty } from '@/components/ui/dialog'
import { InfoTip } from './InfoTip'

// The settings page template: each group of settings is a row with its title and one line on the left and its controls on the right,
// the rows divided by hairlines. A form of such rows saves through one SaveBar that sticks to the bottom of the view while something
// changed, so Save is always in reach and never repeated per group.
// The two columns follow the card's own width, never the window's: beside the main menu and the settings menu a card is 460 px wide in
// a window of 1024 px. The controls sit beside the title only where 480 px are left for them (a card of 50rem); in a narrower card they
// go under it and get its whole width. The controls' column is a container too: what stands in it uses `@md:`, never `sm:`.

/** A frame around the groups of one settings form. */
export function SettingsGroups({ label, children, className }: { label?: string; children: ReactNode; className?: string }) {
  return <div aria-label={label} className={cn('grid divide-y divide-rule rounded-lg border border-rule bg-surface', className)}>{children}</div>
}

/** One group: its title, one short line and an optional ⓘ on the left, its controls on the right. `id` is a deep-link target. */
export function SettingsGroup({ id, title, description, info, aside, children }: {
  id?: string; title: string; description?: ReactNode; info?: ReactNode; /** A quiet fact under the description (a count, a link). */ aside?: ReactNode; children: ReactNode
}) {
  return (
    <section id={id} data-settings-group="" aria-labelledby={id ? `${id}-title` : undefined} className="@container scroll-mt-24">
      <div className="grid gap-4 px-4 py-5 sm:px-5 @min-[50rem]:grid-cols-[minmax(0,15rem)_minmax(0,1fr)] @min-[50rem]:gap-8">
        <div className="grid content-start gap-1">
          <div className="flex items-center gap-1">
            <h2 id={id ? `${id}-title` : undefined} className="text-sm font-semibold text-ink">{title}</h2>
            {info ? <InfoTip topic={title}>{info}</InfoTip> : null}
          </div>
          {description ? <p className="text-meta text-muted">{description}</p> : null}
          {aside ? <div className="mt-1 text-meta">{aside}</div> : null}
        </div>
        <div className="@container grid min-w-0 grid-cols-[minmax(0,1fr)] content-start gap-4">{children}</div>
      </div>
    </section>
  )
}

/** "Unsaved changes" beside the Save of a small form of the page that has no SaveBar. While it shows, leaving the page or its tab asks first. */
export function Unsaved({ children, className }: { children: ReactNode; className?: string }) {
  useUnsaved(true)
  useDialogDirty(true) // in a drawer, closing it loses the change too
  return <span className={cn('text-meta text-muted', className)}>{children}</span>
}

/** The bar that holds a form's Save: it sticks to the bottom of the view while the form has changes (`dirty`), and sits quietly at
 *  the end of the form otherwise. `status` says what blocks the save or what changed; `actions` holds Save (and Discard). `error`
 *  is why the save did not happen: it shows here, beside the button that was pressed, never elsewhere in the form. While `dirty`, leaving
 *  the page or its tab asks first (UnsavedGuard). The bar is a direct child of the form's outer box: in a wrapper of its own it cannot stick. */
export function SaveBar({ dirty, status, error, actions }: { dirty: boolean; status?: ReactNode; error?: ReactNode; actions: ReactNode }) {
  useUnsaved(dirty)
  return (
    <div data-save-bar="" className={cn('z-10 -mx-1 flex flex-wrap items-center justify-between gap-x-4 gap-y-2 rounded-lg px-4 py-3 transition-shadow',
      dirty ? 'sticky bottom-3 border border-transparent bg-surface shadow-md' : 'border border-transparent')}>
      {error ? <p role="alert" className="basis-full text-sm text-danger">{error}</p> : null}
      <div role="status" className="min-w-0 text-meta text-muted">{status}</div>
      <div className="flex flex-wrap items-center gap-2">{actions}</div>
    </div>
  )
}
