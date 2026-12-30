import type { MouseEvent, ReactNode } from 'react'
import { MoreHorizontal } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuSeparator, DropdownMenuTrigger } from '@/components/ui/dropdown-menu'
import { cn } from '@/lib/utils'
import { hasSelection } from './DataTable'

// The resource list of a settings page (alert channels, feeds, AI models): a short list of things that are each set up once, one
// hairline row per thing. A row reads left to right: its name and one muted line (where it sends, its kind), its state as a dot and
// words, one value (the last delivery, the last fetch, the use this month), then its switch and its "…" menu. A click on the row opens
// its drawer with the detail and the edit form; a row whose text is being selected does not open. The name is the row's button, so
// the keyboard reaches every row the same way. In a narrow list (a phone, a card beside two menus) the state and the value go under the
// name and the switch stays beside it: the row follows the list's own width, never the window's.

/** The frame of a resource list: a bordered surface, rows divided by hairlines. `label` names the list for a screen reader. */
export function ResourceList({ label, id, children, className }: { label: string; id?: string; children: ReactNode; className?: string }) {
  return <ul id={id} aria-label={label} className={cn('@container grid divide-y divide-rule overflow-hidden rounded-lg border border-rule bg-surface', className)}>{children}</ul>
}

/**
 * One row of a ResourceList.
 *   title     the thing's name; with `onOpen` it is a button that opens the drawer (`openLabel` names it for a screen reader, so it
 *             holds the name: a tag beside the name goes in `badges`, outside the button, or the button's name would not contain its text)
 *   badges    small tags after the name (where it runs, approvals)
 *   sub       one short muted line under the name (where it sends, its kind and licence)
 *   state     its state: a StateDot
 *   value     one quiet value on the right (a time, a count), tabular
 *   control   the row's switch (it saves at once); `menu` the "…" menu (RowMenu)
 *   off       a thing that is turned off or not set up: its name dims
 *   children  a line under the row that needs the reader now (a failed test's reason, a missing key), indented to the name
 */
export function ResourceRow({ id, title, badges, sub, state, value, control, menu, onOpen, openLabel, off = false, children }: {
  id?: string; title: ReactNode; badges?: ReactNode; sub?: ReactNode; state?: ReactNode; value?: ReactNode; control?: ReactNode; menu?: ReactNode
  onOpen?: () => void; openLabel?: string; off?: boolean; children?: ReactNode
}) {
  // the row's own click: not when the reader ends a text selection on it, nor on a control inside it (they stop it themselves)
  const open = onOpen ? (e: MouseEvent) => { if (!hasSelection() && !(e.target as HTMLElement).closest('button, a, input, select, label, [role="switch"], [role="menuitem"]')) onOpen() } : undefined
  return (
    <li className={cn('group grid gap-1.5 px-4 py-2.5', onOpen && 'cursor-pointer hover:bg-subtle')} onClick={open}>
      <div className="flex min-h-7 flex-wrap items-center gap-x-4 gap-y-1.5 @xl:flex-nowrap">
        <div className="grid min-w-0 flex-1 basis-40 gap-0.5 @xl:basis-56">
          <span className="flex min-w-0 flex-wrap items-center gap-x-2 gap-y-1">
            {onOpen ? (
              <button id={id} type="button" onClick={onOpen} aria-label={openLabel} className={cn('w-fit text-left text-sm font-medium text-ink [overflow-wrap:anywhere] underline-offset-4 outline-none hover:underline focus-visible:underline focus-visible:ring-2 focus-visible:ring-focus rounded-xs', off && 'text-muted')}>{title}</button>
            ) : <span id={id} className={cn('text-sm font-medium text-ink [overflow-wrap:anywhere]', off && 'text-muted')}>{title}</span>}
            {badges}
          </span>
          {sub ? <span className="text-meta text-faint [overflow-wrap:anywhere]">{sub}</span> : null}
        </div>
        {state || value ? (
          <div className="order-last flex min-w-0 basis-full items-center gap-4 @xl:order-none @xl:w-[19rem] @xl:shrink-0 @xl:basis-auto">
            {/* no state: its column is kept only in the wide row, so the value starts under the name in the narrow one */}
            <span className="min-w-0 empty:hidden @xl:w-36 @xl:empty:block">{state}</span>
            {value ? <span className="min-w-0 truncate text-meta text-faint tabular-nums @xl:ml-auto @xl:text-right">{value}</span> : null}
          </div>
        ) : null}
        {control || menu ? (
          <div className="ml-auto flex shrink-0 items-center gap-1.5">
            {control}
            {menu ?? (control ? <span aria-hidden className="size-8" /> : null)}
          </div>
        ) : null}
      </div>
      {children ? <div className="min-w-0 text-meta">{children}</div> : null}
    </li>
  )
}

export type RowMenuItem = { label: string; onSelect: () => void; disabled?: boolean; title?: string; danger?: boolean; icon?: ReactNode }

/** A row's "…" menu: the row's rarer actions (Send test, Edit, Remove). A destructive item comes last, after a separator. */
export function RowMenu({ label, items }: { label: string; items: RowMenuItem[] }) {
  const plain = items.filter((i) => !i.danger)
  const danger = items.filter((i) => i.danger)
  return (
    <DropdownMenu>
      <DropdownMenuTrigger asChild>
        <Button size="icon" variant="ghost" className="size-8 text-faint" aria-label={label} title={label}><MoreHorizontal /></Button>
      </DropdownMenuTrigger>
      {/* back to the trigger only when focus has nowhere else to be: an item that opened a drawer or a dialog keeps it there */}
      <DropdownMenuContent align="end" onCloseAutoFocus={(e) => { const a = document.activeElement; if (a && a !== document.body && a.closest('[role="dialog"], [role="alertdialog"]')) e.preventDefault() }}>
        {plain.map((i) => <DropdownMenuItem key={i.label} disabled={i.disabled} title={i.title} onSelect={i.onSelect}>{i.icon}{i.label}</DropdownMenuItem>)}
        {plain.length && danger.length ? <DropdownMenuSeparator /> : null}
        {danger.map((i) => <DropdownMenuItem key={i.label} danger disabled={i.disabled} title={i.title} onSelect={i.onSelect}>{i.icon}{i.label}</DropdownMenuItem>)}
      </DropdownMenuContent>
    </DropdownMenu>
  )
}
