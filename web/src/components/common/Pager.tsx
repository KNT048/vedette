import { useEffect, useId, useRef, useState, type ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import { Popover } from 'radix-ui'
import { ChevronDown, ChevronLeft, ChevronRight, CornerDownLeft, Search } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { DropdownMenu, DropdownMenuContent, DropdownMenuLabel, DropdownMenuRadioGroup, DropdownMenuRadioItem, DropdownMenuTrigger } from '@/components/ui/dropdown-menu'
import { cn } from '@/lib/utils'

/** The page sizes a list offers; a list's own default is added when it is not one of them. */
export const PAGE_SIZES = [25, 50, 100, 200] as const

/** How long typing rests before a search filters the list. */
export const SEARCH_DEBOUNCE_MS = 250

/** The sizes offered for a list whose default is `size`; `max`: the most rows the list's server sends in one page, so no size is offered
 *  that would show fewer rows than it says ("200" that shows "1–100 of 196"). */
export function pageSizes(size: number, max = Infinity): number[] {
  return [...new Set([...PAGE_SIZES, size])].filter((n) => Number.isFinite(n) && n > 0 && n <= max).sort((a, b) => a - b)
}

/**
 * The pages of a list, as Linear and GitHub draw them, in the footer under the list: ‹ Page 3 of 10 › and "50 per page". The page
 * text opens a small box to jump to any page (Enter jumps; a number out of range goes to the nearest end), the size is a menu.
 * Page numbers are 0-based here, 1-based on screen. Hidden when there is one page and the size is the list's default (`sizeChanged`
 * false): nothing to move to or undo.
 */
export function Pager({ page, pages, onPage, label, size, onSize, sizeChanged, maxSize, className }: {
  page: number
  pages: number
  onPage: (p: number) => void
  label: string
  /** The rows per page and its setter; without them no size menu is shown. */
  size?: number
  onSize?: (n: number) => void
  sizeChanged?: boolean
  /** The most rows the server sends in one page: larger sizes are not offered. */
  maxSize?: number
  className?: string
}) {
  const { t } = useTranslation()
  if (pages <= 1 && !sizeChanged) return null
  const last = pages - 1
  const go = (p: number) => onPage(Math.min(Math.max(0, p), Math.max(0, last)))
  return (
    <nav aria-label={label} className={cn('flex items-center gap-1 text-meta text-muted', className)}>
      {pages > 1 ? (
        <>
          <Button size="icon" variant="ghost" className="size-8 sm:size-7" onClick={() => go(page - 1)} disabled={page === 0} aria-label={t('table.prev')}><ChevronLeft /></Button>
          <PageJump page={page} pages={pages} onJump={go} />
          <Button size="icon" variant="ghost" className="size-8 sm:size-7" onClick={() => go(page + 1)} disabled={page >= last} aria-label={t('table.next')}><ChevronRight /></Button>
        </>
      ) : null}
      {size !== undefined && onSize ? (
        <DropdownMenu>
          <DropdownMenuTrigger asChild>
            <Button size="sm" variant="ghost" className="ml-1 gap-1 tabular-nums">{t('table.perPage', { count: size })}<ChevronDown className="text-faint" /></Button>
          </DropdownMenuTrigger>
          <DropdownMenuContent align="end" className="min-w-36">
            <DropdownMenuLabel>{t('table.size')}</DropdownMenuLabel>
            <DropdownMenuRadioGroup value={String(size)} onValueChange={(v) => onSize(Number(v))}>
              {pageSizes(size, maxSize).map((n) => <DropdownMenuRadioItem key={n} value={String(n)} className="tabular-nums">{n}</DropdownMenuRadioItem>)}
            </DropdownMenuRadioGroup>
          </DropdownMenuContent>
        </DropdownMenu>
      ) : null}
    </nav>
  )
}

/** "Page 3 of 10": a button that opens a small box to type the page to go to. */
function PageJump({ page, pages, onJump }: { page: number; pages: number; onJump: (p: number) => void }) {
  const { t } = useTranslation()
  const id = useId()
  const [open, setOpen] = useState(false)
  const [goTo, setGoTo] = useState('')
  const n = Number.parseInt(goTo, 10)
  return (
    <Popover.Root open={open} onOpenChange={(o) => { setOpen(o); setGoTo('') }}>
      <Popover.Trigger asChild>
        <Button size="sm" variant="ghost" className="px-2 font-normal text-muted tabular-nums">{t('table.page', { page: page + 1, pages })}</Button>
      </Popover.Trigger>
      <Popover.Portal>
        <Popover.Content aria-label={t('table.jumpTitle')} side="top" align="center" sideOffset={6} collisionPadding={12}
          className="z-[60] rounded-lg bg-surface p-2 shadow-md animate-pop data-[state=closed]:animate-pop-out">
          <form noValidate className="flex items-center gap-2" onSubmit={(e) => { e.preventDefault(); if (Number.isFinite(n)) { onJump(n - 1); setOpen(false) } }}>
            <label htmlFor={`${id}-go`} className="text-meta whitespace-nowrap text-muted">{t('table.goTo')}</label>
            <Input id={`${id}-go`} type="number" inputMode="numeric" min={1} max={pages} autoFocus value={goTo} onChange={(e) => setGoTo(e.target.value)}
              placeholder={String(page + 1)} className="w-18 [appearance:textfield] px-2 tabular-nums [&::-webkit-inner-spin-button]:appearance-none" />
            <Button size="icon" type="submit" variant="primary" className="size-8 sm:size-8" disabled={!Number.isFinite(n)} aria-label={Number.isFinite(n) ? t('table.jump', { page: Math.min(Math.max(1, n), pages) }) : t('table.go')}><CornerDownLeft /></Button>
          </form>
        </Popover.Content>
      </Popover.Portal>
    </Popover.Root>
  )
}

/**
 * The search box of a list. It filters as the person types, once typing rests (SEARCH_DEBOUNCE_MS); Enter applies it at once.
 * `value` is the search in force (the list's, often in the URL); a change of it from outside (back, a link) shows in the box.
 */
export function ListSearch({ id, value, onChange, label, placeholder, className }: {
  id?: string
  value: string
  onChange: (q: string) => void
  label: string
  placeholder?: string
  className?: string
}) {
  const [text, setText] = useState(value)
  const [seen, setSeen] = useState(value)
  const timer = useRef<ReturnType<typeof setTimeout> | undefined>(undefined)
  const latest = useRef(onChange)
  useEffect(() => { latest.current = onChange })
  useEffect(() => () => clearTimeout(timer.current), [])
  // The search changed from outside (back, a link, Clear filters): the box shows it
  if (value !== seen) {
    setSeen(value)
    if (value !== text.trim()) setText(value)
  }
  const commit = (v: string) => { clearTimeout(timer.current); if (v.trim() !== value) latest.current(v.trim()) }
  return (
    <div className={cn('relative w-full sm:max-w-xs', className)}>
      <Search aria-hidden className="pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-muted" />
      <Input id={id} type="search" value={text} aria-label={label} placeholder={placeholder ?? label} className="h-9 pl-8 sm:h-8"
        onChange={(e) => {
          const v = e.target.value
          setText(v)
          clearTimeout(timer.current)
          timer.current = setTimeout(() => commit(v), SEARCH_DEBOUNCE_MS)
        }}
        onKeyDown={(e) => { if (e.key === 'Enter') { e.preventDefault(); commit(text) } }} />
    </div>
  )
}

/** "1–50 of 290" (or "1–20 of 35 matching, 290 in all" while a search or a filter narrows the list). */
export function RangeText({ page, size, count, total, children }: { page: number; size: number; count: number; total?: number; children?: ReactNode }) {
  const { t } = useTranslation()
  const from = count === 0 ? 0 : page * size + 1
  const to = Math.min(count, (page + 1) * size)
  const narrowed = total !== undefined && total !== count
  return (
    <p role="status" className="text-meta whitespace-nowrap text-muted tabular-nums">
      {count === 0 && narrowed ? t('table.noneOf', { total })
        : narrowed ? t('table.rangeFiltered', { from, to, count, total })
          : t('table.range', { from, to, count })}
      {children}
    </p>
  )
}
