import { Fragment, isValidElement, useEffect, useLayoutEffect, useRef, useState, useSyncExternalStore, type ReactNode, type RefObject } from 'react'
import { useTranslation } from 'react-i18next'
import {
  flexRender, getCoreRowModel, getFilteredRowModel, getPaginationRowModel, getSortedRowModel, useReactTable,
  type ColumnDef, type SortingState, type Row,
} from '@tanstack/react-table'
import { ArrowDown, ArrowUp, ChevronsUpDown } from 'lucide-react'
import { Select } from '@/components/ui/input'
import { Button } from '@/components/ui/button'
import { cn } from '@/lib/utils'
import { ListFooter, ListSummary, ListToolbar } from './ListParts'
import { EmptyState } from './States'
import { Pager, RangeText } from './Pager'
import { Settling } from './Settling'
import { decodeSort, encodeSort, listKey, useListParams, type ListParams } from './listParams'

export type { ColumnDef }

const GROUP = '_group'
const NARROW = '(max-width: 767px)'
/** A row that needs a look carries a 3 px bar of its tone at the leading edge (docs/UI.md §5). */
const TONE_BAR = { danger: 'shadow-[inset_2px_0_0_var(--exploited)]', warn: 'shadow-[inset_2px_0_0_var(--warn-vivid)]' } as const // ui-guard: an inset bar, not a shadow
/**
 * A column's header or cell. `flexRender` mounts a function as a component of its own, and the columns of most pages are written
 * inline (a new function on every render of the page), so every cell was a new component type on each render: React rebuilt every
 * cell, a button found on screen was replaced before it was clicked and focus inside a cell was lost. Called here, the function is the
 * body of this one stable component, so a cell keeps its nodes and state across renders.
 */
function Flex<C extends object>({ of, ctx }: { of: unknown; ctx: C }) {
  if (typeof of === 'function' && !(of.prototype as { isReactComponent?: unknown } | undefined)?.isReactComponent) return (of as (c: C) => ReactNode)(ctx)
  return flexRender(of as Parameters<typeof flexRender<C>>[0], ctx)
}

/** Text is selected in the page (a drag over a row): the click that ends it must not open the row. */
export const hasSelection = () => typeof window !== 'undefined' && (window.getSelection?.()?.toString().length ?? 0) > 0

/** The narrowest box a table with a list form is still a table in, in rem (576 px): under it the columns are a few letters wide. */
const LIST_BELOW = 36

/** The list's own width is under `rem` (a size container query, read by a ResizeObserver: the layout is chosen in React, so only one
 *  of the two is built). Off without `rem` or where the browser has no ResizeObserver. */
function useNarrowBox(box: RefObject<HTMLElement | null>, rem: number | undefined) {
  const [narrow, setNarrow] = useState(false)
  // before the first paint: a narrow page never shows the table for a moment
  useLayoutEffect(() => {
    const el = box.current
    if (!rem || !el || typeof ResizeObserver === 'undefined') return
    // 0: nothing is laid out yet, or the panel is hidden
    const read = (width: number) => setNarrow(width > 0 && width < rem * (parseFloat(getComputedStyle(document.documentElement).fontSize) || 16))
    read(el.clientWidth)
    const ro = new ResizeObserver(([e]) => { if (e) read(e.contentRect.width) })
    ro.observe(el)
    return () => ro.disconnect()
  }, [box, rem])
  return narrow
}

function useNarrow() {
  return useSyncExternalStore(
    (l) => { if (typeof matchMedia === 'undefined') return () => {}; const m = matchMedia(NARROW); m.addEventListener('change', l); return () => m.removeEventListener('change', l) },
    () => typeof matchMedia !== 'undefined' && matchMedia(NARROW).matches,
    () => false,
  )
}

/**
 * The table is the main component (FRONTEND §3): 40px rows, sticky header, sorting, text filter, 50 per page.
 * `rowTone` paints a left border on rows that need attention (for example "You have it" + being exploited).
 * Every list with rows has a search box in its toolbar (search and filters left, the list's actions right) and, when it pages, a
 * footer under it: "1–50 of 497" left, ‹ Page 1 of 10 › and the page size right. The search, the page and the size live in the URL
 * under `urlKey`, so back, reload and a shared link keep them. A list of cards (`list`) goes through the same search and pager: its columns name what the search reads.
 */
export function DataTable<T>({ data, columns, filterPlaceholder, onRowClick, rowTone, empty, emptyFiltered, filtered, onClearFilters, toolbar, pageSize = 50, initialSort, group, caption, mobileRow, listBelow, list: listRow, sortSelect, hiddenColumns, fillColumn, search = true, urlKey, resetPageOn, server, summary, actions, settling }: {
  data: T[]
  columns: ColumnDef<T, any>[] // eslint-disable-line @typescript-eslint/no-explicit-any
  filterPlaceholder?: string
  onRowClick?: (row: T) => void
  rowTone?: (row: T) => 'danger' | 'warn' | undefined
  /** "Nothing yet". An <EmptyState> takes the table's place under the toolbar, which stays: a list never trades its search,
   *  filters and actions for its empty state (docs/UI.md §5, §6). Anything else (a line of text, a span with an ⓘ) is drawn in
   *  the table's body. */
  empty?: ReactNode
  /** docs/UI.md §6: shown instead of `empty` when filters hide every row, the table's own text filter or the page's (`filtered`).
   *  Default: "No rows match these filters." and a "Clear filters" button. */
  emptyFiltered?: ReactNode
  /** The page filtered `data` itself (a segment, a select, its own search): an empty table then means "no match", not "nothing yet". */
  filtered?: boolean
  /** Clears the page's filters; the default empty-filtered state calls it from "Clear filters" (the table's own filter is cleared too). */
  onClearFilters?: () => void
  toolbar?: ReactNode
  pageSize?: number
  initialSort?: SortingState
  /** Rows in groups with a heading each: `of` numbers a row's group (lower first), and the person's sort orders within a group.
   *  `count` is how many rows of the group the search and filters leave, on every page. */
  group?: { of: (row: T) => number; label: (group: number, count: number) => ReactNode }
  caption: string
  /** Narrow screen (< 768 px): show a list instead of the table. The content handles its own links/buttons; filtering, sorting and paging are shared. */
  mobileRow?: (row: T) => ReactNode
  /** With `mobileRow`: the list is also used while the table's own width is under this many rem (a narrow content area: Settings
   *  beside its menu, a side panel open), not only on a phone. Default 36; a table of many or wordy columns names more. */
  listBelow?: number
  /** Every width: show the rows as a list of these items instead of a table (a list of cards with their own buttons). The columns
   *  are then not drawn: they name the text the search reads (an `accessorFn` returning a string) and the sort. */
  list?: (row: T) => ReactNode
  /** "Sort by" select on the table (every width): sortable columns have a text heading, hidden columns included, each in the direction of its first click.
   *  A narrow screen has no column headers to click; a hidden column can only be sorted from here. Turned on per page (#825: the finding list sorts by CVSS). */
  sortSelect?: boolean
  /** A column only for sorting (through `sortSelect`), not shown: its value is already in the cell of another column (#825: CVSS under the risk level). */
  hiddenColumns?: string[]
  /** The column that takes the width the others leave and cuts its content to it (the cell must truncate or wrap), so a long value
   *  never widens the table past its container. */
  fillColumn?: string
  /** false: the page has a search of its own for this list (it filters `data` itself), so the table shows none. */
  search?: boolean
  /** The list's key in the URL query (`<key>.q`, `<key>.page`, `<key>.size`); default: from the caption. */
  urlKey?: string
  /** A value of the page's own filters: when it changes the list goes back to page 1. */
  resetPageOn?: unknown
  /** The server pages the list: `data` is one page, `total` the rows of every page, and `list` (the page's useListParams) the page
   *  and size the page asked for. No search, sort or filter of the table's own: they would act on one page only. */
  server?: { total: number; list: ListParams; max?: number }
  /** The list's one count line under its toolbar (ListSummary: "7 devices, 16 open findings"); its `data-count` is the list's URL key. */
  summary?: ReactNode
  /** The buttons that act on the list (Add target, Export CSV), at the right end of its toolbar, the primary one last. */
  actions?: ReactNode
  /** A server-answered list (keepPreviousData): pass the query's `isPlaceholderData`. The rows of the last answer then dim under
   *  a moving line while a new filter's or page's answer is awaited (Settling). A background re-read is not one. */
  settling?: boolean
}) {
  const { t } = useTranslation()
  const own = useListParams(urlKey ?? listKey(caption))
  const list = server?.list ?? own
  // The sort is the list's (URL) state too, so a list that is rebuilt (a refetch, a tab change, a reload) keeps its order
  const sorting: SortingState = list.sort ? decodeSort(list.sort) : (initialSort ?? [])
  const setSorting = (next: SortingState | ((o: SortingState) => SortingState)) => {
    const n = typeof next === 'function' ? next(sorting) : next
    const code = encodeSort(n)
    list.set({ sort: code === encodeSort(initialSort ?? []) ? '' : code, page: 0 })
  }
  const filter = server || !search ? '' : list.q
  // a size above what the server sends in one page (an old link) reads as the largest it sends
  const size = Math.min(list.size ?? pageSize, server?.max ?? Infinity)
  // The page and size are the list's (URL) state; the server's page is `data` itself (manualPagination)
  const pagination = (pageIndex: number) => ({ pageIndex, pageSize: size })
  // The group is a hidden column that always sorts first
  const all = group ? [{ id: GROUP, accessorFn: group.of, enableGlobalFilter: false } as ColumnDef<T, any>, ...columns] : columns // eslint-disable-line @typescript-eslint/no-explicit-any
  const table = useReactTable({
    data, columns: all, state: { sorting: group ? [{ id: GROUP, desc: false }, ...sorting] : sorting, globalFilter: filter, pagination: pagination(list.page), columnVisibility: Object.fromEntries([GROUP, ...(hiddenColumns ?? [])].map((id) => [id, false])) },
    onSortingChange: setSorting, enableSorting: !server, manualPagination: !!server, autoResetPageIndex: false,
    getCoreRowModel: getCoreRowModel(), getSortedRowModel: getSortedRowModel(), getFilteredRowModel: getFilteredRowModel(), getPaginationRowModel: getPaginationRowModel(),
  })
  const count = server ? server.total : table.getPrePaginationRowModel().rows.length
  const pages = Math.max(1, Math.ceil(count / size))
  // A page beyond the last (a shorter list after a filter, an old link) shows the last page; a column header that reads the shown
  // rows (table.getRowModel(), "Select all on this page") reads that page too
  const page = Math.min(list.page, pages - 1)
  if (page !== list.page) table.setOptions((o) => ({ ...o, state: { ...o.state, pagination: pagination(page) } }))
  const rows = table.getRowModel().rows
  /** The group heading over row `i`, when it starts a group. */
  const heading = (i: number) => {
    if (!group) return null
    const g = group.of(rows[i]!.original)
    return i === 0 || group.of(rows[i - 1]!.original) !== g ? group.label(g, table.getPrePaginationRowModel().rows.filter((r) => group.of(r.original) === g).length) : null
  }
  // A server-paged list asked for a page past the last (an old link, rows that aged out): the server returned none, so ask for the
  // last page instead of showing an empty table under a pager that says otherwise
  // (a total of 0 is a list not loaded yet or emptied, not a page past the end: the page the URL names is kept)
  const pastEnd = !!server && server.total > 0 && list.page > pages - 1 && data.length === 0
  useEffect(() => { if (pastEnd) list.set({ page: pages - 1 }) }, [pastEnd, pages, list])
  // The page's own filters changed: back to page 1
  // (compared by value: a filter object or array rebuilt on every render is the same filter, not a change)
  const resetKey = JSON.stringify(resetPageOn) ?? ''
  const lastReset = useRef(resetKey)
  useEffect(() => {
    if (lastReset.current === resetKey) return
    lastReset.current = resetKey
    if (list.page !== 0) list.set({ page: 0 })
  }, [resetKey, list])
  const top = useRef<HTMLDivElement>(null)
  // The pager sits under the list: a new page starts at the list's top, so the view goes there when that top is above it
  const setPage = (p: number) => {
    list.set({ page: p })
    if ((top.current?.getBoundingClientRect().top ?? 0) < 0) top.current?.scrollIntoView?.({ block: 'start', behavior: 'smooth' })
  }
  const setSize = (n: number) => list.set({ size: n === pageSize ? undefined : n, page: 0 })
  const sizeChanged = list.size !== undefined && list.size !== pageSize
  const paged = pages > 1 || sizeChanged
  // Every list has its search box, also when it is empty or nothing matches: a person finds the search in the same place on every
  // list, however long it is, and the toolbar does not jump when the last row goes. A list the server pages searches on the server,
  // with the page's own box.
  const showSearch = !server && search
  const noMatch = filtered || (data.length > 0 && !!filter)
  const clear = () => { list.set({ q: '', page: 0 }); onClearFilters?.() }
  const none = noMatch
    ? (emptyFiltered ?? (
      <span className="inline-flex flex-wrap items-center justify-center gap-x-2 gap-y-1">
        {t('table.emptyFiltered')}
        {filter || onClearFilters ? <Button size="sm" variant="link" onClick={clear}>{t('table.clearFilters')}</Button> : null}
      </span>
    ))
    : (empty ?? t('table.empty'))
  // Build only ONE layout (a list on a narrow screen, a table on a wide one): no duplicate buttons in the DOM.
  const narrowScreen = useNarrow()
  const narrowBox = useNarrowBox(top, mobileRow ? (listBelow ?? LIST_BELOW) : undefined)
  const narrow = narrowScreen || narrowBox
  const rowItem = listRow ?? mobileRow
  const asList = !!listRow || (!!mobileRow && narrow)
  // Nothing exists yet and the page gave an empty state of its own: it stands in the table's place, under the toolbar
  const blank = rows.length === 0 && !noMatch && isValidElement(empty) && empty.type === EmptyState
  const sortable = sortSelect ? table.getAllLeafColumns().filter((c) => c.getCanSort() && typeof c.columnDef.header === 'string') : []
  // the empty list keeps the table's name, so the place it fills is still found by it
  const body = blank ? <section aria-label={caption}>{empty}</section> : asList && rowItem ? (
    <ul aria-label={caption} className="grid divide-y divide-rule rounded-lg border border-rule bg-surface">
      {rows.length === 0 ? <li className="px-4 py-6 text-center text-muted">{none}</li> : rows.map((r, i) => {
        const tone = rowTone?.(r.original)
        const title = heading(i)
        return (
          <Fragment key={r.id}>
            {title ? <li className="bg-subtle px-4 py-2 text-sm font-semibold text-ink">{title}</li> : null}
            <li className={cn('px-4 py-3', tone && TONE_BAR[tone])}>{rowItem(r.original)}</li>
          </Fragment>
        )
      })}
    </ul>
  ) : (
    <div className="relative overflow-x-auto rounded-lg border border-rule bg-surface">
      <table className="w-full border-collapse text-sm">
        <caption className="sr-only">{caption}</caption>
        {/* A list of one column (a list of cards) has nothing to name above it: its header is for screen readers only, as a `list` has none */}
        <thead className={cn('bg-subtle text-left', table.getVisibleLeafColumns().length === 1 && 'sr-only')}>
          {table.getHeaderGroups().map((hg) => (
            <tr key={hg.id}>
              {hg.headers.map((h) => {
                const sort = h.column.getIsSorted()
                return (
                  <th key={h.id} scope="col" aria-sort={sort === 'asc' ? 'ascending' : sort === 'desc' ? 'descending' : undefined} className="h-8.5 whitespace-nowrap border-b border-rule px-3 text-caption font-medium text-faint first:pl-4 last:pr-4">
                    {h.isPlaceholder ? null : h.column.getCanSort() ? (
                      <button type="button" className="-mx-1 inline-flex h-7 items-center gap-1 rounded-xs px-1 hover:text-ink aria-[sort]:text-ink" onClick={h.column.getToggleSortingHandler()}>
                        <Flex of={h.column.columnDef.header} ctx={h.getContext()} />
                        {/* one of three marks of one size: the header does not move when a column becomes sorted */}
                        {sort === 'asc' ? <ArrowUp className="size-3" /> : sort === 'desc' ? <ArrowDown className="size-3" /> : <ChevronsUpDown className="size-3 opacity-45" />}
                      </button>
                    ) : <Flex of={h.column.columnDef.header} ctx={h.getContext()} />}
                  </th>
                )
              })}
            </tr>
          ))}
        </thead>
        <tbody>
          {rows.length === 0 ? (
            <tr><td colSpan={columns.length} className="px-3 py-10 text-center text-muted">{none}</td></tr>
          ) : rows.map((r: Row<T>, i) => {
            const tone = rowTone?.(r.original)
            const title = heading(i)
            return (
              <Fragment key={r.id}>
              {title ? <tr className="border-b border-rule bg-subtle"><th colSpan={r.getVisibleCells().length} scope="colgroup" className="px-4 py-2 text-left text-sm font-semibold text-ink">{title}</th></tr> : null}
              <tr
                // A drag that selects text in a row is a selection, not a click: the row opens only on a click without one
                onClick={onRowClick ? () => { if (!hasSelection()) onRowClick(r.original) } : undefined}
                className={cn('h-10 border-b border-rule transition-colors duration-75 last:border-b-0', onRowClick && 'cursor-pointer hover:bg-sunken', tone && TONE_BAR[tone])}
              >
                {r.getVisibleCells().map((c) => <td key={c.id} className={cn('px-3 py-2 align-middle first:pl-4 last:pr-4', c.column.id === fillColumn && 'w-full max-w-0')}><Flex of={c.column.columnDef.cell} ctx={c.getContext()} /></td>)}
              </tr>
              </Fragment>
            )
          })}
        </tbody>
      </table>
    </div>
  )

  return (
    <div ref={top} className="grid scroll-mt-4 gap-3">
      {/* The toolbar: search and filters on the left, the list's actions on the right. The pages are in the footer, never here. */}
      {showSearch || toolbar || actions ? (
        <ListToolbar search={showSearch ? { value: list.q, onChange: (q) => list.set({ q, page: 0 }), label: filterPlaceholder ?? t('table.searchIn', { caption }), placeholder: filterPlaceholder ?? t('table.search') } : undefined}
          actions={actions}>
          {toolbar}
        </ListToolbar>
      ) : null}
      {summary && !blank ? <ListSummary id={urlKey ?? listKey(caption)}>{summary}</ListSummary> : null}
      {sortable.length > 0 && !blank ? (
        <Select className="w-full sm:w-auto sm:max-w-64" aria-label={t('table.sortBy')} value={sorting[0]?.id ?? ''}
          onChange={(e) => { const c = table.getColumn(e.target.value); setSorting(c ? [{ id: c.id, desc: c.getFirstSortDir() === 'desc' }] : []) }}>
          {sorting.length === 0 ? <option value="">{t('table.sortBy')}</option> : null}
          {sortable.map((c) => <option key={c.id} value={c.id}>{t('table.sortOption', { column: c.columnDef.header as string })}</option>)}
        </Select>
      ) : null}
      {settling === undefined ? body : <Settling busy={settling}>{body}</Settling>}
      {/* The footer: where you are in the list on the left ("1–50 of 497"), the pages and the page size on the right */}
      {!blank && (paged || filter || (filtered && count > 0)) ? (
        <ListFooter range={<RangeText page={page} size={size} count={count} total={filter ? data.length : undefined} />}>
          <Pager page={page} pages={pages} onPage={setPage} label={t('table.pages', { caption })} size={size} onSize={setSize} sizeChanged={sizeChanged} maxSize={server?.max} />
        </ListFooter>
      ) : null}
    </div>
  )
}
