import type { ReactNode } from 'react'
import { cn } from '@/lib/utils'

// A plain table for a document that is read on screen and on paper (the security report, a sent report): the hairline frame and the
// quiet header band of ListTable and DataTable, every row shown, no sorting, no pages and no row click. Rows may gather under a band
// (StaticGroup) that names what they share (a device). A narrow screen scrolls the table inside its frame; the frame takes the keyboard
// focus then (WCAG 2.1.1).

export type StaticColumn = { label: string; className?: string }

export function StaticTable({ caption, columns, children, className }: { caption: string; columns: StaticColumn[]; children: ReactNode; className?: string }) {
  return (
    <div tabIndex={0} className={cn('overflow-x-auto rounded-lg border border-rule bg-surface focus-visible:outline-2 focus-visible:outline-accent', className)}>
      <table className="w-full border-collapse text-sm">
        <caption className="sr-only">{caption}</caption>
        <thead>
          <tr className="h-8.5 bg-subtle text-left text-caption text-faint">
            {columns.map((c) => <th key={c.label} scope="col" className={cn('px-4 py-2 font-medium', c.className)}>{c.label}</th>)}
          </tr>
        </thead>
        {children}
      </table>
    </div>
  )
}

/** The rows that share one thing, under a band that names it (`label`: a device and its tags, a count on the right). */
export function StaticGroup({ label, aside, span, children }: { label: ReactNode; aside?: ReactNode; span: number; children: ReactNode }) {
  return (
    <tbody>
      <tr className="border-t border-rule bg-subtle">
        <th scope="rowgroup" colSpan={span} className="px-4 py-2 text-left font-normal">
          <span className="flex flex-wrap items-center justify-between gap-x-4 gap-y-1"><span className="flex min-w-0 flex-wrap items-center gap-2">{label}</span>{aside ? <span className="text-caption text-faint">{aside}</span> : null}</span>
        </th>
      </tr>
      {children}
    </tbody>
  )
}

/** One row; `cells` in the columns' order. */
export function StaticRow({ cells, muted = false }: { cells: { content: ReactNode; className?: string }[]; muted?: boolean }) {
  return (
    <tr className={cn('report-row border-t border-rule', muted && 'text-muted')}>
      {cells.map((c, i) => <td key={i} className={cn('px-4 py-2.5 align-top', c.className)}>{c.content}</td>)}
    </tr>
  )
}
