import { useEffect, useMemo, useRef, useState, type ComponentProps, type KeyboardEvent } from 'react'
import { Popover } from 'radix-ui'
import { CalendarDays, ChevronLeft, ChevronRight } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { dayOf, fmtDate } from '@/lib/format'
import { cn } from '@/lib/utils'
import { field, useFieldAria } from './input'

// A calendar day is 'YYYY-MM-DD' everywhere here (the value of the old <input type="date">, what the API takes). The arithmetic runs on
// UTC midnights, so no zone or daylight-saving change moves a day.
const DAY = /^(\d{4})-(\d{2})-(\d{2})$/
const pad = (n: number) => String(n).padStart(2, '0')
const iso = (y: number, m: number, d: number) => `${y}-${pad(m + 1)}-${pad(d)}`
const utc = (day: string) => { const [, y, m, d] = DAY.exec(day)!; return Date.UTC(Number(y), Number(m) - 1, Number(d)) }
const fromUtc = (ms: number) => { const x = new Date(ms); return iso(x.getUTCFullYear(), x.getUTCMonth(), x.getUTCDate()) }
const addDays = (day: string, n: number) => fromUtc(utc(day) + n * 86_400_000)
const daysIn = (y: number, m: number) => new Date(Date.UTC(y, m + 1, 0)).getUTCDate()
/** The same day `n` months away, on the month's last day when it is shorter (31 Jan + 1 month = 28 Feb). */
function addMonths(day: string, n: number) {
  const [, y, m, d] = DAY.exec(day)!.map(Number) as [number, number, number, number]
  const t = new Date(Date.UTC(y, m - 1 + n, 1))
  return iso(t.getUTCFullYear(), t.getUTCMonth(), Math.min(d, daysIn(t.getUTCFullYear(), t.getUTCMonth())))
}
/** Monday = 0 … Sunday = 6 (the week starts on Monday, as the app's dates are day-first). */
const weekday = (day: string) => (new Date(utc(day)).getUTCDay() + 6) % 7
const clamp = (day: string, min?: string, max?: string) => (min && day < min ? min : max && day > max ? max : day)
const inRange = (day: string, min?: string, max?: string) => (!min || day >= min) && (!max || day <= max)

/** Today in the organization's zone (the one every date of the app is written in). */
export function today(): string {
  return dayOf(new Date().toISOString())
}

const MONTHS = ['january', 'february', 'march', 'april', 'may', 'june', 'july', 'august', 'september', 'october', 'november', 'december']
/** A month written as a word: its first three letters at least ("Dec", "Sept", "December"); -1 otherwise. */
const monthOf = (w: string) => {
  const s = w.toLowerCase().replace(/\.$/, '')
  return s.length >= 3 ? MONTHS.findIndex((m) => m.startsWith(s)) : -1
}
const valid = (y: number, m: number, d: number) => y >= 1000 && y <= 9999 && m >= 0 && m < 12 && d >= 1 && d <= daysIn(y, m)

/**
 * A typed day, as people write one: "8 Dec 2026", "8 December 2026", "Dec 8, 2026", "2026-12-08", "8/12/2026" (day first, as the
 * app writes dates), "8 Dec" (this year), "today". `full`: only a complete date with a four-digit year counts (while typing, so
 * "8 Dec 2" is not taken for the year 2). Null when it is not a real day.
 */
export function parseDay(text: string, now = today(), full = false): string | null {
  const s = text.trim().replace(/,/g, ' ').replace(/\s+/g, ' ')
  if (!s) return null
  if (/^today$/i.test(s)) return full ? null : now
  const thisYear = Number(now.slice(0, 4))
  let m = DAY.exec(s)
  if (m) return valid(Number(m[1]), Number(m[2]) - 1, Number(m[3])) ? s : null
  m = /^(\d{1,2})[/.-](\d{1,2})[/.-](\d{4})$/.exec(s)
  if (m) return valid(Number(m[3]), Number(m[2]) - 1, Number(m[1])) ? iso(Number(m[3]), Number(m[2]) - 1, Number(m[1])) : null
  const words = s.split(' ')
  let d: number, mo: number, y: number | undefined
  if (/^\d{1,2}$/.test(words[0]!)) [d, mo, y] = [Number(words[0]), monthOf(words[1] ?? ''), words[2] !== undefined ? Number(words[2]) : undefined]
  else [mo, d, y] = [monthOf(words[0]!), Number(words[1]), words[2] !== undefined ? Number(words[2]) : undefined]
  if (words.length > 3 || mo < 0 || !Number.isInteger(d) || (y !== undefined && !/^\d{4}$/.test(words[2]!))) return null
  if (y === undefined) { if (full) return null; y = thisYear }
  return valid(y, mo, d) ? iso(y, mo, d) : null
}

type Props = Omit<ComponentProps<'input'>, 'value' | 'onChange' | 'type' | 'min' | 'max' | 'defaultValue'> & {
  /** 'YYYY-MM-DD', or '' for no day. */
  value: string
  onChange: (value: string) => void
  /** The first and last day that may be chosen ('YYYY-MM-DD'): the calendar greys the others and a typed day outside moves to the edge. */
  min?: string
  max?: string
  /** No "Clear" in the calendar: the field always holds a day. */
  required?: boolean
}

/**
 * The one date control of the app (replaces <input type="date">, which drew the browser's mm/dd/yyyy box). A text field that shows
 * the day as the app writes dates ("8 Dec 2026") and takes it typed in any usual way (parseDay; a complete day counts as soon as it
 * is typed, anything else on Enter or when the field is left, and a day it cannot read goes back to the last one), with a calendar
 * beside it: a month grid starting on Monday, today ringed, days outside min/max greyed, Today and Clear under it. Keyboard as the
 * ARIA date picker dialog: Alt+↓ in the field opens it; ← → ↑ ↓ move a day or a week, Page Up/Down a month (with Shift a year),
 * Home/End the week's first or last day, Enter or Space chooses, Esc closes. Inside a Field it gets the Field's aria-describedby and
 * aria-invalid like an Input.
 */
export function DateField({ value, onChange, min, max, required = false, id, className, disabled, placeholder, onBlur, onKeyDown, ...props }: Props) {
  const { t } = useTranslation()
  const aria = useFieldAria(id, props)
  const [draft, setDraft] = useState<string | null>(null) // what the person typed, until it is read or dropped
  const [open, setOpen] = useState(false)
  const shown = draft ?? (value && DAY.test(value) ? fmtDate(value) : value)
  const commit = (text: string) => {
    setDraft(null)
    if (!text.trim()) { if (value) onChange(''); return }
    const day = parseDay(text)
    if (!day) return // unreadable: the field shows the last day again
    const next = clamp(day, min, max)
    if (next !== value) onChange(next)
  }
  const key = (e: KeyboardEvent<HTMLInputElement>) => {
    onKeyDown?.(e)
    if (e.defaultPrevented) return
    if (e.key === 'Enter' && draft !== null) { e.preventDefault(); commit(draft) }
    else if (e.key === 'Escape' && draft !== null) { e.preventDefault(); e.stopPropagation(); setDraft(null) }
    else if (e.key === 'ArrowDown' && e.altKey && !disabled) { e.preventDefault(); if (draft !== null) commit(draft); setOpen(true) }
  }
  return (
    <Popover.Root open={open && !disabled} onOpenChange={setOpen}>
      <Popover.Anchor asChild>
        <div className={cn('relative w-44 max-w-full min-w-0', className)}>
          <input id={id} type="text" inputMode="text" autoComplete="off" spellCheck={false} disabled={disabled}
            placeholder={placeholder ?? t('dateField.placeholder')}
            value={shown}
            onChange={(e) => {
              const text = e.target.value
              setDraft(text)
              // a complete day counts at once (a filter follows as it is typed); a part waits for Enter or the field's blur
              const day = parseDay(text, today(), true)
              if (day && inRange(day, min, max) && day !== value) onChange(day)
            }}
            onBlur={(e) => { onBlur?.(e); if (draft !== null) commit(draft) }}
            onKeyDown={key}
            className={cn(field, 'h-9 pr-9 tabular-nums sm:h-8')}
            {...props} {...aria} />
          <Popover.Trigger disabled={disabled} aria-label={value ? t('dateField.change', { date: fmtDate(value) }) : t('dateField.choose')}
            className="absolute inset-y-0 right-0 grid w-9 place-items-center rounded-r-md text-faint hover:text-ink focus-visible:-outline-offset-2 disabled:opacity-50 data-[state=open]:text-accent">
            <CalendarDays aria-hidden className="size-4" />
          </Popover.Trigger>
        </div>
      </Popover.Anchor>
      <Popover.Portal>
        <Popover.Content align="end" sideOffset={4} collisionPadding={12} aria-label={t('dateField.calendar')}
          onOpenAutoFocus={(e) => e.preventDefault()}
          className="z-[60] rounded-lg bg-surface p-3 shadow-md animate-pop data-[state=closed]:animate-pop-out">
          <Calendar value={value && DAY.test(value) ? value : ''} min={min} max={max} clearable={!required}
            onPick={(day) => { setDraft(null); if (day !== value) onChange(day); setOpen(false) }} />
        </Popover.Content>
      </Popover.Portal>
    </Popover.Root>
  )
}

// Day names in the app's English, read in UTC from the day's own numbers; one formatter per option set.
const formatters = new Map<string, Intl.DateTimeFormat>()
function fmt(o: Intl.DateTimeFormatOptions, day: string) {
  const k = JSON.stringify(o)
  let f = formatters.get(k)
  if (!f) formatters.set(k, (f = new Intl.DateTimeFormat('en-GB', { ...o, timeZone: 'UTC' })))
  return f.format(new Date(utc(day)))
}

/** The month grid of the date field: the chosen day filled, today ringed, the focused day the only one in the tab order. */
function Calendar({ value, min, max, clearable, onPick }: { value: string; min?: string; max?: string; clearable: boolean; onPick: (day: string) => void }) {
  const { t } = useTranslation()
  const now = useMemo(() => today(), [])
  const [focus, setFocus] = useState(() => clamp(value || now, min, max))
  const grid = useRef<HTMLTableElement>(null)
  const month = focus.slice(0, 7)
  const first = `${month}-01`
  const start = addDays(first, -weekday(first))
  const weeks = Array.from({ length: 6 }, (_, w) => Array.from({ length: 7 }, (_, d) => addDays(start, w * 7 + d)))
  // the focused day takes focus when the calendar opens and when it moves (a new month draws new buttons)
  useEffect(() => { grid.current?.querySelector<HTMLButtonElement>(`[data-day="${focus}"]`)?.focus() }, [focus])
  const heading = fmt({ month: 'long', year: 'numeric' }, first)
  const names = weeks[0]!.map((d) => ({ short: fmt({ weekday: 'narrow' }, d), long: fmt({ weekday: 'long' }, d) }))
  const move = (to: string) => setFocus(clamp(to, min, max))
  const key = (e: KeyboardEvent<HTMLTableElement>) => {
    const go: Record<string, () => string> = {
      ArrowLeft: () => addDays(focus, -1), ArrowRight: () => addDays(focus, 1), ArrowUp: () => addDays(focus, -7), ArrowDown: () => addDays(focus, 7),
      Home: () => addDays(focus, -weekday(focus)), End: () => addDays(focus, 6 - weekday(focus)),
      PageUp: () => addMonths(focus, e.shiftKey ? -12 : -1), PageDown: () => addMonths(focus, e.shiftKey ? 12 : 1),
    }
    const f = go[e.key]
    if (f) { e.preventDefault(); move(f()) }
  }
  const prevOk = !min || addDays(first, -1) >= min
  const nextOk = !max || addMonths(first, 1) <= max
  const nav = 'grid size-7 place-items-center rounded-md text-muted hover:bg-sunken hover:text-ink disabled:pointer-events-none disabled:opacity-40 [&_svg]:size-4'
  return (
    <div className="grid w-[15.5rem] gap-2">
      <div className="flex items-center justify-between gap-2">
        <button type="button" className={nav} disabled={!prevOk} aria-label={t('dateField.prev')} onClick={() => move(addMonths(focus, -1))}><ChevronLeft aria-hidden /></button>
        <p aria-live="polite" className="text-sm font-semibold text-ink">{heading}</p>
        <button type="button" className={nav} disabled={!nextOk} aria-label={t('dateField.next')} onClick={() => move(addMonths(focus, 1))}><ChevronRight aria-hidden /></button>
      </div>
      <table ref={grid} role="grid" aria-label={heading} onKeyDown={key} className="w-full border-collapse">
        <thead>
          <tr>{names.map((n) => <th key={n.long} scope="col" abbr={n.long} className="h-7 text-caption font-medium text-faint"><span aria-hidden>{n.short}</span><span className="sr-only">{n.long}</span></th>)}</tr>
        </thead>
        <tbody>
          {weeks.map((w) => (
            <tr key={w[0]}>
              {w.map((day) => {
                const out = day.slice(0, 7) !== month
                const off = !inRange(day, min, max)
                const chosen = day === value
                return (
                  <td key={day} role="gridcell" aria-selected={chosen} className="p-px text-center">
                    <button type="button" data-day={day} tabIndex={day === focus ? 0 : -1} aria-disabled={off || undefined}
                      aria-label={fmt({ weekday: 'long', day: 'numeric', month: 'long', year: 'numeric' }, day)}
                      aria-current={day === now ? 'date' : undefined}
                      onClick={() => { if (!off) onPick(day); else setFocus(day) }}
                      className={cn('grid size-8 place-items-center rounded-md text-sm tabular-nums transition-colors duration-100 focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-accent',
                        chosen ? 'bg-accent font-semibold text-accent-ink hover:bg-accent-hover' : 'text-ink hover:bg-sunken',
                        !chosen && out && 'text-faint',
                        !chosen && day === now && 'ring-1 ring-inset ring-accent',
                        off && 'cursor-not-allowed text-faint line-through decoration-rule-strong opacity-60 hover:bg-transparent')}>
                      {Number(day.slice(8))}
                    </button>
                  </td>
                )
              })}
            </tr>
          ))}
        </tbody>
      </table>
      <div className="flex items-center justify-between gap-2 border-t border-rule pt-2">
        <button type="button" className="link-action text-meta disabled:pointer-events-none disabled:opacity-50" disabled={!inRange(now, min, max)} onClick={() => onPick(now)}>{t('dateField.today')}</button>
        {clearable && value ? <button type="button" className="link-action text-meta" onClick={() => onPick('')}>{t('dateField.clear')}</button> : null}
      </div>
    </div>
  )
}
