import { useEffect, useId, useMemo, useRef, useState, type ComponentProps, type KeyboardEvent } from 'react'
import { Popover } from 'radix-ui'
import { Check, ChevronDown } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { cn } from '@/lib/utils'
import { field, useFieldAria } from './input'

/** One choice: `value` is what is stored, `label` what the list shows (default the value), `hint` a quiet note on its right (a time
 *  zone's UTC offset), `group` the heading it sits under. Search reads all four. */
export type ComboOption = { value: string; label?: string; hint?: string; group?: string }

/** The rows of the list: the options that match, in their groups (in the order the groups first appear). */
function matching(options: ComboOption[], query: string): ComboOption[] {
  const words = query.toLowerCase().replace(/_/g, ' ').split(/\s+/).filter(Boolean)
  if (!words.length) return options
  return options.filter((o) => {
    const text = `${o.value} ${o.label ?? ''} ${o.hint ?? ''} ${o.group ?? ''}`.toLowerCase().replace(/_/g, ' ')
    return words.every((w) => text.includes(w))
  })
}

type Props = Omit<ComponentProps<'input'>, 'value' | 'onChange' | 'list' | 'role'> & {
  value: string
  onChange: (value: string) => void
  options: ComboOption[]
  /** The person may keep a value that is not in the list (a model name the provider did not list, a zone alias): what they type is
   *  the value. Without it, typing only searches and the value changes when an option is chosen. */
  allowCustom?: boolean
  /** The accessible name of the list ("Time zones"). */
  listLabel?: string
}

/**
 * The one control for a choice among many (more than about 10): a text field that opens its whole list on a click (scrollable, the
 * chosen option marked and in view), narrows it as the person types, and is driven fully from the keyboard: ↓/↑ move, Home/End jump to
 * the first or last option, Page Up/Down move by ten, Enter chooses, Esc closes (a second Esc restores the value). The ARIA 1.2
 * combobox pattern: the field has role="combobox" and points at the active option with aria-activedescendant, so focus never leaves
 * it. Inside a Field it gets the Field's aria-describedby and aria-invalid like an Input. Replaces <input list> + <datalist>, which
 * showed only the options matching the value already set and drew the browser's own list.
 */
export function Combobox({ value, onChange, options, allowCustom = false, listLabel, id, className, disabled, onKeyDown, onBlur, onFocus, placeholder, ...props }: Props) {
  const { t } = useTranslation()
  const own = useId()
  const listId = `${id ?? own}-list`
  const aria = useFieldAria(id, props)
  const input = useRef<HTMLInputElement>(null)
  // a state, not a ref: the list mounts in a portal one render after the popover opens, and the scroll below waits for it
  const [list, setList] = useState<HTMLUListElement | null>(null)
  const [open, setOpen] = useState(false)
  // null: the list shows every option (just opened); a string: what the person typed, the list narrowed to it
  const [query, setQuery] = useState<string | null>(null)
  const [active, setActive] = useState(-1)
  const shown = useMemo(() => matching(options, query ?? ''), [options, query])
  const chosen = options.find((o) => o.value === value)
  const text = query ?? (allowCustom ? value : (chosen?.label ?? value))
  const optId = (i: number) => `${listId}-${i}`

  const show = (from: 'chosen' | 'first' | 'last' = 'chosen') => {
    if (disabled || !options.length) return
    const all = query === null ? options : shown
    setActive(from === 'first' ? 0 : from === 'last' ? all.length - 1 : Math.max(0, all.findIndex((o) => o.value === value)))
    setOpen(true)
  }
  const close = () => { setOpen(false); setQuery(null); setActive(-1) }
  const choose = (o: ComboOption) => { onChange(o.value); close() }

  // The active option stays in view; on opening, the chosen one is centred in the list
  useEffect(() => {
    const ul = list
    const el = active >= 0 ? ul?.querySelector<HTMLElement>(`#${CSS.escape(optId(active))}`) : null
    if (!ul || !el) return
    const place = () => {
      const top = el.offsetTop
      if (top < ul.scrollTop || top + el.offsetHeight > ul.scrollTop + ul.clientHeight) ul.scrollTop = top - ul.clientHeight / 2 + el.offsetHeight / 2
    }
    place()
    // once more after the popover is placed: its height limit comes from the room Radix measures in the next frame
    const frame = requestAnimationFrame(() => requestAnimationFrame(place))
    return () => cancelAnimationFrame(frame)
  }, [active, open, query, list])

  const key = (e: KeyboardEvent<HTMLInputElement>) => {
    onKeyDown?.(e)
    if (e.defaultPrevented) return
    const n = shown.length
    const move = (to: number) => { e.preventDefault(); if (!open) { show(); return } setActive(Math.min(Math.max(0, to), n - 1)) }
    switch (e.key) {
      case 'ArrowDown': if (e.altKey) { e.preventDefault(); show(); return } move(active + 1); return
      case 'ArrowUp': move(active - 1); return
      case 'PageDown': if (open) move(active + 10); return
      case 'PageUp': if (open) move(active - 10); return
      case 'Home': if (open && active >= 0) move(0); return
      case 'End': if (open && active >= 0) move(n - 1); return
      case 'Enter': {
        if (!open) return
        e.preventDefault()
        const o = shown[active]
        if (o) choose(o)
        else close()
        return
      }
      case 'Escape':
        if (open) { e.preventDefault(); e.stopPropagation(); setOpen(false); return }
        if (query !== null) { e.preventDefault(); setQuery(null) }
        return
      case 'Tab': if (open) close(); return
    }
  }

  // The list's groups, each with the options of it that match; the index runs across groups (aria-activedescendant)
  const groups: { name: string | undefined; items: { o: ComboOption; i: number }[] }[] = []
  shown.forEach((o, i) => {
    const g = groups.at(-1)
    if (g && g.name === o.group) g.items.push({ o, i })
    else groups.push({ name: o.group, items: [{ o, i }] })
  })
  const row = (o: ComboOption, i: number) => {
    const selected = o.value === value
    return (
      <li key={o.value} id={optId(i)} role="option" aria-selected={selected}
        // the field keeps focus: a press on an option does not blur it
        onMouseDown={(e) => e.preventDefault()} onClick={() => choose(o)} onMouseMove={() => { if (active !== i) setActive(i) }}
        className={cn('flex h-8 cursor-default items-center gap-2 rounded-md pr-2.5 pl-2 text-sm text-ink', i === active && 'bg-sunken')}>
        <span className="grid size-4 shrink-0 place-items-center">{selected ? <Check aria-hidden className="size-3.5 text-accent" /> : null}</span>
        <span className={cn('min-w-0 flex-1 truncate', selected && 'font-medium')}>{o.label ?? o.value}</span>
        {o.hint ? <span className="shrink-0 text-caption text-faint tabular-nums">{o.hint}</span> : null}
      </li>
    )
  }
  const typed = (query ?? '').trim()
  const offerTyped = allowCustom && typed !== '' && !options.some((o) => o.value === typed)

  return (
    <Popover.Root open={open && !disabled} onOpenChange={(o) => { if (!o) close() }}>
      <Popover.Anchor asChild>
        <div className={cn('relative w-full min-w-0', className)}>
          <input ref={input} id={id} type="text" role="combobox" autoComplete="off" spellCheck={false} disabled={disabled} placeholder={placeholder}
            aria-expanded={open} aria-controls={listId} aria-autocomplete="list" aria-haspopup="listbox"
            aria-activedescendant={open && active >= 0 && shown[active] ? optId(active) : undefined}
            value={text}
            onChange={(e) => {
              const v = e.target.value
              setQuery(v)
              // a list that takes any value highlights nothing until an arrow is pressed, so Enter keeps what was typed
              setActive(v.trim() && !allowCustom ? 0 : -1)
              if (allowCustom) onChange(v)
              if (!open && options.length) setOpen(true)
            }}
            // a click opens the whole list with the text selected, so typing replaces it and searches
            onClick={(e) => { if (!open) { show(); e.currentTarget.select() } }}
            onKeyDown={key}
            onFocus={onFocus}
            onBlur={(e) => { onBlur?.(e); if (open) close(); else setQuery(null) }}
            className={cn(field, 'h-9 pr-8 sm:h-8')}
            {...props} {...aria} />
          <button type="button" tabIndex={-1} aria-hidden disabled={disabled || !options.length}
            onMouseDown={(e) => e.preventDefault()}
            onClick={() => { if (open) close(); else { input.current?.focus(); show() } }}
            className="absolute inset-y-0 right-0 grid w-8 place-items-center text-faint hover:text-ink disabled:opacity-50">
            <ChevronDown className={cn('size-4 transition-transform duration-(--motion-base) ease-out', open && 'rotate-180')} />
          </button>
        </div>
      </Popover.Anchor>
      <Popover.Portal>
        {/* role="presentation": the list is the popup (aria-controls), not a dialog around it. A press anywhere in it keeps focus in
            the field, so dragging its scroll bar does not close it. */}
        <Popover.Content role="presentation" align="start" sideOffset={4} collisionPadding={12} onMouseDown={(e) => e.preventDefault()}
          onOpenAutoFocus={(e) => e.preventDefault()} onCloseAutoFocus={(e) => e.preventDefault()}
          // a press on the field (or its chevron) is not "outside": the field toggles the list itself
          onInteractOutside={(e) => { if (e.target instanceof Node && input.current?.parentElement?.contains(e.target)) e.preventDefault() }}
          className="z-[60] w-(--radix-popover-trigger-width) min-w-56 rounded-lg bg-surface p-1 shadow-md animate-pop data-[state=closed]:animate-pop-out">
          <ul ref={setList} id={listId} role="listbox" aria-label={listLabel}
            className="relative max-h-[min(18rem,calc(var(--radix-popover-content-available-height)-12px))] overflow-y-auto overscroll-contain">
            {groups.map((g, gi) => g.name ? (
              <li key={`${g.name}-${gi}`} role="presentation">
                <ul role="group" aria-labelledby={`${listId}-g${gi}`}>
                  <li role="presentation" id={`${listId}-g${gi}`} className="sticky top-0 z-10 bg-surface px-2 pt-2 pb-1 text-caption font-medium text-faint">{g.name}</li>
                  {g.items.map(({ o, i }) => row(o, i))}
                </ul>
              </li>
            ) : g.items.map(({ o, i }) => row(o, i)))}
            {shown.length === 0 && !offerTyped ? <li role="presentation" className="px-2.5 py-2 text-meta text-faint">{t('combobox.none')}</li> : null}
          </ul>
          {offerTyped ? <p className="border-t border-rule px-2.5 pt-1.5 pb-1 text-meta text-faint">{t('combobox.custom', { value: typed })}</p> : null}
        </Popover.Content>
      </Popover.Portal>
    </Popover.Root>
  )
}
