import { useEffect, useId, useMemo, useRef, useState, type FormEvent, type KeyboardEvent } from 'react'
import { useLocation, useNavigate } from 'react-router'
import { useTranslation } from 'react-i18next'
import { useQueryClient } from '@tanstack/react-query'
import { Bug, Search, type LucideIcon } from 'lucide-react'
import { useMe } from '@/lib/session'
import { cn } from '@/lib/utils'
import { matchCommands, recentPages, useCommands, type Command } from './commands'
import { warm } from './warm'

const CVE = /^CVE-\d{4}-\d{4,}$/i
const MOST = 8

type Row = { id: string; to: string; label: string; place: string; icon: LucideIcon; group: 'recent' | 'do' | 'found'; lookup?: boolean }

/**
 * The one search of the shell. It opens a CVE by its id, a page, a setting or a thing to do by its name, and looks anything else up on
 * this box (a product, an address, a domain). ⌘K or Ctrl+K opens it from anywhere with the pages opened last; ↑ ↓ choose, Enter
 * opens, Esc leaves it.
 */
export function ShellSearch() {
  const { t } = useTranslation()
  const navigate = useNavigate()
  const qc = useQueryClient()
  const { pathname } = useLocation()
  const me = useMe().data
  const commands = useCommands()
  const box = useRef<HTMLInputElement>(null)
  const form = useRef<HTMLFormElement>(null)
  const [q, setQ] = useState('')
  const [open, setOpen] = useState(false)
  const [at, setAt] = useState(0)
  const id = useId()
  const mac = typeof navigator !== 'undefined' && /Mac|iPhone|iPad/.test(navigator.platform)

  useEffect(() => {
    const on = (e: globalThis.KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && !e.altKey && !e.shiftKey && e.key.toLowerCase() === 'k') { e.preventDefault(); box.current?.focus(); box.current?.select(); setAt(0); setOpen(true) }
    }
    window.addEventListener('keydown', on)
    return () => window.removeEventListener('keydown', on)
  }, [])
  // A press outside closes the list; the field keeps what was typed.
  useEffect(() => {
    if (!open) return undefined
    const away = (e: PointerEvent) => { if (!form.current?.contains(e.target as Node)) setOpen(false) }
    document.addEventListener('pointerdown', away)
    return () => document.removeEventListener('pointerdown', away)
  }, [open])

  const typed = q.trim()
  const rows = useMemo((): Row[] => {
    if (!open && !typed) return [] // closed over typed words, Enter still answers them
    const row = (group: Row['group']) => (c: Command): Row => ({ id: `${group}:${c.kind}:${c.to}`, to: c.to, label: c.label, place: c.place, icon: c.icon, group })
    if (!typed) {
      const recent = recentPages(me?.id).filter((to) => to !== pathname).map((to) => commands.find((c) => c.kind === 'page' && c.to === to)).filter((c): c is Command => !!c)
      return [...recent.slice(0, 4).map(row('recent')), ...commands.filter((c) => c.kind === 'action').map(row('do'))]
    }
    const look: Row = CVE.test(typed)
      ? { id: 'look', to: `/cve/${typed.toUpperCase()}`, label: t('layout.search.cve', { id: typed.toUpperCase() }), place: '', icon: Bug, group: 'found', lookup: true }
      : { id: 'look', to: `/lookup?q=${encodeURIComponent(typed)}`, label: t('layout.search.look', { q: typed }), place: '', icon: Search, group: 'found', lookup: true }
    const { sure, maybe } = matchCommands(commands, typed)
    return [...sure.slice(0, MOST - 1).map(row('found')), look, ...maybe.slice(0, Math.max(0, MOST - 1 - sure.length)).map(row('found'))]
  }, [open, typed, commands, me?.id, pathname, t])
  const active = rows[Math.min(at, rows.length - 1)]

  useEffect(() => { if (open && active) document.getElementById(`${id}-${active.id}`)?.scrollIntoView?.({ block: 'nearest' }) }, [open, active, id])

  function go(r: Row) {
    setOpen(false); setQ(''); setAt(0)
    box.current?.blur()
    navigate(r.to)
  }
  function submit(e: FormEvent) {
    e.preventDefault()
    if (active) go(active)
  }
  function onKey(e: KeyboardEvent<HTMLInputElement>) {
    if (e.nativeEvent.isComposing) return // a word still being composed (an input method) owns its keys
    if (e.key === 'Escape') { setOpen(false); setQ(''); e.currentTarget.blur() }
    else if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
      e.preventDefault()
      if (!open) { setAt(0); setOpen(true); return }
      if (rows.length) setAt((n) => (Math.min(n, rows.length - 1) + (e.key === 'ArrowDown' ? 1 : -1) + rows.length) % rows.length)
    } else if (e.key === 'Tab') setOpen(false)
  }
  const shown = open && rows.length > 0
  const list = `${id}-list`
  return (
    <form ref={form} role="search" aria-label={t('layout.search.label')} onSubmit={submit} className="relative min-w-0 flex-1 sm:max-w-90">
      <div className="group flex h-8 items-center gap-2 rounded-md bg-surface pr-1.5 pl-2.5 text-faint ring-1 ring-inset ring-rule transition-shadow duration-100 hover:ring-rule-strong focus-within:ring-accent focus-within:outline-3 focus-within:outline-accent-soft">
        <Search aria-hidden className="size-3.5 shrink-0" />
        <input ref={box} type="search" role="combobox" aria-expanded={shown} aria-controls={list} aria-autocomplete="list" aria-activedescendant={shown && active ? `${id}-${active.id}` : undefined}
          autoComplete="off" value={q} maxLength={200} onChange={(e) => { setQ(e.target.value); setAt(0); setOpen(true) }} onClick={() => setOpen(true)} onKeyDown={onKey}
          placeholder={t('layout.search.placeholder')} aria-label={t('layout.search.label')}
          className="h-full min-w-0 flex-1 bg-transparent text-input text-ink outline-none placeholder:text-faint focus-visible:outline-none [&::-webkit-search-cancel-button]:hidden" />
        <kbd aria-hidden className="hidden h-4.5 items-center gap-0.5 rounded-xs bg-paper px-1 font-sans text-caption leading-none font-medium text-faint ring-1 ring-inset ring-rule-strong group-focus-within:hidden sm:inline-flex">{mac ? '⌘' : 'Ctrl'} K</kbd>
      </div>
      {shown ? (
        <div className="absolute top-full right-0 left-0 z-50 mt-1.5 max-h-[min(26rem,calc(100dvh-5rem))] overflow-y-auto overscroll-contain rounded-lg bg-surface p-1.5 shadow-md animate-pop max-sm:fixed max-sm:top-12 max-sm:right-3 max-sm:left-3 sm:min-w-90">
          <div role="listbox" id={list} aria-label={t('layout.search.results')}>
            {(['recent', 'do', 'found'] as const).map((g) => {
              const part = rows.filter((r) => r.group === g)
              if (!part.length) return null
              const items = part.map((r) => (
                <div key={r.id} id={`${id}-${r.id}`} role="option" aria-selected={r === active}
                  onPointerMove={() => { const i = rows.indexOf(r); if (i !== at) setAt(i) }} onPointerEnter={() => { if (!r.lookup) warm(qc, r.to.split(/[?#]/)[0]!) }}
                  onMouseDown={(e) => e.preventDefault()} onClick={() => go(r)}
                  className={cn('flex min-h-8.5 cursor-pointer items-center gap-2.5 rounded-md px-2.5 py-1 text-sm text-muted', r === active && 'bg-sunken text-ink')}>
                  <r.icon aria-hidden className="size-4 shrink-0 text-faint" />
                  <span className="min-w-0 flex-1 truncate">{r.label}</span>
                  {r.place ? <span className="shrink-0 text-caption text-faint">{r.place}</span> : null}
                </div>
              ))
              return g === 'found' ? <div key={g}>{items}</div> : (
                <div key={g} role="group" aria-labelledby={`${id}-${g}`}>
                  <p id={`${id}-${g}`} className="px-2.5 pt-1.5 pb-1 text-caption font-medium text-faint">{t(`layout.search.${g === 'recent' ? 'recent' : 'actions'}`)}</p>
                  {items}
                </div>
              )
            })}
          </div>
        </div>
      ) : null}
    </form>
  )
}
