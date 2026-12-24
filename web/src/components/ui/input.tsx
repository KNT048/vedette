import { createContext, useContext, useEffect, useRef, useState, type ComponentProps, type FocusEvent, type MouseEvent } from 'react'
import { useTranslation } from 'react-i18next'
import { Check, Copy } from 'lucide-react'
import { cn } from '@/lib/utils'
import { InfoTip } from '@/components/common/InfoTip'

// docs/UI.md §1, §8: the edge is `control` (3:1 on surface); `rule` (1.3:1) is for decoration only. Focus: the accent edge and a
// soft halo, as the search field of the top bar.
export const field = 'w-full min-w-0 rounded-md border border-control bg-surface px-2.5 text-input text-ink transition-[border-color,box-shadow] duration-100 placeholder:text-faint hover:border-faint focus-visible:border-accent focus-visible:outline-none focus-visible:ring-3 focus-visible:ring-accent-soft disabled:opacity-60 aria-[invalid=true]:border-danger aria-[invalid=true]:focus-visible:ring-danger-soft'

/** What a Field tells its control (docs/UI.md §8, review r1 M6): the id it labels, the id of its error or hint, and whether it is invalid. */
const FieldCtx = createContext<{ htmlFor: string; describedBy?: string; invalid: boolean } | null>(null)

/** aria-describedby and aria-invalid for the control a Field labels (the one whose id is the Field's htmlFor). The call site's own
 *  aria-describedby is kept and the Field's error or hint is added to it; the call site's aria-invalid wins. */
export function useFieldAria(id: string | undefined, props: { 'aria-describedby'?: string; 'aria-invalid'?: ComponentProps<'input'>['aria-invalid'] }) {
  const f = useContext(FieldCtx)
  if (!f || !id || id !== f.htmlFor) return {}
  return {
    'aria-describedby': [...new Set([...(props['aria-describedby']?.split(/\s+/) ?? []), ...(f.describedBy ? [f.describedBy] : [])])].filter(Boolean).join(' ') || undefined,
    'aria-invalid': props['aria-invalid'] ?? (f.invalid ? true : undefined),
  }
}

export function Input({ className, ...props }: ComponentProps<'input'>) {
  const aria = useFieldAria(props.id, props)
  return <input className={cn(field, 'h-9 sm:h-8', className)} {...props} {...aria} />
}

/** A number field with its unit after the value ("25 %", "512 MB"): the unit sits inside the field's right edge, muted, and is part of
 *  the field's name for a screen reader through `aria-describedby` of the caller when it matters. */
export function UnitInput({ unit, className, ...props }: ComponentProps<'input'> & { unit: string }) {
  const aria = useFieldAria(props.id, props)
  return (
    <div className={cn('relative', className)}>
      <input className={cn(field, 'h-9 pr-12 tabular-nums sm:h-8')} {...props} {...aria} />
      <span aria-hidden className="pointer-events-none absolute inset-y-0 right-2.5 flex items-center text-meta text-faint">{unit}</span>
    </div>
  )
}

export function Textarea({ className, ...props }: ComponentProps<'textarea'>) {
  const aria = useFieldAria(props.id, props)
  return <textarea className={cn(field, 'min-h-24 py-1.5', className)} {...props} {...aria} />
}

/** The browser's native select (reachable by keyboard and screen reader, needs no JS), drawn like the other controls: the
 *  system arrow is replaced by the theme's chevron, so no select looks native. */
export function Select({ className, ...props }: ComponentProps<'select'>) {
  const aria = useFieldAria(props.id, props)
  return <select className={cn(field, 'select-chevron h-9 cursor-pointer pr-8 sm:h-8', className)} {...props} {...aria} />
}

export function Label({ className, ...props }: ComponentProps<'label'>) {
  return <label className={cn('text-sm font-medium text-ink', className)} {...props} />
}

/** The one line of help or state under a control or a group of controls (a hint, a limit, a zone note): `text-meta`, muted unless
 *  `tone` says otherwise, wrapping anywhere. Field draws its hint with it; a page puts it under the control row instead of a bare <p>. */
export function FieldHint({ tone = 'muted', className, ...props }: ComponentProps<'p'> & { tone?: 'muted' | 'warn' | 'danger' }) {
  return <p className={cn('text-meta [overflow-wrap:anywhere]', tone === 'muted' ? 'text-muted' : tone === 'warn' ? 'text-warn' : 'text-danger', className)} {...props} />
}

/** An input with a label, hint and error, used for every form. `hint` is only a one-line example/format; explanation goes into `info` (ⓘ next to the label, #824).
 *  The Input, Select or Textarea whose id is `htmlFor` gets aria-describedby (the error, else the hint) and aria-invalid (WCAG 1.3.1, 3.3.1). */
export function Field({ label, hint, info, error, htmlFor, children, className, hideLabel = false }: { label: string; hint?: string; info?: React.ReactNode; error?: string; htmlFor: string; children: React.ReactNode; className?: string
  /** The label is for a screen reader only: a settings row whose title on the left already names the one control on the right. */
  hideLabel?: boolean }) {
  const describedBy = error ? `${htmlFor}-error` : hint ? `${htmlFor}-hint` : undefined
  return (
    <div className={cn('grid content-start gap-1.5', className)}>
      {hideLabel ? <Label htmlFor={htmlFor} className="sr-only">{label}</Label> : info ? (
        <div className="flex items-center gap-1">
          <Label htmlFor={htmlFor}>{label}</Label>
          <InfoTip topic={label}>{info}</InfoTip>
        </div>
      ) : <Label htmlFor={htmlFor}>{label}</Label>}
      <FieldCtx.Provider value={{ htmlFor, describedBy, invalid: !!error }}>{children}</FieldCtx.Provider>
      {error ? <FieldHint tone="danger" id={`${htmlFor}-error`}>{error}</FieldHint> : hint ? <FieldHint id={`${htmlFor}-hint`}>{hint}</FieldHint> : null}
    </div>
  )
}

/** Spread on a Cancel or Close button that is not a `DialogClose` (a drawer's footer): the press leaves focus in the field. */
export const cancelProps = { onMouseDown: (e: MouseEvent) => e.preventDefault(), 'data-dialog-cancel': '' }

/**
 * A format check said when the field is left: `error` after a blur on a value that is filled in and wrong, gone as soon as it is
 * right or empty, never while it is typed the first time. `check` is the one submit runs: the message, or nothing when it is right.
 * A field left for Cancel, Close or the discard question is not checked.
 */
export function useBlurCheck(value: string, check: (v: string) => string | null | undefined) {
  const [shown, setShown] = useState(false)
  const problem = value.trim() ? (check(value) ?? null) : null
  if (shown && !problem) setShown(false)
  return {
    error: shown ? problem : null,
    onBlur: (e: FocusEvent) => {
      if (e.relatedTarget instanceof Element && e.relatedTarget.closest('[data-dialog-cancel],[role="alertdialog"]')) return
      setShown(!!problem)
    },
  }
}

/** Puts text on the clipboard, also on plain http, where the browser has no `navigator.clipboard`: there the copy event is filled
 *  by hand, so the text is never put into the page. False when the browser refuses both. */
export async function copyText(text: string): Promise<boolean> {
  try {
    if (navigator.clipboard) { await navigator.clipboard.writeText(text); return true }
  } catch { /* refused: try the older way */ }
  let done = false
  const fill = (e: ClipboardEvent) => { e.clipboardData?.setData('text/plain', text); e.preventDefault(); done = true }
  document.addEventListener('copy', fill, true)
  try { document.execCommand?.('copy') } finally { document.removeEventListener('copy', fill, true) }
  return done
}

const COPIED_MS = 1500

/** An icon button that copies `value`. `label` names what is copied ("Copy IP address"); the result is read out. */
export function CopyButton({ value, label, className }: { value: string; label: string; className?: string }) {
  const { t } = useTranslation()
  const [state, setState] = useState<'idle' | 'done' | 'failed'>('idle')
  const timer = useRef<ReturnType<typeof setTimeout> | undefined>(undefined)
  useEffect(() => () => clearTimeout(timer.current), [])
  async function copy() {
    const ok = await copyText(value)
    setState(ok ? 'done' : 'failed')
    clearTimeout(timer.current)
    if (ok) timer.current = setTimeout(() => setState('idle'), COPIED_MS)
  }
  return (
    <span className={cn('inline-flex items-center gap-1.5', className)}>
      <button type="button" aria-label={label} title={label} onClick={() => void copy()} className="grid size-7 shrink-0 place-items-center rounded-md text-faint hover:bg-sunken hover:text-ink">
        {state === 'done' ? <Check aria-hidden className="size-3.5" /> : <Copy aria-hidden className="size-3.5" />}
      </button>
      <span role="status" className={cn('text-caption', state === 'failed' ? 'text-danger' : 'text-muted')}>{state === 'done' ? t('copied') : state === 'failed' ? t('form.copyFailed') : ''}</span>
    </span>
  )
}

/** After a submit that found something wrong: focus on the first field marked invalid, once it is drawn. */
export function focusFirstInvalid(form: HTMLElement) {
  setTimeout(() => form.querySelector<HTMLElement>('[aria-invalid="true"]')?.focus(), 0)
}
