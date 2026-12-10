import { useEffect, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { toast } from 'sonner'
import { Check, Copy } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { cn } from '@/lib/utils'

const COPIED_MS = 1500

/** A word in the code the person must replace before running it (a saved secret's place): highlighted wherever it stands, named in
 *  a line above the code, and copying the code says so instead of handing over a command that fails as it is. */
export interface CodeMark { text: string; label: string; copied: string }

/** A config/command snippet: mono, with a copy button. Mono is used ONLY here and for logs (FRONTEND §3). */
/** wrapOnPhone: on a phone a long line wraps (the IP stays visible) instead of scrolling sideways; from sm up it scrolls as before. */
export function CodeBlock({ code, label, wrapOnPhone, mark }: { code: string; label?: string; wrapOnPhone?: boolean; mark?: CodeMark }) {
  const { t } = useTranslation()
  const [copied, setCopied] = useState(false)
  // "Copied" goes back to "Copy" after a moment; the timer ends with the block (a dialog closed, a page left)
  const timer = useRef<ReturnType<typeof setTimeout> | undefined>(undefined)
  useEffect(() => () => clearTimeout(timer.current), [])
  const marked = mark && code.includes(mark.text) ? mark : undefined
  async function copy() {
    try {
      await navigator.clipboard.writeText(code)
      setCopied(true)
      clearTimeout(timer.current)
      timer.current = setTimeout(() => setCopied(false), COPIED_MS)
      if (marked) toast.warning(marked.copied)
    } catch { /* clipboard blocked: the user selects the text by hand */ }
  }
  return (
    <div className="overflow-hidden rounded-md border border-rule bg-sunken">
      <div className="flex items-center justify-between gap-2 border-b border-rule px-3 py-1.5">
        <span className="min-w-0 text-caption text-muted [overflow-wrap:anywhere]">{label ?? ''}</span>
        <Button size="sm" variant="ghost" onClick={() => void copy()} aria-label={t('copy')}>
          {copied ? <Check /> : <Copy />}
          {copied ? t('copied') : t('copy')}
        </Button>
      </div>
      {marked ? <p className="border-b border-rule bg-warn-soft px-3 py-1 text-caption text-ink" data-testid="code-mark-note">{marked.label}</p> : null}
      {/* tabIndex: a horizontally scrolling block must be usable from the keyboard (WCAG 2.1.1) */}
      {/* a marked block wraps at every width, so the word to replace is in sight even at the end of a long one-line command */}
      <pre tabIndex={0} aria-label={label || t('codeBlock')} className={cn('overflow-x-auto p-3 font-mono text-meta leading-relaxed', marked ? 'whitespace-pre-wrap [overflow-wrap:anywhere]'
        : wrapOnPhone && 'whitespace-pre-wrap [overflow-wrap:anywhere] sm:whitespace-pre sm:[overflow-wrap:normal]')}>
        <code>{marked ? code.split(marked.text).flatMap((part, i) => (i === 0 ? [part] : [<mark key={i} className="rounded-sm bg-warn-soft px-0.5 font-semibold text-ink ring-1 ring-warn/70">{marked.text}</mark>, part])) : code}</code>
      </pre>
    </div>
  )
}
