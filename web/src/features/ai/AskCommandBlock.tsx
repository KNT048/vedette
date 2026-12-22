import { useEffect, useId, useRef, useState } from 'react'
import { Check, ChevronRight, Copy } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { toast } from 'sonner'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { cn } from '@/lib/utils'
import type { AskCommand } from './types'

const COPIED_MS = 1500
// What a person may type into a placeholder: nothing that could end the command, start another one or be expanded by a shell.
const SAFE_VALUE = /^[A-Za-z0-9.:/_, -]*$/

/** The text with every filled-in placeholder replaced; an empty or refused value leaves the placeholder as it is. */
function fill(text: string, command: AskCommand, values: Record<string, string>) {
  return command.placeholders.reduce((out, p) => {
    const v = (values[p.name] ?? '').trim()
    return p.name && v && SAFE_VALUE.test(v) ? out.split(p.name).join(v) : out
  }, text)
}

/** Copies the text as shown. A placeholder still in it is copied too, and said so. */
function CopyText({ text, name, unfilled }: { text: string; name: string; unfilled: string[] }) {
  const { t } = useTranslation('ai')
  const [copied, setCopied] = useState(false)
  const timer = useRef<ReturnType<typeof setTimeout> | undefined>(undefined)
  useEffect(() => () => clearTimeout(timer.current), [])
  async function copy() {
    try {
      await navigator.clipboard.writeText(text)
      setCopied(true)
      clearTimeout(timer.current)
      timer.current = setTimeout(() => setCopied(false), COPIED_MS)
      if (unfilled.length) toast.warning(t('cmd.unfilled', { names: unfilled.join(', ') }))
    } catch { /* clipboard blocked: the person selects the text by hand */ }
  }
  return (
    <Button size="sm" variant="ghost" className="shrink-0" onClick={() => void copy()} aria-label={`${copied ? t('common:copied') : t('common:copy')}: ${name}`}>
      {copied ? <Check aria-hidden /> : <Copy aria-hidden />}
      {copied ? t('common:copied') : t('common:copy')}
    </Button>
  )
}

/** Code as text, line by line, so a risky line carries its mark and its explanation (which a selection of the code leaves out). */
function Code({ code, label, warnings = [] }: { code: string; label: string; warnings?: AskCommand['warnings'] }) {
  const { t } = useTranslation('ai')
  return (
    // tabIndex: a block that scrolls sideways must be usable from the keyboard (WCAG 2.1.1)
    <pre tabIndex={0} aria-label={label} className="overflow-x-auto py-2 font-mono text-meta leading-relaxed">
      {code.split('\n').map((line, i) => {
        const risks = warnings.filter((w) => w.line === i + 1)
        return (
          <span key={i} className={cn('block border-l-2 px-3', risks.length ? 'border-danger bg-danger-soft' : 'border-transparent')} data-risky={risks.length ? 'true' : undefined}>
            <code className="block whitespace-pre-wrap [overflow-wrap:anywhere] sm:whitespace-pre sm:[overflow-wrap:normal]">{line || ' '}</code>
            {risks.map((w) => <span key={w.kind} className="block select-none whitespace-normal pb-1 font-sans text-caption text-ink">{t('cmd.risk', { text: w.text })}</span>)}
          </span>
        )
      })}
    </pre>
  )
}

/** `note`: what must be seen before the fold is opened. */
function Fold({ label, note, children }: { label: string; note?: string; children: React.ReactNode }) {
  return (
    <details className="group border-t border-rule">
      <summary className="cursor-pointer list-none px-3 py-2 text-meta text-muted hover:text-ink [&::-webkit-details-marker]:hidden">
        <span className="inline-flex items-center gap-1"><ChevronRight aria-hidden className="size-3.5 transition-transform duration-(--motion-fast) group-open:rotate-90" />{label}{note ? <span className="font-medium text-danger">· {note}</span> : null}</span>
      </summary>
      {children}
    </details>
  )
}

/**
 * One command to run by hand: where, what changes, the lines, how to put them back and how to check. What the person types into a
 * placeholder stays in this component: it is put into the text on screen and never sent. Everything is shown as text, never as HTML.
 */
export function AskCommandBlock({ command }: { command: AskCommand }) {
  const { t } = useTranslation('ai')
  const id = useId()
  const [values, setValues] = useState<Record<string, string>>({})
  const code = fill(command.code, command, values)
  const undo = fill(command.undo, command, values)
  const verify = fill(command.verify, command, values)
  const left = (text: string) => command.placeholders.filter((p) => p.name && text.includes(p.name)).map((p) => p.name)
  return (
    <section aria-labelledby={`${id}t`} className="min-w-0 overflow-hidden rounded-lg border border-rule bg-surface">
      <header className="flex items-start justify-between gap-3 px-3 pt-2.5 pb-2">
        <div className="min-w-0 [overflow-wrap:anywhere]">
          <h3 id={`${id}t`} className="text-sm font-semibold text-ink">{command.title}</h3>
          <p className="text-caption text-muted">{command.where}</p>
        </div>
        <CopyText text={code} name={command.title} unfilled={left(code)} />
      </header>
      {command.placeholders.length ? (
        <div className="grid gap-2 px-3 pb-2.5 sm:grid-cols-2">
          {command.placeholders.map((p, i) => {
            const bad = !SAFE_VALUE.test(values[p.name] ?? '')
            return (
              <div key={p.name} className="grid content-start gap-1">
                <label htmlFor={`${id}p${i}`} className="text-caption font-medium text-muted">{p.label}</label>
                <Input id={`${id}p${i}`} value={values[p.name] ?? ''} placeholder={p.example} spellCheck={false} autoComplete="off" autoCapitalize="off"
                  aria-invalid={bad ? true : undefined} aria-describedby={bad ? `${id}e${i}` : undefined}
                  onChange={(e) => setValues((v) => ({ ...v, [p.name]: e.target.value }))} />
                {bad ? <p id={`${id}e${i}`} className="text-caption text-danger">{t('cmd.badValue')}</p> : null}
              </div>
            )
          })}
        </div>
      ) : null}
      {command.side_effect ? <p className="border-t border-rule bg-warn-soft px-3 py-2 text-meta text-ink [overflow-wrap:anywhere]"><span className="font-medium">{t('cmd.sideEffect')}</span> {command.side_effect}</p> : null}
      {command.check.length ? <p className="border-t border-rule bg-warn-soft px-3 py-2 text-meta text-ink [overflow-wrap:anywhere]"><span className="font-medium">{t('cmd.check')}</span> {command.check.join(', ')}</p> : null}
      <div className="border-t border-rule bg-sunken"><Code code={code} label={command.title} warnings={command.warnings} /></div>
      {command.undo ? (
        <Fold label={t('cmd.undo')} note={command.undo_warnings.length ? t('cmd.undoRisky') : undefined}>
          <div className="flex justify-end px-3"><CopyText text={undo} name={t('cmd.undoName', { title: command.title })} unfilled={left(undo)} /></div>
          <div className="bg-sunken"><Code code={undo} label={t('cmd.undoName', { title: command.title })} warnings={command.undo_warnings} /></div>
        </Fold>
      ) : null}
      {command.verify ? <Fold label={t('cmd.verify')}><p className="px-3 pb-2.5 text-meta text-ink [overflow-wrap:anywhere]">{verify}</p></Fold> : null}
      <p className="border-t border-rule px-3 py-2 text-caption text-muted [overflow-wrap:anywhere]">
        {t(`cmd.basis.${command.basis}`)}{command.based_on ? ` · ${command.based_on}` : ''}
      </p>
    </section>
  )
}
