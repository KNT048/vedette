import { useEffect, useRef, useState, type MouseEvent, type ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import { Check, Copy } from 'lucide-react'
import { toast } from 'sonner'
import { Drawer, DrawerFacts, DrawerSection } from '@/components/common/Drawer'
import { hasSelection } from '@/components/common/DataTable'
import { Button } from '@/components/ui/button'
import { copyText } from '@/components/ui/input'
import { fmtDate, fmtTime } from '@/lib/format'
import { cn } from '@/lib/utils'
import type { LogEvent } from './types'

const COPIED_MS = 1500

/** A value inside a log row that is pressed to narrow the list by it: a dotted underline says it can be, the accessible name says
 *  what it does. Its click is its own (the row does not open), and the click that ends a text selection does nothing. */
export function Narrow({ label, onPress, className, children }: { label: string; onPress: () => void; className?: string; children: ReactNode }) {
  const press = (e: MouseEvent) => {
    e.stopPropagation()
    // (a key press has no detail: a selection elsewhere on the page does not swallow it)
    if (e.detail > 0 && hasSelection()) return
    onPress()
  }
  return (
    <button type="button" aria-label={label} title={label} onClick={press}
      className={cn('w-fit max-w-full select-text rounded-xs text-left underline decoration-faint decoration-dotted underline-offset-4 [overflow-wrap:anywhere] hover:text-accent hover:decoration-accent hover:decoration-solid', className)}>
      {children}
    </button>
  )
}

/** The time of a line, the button that opens it (the keyboard's way to what a click on the row does). */
export function OpenTime({ time, onOpen, className, label }: { time: string; onOpen: () => void; className?: string
  /** What the button opens, for a screen reader, when "Open the line of …" is not it. */
  label?: string }) {
  const { t } = useTranslation('logs')
  return (
    <button type="button" aria-label={label ?? t('events.line.open', { time })} className={cn('w-fit rounded-xs text-left underline-offset-4 hover:underline', className)}
      onClick={(e) => { e.stopPropagation(); onOpen() }}>{time}</button>
  )
}

/** One log line in full: when and where from, and the line as stored, with Copy. */
export function LineDrawer({ line, open, onClose }: { line: LogEvent | null; open: boolean; onClose: () => void }) {
  const { t } = useTranslation('logs')
  const [copied, setCopied] = useState<string | null>(null)
  const timer = useRef<ReturnType<typeof setTimeout> | undefined>(undefined)
  useEffect(() => () => clearTimeout(timer.current), [])
  if (!line) return null
  const done = copied === line.id
  const copy = async () => {
    if (!(await copyText(line.line))) { toast.error(t('events.line.copyFailed')); return }
    setCopied(line.id)
    clearTimeout(timer.current)
    timer.current = setTimeout(() => setCopied(null), COPIED_MS)
  }
  const none = <span className="text-muted">{t('events.line.unnamed')}</span>
  return (
    <Drawer open={open} onOpenChange={(o) => { if (!o) onClose() }} title={t('events.line.title')}
      footer={<Button onClick={() => void copy()}>{done ? <Check /> : <Copy />}{done ? t('common:copied') : t('common:copy')}</Button>}>
      <DrawerSection title={t('events.line.facts')}>
        <DrawerFacts items={[
          { label: t('events.col.time'), value: <span className="tabular-nums">{`${fmtDate(line.ts)}, ${fmtTime(line.ts, true)}`}</span> },
          { label: t('events.col.source'), value: line.source_name },
          { label: t('events.line.host'), value: line.host ?? none },
          { label: t('events.line.program'), value: line.app ?? none },
        ]} />
      </DrawerSection>
      <DrawerSection title={t('events.line.stored')}>
        <pre data-testid="stored-line" className="whitespace-pre-wrap rounded-md border border-rule bg-sunken p-3 font-mono text-meta leading-relaxed [overflow-wrap:anywhere]">{line.line}</pre>
      </DrawerSection>
    </Drawer>
  )
}
