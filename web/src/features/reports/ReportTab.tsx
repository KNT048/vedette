import { useEffect, useRef, useState } from 'react'
import { Link } from 'react-router'
import { useTranslation } from 'react-i18next'
import { toast } from 'sonner'
import { CalendarClock, Printer, Send } from 'lucide-react'
import { BusyNote } from '@/components/common/BusyNote'
import { EmptyState, QueryState } from '@/components/common/States'
import { useSchedule } from '@/components/schedule/api'
import { fmtInZone } from '@/components/schedule/ScheduleFields'
import { Button, buttonVariants } from '@/components/ui/button'
import { Dialog, DialogClose, DialogContent, DialogFooter, type DialogResult } from '@/components/ui/dialog'
import { Segmented } from '@/components/ui/segmented'
import { useCan } from '@/lib/session'
import { cn } from '@/lib/utils'
import { useDraft, useReportDocument, useSaveDraft, useSendReport } from './api'
import type { BriefEditor } from './ManagementPage'
import { NoteButton } from './NoteButton'
import { ActionError } from './parts'
import { SecurityReport, sectionId, sectionsOf, sectionTitle, type SectionKey } from './SecurityReport'
import type { ReportDefinition, ReportDocument } from './types'

/** Nothing to report: no finding open, new or handled, and nothing seen from outside or detected. */
export function emptyReport(d: ReportDocument) {
  const s = d.summary
  return !!s && s.open_now === 0 && s.new === 0 && s.handled === 0 && !d.exposure?.targets.length && !d.detections?.by_kind.length
}

/** The report as it is printed: the only thing on the page that prints (index.css, .print-report: A4, colours kept, light tokens). */
export function Paper({ children, className }: { children: React.ReactNode; className?: string }) {
  return <div className={cn('print-report min-w-0', className)}>{children}</div>
}

/** The Report tab: the live report of the period as a read-only briefing, with its sections' index beside it on a wide screen. */
export default function ReportTab() {
  const { t } = useTranslation('reports')
  const doc = useReportDocument()
  const editor = useEditor()
  return (
    <QueryState query={doc}>
      {(d) => emptyReport(d) ? (
        <EmptyState title={t('report.empty.title')} action={<Link to="/devices" className={buttonVariants({ variant: 'primary' })}>{t('report.empty.cta')}</Link>}>
          {t('report.empty.body')}
        </EmptyState>
      ) : (
        <ReportView doc={d} editor={editor} />
      )}
    </QueryState>
  )
}

/** What an operator may still change in the next report: the note, and the decisions left out. */
function useEditor(): BriefEditor | undefined {
  const operator = useCan('operator')
  const draft = useDraft(operator).data
  const save = useSaveDraft()
  const [key, setKey] = useState('')
  if (!operator || !draft) return undefined
  const change = (k: string, hidden: string[]) => { setKey(k); save.mutate({ ...draft, hidden }) }
  return { busy: save.isPending ? key : undefined, note: <><NoteButton draft={draft} /><div className="no-print empty:hidden"><ActionError error={save.error} /></div></>,
    leaveOut: (k) => change(k, [...draft.hidden, k]), putBack: (k) => change(k, draft.hidden.filter((x) => x !== k)) }
}

/** A report with its index, whole or its management page alone: what is chosen is what prints, and what those recipients get. */
export function ReportView({ doc, editor }: { doc: ReportDocument; editor?: BriefEditor }) {
  const { t } = useTranslation('reports')
  const [view, setView] = useState<'full' | 'management'>('full')
  const management = view === 'management' && !!doc.brief
  const more = sectionsOf(doc).length > 1
  return (
    <div className="grid grid-cols-[minmax(0,1fr)] gap-8 xl:grid-cols-[10.5rem_minmax(0,60rem)] xl:gap-12">
      {management ? <span aria-hidden className="no-print hidden xl:block" /> : <SectionIndex doc={doc} />}
      <div className="grid min-w-0 content-start gap-6">
        {doc.brief && more ? <Segmented className="no-print" label={t('brief.view.label')} value={view} onChange={setView} options={[{ value: 'full', label: t('brief.view.full') }, { value: 'management', label: t('brief.view.management') }]} /> : null}
        <Paper><SecurityReport doc={doc} management={management} editor={management ? undefined : editor} /></Paper>
      </div>
    </div>
  )
}

/** "On this page": the report's sections with their counts, the one in view marked; a click scrolls to it. Not printed. */
export function SectionIndex({ doc }: { doc: ReportDocument }) {
  const { t } = useTranslation('reports')
  const items = sectionsOf(doc)
  const [current, setCurrent] = useState<SectionKey | null>(items[0]?.key ?? null)
  useEffect(() => {
    if (typeof IntersectionObserver === 'undefined') return
    const seen = new Map<string, boolean>()
    const io = new IntersectionObserver((entries) => {
      for (const e of entries) seen.set(e.target.id, e.isIntersecting)
      const first = items.find((i) => seen.get(sectionId(i.key)))
      if (first) setCurrent(first.key)
    }, { rootMargin: '-72px 0px -55% 0px' })
    for (const i of items) { const el = document.getElementById(sectionId(i.key)); if (el) io.observe(el) }
    return () => io.disconnect()
  }, [items.map((i) => i.key).join()]) // eslint-disable-line react-hooks/exhaustive-deps
  return (
    <nav aria-label={t('report.index')} className="no-print hidden xl:block">
      <div className="sticky top-20 grid gap-2">
        <p className="px-2 text-caption font-semibold tracking-wide text-faint uppercase">{t('report.onThisPage')}</p>
        <ul className="grid gap-0.5 border-l border-rule">
          {items.map((i) => (
            <li key={i.key}>
              <a href={`#${sectionId(i.key)}`} aria-current={current === i.key ? 'location' : undefined}
                onClick={(e) => { e.preventDefault(); document.getElementById(sectionId(i.key))?.scrollIntoView({ block: 'start', behavior: 'smooth' }); setCurrent(i.key) }}
                className={cn('-ml-px flex items-baseline justify-between gap-2 border-l-2 py-1 pr-1 pl-3 text-meta no-underline transition-colors duration-(--motion-fast)',
                  current === i.key ? 'border-accent-vivid font-medium text-ink' : 'border-transparent text-muted hover:text-ink')}>
                <span>{sectionTitle(i.key, doc, t)}</span>
              </a>
            </li>
          ))}
        </ul>
      </div>
    </nav>
  )
}

/** When the report goes out next and to how many people, with the way to change it. */
export function NextSend({ def }: { def: ReportDefinition }) {
  const { t } = useTranslation('reports')
  const q = useSchedule(def.schedule_key)
  const s = q.data
  const paused = !!s?.paused_until && Date.parse(s.paused_until) > Date.now()
  const next = s && s.enabled && !paused && def.recipients.length ? s.upcoming[0] : undefined
  // One quiet line for the whole of sending: when it goes next and to whom, or that it does not go by itself (no schedule, or nobody
  // to send to), with the way to set it up.
  if (!s) return null
  return (
    <span className="inline-flex flex-wrap items-center gap-x-2 gap-y-1">
      <CalendarClock aria-hidden className="size-3.5 shrink-0 text-faint" />
      <span>{next ? t('report.next', { time: fmtInZone(next, s.zone), recipients: t('report.nextRecipients', { count: def.recipients.length }) }) : t('report.off')}</span>
      <Link to={next ? '/reports?tab=settings' : `/reports?tab=settings${def.recipients.length ? '#rep-schedule' : '#rep-recipients'}`} className="link">{next ? t('report.openSettings') : t('report.setUp')}</Link>
    </span>
  )
}

/** The report's two actions: print it (or save it as a PDF), and send it now to its recipients. */
export function ReportActions({ def }: { def: ReportDefinition | undefined }) {
  const { t } = useTranslation('reports')
  return (
    <>
      <Button onClick={() => window.print()}><Printer aria-hidden />{t('print.button')}</Button>
      {def ? <SendNow recipients={def.recipients} brief={def.brief_recipients} /> : null}
    </>
  )
}

function SendNow({ recipients, brief }: { recipients: string[]; brief: string[] }) {
  const { t } = useTranslation('reports')
  const operator = useCan('operator')
  const send = useSendReport()
  const [open, setOpen] = useState(false)
  // the box made the report but the mail did not go: the dialog stays open on the box's reason (the attempt is kept in History)
  const [result, setResult] = useState<DialogResult | null>(null)
  // the button was busy (disabled) while sending, so focus left it: it comes back to it, now Send again, beside the reason
  const again = useRef<HTMLButtonElement>(null)
  useEffect(() => { if (result) again.current?.focus() }, [result])
  // No Send with nobody to send to: one line says what is missing instead.
  // nobody to send to: no Send now; the header's line says sending is not set up, with the way there
  if (recipients.length === 0) return null
  const needRole = operator ? undefined : t('common:needRole', { role: t('common:role.operator') })
  return (
    <>
      <Button variant="primary" onClick={() => { send.reset(); setResult(null); setOpen(true) }} disabled={!operator} title={needRole}><Send aria-hidden />{t('report.send.button')}</Button>
      <Dialog open={open} onOpenChange={setOpen}>
        <DialogContent title={t('report.send.title')} description={t('report.send.body', { count: recipients.length })}>
          <ul className="ml-5 list-disc text-sm">{recipients.map((e) => <li key={e}>{e}{brief.length ? <span className="text-faint"> · {t(brief.includes(e) ? 'report.send.brief' : 'report.send.full')}</span> : null}</li>)}</ul>
          <BusyNote id="report-send-wait" busy={send.isPending}>{t('common:busy.sending')}</BusyNote>
          <ActionError error={send.error} />
          <DialogFooter result={result}>
            <DialogClose asChild><Button>{result ? t('common:close') : t('common:cancel')}</Button></DialogClose>
            <Button ref={again} variant="primary" busy={send.isPending} busyLabel={t('common:busy.sending')} aria-describedby="report-send-wait"
              onClick={() => { setResult(null); send.mutate(undefined, { onSuccess: (r) => {
                if (r.status === 'failed') { setResult({ tone: 'danger', text: r.error ? t('report.send.failed', { error: r.error.replace(/[.\s]+$/, '') }) : t('report.send.failedNoReason') }); return }
                setOpen(false)
                toast.success(t('report.send.sent'))
              } }) }}>{result ? t('report.send.again') : t('report.send.confirm')}</Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </>
  )
}
